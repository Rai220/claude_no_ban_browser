"""Offline tests. No sudo, host configuration writes or server connections."""
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import check


def bootstrap_script(missing_sshd):
    source = (HERE / 'setup.sh').read_text(encoding='utf8')
    fragment = source.split('. /etc/os-release', 1)[1].split('[[ -f $config', 1)[0]
    return fragment.replace('! -x /usr/sbin/sshd', f'{int(missing_sshd)} == 1')


class KitTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform in ('linux', 'darwin') and shutil.which('bash'), 'requires bash')
    def test_setup_syntax(self):
        sp.run(['bash', '-n', str(HERE / 'setup.sh')], check=True)

    @unittest.skipUnless(sys.platform in ('linux', 'darwin') and shutil.which('bash'), 'requires bash')
    def test_bootstrap_is_explicit(self):
        stub = """set -eu
fail() { exit 1; }
cmp() { :; }
apt-get() { echo "apt-get $*"; }
dnf() { echo "dnf $*"; }
systemctl() { echo "systemctl $*"; }
"""
        for distro in ('almalinux', 'ubuntu', 'debian', 'unknown'):
            for flag in (0, 1):
                for missing in (0, 1):
                    script = bootstrap_script(missing)
                    args = f'ID={distro} VERSION_ID=9.9 bootstrap={flag}'
                    result = sp.run(['bash', '-c', stub + args + '\n' + script +
                                     '\necho "$service"'], text=True, capture_output=True)
                    if distro == 'unknown':
                        self.assertNotEqual(result.returncode, 0)
                        self.assertEqual(result.stdout, '')
                        continue
                    self.assertEqual(result.returncode, 0, result.stderr)
                    alma = distro == 'almalinux'
                    service = 'sshd.service' if alma else 'ssh.service'
                    lines = result.stdout.splitlines()
                    self.assertEqual(lines.pop(), service)
                    if flag:
                        self.assertEqual(lines.pop(), 'systemctl enable --now ' + service)
                    if flag and missing:
                        self.assertTrue(lines[-1].startswith('dnf ' if alma else 'apt-get '))
                        self.assertIn('openssh-server', lines[-1])
                    else:
                        self.assertEqual(lines, [])

    @unittest.skipUnless(shutil.which('bash'), 'requires bash')
    def test_almalinux_sshd_without_cmp(self):
        # A minimal AlmaLinux VM may already run sshd without diffutils.
        script = bootstrap_script(missing_sshd=False)
        stub = """set -eu
ID=almalinux VERSION_ID=9.9 PATH=/nonexistent
fail() { echo "$*" >&2; exit 1; }
dnf() { echo "dnf $*"; cmp() { :; }; }
systemctl() { echo "systemctl $*"; }
"""
        manual = sp.run(['bash', '-c', stub + 'bootstrap=0\n' + script],
                        capture_output=True, text=True)
        self.assertNotEqual(manual.returncode, 0)
        self.assertIn('diffutils', manual.stderr)
        self.assertEqual(manual.stdout, '')
        twice = sp.run(['bash', '-c', stub + 'bootstrap=1\n' + script + '\n' + script],
                       capture_output=True, text=True)
        self.assertEqual(twice.returncode, 0, twice.stderr)
        self.assertEqual(twice.stdout.splitlines(), ['dnf install -y diffutils',
                                                     'systemctl enable --now sshd.service',
                                                     'systemctl enable --now sshd.service'])

    @unittest.skipUnless(shutil.which('bash'), 'requires bash')
    def test_reload_failure_restores_original(self):
        source = (HERE / 'setup.sh').read_text(encoding='utf8')
        rollback = source[source.index('if ! systemctl reload'):].split('\nfi\n', 1)[0] + '\nfi'
        # BSD mv lacks GNU -T. Both destinations here are regular files.
        rollback = rollback.replace('mv -T', 'mv')
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / 'backup').write_text('original')
            (folder / 'config').write_text('candidate')
            stub = """set -eu
service=sshd.service work=. config=config backup=backup
systemctl() { echo "$* $(cat config)"; test "$(cat config)" = original; }
fail() { exit 1; }
"""
            result = sp.run(['bash', '-c', stub + rollback], cwd=tmp,
                            text=True, capture_output=True)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout.splitlines(),
                             ['reload sshd.service candidate', 'reload sshd.service original'])
            self.assertEqual((folder / 'config').read_text(), 'original')

    @unittest.skipUnless(Path('/usr/sbin/sshd').is_file() and shutil.which('ssh-keygen'), 'requires sshd')
    def test_sshd_policy_on_temporary_config(self):
        source = (HERE / 'setup.sh').read_text(encoding='utf8')
        policy = source.split("<<'POLICY'\n", 1)[1].split('\nPOLICY\n', 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            key = folder / 'test-key'
            cfg = folder / 'sshd_config'
            sp.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', key], check=True)
            cfg.write_text(f'HostKey "{key}"\nUsePAM yes\nPasswordAuthentication yes\n')
            def effective(user):
                result = sp.run(['/usr/sbin/sshd', '-T', '-f', cfg, '-C',
                                 f'user={user},host=localhost,addr=127.0.0.1'],
                                capture_output=True, text=True)
                if 'Missing privilege separation directory' in result.stderr:
                    self.skipTest('sshd runtime directory is missing')
                self.assertEqual(result.returncode, 0, result.stderr)
                return result.stdout.lower().splitlines()
            before = effective('admin')
            with cfg.open('a') as stream:
                stream.write(policy + '\n')
            sp.run(['/usr/sbin/sshd', '-t', '-f', cfg], check=True)
            self.assertEqual(effective('admin'), before)
            rules = effective('mb-tunnel')
            for line in policy.splitlines():
                if line.startswith(' '):
                    self.assertIn(line.strip().lower(), rules)
            for line in ('maxsessions 0', 'passwordauthentication no', 'allowtcpforwarding local',
                         'authenticationmethods publickey', 'permitopen *:80 *:443'):
                self.assertIn(line, rules)

    def test_country_and_no_direct_fallback(self):
        with patch.object(check.sp, 'Popen') as ssh, patch.object(check.sp, 'check_output') as lookup, \
                patch.object(check.socket, 'socket') as local, \
                patch.object(check.socket, 'create_connection') as connect:
            local.return_value.__enter__.return_value.getsockname.return_value = ('127.0.0.1', 33330)
            connect.return_value.__enter__.return_value.recv.return_value = b'\x05\x00'
            ssh.return_value.poll.return_value = None
            geo = b'{"country":"US","ip":"1.1.1.1"}'
            lookup.side_effect = [geo, b'-----BEGIN PGP PUBLIC KEY BLOCK-----', geo]
            with patch('builtins.print'):
                check.probe('demo', 'US')
            self.assertIn('-oStrictHostKeyChecking=yes', ssh.call_args.args[0])
            self.assertEqual(lookup.call_count, 2)
            for cmd in [call.args[0] for call in lookup.call_args_list]:
                self.assertEqual(cmd[cmd.index('--proxy') + 1], 'socks5h://127.0.0.1:33330')
                self.assertEqual(cmd[cmd.index('--noproxy') + 1], '')
            lookup.reset_mock()
            self.assertRaises(RuntimeError, check.probe, 'demo', 'AE')
            self.assertEqual(lookup.call_count, 1)
            lookup.reset_mock()
            ssh.return_value.poll.return_value = 1
            self.assertRaises(RuntimeError, check.probe, 'demo', 'US')
            lookup.assert_not_called()
            self.assertRaises(ValueError, check.probe, '-bad', 'US')


if __name__ == '__main__':
    unittest.main()
