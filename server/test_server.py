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


class KitTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform in ('linux', 'darwin') and shutil.which('bash'), 'requires bash')
    def test_setup_syntax(self):
        sp.run(['bash', '-n', str(HERE / 'setup.sh')], check=True)

    @unittest.skipUnless(sys.platform in ('linux', 'darwin') and shutil.which('bash'), 'requires bash')
    def test_bootstrap_is_explicit(self):
        source = (HERE / 'setup.sh').read_text(encoding='utf8')
        # Exercise only the bootstrap branch and intercept package/service commands.
        fragment = 'if (( bootstrap )); then' + source.split('if (( bootstrap )); then', 1)[1].split('\nfi\n', 1)[0] + '\nfi'
        fragment = fragment.replace('! -x /usr/sbin/sshd', '1 == 1')
        stub = 'apt-get() { echo "apt-get $*"; }\nsystemctl() { echo "systemctl $*"; }\n'
        for flag in ('0', '1'):
            out = sp.check_output(['bash', '-c', stub + 'bootstrap=' + flag + '\n' + fragment], text=True)
            if flag == '0':
                self.assertEqual(out, '')
            else:
                self.assertIn('openssh-server', out)
                self.assertIn('systemctl enable --now ssh.service', out)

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
