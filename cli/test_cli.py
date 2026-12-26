"""Offline contract tests: no installed CLI, real profiles or external sockets."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'desktop' / 'guest')]
import build
import guest
import launch


def pair(code='US', key='a'):
    return {'profile': 'fixture', 'store_id': key * 32, 'country': code,
            'timezone': 'America/New_York' if code == 'US' else 'Asia/Dubai'}


def session(args=None, key='a'):
    return launch.Session(launch.options(['us', *(args or [])]), pair(key=key), ['local-podman'], 'a' * 64)


def inspected(item):
    return {
        'Id': 'b' * 64, 'Image': item.image, 'State': {'Running': True},
        'Config': {'User': '1000:1000', 'Labels': {'local.mb-cli.session': item.label}},
        'HostConfig': {'NetworkMode': 'none', 'Privileged': False, 'ReadonlyRootfs': True},
        'Mounts': [
            {'Type': 'volume', 'Name': item.key + '-home', 'RW': True, 'Destination': '/home/claude'},
            {'Type': 'volume', 'Name': item.key + '-dist', 'RW': False, 'Destination': '/opt/cli'},
        ],
    }


class LauncherTests(unittest.TestCase):
    def test_profiles_and_argv(self):
        with patch.dict(os.environ, {'CLAUDE_US_PROFILE': '', 'CLAUDE_UAE_PROFILE': ''}):
            self.assertEqual(launch.options(['us']).profile, 'us_harness')
            self.assertEqual(launch.options(['uae']).profile, 'uae_harness')
        with patch.dict(os.environ, {'CLAUDE_UAE_PROFILE': 'Work'}):
            self.assertEqual(launch.options(['uae']).profile, 'Work')
            args = launch.options(['uae', '--profile', 'Test', '--', '--install', 'x', '$HOME a'])
            self.assertEqual((args.profile, args.mode, args.args), ('Test', 'run', ['--install', 'x', '$HOME a']))
        with patch.object(launch.transport, 'load_pair', return_value=pair()):
            self.assertRaises(ValueError, launch.select_profile, launch.options(['uae']))
            self.assertEqual(launch.select_profile(launch.options(['us'])), pair())
        for args in (['foo'], ['us', '--profile', '../foo'], ['us', '--network-test', 'x'],
                     ['uae', '--install', 'stable'], ['us', '--project', str(Path.home())]):
            self.assertRaises(ValueError, launch.options, args)

    def test_network_isolation_and_separate_volumes(self):
        us, other = session(), session(key='b')
        self.assertNotEqual(us.key, other.key)
        cmd = us.command()
        self.assertIn('--network=none', cmd)
        self.assertIn('--pull=never', cmd)
        self.assertIn('--cap-drop=all', cmd)
        self.assertIn('--security-opt=no-new-privileges', cmd)
        self.assertIn('--http-proxy=false', cmd)
        self.assertIn('--volume=' + us.key + '-dist:/opt/cli:ro', cmd)
        self.assertIn('--volume=' + us.key + '-home:/home/claude:U', cmd)
        self.assertFalse(any(arg.startswith('--mount=') for arg in cmd))
        self.assertFalse(any(arg.startswith('--volume') for arg in session(['--network-test']).command()))
        install = session(['--install', '2.1.354'])
        self.assertIn('--volume=' + install.key + '-dist:/opt/cli:U', install.command())
        self.assertNotIn('/home/claude:U', ' '.join(install.command()))
        us.validate(inspected(us))
        for changed in ({'Privileged': True}, {'NetworkMode': 'host'}, {'ReadonlyRootfs': False}):
            bad = inspected(us)
            bad['HostConfig'].update(changed)
            self.assertRaises(RuntimeError, us.validate, bad)
        for key in ('Id', 'Image'):
            bad = inspected(us)
            bad[key] = 'unknown'
            self.assertRaises(RuntimeError, us.validate, bad)
        bad = inspected(us)
        bad['Mounts'][1]['RW'] = True
        self.assertRaises(RuntimeError, us.validate, bad)

    def test_project_explicit(self):
        with tempfile.TemporaryDirectory(prefix='demo project ') as tmp:
            s = session(['--project-ro', tmp, '-p', 'hello'])
            self.assertEqual(s.opts.args, ['-p', 'hello'])
            self.assertIn(f'--mount=type=bind,src={Path(tmp).resolve()},dst=/project,ro,bind-nonrecursive',
                          s.command())
            m = inspected(s)
            self.assertRaises(RuntimeError, s.validate, m)
            m['Mounts'].append({'Type':'bind', 'Destination':'/project', 'Source':str(Path(tmp).resolve()), 'RW':False})
            s.validate(m)
            m['Mounts'][-1]['RW'] = True
            self.assertRaises(RuntimeError, s.validate, m)
            self.assertRaises(ValueError, launch.options, ['us', '--project', tmp, '--network-test'])

    def test_browser_bridge_strict_and_no_offline_execution(self):
        s = session()
        with patch.object(launch.sp, 'Popen') as popen:
            s.tunnel = Mock()
            self.assertRaises(RuntimeError, s.start)
            popen.assert_not_called()
            self.assertRaises(RuntimeError, s.execute)
            popen.assert_not_called()
            s.online.set()
            s.probe = Mock(return_value=0)
            self.assertRaises(RuntimeError, s.preflight)  # local probe alone is insufficient
            s.inspect = Mock(return_value=inspected(s))
            s.preflight = Mock()
            popen.return_value.poll.return_value = None
            with patch.object(launch.threading, 'Thread') as thread:
                s.start()
                self.assertIs(thread.call_args.kwargs['target'], launch.bridge.serve)
                self.assertEqual(thread.call_args.kwargs['kwargs'], {'ssh_only': True})
                s.preflight.assert_called_once()
                s.link.is_alive.return_value = False
                self.assertRaises(RuntimeError, s.execute)
                popen.assert_called_once()

    def test_interactive_and_piped_stdio(self):
        for stdin, stdout, args, expected in (
            (True, True, [], ['-it']),
            (True, True, ['-p', 'hello'], []),
            (True, False, ['--print', 'hello'], []),
            (False, False, ['--print'], ['-i']),
        ):
            s = session(args)
            s.container, s.link, s.tunnel = Mock(), Mock(), Mock()
            s.container.poll.return_value = None
            s.cid = '1' * 64
            s.online.set()
            with patch.object(launch.sp, 'Popen') as popen, \
                    patch.object(sys.stdin, 'isatty', return_value=stdin), \
                    patch.object(sys.stdout, 'isatty', return_value=stdout):
                popen.return_value.poll.return_value = 0
                popen.return_value.returncode = 0
                self.assertEqual(s.execute(), 0)
                self.assertEqual(popen.call_args.args[0], s.vm + ['exec'] + expected +
                                 [s.cid, *launch.CLI, 'run', *args])

    def test_network_test_requires_non_vendor_egress_denied_too(self):
        s = session(['--network-test'])
        s.tunnel, s.preflight = Mock(), Mock()
        s.probe = Mock(side_effect=[0, 0, 1, 0])
        self.assertRaises(RuntimeError, s.diagnostic)
        s.probe = Mock(side_effect=[0, 0, 1, 56])
        with patch('sys.stdout', io.StringIO()):
            self.assertEqual(s.diagnostic(), 0)
        s.preflight.assert_called_once()

    def test_clean_build_context(self):
        with tempfile.TemporaryDirectory() as tmp:
            build.stage(Path(tmp))
            self.assertEqual({f.name for f in Path(tmp).iterdir()},
                             {'Containerfile', 'guest.py', 'check.py', 'bridge.py'})


class GuestTests(unittest.TestCase):
    def test_signature_fingerprint_and_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            test = b'inert fixture'
            digest = hashlib.sha256(test).hexdigest()
            meta = {'version': '2.1.354', 'platforms': {'linux-arm64': {'checksum': digest}}}
            (p / 'manifest.json').write_text(json.dumps(meta))
            (p / 'fixture').write_bytes(test)
            valid = '[GNUPG:] VALIDSIG ' + guest.PRIMARY + ' 2026-01-01 1 0 4 0 1 10 00 ' + guest.PRIMARY
            with patch.object(guest.sp, 'run'), patch.object(guest.sp, 'check_output') as verified:
                verified.return_value = valid
                self.assertEqual(guest.verify_manifest(p, '2.1.354', 'linux-arm64'), digest)
                self.assertRaises(ValueError, guest.verify_manifest, p, '2.1.355', 'linux-arm64')
                verified.return_value = valid.replace(guest.PRIMARY, '0'*40)
                self.assertRaises(ValueError, guest.verify_manifest, p, '2.1.354', 'linux-arm64')
            guest.verify_binary(p / 'fixture', digest)
            self.assertRaises(ValueError, guest.verify_binary, p / 'fixture', '0'*64)

    def test_bad_update_keeps_pin(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(guest, 'DIST', Path(tmp)), \
                patch.object(guest, 'target', return_value='linux-x64'), \
                patch.object(guest, 'verify_manifest', return_value='0' * 64), \
                patch.object(guest, 'fetch', side_effect=lambda _, file, *a: file.write_bytes(b'demo')):
            (Path(tmp) / 'version').write_text('2.1.300')
            self.assertRaises(ValueError, guest.install, '2.1.354')
            self.assertEqual((Path(tmp) / 'version').read_text(), '2.1.300')
            self.assertFalse((Path(tmp) / '2.1.354').exists())

    def test_always_explicit_https_proxy(self):
        with patch.object(subprocess, 'run') as run:
            guest.fetch(guest.PUBLIC_KEY, '/dev/null')
            args = run.call_args.args[0]
            self.assertEqual(args[args.index('--proxy') + 1], 'http://127.0.0.1:17841')
            self.assertEqual(args[args.index('--noproxy') + 1], '')
            self.assertEqual(run.call_args.kwargs['env'], {})


if __name__ == '__main__':
    unittest.main()
