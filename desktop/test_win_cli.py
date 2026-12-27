"""Inert Windows session fixtures. Never start a process, make a network request or edit ACLs."""
import contextlib
import io
import os
from pathlib import Path
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import win_cli as cli

PAIR = {'profile': 'demo', 'store_id': 'a'*32, 'timezone': 'Asia/Dubai', 'country': 'AE'}
ARGS = [PAIR['profile'], PAIR['store_id']]
VERSION = '2.1.123'


class Sessions(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        self.root = base / 'data/windows-cli' / PAIR['store_id']
        self.binary = self.root / 'releases' / VERSION / 'claude.exe'
        self.browser = base / 'app/minibrowser.exe'
        self.project = base / 'Мой проект'
        self.project.mkdir()
        self.git = base / 'programs/Git'
        for item in (self.browser, self.binary, self.git / 'cmd/git.exe', self.git / 'bin/bash.exe'):
            item.parent.mkdir(parents=True, exist_ok=True)
            item.write_bytes(b'inert test fixture')

        self.events = []
        self.grants = []
        self.closed = threading.Event()
        self.connected = threading.Event()
        self.relay = Mock(stdout=io.BytesIO(b'PORT 15741\nremainder'))
        self.relay.poll.return_value = None
        self.probe = Mock()
        self.probe.poll.return_value = 0
        self.child = Mock(stdout=io.BytesIO((VERSION + ' (Claude Code)\r\n').encode()))
        self.child.poll.return_value = 0
        self.guard = Mock()
        self.guard.project.side_effect = lambda p: self.guard.grant(p, write=True) or p
        self.guard.grant.side_effect = lambda path, write=False: self.grants.append((path, write))
        self.guard.start.side_effect = self.start
        self.manager = Mock()
        self.manager.__enter__ = Mock(return_value=self.guard)
        self.manager.__exit__ = Mock(side_effect=lambda *_: self.closed.set())
        self.tunnel = Mock()
        self.tunnel.proc.poll.return_value = None
        self.extend(patch.dict(sys.modules, {'win_guard': SimpleNamespace(
            Guard=lambda: self.manager, udp_check=contextlib.nullcontext)}))
        self.extend(patch.dict(os.environ, {
            'MINIBROWSER_BIN': str(self.browser), 'MINIBROWSER_EXPECT_STORE_ID': ARGS[1],
            'SystemRoot': str(base / 'Windows'), 'ProgramFiles': str(self.git.parent),
            'ANTHROPIC_API_KEY': 'host-only', 'SSH_AUTH_SOCK': 'host-agent',
            'PATH': 'untrusted', 'HTTPS_PROXY': 'http://untrusted', 'NO_PROXY': '*',
        }))
        self.extend(patch.object(sys, 'platform', 'win32'))
        self.extend(patch.object(cli.transport, 'BROWSER', self.browser))
        self.extend(patch.object(cli.runtime, 'data_dir', return_value=base / 'data'))
        self.lease = self.extend(patch.object(cli.transport, 'Tunnel', side_effect=self.new_lease))
        self.bridge = self.extend(patch.object(cli.bridge, 'serve', side_effect=self.serve))
        self.download = self.extend(patch.object(cli.download, 'download_file', side_effect=self.tls))
        self.select = self.extend(patch.object(cli.transport, 'load_pair', return_value=PAIR))
        self.verify = self.extend(patch.object(cli.win_release, 'path_for', return_value=self.binary))
        self.installer = self.extend(patch.object(cli.win_release, 'install', side_effect=self.fake_install))
        self.extend(patch.object(sys, 'stdout', io.StringIO()))

    def extend(self, manager):
        obj = manager.start()
        self.addCleanup(manager.stop)
        return obj

    def fake_install(self, pair, progress, smoke):
        smoke(self.binary, VERSION)

    def new_lease(self, pair, quit_event, online):
        self.assertEqual(pair, PAIR)
        self.tunnel.online = online
        self.tunnel.start.side_effect = online.set
        return self.tunnel

    def serve(self, relay, tunnel, connected, *, ssh_only):
        if ssh_only and relay is self.relay and tunnel is self.tunnel and relay.stdout.read() == b'remainder':
            connected('downloads.claude.ai', 443)
        self.connected.set()
        self.closed.wait(5)

    def start(self, argv, cwd, env, *, pipes):
        self.events.append((argv, cwd, env, pipes))
        if '--win-relay' in argv:
            self.assertEqual(Path(argv[0]).read_bytes(), b'inert test fixture')
            return self.relay
        if '--win-probe' in argv:
            self.assertTrue(self.connected.wait(3))
            return self.probe
        self.assertEqual(argv[0], str(self.binary))
        return self.child

    def tls(self, tunnel, url, dest, **kwargs):
        self.assertIs(tunnel, self.tunnel)
        self.assertEqual(url, cli.win_release.PUBLIC_KEY)
        dest.write_bytes(b'-----BEGIN PGP PUBLIC KEY BLOCK-----\nfixture')

    def test_interactive_verified_and_confined(self):
        with patch.object(cli, '_workspace', return_value=self.project):
            self.assertEqual(cli.main(ARGS), 0)
        self.select.assert_called_once_with(*ARGS)
        self.verify.assert_called_once_with(PAIR)
        self.assertTrue(self.closed.is_set())
        self.tunnel.stop.assert_called_once()
        self.assertEqual(len(self.events), 3)
        relay, probe, command = self.events
        self.assertEqual(relay[0][1:], ['--win-relay'])
        self.assertEqual(probe[0], [relay[0][0], '--win-probe', '15741'])
        self.assertTrue(relay[3] and probe[3])
        self.assertTrue(self.bridge.call_args.kwargs['ssh_only'])
        self.download.assert_called_once()
        self.assertEqual(command[0], [str(self.binary)])
        self.assertEqual(command[1], self.project)
        self.assertFalse(command[3])
        env = command[2]
        for key in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY'):
            self.assertEqual(env[key], 'http://127.0.0.1:15741')
        self.assertNotIn('*', env['NO_PROXY'])
        self.assertNotIn('ANTHROPIC_API_KEY', env)
        self.assertNotIn('SSH_AUTH_SOCK', env)
        self.assertNotIn('untrusted', env['PATH'])
        self.assertIn(str(self.git / 'cmd'), env['PATH'])
        self.assertEqual(env['CLAUDE_CODE_GIT_BASH_PATH'], str(self.git / 'bin/bash.exe'))
        self.assertEqual(env['CLAUDE_CODE_USE_POWERSHELL_TOOL'], '1')
        self.assertEqual(env['CLAUDE_CODE_POWERSHELL_RESPECT_EXECUTION_POLICY'], '1')
        self.assertEqual(env['DISABLE_AUTOUPDATER'], '1')
        self.assertEqual(env['DISABLE_UPDATES'], '1')
        self.assertEqual(env['TZ'], PAIR['timezone'])
        self.assertEqual(env['HOME'], str(self.root / 'home'))
        self.assertEqual(env['CLAUDE_CONFIG_DIR'], str(self.root / 'home/.claude'))
        self.assertEqual(self.grants, [(Path(relay[0][0]).parent, False), (self.binary.parent, False),
                                       (Path(env['TEMP']), True), (self.root / 'home', True), (self.project, True)])
        self.assertFalse(Path(env['TEMP']).exists())
        self.assertFalse(Path(relay[0][0]).exists())

    def test_isolated_smoke_does_not_grant_home_or_project(self):
        with patch.object(cli, '_workspace', side_effect=AssertionError('project in smoke')):
            cli.install(PAIR, None)
        argv, cwd, env, pipes = self.events[-1]
        self.assertEqual(argv, [str(self.binary), '--version'])
        self.assertTrue(pipes)
        self.assertEqual(cwd, Path(env['TEMP']))
        self.assertEqual(Path(env['HOME']), cwd / 'home')
        self.assertEqual([path for path, write in self.grants if write], [cwd])
        self.assertFalse((self.root / 'home').exists())

    def test_version_mismatch(self):
        self.child.stdout = io.BytesIO(b'2.1.100 (Claude Code)\n')
        with self.assertRaisesRegex(RuntimeError, 'Версия'):
            cli.install(PAIR, None)
        self.assertTrue(self.closed.is_set())

    def test_no_ssh_no_process(self):
        self.tunnel.proc.poll.return_value = 1
        with self.assertRaises(RuntimeError):
            cli.install(PAIR, None)
        self.guard.start.assert_not_called()

    def test_invalid_relay_port_no_probe(self):
        self.relay.stdout = io.BytesIO(b'PORT 65536\n')
        with self.assertRaises(RuntimeError):
            cli.install(PAIR, None)
        self.assertEqual(len(self.events), 1)
        self.download.assert_not_called()

    def test_failed_probe_no_cli(self):
        self.probe.poll.return_value = 1
        with self.assertRaises(RuntimeError):
            cli.install(PAIR, None)
        self.assertEqual(len(self.events), 2)
        self.download.assert_not_called()

    def test_probe_must_reach_vendor_via_ssh(self):
        def wrong_host(relay, tunnel, connected, *, ssh_only):
            connected('example.org', 443)
            self.connected.set()
            self.closed.wait(5)
        self.bridge.side_effect = wrong_host
        with self.assertRaises(RuntimeError):
            cli.install(PAIR, None)
        self.assertEqual(len(self.events), 2)
        self.download.assert_not_called()

    def test_bad_tls_body_stops_launch(self):
        self.download.side_effect = lambda _t, _u, file, **kwargs: file.write_bytes(b'not a public key')
        with self.assertRaisesRegex(RuntimeError, 'HTTPS'):
            cli.install(PAIR, None)
        self.assertEqual(len(self.events), 2)

    def test_disconnect_after_tls_cannot_resume(self):
        def disconnect(tunnel, url, dest, **kwargs):
            self.tls(tunnel, url, dest)
            tunnel.online.clear()
            tunnel.online.set()
        self.download.side_effect = disconnect
        with self.assertRaises(RuntimeError):
            cli.install(PAIR, None)
        self.assertEqual(len(self.events), 2)
        self.assertTrue(self.closed.is_set())

    def test_disconnect_during_session_closes_guard(self):
        def disconnect():
            self.tunnel.online.clear()
            return None
        self.child.poll.side_effect = disconnect
        with patch.object(cli, '_workspace', return_value=self.project), self.assertRaises(RuntimeError):
            cli.main(ARGS)
        self.assertTrue(self.closed.is_set())
        self.tunnel.stop.assert_called_once()

    def test_store_mismatch_and_missing_release(self):
        with self.assertRaises(RuntimeError):
            cli.main(['demo', 'b'*32])
        self.select.assert_not_called()
        self.assertTrue(cli.installed(PAIR))
        self.verify.return_value = None
        self.assertFalse(cli.installed(PAIR))
        with self.assertRaises(RuntimeError):
            cli.main(ARGS)
        self.verify.side_effect = RuntimeError('rejected')
        self.assertFalse(cli.installed(PAIR))
        self.lease.assert_not_called()
        self.guard.start.assert_not_called()

    def test_host_verification_runs_outside_the_selected_project(self):
        cwd = Path.cwd()
        def verify(pair):
            self.assertEqual(Path.cwd(), cli.HERE)
            return self.binary
        self.verify.side_effect = verify
        with patch.object(cli, '_workspace', return_value=self.project):
            self.assertEqual(cli.main(ARGS), 0)
        self.assertEqual(Path.cwd(), cwd)
        self.assertEqual(self.events[-1][1], self.project)

    def test_missing_browser_env_does_not_run_profile_helper(self):
        del os.environ['MINIBROWSER_BIN']
        with self.assertRaises(RuntimeError):
            cli.main(ARGS)
        self.select.assert_not_called()

    def test_reject_temporary_project(self):
        with patch.object(Path, 'cwd', return_value=self.project), \
                patch.object(tempfile, 'gettempdir', return_value=str(self.project.parent)):
            with self.assertRaises(RuntimeError):
                cli.main(ARGS)
        self.guard.grant.assert_not_called()


if __name__ == '__main__':
    unittest.main()
