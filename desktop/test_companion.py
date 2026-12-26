"""No-network checks. No browser profile, Claude package or credentials required."""
import io
import json
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from unittest.mock import patch

import companion as c
import desktop
import transport
from guest import check, handoff

START = 'https://claude.com/cai/login/app-google-auth?fixture=local'
RETURN = 'claude://login/google-auth?fixture=return'
PAIR = {'profile': 'example', 'store_id': 'a' * 32}


class ProfileSelection(unittest.TestCase):
    first = {**PAIR, 'country': 'US', 'timezone':'America/New_York'}
    second = {'profile': 'second', 'store_id': 'b' * 32, 'country': 'AE', 'timezone':'Asia/Dubai'}

    def test_no_implicit_fallback(self):
        with patch.object(transport, 'profiles', return_value=[]):
            self.assertRaises(RuntimeError, desktop.choose, [])
        with patch.object(transport, 'profiles', return_value=[self.first]):
            self.assertEqual(desktop.choose([]), self.first)
            self.assertRaises(RuntimeError, desktop.choose, ['--profile', 'example', self.second['store_id']])

    def test_dock_and_browser_choices(self):
        options = [self.first, self.second]
        with patch.object(transport, 'profiles', return_value=options), patch.object(desktop, 'say') as output:
            selection = 'SELECT second ' + self.second['store_id'] + '\n'
            with patch.object(desktop.sys, 'stdin', io.StringIO(selection)):
                self.assertEqual(desktop.choose([]), self.second)
            self.assertEqual(json.loads(output.call_args.args[0].split(' ', 1)[1]), [{**p, 'access': 'off'} for p in options])
            with patch.object(desktop.sys, 'stdin', io.StringIO('')):
                self.assertIsNone(desktop.choose([]))
            self.assertEqual(desktop.choose(['--profile', 'example', self.first['store_id']]), self.first)
            self.assertRaises(RuntimeError, desktop.choose, ['--profile', 'second', self.first['store_id']])

    def test_storage_and_socket_separation(self):
        with tempfile.TemporaryDirectory() as temp:
            data = Path(temp)
            first = transport.storage(self.first, data)
            second = transport.storage(self.second, data)
            self.assertNotEqual(first[0], second[0])
            self.assertNotEqual(first[1], second[1])
            old = data / 'pair.json'
            old.write_text(json.dumps(PAIR))
            old.chmod(0o600)
            self.assertEqual(transport.storage(self.first, data), ('claude-us-desktop-home', data / 'keyring.key'))
            self.assertEqual(transport.storage(self.second, data), second)
            with patch.object(transport, 'DATA', data / ('x' * 110)):
                self.assertNotEqual(c.browser_socket_path(self.first), c.browser_socket_path(self.second))
                self.assertLessEqual(len(bytes(c.browser_socket_path(self.first))), 103)

    def test_rejects_wrong_or_missing_route(self):
        conn = transport.Tunnel(self.first, threading.Event(), threading.Event())
        with patch.object(socket, 'create_connection') as dial:
            self.assertRaises(OSError, conn.connect)
            dial.assert_not_called()

    def test_cold_start_uses_matched_profile(self):
        for pair in (self.first, self.second):
            with tempfile.TemporaryDirectory(dir='/tmp') as d, socket.socket(socket.AF_UNIX) as server:
                online = threading.Event()
                online.set()
                router = c.Companion([], pair, online, threading.Event(), lambda _: None)
                path = Path(d) / 's'
                def spawn(args, **_):
                    self.assertEqual(args, [transport.BROWSER, '--profile', pair['profile']])
                    server.bind(str(path))
                    path.chmod(0o600)
                    server.listen(3)
                with patch.object(c, 'browser_socket_path', return_value=path), patch.object(c.sp, 'Popen', side_effect=spawn) as popen:
                    router.browser_socket().close()
                    router.browser_socket().close()
                    self.assertEqual(popen.call_count, 1)


class TestHandoff(unittest.TestCase):
    def test_routes(self):
        self.assertEqual(c.login_host(START), 'claude.com')
        self.assertEqual(c.login_host(c.LOGIN), 'claude.ai')
        self.assertTrue(c.callback(RETURN))
        for bad in [START + '#extra', START.replace('https', 'http'),
                    START.replace('claude.com', 'claude.com.example.org'),
                    START.replace('claude.com', 'claude.com@example.org'),
                    START.replace('claude.com', 'claude.com:443'),
                    START.replace('/cai', '/wrong/../cai'), START + '\r\n',
                    'https://claude.ai/login?other', 'https://claude.ai/new',
                    'https://claude.com/cai/login/app-google-auth-other',
                    'file:///tmp/file', 'claude://code/new', RETURN + '#extra',
                    RETURN.replace('login/', 'login.example/'), 'claude://login/google-auth',
                    'claude://login/google-auth?', START + 'a' * c.LIMIT]:
            self.assertFalse(c.login_host(bad))
            self.assertFalse(c.callback(bad))

    def test_truncated_or_invalid(self):
        for bad in [b'{}', b'[]\n', b' ' * c.LIMIT + b'{}\n']:
            with self.assertRaises(ValueError):
                c.read_json(io.BytesIO(bad))

    def roundtrip(self, reply=RETURN, approve=True, manual=False):
        online = threading.Event()
        online.set()
        events = []
        router = c.Companion(['local-test'], PAIR, online, threading.Event(), events.append)
        left, right = socket.socketpair()
        with left, right, patch.object(c, 'load_pair', return_value=PAIR), \
                patch.object(router, 'browser_socket', return_value=left), \
                patch.object(router, 'ask', return_value='yes' if approve else 'cancel') as ask, \
                patch.object(c.sp, 'run') as run:
            response = json.dumps(dict(status='return', url=reply)).encode()
            right.sendall(b'{"status":"opened"}\n' + response + b'\n')
            url = c.LOGIN if manual else START
            router.open_request(url, not manual)
            self.assertEqual(json.loads(right.recv(16384)), {**PAIR, 'url': url})
            self.assertNotIn('fixture', str(events))
            self.assertEqual(ask.called, not manual and reply == RETURN)
            self.assertEqual(run.called, approve and not manual and reply == RETURN)
            if run.called:
                args, kw = run.call_args
                self.assertEqual(args[0], ['local-test', 'python3', '-I', '/opt/handoff.py', 'return'])
                self.assertEqual(kw['input'], RETURN.encode() + b'\n')
                self.assertEqual(events, ['OPENED', 'RETURNED'])

    def test_approved_return(self):
        self.roundtrip()

    def test_no_return_after_cancel(self):
        self.roundtrip(approve=False)

    def test_no_return_from_plain_profile_button(self):
        self.roundtrip(manual=True)

    def test_no_other_scheme_or_action(self):
        self.roundtrip(reply='claude://code/new?q=test')
        self.roundtrip(reply='https://claude.ai/login')

    def test_changed_profile_or_outage(self):
        events = []
        router = c.Companion([], PAIR, threading.Event(), threading.Event(), events.append)
        with patch.object(c.sp, 'Popen') as launch:
            with patch.object(c, 'load_pair', return_value=PAIR):
                router.open_request(START, True)
            router.online.set()
            with patch.object(c, 'load_pair', return_value={'profile': 'other'}):
                router.open_request(START, True)
            launch.assert_not_called()
        self.assertEqual(len(events), 2)
        self.assertTrue(all(x.startswith('NOTICE ') for x in events))

    def test_socket_permissions(self):
        with tempfile.TemporaryDirectory(dir='/tmp') as tmp, patch.object(c, 'browser_socket_path', return_value=Path(tmp) / 'browser.sock'):
            online = threading.Event()
            online.set()
            router = c.Companion([], PAIR, online, threading.Event(), lambda _: None)
            with socket.socket(socket.AF_UNIX) as server:
                path = Path(tmp) / 'browser.sock'
                server.bind(str(path))
                server.listen(1)
                path.chmod(0o666)
                with self.assertRaises(ValueError):
                    router.browser_socket()
                path.chmod(0o600)
                router.browser_socket().close()

    def test_delivery_targets_only_guest(self):
        for url in (RETURN, 'claude://code/new', 'https://claude.ai/'):
            stream = io.TextIOWrapper(io.BytesIO(url.encode() + b'\n'))
            with patch.object(handoff.sys, 'stdin', stream), \
                    patch.object(Path, 'read_text', return_value='42'), \
                    patch.object(Path, 'samefile', return_value=True), \
                    patch.object(handoff.subprocess, 'run') as guard, \
                    patch.object(handoff.os, 'execv') as linux_launch:
                handoff.deliver()
                if url == RETURN:
                    guard.assert_called_once()
                    self.assertEqual(guard.call_args.args[0], ['/usr/bin/python3', '-I', '/opt/check.py', '--launch'])
                    self.assertTrue(guard.call_args.kwargs['check'])
                    linux_launch.assert_called_once_with('/usr/bin/claude-desktop', ['claude-desktop', RETURN])
                else:
                    guard.assert_not_called()
                    linux_launch.assert_not_called()
            stream.close()


    def test_guest_requires_container_and_verified_https(self):
        with patch.object(check.os.path, 'isfile', return_value=False), \
                patch.object(check.subprocess, 'run') as curl:
            self.assertRaises(SystemExit, check.check_launch)
            curl.assert_not_called()
        with patch.object(check, 'check_container'), patch.object(check.subprocess, 'run') as curl:
            for code, status in [(7, b'000'), (22, b'502'), (0, b'302')]:
                curl.return_value.returncode = code
                curl.return_value.stdout = status
                self.assertRaises(SystemExit, check.check_launch)
            curl.return_value.returncode = 0
            curl.return_value.stdout = b'200'
            check.check_launch()
            args, opts = curl.call_args
            self.assertEqual(args[0][:2], ['/usr/bin/curl', '-q'])
            self.assertEqual(args[0][args[0].index('--noproxy') + 1], '')
            self.assertEqual(args[0][args[0].index('--proxy') + 1], 'http://127.0.0.1:17841')
            self.assertEqual(opts['env'], {})
            self.assertEqual(args[0][-1],desktop.SSH_CHECK)
            self.assertEqual(desktop.bridge.route('downloads.claude.ai'),'ssh')

    def test_callback_offline_never_executes(self):
        stream = io.TextIOWrapper(io.BytesIO(RETURN.encode() + b'\n'))
        with stream, patch.object(handoff.sys, 'stdin', stream), \
                patch.object(Path, 'read_text', return_value='42'), \
                patch.object(Path, 'samefile', return_value=True), \
                patch.object(handoff.subprocess, 'run', side_effect=handoff.subprocess.CalledProcessError(1, 'guard')), \
                patch.object(handoff.os, 'execv') as linux_launch:
            self.assertRaises(handoff.subprocess.CalledProcessError, handoff.deliver)
            linux_launch.assert_not_called()


if __name__ == '__main__':
    unittest.main()
