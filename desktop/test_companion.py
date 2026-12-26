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
from guest import handoff

START = 'https://claude.com/cai/login/app-google-auth?fixture=local'
RETURN = 'claude://login/google-auth?fixture=return'
PAIR = {'profile': 'example', 'store_id': 'a' * 32}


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
            self.assertEqual(json.loads(right.recv(16384)), {'url': url})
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
        with tempfile.TemporaryDirectory(dir='/tmp') as tmp, patch.object(c, 'DATA', Path(tmp)):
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
                    patch.object(handoff.os, 'execv') as linux_launch:
                handoff.deliver()
                if url == RETURN:
                    linux_launch.assert_called_once_with('/usr/bin/claude-desktop', ['claude-desktop', RETURN])
                else:
                    linux_launch.assert_not_called()
            stream.close()


if __name__ == '__main__':
    unittest.main()
