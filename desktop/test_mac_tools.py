"""No user profile, real tab, Claude executable or external network used here."""
import base64
import json
from pathlib import Path
import socket
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

import mac_tools as tools

PAIR = dict(profile='example', store_id='d' * 32)


class MacToolsTests(unittest.TestCase):
    def setUp(self):
        self.alive = threading.Event()
        self.alive.set()
        self.events = []
        self.answer = 'cancel'
        self.mac = tools.MacTools([], PAIR, self.alive, threading.Event(), self.message)
        self.addCleanup(self.mac.close)

    def message(self, text):
        self.events.append(text)
        if text.startswith('CONFIRM '):
            self.mac.action('WRITE ' + text.split()[1] + ' ' + self.answer)

    def call(self, name, **args):
        return self.mac.dispatch(dict(name=name, arguments=args))

    def test_no_ambient_access_or_control(self):
        for name in ('folder_list', 'folder_read', 'folder_write', 'tab_view', 'tab_click',
                     'tab_scroll', 'shell', 'launch', 'open_url', 'TAB', 'FOLDER', 'WRITE'):
            self.assertIn('error', self.call(name))
        self.assertEqual(self.events, [])
        self.assertIn('error', self.mac.dispatch({'name': 'tab_view', 'profile': 'other', 'arguments': {}}))

    def test_screen_is_never_shared_by_default(self):
        self.assertIn('error', self.call('mac_view'))
        self.mac.action('SCREEN')
        def reply(prompt):
            if prompt.startswith('SNAPSHOT '):
                # Deliberately synthetic dummy payload, never touch the Mac screen.
                payload = base64.b64encode(b'\xff\xd8\xffdummy').decode()
                self.mac.action('FRAME ' + prompt.split()[1] + ' ' + payload)
        self.mac.emit = reply
        self.assertEqual(self.call('mac_view')['content'][0]['mimeType'], 'image/jpeg')
        self.mac.action('SCREEN-OFF')
        self.assertIn('error', self.call('mac_view'))

    def test_no_screen_after_denial_or_ssh_loss(self):
        for action in ('cancel', 'revoke', 'offline'):
            self.alive.set()
            self.mac.action('SCREEN')
            def deny(prompt):
                if prompt.startswith('SNAPSHOT '):
                    if action == 'cancel':
                        self.mac.action('FRAME ' + prompt.split()[1] + ' cancel')
                    elif action == 'revoke':
                        self.mac.action('REVOKE')
                    else:
                        self.alive.clear()
                        self.mac.check()
            self.mac.emit = deny
            self.assertIn('error', self.call('mac_view'))

    def test_revocation_on_outage(self):
        self.mac.action('TAB')
        self.alive.clear()
        self.mac.check()
        self.alive.set()
        with patch.object(tools, 'tab_request') as backend:
            self.assertIn('error', self.call('tab_view'))
            backend.assert_not_called()
        self.assertIn('TOOLS off', self.events)

    def test_tab_grant_and_expiry(self):
        with patch.object(tools, 'tab_request', return_value={'content': []}) as backend:
            self.mac.action('TAB')
            self.assertIn('content', self.call('tab_view'))
            backend.assert_called_once_with(PAIR, 'tab_view', {})
            self.mac.tab_until = 0.1
            self.assertIn('error', self.call('tab_view'))
            self.mac.action('TAB')
            self.mac.action('REVOKE')
            self.assertIn('error', self.call('tab_click', x=5, y=4))
            self.assertEqual(backend.call_count, 1)

    def test_socket_only_carries_profile_and_allowed_command(self):
        with tempfile.TemporaryDirectory(dir='/tmp') as tmp, socket.socket(socket.AF_UNIX) as listener:
            base = Path(tmp)
            listener.bind(str(base / 'v'))
            (base/'v').chmod(0o600)
            listener.listen()
            got = []
            def receive():
                client, _ = listener.accept()
                with client:
                    got.append(json.loads(client.recv(2000)))
                    client.sendall(b'{"content":[{"type":"text","text":"ok"}]}\n')
            with patch.object(tools, 'browser_socket_path', return_value=base / 's'):
                self.mac.action('TAB')
                for args in ({'x':False,'y':0}, {'x':-1,'y':1}, {'x':0,'y':1,'js':'x'}):
                    self.assertIn('error', self.call('tab_click', **args))
                worker = threading.Thread(target=receive, daemon=True)
                worker.start()
                self.assertIn('content', self.call('tab_scroll', dy=120))
                worker.join(timeout=2)
                self.assertEqual(got, [{**PAIR, 'name':'tab_scroll', 'arguments':{'dy':120}}])

    @unittest.skipUnless(sys.platform == 'darwin', 'macOS local storage')
    def test_folder_scoped_read_write_and_cancel(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as tmp:
            root = Path(tmp)
            file = root/'demo.txt'
            file.write_text('original')
            grant = base64.b64encode(tmp.encode()).decode()
            self.mac.action('FOLDER ro ' + grant)
            self.assertIn('content', self.call('folder_list'))
            self.assertIn('original', str(self.call('folder_read', path='demo.txt')))
            self.assertIn('error', self.call('folder_read', path='../demo.txt'))
            self.assertIn('error', self.call('folder_write', path='demo.txt', text='changed'))
            self.mac.action('FOLDER rw ' + grant)
            self.assertIn('error', self.call('folder_write', path='demo.txt', text='changed'))
            self.assertEqual(file.read_text(), 'original')
            self.answer = 'yes'
            self.assertIn('content', self.call('folder_write', path='demo.txt', text='changed'))
            self.assertEqual(file.read_text(), 'changed')
            self.assertNotIn('changed', str(self.events))
            self.mac.action('REVOKE')
            self.assertIn('error', self.call('folder_read', path='demo.txt'))


if __name__ == '__main__':
    unittest.main()
