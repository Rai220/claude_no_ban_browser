"""Offline MCP interoperability checks using only a temporary guest fixture."""
import json
from pathlib import Path
import select
import socket
import stat
import subprocess
import sys
import tempfile
import unittest

from guest import tools_server as ts


class GuestConfig(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.cfg = self.home / '.config/Claude/claude_desktop_config.json'

    def test_create_and_merge(self):
        ts.configure(self.home)
        self.assertEqual(json.loads(self.cfg.read_text()), {'mcpServers': {ts.SERVER: ts.COMMAND}})
        self.assertEqual(stat.S_IMODE(self.cfg.stat().st_mode), 0o600)
        old = {'preferences': {'hello': 'мир'}, 'mcpServers': {'other': {'command': 'other'}}}
        self.cfg.write_text(json.dumps(old))
        ts.configure(self.home)
        old['mcpServers'][ts.SERVER] = ts.COMMAND
        self.assertEqual(json.loads(self.cfg.read_text()), old)
        inode = self.cfg.stat().st_ino
        ts.configure(self.home)
        self.assertEqual(self.cfg.stat().st_ino, inode)

    def test_preserve_invalid_and_conflicting(self):
        self.cfg.parent.mkdir(parents=True)
        for content in ['[]', 'broken', '{"mcpServers":null}', '{"mcpServers":{},"mcpServers":{}}',
                        '{"mcpServers":{"claude-us-tools":{"command":"custom"}}}']:
            self.cfg.write_text(content)
            with self.assertRaises(ValueError):
                ts.configure(self.home)
            self.assertEqual(self.cfg.read_text(), content)

    def test_no_links(self):
        target = self.home / 'target'
        target.mkdir()
        (self.home / '.config').symlink_to(target)
        with self.assertRaises(OSError):
            ts.configure(self.home)
        self.assertEqual(list(target.iterdir()), [])
        (self.home / '.config').unlink()
        self.cfg.parent.mkdir(parents=True)
        original = target / 'original'
        original.write_text('{}')
        self.cfg.symlink_to(original)
        with self.assertRaises(ValueError):
            ts.configure(self.home)
        self.assertEqual(original.read_text(), '{}')
        self.assertTrue(self.cfg.is_symlink())


def line(obj):
    return json.dumps(obj, ensure_ascii=False).encode() + b'\n'


def receive(process):
    if not select.select([process.stdout], [], [], 4)[0]:
        raise AssertionError('Timed out waiting for reply')
    return process.stdout.readline()


def send(process, data):
    process.stdin.write(data)
    process.stdin.flush()


class GuestMCP(unittest.TestCase):
    def start(self, mode=''):
        runner = ("import sys;sys.path.insert(0,sys.argv.pop(1));"
                  "from guest import tools_server as t;t.SOCKET=sys.argv.pop(1);sys.exit(t.main())")
        cmd = [sys.executable, '-IB', '-c', runner, str(Path(__file__).resolve().parent), self.socket]
        if mode:
            cmd.append(mode)
        task = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.addCleanup(self.finish, task)
        return task

    def finish(self, task):
        task.stdin.close()
        try:
            task.wait(timeout=3)
        except subprocess.TimeoutExpired:
            task.kill()
            task.wait()
            self.fail('stdio EOF did not stop the guest')
        finally:
            task.stdout.close()
            errors = task.stderr.read()
            task.stderr.close()
        self.assertEqual(errors, b'')
        self.assertEqual(task.returncode, 0)

    def request(self, method, params=None, ident=7):
        msg = {'jsonrpc': '2.0', 'method': method, 'params': params or {}}
        if ident is not None:
            msg['id'] = ident
        send(self.client, line(msg))

    def reply(self):
        return json.loads(receive(self.client))

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir='/tmp')
        self.addCleanup(tmp.cleanup)
        self.socket = tmp.name + '/tools.sock'
        self.relay = self.start('relay')
        self.assertEqual(receive(self.relay), b'READY\n')
        self.assertEqual(stat.S_IMODE(Path(self.socket).stat().st_mode), 0o600)
        self.client = self.start()
        self.request('initialize', {'protocolVersion': '2025-06-18'})
        result = self.reply()['result']
        self.assertEqual(result['protocolVersion'], '2025-06-18')
        self.request('notifications/initialized', ident=None)

    def test_discovery_and_bad_input(self):
        self.request('tools/list')
        names = {t['name'] for t in self.reply()['result']['tools']}
        self.assertEqual(names, {'folder_list', 'folder_read', 'folder_write',
                                 'tab_view', 'tab_click', 'tab_scroll', 'mac_view'})
        for name, args in [('folder_read', {}), ('tab_view', {'path': '.'}),
                           ('tab_click', {'x': True, 'y': 3}), ('other', {}),
                           ('folder_write', {'path': 'a', 'text': 'x' * 1048577})]:
            self.request('tools/call', {'name': name, 'arguments': args})
            self.assertEqual(self.reply()['error']['code'], -32602)
        self.request('unknown')
        self.assertEqual(self.reply()['error']['code'], -32601)
        send(self.client, b'{broken\n')
        self.assertEqual(self.reply()['error']['code'], -32700)
        with socket.socket(socket.AF_UNIX) as direct:
            direct.settimeout(2)
            direct.connect(self.socket)
            direct.sendall(line({'name': 'other'}))
            self.assertEqual(direct.recv(1), b'')
        self.assertFalse(select.select([self.relay.stdout], [], [], .1)[0])

    def test_roundtrip(self):
        for name, args, content in [
                ('folder_list', {}, {'type': 'text', 'text': 'список'}),
                ('folder_write', {'path': 'a', 'text': 'a\nb'}, {'type': 'text', 'text': 'ok'}),
                ('tab_view', {}, {'type': 'image', 'mimeType': 'image/png', 'data': 'AA==' * 50000})]:
            self.request('tools/call', {'name': name, 'arguments': args, '_meta': {'test': 'omitted'}})
            expected = {'name': name, 'arguments': {'path': '.'} if name == 'folder_list' else args}
            self.assertEqual(json.loads(receive(self.relay)), expected)
            send(self.relay, line({'content': [content]}))
            self.assertEqual(self.reply()['result']['content'], [content])
        self.request('tools/call', {'name': 'tab_scroll', 'arguments': {'dy': -50}})
        self.assertEqual(json.loads(receive(self.relay))['arguments']['dy'], -50)
        send(self.relay, line({'error': 'not shared'}))
        self.assertTrue(self.reply()['result']['isError'])

    def test_cancel_queued_write(self):
        self.request('tools/call', {'name': 'tab_view'})
        self.assertEqual(json.loads(receive(self.relay))['name'], 'tab_view')
        self.request('tools/call', {'name': 'folder_write', 'arguments': {'path': 'a', 'text': 'b'}}, ident=8)
        self.request('notifications/cancelled', {'requestId': 8}, ident=None)
        self.request('ping', ident='ok')
        self.assertEqual(self.reply()['id'], 'ok')
        send(self.relay, line({'error': 'not shared'}))
        self.assertEqual(self.reply()['id'], 7)
        self.assertFalse(select.select([self.relay.stdout], [], [], .1)[0])

    def test_cancel_and_recover(self):
        self.request('tools/call', {'name': 'tab_view'})
        self.assertEqual(json.loads(receive(self.relay))['name'], 'tab_view')
        self.request('notifications/cancelled', {'requestId': 7}, ident=None)
        self.request('ping', ident='next')
        self.assertEqual(self.reply()['id'], 'next')
        self.request('tools/call', {'name': 'folder_list'}, ident=9)
        send(self.relay, line({'error': 'cancelled'}))
        self.assertEqual(json.loads(receive(self.relay))['name'], 'folder_list')
        send(self.relay, line({'content': [{'type': 'text', 'text': 'after'}]}))
        self.assertEqual(self.reply()['id'], 9)


if __name__ == '__main__':
    unittest.main()
