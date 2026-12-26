"""Only operate on files in a fresh temporary directory next to this test."""
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

import mac_folder as m


@unittest.skipUnless(sys.platform == 'darwin', 'macOS folder service')
class FolderTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent)
        self.addCleanup(tmp.cleanup)
        self.parent = Path(tmp.name)
        self.root = self.parent / 'selected'
        self.root.mkdir()
        self.dir = self.root / 'subdir'
        self.dir.mkdir()
        self.file = self.dir / 'notes.txt'
        self.file.write_text('пример', encoding='utf-8')
        self.outside = self.parent / 'outside.txt'
        self.outside.write_text('unrelated', encoding='utf-8')
        self.ro = m.Folder(self.root)
        self.rw = m.Folder(self.root, writable=True)
        self.addCleanup(self.ro.close)
        self.addCleanup(self.rw.close)

    def denied(self, func, *args):
        with self.assertRaises(ValueError) as failure:
            func(*args)
        self.assertNotIn(str(self.parent), str(failure.exception))
        self.assertNotIn(self.parent.name, str(failure.exception))

    def test_read_scope_and_revoke(self):
        self.assertEqual(self.ro.call('folder_read', {'path': 'subdir/notes.txt'}), {'text': 'пример'})
        for _ in range(2):
            self.assertEqual([x['name'] for x in self.ro.call('folder_list', {})['entries']], ['subdir'])
        self.assertFalse(self.ro.call('folder_list', {'path': '.'})['writable'])
        self.denied(self.ro.call, 'folder_write', {'path': 'subdir/notes.txt', 'text': 'changed'})
        self.assertEqual(self.file.read_text(), 'пример')
        self.ro.close()
        self.ro.close()
        self.denied(self.ro.call, 'folder_list', {})
        self.denied(self.ro.call, 'folder_read', {'path': 'subdir/notes.txt'})

    def test_write_and_overwrite(self):
        for path in ('subdir/notes.txt', 'новый.md'):
            out = self.rw.call('folder_write', {'path': path, 'text': 'редакция\n'})
            self.assertEqual(out, {'bytes': len('редакция\n'.encode())})
            self.assertEqual((self.root / path).read_text(), 'редакция\n')
            self.assertEqual((self.root / path).stat().st_mode & 0o777, 0o600)
        self.denied(self.rw.call, 'folder_delete', {'path': 'новый.md'})

    def test_invalid_input(self):
        for path in ['../outside.txt', 'subdir/../../outside.txt', 'subdir//notes.txt',
                     str(self.outside), './notes.txt', '', 'bad\x00.txt', 'a\\b.txt', None, 3]:
            self.denied(self.rw.call, 'folder_read', {'path': path})
            self.denied(self.rw.call, 'folder_write', {'path': path, 'text': 'x'})
        self.denied(self.rw.call, 'folder_list', {'path': '.', 'recursive': True})
        self.denied(self.rw.call, 'folder_read', {})
        self.denied(self.rw.call, 'folder_write', {'path': 'x.txt', 'text': None})
        self.assertEqual(self.outside.read_text(), 'unrelated')

    def test_hidden_sensitive_and_executable_paths(self):
        for name in ['.env', '.weird.txt', 'token.txt', 'private_key.md', 'CLAUDE.md',
                     'AGENTS.md', 'credentials.json', 'a.pem', 'a.command', 'kn.APP']:
            (self.root / name).write_text('private')
            self.denied(self.rw.call, 'folder_read', {'path': name})
            self.denied(self.rw.call, 'folder_write', {'path': name, 'text': 'x'})
        self.assertEqual([x['name'] for x in self.ro.call('folder_list', {})['entries']], ['subdir'])
        for name in ['run.py', 'run.sh', 'path.plist', 'settings.json', 'one.app/document.txt']:
            self.denied(self.rw.call, 'folder_write', {'path': name, 'text': 'x'})
        self.file.chmod(0o755)
        self.denied(self.rw.call, 'folder_read', {'path': 'subdir/notes.txt'})
        self.denied(self.rw.call, 'folder_write', {'path': 'subdir/notes.txt', 'text': 'x'})
        self.file.chmod(0o444)
        self.denied(self.rw.call, 'folder_write', {'path': 'subdir/notes.txt', 'text': 'x'})

    def test_links_special_files(self):
        (self.root / 'link.txt').symlink_to(self.outside)
        (self.root / 'up').symlink_to(self.parent)
        os.link(self.outside, self.root / 'linked.txt')
        os.mkfifo(self.root / 'pipe.txt')
        with socket.socket(socket.AF_UNIX) as sock:
            if len(bytes(self.root / 'sock.txt')) <= 103:
                sock.bind(str(self.root / 'sock.txt'))
            for path in ['link.txt', 'linked.txt', 'pipe.txt', 'sock.txt', 'up/outside.txt']:
                self.denied(self.rw.call, 'folder_read', {'path': path})
                self.denied(self.rw.call, 'folder_write', {'path': path, 'text': 'overwrite'})
            self.denied(self.rw.call, 'folder_list', {'path': 'up'})
            self.assertEqual(self.outside.read_text(), 'unrelated')
            self.assertEqual([x['name'] for x in self.ro.call('folder_list', {})['entries']], ['subdir'])

    def test_locked_to_selected_inode(self):
        self.root.rename(self.parent / 'moved')
        self.root.mkdir()
        self.rw.call('folder_write', {'path': 'result.md', 'text': 'ok'})
        self.assertTrue((self.parent / 'moved/result.md').is_file())
        self.assertFalse((self.root / 'result.md').exists())

    def test_bounded_utf8_and_listing(self):
        for raw in [b'\xff', b'a\x00b', b'c' * (m.LIMIT + 1)]:
            self.file.write_bytes(raw)
            self.denied(self.rw.call, 'folder_read', {'path': 'subdir/notes.txt'})
            self.denied(self.rw.call, 'folder_write', {'path': 'subdir/notes.txt', 'text': 'ok'})
        for text in ['x' * (m.LIMIT + 1), 'ж' * m.LIMIT, '\x00', '#!/bin/sh\n']:
            self.denied(self.rw.call, 'folder_write', {'path': 'output.txt', 'text': text})
        for i in range(5):
            (self.root / f'f{i}.txt').touch()
        with patch.object(m, 'MAX_ITEMS', 2):
            listing = self.ro.call('folder_list', {})
            self.assertTrue(listing['truncated'])
            self.assertEqual(len(listing['entries']), 2)
            self.assertNotIn(self.parent.name, json.dumps(listing))

    def test_root_and_mount_restrictions(self):
        (self.parent / 'alias').symlink_to(self.root)
        for path in ('/', Path.home(), 'relative', self.parent / 'alias', self.parent / 'alias/subdir',
                     self.parent / 'Library', self.parent / '.ssh', self.parent / 'App.app'):
            self.denied(m.Folder, path)
        with patch.object(m, '_excluded_mounts', return_value={m._fold(str(self.parent))}):
            self.denied(m.Folder, self.root)
        with patch.object(m, '_excluded_mounts', return_value={m._fold(str(self.dir))}):
            self.denied(self.rw.call, 'folder_read', {'path': 'subdir/notes.txt'})
            self.assertEqual(self.rw.call('folder_list', {})['entries'], [])


if __name__ == '__main__':
    unittest.main()
