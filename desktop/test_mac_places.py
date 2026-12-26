"""Exercise guest settings using a temporary synthetic Mac home only."""
import os
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from guest import mac_places as places


class MacPlaces(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.home = root / 'guest'
        self.mac = root / 'Mac User'
        self.home.mkdir()
        self.mac.mkdir()
        self.config = self.home / '.config'
        self.book = self.config / 'gtk-3.0/bookmarks'
        self.dirs = self.config / 'user-dirs.dirs'
        self.original = self.mac / 'Documents'
        self.original.mkdir()
        self.note = self.original / 'notes.txt'
        self.note.write_text('original')

    def test_first_run_and_idempotence(self):
        for name in ('Desktop', 'Downloads', 'giga'):
            (self.mac / name).mkdir()
        guest_doc = self.home / 'Documents'
        guest_doc.mkdir()
        (guest_doc / 'existing').write_text('guest')
        places.configure(self.home, self.mac)
        self.assertEqual(os.readlink(self.home / 'Mac'), str(self.mac))
        self.assertEqual((guest_doc / 'existing').read_text(), 'guest')
        lines = self.book.read_text().splitlines()
        self.assertEqual(lines[0], self.mac.as_uri() + ' Mac')
        self.assertIn('Mac%20User', lines[0])
        self.assertEqual(len(lines), 5)
        self.assertEqual(self.book.read_bytes(), (self.config / 'gtk-4.0/bookmarks').read_bytes())
        for name, key in [('Desktop', 'DESKTOP'), ('Documents', 'DOCUMENTS'), ('Downloads', 'DOWNLOAD')]:
            self.assertIn(f'XDG_{key}_DIR="{self.mac / name}"', self.dirs.read_text())
        before = [p.stat().st_ino for p in (self.book, self.dirs)]
        places.configure(self.home, self.mac)
        self.assertEqual(before, [p.stat().st_ino for p in (self.book, self.dirs)])
        self.assertEqual(self.note.read_text(), 'original')

    def test_user_settings_preserved_and_no_unavailable_places(self):
        self.book.parent.mkdir(parents=True)
        original = b'file:///tmp/drafts Drafts\n# retained\n'
        self.book.write_bytes(original + f'{self.mac.as_uri()} Mac\n'.encode())
        self.dirs.write_text('XDG_DOCUMENTS_DIR="$HOME/Existing"\n')
        (self.home / 'Mac').write_text('untouched')
        (self.mac / 'Downloads').symlink_to(self.original)
        places.configure(self.home, self.mac)
        self.assertTrue(self.book.read_bytes().endswith(original))
        self.assertEqual(self.book.read_text().splitlines()[0], self.mac.as_uri() + ' Mac')
        self.assertEqual(self.dirs.read_text(), 'XDG_DOCUMENTS_DIR="$HOME/Existing"\n')
        self.assertEqual((self.home / 'Mac').read_text(), 'untouched')
        self.assertNotIn('Downloads', self.book.read_text())
        (self.mac / 'giga').mkdir()
        places.configure(self.home, self.mac)
        self.assertEqual(self.book.read_text().splitlines()[0], self.mac.as_uri() + ' Mac')
        self.assertEqual(self.book.read_text().count('/giga '), 1)

    def test_no_config_symlink_followed(self):
        self.config.symlink_to(self.original)
        with self.assertRaises(OSError):
            places.configure(self.home, self.mac)
        self.assertEqual(list(self.original.iterdir()), [self.note])

    def test_no_file_symlink_followed(self):
        self.book.parent.mkdir(parents=True)
        self.book.symlink_to(self.note)
        with self.assertRaises(ValueError):
            places.configure(self.home, self.mac)
        self.assertTrue(self.book.is_symlink())
        self.assertEqual(self.note.read_text(), 'original')

    def test_validate_environment(self):
        self.assertEqual(places.mac_path('/Users/demo-user'), Path('/Users/demo-user'))
        for raw in ('', '/', 'demo', '/Users', '/Users/..', '/Users/guest/Documents',
                    '/Users/$(touch file)', '/Users/guest\n', '/Users/demo"'):
            with self.assertRaises(ValueError):
                places.mac_path(raw)
        with patch.object(places.sys, 'platform', 'darwin'), patch.object(places, 'configure') as conf:
            self.assertRaises(SystemExit, places.main)
            conf.assert_not_called()

    def test_geolocation_disabled_without_touching_other_settings(self):
        for part in ('', 'Partitions/main'):
            root = self.home / '.config/Claude' / part
            root.mkdir(parents=True)
            prefs = {'profile': {'content_settings': {'exceptions': {'geolocation': {'x': 1}, 'audio': 2}}}, 'test': 'old'}
            (root / 'Preferences').write_text(json.dumps(prefs))
        places.deny_geolocation(self.home)
        for part in ('', 'Partitions/main'):
            p = json.loads((self.home / '.config/Claude' / part / 'Preferences').read_text())
            self.assertEqual(p['profile']['default_content_setting_values']['geolocation'], 2)
            self.assertEqual(p['profile']['content_settings']['exceptions'], {'audio': 2})
            self.assertEqual(p['test'], 'old')


if __name__ == '__main__':
    unittest.main()
