"""Offline fixtures only. No real Windows executable, account, tunnel or GPG keyring."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import win_release as w

PAIR = {'store_id': '1' * 32, 'profile': 'test'}
BODY = b'non-executable test fixture'
SHA = hashlib.sha256(BODY).hexdigest()
VALID = f'[GNUPG:] VALIDSIG {w.download.FINGERPRINT} 2026-01-01 1 0 4 0 1 10 00 {w.download.FINGERPRINT}\n'.encode()


class Releases(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name) / 'fixture with spaces'
        self.folder = self.home / 'windows-cli' / PAIR['store_id'] / 'releases'
        self.pin = self.folder / 'active.json'
        self.version = '2.1.10'
        self.index = 2
        self.bytes = BODY
        self.mutate = lambda doc: None
        self.urls = []
        self.mock(w.runtime, 'data_dir', return_value=self.home)
        self.lease = self.mock(w.transport, 'Tunnel')
        self.tunnel = self.lease.return_value
        self.tunnel.online.is_set.return_value = True
        self.mock(w.download, 'download_file', side_effect=self.fetch)
        self.mock(w.download, '_binary', side_effect=lambda name: name)
        self.dearmor = self.mock(w.download.subprocess, 'run')
        self.status = self.mock(w.download.subprocess, 'check_output', side_effect=self.verify)
        self.progress, self.smoke = Mock(), Mock(return_value=None)

    def mock(self, target, name, **kwargs):
        p = patch.object(target, name, **kwargs)
        self.addCleanup(p.stop)
        return p.start()

    def fetch(self, tunnel, url, path, **options):
        self.assertIs(tunnel, self.tunnel)
        self.urls.append(url)
        base = f'{w.REPO}/{self.version}'
        if url == w.REPO + '/latest':
            data = self.version.encode('ascii')
        elif url == w.PUBLIC_KEY:
            data = b'fixture key'
        elif url == base + '/manifest.json':
            doc = {'version': self.version, 'rollbackIndex': self.index,
                   'platforms': {'win32-x64': {'binary': 'claude.exe', 'checksum': SHA, 'size': len(BODY)}}}
            self.mutate(doc)
            data = json.dumps(doc).encode()
        elif url == base + '/manifest.json.sig':
            data = b'fixture signature'
        elif url == base + '/win32-x64/claude.exe':
            self.assertEqual(options['sha256'], SHA)
            self.assertEqual(options['size'], len(BODY))
            self.assertEqual(options['limit'], len(BODY))
            self.assertIs(options['progress'], self.progress)
            data = self.bytes
        else:
            self.fail('Unexpected download URL')
        path.write_bytes(data)
        return path

    def verify(self, args, **kwargs):
        self.assertEqual(args[0], 'gpgv')
        self.assertEqual(Path(args[-2]).read_bytes(), b'fixture signature')
        self.assertEqual(Path(args[-1]).parent.joinpath('key.asc').read_bytes(), b'fixture key')
        self.assertIn('--disable-dirmngr', self.dearmor.call_args.args[0])
        return VALID

    def install(self):
        return w.install(PAIR, self.progress, self.smoke)

    def test_first_install_smoke_then_pin_and_offline_revalidation(self):
        self.assertIsNone(w.path_for(PAIR))
        self.assertFalse(self.home.exists())
        def smoke(path, version):
            self.assertFalse(self.pin.exists())
            self.assertEqual(path.read_bytes(), BODY)
            self.assertEqual(version, self.version)
            self.tunnel.stop.assert_not_called()
        self.smoke.side_effect = smoke
        path = self.install()
        self.assertEqual(path, self.folder / self.version / 'claude.exe')
        self.assertEqual(self.lease.call_args.args[0], PAIR)
        self.tunnel.start.assert_called_once()
        self.tunnel.stop.assert_called_once()
        self.smoke.assert_called_once()
        self.status.reset_mock()
        self.assertEqual(w.path_for(PAIR), path)
        self.status.assert_called_once()
        self.assertEqual(len(self.urls), 5)
        self.assertIsNone(w.path_for(dict(PAIR, store_id='2'*32)))
        self.tunnel.start.assert_called_once()

    def test_bad_signature_or_wrong_pinned_primary_stops_before_exe(self):
        for status in (b'', VALID + VALID, VALID.replace(w.download.FINGERPRINT.encode(), b'0' * 40)):
            self.status.side_effect = None
            self.status.return_value = status
            with self.assertRaises(ValueError):
                self.install()
            self.assertFalse(self.pin.exists())
            self.assertFalse(any(url.endswith('.exe') for url in self.urls))
            self.smoke.assert_not_called()

    def test_only_signed_matching_windows_x64_manifest_is_accepted(self):
        for mutate in (lambda doc: doc.update(version='2.0.0'), lambda doc: doc.update(rollbackIndex=True),
                       lambda doc: doc['platforms'].clear(),
                       lambda doc: doc['platforms'][w.TARGET].update(binary='../other.exe'),
                       lambda doc: doc['platforms'][w.TARGET].update(checksum='bad'),
                       lambda doc: doc['platforms'][w.TARGET].update(size=0)):
            self.mutate = mutate
            with self.assertRaises(ValueError):
                self.install()
            self.assertFalse(any(url.endswith('.exe') for url in self.urls))
            self.smoke.assert_not_called()

    def test_reject_untrusted_latest_and_pinned_paths(self):
        self.version = '../2.1.10'
        with self.assertRaises(ValueError):
            self.install()
        self.assertEqual(self.urls, [w.REPO + '/latest'])
        self.pin.write_text('{"version":"../test"}')
        with self.assertRaises(RuntimeError):
            w.path_for(PAIR)
        with self.assertRaises(RuntimeError):
            self.install()
        self.tunnel.start.assert_called_once()

    def test_hash_and_size_checked_before_smoke_and_again_on_launch(self):
        for body in (BODY[:-1], b'!' + BODY[1:]):
            self.bytes = body
            with self.assertRaises(ValueError):
                self.install()
            self.smoke.assert_not_called()
            self.assertIsNone(w.path_for(PAIR))
        self.bytes = BODY
        path = self.install()
        path.write_bytes(b'!' + BODY[1:])
        with self.assertRaises(RuntimeError):
            w.path_for(PAIR)
        path.write_bytes(BODY)
        self.status.side_effect = None
        self.status.return_value = b''
        with self.assertRaises(RuntimeError):
            w.path_for(PAIR)

    def test_ssh_failure_no_fallback(self):
        self.tunnel.start.side_effect = RuntimeError('offline')
        with self.assertRaises(RuntimeError):
            self.install()
        self.assertFalse(self.urls)
        self.tunnel.stop.assert_called_once()
        self.tunnel.start.side_effect = None
        self.tunnel.online.is_set.return_value = False
        with self.assertRaises(RuntimeError):
            self.install()
        self.smoke.assert_not_called()
        self.assertFalse(self.pin.exists())

    def test_tunnel_loss_during_smoke_does_not_publish(self):
        def cut(path, version):
            self.tunnel.online.is_set.return_value = False
        self.smoke.side_effect = cut
        with self.assertRaisesRegex(RuntimeError, 'SSH'):
            self.install()
        self.assertIsNone(w.path_for(PAIR))

    def test_concurrent_installer_stops_before_connecting(self):
        with patch.object(w.runtime, 'claim', side_effect=BlockingIOError):
            with self.assertRaises(RuntimeError):
                self.install()
        self.lease.assert_not_called()
        self.smoke.assert_not_called()

    def test_failed_update_or_interrupted_pin_preserves_old_release(self):
        old = self.install()
        pin = self.pin.read_bytes()
        self.version = '2.2.0'
        self.smoke.return_value = False
        with self.assertRaises(RuntimeError):
            self.install()
        self.smoke.return_value = None
        with patch.object(Path, 'replace', side_effect=OSError('disk full')):
            with self.assertRaises(OSError):
                self.install()
        self.assertEqual(self.pin.read_bytes(), pin)
        self.assertFalse((self.folder / self.version).exists())
        self.assertEqual(w.path_for(PAIR), old)
        new = self.install()
        self.assertNotEqual(new, old)
        self.assertTrue(old.is_file())
        self.assertEqual(w.path_for(PAIR), new)

    def test_binary_changed_during_smoke_never_activated(self):
        self.smoke.side_effect = lambda path, version: path.write_bytes(b'!' + BODY[1:])
        with self.assertRaises(ValueError):
            self.install()
        self.assertFalse(self.pin.exists())

    def test_same_version_no_download_and_no_version_or_index_downgrade(self):
        installed = self.install()
        self.urls.clear()
        self.assertEqual(self.install(), installed)
        for self.version, self.index in [('2.1.9', 3), ('2.1.11', 1)]:
            with self.assertRaises(RuntimeError):
                self.install()
            self.assertEqual(w.path_for(PAIR), installed)
        self.assertFalse(any(url.endswith('.exe') for url in self.urls))
        self.smoke.assert_called_once()

    @unittest.skipIf(os.name == 'nt', 'creating symlinks on Windows can require administrator rights')
    def test_refuse_redirected_profile_or_executable(self):
        path = self.install()
        binary = path.rename(path.with_suffix('.old'))
        path.symlink_to(binary)
        with self.assertRaises(RuntimeError):
            w.path_for(PAIR)
        other = dict(PAIR, store_id='3' * 32)
        (self.home / 'windows-cli' / other['store_id']).symlink_to(self.folder.parent, target_is_directory=True)
        with self.assertRaises(RuntimeError):
            w.install(other, self.progress, self.smoke)


if __name__ == '__main__':
    unittest.main()
