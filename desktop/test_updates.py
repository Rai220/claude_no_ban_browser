"""First start, offline dependency staging, and failure recovery without a real profile."""
from datetime import datetime, timezone
import json
import lzma
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import deps
import download
import updates


class Releases(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = Path(tmp.name)
        self.legacy = self.data / 'legacy'
        self.pointer = self.data / 'releases/active.json'
        self.cancel = threading.Event()
        self.offer, self.smoke, self.say = Mock(return_value=True), Mock(), Mock()
        self.patch(updates.runtime, 'machine').return_value = ['podman']
        self.patch(deps, 'architecture').return_value = 'arm64'
        self.command = self.patch(updates.sp, 'run')
        self.command.return_value.returncode = 0
        self.latest = self.patch(download, 'latest_desktop')
        self.latest.return_value = download.Release('20.4000.2', 'a'*64, 'arm64', 'test', 42,
                                                     datetime(2030, 1, 1, tzinfo=timezone.utc))
        self.fetch = self.patch(download, 'fetch_desktop')
        self.build = self.patch(updates.build_portable, 'build')
        self.build.side_effect = lambda package, root, *a, **kw: self.runtime(root)

    def patch(self, obj, field):
        p = patch.object(obj, field)
        self.addCleanup(p.stop)
        return p.start()

    def runtime(self, root):
        (root / 'viewer/core').mkdir(parents=True)
        (root / 'viewer/core/rfb.js').touch()
        (root / 'image-id').write_text('b'*64, 'ascii')

    def prepare(self, mode='launch', progress=None):
        return updates.prepare({'profile': 'demo'}, self.data, self.legacy, self.offer,
                               self.smoke, self.cancel, self.say, mode=mode, progress=progress)

    def test_progress_reaches_download_and_build(self):
        callback = Mock()
        self.prepare('update', progress=callback)
        for action in (self.latest, self.fetch, self.build):
            self.assertIs(action.call_args.kwargs['progress'], callback)

    def test_first_declined_no_build_no_launch(self):
        self.offer.return_value = False
        self.assertIsNone(self.prepare())
        self.offer.assert_called_once_with('demo', self.latest.return_value, '')
        self.fetch.assert_not_called()
        self.assertFalse(self.pointer.exists())

    def test_first_install_smoke_before_commit_and_no_reinstall(self):
        def test(root):
            self.assertTrue((root / 'image-id').exists())
            self.assertFalse(self.pointer.exists())
        self.smoke.side_effect = test
        root = self.prepare()
        self.assertEqual(self.prepare(), root)
        self.smoke.assert_called_once()
        self.fetch.assert_called_once()
        self.offer.assert_called_once()
        self.assertEqual(self.latest.call_args.kwargs['minimum'], '20.4000.2')
        self.assertEqual(json.loads(self.pointer.read_text())[0]['id'], root.name)

    def test_declined_upgrade_uses_installed(self):
        self.runtime(self.legacy)
        self.offer.return_value = False
        self.assertEqual(self.prepare(), self.legacy)
        self.fetch.assert_not_called()

    def test_failed_install_does_not_publish(self):
        self.smoke.side_effect = RuntimeError('no SSH')
        with self.assertRaisesRegex(RuntimeError, 'no SSH'):
            self.prepare()
        self.assertFalse(self.pointer.exists())

    def test_broken_candidate_preserves_existing_viewer_and_image(self):
        root = self.prepare('update')
        pointer = self.pointer.read_bytes()
        from dataclasses import replace
        self.latest.return_value = replace(self.latest.return_value, version='20.4001.0')
        for phase in (self.smoke, self.build, self.fetch, self.latest):
            phase.side_effect = RuntimeError('failed')
            self.assertEqual(self.prepare(), root)
            self.assertEqual(self.pointer.read_bytes(), pointer)
            self.assertTrue((root / 'viewer/core/rfb.js').is_file())
            self.assertTrue(self.say.call_args.args[0].startswith('NOTICE '))
        with self.assertRaises(RuntimeError):
            self.prepare('update')

    def test_query_and_network_test_do_not_change_installation(self):
        self.runtime(self.legacy)
        self.assertIsNone(self.prepare('check'))
        self.assertEqual(self.prepare('test'), self.legacy)
        self.latest.assert_called_once()
        self.offer.assert_not_called()
        self.fetch.assert_not_called()

    def test_deleted_image_is_missing(self):
        self.runtime(self.legacy)
        self.command.return_value.returncode = 1
        self.offer.return_value = False
        self.assertIsNone(self.prepare())
        self.assertEqual(self.offer.call_args.args[-1], '')

    def test_cancel_during_smoke(self):
        self.smoke.side_effect = lambda root: self.cancel.set()
        self.assertIsNone(self.prepare())
        self.assertFalse(self.pointer.exists())

    def test_bad_pointer(self):
        self.pointer.parent.mkdir()
        self.pointer.write_text('[{"id":"../bad", "version":"20.0.0"}]')
        with self.assertRaises(RuntimeError):
            self.prepare()
        self.latest.assert_not_called()


class OfflineBase(unittest.TestCase):
    def test_apt_plan_rules_and_checksums(self):
        item = 'pool/updates/main/o/openssl/libssl_3.5+deb13~1_arm64.deb'
        path = 'debian-security/' + item
        encoded = path.replace('+', '%2b').replace('~', '%7e')
        self.assertEqual(deps.package_paths("'file:/repo/" + encoded + "' x 5 MD5Sum:00"), {path})
        for uri in ('https://deb.debian.org/' + path, 'file:/repo/debian/pool/main/../bad.deb'):
            with self.assertRaises(ValueError):
                deps.package_paths("'" + uri + "'")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / 'debian-security/dists/trixie-security/main/binary-arm64'
            folder.mkdir(parents=True)
            content = 'Installed-Size: 500\nFilename: ' + item + '\nSize: 5\nSHA256: ' + 'b'*64 + '\n\n'
            (folder / 'Packages.xz').write_bytes(lzma.compress(content.encode()))
            sizes = {}
            self.assertEqual(deps.hashes(root, {path}, sizes=sizes), {path: 'b'*64})
            self.assertEqual(sizes, {path: 5})
            with self.assertRaises(RuntimeError):
                deps.hashes(root, {path + '.bad'})

    def test_batch_counts_parallel_files_and_discards_partial_retry(self):
        tunnel = Mock()
        tunnel.quit.is_set.return_value = False
        tunnel.online.is_set.return_value = True
        first_attempt = threading.Event()
        other_done = threading.Event()
        checks = {'a.deb': 'a'*64, 'b.deb': 'b'*64}
        sizes = {'a.deb': 9, 'b.deb': 5}

        def fetch(_tunnel, url, local, *, sha256, size, label, progress):
            self.assertEqual((size, sha256), (sizes[label], checks[label]))
            progress(label, 0, size)
            if label == 'b.deb':
                self.assertTrue(first_attempt.wait(5))
                progress(label, 5, size)
                other_done.set()
            elif not first_attempt.is_set():
                progress(label, 4, size)
                first_attempt.set()
                self.assertTrue(other_done.wait(5))
                raise RuntimeError('interrupted')
            else:
                progress(label, 9, size)
            local.touch()

        reports = []
        with tempfile.TemporaryDirectory() as tmp, patch.object(download, 'download_file', side_effect=fetch):
            deps._fetch_packages(tunnel, Path(tmp), checks, sizes, lambda *r: reports.append(r))
        self.assertEqual(reports[0], ('Пакеты Debian', 0, 14))
        self.assertEqual(reports[-1], ('Пакеты Debian', 14, 14))
        self.assertTrue(all(0 <= count <= total == 14 for _, count, total in reports))
        self.assertEqual([count for _, count, _ in reports], [0, 4, 9, 5, 14])

    def test_batch_unknown_size_reports_only_bytes(self):
        def fetch(*args, label, progress, **kwargs):
            progress(label, 3, 3)
        reports = []
        with patch.object(deps, '_fetch', side_effect=fetch):
            deps._fetch_packages(Mock(), Path('test'), {'a': 'A', 'b': 'B'}, {'a': 3, 'b': None},
                                 lambda *r: reports.append(r))
        self.assertEqual(reports[-1], ('Пакеты Debian', 6, None))
        self.assertTrue(all(total is None for _, _, total in reports))

    def test_ssh_base_reports_rootfs_each_index_and_final_build(self):
        item = 'pool/main/a/abc/abc_1_arm64.deb'
        apt = ("'file:/repo/debian/" + item + "' abc.deb 5 MD5Sum:00").encode()
        reports = []
        tunnel = Mock()
        tunnel.quit.is_set.return_value = False

        def fetch(lease, url, path, *, label, progress, **kwargs):
            self.assertIs(lease, tunnel)
            data = b'test'
            if path.name == 'Packages.xz':
                data = lzma.compress(f'Filename: {item}\nSize: 5\nSHA256: {"a"*64}\n\n'.encode())
            elif url.endswith('.deb'):
                data = b'abcde'
            path.write_bytes(data)
            progress(label, len(data), len(data))

        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(deps.transport, 'Tunnel', return_value=tunnel), \
                patch.object(deps.sp, 'run', return_value=Mock(returncode=1)), \
                patch.object(deps.sp, 'check_output', return_value=apt), \
                patch.object(download, 'download_file', side_effect=fetch):
            root = Path(tmp) / 'base'
            root.mkdir()
            (root / 'Containerfile').write_text('RUN apt-get install -y --no-install-recommends abc && true')
            deps.build_base(['podman'], {'profile': 'test'}, 'localhost/base:1', root, 'arm64',
                            progress=lambda *r: reports.append(r))
        tunnel.start.assert_called_once()
        tunnel.stop.assert_called_once()
        self.assertEqual(reports[0], ('Базовая система Debian', 4, 4))
        self.assertEqual(sum(label.startswith('Индекс Debian') for label, _, _ in reports), len(deps.SUITES))
        self.assertEqual(reports[-2:], [('Пакеты Debian', 5, 5), ('Сборка образа…', 0, None)])

    def test_no_registry_or_direct_apt(self):
        self.assertTrue(deps.PLAN.startswith('FROM scratch'))
        with patch.object(deps.sp, 'run') as command:
            deps.runtime.build_image(['podman'], 'localhost/test:1', Path('test'))
            argv = command.call_args.args[0]
            self.assertIn('--network=none', argv)
            self.assertIn('--pull=never', argv)

    def test_offline_does_not_retry_directly(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(download, 'download_file') as fetch:
            tunnel = Mock()
            tunnel.online.is_set.return_value = False
            tunnel.quit.is_set.return_value = False
            fetch.side_effect = RuntimeError('offline')
            with self.assertRaisesRegex(RuntimeError, 'offline'):
                deps._fetch(tunnel, 'https://deb.debian.org/test', Path(tmp)/'temp')
            fetch.assert_called_once()


if __name__ == '__main__':
    unittest.main()
