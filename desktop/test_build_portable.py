"""Offline portable builder tests. No vendor package or real Podman process required."""
import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, patch

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_portable as builder


def archive(names):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w') as tar:
        for name in names:
            record = tarfile.TarInfo(name)
            record.size = 2
            tar.addfile(record, io.BytesIO(b'ok'))
    return raw.getvalue()


class BuildPortable(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.data = self.root / 'data with spaces'
        self.package = self.root / 'local vendor file.deb'
        self.machine = Mock(return_value=['podman', '--connection', 'fixture'])
        self.calls = []

    def test_real_pins_match_native_recipe(self):
        recipe = (builder.HERE / 'Containerfile.package').read_text()
        self.assertEqual(recipe.count(builder.PINS['arm64']), 1)
        self.assertEqual(set(builder.PINS), {'arm64', 'amd64'})
        self.assertEqual(len(set(builder.PINS.values())), 2)
        for sha in builder.PINS.values():
            self.assertRegex(sha, '^[a-f0-9]{64}$')

    def test_unverified_file_rejected_before_podman(self):
        self.package.write_bytes(b'not the correct package')
        with self.assertRaises(ValueError):
            builder.build(self.package, self.data, self.machine)
        self.machine.assert_not_called()
        self.assertEqual(list(self.data.iterdir()), [])

    def test_platform_and_offline_staging(self):
        for arch in ('arm64', 'amd64'):
            with self.subTest(arch=arch):
                self.calls.clear()
                self.package.write_bytes(arch.encode())
                def stage_fixture(src, dest):
                    dest.write_bytes(src.read_bytes())
                    return arch

                with patch.object(builder, 'verified_copy', side_effect=stage_fixture) as verify, \
                        patch.object(builder.sp, 'check_output', side_effect=self.answer), \
                        patch.object(builder.sp, 'run', side_effect=self.check_stage), \
                        patch('builtins.print'):
                    self.arch = arch
                    builder.build(self.package, self.data, self.machine)
                    verify.assert_called_once()
                self.assertEqual(self.calls, ['base', 'package', 'session'])
                self.assertEqual((self.data / 'image-id').read_bytes(), b'a' * 64 + b'\n')
                viewer = self.data / 'viewer'
                for name in ('index.html', 'viewer.js', 'core/rfb.js', 'vendor/pako/main.js', 'COPYRIGHT'):
                    self.assertTrue((viewer / name).is_file())
                self.assertEqual(sorted(p.name for p in self.data.iterdir()), ['image-id', 'viewer'])

    def check_stage(self, args, check):
        self.assertTrue(check)
        self.assertEqual(args[:4], self.machine.return_value + ['build'])
        folder = Path(args[-1])
        self.calls.append(folder.name)
        if folder.name == 'base':
            self.assertEqual([p.name for p in folder.iterdir()], ['Containerfile'])
            self.assertEqual(args[args.index('--arch') + 1], self.arch)
            return
        self.assertIn('--network=none', args)
        self.assertIn('--pull=never', args)
        recipe = (folder / 'Containerfile').read_text()
        if folder.name == 'package':
            self.assertIn(builder.PINS[self.arch] + '  /tmp/claude.deb', recipe)
            self.assertIn('sha256sum -c -', recipe)
            self.assertEqual({p.name for p in folder.iterdir()},
                             {'Containerfile', 'managed-settings.json', 'chromium.json', 'claude.deb'})
            self.assertEqual((folder / 'claude.deb').read_bytes(), self.arch.encode())
        else:
            self.assertEqual(folder.name, 'session')
            self.assertIn('COPY --chmod=0755 browser /opt/browser', recipe)
            for name in ('bridge.py', 'check.py', 'desktop.sh', 'browser', 'mac_places.py'):
                self.assertNotIn(b'\r\n', (folder / name).read_bytes())
            self.assertFalse((folder / 'claude.deb').exists())

    def answer(self, args):
        prefix = self.machine.return_value
        self.assertEqual(args[:len(prefix)], prefix)
        op = args[len(prefix)]
        if op == 'info':
            return (self.arch + ' true\n').encode()
        if op == 'image':
            self.assertEqual(args[-1], builder.DESKTOP)
            return b'a' * 64 + b'\n'
        self.assertEqual(op, 'run')
        self.assertIn('--network=none', args)
        self.assertIn('--pull=never', args)
        self.assertIn(builder.BASE, args)
        if 'tar' in args:
            return archive(['core/rfb.js', 'vendor/pako/main.js'])
        self.assertIn('cat', args)
        return b'noVNC license'

    def test_mock_hash_copied_verbatim(self):
        payload = b'\r\n\x00\xff'
        self.package.write_bytes(payload)
        dest = self.root / 'copy'
        with patch.dict(builder.PINS, amd64=hashlib.sha256(payload).hexdigest()):
            self.assertEqual(builder.verified_copy(self.package, dest), 'amd64')
        self.assertEqual(dest.read_bytes(), payload)

    def test_wrong_machine_keeps_old_runtime(self):
        self.data.mkdir()
        old = self.data / 'image-id'
        old.write_bytes(b'old')
        with patch.object(builder, 'verified_copy', return_value='arm64'), \
                patch.object(builder.sp, 'check_output', side_effect=[b'amd64 true', b'arm64 false']), \
                patch.object(builder.sp, 'run') as run:
            for _ in range(2):
                with self.assertRaises(ValueError):
                    builder.build(self.package, self.data, self.machine)
            run.assert_not_called()
        self.assertEqual(old.read_bytes(), b'old')

    def test_no_archive_path_escape(self):
        for name in ['core/../../unsafe.js', 'core/..\\outside.js', 'C:/bad.js', 'outside.js']:
            with self.assertRaises(ValueError):
                builder.unpack_viewer(archive([name]), self.data)

    def test_failed_id_commit_restores_viewer(self):
        self.data.mkdir()
        viewer = self.data / 'viewer'
        viewer.mkdir()
        (viewer / 'index.html').write_bytes(b'old')
        stage = self.data / 'stage'
        (stage / 'viewer').mkdir(parents=True)
        with self.assertRaises(OSError):
            builder.publish(stage, self.data)
        self.assertEqual((viewer / 'index.html').read_bytes(), b'old')


if __name__ == '__main__':
    unittest.main()
