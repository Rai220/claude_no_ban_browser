"""Offline portable builder tests. No vendor package or real Podman process required."""
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_portable as builder
from download import Release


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
        self.pair = {'profile': 'us'}
        self.cancel = threading.Event()

    def release(self, arch):
        payload = arch.encode()
        return Release('20.4012.3', hashlib.sha256(payload).hexdigest(), arch, 'unused',
                       len(payload), datetime(2030, 1, 1, tzinfo=timezone.utc))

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
                def stage_fixture(src, dest, release):
                    self.assertIsNone(release)
                    dest.write_bytes(src.read_bytes())
                    return arch

                with patch.object(builder, 'verified_copy', side_effect=stage_fixture) as verify:
                    self.check_build(arch)
                    verify.assert_called_once()

    def test_update_uses_verified_digest_and_new_tags(self):
        for arch in ('arm64', 'amd64'):
            with self.subTest(arch=arch):
                self.check_build(arch, self.release(arch))

    def test_invalid_update_rejected_before_podman(self):
        release = self.release('arm64')
        self.package.write_bytes(b'arm64')
        for fields in ({'arch': 'other'}, {'version': '19.9.9'},
                       {'version': '20.4012.3\nRUN touch /bad'}, {'sha256': 'a' * 64}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                builder.build(self.package, self.data, self.machine, self.pair, replace(release, **fields))
        self.machine.assert_not_called()
        self.assertEqual(list(self.data.iterdir()), [])

    def check_build(self, arch, release=None):
        self.calls.clear()
        self.progress = Mock()
        self.arch = arch
        self.version = release.version if release else builder.VERSION
        self.digest = release.sha256 if release else builder.PINS[arch]
        self.package.write_bytes(arch.encode())
        with patch.object(builder.sp, 'check_output', side_effect=self.answer), \
                patch.object(builder.sp, 'run', side_effect=self.check_stage), \
                patch.object(builder.deps, 'build_base', side_effect=self.check_base), \
                patch.object(sys, 'stdout', new_callable=io.StringIO) as stdout, \
                patch.object(sys, 'stderr', new_callable=io.StringIO) as stderr:
            builder.build(self.package, self.data, self.machine, self.pair, release,
                          cancel=self.cancel, progress=self.progress)
            self.progress.assert_called_once_with('Сборка образа…', 0, None)
            self.assertEqual(stdout.getvalue(), '')
            self.assertIn(self.version, stderr.getvalue())
        self.assertEqual(self.calls, ['base', 'package', 'session'])
        self.assertEqual((self.data / 'image-id').read_bytes(), b'a' * 64 + b'\n')
        viewer = self.data / 'viewer'
        for name in ('index.html', 'viewer.js', 'core/rfb.js', 'vendor/pako/main.js', 'COPYRIGHT'):
            self.assertTrue((viewer / name).is_file())
        self.assertEqual(sorted(p.name for p in self.data.iterdir()), ['image-id', 'viewer'])

    def check_base(self, podman, profile, tag, folder, arch, *, cancel, progress):
        self.calls.append(folder.name)
        self.assertEqual(podman, self.machine.return_value)
        self.assertIs(profile, self.pair)
        self.assertEqual(tag, builder.BASE)
        self.assertEqual(arch, self.arch)
        self.assertIs(cancel, self.cancel)
        self.assertIs(progress, self.progress)
        self.assertEqual([p.name for p in folder.iterdir()], ['Containerfile'])

    def check_stage(self, args, check, stdout, stderr, cwd, stdin):
        self.assertEqual(stderr, builder.sp.PIPE)
        self.assertTrue(check)
        self.assertEqual(stdout, builder.sp.PIPE)
        self.assertEqual(stdin, builder.sp.DEVNULL)
        self.assertEqual(args[-3:], ['-f', 'Containerfile', '.'])
        self.assertIn('--http-proxy=false', args)
        self.assertEqual(args[:4], self.machine.return_value + ['build'])
        folder = Path(cwd)
        self.calls.append(folder.name)
        self.assertIn('--network=none', args)
        self.assertIn('--pull=never', args)
        tag = args[args.index('-t') + 1]
        recipe = (folder / 'Containerfile').read_text()
        if folder.name == 'package':
            self.assertEqual(tag, 'localhost/claude-us-package:' + self.version)
            self.assertIn(self.digest + '  /tmp/claude.deb', recipe)
            self.assertIn('sha256sum -c -', recipe)
            self.assertEqual({p.name for p in folder.iterdir()},
                             {'Containerfile', 'managed-settings.json', 'chromium.json', 'claude.deb'})
            self.assertEqual((folder / 'claude.deb').read_bytes(), self.arch.encode())
        else:
            self.assertEqual(folder.name, 'session')
            self.assertEqual(tag, 'localhost/claude-us-desktop:' + self.version)
            self.assertEqual(recipe.splitlines()[0], 'FROM localhost/claude-us-package:' + self.version)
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
            self.assertEqual(args[-1], 'localhost/claude-us-desktop:' + self.version)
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

    def test_cancel_after_dependencies_keeps_old_runtime(self):
        self.data.mkdir()
        old = self.data / 'image-id'
        old.write_bytes(b'old')
        self.package.write_bytes(b'arm64')
        with patch.object(builder.sp, 'check_output', return_value=b'arm64 true'), \
                patch.object(builder.deps, 'build_base', side_effect=lambda *a, **kw: kw['cancel'].set()), \
                patch.object(builder.sp, 'run') as run, self.assertRaisesRegex(RuntimeError, 'отменена'):
            builder.build(self.package, self.data, self.machine, self.pair, self.release('arm64'),
                          cancel=self.cancel)
        run.assert_not_called()
        self.assertEqual(list(self.data.iterdir()), [old])
        self.assertEqual(old.read_bytes(), b'old')

    def test_dependency_failure_has_no_network_fallback(self):
        self.package.write_bytes(b'amd64')
        with patch.object(builder.sp, 'check_output', return_value=b'amd64 true'), \
                patch.object(builder.deps, 'build_base', side_effect=RuntimeError('offline')), \
                patch.object(builder.sp, 'run') as run, self.assertRaisesRegex(RuntimeError, 'offline'):
            builder.build(self.package, self.data, self.machine, self.pair, self.release('amd64'))
        run.assert_not_called()
        self.assertEqual(list(self.data.iterdir()), [])

    def manual(self, profiles, options, error=None):
        argv = ['build_portable.py', str(self.package), *options]
        with patch.object(sys, 'argv', argv), patch.object(builder.os, 'umask'), \
                patch.object(builder.runtime, 'console_utf8'), \
                patch.object(builder.runtime, 'data_dir', return_value=self.root), \
                patch.object(builder.transport, 'profiles', return_value=profiles), \
                patch.object(sys, 'stderr', new_callable=io.StringIO) as stderr, \
                patch.object(builder, 'build') as build:
            if error is None:
                builder.main()
            else:
                with self.assertRaises(SystemExit) as exc:
                    builder.main()
                self.assertEqual(exc.exception.code, 1)
                self.assertIn(error, stderr.getvalue())
                build.assert_not_called()
            return build

    def test_manual_profile_and_output(self):
        single = self.manual([self.pair], [])
        single.assert_called_once_with(self.package, self.root, builder.runtime.machine, pair=self.pair)
        uae = {'profile': 'uae'}
        selected = self.manual([self.pair, uae], ['--profile', 'uae', '--out', str(self.data)])
        selected.assert_called_once_with(self.package, self.data, builder.runtime.machine, pair=uae)

    def test_manual_requires_unambiguous_profile(self):
        self.manual([], [], builder.transport.SERVER_HINT)
        self.manual([self.pair, {'profile': 'uae'}], [], '--profile')
        self.manual([self.pair], ['--profile', 'uae'], 'SSH-профиль')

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
