#!/usr/bin/env python3
"""Проверки единой версии и состава релиза на временной копии проекта."""
import plistlib
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import call, patch

import release


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / 'scripts').mkdir()
        for path in (Path(release.__file__), release.CARGO, release.LOCK, release.CHANGELOG,
                     release.ROOT / 'README.md'):
            shutil.copyfile(path, self.root / path.relative_to(release.ROOT))

    def command(self, *args, success=True):
        result = subprocess.run([sys.executable, 'scripts/release.py', *args], cwd=self.root,
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode == 0, success, result.stderr)
        return result.stdout.strip()

    def test_versions(self):
        v = release.version()
        self.assertEqual(self.command('check', '--tag', f'v{v}'), v)
        self.command('check', '--tag', 'v9.0.0-invalid', success=False)
        self.command('bump', 'patch')
        guide = (self.root / 'README.md').read_text(encoding='utf-8')
        self.assertNotIn(f'minibrowser-{v}-macos-universal.zip', guide)
        self.assertNotIn(f'releases/download/v{v}/', guide)
        self.command('check', success=False)  # нет описания изменений
        (self.root / 'CHANGELOG.md').write_text('## v' + v.rsplit('.', 1)[0] + '.'
                + str(int(v.split('.')[-1])+1) + '\n\nTest\n')
        self.command('check')
        shutil.copyfile(release.LOCK, self.root / 'Cargo.lock')
        self.command('check', success=False)

    def test_major_bump_updates_download_and_checksum_links(self):
        current = release.version()
        new = str(int(current.split('.')[0]) + 1) + '.0.0'
        guide = self.root / 'README.md'

        def url(v):
            return f'{release.PROJECT}/releases/download/v{v}/minibrowser-{v}-macos-universal.zip'

        def body(v):
            return f'[Mac]({url(v)}) [SHA-256]({url(v)}.sha256) [historical]({url(current + "1")})'

        guide.write_text(body(current), encoding='utf-8')
        self.command('bump', 'major')
        self.assertEqual(guide.read_text(encoding='utf-8'), body(new))

    def test_assets(self):
        dist = self.root / 'dist'
        dist.mkdir()
        v = release.version()
        name = f'minibrowser-{v}-macos-universal.zip'
        self.assertEqual(release.filenames(v), {'macos': name})
        archive, digest = dist / name, dist / (name + '.sha256')
        with zipfile.ZipFile(archive, 'w') as z:
            for folder, exe in release.BUNDLES:
                base = Path(release.APP) / folder / 'Contents'
                z.writestr((base / 'Info.plist').as_posix(), b'fixture')
                z.writestr((base / 'MacOS' / exe).as_posix(), b'fixture')
        digest.write_text(release.checksum(archive))
        self.command('verify', 'dist')
        extra = dist / 'unexpected'
        extra.touch()
        self.command('verify', 'dist', success=False)
        extra.unlink()
        digest.write_text('incorrect')
        self.command('verify', 'dist', success=False)
        with zipfile.ZipFile(archive, 'w') as z:
            z.writestr('minibrowser.app/Contents/Info.plist', b'fixture')
            z.writestr('minibrowser.app/Contents/MacOS/minibrowser', b'fixture')
        digest.write_text(release.checksum(archive))
        self.command('verify', 'dist', success=False)  # missing Desktop helper
        archive.unlink()
        self.command('verify', 'dist', success=False)

    def test_both_executables_require_universal_code_and_signatures(self):
        app = self.root / 'minibrowser.app'
        version = release.version()
        expected = []
        for bundle, exe in [(app, 'minibrowser'), (app / 'Contents/Helpers/Claude Desktop.app', 'ClaudeUS')]:
            binary = bundle / 'Contents/MacOS' / exe
            binary.parent.mkdir(parents=True)
            binary.touch()
            info = {'CFBundleExecutable': exe, 'CFBundleShortVersionString': version,
                    'CFBundleVersion': version}
            icon = 'ClaudeUS.icns' if exe == 'ClaudeUS' else 'BrowserIcon.icns'
            info['CFBundleIconFile'] = icon
            assets = bundle / 'Contents/Resources'
            assets.mkdir()
            (assets / icon).write_bytes(b'icns' + (8 + len(exe)).to_bytes(4, 'big') + exe.encode())
            if exe == 'ClaudeUS':
                info['NSMicrophoneUsageDescription'] = 'Voice input in Desktop'
            (bundle / 'Contents/Info.plist').write_bytes(plistlib.dumps(info))
            expected.extend([call('lipo', binary, '-verify_arch', 'arm64'),
                             call('lipo', binary, '-verify_arch', 'x86_64'),
                             call('codesign', '--verify', '--all-architectures', '--deep', '--strict', bundle)])
        with patch.object(release, 'run') as run, patch.object(release.subprocess, 'check_output',
                                                               return_value=f'minibrowser {version}'):
            release.check_app(app, version)
            self.assertEqual(run.call_args_list, expected)
            with self.assertRaises(SystemExit):
                release.check_app(app, 'invalid-version')
            desktop_icon = app / release.HELPER / 'Contents/Resources/ClaudeUS.icns'
            original = desktop_icon.read_bytes()
            desktop_icon.write_bytes((app / 'Contents/Resources/BrowserIcon.icns').read_bytes())
            with self.assertRaisesRegex(SystemExit, 'icons must differ'):
                release.check_app(app, version)
            desktop_icon.write_bytes(original)
            (app / release.HELPER / 'Contents/MacOS/ClaudeUS').unlink()
            with self.assertRaises(SystemExit):
                release.check_app(app, version)


if __name__ == '__main__':
    unittest.main()
