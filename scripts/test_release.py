#!/usr/bin/env python3
"""Проверки единой версии и состава релиза на временной копии проекта."""
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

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
        self.assertNotIn(f'minibrowser-{v}-windows', guide)
        self.assertNotIn(f'releases/download/v{v}/', guide)
        self.command('check', success=False)  # нет описания изменений
        (self.root / 'CHANGELOG.md').write_text('## v' + v.rsplit('.', 1)[0] + '.'
                + str(int(v.split('.')[-1])+1) + '\n\nTest\n')
        self.command('check')
        shutil.copyfile(release.LOCK, self.root / 'Cargo.lock')
        self.command('check', success=False)

    def test_assets(self):
        dist = self.root / 'dist'
        dist.mkdir()
        for name in release.filenames(release.version()).values():
            f = dist / name
            f.write_bytes(b'example')
            (dist / (name + '.sha256')).write_text(release.checksum(f))
        self.command('verify', 'dist')
        f.write_bytes(b'changed')
        self.command('verify', 'dist', success=False)
        f.unlink()
        self.command('verify', 'dist', success=False)


if __name__ == '__main__':
    unittest.main()
