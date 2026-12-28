#!/usr/bin/env python3
"""Согласованная версия, сборка пакетов и проверка файлов перед публикацией."""
import argparse
import hashlib
import plistlib
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / 'target' / 'dist'
CARGO = ROOT / 'Cargo.toml'
LOCK = ROOT / 'Cargo.lock'
CHANGELOG = ROOT / 'CHANGELOG.md'
PROJECT = 'https://github.com/Rai220/claude_no_ban_browser'
SEMVER = r'(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)'
VERSION = re.compile(rf'^version = "({SEMVER})"$', re.MULTILINE)
LOCKED = re.compile(rf'^name = "minibrowser"\nversion = "({SEMVER})"$', re.MULTILINE)


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def version():
    package = CARGO.read_text(encoding='utf-8').split('[dependencies]', 1)[0]
    versions = VERSION.findall(package)
    require(len(versions) == 1, 'Expected a single X.Y.Z package version')
    current = versions[0]
    require(LOCKED.findall(LOCK.read_text(encoding='utf-8')) == [current], 'Cargo.lock version mismatch')
    return current


def notes(current):
    sections = re.split(r'^## v', CHANGELOG.read_text(encoding='utf-8'), flags=re.MULTILINE)
    require(len(sections) >= 2, 'Missing changelog entry')
    heading, _, details = sections[1].partition('\n')
    require(heading == current and details.strip(), f'Complete CHANGELOG.md for v{current}')
    return details.strip()


def bump(current, part):
    numbers = list(map(int, current.split('.')))
    i = ('major', 'minor', 'patch').index(part)
    numbers[i] += 1
    new = '.'.join(map(str, numbers[:i+1] + [0] * (2-i)))
    notes(current)
    for file, pattern in [(CARGO, VERSION), (LOCK, LOCKED)]:
        text = file.read_text(encoding='utf-8')
        match = pattern.search(text)
        file.write_text(text[:match.start(1)] + new + text[match.end(1):], encoding='utf-8')
    text = CHANGELOG.read_text(encoding='utf-8')
    CHANGELOG.write_text(text.replace('## v', f'## v{new}\n\n## v', 1), encoding='utf-8')
    guide = ROOT / 'README.md'
    if guide.exists():
        text = guide.read_text(encoding='utf-8')
        for prefix in ('minibrowser-', 'releases/download/v', 'version=', 'например `'):
            text = re.sub(re.escape(prefix + current) + r'(?![0-9])', prefix + new, text)
        guide.write_text(text, encoding='utf-8')
    print(f'v{new} — заполните начало CHANGELOG.md и выполните cargo test --locked')


def run(*args, cwd=ROOT):
    subprocess.run(args, cwd=cwd, check=True)


def filenames(v):
    return {'macos': f'minibrowser-{v}-macos-universal.zip'}


def checksum(path):
    with path.open('rb') as f:
        digest = hashlib.sha256()
        for part in iter(lambda: f.read(1024 * 1024), b''):
            digest.update(part)
    return f'{digest.hexdigest()}  {path.name}\n'


APP = 'minibrowser.app'
HELPER = 'Contents/Helpers/Claude Desktop.app'
BUNDLES = (('', 'minibrowser'), (HELPER, 'ClaudeUS'))


def check_app(app, current):
    icons = set()
    for relative, executable in BUNDLES:
        bundle = app / relative
        binary = bundle / 'Contents/MacOS' / executable
        require(bundle.is_dir() and not bundle.is_symlink(), f'Missing application: {bundle.name}')
        require(binary.is_file() and not binary.is_symlink(), f'Missing executable: {executable}')
        with (bundle / 'Contents/Info.plist').open('rb') as f:
            info = plistlib.load(f)
        require(info.get('CFBundleExecutable') == executable, f'Wrong CFBundleExecutable: {bundle.name}')
        require(info.get('CFBundleShortVersionString') == info.get('CFBundleVersion') == current,
                f'Wrong macOS version: {bundle.name}')
        icon_name = 'ClaudeUS.icns' if relative else 'BrowserIcon.icns'
        require(info.get('CFBundleIconFile') == icon_name, f'Wrong icon setting: {bundle.name}')
        icon = bundle / 'Contents/Resources' / icon_name
        require(icon.is_file() and not icon.is_symlink(), f'Missing icon: {bundle.name}')
        data = icon.read_bytes()
        require(data[:4] == b'icns' and int.from_bytes(data[4:8], 'big') == len(data) > 8,
                f'Invalid icon: {bundle.name}')
        icons.add(hashlib.sha256(data).digest())
        if relative:
            require(bool(info.get('NSMicrophoneUsageDescription')), 'Desktop microphone prompt is missing')
        else:
            require('NSMicrophoneUsageDescription' not in info, 'Microphone permission belongs to Desktop')
        for arch in ('arm64', 'x86_64'):
            run('lipo', binary, '-verify_arch', arch)
        run('codesign', '--verify', '--all-architectures', '--deep', '--strict', bundle)
    require(len(icons) == 2, 'Browser and Desktop icons must differ')
    binary = app / 'Contents/MacOS/minibrowser'
    actual = subprocess.check_output([binary, '--version'], text=True, timeout=20).strip()
    require(actual == f'minibrowser {current}', f'Unexpected --version output {actual!r}')


def pack(current):
    require(sys.platform == 'darwin', 'macOS is required to package minibrowser.app')
    app = ROOT / 'target/release' / APP
    check_app(app, current)
    DIST.mkdir(parents=True, exist_ok=True)
    path = DIST / filenames(current)['macos']
    # Create a fresh ZIP to prevent stale files from surviving a subsequent build.
    with tempfile.TemporaryDirectory(dir=DIST) as tmp:
        staged = Path(tmp) / path.name
        run('ditto', '-c', '-k', '--norsrc', '--noextattr', '--noacl', '--keepParent', app, staged)
        staged.replace(path)
    path.with_name(path.name + '.sha256').write_bytes(checksum(path).encode('ascii'))
    verify(DIST, current)


def verify(directory, current):
    files = set(filenames(current).values())
    expected = files | {name + '.sha256' for name in files}
    found = {p.name for p in directory.iterdir()}
    require(found == expected, f'Unexpected or missing files: {sorted(expected ^ found)}')
    for name in sorted(files):
        digest = checksum(directory / name)
        require((directory / (name + '.sha256')).read_text() == digest, f'Checksum mismatch for {name}')
        with zipfile.ZipFile(directory / name) as archive:
            # ditto writes UTF-8 names without always setting the ZIP UTF-8 bit.
            # Recover the original name bytes for the Cyrillic helper on Python 3.9.
            contents = [item.filename.encode('utf-8' if item.flag_bits & 0x800 else 'cp437')
                        for item in archive.infolist()]
            for relative, executable in BUNDLES:
                bundle = Path(APP) / relative / 'Contents'
                for required in (bundle / 'Info.plist', bundle / 'MacOS' / executable):
                    require(contents.count(required.as_posix().encode('utf-8')) == 1, f'Missing or duplicate entry: {required}')
            require(archive.testzip() is None, f'Corrupted ZIP: {name}')
        print(digest.strip())


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    cmd = parser.add_subparsers(dest='command', required=True)
    check = cmd.add_parser('check')
    check.add_argument('--tag')
    cmd.add_parser('notes')
    cmd.add_parser('pack')
    cmd.add_parser('check-app').add_argument('app', type=Path)
    cmd.add_parser('verify').add_argument('directory', type=Path)
    cmd.add_parser('bump').add_argument('part', choices=('major', 'minor', 'patch'))
    args = parser.parse_args()
    v = version()
    if args.command == 'bump':
        bump(v, args.part)
    else:
        changes = notes(v)
        if args.command == 'check':
            if args.tag is not None:
                require(args.tag == f'v{v}', f'Expected tag v{v}, got {args.tag}')
            print(v)
        elif args.command == 'pack':
            pack(v)
        elif args.command == 'check-app':
            check_app(args.app, v)
        elif args.command == 'verify':
            verify(args.directory, v)
        elif args.command == 'notes':
            print(changes)
            print(f'\n[Установка и первый профиль]({PROJECT}/blob/v{v}/README.md#установка) · '
                  f'[История изменений]({PROJECT}/blob/v{v}/CHANGELOG.md)')
