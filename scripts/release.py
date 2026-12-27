#!/usr/bin/env python3
"""Согласованная версия, сборка пакетов и проверка файлов перед публикацией."""
import argparse
import hashlib
import platform
import plistlib
import re
import shutil
import subprocess
import sys
import tarfile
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
            text = text.replace(prefix + current, prefix + new)
        guide.write_text(text, encoding='utf-8')
    print(f'v{new} — заполните начало CHANGELOG.md и выполните cargo test --locked')


def run(*args, cwd=ROOT):
    subprocess.run(args, cwd=cwd, check=True)


def filenames(v):
    stem = f'minibrowser-{v}'
    return dict(macos=f'{stem}-macos-universal.zip', windows=f'{stem}-windows-x86_64.zip',
                linux=f'{stem}-linux-x86_64.tar.gz', deb=f'minibrowser_{v}_amd64.deb')


def checksum(path):
    with path.open('rb') as f:
        digest = hashlib.sha256()
        for part in iter(lambda: f.read(1024 * 1024), b''):
            digest.update(part)
    return f'{digest.hexdigest()}  {path.name}\n'


def linux_package(v, binary, names, tmp):
    package = tmp / 'package'
    for source, dest in [
        (binary, 'usr/bin/minibrowser'),
        (ROOT / 'assets/icon.png', 'usr/share/icons/hicolor/1024x1024/apps/minibrowser.png'),
        (ROOT / 'assets/minibrowser.desktop', 'usr/share/applications/minibrowser.desktop'),
        (CHANGELOG, 'usr/share/doc/minibrowser/CHANGELOG.md')
    ]:
        out = package / dest
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, out)
    control = package / 'DEBIAN/control'
    control.parent.mkdir()
    src = tmp / 'debian'
    src.mkdir()
    (src / 'control').write_text('Source: minibrowser\nSection: web\nPriority: optional\n'
                                 'Maintainer: Rai220 <1329774+Rai220@users.noreply.github.com>\n\n'
                                 'Package: minibrowser\nArchitecture: amd64\nDescription: minibrowser\n')
    result = subprocess.check_output(['dpkg-shlibdeps', '-O', str(binary)], cwd=tmp, text=True)
    deps = next(line.split('=', 1)[1] for line in result.splitlines() if line.startswith('shlibs:Depends='))
    require('webkit2gtk' in deps, 'Missing WebKitGTK dependency')
    control.write_text(f'Package: minibrowser\nVersion: {v}\nArchitecture: amd64\nSection: web\n'
                       f'Priority: optional\nDepends: {deps}\nRecommends: openssh-client\n'
                       f'Homepage: {PROJECT}\nMaintainer: Rai220 <1329774+Rai220@users.noreply.github.com>\n'
                       'Description: WebKitGTK browser with per-profile proxies and storage\n')
    run('dpkg-deb', '--root-owner-group', '--build', package, DIST / names['deb'])
    with tarfile.open(DIST / names['linux'], 'w:gz') as archive:
        for item in (binary, CHANGELOG, ROOT / 'assets/icon.png'):
            archive.add(item, arcname=f'minibrowser-{v}/{item.name}')
        guide = tmp / 'README.txt'
        guide.write_text('Запустите ./minibrowser в графическом сеансе Linux. Нужны GTK 3 и WebKitGTK 4.1.\n'
                         f'Инструкция по установке и настройке профиля — {PROJECT}/blob/v{v}/README.md\n',
                         encoding='utf-8')
        archive.add(guide, arcname=f'minibrowser-{v}/README.txt')


def pack(current):
    names = filenames(current)
    DIST.mkdir(parents=True, exist_ok=True)
    target = ROOT / 'target/release'
    if sys.platform == 'darwin':
        app = target / 'minibrowser.app'
        with (app / 'Contents/Info.plist').open('rb') as f:
            info = plistlib.load(f)
        require(info['CFBundleShortVersionString'] == info['CFBundleVersion'] == current, 'Wrong macOS version')
        binary = app / 'Contents/MacOS/minibrowser'
        for arch in ('arm64', 'x86_64'):
            run('lipo', binary, '-verify_arch', arch)
        run('codesign', '--verify', '--all-architectures', '--deep', '--strict', app)
        run('ditto', '-c', '-k', '--norsrc', '--noextattr', '--noacl', '--keepParent', app, DIST / names['macos'])
        kinds = ('macos',)
    elif sys.platform == 'win32':
        require(platform.machine().lower() in ('x86_64', 'amd64'), 'Expected Windows x64')
        binary = target / 'minibrowser.exe'
        with zipfile.ZipFile(DIST / names['windows'], 'w', zipfile.ZIP_DEFLATED) as archive:
            archive.write(binary, 'minibrowser.exe')
            archive.write(CHANGELOG, 'CHANGELOG.md')
            archive.writestr('README.txt', 'Распакуйте архив, затем запустите minibrowser.exe.\r\n'
                             'Нужен Microsoft Edge WebView2 Runtime. Для SSH требуется OpenSSH Client.\r\n'
                             f'Инструкция — {PROJECT}/blob/v{current}/README.md\r\n')
        kinds = ('windows',)
    elif sys.platform == 'linux':
        require(platform.machine() == 'x86_64', 'Expected Linux x86_64')
        binary = target / 'minibrowser'
        with tempfile.TemporaryDirectory() as tmp:
            linux_package(current, binary, names, Path(tmp))
        kinds = ('linux', 'deb')
    else:
        raise SystemExit(f'Unsupported OS {sys.platform}')
    actual = subprocess.check_output([binary, '--version'], text=True, timeout=20).strip()
    require(actual == f'minibrowser {current}', f'Unexpected --version output {actual!r}')
    for kind in kinds:
        path = DIST / names[kind]
        digest = checksum(path)
        path.with_name(path.name + '.sha256').write_bytes(digest.encode('ascii'))
        print(digest.strip())


def verify(directory, current):
    files = set(filenames(current).values())
    expected = files | {name + '.sha256' for name in files}
    found = {p.name for p in directory.iterdir()}
    require(found == expected, f'Unexpected or missing files: {sorted(expected ^ found)}')
    for name in sorted(files):
        digest = checksum(directory / name)
        require((directory / (name + '.sha256')).read_text() == digest, f'Checksum mismatch for {name}')
        print(digest.strip())


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    cmd = parser.add_subparsers(dest='command', required=True)
    check = cmd.add_parser('check')
    check.add_argument('--tag')
    cmd.add_parser('notes')
    cmd.add_parser('pack')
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
        elif args.command == 'verify':
            verify(args.directory, v)
        elif args.command == 'notes':
            print(changes)
            print(f'\n[Установка и первый профиль]({PROJECT}/blob/v{v}/README.md#установка) · '
                  f'[История изменений]({PROJECT}/blob/v{v}/CHANGELOG.md)')
