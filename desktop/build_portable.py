"""Build the optional desktop image locally from a user-provided Linux package."""
import argparse
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
VERSION = '20.3155.1'
# Anthropic stable Release.gpg -> Release -> main/binary-{arch}/Packages.
# Signing-key fingerprint 31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE.
PINS = {
    'arm64': '720978eb8ae541f20a95afa235dabae9e5bda75112775bf9db9ff207949ca948',
    'amd64': 'b4182c37a38a98a48b48e0d578f4a5af97ec6994f9dc590a3487ee0ec4276a82',
}
BASE = 'localhost/claude-us-base:1'
PACKAGE = 'localhost/claude-us-package:' + VERSION
DESKTOP = 'localhost/claude-us-desktop:' + VERSION


def verified_copy(package, dest):
    """Hash the exact bytes staged for dpkg before invoking Podman."""
    if not package.is_file():
        raise ValueError('Укажите локальный .deb из репозитория Anthropic.')
    digest = hashlib.sha256()
    with package.open('rb') as src, dest.open('xb') as out:
        for block in iter(lambda: src.read(1024 * 1024), b''):
            digest.update(block)
            out.write(block)
    for arch, expected in PINS.items():
        if digest.hexdigest() == expected:
            return arch
    raise ValueError(f'Неверная сумма SHA-256. Нужен Claude Desktop {VERSION} для arm64 или amd64.')


def write_text(dest, source):
    # Git for Windows can check out shell scripts with CRLF.
    dest.write_bytes(source.replace('\r\n', '\n').encode('utf-8'))
    dest.chmod(0o755 if dest.name == 'browser' else 0o644)


def stage_inputs(root, package):
    """Keep the online Debian build context completely separate from the vendor package."""
    base, pkg, session = (root / name for name in ('base', 'package', 'session'))
    for folder in (base, pkg, session):
        folder.mkdir()
    arch = verified_copy(package, pkg / 'claude.deb')
    write_text(base / 'Containerfile', (HERE / 'Containerfile.base').read_text('utf-8'))
    recipe = (HERE / 'Containerfile.package').read_text('utf-8')
    # The original Mac recipe embeds the arm64 pin. Replace only that exact
    # literal in the private staging directory, retaining the in-guest check.
    if recipe.count(PINS['arm64']) != 1 or 'sha256sum -c -' not in recipe:
        raise ValueError('Обновите проверенные контрольные суммы сборщика.')
    write_text(pkg / 'Containerfile', recipe.replace(PINS['arm64'], PINS[arch]))
    for name in ('managed-settings.json', 'chromium.json'):
        write_text(pkg / name, (HERE / 'guest' / name).read_text('utf-8'))
    recipe = (HERE / 'Containerfile').read_text('utf-8')
    if recipe.splitlines()[0] != 'FROM ' + PACKAGE:
        raise ValueError('Версия базового пакета не совпала с Containerfile.')
    write_text(session / 'Containerfile', recipe)
    # Only the explicit COPY list belongs in this context, never .work or user data.
    for line in recipe.splitlines():
        if line.startswith('COPY '):
            for name in line.split()[1:-1]:
                if name.startswith('--chmod='):
                    continue
                if not re.fullmatch('[A-Za-z0-9_-][A-Za-z0-9_.-]*', name):
                    raise ValueError('Ожидалось простое имя файла гостевой системы.')
                path = (HERE if name == 'bridge.py' else HERE / 'guest') / name
                write_text(session / name, path.read_text('utf-8'))
    return arch


def unpack_viewer(archive, directory):
    """Extract just noVNC JS from the local Debian image, without following links."""
    with tarfile.open(fileobj=io.BytesIO(archive), mode='r:') as files:
        for entry in files:
            if entry.isdir():
                continue
            parts = entry.name.split('/')
            if (not entry.isfile() or parts[0] not in ('core', 'vendor')
                    or not all(re.fullmatch('[A-Za-z0-9_-][A-Za-z0-9_.-]*', p) for p in parts)):
                raise ValueError('Неожиданный файл в noVNC.')
            if not entry.name.endswith('.js'):
                continue
            path = directory.joinpath(*parts)
            path.parent.mkdir(parents=True, exist_ok=True)
            with files.extractfile(entry) as src, path.open('xb') as dst:
                shutil.copyfileobj(src, dst)
    if not (directory / 'core/rfb.js').is_file() or not (directory / 'vendor').is_dir():
        raise ValueError('В образе нет необходимых модулей noVNC.')


def publish(stage, data):
    """Rollback the viewer on error, committing the pinned image ID last."""
    previous = stage / 'previous'
    dest = data / 'viewer'
    if dest.is_symlink() or (dest.exists() and not dest.is_dir()):
        raise ValueError('Недопустимый каталог viewer.')
    if dest.exists():
        dest.rename(previous)
    try:
        (stage / 'viewer').rename(dest)
        (stage / 'image-id').replace(data / 'image-id')
    except OSError:
        if dest.exists():
            dest.rename(stage / 'viewer')
        if previous.exists():
            previous.rename(dest)
        raise


def build(package, data, machine):
    if data.is_symlink():
        raise ValueError('Недопустимый каталог данных.')
    data.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='desktop-build-', dir=data) as temp:
        stage = Path(temp)
        arch = stage_inputs(stage, package)
        podman = machine()
        info = sp.check_output(podman + ['info', '--format',
                                        '{{.Host.Arch}} {{.Host.Security.Rootless}}']).decode().split()
        if info != [arch, 'true']:
            raise ValueError(f'Для этого пакета нужен rootless Podman с архитектурой {arch}.')
        for folder, tag in (('base', BASE), ('package', PACKAGE), ('session', DESKTOP)):
            options = ['--arch', arch] if folder == 'base' else ['--network=none', '--pull=never']
            sp.run(podman + ['build', *options, '-t', tag, str(stage / folder)], check=True)
        image = sp.check_output(podman + ['image', 'inspect', '--format', '{{.Id}}', DESKTOP]).strip()
        image = image.removeprefix(b'sha256:')
        if not re.fullmatch(b'[a-f0-9]{64}', image):
            raise ValueError('Не удалось проверить ID образа.')
        (stage / 'image-id').write_bytes(image + b'\n')
        # Only the dependency image is ever run by this builder.
        run = podman + ['run', '--rm', '--network=none', '--pull=never', BASE]
        viewer = stage / 'viewer'
        viewer.mkdir()
        unpack_viewer(sp.check_output(run + ['tar', '-C', '/usr/share/novnc',
                                             '-cf', '-', 'core', 'vendor']), viewer)
        (viewer / 'COPYRIGHT').write_bytes(sp.check_output(run + ['cat', '/usr/share/doc/novnc/copyright']))
        for name in ('index.html', 'viewer.js'):
            write_text(viewer / name, (HERE / 'web' / name).read_text('utf-8'))
        publish(stage, data)
        print(f'Claude Desktop {VERSION} ({arch}) · {image.decode()[:12]}')
        print(data)


def main():
    sys.path.insert(0, str(HERE))
    import runtime
    runtime.console_utf8()
    parser = argparse.ArgumentParser(description='Собрать локальный образ Claude Desktop для Podman.')
    parser.add_argument('deb', type=Path, help=f'Локальный пакет {VERSION} (arm64 или amd64)')
    args = parser.parse_args()
    os.umask(0o077)
    try:
        build(args.deb, runtime.data_dir(), runtime.machine)
    except (OSError, ValueError, RuntimeError, sp.SubprocessError, tarfile.TarError) as exc:
        parser.exit(1, f'Ошибка сборки: {exc}\n')


if __name__ == '__main__':
    main()
