"""Build the CLI runtime with the selected SSH profile. No user data in either context."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile

HERE = Path(__file__).resolve().parent
SHARED = HERE.parent / 'desktop'
sys.path.insert(0, str(SHARED))
import transport
from runtime import build_image, console_utf8, machine

IMAGE = 'localhost/minibrowser-cli:1'
BASE = 'localhost/minibrowser-cli-base:1'
PIN = Path(os.environ.get('MINIBROWSER_CLI_DATA') or HERE / '.work') / 'image-id'
INPUTS = (HERE / 'Containerfile', HERE / 'guest.py', SHARED / 'guest/check.py', SHARED / 'bridge.py')
SERVER_HINT = transport.SERVER_HINT


def normalized(src):
    return src.read_bytes().replace(b'\r\n', b'\n')


def recipe_id():
    # Never silently run an old guest without the update guards.
    digest = hashlib.sha256()
    for src in (HERE / 'Containerfile.base', SHARED / 'deps.py', *INPUTS):
        digest.update(src.name.encode() + b'\0' + normalized(src) + b'\0')
    current = digest.hexdigest()
    # Preserve the v0.5.0 pin for this exact transport-only change, never for a changed guest.
    if current == 'c3e1465cc8af6a965bd6f8379c72e7f57e4f9e981ce85d579de637de60ac092d':
        return 'b501337272834806b2503ace623b66b00e4cbf5974e5a5519606ab1c495196c2'
    return current


def stage(dest):
    for src in INPUTS:
        path = dest / src.name
        path.write_bytes(normalized(src))
        path.chmod(0o644)


def build(vm, pair, progress=None):
    from deps import build_base

    PIN.parent.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=PIN.parent) as tmp:
        base, runtime = Path(tmp) / 'base', Path(tmp) / 'runtime'
        base.mkdir()
        runtime.mkdir()
        (base / 'Containerfile').write_bytes(normalized(HERE / 'Containerfile.base'))
        stage(runtime)
        build_base(vm, pair, BASE, base, **({'progress': progress} if progress is not None else {}))
        if progress is not None:
            progress('Собираю окружение Claude Code…', 0, None)
        build_image(vm, IMAGE, runtime, progress=progress)
        digest = sp.check_output(vm + ['image', 'inspect', '--format', '{{.Id}}', IMAGE],
                                 text=True).strip().removeprefix('sha256:')
        if not re.fullmatch('[0-9a-f]{64}', digest):
            raise RuntimeError('Не удалось определить ID локального образа.')
        pin = Path(tmp) / 'image-id'
        pin.write_text(digest + '\n' + recipe_id() + '\n', encoding='ascii')
        pin.chmod(0o600)
        pin.replace(PIN)
    return digest


def main():
    console_utf8()
    parser = argparse.ArgumentParser(description='Собрать окружение CLI через SSH-профиль minibrowser.')
    parser.add_argument('--profile', help='Имя SSH-профиля с точным регистром')
    opts = parser.parse_args()
    profiles = transport.profiles()
    if opts.profile:
        profiles = [p for p in profiles if p['profile'] == opts.profile]
    if not profiles:
        raise RuntimeError(SERVER_HINT)
    if len(profiles) > 1:
        if not sys.stdin.isatty():
            raise RuntimeError('Укажите --profile с точным именем SSH-профиля.')
        for i, pair in enumerate(profiles, 1):
            print(f'{i}. {pair["profile"]} · {pair["country"] or "—"}')
        index = int(input('Номер профиля для загрузки зависимостей: '))
        if not 1 <= index <= len(profiles):
            raise RuntimeError('Нет такого профиля.')
        profiles = [profiles[index - 1]]
    build(machine(), profiles[0])
    print('Окружение CLI собрано. Выполните --network-test для каждого профиля.')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, EOFError, RuntimeError, sp.SubprocessError) as exc:
        sys.exit(str(exc))
