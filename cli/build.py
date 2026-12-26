"""Build dependencies only. Do not copy the user's working tree into the context."""
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile

HERE = Path(__file__).resolve().parent
SHARED = HERE.parent / 'desktop'
IMAGE = 'localhost/minibrowser-cli:1'
PIN = HERE / '.work' / 'image-id'


def stage(dest):
    for src in (HERE / 'Containerfile', HERE / 'guest.py', SHARED / 'guest/check.py', SHARED / 'bridge.py'):
        path = dest / src.name
        path.write_bytes(src.read_bytes().replace(b'\r\n', b'\n'))
        path.chmod(0o644)


def main():
    sys.path.insert(0, str(SHARED))
    from runtime import console_utf8, machine
    console_utf8()

    vm = machine()
    os.umask(0o077)
    PIN.parent.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=PIN.parent) as tmp:
        stage(Path(tmp))
        sp.run(vm + ['build', '--tag', IMAGE, tmp], check=True)
        digest = sp.check_output(vm + ['image', 'inspect', '--format', '{{.Id}}', IMAGE],
                                 text=True).strip().removeprefix('sha256:')
        if not re.fullmatch('[0-9a-f]{64}', digest):
            raise RuntimeError('Не удалось определить ID образа Podman.')
        pin = Path(tmp) / 'image-id'
        pin.write_text(digest + '\n', encoding='ascii')
        pin.replace(PIN)
    print('Окружение CLI собрано. Выполните --network-test для каждого профиля.')


if __name__ == '__main__':
    try:
        main()
    except (OSError, RuntimeError, sp.SubprocessError) as exc:
        sys.exit(str(exc))
