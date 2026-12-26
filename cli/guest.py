"""Runs inside the isolated Podman guest. No host credentials or local vendor files."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess as sp
import sys
import tempfile

sys.path.insert(0, '/opt')
from check import PROXY, check_container

PUBLIC_KEY = 'https://downloads.claude.ai/keys/claude-code.asc'
REPO = 'https://downloads.claude.ai/claude-code-releases'
PRIMARY = '31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE'
DIST = Path('/opt/cli')


def version(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}', value):
        raise ValueError('Нужен точный номер версии Claude Code, например 2.1.354.')
    return value


def target():
    result = {'x86_64': 'linux-x64', 'aarch64': 'linux-arm64'}.get(platform.machine())
    if not result:
        raise RuntimeError('Поддерживаются Linux amd64 и arm64.')
    return result


def fetch(url, dest, seconds=30):
    # Do not read curlrc, use ambient proxy settings or retry via direct egress.
    sp.run(['/usr/bin/curl', '-q', '--silent', '--show-error', '--fail', '--location',
            '--proto', '=https', '--noproxy', '', '--proxy', PROXY, '--max-time', str(seconds),
            '--output', str(dest), url], check=True, timeout=seconds + 5,
           env={}, stdin=sp.DEVNULL)


def verify_manifest(folder, release, arch):
    # An ephemeral keyring keeps user imports and trust configuration out of verification.
    with tempfile.TemporaryDirectory() as tmp:
        keyring = Path(tmp) / 'release.gpg'
        sp.run(['/usr/bin/gpg', '--homedir', tmp, '--batch', '--no-options', '--dearmor',
                '--output', keyring, folder / 'key.asc'], check=True, timeout=15, stdin=sp.DEVNULL)
        statuses = sp.check_output(['/usr/bin/gpgv', '--homedir', tmp, '--keyring', keyring,
                                    '--status-fd=1', folder / 'manifest.json.sig',
                                    folder / 'manifest.json'], text=True, timeout=30, stdin=sp.DEVNULL,
                                   stderr=sp.DEVNULL)
    lines = [s.split() for s in statuses.splitlines() if s.startswith('[GNUPG:] VALIDSIG ')]
    if len(lines) != 1 or len(lines[0]) < 11 or PRIMARY not in (lines[0][2], lines[0][-1]):
        raise ValueError('Не удалось подтвердить подпись Anthropic.')
    doc = json.loads((folder / 'manifest.json').read_bytes())
    if doc.get('version') != release:
        raise ValueError('Версия в манифесте не совпала с запросом.')
    entry = doc['platforms'][arch]
    if not re.fullmatch('[a-fA-F0-9]{64}', entry['checksum']):
        raise ValueError('Неверная контрольная сумма в манифесте.')
    return entry['checksum'].lower()


def verify_binary(file, checksum):
    digest = hashlib.sha256()
    with file.open('rb') as reader:
        for part in iter(lambda: reader.read(1024 * 1024), b''):
            digest.update(part)
    if digest.hexdigest() != checksum:
        raise ValueError('SHA-256 файла Claude Code не совпал с подписанным манифестом.')


def install(release):
    arch = target()
    with tempfile.TemporaryDirectory(dir=DIST) as tmp:
        work = Path(tmp) / 'release'
        work.mkdir(mode=0o700)
        fetch(PUBLIC_KEY, work / 'key.asc')
        for filename in ('manifest.json', 'manifest.json.sig'):
            fetch(f'{REPO}/{release}/{filename}', work / filename)
        checksum = verify_manifest(work, release, arch)
        dest = DIST / release
        if dest.exists():
            verify_binary(dest / 'claude', checksum)
            if verify_manifest(dest, release, arch) != checksum:
                raise ValueError('Локальная версия отличается от опубликованной.')
        else:
            fetch(f'{REPO}/{release}/{arch}/claude', work / 'claude', 600)
            verify_binary(work / 'claude', checksum)
            (work / 'claude').chmod(0o500)
            work.rename(dest)
        # The old pin stays valid until every new file is verified.
        pin = Path(tmp) / 'next'
        pin.write_text(release + '\n', encoding='ascii')
        pin.replace(DIST / 'version')
    print(f'Claude Code {release} ({arch}) проверен и выбран для текущего профиля.')


def main(args):
    os.umask(0o077)
    with contextlib.redirect_stdout(sys.stderr):
        check_container()
    if args[0] == 'install':
        install(version(args[1]))
        return
    if args[0] != 'run':
        raise ValueError('Неизвестный режим.')
    if not (DIST / 'version').is_file():
        raise RuntimeError('Сначала установите Claude Code командой --install ВЕРСИЯ.')
    release = version((DIST / 'version').read_text(encoding='ascii').strip())
    folder = DIST / release
    binary = folder / 'claude'
    verify_binary(binary, verify_manifest(folder, release, target()))
    fetch(PUBLIC_KEY, '/dev/null', 15)
    os.execv(binary, ['claude', *args[1:]])


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except (ValueError, OSError, RuntimeError) as exc:
        sys.exit(str(exc))
    except (IndexError, TypeError, AttributeError, KeyError, sp.SubprocessError):
        sys.exit('Ошибка проверки выпуска или подключения через SSH. Запуск остановлен.')
