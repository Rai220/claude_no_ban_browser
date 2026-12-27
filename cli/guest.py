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
import time

sys.path.insert(0, '/opt')
from check import PROXY, check_container, check_launch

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


def content_length(headers):
    # curl -D includes all redirects. Only the final complete 200 response
    # describes the binary. Ignore ambiguous lengths and chunked responses.
    response = headers.replace(b'\r\n', b'\n').split(b'\n\n')
    if len(response) < 2 or response[-1]:
        return None
    lines = response[-2].split(b'\n')
    if not re.match(rb'HTTP/[0-9.]+ 200(?: |$)', lines[0]):
        return None
    lengths = []
    for line in lines[1:]:
        key, _, value = line.partition(b':')
        if key.lower() == b'transfer-encoding':
            return None
        if key.lower() == b'content-length':
            lengths.append(value.strip())
    if len(lengths) == 1 and re.fullmatch(rb'[0-9]{1,10}', lengths[0]):
        size = int(lengths[0])
        if 0 < size <= 1024 ** 3:
            return size
    return None


def fetch_with_progress(args, dest, timeout):
    # Read headers from this very GET, never send them to the host. The guest
    # runs on Linux, where communicate() exposes partial bytes on a timeout.
    previous = None
    deadline = time.monotonic() + timeout
    with sp.Popen(args, env={}, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.DEVNULL) as proc:
        try:
            while True:
                try:
                    headers, _ = proc.communicate(timeout=.2)
                except sp.TimeoutExpired as exc:
                    if time.monotonic() >= deadline:
                        raise
                    headers = exc.output or b''
                else:
                    if proc.returncode:
                        raise sp.CalledProcessError(proc.returncode, args)
                downloaded = dest.stat().st_size if dest.exists() else 0
                total = content_length(headers)
                current = (downloaded, total or 0)
                if current != previous:
                    print('MB-CLI', *current, flush=True)
                    previous = current
                if proc.returncode is not None:
                    return
        finally:
            if proc.poll() is None:
                proc.kill()


def fetch(url, dest, seconds=30, progress=False):
    # Do not read curlrc, use ambient proxy settings or retry via direct egress.
    size_limit = 1024 * 1024 * 1024 if seconds >= 600 else 2 * 1024 * 1024
    cmd = ['/usr/bin/curl', '-q', '--silent', '--show-error', '--fail', '--location',
           '--proto', '=https', '--proto-redir', '=https', '--noproxy', '', '--proxy', PROXY,
           '--header', 'Cache-Control: no-cache', '--max-filesize', str(size_limit),
           '--max-time', str(seconds), '--output', str(dest)]
    if progress:
        fetch_with_progress(cmd + ['--suppress-connect-headers', '--dump-header', '-', url],
                            dest, seconds + 5)
    else:
        sp.run(cmd + [url], check=True, timeout=seconds + 5, env={}, stdin=sp.DEVNULL)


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


def manifest(work, release, arch):
    fetch(PUBLIC_KEY, work / 'key.asc')
    for name in ('manifest.json', 'manifest.json.sig'):
        fetch(f'{REPO}/{release}/{name}', work / name)
    return verify_manifest(work, release, arch)


def latest():
    # "latest" is only a locator. A candidate must have an Anthropic signature
    # on a manifest with exactly this version and an entry for our architecture.
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        fetch(f'{REPO}/latest', work / 'candidate')
        release = version((work / 'candidate').read_text(encoding='ascii').strip())
        manifest(work, release, target())
        return release


def installed():
    pin = DIST / 'version'
    if not pin.is_file():
        return None
    release = version(pin.read_text(encoding='ascii').strip())
    directory = DIST / release
    if not all((directory / name).is_file() for name in
               ('claude', 'key.asc', 'manifest.json', 'manifest.json.sig')):
        return None
    return release


def smoke(binary, release):
    # Dedicated installer container: no project, accounts or profile home.
    with contextlib.redirect_stdout(sys.stderr):
        check_launch()
    with tempfile.TemporaryDirectory() as fresh:
        env = dict(os.environ, HOME=fresh, CLAUDE_CONFIG_DIR=fresh + '/.claude',
                   DISABLE_AUTOUPDATER='1')
        output = sp.check_output([str(binary), '--version'], env=env, cwd=fresh,
                                 timeout=30, stdin=sp.DEVNULL, stderr=sp.DEVNULL)
        if output.decode().strip().split(' ', 1)[0] != release:
            raise ValueError('Новая версия не прошла проверку. Прежний выбор сохранён.')


def install(release, progress=False):
    release = version(release)
    arch = target()
    with tempfile.TemporaryDirectory(dir=DIST) as tmp:
        work = Path(tmp) / 'release'
        work.mkdir(mode=0o700)
        checksum = manifest(work, release, arch)
        dest = DIST / release
        current = dest / 'claude'
        complete = current.is_file() and all((dest / name).is_file() for name in
                                              ('key.asc', 'manifest.json', 'manifest.json.sig'))
        if complete:
            verify_binary(current, checksum)
            if verify_manifest(dest, release, arch) != checksum:
                raise ValueError('Локальная версия отличается от опубликованной.')
            smoke(current, release)
        else:
            fetch(f'{REPO}/{release}/{arch}/claude', work / 'claude', 600, progress)
            verify_binary(work / 'claude', checksum)
            (work / 'claude').chmod(0o500)
            smoke(work / 'claude', release)
            old = Path(tmp) / 'incomplete'
            if dest.exists():
                dest.rename(old)
            try:
                work.rename(dest)
            except OSError:
                if old.exists():
                    old.rename(dest)
                raise
        # Switching happens after a successful offline-integrity + live SSH smoke.
        pin = Path(tmp) / 'next'
        pin.write_text(release + '\n', encoding='ascii')
        pin.replace(DIST / 'version')
    if not progress:
        print(f'Claude Code {release} ({arch}) проверен и выбран для текущего профиля.')


def main(args):
    os.umask(0o077)
    with contextlib.redirect_stdout(sys.stderr):
        check_container()
    if args == ['current']:
        print(installed() or '-')
        return
    if args == ['latest']:
        print(latest())
        return
    if len(args) >= 2 and args[0] == 'install' and args[2:] in ([], ['--progress']):
        install(args[1], progress=bool(args[2:]))
        return
    if args[0] != 'run':
        raise ValueError('Неизвестный режим.')
    release = installed()
    if release is None:
        raise RuntimeError('Claude Code не установлен. Повторите запуск с --update.')
    folder = DIST / release
    binary = folder / 'claude'
    verify_binary(binary, verify_manifest(folder, release, target()))
    with contextlib.redirect_stdout(sys.stderr):
        check_launch()
    os.execv(binary, ['claude', *args[1:]])


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except (ValueError, OSError, RuntimeError) as exc:
        sys.exit(str(exc))
    except (IndexError, TypeError, AttributeError, KeyError, sp.SubprocessError):
        sys.exit('Ошибка проверки выпуска или подключения через SSH. Запуск остановлен.')
