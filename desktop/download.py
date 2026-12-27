"""Fetch vendor metadata and packages exclusively over a minibrowser SSH lease."""
import contextlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import hashlib
from functools import lru_cache
import http.client
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlsplit

import bridge
import transport

VENDOR = 'https://downloads.claude.ai/claude-desktop'
APT = VENDOR + '/apt/stable'
STABLE = APT + '/dists/stable'
FINGERPRINT = '31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE'
ARCHES = ('arm64', 'amd64')
MIN_VERSION = '20.3155.1'
MAX_PACKAGE = 1024 * 1024 * 1024
MAX_INDEX = 16 * 1024 * 1024
HOSTS = {'downloads.claude.ai', 'deb.debian.org', 'raw.githubusercontent.com',
         'github.com', 'codeload.github.com', 'objects.githubusercontent.com',
         'release-assets.githubusercontent.com'}
HASH = re.compile('[0-9a-f]{64}')


@dataclass(frozen=True)
class Release:
    version: str
    sha256: str
    arch: str
    url: str
    size: int
    valid_until: datetime


@contextlib.contextmanager
def _tunnel(pair, cancel):
    tunnel = transport.Tunnel(pair, cancel or threading.Event(), threading.Event())
    try:
        tunnel.start()
        yield tunnel
    finally:
        tunnel.stop()


def _address(url):
    # Never hand the request to a browser, a system proxy or a redirect handler.
    u = urlsplit(url)
    if (not url.isascii() or u.scheme != 'https' or u.netloc not in HOSTS
            or not re.fullmatch(r'/[A-Za-z0-9_.~+@/-]+', u.path)
            or any(part in ('', '.', '..') for part in u.path[1:].split('/'))
            or url != 'https://' + u.netloc + u.path):
        raise ValueError('Недопустимый адрес загрузки.')
    return u.netloc, u.path


@lru_cache(maxsize=1)
def _tls_context():
    # Avoid reloading the Windows certificate store for hundreds of Debian packages.
    return ssl.create_default_context()


def _copy(tunnel, url, out, limit, seconds, size=None, sha256=None, *, progress=None, label='Загрузка…'):
    host, path = _address(url)
    deadline = time.monotonic() + seconds
    digest = hashlib.sha256()
    total = 0
    try:
        # Supply an already connected stream. The SSH SOCKS server resolves host,
        # and the local TLS implementation validates the certificate for that host.
        with bridge.socks(tunnel, host, 443) as raw:
            raw.settimeout(min(30, seconds))
            with _tls_context().wrap_socket(raw, server_hostname=host) as tls:
                tls.sendall(f'GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept-Encoding: identity\r\n'
                            'Cache-Control: no-cache\r\nConnection: close\r\n\r\n'.encode('ascii'))
                with http.client.HTTPResponse(tls) as response:
                    response.begin()
                    if response.status != 200 or response.getheader('Content-Encoding', 'identity') != 'identity':
                        raise RuntimeError(f'Сервер загрузки ответил HTTP {response.status}.')
                    declared = response.length
                    if declared is not None and (declared > limit or (size is not None and declared != size)):
                        raise ValueError('Неверная длина ответа.')
                    expected = size or declared or None
                    if progress:
                        progress(label, 0, expected)
                    while True:
                        if time.monotonic() >= deadline or tunnel.quit.is_set() or not tunnel.online.is_set():
                            raise OSError('SSH offline or timeout')
                        block = response.read(min(256 * 1024, limit - total + 1))
                        if not block:
                            break
                        total += len(block)
                        if total > limit:
                            raise ValueError('Превышен допустимый размер загрузки.')
                        digest.update(block)
                        out.write(block)
                        # Publish the final count only after verifying the complete response.
                        if progress and (expected is None or total < expected):
                            progress(label, total, expected)
    except (OSError, http.client.HTTPException) as exc:
        raise RuntimeError('Загрузка через SSH не удалась. Прямое подключение запрещено.') from exc
    if (not total or (size is not None and total != size)
            or (declared is not None and total != declared)
            or (sha256 is not None and digest.hexdigest() != sha256)):
        raise ValueError('Размер или SHA-256 не совпадает с подписанным индексом.')
    if progress and expected is not None:
        progress(label, total, expected)


def download_file(tunnel, url, path, *, limit=MAX_PACKAGE, seconds=600, size=None, sha256=None,
                  progress=None, label='Загрузка…'):
    """Atomically save a file. Callers supplying a static URL must pin its digest."""
    path = Path(path)
    tmp = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    partial = Path(tmp.name)
    try:
        with tmp:
            _copy(tunnel, url, tmp, limit, seconds, size, sha256, progress=progress, label=label)
            tmp.flush()
            os.fsync(tmp.fileno())
        partial.replace(path)
    finally:
        partial.unlink(missing_ok=True)
    return path


def _binary(name):
    folders = [Path('/opt/homebrew/bin'), Path('/usr/local/bin'), Path('/usr/bin')]
    if os.name == 'nt':
        folders = [Path(os.environ[var]) / product / 'bin' for var in ('ProgramFiles', 'ProgramFiles(x86)')
                   if var in os.environ for product in ('GnuPG', 'Gpg4win')]
    for folder in folders:
        candidate = folder / (name + '.exe' if os.name == 'nt' else name)
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return shutil.which(name)


def _verify(folder):
    """Temporary isolated keyring; no imports, key discovery or dirmngr on the host."""
    gpg = _binary('gpg')
    if not gpg:
        raise RuntimeError('Для проверки обновления установите GnuPG (gpg): '
                           'macOS — brew install gnupg, Linux — gnupg, Windows — Gpg4win.')
    ring = folder / 'vendor.gpg'
    common = [gpg, '--no-options', '--batch', '--homedir', folder, '--no-autostart',
              '--disable-dirmngr', '--no-auto-key-retrieve', '--no-auto-key-import']
    opts = dict(stdin=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=20)
    try:
        subprocess.run(common + ['--output', ring, '--dearmor', folder / 'key.asc'],
                       stdout=subprocess.DEVNULL, check=True, **opts)
        gpgv = _binary('gpgv')
        verifier = ([gpgv, '--homedir', folder, '--keyring', ring, '--status-fd', '1'] if gpgv else
                    common + ['--no-default-keyring', '--keyring', ring, '--status-fd', '1', '--verify'])
        status = subprocess.check_output(verifier + [folder / 'Release.gpg', folder / 'Release'], **opts)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError('Не удалось проверить подпись Release.gpg от Anthropic.') from exc
    lines = [line.split() for line in status.decode('ascii', 'replace').splitlines()
             if line.startswith('[GNUPG:] ')]
    signatures = [line for line in lines if line[1:2] == ['VALIDSIG']]
    if (len(signatures) != 1 or len(signatures[0]) < 11
            or signatures[0][-1] != FINGERPRINT
            or any(line[1] in ('BADSIG', 'ERRSIG', 'EXPSIG', 'EXPKEYSIG', 'REVKEYSIG')
                   for line in lines if len(line) > 1)):
        raise ValueError('Подпись индекса не соответствует ключу Anthropic.')


def _fields(record):
    fields = {}
    for line in record.splitlines():
        if line.startswith((' ', '\t')):
            if not fields:
                raise ValueError('Ошибка структуры индекса.')
            fields[key] += '\n' + line.strip()
            continue
        key, sep, value = line.partition(':')
        if not sep or not key or key in fields:
            raise ValueError('Повреждён индекс пакетов.')
        fields[key] = value.strip()
    return fields


def _index(record, arch):
    try:
        fields = _fields(record)
        published = parsedate_to_datetime(fields['Date'])
        expires = parsedate_to_datetime(fields['Valid-Until'])
        name = f'main/binary-{arch}/Packages'
        matches = [entry for line in fields['SHA256'].splitlines()
                   if len(entry := line.split()) == 3 and entry[-1] == name]
        now = datetime.now(timezone.utc)
        if (arch not in ARCHES or fields['Origin'] != 'Anthropic' or fields['Suite'] != 'stable'
                or fields['Codename'] != 'stable' or published > now + timedelta(minutes=10)
                or expires <= now or not timedelta() < expires - published <= timedelta(days=45)
                or len(matches) != 1 or not HASH.fullmatch(matches[0][0])
                or not 0 < int(matches[0][1]) <= MAX_INDEX):
            raise ValueError()
        return name, matches[0][0], int(matches[0][1]), expires
    except (KeyError, TypeError, ValueError, OverflowError) as exc:
        raise ValueError('Индекс Anthropic повреждён или устарел. Проверьте дату и время.') from exc


def version_key(version):
    if not isinstance(version, str) or not re.fullmatch(r'[0-9]{1,6}(?:\.[0-9]{1,6}){2}', version):
        raise ValueError('Некорректная версия Claude Desktop.')
    return tuple(map(int, version.split('.')))


def _filename(version, arch):
    version_key(version)
    if arch not in ARCHES:
        raise ValueError('Нужна архитектура arm64 или amd64.')
    return f'pool/main/c/claude-desktop/claude-desktop_{version}_{arch}.deb'


def _latest(text, arch, expires, minimum):
    matches = {}
    try:
        for record in re.split(r'\n\n+', text.strip()):
            item = _fields(record)
            if item['Package'] != 'claude-desktop' or item['Architecture'] != arch:
                continue
            v = item['Version']
            key = version_key(v)
            if (key in matches or item['Filename'] != _filename(v, arch)
                    or not HASH.fullmatch(item['SHA256']) or not 0 < int(item['Size']) <= MAX_PACKAGE):
                raise ValueError()
            matches[key] = Release(v, item['SHA256'], arch, APT + '/' + item['Filename'],
                                   int(item['Size']), expires)
        latest = max(matches)
    except (KeyError, ValueError) as exc:
        raise ValueError('Некорректный список пакетов Claude Desktop.') from exc
    if latest < max(version_key(MIN_VERSION), version_key(minimum)):
        raise ValueError('Сервер предложил более старую версию. Автоматический откат запрещён.')
    return matches[latest]


def latest_desktop(pair, arch, *, minimum=MIN_VERSION, cancel=None, progress=None):
    """Use the detached Release signature to authenticate Packages and its .deb digest."""
    if arch not in ARCHES:
        raise ValueError('Нужна архитектура arm64 или amd64.')
    with _tunnel(pair, cancel) as tunnel, tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        for url, name in ((VENDOR + '/key.asc', 'key.asc'),
                          (STABLE + '/Release', 'Release'),
                          (STABLE + '/Release.gpg', 'Release.gpg')):
            download_file(tunnel, url, folder / name, limit=128 * 1024, seconds=30)
        _verify(folder)
        name, sha, size, expires = _index((folder / 'Release').read_text('utf-8'), arch)
        file = download_file(tunnel, STABLE + '/' + name, folder / 'Packages', limit=size,
                             seconds=40, size=size, sha256=sha, progress=progress,
                             label='Индекс Claude Desktop')
        if progress:
            progress('Проверка версии…', 0, None)
        return _latest(file.read_text('utf-8'), arch, expires, minimum)


def fetch_desktop(pair, release, dest_path, *, cancel=None, progress=None):
    if (release.valid_until <= datetime.now(timezone.utc)
            or version_key(release.version) < version_key(MIN_VERSION)
            or release.url != APT + '/' + _filename(release.version, release.arch)
            or not HASH.fullmatch(release.sha256) or not 0 < release.size <= MAX_PACKAGE):
        raise ValueError('Неверные или устаревшие данные пакета. Проверьте обновления заново.')
    with _tunnel(pair, cancel) as tunnel:
        return download_file(tunnel, release.url, dest_path, limit=release.size,
                             size=release.size, sha256=release.sha256, progress=progress,
                             label='Claude Desktop ' + release.version)
