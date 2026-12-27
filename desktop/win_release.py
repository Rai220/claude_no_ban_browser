"""Signed Windows x64 CLI releases. Execution belongs to the caller's isolated smoke callback."""
from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile

import download
import runtime
import transport

REPO = 'https://downloads.claude.ai/claude-code-releases'
PUBLIC_KEY = 'https://downloads.claude.ai/keys/claude-code.asc'
TARGET = 'win32-x64'
BINARY = 'claude.exe'
METADATA = ('key.asc', 'manifest.json', 'manifest.json.sig')
MAX_METADATA = 2 * 1024 ** 2
VERSION = re.compile(r'(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){2}')


@dataclass(frozen=True)
class Release:
    version: str
    checksum: str
    size: int
    rollback_index: int

    def __post_init__(self):
        if (not isinstance(self.version, str) or not VERSION.fullmatch(self.version)
                or not isinstance(self.checksum, str) or not download.HASH.fullmatch(self.checksum)
                or type(self.size) is not int or not 0 < self.size <= download.MAX_PACKAGE
                or type(self.rollback_index) is not int or self.rollback_index < 0):
            raise ValueError('Некорректные данные выпуска Claude Code для Windows x64.')


def _entry(path, *, directory=False, optional=False):
    """Never follow a link, junction, or multiply linked executable."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        if optional:
            return None
        raise
    if (getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or (directory and not stat.S_ISDIR(info.st_mode))
            or (not directory and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1))):
        raise RuntimeError('Недопустимый путь к файлам Claude Code.')
    return info


def _folder(pair, create=False):
    home = runtime.data_dir()
    root = home / 'windows-cli' / transport.identity(pair)
    for path in (home, root.parent, root, root / 'releases'):
        if _entry(path, directory=True, optional=True) is None:
            if not create:
                return None
            path.mkdir(mode=0o700, parents=path == home, exist_ok=True)
            _entry(path, directory=True)
    return root / 'releases'


def _read(file, limit=MAX_METADATA):
    if not 0 < _entry(file).st_size <= limit:
        raise ValueError('Некорректный размер метаданных Claude Code.')
    return file.read_bytes()


def _pin(folder):
    path = folder / 'active.json'
    if _entry(path, optional=True) is None:
        return None
    try:
        return Release(**json.loads(_read(path, 1024)))
    except (ValueError, TypeError) as exc:
        raise RuntimeError('Повреждена запись об установленной версии Claude Code.') from exc


def _manifest(folder, version):
    # Reuse the existing offline GPG verifier, its pinned Anthropic fingerprint
    # and an empty temporary keyring. Parse exactly the bytes it authenticated.
    manifest = _read(folder / 'manifest.json')
    with tempfile.TemporaryDirectory() as temp:
        check = Path(temp)
        (check / 'key.asc').write_bytes(_read(folder / 'key.asc'))
        (check / 'Release').write_bytes(manifest)
        (check / 'Release.gpg').write_bytes(_read(folder / 'manifest.json.sig'))
        download._verify(check)
    try:
        doc = json.loads(manifest)
        entry = doc['platforms'][TARGET]
        if doc['version'] != version or entry['binary'] != BINARY:
            raise ValueError()
        return Release(version, entry['checksum'].lower(), entry['size'], doc['rollbackIndex'])
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise ValueError('Не удалось проверить выпуск Claude Code для Windows x64.') from exc


def _latest(tunnel, stage):
    # "latest" is only an untrusted locator. No URL from a manifest is followed.
    hint = stage / 'latest'
    download.download_file(tunnel, REPO + '/latest', hint, limit=64, seconds=30)
    version = _read(hint, 64).decode('ascii').strip()
    if not VERSION.fullmatch(version):
        raise ValueError('Некорректная версия Claude Code.')
    for name in METADATA:
        url = PUBLIC_KEY if name == 'key.asc' else f'{REPO}/{version}/{name}'
        download.download_file(tunnel, url, stage / name, limit=MAX_METADATA, seconds=30)
    hint.unlink()
    return _manifest(stage, version)


def _binary(folder, release):
    path = folder / BINARY
    if _entry(path).st_size != release.size:
        raise ValueError('Размер Claude Code не совпал с подписанным манифестом.')
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    if digest.hexdigest() != release.checksum:
        raise ValueError('SHA-256 Claude Code не совпал с подписанным манифестом.')
    return path


def _verified(folder, release):
    _entry(folder, directory=True)
    if _manifest(folder, release.version) != release:
        raise ValueError('Локальная версия Claude Code не совпадает с подписанным выпуском.')
    return _binary(folder, release)


def path_for(pair):
    """Return only an authenticated binary. A local version marker is never sufficient."""
    folder = _folder(pair)
    if folder is None:
        return None
    active = _pin(folder)
    if active is None:
        return None
    try:
        return _verified(folder / active.version, active)
    except (ValueError, OSError) as exc:
        raise RuntimeError('Проверка установленного Claude Code не прошла.') from exc


def _prevent_downgrade(active, new):
    if active is None:
        return
    if (tuple(map(int, new.version.split('.'))) < tuple(map(int, active.version.split('.')))
            or new.rollback_index < active.rollback_index):
        raise RuntimeError('Сервер предложил более старый выпуск Claude Code. Обновление остановлено.')
    if active.version == new.version and active != new:
        raise RuntimeError('Данные уже установленного выпуска Claude Code изменились.')


def _publish(folder, temp, source, release):
    # Both directories and the pin are on one volume. Only the final atomic
    # replace changes the selected version. Old releases may still be running.
    pin = temp / 'active.json'
    with pin.open('xb') as stream:
        stream.write(json.dumps(asdict(release)).encode('ascii'))
        stream.flush()
        os.fsync(stream.fileno())
    dest = folder / release.version
    if source != dest:
        source.rename(dest)
    try:
        pin.replace(folder / 'active.json')
    except OSError:
        if source != dest:
            dest.rename(source)
        raise
    return dest / BINARY


def _online(tunnel):
    tunnel.check()
    if not tunnel.online.is_set():
        raise RuntimeError('SSH недоступен. Установка Claude Code остановлена.')


def install(pair, progress, smoke):
    """Install via the selected SSH profile. Only smoke may invoke the executable."""
    if not callable(smoke):
        raise ValueError('Для установки требуется проверка запуска.')
    folder = _folder(pair, create=True)
    lock_path = folder / 'install.lock'
    _entry(lock_path, optional=True)
    with lock_path.open('a+b') as lock:
        try:
            runtime.claim(lock)
        except BlockingIOError:
            raise RuntimeError('В этом профиле уже идёт установка Claude Code.') from None
        active = _pin(folder)
        if progress:
            progress('Проверка версии и подписи Claude Code через SSH…', 0, None)
        with tempfile.TemporaryDirectory(prefix='stage-', dir=folder) as tmp:
            temp = Path(tmp)
            candidate = temp / 'new'
            candidate.mkdir(mode=0o700)
            with download._tunnel(pair, None) as tunnel:
                release = _latest(tunnel, candidate)
                _prevent_downgrade(active, release)
                dest = folder / release.version
                if _entry(dest, directory=True, optional=True):
                    # An earlier process may have stopped between rename and pin.
                    path = _verified(dest, release)
                    if release == active:
                        return path
                    candidate = dest
                else:
                    url = f'{REPO}/{release.version}/{TARGET}/{BINARY}'
                    download.download_file(tunnel, url, candidate / BINARY, limit=release.size,
                                           size=release.size, sha256=release.checksum,
                                           progress=progress, label='Claude Code ' + release.version)
                    path = _binary(candidate, release)
                if progress:
                    progress('Проверяю установку Claude Code…', 0, None)
                _online(tunnel)
                if smoke(path, release.version) is False:
                    raise RuntimeError('Новый выпуск Claude Code не прошёл проверку запуска.')
                # Verify the on-disk files again before switching to the candidate.
                _verified(candidate, release)
                _online(tunnel)
            return _publish(folder, temp, candidate, release)
