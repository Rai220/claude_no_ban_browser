"""Desktop installation and activation. Keep both the viewer and the image pin together."""
import json
from pathlib import Path
import re
import secrets
import subprocess as sp
import tarfile
import tempfile

import build_portable
import deps
import download
import runtime


def installed(vm, root):
    """Only consider a local pin usable when the corresponding image still exists."""
    try:
        image = (root / 'image-id').read_text('ascii').strip()
        if not re.fullmatch('[0-9a-f]{64}', image) or not (root / 'viewer/core/rfb.js').is_file():
            return False
    except (FileNotFoundError, UnicodeError):
        return False
    result = sp.run(vm + ['image', 'exists', image], timeout=15, stdin=sp.DEVNULL,
                    stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    if result.returncode not in (0, 1):
        raise RuntimeError('Не удалось проверить наличие образа Podman.')
    return result.returncode == 0


def resolve(vm, folder, bundled):
    """Find the latest usable installation, including a pre-updater local build."""
    pointer = folder / 'active.json'
    records = []
    if pointer.exists():
        records = json.loads(pointer.read_text('ascii'))
        if not isinstance(records, list) or len(records) not in (1, 2):
            raise RuntimeError('Ошибка чтения версий Claude Desktop.')
    minimum = download.MIN_VERSION
    for record in records:
        if (not isinstance(record, dict) or not isinstance(record.get('id'), str)
                or not re.fullmatch('[0-9a-f]{32}', record['id'])):
            raise RuntimeError('Ошибка чтения каталога Claude Desktop.')
        version = record.get('version')
        minimum = max(minimum, version, key=download.version_key)
        root = folder / record['id']
        if not root.is_symlink() and installed(vm, root):
            return root, version, minimum, [record]
    if installed(vm, bundled):
        return bundled, build_portable.VERSION, minimum, []
    return None, '', minimum, []


def install(vm, pair, folder, release, previous, smoke, cancel, say, *, progress=None):
    name = secrets.token_hex(16)
    with tempfile.TemporaryDirectory(prefix='stage-', dir=folder) as tmp:
        stage = Path(tmp)
        root = stage / 'candidate'
        say('STATUS Скачиваю Claude Desktop ' + release.version + ' через SSH…')
        package = stage / 'claude.deb'
        download.fetch_desktop(pair, release, package, cancel=cancel, progress=progress)
        say('STATUS Готовлю зависимости через SSH и собираю образ без сети…')
        build_portable.build(package, root, lambda: vm, pair, release, cancel=cancel, progress=progress)
        if not installed(vm, root) or cancel.is_set():
            raise RuntimeError('Сборка не завершена.')
        say('STATUS Проверяю новую версию во временном профиле…')
        smoke(root)
        if cancel.is_set():
            raise RuntimeError('Установка отменена.')
        # A crash before the final replace leaves the previous selection in force.
        pointer = stage / 'active.json'
        pointer.write_text(json.dumps([{'id': name, 'version': release.version}, *previous]), 'ascii')
        root.rename(folder / name)
        pointer.replace(folder / 'active.json')
    say('STATUS Claude Desktop ' + release.version + ' установлен.')
    return folder / name


def prepare(pair, data, bundled, offer, smoke, cancel, say, *, mode='launch', progress=None):
    folder = data / 'releases'
    if folder.is_symlink():
        raise RuntimeError('Проверьте каталог версий Claude Desktop.')
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (folder / 'update.lock').open('a+b') as lock:
        try:
            runtime.claim(lock)
        except BlockingIOError:
            raise RuntimeError('В другом окне идёт установка или проверка версии. Повторите запуск позже.') from None
        vm = runtime.machine()
        root, version, minimum, previous = resolve(vm, folder, bundled)
        if mode == 'test':
            if not root:
                raise RuntimeError('Откройте Claude Desktop для первой установки через SSH.')
            return root
        say('STATUS Проверяю версию через SSH · ' + pair['profile'] + '…')
        try:
            release = download.latest_desktop(pair, deps.architecture(vm), minimum=minimum,
                                               cancel=cancel, progress=progress)
            if cancel.is_set():
                return None
            if mode in ('check', 'update'):
                say(f'Claude Desktop · {pair["profile"]} · установлено {version or "—"}, доступно {release.version}')
                if mode == 'check':
                    return None
            if root and download.version_key(release.version) <= download.version_key(version):
                return root
            if mode != 'update' and not offer(pair['profile'], release, version):
                return root
            if cancel.is_set():
                return None
            return install(vm, pair, folder, release, previous, smoke, cancel, say, progress=progress)
        except (OSError, ValueError, RuntimeError, sp.SubprocessError, tarfile.TarError) as exc:
            if cancel.is_set():
                return None
            detail = str(exc) if isinstance(exc, (ValueError, RuntimeError)) else 'Проверьте Podman и подключение SSH.'
            if mode != 'launch' or not root:
                raise RuntimeError('Не удалось проверить или установить Claude Desktop. ' + detail) from exc
            say(f'NOTICE Обновление не выполнено. Открываю версию {version}. {detail}')
            return root
