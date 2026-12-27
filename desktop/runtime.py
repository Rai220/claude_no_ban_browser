"""Local Podman and minibrowser discovery for CLI and Desktop (standard library only)."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit

VM = 'podman-machine-default'


class DownloadProgress:
    """Throttle streaming byte counts, but always report new stages and completion."""
    def __init__(self, send):
        self.send = send
        self.last = None
        self.when = 0
        self.lock = threading.Lock()

    def __call__(self, label, downloaded, total):
        if type(downloaded) is not int or downloaded < 0:
            return
        if type(total) is not int or total <= 0 or downloaded > total:
            total = None
        with self.lock:
            now = time.monotonic()
            state = (label, downloaded, total)
            if state == self.last:
                return
            if (self.last and self.last[0] == label and self.last[2] == total
                    and downloaded != total and now - self.when < .20):
                return
            self.when, self.last = now, state
            self.send(label, downloaded, total)


def progress_text(label, downloaded, total):
    if total:
        return (f'{label} · {100 * downloaded // total}% · '
                f'{downloaded / 2**20:.1f} из {total / 2**20:.1f} МиБ')
    return f'{label} · {downloaded / 2**20:.1f} МиБ' if downloaded else label


def console_utf8():
    # Python -I ignores PYTHONUTF8; redirected Windows streams may use cp1252.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(encoding='utf-8', errors='replace')


def data_dir():
    if sys.platform == 'darwin':
        return Path.home() / 'Library/Application Support/minibrowser-desktop'
    if sys.platform == 'win32':
        return Path(os.environ['LOCALAPPDATA']) / 'minibrowser-desktop'
    return Path(os.environ.get('XDG_DATA_HOME') or Path.home() / '.local/share') / 'minibrowser-desktop'


def browser_binary():
    custom = os.environ.get('MINIBROWSER_BIN')
    if custom:
        path = Path(custom).expanduser()
        if not path.is_absolute():
            raise RuntimeError('MINIBROWSER_BIN должен содержать абсолютный путь.')
        return path
    if sys.platform == 'darwin':
        return Path('/Applications/minibrowser.app/Contents/MacOS/minibrowser')
    name = 'minibrowser.exe' if sys.platform == 'win32' else 'minibrowser'
    found = shutil.which(name)
    if found:
        return Path(found)
    return Path(__file__).resolve().parent.parent / 'target/release' / name


def _json(args, timeout=20):
    try:
        data = subprocess.check_output(args, stdin=subprocess.DEVNULL,
                                       stderr=subprocess.PIPE, timeout=timeout)
        return json.loads(data)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        raise RuntimeError('Проверьте Podman, локальную машину и права доступа.') from exc


def _windows_connection(vm, connections):
    # Podman on Windows translates drive paths itself. Keep that behaviour but
    # only use the named SSH connection to the inspected local rootless VM.
    name = vm['Name']
    cfg = vm['SSHConfig']
    for record in connections:
        if record.get('Name') != name:
            continue
        uri = urlsplit(record['URI'])
        if (uri.scheme == 'ssh' and uri.hostname in ('127.0.0.1', '::1', 'localhost')
                and uri.username and uri.username != 'root' and uri.password is None
                and uri.username == cfg.get('RemoteUsername') and uri.port == cfg.get('Port')
                and uri.path.startswith('/run/user/') and uri.path.endswith('/podman/podman.sock')):
            return name
    raise RuntimeError('Для Podman нужна локальная rootless-машина с подключением через loopback.')


def machine():
    """Return argv for the local Linux engine only; never inherit a remote destination."""
    for name in list(os.environ):
        if name.upper() in ('CONTAINER_HOST', 'CONTAINER_CONNECTION', 'CONTAINER_SSHKEY',
                            'DOCKER_HOST', 'PODMAN_HOST', 'PODMAN_CONNECTIONS_CONF'):
            os.environ.pop(name, None)
    podman = shutil.which('podman')
    if not podman:
        raise RuntimeError('Установите Podman и добавьте podman в PATH.')
    if sys.platform.startswith('linux'):
        args = [podman, '--remote=false']
    elif sys.platform in ('darwin', 'win32'):
        def inspect():
            try:
                records = _json([podman, 'machine', 'inspect', VM])
            except RuntimeError as exc:
                raise RuntimeError('Проверьте podman-machine-default в Podman Desktop. Если машины ещё нет, '
                                   'создайте её без прав root (podman machine init --rootful=false).') from exc
            if len(records) != 1 or records[0]['Name'] != VM or records[0]['Rootful']:
                raise RuntimeError('Нужна локальная машина podman-machine-default в режиме rootless.')
            return records[0]
        vm = inspect()
        if vm['State'] == 'stopped':
            subprocess.run([podman, 'machine', 'start', VM], check=True, timeout=120,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        for _ in range(60):
            vm = inspect()
            if vm['State'] == 'running':
                break
            time.sleep(.5)
        else:
            raise RuntimeError('Podman не запустился.')
        if sys.platform == 'darwin':
            sock = Path(vm['ConnectionInfo']['PodmanSocket']['Path'])
            if not sock.is_socket() or sock.stat().st_uid != os.getuid():
                raise RuntimeError('Локальный сокет Podman недоступен.')
            args = [podman, '--url', 'unix://' + str(sock)]
        else:
            connections = _json([podman, 'system', 'connection', 'list', '--format', 'json'])
            args = [podman, '--connection', _windows_connection(vm, connections)]
    else:
        raise RuntimeError('Поддерживаются macOS, Linux и Windows.')
    info = _json(args + ['info', '--format', 'json'])
    host = info.get('host', info.get('Host', {}))
    security = host.get('security', host.get('Security', {}))
    if (host.get('os', host.get('OS')) != 'linux'
            or security.get('rootless', security.get('Rootless')) is not True):
        raise RuntimeError('Требуется rootless Podman с Linux-контейнерами.')
    return args


def claim(file):
    """Claim a single open session; the OS releases the lock on process death."""
    if os.name == 'nt':
        import msvcrt
        file.seek(0)
        try:
            msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            raise BlockingIOError('Session already running') from exc
    else:
        import fcntl
        fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
