"""Local Podman and minibrowser discovery for CLI and Desktop (standard library only)."""
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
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
    _require_rootless(_json(args + ['info', '--format', 'json']))
    return args


def _require_rootless(info):
    host = info.get('host', info.get('Host', {}))
    security = host.get('security', host.get('Security', {}))
    if (host.get('os', host.get('OS')) != 'linux'
            or security.get('rootless', security.get('Rootless')) is not True):
        raise RuntimeError('Требуется rootless Podman с Linux-контейнерами.')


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


def _build_args(tag):
    # The fallback runs through a shell in the local VM. No host paths, user
    # options or unvalidated tags are ever put into that command.
    if not re.fullmatch(r'localhost/[a-z0-9][a-z0-9_-]{0,62}:[a-z0-9][a-z0-9._-]{0,127}', tag):
        raise ValueError('Недопустимое имя локального образа Podman.')
    return ['build', '--network=none', '--pull=never', '--http-proxy=false',
            '-t', tag, '-f', 'Containerfile', '.']


def _machine_target(podman):
    """Recheck the destination before sending anything to the local SSH shell."""
    invalid = 'Не удалось подтвердить локальную rootless-машину Podman. Сборка остановлена.'
    machines = _json([podman, 'machine', 'inspect', VM])
    if not isinstance(machines, list) or len(machines) != 1 or not isinstance(machines[0], dict):
        raise RuntimeError(invalid)
    machine = machines[0]
    cfg = machine.get('SSHConfig')
    if (machine.get('Name') != VM or machine.get('State') != 'running'
            or machine.get('Rootful') is not False or not isinstance(cfg, dict)):
        raise RuntimeError(invalid)
    user = cfg.get('RemoteUsername')
    if not isinstance(user, str) or not re.fullmatch('[A-Za-z_][A-Za-z0-9_-]{0,63}', user) or user.lower() == 'root':
        raise RuntimeError(invalid)
    rows = _json([podman, 'system', 'connection', 'list', '--format', 'json'])
    if not isinstance(rows, list):
        raise RuntimeError(invalid)
    matches = [row for row in rows if isinstance(row, dict) and row.get('Name') == VM]
    if len(matches) != 1 or not isinstance(matches[0].get('URI'), str):
        raise RuntimeError(invalid)
    _windows_connection(machine, matches)
    record = matches[0]
    uri = urlsplit(record['URI'])
    uid = re.fullmatch(r'/run/user/([1-9][0-9]{0,9})/podman/podman\.sock', uri.path)
    if (not uid or not uri.port or uri.query or uri.fragment or not cfg.get('IdentityPath')
            or not isinstance(cfg['IdentityPath'], str) or not isinstance(record.get('Identity'), str)
            or os.path.normcase(record['Identity']) != os.path.normcase(cfg['IdentityPath'])):
        raise RuntimeError(invalid)
    shell = [podman, 'machine', 'ssh', '--username', user, VM]
    remote = _json([podman, '--connection', VM, 'info', '--format', 'json'])
    local = _json(shell + ['/usr/bin/podman --remote=false info --format json'])
    for info in (remote, local):
        if not isinstance(info, dict) or not all(isinstance(info.get(k), dict) for k in ('host', 'store')):
            raise RuntimeError(invalid)
        _require_rootless(info)
    for section, field in (('host', 'hostname'), ('store', 'graphRoot'), ('store', 'runRoot')):
        value = remote.get(section, {}).get(field)
        if not value or value != local.get(section, {}).get(field):
            raise RuntimeError(invalid)
    return shell, uid[1]


def _archive_context(context, stream):
    """Only relative, regular files and directories from a private build stage."""
    root = context.lstat()
    if not stat.S_ISDIR(root.st_mode) or getattr(root, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError('Каталог сборки не должен быть ссылкой.')
    with tarfile.open(fileobj=stream, mode='w') as archive:
        for path in context.rglob('*'):
            meta = path.lstat()
            name = path.relative_to(context).as_posix()
            if (getattr(meta, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
                    or not re.fullmatch(r'[a-zA-Z0-9_+~./-]+', name)
                    or any(p.startswith('.') for p in name.split('/'))):
                raise ValueError('Недопустимый путь в каталоге сборки.')
            entry = tarfile.TarInfo(name)
            if stat.S_ISDIR(meta.st_mode):
                entry.type, entry.mode = tarfile.DIRTYPE, 0o755
                archive.addfile(entry)
            elif stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1:
                entry.size = meta.st_size
                entry.mode = 0o755 if name == 'browser' else 0o644
                with path.open('rb') as source:
                    archive.addfile(entry, source)
            else:
                raise ValueError('В каталоге сборки не допускаются ссылки и специальные файлы.')
    stream.seek(0)


def _machine_build(podman, tag, context):
    args = _build_args(tag)
    # Build on the VM's Linux filesystem rather than a Windows drive mount.
    # Extract explicitly: podman build - can lose nested COPY sources.
    with tempfile.TemporaryFile() as stream:
        _archive_context(context, stream)
        shell, uid = _machine_target(podman)
        script = """set -eu
export PATH=/usr/bin:/bin
test "$(id -u)" = %s
test "$(/usr/bin/podman --remote=false info --format '{{.Host.Security.Rootless}}')" = true
umask 077
work=$(mktemp -d /var/tmp/minibrowser-build.XXXXXXXXXX)
trap 'cd /; rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
cd "$work"
umask 022
tar --no-same-owner -xf -
/usr/bin/podman --remote=false %s </dev/null
""" % (uid, ' '.join(args))
        subprocess.run(shell + [script], check=True, stdin=stream, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def build_image(vm, tag, context, *, progress=None):
    """Build offline, retrying a failed Windows remote build inside the same VM."""
    args = _build_args(tag)
    root = Path(context).absolute()
    try:
        subprocess.run(vm + args, check=True, cwd=root, stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except subprocess.CalledProcessError as first:
        if (sys.platform != 'win32' or first.returncode != 125
                or vm[1:] != ['--connection', VM] or not Path(vm[0]).is_absolute()):
            raise
        if progress:
            progress('Повторная сборка внутри Podman…', 0, None)
        try:
            _machine_build(vm[0], tag, root)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, tarfile.TarError) as retry:
            raise retry from first
