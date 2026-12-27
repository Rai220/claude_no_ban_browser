"""Interactive Windows Claude Code, always inside a networkless AppContainer."""
import contextlib
import os
from pathlib import Path
import queue
import re
import shutil
import stat
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import bridge
import diagnostics
import download
import runtime
import transport
import win_release


class _Failure(RuntimeError):
    """Only constant, user-facing messages are printed in the terminal."""


def installed(pair):
    try:
        return win_release.path_for(pair) is not None
    except (OSError, RuntimeError, ValueError):
        return False


def install(pair, progress):
    def smoke(binary, version):
        _run(pair, binary, version=version)
    win_release.install(pair, progress, smoke)


def _directory(path):
    path.mkdir(mode=0o700, exist_ok=True)
    meta = path.lstat()
    if not stat.S_ISDIR(meta.st_mode) or getattr(meta, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise _Failure('Проверьте каталог данных Claude Code.')
    return path


def _workspace():
    # The launcher supplies the explicitly selected project as cwd. Never
    # grant a parent or the profile/installation directories to the client.
    path = Path(os.environ.get('MINIBROWSER_PROJECT', ''))
    if not path.is_absolute() or not path.is_dir():
        raise _Failure('Выберите папку проекта в minibrowser.')
    if path.drive.startswith('\\\\') or path == path.parent or path.resolve() != path:
        raise _Failure('Выберите отдельную локальную папку проекта.')
    home = Path.home().resolve()
    protected = [home / '.ssh', home / '.claude', home / 'AppData', runtime.data_dir().resolve(),
                 Path(tempfile.gettempdir()).resolve(), transport.BROWSER.resolve()]
    for name in ('MINIBROWSER_HOME', 'LOCALAPPDATA', 'APPDATA', 'SystemRoot', 'ProgramFiles', 'ProgramFiles(x86)'):
        if os.environ.get(name):
            protected.append(Path(os.environ[name]).resolve())
    if (path == home or path in home.parents or
            any(path.is_relative_to(folder) or folder.is_relative_to(path) for folder in protected)):
        raise _Failure('Выберите папку проекта отдельно от профилей, ключей и системных файлов.')
    return path


def _environment(pair, home, temp, helper):
    # No parent PATH, API keys, ssh-agent or ambient proxy settings.
    windows = Path(os.environ['SystemRoot'])
    if not windows.is_absolute() or windows.drive.startswith('\\\\') or ';' in str(windows):
        raise _Failure('Не найден системный каталог Windows.')
    system = windows / 'System32'
    search = [system, system / 'WindowsPowerShell/v1.0', windows]
    env = {
        'SystemRoot': str(windows), 'WINDIR': str(windows), 'SystemDrive': windows.drive,
        'COMSPEC': str(system / 'cmd.exe'), 'PATHEXT': '.COM;.EXE;.BAT;.CMD',
        'HOME': str(home), 'USERPROFILE': str(home),
        'HOMEDRIVE': home.drive, 'HOMEPATH': str(home)[len(home.drive):],
        'APPDATA': str(_directory(home / 'Roaming')), 'LOCALAPPDATA': str(_directory(home / 'Local')),
        'CLAUDE_CONFIG_DIR': str(_directory(home / '.claude')),
        'TEMP': str(temp), 'TMP': str(temp), 'TZ': pair['timezone'],
        'BROWSER': str(helper.parent / 'manual-login-only.exe'),
        'DISABLE_AUTOUPDATER': '1', 'DISABLE_UPDATES': '1',
        'CLAUDE_CODE_USE_POWERSHELL_TOOL': '1', 'CLAUDE_CODE_POWERSHELL_RESPECT_EXECUTION_POLICY': '1',
    }
    for var in ('ProgramFiles', 'ProgramFiles(x86)'):
        programs = Path(os.environ.get(var, ''))
        if not programs.is_absolute() or programs.drive.startswith('\\\\') or ';' in str(programs):
            continue
        env[var] = str(programs)
        if (programs / 'PowerShell/7/pwsh.exe').is_file():
            search.append(programs / 'PowerShell/7')
        git = programs / 'Git'
        if (git / 'cmd/git.exe').is_file():
            search.append(git / 'cmd')
            if (git / 'bin/bash.exe').is_file():
                env.setdefault('CLAUDE_CODE_GIT_BASH_PATH', str(git / 'bin/bash.exe'))
    env['PATH'] = ';'.join(map(str, search))
    return env


class _Online(threading.Event):
    """Do not resume this process tree on a reconnected SSH lease."""
    def __init__(self):
        super().__init__()
        self.lost = threading.Event()

    def clear(self):
        if self.is_set():
            self.lost.set()
        super().clear()

    def set(self):
        if not self.lost.is_set():
            super().set()


def _read_line(stream, limit, timeout):
    # Relay stdout becomes a binary protocol immediately after the port line.
    result = queue.SimpleQueue()

    def read():
        try:
            result.put(stream.readline(limit))
        except (OSError, ValueError):
            result.put(b'')

    threading.Thread(target=read, daemon=True).start()
    try:
        return result.get(timeout=timeout)
    except queue.Empty:
        raise _Failure('Истекло время ожидания ответа защищённого процесса Windows.') from None


def _active(tunnel, relay=None, link=None):
    tunnel.check()
    if (not tunnel.online.is_set() or tunnel.proc is None or tunnel.proc.poll() is not None
            or (relay is not None and relay.poll() is not None) or (link is not None and not link.is_alive())):
        raise _Failure('Канал SSH прерван. Сеанс Claude Code закрыт.')


def _wait(child, tunnel, relay, link, timeout=None):
    end = time.monotonic() + timeout if timeout else None
    while True:
        _active(tunnel, relay, link)
        code = child.poll()
        if code is not None:
            return code
        if end is not None and time.monotonic() >= end:
            raise _Failure('Истекло время проверки запуска Claude Code.')
        tunnel.online.lost.wait(.1)


def _session(guard, tunnel, binary, helper, temp, cwd, env, version):
    observed = threading.Event()

    def connected(host, port):
        if host == 'downloads.claude.ai' and port == 443:
            observed.set()

    _active(tunnel)
    relay = guard.start([str(helper), '--win-relay'], helper.parent, env, pipes=True)
    match = re.fullmatch(rb'PORT ([0-9]{1,5})\r?\n', _read_line(relay.stdout, 18, 15))
    if not match or not 0 < int(match[1]) <= 65535:
        raise _Failure('Не удалось открыть локальный прокси внутри изоляции Windows.')
    port = int(match[1])
    link = threading.Thread(target=bridge.serve, args=(relay, tunnel, connected),
                            kwargs={'ssh_only': True}, daemon=True)
    link.start()
    _active(tunnel, relay, link)
    probe = [str(helper), '--win-probe', str(port)]
    from win_guard import udp_check
    with udp_check(env) as settings, contextlib.closing(guard.start(probe, helper.parent, settings, pipes=True)) as child:
        if _wait(child, tunnel, relay, link, timeout=45) or not observed.is_set():
            raise _Failure('Windows не подтвердила изоляцию сети и работу прокси через SSH.')
    # Verify TLS through the same SSH lease, including server-side DNS.
    key = temp / 'check.asc'
    download.download_file(tunnel, win_release.PUBLIC_KEY, key, limit=128 * 1024, seconds=30)
    if not key.read_bytes().startswith(b'-----BEGIN PGP PUBLIC KEY BLOCK-----'):
        raise _Failure('Проверка HTTPS через SSH не прошла.')
    key.unlink()
    proxy = f'http://127.0.0.1:{port}'
    settings = dict(env, HTTP_PROXY=proxy, HTTPS_PROXY=proxy, ALL_PROXY=proxy,
                    NO_PROXY='localhost,127.0.0.1,::1', NODE_USE_ENV_PROXY='1')
    args = [str(binary)] + (['--version'] if version else [])
    _active(tunnel, relay, link)
    child = guard.start(args, cwd, settings, pipes=bool(version))
    code = _wait(child, tunnel, relay, link, timeout=30 if version else None)
    if version and (code or _read_line(child.stdout, 128, 3).strip().split(b' ', 1)[0] != version.encode('ascii')):
        raise _Failure('Версия Claude Code не подтверждена. Установка остановлена.')
    return code


def _browser():
    browser = Path(os.environ.get('MINIBROWSER_BIN', ''))
    if not browser.is_absolute() or browser != transport.BROWSER or not browser.is_file():
        raise _Failure('Не найден помощник minibrowser.')
    return browser


def _run(pair, binary, *, version=None, project=None):
    if sys.platform != 'win32':
        raise _Failure('Для этого запуска требуется Windows.')
    from win_guard import Guard

    root = runtime.data_dir() / 'windows-cli' / transport.identity(pair)
    if not binary.is_relative_to(root / 'releases') or binary.name != win_release.BINARY:
        raise _Failure('Проверьте локальную установку Claude Code.')
    browser = _browser()
    online, quit_event = _Online(), threading.Event()
    tunnel = transport.Tunnel(pair, quit_event, online)
    with tempfile.TemporaryDirectory(dir=root, prefix='bin-') as tools, \
            tempfile.TemporaryDirectory(dir=root, prefix='tmp-') as work:
        helper = Path(tools) / 'minibrowser.exe'
        shutil.copyfile(browser, helper)
        temp = Path(work)
        cwd = temp if version else project
        if cwd is None:
            raise _Failure('Выберите папку проекта в minibrowser.')
        home = _directory((temp if version else root) / 'home')
        env = _environment(pair, home, temp, helper)
        try:
            tunnel.start()
            _active(tunnel)
            with Guard() as guard:
                guard.grant(helper.parent)
                guard.check_null(helper, env)
                guard.grant(binary.parent)
                guard.grant(temp, write=True)
                if not version:
                    guard.grant(home, write=True)
                    cwd = guard.project(cwd)
                    print(f'Рабочая папка {project} открыта как {cwd} на время сеанса.', flush=True)
                return _session(guard, tunnel, binary, helper, temp, cwd, env, version)
        finally:
            quit_event.set()
            tunnel.stop()


def main(args):
    if len(args) != 2 or not args[1] or args[1] != os.environ.get('MINIBROWSER_EXPECT_STORE_ID'):
        raise _Failure('Выберите SSH-профиль в minibrowser заново.')
    _browser()
    project = _workspace()
    # This is a dedicated host process. Resolve GPG and SSH helpers outside
    # the project (older Windows Python searches cwd even with a fixed PATH).
    original = Path.cwd()
    try:
        os.chdir(HERE)
        return _interactive(args, project)
    finally:
        os.chdir(original)


def _interactive(args, project):
    pair = transport.load_pair(*args)
    binary = win_release.path_for(pair)
    if binary is None:
        raise _Failure('Сначала установите Claude Code в minibrowser.')
    print('Для входа скопируйте ссылку клавишей c и откройте её в профиле minibrowser «'
          + pair['profile'] + '». Если появится код, введите его здесь.', flush=True)
    return _run(pair, binary, project=project)


if __name__ == '__main__':
    runtime.console_utf8()
    try:
        result = main(sys.argv[1:])
    except KeyboardInterrupt:
        sys.exit(130)
    except Exception as exc:
        print(str(exc) if isinstance(exc, _Failure) else
              'Проверьте SSH-профиль, установку Claude Code и доступ к папке проекта.', file=sys.stderr)
        print(*diagnostics.describe(exc), sep='\n', file=sys.stderr)
        result = 1
    if result:
        print(f'Claude Code остановлен (код {result}).', file=sys.stderr)
        with contextlib.suppress(EOFError, KeyboardInterrupt):
            input('Нажмите Enter, чтобы закрыть окно…')
    sys.exit(result)
