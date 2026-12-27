"""Narrow interface between the local browser toolbar and the two installers."""
import json
import os
from pathlib import Path
import subprocess as sp
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import runtime
import desktop
import portable
import transport
import updates
import download
import app_terminal

# cli/guest.py and desktop/guest/ share a name. Only expose the CLI directory
# while importing the launcher and its build module.
_host_path = sys.path.copy()
try:
    sys.path.insert(0, str(HERE.parent / 'cli'))
    import launch
finally:
    sys.path[:] = _host_path

ACTIONS = {'status', 'install-desktop', 'install-cli', 'open-desktop', 'open-cli'}
PRESETS = {'US': 'us', 'AE': 'uae'}


def native_app():
    if sys.platform != 'darwin' or os.environ.get('MINIBROWSER_HOME'):
        return None
    app = Path.home() / 'Applications/Claude US.app'
    if (app.is_symlink() or not (app / 'Contents/Resources/updates.py').is_file()
            or not (desktop.DATA / 'enabled').is_file()):
        return None
    sp.run(['/usr/bin/codesign', '--verify', '--deep', '--strict', app], check=True,
           timeout=20, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    return app


def cli_installed(vm, pair):
    image = launch.image_id(vm)
    if not image:
        return False
    dist = 'mb-cli-' + transport.identity(pair) + '-dist'
    if sp.run(vm + ['volume', 'exists', dist], timeout=10, stdout=sp.DEVNULL).returncode:
        return False
    # Read the version pointer in a networkless guest. No project, home or CLI execution.
    cmd = vm + ['run', '--rm', '--pull=never', '--network=none', '--read-only',
                '--cap-drop=all', '--security-opt=no-new-privileges', '--http-proxy=false',
                '--userns=keep-id:uid=1000,gid=1000', '--user=1000:1000',
                '--volume=' + dist + ':/opt/cli:ro', '--entrypoint=/usr/bin/python3', image,
                '-IB', '-c', 'import sys; sys.path.insert(0,"/opt"); import guest; sys.exit(not guest.installed())']
    return sp.run(cmd, timeout=30, stdin=sp.DEVNULL, stdout=sp.DEVNULL).returncode == 0


def desktop_paths(native):
    if native:
        return desktop.DATA, native / 'Contents/Resources'
    data = runtime.data_dir()
    return data, data


def run(action, name, store_id, emit):
    if action not in ACTIONS or not store_id:
        raise RuntimeError('Неизвестная команда приложений.')
    pair = transport.load_pair(name, store_id)
    preset = PRESETS.get(pair['country'])
    if action.endswith('-cli') and not preset:
        raise RuntimeError('Для Claude Code выберите профиль с проверкой страны US или AE.')
    emit(message='Проверяю локальное окружение Podman…')
    vm = runtime.machine()
    native = native_app()
    data, bundled = desktop_paths(native)

    if action == 'status':
        root, _, _, _ = updates.resolve(vm, data / 'releases', bundled)
        message = '' if download._binary('gpg') else 'Для установки Desktop нужен GnuPG (Windows — Gpg4win).'
        emit(done=True, message=message, desktop=bool(root), cli=bool(preset and cli_installed(vm, pair)))
        return
    if action == 'install-cli':
        emit(message='Устанавливаю Claude Code через SSH. Первая сборка может занять несколько минут…')
        launch.build.PIN.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        with (launch.build.PIN.parent / 'install.lock').open('a+b') as lock:
            runtime.claim(lock)
            if launch.main([preset, '--profile', name, '--update']) or not cli_installed(vm, pair):
                raise RuntimeError('Не удалось установить Claude Code. Проверьте Podman и соединение SSH.')
        emit(done=True, cli=True, message='Claude Code готов. Откройте терминал для входа.')
        return
    if action == 'open-cli':
        if not cli_installed(vm, pair):
            raise RuntimeError('Сначала установите Claude Code для этого профиля.')
        app_terminal.open_cli(name, store_id, preset)
        emit(done=True, cli=True, message='Запрошено открытие терминала Claude Code.')
        return
    if action == 'open-desktop' and native:
        sp.run(['/usr/bin/open', '-n', native, '--args', '--profile', name, store_id],
               check=True, timeout=20)
        emit(done=True, message='Запускаю Claude US с выбранным профилем.')
        return

    class Window(portable.Display):
        def show(self, url):
            super().show(url)
            emit(done=True, desktop=True, message='Claude Desktop открыт. Для выхода закройте локальную вкладку.')

    def progress(line):
        if line.startswith('STATUS '):
            emit(message=line[7:])

    desktop.say = progress
    display = None if native else Window(portable.Workspace(pair), False)
    session = desktop.Desktop(pair, portable=display, test=False)
    session.root = bundled
    data.mkdir(parents=True, mode=0o700, exist_ok=True)
    with (data / (session.name + '.lock')).open('a+b') as lock:
        runtime.claim(lock)
        try:
            # Opening uses the installed image. Updates require the separate Install action.
            installing = action == 'install-desktop'
            if not session.prepare(None, mode='update' if installing else 'test'):
                raise RuntimeError('Нет готового образа Claude Desktop.')
            if installing:
                emit(done=True, desktop=True, message='Claude Desktop готов к запуску.')
            else:
                session.start()
        finally:
            session.close()


def main():
    runtime.console_utf8()
    # Only structured status messages can reach the browser. Keep external
    # command output, login URLs, local paths and guest logs out of the UI.
    pipe = os.fdopen(os.dup(1), 'w', encoding='utf-8', buffering=1)
    os.dup2(2, 1)
    finished = False

    def emit(*, done=False, **fields):
        nonlocal finished
        if finished:
            return
        try:
            print(json.dumps(dict(done=done, **fields)), file=pipe, flush=True)
        except BrokenPipeError:
            pass
        finished = done

    try:
        run(*sys.argv[1:], emit=emit)
    except BlockingIOError:
        emit(done=True, error=True, message='Приложение или его установщик уже открыт. Завершите его и повторите.')
    except RuntimeError as exc:
        emit(done=True, error=True, message=str(exc)[:480])
    except (OSError, ValueError, sp.SubprocessError):
        emit(done=True, error=True, message='Проверьте доступность Podman, SSH и свободное место на диске.')
    finally:
        pipe.close()


if __name__ == '__main__':
    main()
