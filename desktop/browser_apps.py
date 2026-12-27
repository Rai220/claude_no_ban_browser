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
import diagnostics
import app_terminal
import win_cli

# cli/guest.py and desktop/guest/ share a name. Only expose the CLI directory
# while importing the launcher and its build module.
_host_path = sys.path.copy()
try:
    sys.path.insert(0, str(HERE.parent / 'cli'))
    import launch
finally:
    sys.path[:] = _host_path

ACTIONS = {'status', 'install-desktop', 'install-cli', 'open-desktop', 'open-cli', 'open-project',
           'install-native', 'open-native'}
PRESETS = {'US': 'us', 'AE': 'uae'}

# Fixed tokens only. Display labels can include user data.
STAGES = (
    ('Проверяю локальное', 'podman-preflight'),
    ('Устанавливаю Claude Code', 'cli-setup'),
    ('Проверяю Claude Code для Windows', 'windows-cli'),
    ('Проверяю версию через SSH', 'desktop-metadata'),
    ('Скачиваю Claude Desktop', 'desktop-download'),
    ('Индекс Claude Desktop', 'desktop-index'),
    ('Проверка версии', 'verify-release'),
    ('Готовлю зависимости', 'dependencies'),
    ('Базовая система Debian', 'debian-rootfs'),
    ('Индекс Debian', 'debian-index'),
    ('Подпись Debian', 'debian-release'),
    ('Проверка индексов Debian', 'apt-verify'),
    ('Пакеты Debian', 'debian-packages'),
    ('Повторная сборка внутри Podman', 'build-vm'),
    ('Сборка образа', 'build'),
    ('Собираю окружение Claude Code', 'cli-build'),
    ('Проверяю установку Claude Code', 'cli-postcheck'),
    ('Подключаюсь к туннелю', 'ssh-connect'),
    ('Проверяю изоляцию', 'network-isolation'),
    ('Проверяю HTTPS', 'ssh-https'),
    ('Проверяю новую версию', 'desktop-smoke'),
    ('Проверяю Podman', 'image-check'),
    ('Запускаю Claude Desktop', 'desktop-start'),
    ('Claude Code ', 'cli-download'),
    ('Claude Desktop ', 'desktop-download'),
)


class Report:
    def __init__(self):
        self.previous = None

    def line(self, message, downloaded=None, total=None):
        stage = next((name for prefix, name in STAGES if message.startswith(prefix)), None)
        if not stage:
            return None
        count = downloaded if type(downloaded) is int and downloaded >= 0 else 0
        size = total if type(total) is int and total >= count and total > 0 else 0
        step = count * 10 // size if size else count // (16 * 1024 * 1024)
        mark = (stage, size, step)
        if self.previous == mark:
            return None
        self.previous = mark
        volume = f' bytes={count}/{size or "?"}' if size or count else ''
        return 'stage=' + stage + volume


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
    return sp.run(cmd, timeout=90, stdin=sp.DEVNULL, stdout=sp.DEVNULL).returncode == 0


def desktop_paths(native):
    if native:
        return desktop.DATA, native / 'Contents/Resources'
    data = runtime.data_dir()
    return data, data


def run(action, name, store_id, emit):
    if action not in ACTIONS or not store_id:
        raise RuntimeError('Неизвестная команда приложений.')
    pair = transport.load_pair(name, store_id)
    on_download = runtime.DownloadProgress(
        lambda label, current, total: emit(message=label, downloaded=current, total=total))
    preset = PRESETS.get(pair['country'])
    if (action.endswith('-cli') or action == 'open-project') and not preset:
        raise RuntimeError('Для Claude Code выберите профиль с проверкой страны US или AE.')
    if action.endswith('-native'):
        if sys.platform != 'win32':
            raise RuntimeError('Нативный запуск доступен на Windows.')
        if action == 'install-native':
            emit(message='Устанавливаю Claude Code для Windows через SSH…')
            win_cli.install(pair, on_download)
            emit(done=True, native=True, message='Готово. Нажмите «Открыть проект…» и выберите папку.')
        else:
            if not win_cli.installed(pair):
                raise RuntimeError('Сначала установите Claude Code для Windows.')
            app_terminal.open_cli(name, store_id, preset, native=True,
                                  project=os.environ.get('MINIBROWSER_PROJECT'))
            emit(done=True, native=True, message='Запрошен запуск Windows-терминала. Дождитесь проверки SSH.')
        return
    if action == 'status' and sys.platform == 'win32':
        emit(native=win_cli.installed(pair), message='Проверяю Claude Code для Windows…')
    emit(message='Проверяю локальное окружение Podman…')
    try:
        vm = runtime.machine()
    except (RuntimeError, OSError, sp.SubprocessError) as exc:
        if sys.platform != 'win32' or action != 'status':
            raise
        for line in diagnostics.describe(exc):
            emit(message='', diagnostic=line)
        emit(done=True, message='Podman недоступен для Desktop и Linux CLI. '
             'Claude Code для Windows можно использовать без Podman.', cli=False, desktop=False)
        return
    native = native_app()
    data, bundled = desktop_paths(native)

    if action == 'status':
        root, _, _, _ = updates.resolve(vm, data / 'releases', bundled)
        message = '' if download._binary('gpg') else 'Для Desktop и нативного Claude Code нужен GnuPG (Windows — Gpg4win).'
        emit(done=True, message=message, desktop=bool(root), cli=bool(preset and cli_installed(vm, pair)))
        return
    if action == 'install-cli':
        emit(message='Устанавливаю Claude Code через SSH. Первая сборка может занять несколько минут…')
        launch.build.PIN.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        with (launch.build.PIN.parent / 'install.lock').open('a+b') as lock:
            runtime.claim(lock)
            code = launch.main([preset, '--profile', name, '--update'], progress=on_download)
            if code:
                emit(message='', diagnostic=f'cli_exit={int(code)}')
                raise RuntimeError('Не удалось установить Claude Code. Откройте журнал установки.')
            emit(message='Проверяю установку Claude Code…')
            if not cli_installed(vm, pair):
                raise RuntimeError('Установка завершена, но проверить Claude Code не удалось. Нажмите «Проверить снова».')
        emit(done=True, cli=True, message='Claude Code готов. Откройте терминал для входа.')
        return
    if action in ('open-cli', 'open-project'):
        if not cli_installed(vm, pair):
            raise RuntimeError('Сначала установите Claude Code для этого профиля.')
        if action == 'open-project':
            app_terminal.open_cli(name, store_id, preset, project=os.environ['MINIBROWSER_PROJECT'])
        else:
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
            if not session.prepare(None, mode='update' if installing else 'test', progress=on_download):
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
    report = Report()

    def emit(*, done=False, **fields):
        nonlocal finished
        if finished:
            return
        if not done and 'diagnostic' not in fields:
            fields['diagnostic'] = report.line(fields.get('message', ''), fields.get('downloaded'), fields.get('total'))
        try:
            print(json.dumps(dict(done=done, **fields)), file=pipe, flush=True)
        except BrokenPipeError:
            pass
        finished = done

    try:
        if sys.argv[1].startswith('install-'):
            for line in diagnostics.environment():
                emit(message='', diagnostic=line)
        run(*sys.argv[1:], emit=emit)
    except Exception as exc:
        for line in diagnostics.describe(exc):
            emit(message='', diagnostic=line)
        if isinstance(exc, BlockingIOError):
            message = 'Приложение или его установщик уже открыт. Завершите его и повторите.'
        elif isinstance(exc, RuntimeError):
            message = str(exc)[:480]
        else:
            message = 'Не удалось завершить операцию. Откройте журнал установки.'
        emit(done=True, error=True, message=message)
    finally:
        pipe.close()


if __name__ == '__main__':
    main()
