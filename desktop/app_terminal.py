"""Open the bundled CLI in an interactive system terminal for one SSH profile."""
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess as sp
import sys
import tempfile

import runtime


CLI = Path(__file__).resolve().parent.parent / 'cli' / 'launch.py'
TERMINALS = (('gnome-terminal', '--'), ('konsole', '-e'), ('xfce4-terminal', '-x'),
             ('x-terminal-emulator', '-e'), ('xterm', '-e'))


def _mac_terminal(argv):
    # LaunchServices does not forward our environment to an existing Terminal.
    # A private, self-removing file carries only the fixed, quoted invocation.
    script = tempfile.NamedTemporaryFile(suffix='.command', delete=False)
    path = Path(script.name)
    try:
        with script:
            script.write(('#!/bin/sh\n/bin/rm -f "$0"\nexec ' + shlex.join(argv) + '\n').encode())
            path.chmod(0o700)
        sp.run(['/usr/bin/open', '-a', '/System/Applications/Utilities/Terminal.app', str(path)],
               check=True, timeout=15, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def open_cli(profile: str, store_id: str, preset: str, *, project=None, native=False) -> None:
    if ((not native and preset not in ('us', 'uae')) or not isinstance(profile, str) or not isinstance(store_id, str)
            or not re.fullmatch('[A-Za-z0-9_][A-Za-z0-9_-]{0,39}', profile)
            or not re.fullmatch('[0-9a-fA-F]{32}|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}', store_id)):
        raise RuntimeError('Выберите действующий SSH-профиль США или ОАЭ.')
    browser = Path(os.environ.get('MINIBROWSER_BIN', ''))
    if not browser.is_absolute() or not browser.is_file() or not CLI.is_file():
        raise RuntimeError('Не найдены компоненты minibrowser и Claude Code. Проверьте установку.')
    settings = {'MINIBROWSER_BIN': str(browser), 'MINIBROWSER_EXPECT_STORE_ID': store_id}
    data = os.environ.get('MINIBROWSER_CLI_DATA') or runtime.data_dir() / 'cli'
    settings['MINIBROWSER_CLI_DATA'] = os.path.abspath(data)
    if os.environ.get('MINIBROWSER_HOME'):
        settings['MINIBROWSER_HOME'] = os.path.abspath(os.environ['MINIBROWSER_HOME'])
    python = Path(sys.executable)
    if sys.platform == 'win32' and python.name.lower() == 'pythonw.exe':
        python = python.with_name('python.exe')
    if not python.is_absolute() or not python.is_file():
        raise RuntimeError('Не найден консольный Python 3. Проверьте установку Python.')
    argv = [str(python), '-IB', str(CLI), preset, '--profile', profile]
    if project is not None:
        project = Path(project)
        if not project.is_absolute() or not project.is_dir() or project == project.parent:
            raise RuntimeError('Выберите отдельную локальную папку проекта.')
        argv += ['--project', str(project)]
    if native:
        if sys.platform != 'win32' or project is None:
            raise RuntimeError('Для Claude Code Windows выберите папку проекта.')
        settings['MINIBROWSER_PROJECT'] = str(project)
        argv = [str(python), '-IB', str(Path(__file__).with_name('win_cli.py')), profile, store_id]
    try:
        if sys.platform == 'win32':
            sp.Popen(argv, creationflags=sp.CREATE_NEW_CONSOLE, env={**os.environ, **settings})
            return
        # A terminal server may predate the launcher and have a different profile root.
        cmd = ['/usr/bin/env', '-u', 'MINIBROWSER_HOME', *(f'{k}={v}' for k, v in settings.items()), *argv]
        if sys.platform == 'darwin':
            _mac_terminal(cmd)
            return
        if sys.platform.startswith('linux'):
            for name, flag in TERMINALS:
                program = shutil.which(name)
                if program:
                    sp.Popen([program, flag, *cmd], start_new_session=True,
                             stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
                    return
            raise RuntimeError('Установите терминал, например GNOME Terminal, Konsole или xterm.')
        raise RuntimeError('Поддерживаются macOS, Linux и Windows.')
    except (OSError, sp.SubprocessError):
        raise RuntimeError('Не удалось открыть терминал для Claude Code.') from None
