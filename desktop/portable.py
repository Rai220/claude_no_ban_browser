#!/usr/bin/env python3
"""Run the isolated Claude Desktop guest with a local browser as its display."""
import argparse
import os
from pathlib import Path
import signal
import subprocess as sp
import sys
import webbrowser

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import desktop
import mac_home
import runtime
import transport


class Workspace:
    """Mount only an explicitly selected project directory."""
    def __init__(self, pair, folder=None, writable=False):
        self.zone = mac_home.zone(pair)
        self.root = None
        self.mode = 'off'
        if folder is None:
            if writable:
                raise ValueError('Для --write нужна рабочая папка --workspace.')
            return
        path = Path(folder).expanduser().resolve(strict=True)
        if (not path.is_dir() or path.parent == path or path == Path.home().resolve()
                or path.drive.startswith('\\\\') or any(c in str(path) for c in ',"\r\n')):
            raise ValueError('Выберите отдельную локальную папку без запятых и кавычек.')
        self.root = path
        self.mode = 'rw' if writable else 'ro'

    def args(self):
        args = ['--env=MB_PORTABLE=1', '--env=GOOGLE_API_KEY=', '--tz=' + self.zone,
                '--env=TZ=' + self.zone]
        if self.root:
            args += ['--userns=keep-id:uid=1000,gid=1000',
                     f'--mount=type=bind,src={self.root},dst=/workspace,{self.mode},bind-nonrecursive']
        return args

    def check(self, meta, volume, test=False):
        allowed = {} if test else {'/home/claude': ('volume', volume, True)}
        if self.root and not test:
            allowed['/workspace'] = ('bind', str(self.root), self.mode == 'rw')
        for mount in meta['Mounts']:
            name = mount['Destination']
            kind = mount['Type']
            if kind == 'tmpfs':
                if name not in ('/tmp', '/run', '/var/tmp', '/dev/shm') and not (test and name == '/home/claude'):
                    return False
                continue
            source = mount.get('Name') if kind == 'volume' else mount.get('Source')
            if kind == 'bind' and self.root and os.name == 'nt':
                # Native Podman under WSL can report translated drive mounts.
                path = self.root.as_posix()
                if source in (path, '/mnt/' + path[0].lower() + path[2:]):
                    source = str(self.root)
            if allowed.pop(name, None) != (kind, source, mount.get('RW')):
                return False
        return not allowed


class Display:
    def __init__(self, share, manual):
        self.root = runtime.data_dir()
        self.share = share
        self.manual = manual

    @staticmethod
    def for_test(pair):
        return Display(Workspace(pair), True)

    def show(self, url):
        if self.manual:
            print('Откройте локальную ссылку в течение двух минут. Не передавайте её другим людям.')
            print(url, flush=True)
        elif not webbrowser.open(url, new=1, autoraise=True):
            raise RuntimeError('Не удалось открыть локальное окно. Повторите с --no-open.')
        print('Для выхода закройте вкладку или нажмите Ctrl+C в этом терминале.', flush=True)


def select_profile(name):
    if name:
        return transport.load_pair(name)
    pairs = transport.profiles()
    if len(pairs) == 1:
        return pairs[0]
    if not pairs:
        raise RuntimeError(transport.SERVER_HINT)
    if not sys.stdin.isatty():
        raise RuntimeError('Укажите --profile с точным именем SSH-профиля.')
    for n, row in enumerate(pairs, 1):
        print(f'{n}. {row["profile"]} · {row["country"] or "—"} · {row["timezone"]}')
    index = int(input('Номер профиля: '))
    if not 1 <= index <= len(pairs):
        raise ValueError('Нет такого профиля.')
    return pairs[index - 1]


def offer(profile, release, current):
    if not sys.stdin.isatty():
        if current:
            return False
        raise RuntimeError('Для первой установки выполните запуск с --update.')
    action = 'Обновить Claude Desktop с ' + current + ' до' if current else 'Скачать Claude Desktop'
    print(f'{action} {release.version} ({release.size / 2**20:.0f} МиБ) и зависимости через SSH «{profile}»?')
    return input('[д/N] ').strip().lower() in ('д', 'да', 'y', 'yes')


def run(opts):
    if opts.network_test and (opts.write or opts.workspace):
        raise ValueError('Сетевой тест использует только временный профиль без файлов.')
    pair = select_profile(opts.profile)
    display = Display(Workspace(pair, opts.workspace, opts.write), opts.no_open)
    display.root.mkdir(mode=0o700, parents=True, exist_ok=True)
    mode = 'test' if opts.network_test else 'check' if opts.check_update else 'update' if opts.update else 'launch'
    session = desktop.Desktop(pair, portable=display, test=opts.network_test)
    with (display.root / (session.name + '.lock')).open('a+b') as lock:
        try:
            runtime.claim(lock)
        except BlockingIOError:
            raise RuntimeError('Уже открыто окно этого профиля.') from None
        signal.signal(signal.SIGTERM, lambda *_: session.quit.set())
        try:
            if session.prepare(offer, mode) and mode in ('launch', 'test'):
                session.start()
        finally:
            session.close()


def main():
    runtime.console_utf8()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', help='Имя SSH-профиля minibrowser')
    parser.add_argument('--workspace', type=Path, help='Папка для /workspace, по умолчанию только чтение')
    parser.add_argument('--write', action='store_true', help='Разрешить изменение файлов в /workspace')
    parser.add_argument('--no-open', action='store_true', help='Показать приватную ссылку вместо открытия браузера')
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument('--check-update', action='store_true', help='Только проверить обновления через SSH')
    actions.add_argument('--update', action='store_true', help='Установить или обновить Desktop без открытия окна')
    actions.add_argument('--network-test', action='store_true', help='Проверить туннель и одноразовый профиль')
    try:
        run(parser.parse_args())
    except KeyboardInterrupt:
        return 130
    except (OSError, EOFError, ValueError, RuntimeError, KeyError, sp.SubprocessError) as exc:
        parser.exit(1, f'Запуск остановлен. {exc}\n')
    return 0


if __name__ == '__main__':
    sys.exit(main())
