"""Run Claude Code only inside a local rootless guest using one minibrowser SSH lease."""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess as sp
import sys
import threading
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'desktop')]
import bridge
from build import PIN
from runtime import console_utf8, machine
import transport

PRESETS = {'us': ('us_harness', 'US'), 'uae': ('uae_harness', 'AE')}
CLI = ['/usr/bin/python3', '-IB', '/opt/guest.py']
CHECK = ['/usr/bin/python3', '-IB', '/opt/check.py']
HELP = """claude_us | claude_uae
  [--profile NAME] --network-test
  [--profile NAME] --install VERSION
  [--profile NAME] [--project DIR | --project-ro DIR] [--] [Claude Code arguments]"""


@dataclass
class Options:
    preset: str
    profile: str
    mode: str
    args: list[str]
    project: Path | None = None
    readonly: bool = True


def options(args: list[str]) -> Options:
    if not args or args[0] not in PRESETS:
        raise ValueError(HELP)
    preset, rest = args[0], args[1:]
    profile = os.environ.get(f'CLAUDE_{preset.upper()}_PROFILE') or PRESETS[preset][0]
    project, readonly = None, True
    while rest and rest[0] in ('--profile', '--project', '--project-ro'):
        if len(rest) < 2 or not rest[1]:
            raise ValueError(HELP)
        flag, value, *rest = rest
        if flag == '--profile':
            profile = value
        else:
            if project is not None:
                raise ValueError(HELP)
            project, readonly = Path(value).expanduser().resolve(strict=True), flag == '--project-ro'
            if (not project.is_dir() or project.parent == project or project == Path.home().resolve()
                    or project.drive.startswith('\\\\') or any(c in str(project) for c in ',"\r\n')):
                raise ValueError('Выберите отдельный каталог проекта без запятых и кавычек.')
    if not re.fullmatch('[a-zA-Z0-9_][a-zA-Z0-9_-]{0,39}', profile):
        raise ValueError('Укажите корректное имя профиля minibrowser с точным регистром.')
    if rest[:1] in (['--network-test'], ['--install']):
        if project is not None:
            raise ValueError('Для теста или установки папка проекта не требуется.')
        if rest == ['--network-test']:
            return Options(preset, profile, 'test', [])
        if len(rest) == 2 and rest[0] == '--install' and re.fullmatch(r'[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}', rest[1]):
            return Options(preset, profile, 'install', rest[1:])
        raise ValueError(HELP)
    return Options(preset, profile, 'run', rest[1:] if rest[:1] == ['--'] else rest, project, readonly)


def select_profile(opts):
    pair = transport.load_pair(opts.profile)
    country = PRESETS[opts.preset][1]
    if pair.get('country') != country:
        raise ValueError(f'Профиль {opts.profile} должен проверять страну {country}.')
    if not re.fullmatch(r'[A-Za-z0-9_+][A-Za-z0-9_+-]*(/[A-Za-z0-9_+][A-Za-z0-9_+-]*)*', pair['timezone']):
        raise ValueError('Неверный часовой пояс.')
    return pair


def image_id():
    if not PIN.is_file():
        raise RuntimeError('Сначала соберите контейнер командой python3 -IB cli/build.py')
    value = PIN.read_text(encoding='ascii').strip()
    if not re.fullmatch('[0-9a-f]{64}', value):
        raise RuntimeError('Не удалось прочитать ID локального образа.')
    return value


class Session:
    def __init__(self, opts, pair, vm, image):
        self.opts, self.vm, self.image = opts, vm, image
        self.zone = pair['timezone']
        self.key = 'mb-cli-' + transport.identity(pair)
        self.label = secrets.token_hex(16)
        self.name = self.key + ('-check' if opts.mode == 'test' else '')
        self.online, self.quit, self.proxied = (threading.Event() for _ in range(3))
        self.tunnel = transport.Tunnel(pair, self.quit, self.online)
        self.container = self.cli = self.link = self.cid = None

    def command(self):
        cmd = self.vm + ['run', '-i', '--rm', '--pull=never', '--name=' + self.name,
                         '--label=local.mb-cli.session=' + self.label, '--network=none',
                         '--http-proxy=false', '--log-driver=none', '--init', '--read-only',
                         '--userns=keep-id:uid=1000,gid=1000', '--user=1000:1000',
                         '--cap-drop=all', '--security-opt=no-new-privileges', '--stop-timeout=2',
                         '--tz=' + self.zone, '--env=TZ=' + self.zone]
        if self.opts.mode != 'run':
            cmd += ['--tmpfs=/home/claude:rw,mode=1777']
        else:
            cmd += ['--volume=' + self.key + '-home:/home/claude:U']
        if self.opts.mode != 'test':
            mode = 'U' if self.opts.mode == 'install' else 'ro'
            cmd += ['--volume=' + self.key + '-dist:/opt/cli:' + mode]
        if self.opts.project is not None:
            mode = 'ro' if self.opts.readonly else 'rw'
            cmd += [f'--mount=type=bind,src={self.opts.project},dst=/project,{mode},bind-nonrecursive']
        return cmd + [self.image]

    def validate(self, meta):
        config, host = meta['Config'], meta['HostConfig']
        if (config['Labels'].get('local.mb-cli.session') != self.label or
                not re.fullmatch('[0-9a-f]{64}', meta['Id']) or meta['Image'] != self.image or
                host['NetworkMode'] != 'none' or host['Privileged'] or
                not host['ReadonlyRootfs'] or config['User'] != '1000:1000'):
            raise RuntimeError('Изоляция CLI не подтверждена.')
        expected = {}
        if self.opts.mode == 'run':
            expected['/home/claude'] = ('volume', self.key + '-home', True)
        if self.opts.mode != 'test':
            expected['/opt/cli'] = ('volume', self.key + '-dist', self.opts.mode == 'install')
        if self.opts.project is not None:
            expected['/project'] = ('bind', str(self.opts.project), not self.opts.readonly)
        for mount in meta['Mounts']:
            where, kind = mount['Destination'], mount['Type']
            if kind == 'tmpfs' and (where in ('/tmp', '/var/tmp', '/run', '/dev/shm') or
                                    (where == '/home/claude' and self.opts.mode != 'run')):
                continue
            source = mount.get('Name') if kind == 'volume' else mount['Source']
            if kind == 'bind' and os.name == 'nt' and self.opts.project:
                project = self.opts.project
                wsl = '/mnt/' + project.drive[0].lower() + project.as_posix()[2:]
                if source in (wsl, project.as_posix()):
                    source = str(project)
            if expected.pop(where, None) != (kind, source, mount['RW']):
                raise RuntimeError('Неожиданное подключение папки или тома CLI.')
        if expected:
            raise RuntimeError('Не все тома CLI доступны.')

    def connected(self, host, port):
        if host == 'downloads.claude.ai' and port == 443:
            self.proxied.set()

    def inspect(self):
        result = sp.run(self.vm + ['container', 'inspect', self.name], stdin=sp.DEVNULL,
                        stdout=sp.PIPE, stderr=sp.DEVNULL, timeout=8)
        if result.returncode == 0:
            return json.loads(result.stdout)[0]
        return None

    def start(self):
        self.tunnel.start()
        if not self.online.is_set():
            raise RuntimeError('Туннель не подтверждён.')
        self.container = sp.Popen(self.command(), stdin=sp.PIPE, stdout=sp.PIPE, bufsize=0)
        self.link = threading.Thread(target=bridge.serve, args=(self.container, self.tunnel, self.connected),
                                     kwargs={'ssh_only': True}, daemon=True)
        self.link.start()
        deadline = time.monotonic() + 35
        while time.monotonic() < deadline and self.container.poll() is None and self.link.is_alive():
            meta = self.inspect()
            if meta and meta['State']['Running']:
                self.validate(meta)
                self.cid = meta['Id']
                self.preflight()
                return
            time.sleep(.2)
        raise RuntimeError('Не запустился контейнер CLI. Проверьте образ, Podman и SSH-профиль.')

    def probe(self, *args):
        return sp.run(self.vm + ['exec', self.cid, *args], stdin=sp.DEVNULL,
                      stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=24).returncode

    def preflight(self):
        self.proxied.clear()
        if self.probe(*CHECK, '--launch') or not self.proxied.is_set() or not self.online.is_set():
            raise RuntimeError('Проверка HTTPS через SSH или изоляции CLI не пройдена.')

    def diagnostic(self):
        def external():
            return self.probe('curl', '-q', '--silent', '--fail', '--max-time', '14',
                              '--noproxy', '', '--proxy', 'http://127.0.0.1:17841', 'https://example.com/')
        if external():
            raise RuntimeError('Проверка внешнего HTTPS через туннель не пройдена.')
        self.tunnel.stop()
        if self.probe(*CHECK) or self.probe(*CHECK, '--launch') == 0 or external() not in (22, 56):
            raise RuntimeError('Не удалось подтвердить блокировку без туннеля.')
        self.tunnel.start()
        self.preflight()
        print('PASS: HTTPS через SSH, прямые IPv4/IPv6 закрыты, при потере SSH сеть недоступна, связь восстановлена.')
        return 0

    def execute(self):
        if self.opts.mode == 'test':
            return self.diagnostic()
        self.tunnel.check()
        if not self.online.is_set() or not self.link.is_alive() or self.container.poll() is not None:
            raise RuntimeError('Туннель недоступен, запуск остановлен.')
        cmd = self.vm + ['exec']
        if self.opts.mode == 'run':
            tty = sys.stdin.isatty() and sys.stdout.isatty() and not {'-p', '--print'}.intersection(self.opts.args)
            if tty:
                cmd.append('-it')
            elif not sys.stdin.isatty():
                cmd.append('-i')
            # A prompt-only -p must get EOF, not an interactive pipe waiting for input.
            if self.opts.project:
                cmd += ['--workdir=/project']
        self.cli = sp.Popen(cmd + [self.cid, *CLI, self.opts.mode, *self.opts.args])
        while self.cli.poll() is None:
            if self.quit.wait(.25) or self.container.poll() is not None or not self.link.is_alive():
                raise RuntimeError('Канал CLI закрыт.')
            self.tunnel.check()
        return self.cli.returncode

    def close(self):
        self.quit.set()
        try:
            if self.container:
                meta = self.inspect() if not self.cid else None
                owned = meta and meta['Config']['Labels'].get('local.mb-cli.session') == self.label
                cid = self.cid or (meta['Id'] if owned else None)
                if cid:
                    sp.run(self.vm + ['stop', '-t', '2', cid], timeout=10, stdin=sp.DEVNULL,
                           stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        finally:
            try:
                transport.terminate(self.cli)
                transport.terminate(self.container)
            finally:
                self.tunnel.stop()


def main(args):
    if not args or args in (['--help'], ['-h']) or args[1:] == ['--launcher-help']:
        print(HELP)
        return 0
    opts = options(args)
    pair = select_profile(opts)
    image = image_id()
    session = Session(opts, pair, machine(), image)
    try:
        session.start()
        return session.execute()
    finally:
        session.close()


if __name__ == '__main__':
    console_utf8()
    def interrupt(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, IndexError, sp.SubprocessError) as exc:
        # Never include command arguments in a diagnostic; they may include a user's prompt.
        sys.exit(str(exc) if isinstance(exc, RuntimeError) or type(exc) is ValueError
                 else 'Ошибка CLI. Проверьте настройки, Podman и наличие образа.')
