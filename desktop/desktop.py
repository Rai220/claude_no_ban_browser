#!/usr/bin/python3
"""Claude US desktop. No host networking for the guest, only SSH CONNECT over stdio."""
import contextlib
import fcntl
import ipaddress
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
HOME = Path.home()
DATA = HOME / 'Library/Application Support/Claude US'
PODMAN = '/opt/homebrew/bin/podman'
VM = 'podman-machine-default'
TEST = sys.argv[1:] == ['--network-test']
VOLUME = 'claude-us-desktop-home'
NAME = 'claude-us-check' if TEST else 'claude-us-desktop'
os.umask(0o077)
os.environ['PATH'] = '/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin'
for key in list(os.environ):
    if key.lower().endswith('_proxy') or key.startswith(('CONTAINER_', 'DOCKER_', 'PODMAN_')):
        os.environ.pop(key)
sys.path.insert(0, str(HERE))
import bridge
from window_server import Viewer
import transport
from companion import Companion


def say(text):
    print(text, flush=True)


def output(cmd, timeout=20, check=True):
    r = sp.run(cmd, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.DEVNULL,
               timeout=timeout, check=check)
    return r.stdout.decode('utf8', 'replace').strip()


def machine():
    def inspect():
        return json.loads(output([PODMAN, 'machine', 'inspect', VM]))[0]
    info = inspect()
    if info['State'] == 'stopped':
        say('STATUS Запускаю локальную машину Podman…')
        output([PODMAN, 'machine', 'start', VM], timeout=120)
    for _ in range(60):
        info = inspect()
        if info['State'] == 'running':
            break
        time.sleep(.5)
    if info['Rootful'] or info['State'] != 'running' or info['Name'] != VM:
        raise RuntimeError('Требуется локальная машина Podman в режиме rootless.')
    sock = Path(info['ConnectionInfo']['PodmanSocket']['Path'])
    if not sock.is_socket() or sock.stat().st_uid != os.getuid():
        raise RuntimeError('Локальный сокет Podman недоступен.')
    return [PODMAN, '--url', 'unix://' + str(sock)]


def keyring_key():
    # A generated unlock key for this Linux profile only. Pass via a pipe once.
    if TEST:
        return secrets.token_hex(32).encode()
    file = DATA / 'keyring.key'
    if not file.exists():
        with file.open('xb') as f:
            f.write(secrets.token_hex(32).encode())
    if file.is_symlink() or file.stat().st_uid != os.getuid() or file.stat().st_mode & 0o077:
        raise RuntimeError('Неверные права на локальный ключ профиля Claude US.')
    key = file.read_bytes()
    if not re.fullmatch(b'[0-9a-f]{64}', key):
        raise RuntimeError('Повреждён локальный ключ профиля Claude US.')
    return key


class Desktop:
    def __init__(self):
        self.tunnel = self.companion = None
        self.online = threading.Event()
        self.quit = threading.Event()
        self.claude_connected = threading.Event()
        self.container = self.app = self.viewer = self.link = None
        self.vm = []
        self.tag = secrets.token_hex(12)

    def connect(self, host, port):
        if port == 443 and host in ('claude.ai', 'assets-proxy.anthropic.com'):
            self.claude_connected.set()

    def run(self, *args, **kw):
        return output(self.vm + ['exec', NAME] + list(args), **kw)

    def curl(self, url, seconds=16):
        return self.run('curl', '-q', '--fail', '--silent', '--max-time', str(seconds),
                        '--proxy', 'http://127.0.0.1:17841', '--noproxy', '', url,
                        timeout=seconds + 5)

    def start(self):
        self.pair = transport.load_pair()
        self.tunnel = transport.Tunnel(self.pair, self.quit)
        say('PROFILE ' + self.pair['profile'])
        say('STATUS Проверяю Podman и образ Claude Desktop…')
        self.vm = machine()
        image = (HERE / 'image-id').read_text().strip()
        if not re.fullmatch('[0-9a-f]{64}', image):
            raise RuntimeError('Не удалось проверить идентификатор образа.')
        output(self.vm + ['image', 'exists', image])
        if self.quit.is_set():
            return
        say('STATUS Подключаюсь к SSH-серверу профиля…')
        self.tunnel.start()
        if self.quit.is_set():
            return
        say('STATUS Проверяю изоляцию сети…')
        cmd = self.vm + ['run', '--rm', '-i', '--pull=never', '--name=' + NAME,
             '--label=local.claudeus.session=' + self.tag, '--log-driver=none',
             '--network=none', '--hostname=' + NAME, '--http-proxy=false', '--read-only', '--init',
             '--cap-drop=all', '--cap-add=SYS_CHROOT', '--security-opt=no-new-privileges',
             '--shm-size=512m', '--pids-limit=1024', '--stop-timeout=3']
        if TEST:
            cmd += ['--tmpfs=/home/claude:rw,mode=1777']
        else:
            cmd += ['--volume=' + VOLUME + ':/home/claude:U']
        self.container = sp.Popen(cmd + [image], stdin=sp.PIPE, stdout=sp.PIPE,
                                  stderr=sp.DEVNULL, bufsize=0)
        self.link = threading.Thread(target=bridge.serve, args=(self.container, self.tunnel, self.connect), daemon=True)
        self.link.start()
        for _ in range(45):
            if self.container.poll() is not None:
                raise RuntimeError('Не удалось запустить изолированный контейнер. Проверьте, не открыт ли уже Claude US.')
            try:
                meta = json.loads(output(self.vm + ['container', 'inspect', NAME]))[0]
                if meta['Config']['Labels'].get('local.claudeus.session') != self.tag:
                    raise RuntimeError('Имя контейнера уже занято. Другой экземпляр не изменён.')
                if meta['State']['Running']:
                    break
            except sp.CalledProcessError:
                pass
            time.sleep(.2)
        else:
            raise RuntimeError('Контейнер Claude US не запустился.')
        mounts = [(m['Type'], m.get('Name'), m['Destination']) for m in meta['Mounts'] if m['Type'] != 'tmpfs']
        if (meta['HostConfig']['NetworkMode'] != 'none' or meta['HostConfig']['Privileged']
                or mounts != ([] if TEST else [('volume', VOLUME, '/home/claude')])):
            raise RuntimeError('Изоляция контейнера не подтверждена. Запуск остановлен.')
        check = self.run('python3', '-I', '/opt/check.py')
        if TEST:
            say(check)
        say('STATUS Проверяю HTTPS через туннель…')
        self.curl('https://example.com/')
        self.online.set()
        if self.quit.is_set():
            return
        self.companion = Companion(self.vm + ['exec', '-i', NAME], self.pair, self.online, self.quit, say)
        self.companion.start()
        say('STATUS Запускаю Claude Desktop…')
        log = '/home/claude/.config/Claude/logs/main.log'
        offset = self.run('sh', '-c', 'stat -c %s ' + log + ' 2>/dev/null || echo 0')
        key = keyring_key()
        self.app = sp.Popen(self.vm + ['exec', '-i', NAME, '/bin/sh', '/opt/desktop.sh'],
                            stdin=sp.PIPE, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        with self.app.stdin:
            self.app.stdin.write(key)
        del key
        pin = '[egress-proxy] pinned to fixed proxy at 127.0.0.1:17841'
        for _ in range(90):
            if self.quit.wait(.25):
                return
            if self.app.poll() is not None:
                raise RuntimeError('Не удалось открыть Claude Desktop в контейнере.')
            test = f'test -S /tmp/desktop.ws && wmctrl -lx | grep -qi com.anthropic.claude && tail -c +{int(offset)+1} {log} | grep -qF "{pin}" && echo OK'
            if self.run('sh', '-c', test, check=False) == 'OK':
                break
        else:
            raise RuntimeError('Claude не подтвердил штатный прокси. Сеанс закрыт.')
        if TEST:
            self.test()
            return
        self.viewer = Viewer(self.vm + ['exec', '-i', NAME], HERE / 'viewer', self.online)
        say('URL ' + self.viewer.start())
        self.monitor()

    def monitor(self):
        started = time.monotonic()
        while not self.quit.wait(.35):
            if self.container.poll() is not None or not self.link.is_alive() or self.companion.helper.poll() is not None:
                raise RuntimeError('Локальный канал закрыт. Прямой выход заблокирован.')
            if self.app.poll() is not None:
                if self.app.returncode != 0:
                    raise RuntimeError('Claude Desktop неожиданно завершился.')
                return
            if not self.viewer.shown.is_set() and time.monotonic() - started > 35:
                raise RuntimeError('Не удалось подключить локальное окно Claude.')
            if self.tunnel.ssh.poll() is not None:
                self.online.clear()
                if not self.tunnel.start(self.app):
                    return
                self.online.set()

    def test(self):
        if not self.claude_connected.wait(25):
            raise RuntimeError('Нет подтверждения от Claude Desktop.')
        say('PASS Claude Desktop opened, managed proxy pinned, Claude HTTPS CONNECT observed')
        ip = self.curl('https://api.ipify.org/')
        ipaddress.ip_address(ip)
        say('HTTPS egress ' + ip)
        self.tunnel.stop()
        try:
            self.curl('https://example.com/', 5)
        except sp.CalledProcessError as exc:
            if exc.returncode not in (22, 28, 56):
                raise
        else:
            raise RuntimeError('При отключённом SSH запрос прошёл.')
        self.run('python3', '-I', '/opt/check.py')
        say('PASS SSH stopped, proxy request failed, direct routes still unavailable')
        self.tunnel.start(self.app)
        if self.app.poll() is not None or self.curl('https://api.ipify.org/') != ip:
            raise RuntimeError('Не удалось подтвердить восстановление.')
        say('PASS SSH restored, same Claude process and IP')

    def close(self):
        self.quit.set()
        if self.companion:
            self.companion.close()
        if self.viewer:
            self.viewer.close()
        if self.app and self.app.poll() is None:
            with contextlib.suppress(Exception):
                self.run('pkill', '-TERM', '-o', '-x', 'claude-desktop', timeout=3, check=False)
                self.app.wait(3)
        if self.tunnel:
            self.tunnel.stop()
        if self.container:
            with contextlib.suppress(Exception):
                tag = output(self.vm + ['inspect', '--format', '{{index .Config.Labels "local.claudeus.session"}}', NAME], timeout=4)
                if tag == self.tag:
                    output(self.vm + ['stop', '-t', '2', NAME], timeout=6)
            with contextlib.suppress(Exception):
                self.container.wait(2)
            for p in (self.app, self.container):
                with contextlib.suppress(Exception):
                    transport.terminate(p)


def main():
    DATA.mkdir(mode=0o700, exist_ok=True)
    lock = (DATA / (NAME + '.lock')).open('a')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        say('ERROR Claude US уже запущен.')
        return 1
    d = Desktop()
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, lambda *_: d.quit.set())
    if not TEST:
        def lifetime():
            for line in sys.stdin:
                if d.companion:
                    d.companion.action(line.strip())
            d.quit.set()
            if not d.online.is_set() and d.app and d.app.poll() is None:
                with contextlib.suppress(OSError):
                    d.app.terminate()
        threading.Thread(target=lifetime, daemon=True).start()
    try:
        d.start()
    except Exception as exc:
        if not d.quit.is_set():
            if TEST:
                raise
            message = str(exc) if isinstance(exc, RuntimeError) else 'Проверка запуска не прошла. Проверьте Podman и настройки SSH.'
            say('ERROR ' + message)
            return 1
    finally:
        d.close()
    say('EXIT')
    return 0


if __name__ == '__main__':
    sys.exit(main())
