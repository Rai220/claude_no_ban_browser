#!/usr/bin/python3
"""Claude US desktop. Isolated guest with split HTTPS CONNECT routing over stdio."""
import contextlib
import json
import os
from pathlib import Path
import queue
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
SSH_CHECK = 'https://downloads.claude.ai/claude-desktop/key.asc'
DIRECT_CHECK = 'https://example.com/'
TEST = sys.argv[1:2] == ['--network-test']
os.umask(0o077)
if __name__ == '__main__' and sys.platform == 'darwin':
    os.environ['PATH'] = '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin'
for key in list(os.environ):
    if key.lower().endswith('_proxy') or key.startswith(('CONTAINER_', 'DOCKER_', 'PODMAN_')):
        os.environ.pop(key)
sys.path.insert(0, str(HERE))
import bridge
from window_server import Viewer
import transport
import mac_home
from companion import Companion
import runtime
import updates
if sys.platform == 'darwin':
    from mac_tools import MacTools


_stdout_lock = threading.Lock()


def say(text):
    with _stdout_lock, contextlib.suppress(BrokenPipeError):
        print(text, flush=True)


def output(cmd, timeout=20, check=True):
    r = sp.run(cmd, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.DEVNULL,
               timeout=timeout, check=check)
    return r.stdout.decode('utf8', 'replace').strip()


def keyring_key(file, temporary=False):
    # A generated unlock key for this Linux profile only. Pass via a pipe once.
    if temporary:
        return secrets.token_hex(32).encode()
    if not file.exists():
        with file.open('xb') as f:
            f.write(secrets.token_hex(32).encode())
    if (file.is_symlink() or not file.is_file() or file.stat().st_nlink != 1 or
            (os.name != 'nt' and (file.stat().st_uid != os.getuid() or file.stat().st_mode & 0o077))):
        raise RuntimeError('Неверные права на локальный ключ профиля Claude US.')
    key = file.read_bytes()
    if not re.fullmatch(b'[0-9a-f]{64}', key):
        raise RuntimeError('Повреждён локальный ключ профиля Claude US.')
    return key


class Desktop:
    def __init__(self, pair, *, portable=None, test=TEST):
        self.pair = pair
        self.portable = portable
        self.test = test
        self.validation = False
        self.share = portable.share if portable else mac_home.MacHome(pair, test=test)
        self.root = portable.root if portable else HERE
        tag = transport.identity(pair)
        self.name = ('claude-us-check-' if test else 'claude-us-desktop-') + tag
        if portable:
            self.volume = 'minibrowser-gui-' + tag
            self.keyfile = self.root / ('keyring-' + tag + '.key')
        else:
            self.volume, self.keyfile = transport.storage(pair)
        self.tunnel = self.companion = self.tools = None
        self.cid = None
        self.online = threading.Event()
        self.quit = threading.Event()
        self.claude_connected = threading.Event()
        self.ssh_check = threading.Event()
        self.direct_check = threading.Event()
        self.container = self.app = self.viewer = self.link = None
        self.vm = []
        self.tag = secrets.token_hex(12)

    def connect(self, host, port):
        if port == 443 and host == 'downloads.claude.ai' and bridge.route(host) == 'ssh':
            self.ssh_check.set()
        if port == 443 and host == 'example.com' and bridge.route(host) == 'direct':
            self.direct_check.set()
        if port == 443 and host in ('claude.ai', 'assets-proxy.anthropic.com') and bridge.route(host) == 'ssh':
            self.claude_connected.set()

    def run(self, *args, **kw):
        if self.cid is None:
            raise RuntimeError('Контейнер ещё не проверен.')
        return output(self.vm + ['exec', self.cid] + list(args), **kw)

    def curl(self, url, seconds=16):
        return self.run('curl', '-q', '--fail', '--silent', '--max-time', str(seconds),
                        '--proxy', 'http://127.0.0.1:17841', '--noproxy', '', url,
                        timeout=seconds + 5)

    def prepare(self, offer, mode='launch', progress=None):
        def smoke(root):
            display = self.portable.for_test(self.pair) if self.portable else None
            candidate = Desktop(self.pair, portable=display, test=True)
            candidate.validation = True
            candidate.name += '-' + candidate.tag[:8]
            candidate.root = root
            candidate.quit = self.quit
            try:
                candidate.start()
            finally:
                candidate.close()

        data = self.portable.root if self.portable else DATA
        if progress is None:
            progress = runtime.DownloadProgress(lambda *args: say('STATUS ' + runtime.progress_text(*args)))
        root = updates.prepare(self.pair, data, self.root, offer, smoke, self.quit, say,
                               mode=mode, progress=progress)
        if root is None or self.quit.is_set():
            return False
        self.root = root
        return True

    def start(self):
        self.tunnel = transport.Tunnel(self.pair, self.quit, self.online)
        say('PROFILE ' + self.pair['profile'])
        if not self.portable:
            say('MAC-HOME ' + self.share.mode + ' ' + self.share.zone)
        say('STATUS Проверяю Podman и образ Claude Desktop…')
        self.vm = runtime.machine()
        image = (self.root / 'image-id').read_text().strip()
        if not re.fullmatch('[0-9a-f]{64}', image):
            raise RuntimeError('Не удалось проверить идентификатор образа.')
        output(self.vm + ['image', 'exists', image])
        if self.quit.is_set():
            return
        say('STATUS Подключаюсь к туннелю minibrowser…')
        self.tunnel.start()
        if self.test:
            say(f'minibrowser SOCKS on loopback port {self.tunnel.port}')
        if self.quit.is_set():
            return
        if not self.online.is_set():
            raise RuntimeError('Нет действующего туннеля для контейнера.')
        say('STATUS Проверяю изоляцию сети…')
        cmd = self.vm + ['run', '--rm', '-i', '--pull=never', '--name=' + self.name,
             '--label=local.claudeus.session=' + self.tag, '--log-driver=none',
             '--network=none', '--hostname=' + self.name, '--http-proxy=false', '--read-only', '--init',
             '--cap-drop=all', '--cap-add=SYS_CHROOT', '--security-opt=no-new-privileges',
             '--shm-size=512m', '--pids-limit=1024', '--stop-timeout=3']
        cmd += self.share.args()
        if self.test:
            cmd += ['--tmpfs=/home/claude:rw,mode=1777']
        else:
            cmd += ['--volume=' + self.volume + ':/home/claude:U']
        self.container = sp.Popen(cmd + [image], stdin=sp.PIPE, stdout=sp.PIPE,
                                  stderr=sp.DEVNULL, bufsize=0)
        self.link = threading.Thread(target=bridge.serve, args=(self.container, self.tunnel, self.connect), daemon=True)
        self.link.start()
        for _ in range(45):
            if self.container.poll() is not None:
                raise RuntimeError('Не удалось запустить изолированный контейнер. Проверьте, не открыт ли уже Claude US.')
            try:
                meta = json.loads(output(self.vm + ['container', 'inspect', self.name]))[0]
                if meta['Config']['Labels'].get('local.claudeus.session') != self.tag:
                    raise RuntimeError('Имя контейнера уже занято. Другой экземпляр не изменён.')
                if meta['State']['Running']:
                    break
            except sp.CalledProcessError:
                pass
            time.sleep(.2)
        else:
            raise RuntimeError('Контейнер Claude US не запустился.')
        if (meta['HostConfig']['NetworkMode'] != 'none' or meta['HostConfig']['Privileged']
                or not self.share.check(meta, self.volume, test=self.test)):
            raise RuntimeError('Изоляция контейнера не подтверждена. Запуск остановлен.')
        if (meta.get('Image') != image or not re.fullmatch('[0-9a-f]{64}', meta.get('Id', ''))
                or str(meta.get('Config', {}).get('User')) != '1000:1000'):
            raise RuntimeError('Образ или пользователь контейнера не совпадает с установленной версией.')
        self.cid = meta['Id']
        check = self.run('python3', '-I', '/opt/check.py')
        if self.test:
            say(check)
        say('STATUS Проверяю HTTPS через туннель…')
        self.require_vendor_route()
        if self.test:
            self.test_isolation()
        if self.quit.is_set():
            return
        if not self.portable and not self.validation:
            self.start_mac_services()
        if self.quit.is_set():
            return
        self.start_app()

    def start_mac_services(self):
        self.companion = Companion(self.vm + ['exec', '-i', self.cid], self.pair, self.online, self.quit, say)
        self.companion.start()
        self.tools = MacTools(self.vm + ['exec', '-i', self.cid], self.pair, self.online, self.quit, say)
        try:
            self.tools.start()
            self.run('/usr/bin/python3', '-I', '/opt/tools_server.py', 'configure')
        except (OSError, RuntimeError, sp.SubprocessError):
            self.tools.close()
            self.tools = None
            say('TOOLS unavailable')
            if self.test:
                raise
            say('NOTICE Инструменты Mac недоступны. Проверьте настройки локальных MCP в Claude.')

    def start_app(self):
        say('STATUS Запускаю Claude Desktop…')
        log = '/home/claude/.config/Claude/logs/main.log'
        offset = self.run('sh', '-c', 'stat -c %s ' + log + ' 2>/dev/null || echo 0')
        key = keyring_key(self.keyfile, self.test)
        self.tunnel.check()
        if self.quit.is_set() or not self.online.is_set() or not self.link.is_alive() or self.container.poll() is not None:
            raise RuntimeError('Туннель недоступен. Claude не запущен.')
        self.app = sp.Popen(self.vm + ['exec', '-i', self.cid, '/bin/sh', '/opt/desktop.sh'],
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
        if self.test:
            if not self.claude_connected.wait(25):
                raise RuntimeError('Нет подтверждения от Claude Desktop.')
            say('PASS Claude Desktop opened only after SSH recovery, managed proxy pinned, HTTPS CONNECT observed')
            return
        self.viewer = Viewer(self.vm + ['exec', '-i', self.cid], self.root / 'viewer', self.online)
        url = self.viewer.start()
        if self.portable:
            self.portable.show(url)
        else:
            say('URL ' + url)
        self.monitor()

    def monitor(self):
        started = time.monotonic()
        while not self.quit.wait(.35):
            if self.container.poll() is not None or not self.link.is_alive() or (self.companion and self.companion.helper.poll() is not None):
                raise RuntimeError('Локальный канал закрыт. Прямой выход заблокирован.')
            if self.app.poll() is not None:
                if self.app.returncode != 0:
                    raise RuntimeError('Claude Desktop неожиданно завершился.')
                return
            left = self.viewer.disconnected
            if self.portable and left and time.monotonic() - left > 12:
                return
            if not self.viewer.shown.is_set() and time.monotonic() - started > (120 if self.portable else 35):
                raise RuntimeError('Не удалось подключить локальное окно Claude.')
            self.tunnel.check()
            if self.tools:
                self.tools.check()

    def require_vendor_route(self):
        self.ssh_check.clear()
        if (not self.online.is_set() or 'BEGIN PGP PUBLIC KEY BLOCK' not in self.curl(SSH_CHECK)
                or not self.ssh_check.is_set()):
            raise RuntimeError('Проверка адреса Claude через SSH не прошла.')

    def test_isolation(self):
        # Test loss *before* starting Claude. Never launch any vendor process on a detached guest.
        if self.app is not None:
            raise RuntimeError('Нельзя отключить туннель при работающем Claude Desktop.')
        say('PASS downloads.claude.ai via SSH')
        self.direct_check.clear()
        if not self.curl(DIRECT_CHECK) or not self.direct_check.is_set():
            raise RuntimeError('Прямое соединение с внешним сайтом не удалось.')
        say('PASS example.com via Mac')
        self.tunnel.stop()
        try:
            self.curl(SSH_CHECK, 5)
        except sp.CalledProcessError as exc:
            if exc.returncode not in (22, 28, 56):
                raise
        else:
            raise RuntimeError('Адрес Claude доступен без SSH.')
        self.run('python3', '-I', '/opt/check.py')
        self.direct_check.clear()
        if not self.curl(DIRECT_CHECK) or not self.direct_check.is_set():
            raise RuntimeError('Прямой маршрут зависит от состояния SSH.')
        say('PASS SSH offline: Claude denied, example.com still direct')
        self.tunnel.start()
        self.require_vendor_route()
        say('PASS protected route restored before application launch')

    def close(self):
        if not self.validation:
            self.quit.set()
        if self.tools:
            self.tools.close()
        if self.companion:
            self.companion.close()
        if self.viewer:
            self.viewer.close()
        if self.app and self.app.poll() is None:
            with contextlib.suppress(Exception):
                self.run('pkill', '-TERM', '-o', '-x', 'claude-desktop', timeout=3, check=False)
                self.app.wait(3)
        if self.container:
            with contextlib.suppress(Exception):
                tag = output(self.vm + ['inspect', '--format', '{{index .Config.Labels "local.claudeus.session"}}', self.name], timeout=4)
                if tag == self.tag:
                    output(self.vm + ['stop', '-t', '2', self.name], timeout=6)
            with contextlib.suppress(Exception):
                self.container.wait(2)
            for p in (self.app, self.container):
                with contextlib.suppress(Exception):
                    transport.terminate(p)
        if self.tunnel:
            self.tunnel.stop()


def choose(args):
    if TEST and len(args) == 2:
        return transport.load_pair(args[1])
    if len(args) == 3 and args[0] == '--profile':
        return transport.load_pair(args[1], args[2])
    if args not in ([], ['--network-test']):
        raise RuntimeError('Неверные параметры запуска.')
    profiles = transport.profiles()
    if not profiles:
        raise RuntimeError(transport.SERVER_HINT)
    if len(profiles) == 1:
        return profiles[0]
    if TEST:
        raise RuntimeError('Укажите профиль для проверки: ./check.sh ' + ' | '.join(p['profile'] for p in profiles))
    rows = [{**p, 'access': mac_home.mode_for(p)} for p in profiles]
    say('CHOOSE ' + json.dumps(rows, separators=(',', ':')))
    selected = sys.stdin.readline(128).strip().split()
    if not selected:
        return None
    if len(selected) not in (3, 4) or selected[0] != 'SELECT':
        raise RuntimeError('Некорректный выбор туннеля.')
    pair = transport.load_pair(*selected[1:3])
    if pair not in profiles:
        raise RuntimeError('Список профилей изменился. Откройте Claude US заново.')
    if len(selected) == 4:
        mac_home.save_mode(pair, selected[3])
    return pair


def main():
    DATA.mkdir(mode=0o700, exist_ok=True)
    try:
        pair = choose(sys.argv[1:])
        if pair is None:
            return 0
        d = Desktop(pair)
        lock = (DATA / (d.name + '.lock')).open('a+')
        try:
            runtime.claim(lock)
        except BlockingIOError:
            raise RuntimeError('Окно этого профиля уже открыто или завершает работу.') from None
    except (RuntimeError, ValueError, OSError) as exc:
        say('ERROR ' + (str(exc) if isinstance(exc, RuntimeError) else 'Проверьте установки Claude US и minibrowser.'))
        return 1
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, lambda *_: d.quit.set())
    replies = queue.Queue()

    def offer(profile, release, current):
        say('UPDATE ' + json.dumps(dict(profile=profile, version=release.version,
                                        current=current, size=release.size)))
        while not d.quit.is_set():
            try:
                return replies.get(timeout=.25) == 'install'
            except queue.Empty:
                pass
        return False

    if not TEST:
        def lifetime():
            for line in sys.stdin:
                if line.strip() in ('install', 'skip'):
                    replies.put(line.strip())
                elif line.startswith('NEXT-HOME '):
                    try:
                        mac_home.save_mode(d.pair, line.strip().split(' ', 1)[1])
                        say('NOTICE Режим доступа к файлам сохранён. Он изменится после перезапуска окна.')
                    except (ValueError, OSError, IndexError):
                        say('NOTICE Не удалось сохранить режим доступа к файлам.')
                elif d.tools and line.startswith(('FOLDER ', 'WRITE ', 'TAB', 'REVOKE', 'SCREEN', 'FRAME ')):
                    d.tools.action(line.strip())
                elif d.companion:
                    d.companion.action(line.strip())
            d.quit.set()
        threading.Thread(target=lifetime, daemon=True).start()
    try:
        if d.prepare(offer, 'test' if TEST else 'launch'):
            d.start()
    except Exception as exc:
        if not d.quit.is_set():
            if TEST:
                raise
            message = str(exc) if isinstance(exc, RuntimeError) else 'Проверка запуска не прошла. Проверьте Podman и туннель minibrowser.'
            say('ERROR ' + message)
            return 1
    finally:
        d.close()
    say('EXIT')
    return 0


if __name__ == '__main__':
    sys.exit(main())
