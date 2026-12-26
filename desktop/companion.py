"""One user-approved sign-in at a time, scoped to the paired macOS profile."""
import contextlib
import json
import os
import queue
import secrets
import select
import socket
import stat
import subprocess as sp
import threading
from urllib.parse import urlsplit

from transport import BROWSER, browser_socket_path, load_pair, terminate

LIMIT = 16384
LOGIN = 'https://claude.ai/login'


def parse(raw):
    if (not isinstance(raw, str) or not raw or len(raw) >= LIMIT - 64 or
            not raw.isascii() or any(ord(c) <= 32 or ord(c) == 127 for c in raw)
            or '\\' in raw or '#' in raw):
        return None
    try:
        uri = urlsplit(raw)
        if (raw.startswith(uri.scheme + '://') and uri.netloc == uri.hostname
                and '%' not in uri.path and not {'..', '.'}.intersection(uri.path.split('/'))):
            return uri
    except ValueError:
        pass
    return None


def login_host(raw):
    uri = parse(raw)
    if not uri or uri.scheme != 'https':
        return None
    if ((uri.hostname == 'claude.com' and uri.path == '/cai/login/app-google-auth')
            or (uri.hostname == 'claude.ai' and uri.path == '/login/app-google-auth')
            or raw == LOGIN):
        return uri.hostname
    return None


def callback(raw):
    uri = parse(raw)
    return bool(uri and uri.scheme == 'claude' and uri.hostname == 'login'
                and uri.path == '/google-auth' and uri.query)


def read_json(stream):
    line = stream.readline(LIMIT + 1)
    if not line.endswith(b'\n') or len(line) > LIMIT:
        raise ValueError('No response')
    obj = json.loads(line)
    if not isinstance(obj, dict):
        raise ValueError('Invalid response')
    return obj


class Companion:
    def __init__(self, cmd, pair, online, quit_event, emit):
        self.cmd, self.pair, self.online, self.quit, self.emit = cmd, pair, online, quit_event, emit
        self.helper = None
        self.pending = {}
        self.busy = threading.Lock()
        self.connection = None

    def start(self):
        self.helper = sp.Popen(self.cmd + ['python3', '-I', '/opt/handoff.py', 'listen'],
                               stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.DEVNULL)
        if (not select.select([self.helper.stdout], [], [], 10)[0]
                or self.helper.stdout.readline(16) != b'READY\n'):
            raise RuntimeError('Недоступен канал входа через minibrowser.')
        threading.Thread(target=self.receive, daemon=True).start()

    def ask(self, kind, host):
        nonce = secrets.token_hex(8)
        answer = self.pending[nonce] = queue.Queue(1)
        try:
            self.emit(f'ASK {nonce} {kind} {self.pair["profile"]} {host}')
            return answer.get(timeout=80)
        except queue.Empty:
            return 'cancel'
        finally:
            self.pending.pop(nonce, None)

    def action(self, line):
        if line == 'PROFILE':
            # Opening the profile alone cannot arm an app callback.
            threading.Thread(target=self.open_request, args=(LOGIN, False), daemon=True).start()
        elif line.startswith('ANSWER '):
            parts = line.split()
            if len(parts) == 3 and parts[2] in ('yes', 'local', 'cancel'):
                q = self.pending.get(parts[1])
                if q:
                    with contextlib.suppress(queue.Full):
                        q.put_nowait(parts[2])

    def receive(self):
        proc = self.helper
        while not self.quit.is_set():
            raw = proc.stdout.readline(LIMIT + 1)
            if not raw or len(raw) > LIMIT or not raw.endswith(b'\n'):
                return
            url = raw[:-1].decode('utf-8', 'replace')
            host = login_host(url)
            choice = 'local'
            if host:
                choice = self.ask('login', host) if self.online.is_set() and url != LOGIN else 'cancel'
            try:
                proc.stdin.write(b'LOCAL\n' if choice == 'local' else b'OK\n')
                proc.stdin.flush()
            except OSError:
                return
            if choice == 'yes':
                threading.Thread(target=self.open_request, args=(url, True), daemon=True).start()

    def browser_socket(self):
        path = browser_socket_path(self.pair)
        started = False
        for _ in range(60):
            if self.quit.is_set() or not self.online.is_set():
                break
            s = socket.socket(socket.AF_UNIX)
            try:
                directory = path.parent.lstat()
                if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.getuid()
                        or directory.st_mode & 0o077):
                    raise ValueError('Invalid directory')
                info = path.lstat()
                if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid()
                        or info.st_mode & 0o077):
                    raise ValueError('Invalid socket')
                s.settimeout(55)
                s.connect(str(path))
                return s
            except (FileNotFoundError, ConnectionRefusedError):
                s.close()
                if not started:
                    # Only the profile name appears in the process list.
                    sp.Popen([BROWSER, '--profile', self.pair['profile']],
                             stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL,
                             start_new_session=True)
                    started = True
                self.quit.wait(.2)
            except Exception:
                s.close()
                raise
        raise OSError('No paired profile')

    def open_request(self, url, from_desktop):
        if not self.busy.acquire(blocking=False):
            self.emit('NOTICE Вход уже открыт в minibrowser. Закройте вкладку, чтобы начать заново.')
            return
        try:
            if not login_host(url) or load_pair(self.pair['profile'], self.pair['store_id']) != self.pair:
                raise ValueError()
            with self.browser_socket() as s, s.makefile('rb') as stream:
                self.connection = s
                fields = {k: self.pair[k] for k in ('profile', 'store_id')}
                payload = json.dumps({**fields, 'url': url}, separators=(',', ':')).encode() + b'\n'
                if len(payload) > LIMIT:
                    raise ValueError()
                s.sendall(payload)
                if read_json(stream).get('status') != 'opened':
                    raise ValueError()
                self.emit('OPENED')
                if not from_desktop:
                    return
                s.settimeout(300)
                try:
                    reply = read_json(stream)
                except (OSError, ValueError):
                    return
                link = reply.get('url')
                if (reply.get('status') != 'return' or not callback(link)
                        or self.quit.is_set() or not self.online.is_set()):
                    return
                if self.ask('return', 'claude.ai') != 'yes' or self.quit.is_set():
                    return
                if not self.online.is_set() or load_pair(self.pair['profile'], self.pair['store_id']) != self.pair:
                    raise ValueError()
                sp.run(self.cmd + ['python3', '-I', '/opt/handoff.py', 'return'],
                       input=link.encode('ascii') + b'\n', stdout=sp.DEVNULL,
                       stderr=sp.DEVNULL, check=True, timeout=20)
                self.emit('RETURNED')
        except (OSError, ValueError, RuntimeError, sp.SubprocessError):
            if not self.quit.is_set():
                self.emit('NOTICE Проверьте подключение и версию minibrowser. Повторите вход из Claude US.')
        finally:
            self.connection = None
            self.busy.release()

    def close(self):
        self.quit.set()
        for answer in list(self.pending.values()):
            with contextlib.suppress(queue.Full):
                answer.put_nowait('cancel')
        s = self.connection
        if s:
            with contextlib.suppress(OSError):
                s.shutdown(socket.SHUT_RDWR)
        terminate(self.helper)
