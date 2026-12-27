"""A lease on minibrowser's own profile tunnel. No SSH configuration or keys here."""
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess as sp
import threading
import time
import uuid

from runtime import browser_binary, data_dir
import sys

SERVER_HINT = ('В minibrowser нужен SSH-профиль. Создайте VM в США или ОАЭ с публичным IP, '
               'Ubuntu 24.04 или Debian 12+, 1 vCPU, 1 ГБ RAM, 10 ГБ диска. '
               'Разрешите TCP 22, вход по ключу и AllowTcpForwarding local. См. server/README.md.')
BROWSER = browser_binary()
DATA = Path.home() / 'Library/Application Support/Claude US' if sys.platform == 'darwin' else data_dir()


def identity(pair):
    return uuid.UUID(pair['store_id']).hex


def browser_socket_path(pair):
    tag = identity(pair)
    path = DATA / ('p-' + tag) / 's'
    if len(os.fsencode(path)) > 103:
        path = Path('/tmp') / f'minibrowser-{os.getuid()}-{tag}' / 's'
    return path


def profiles():
    try:
        result = sp.run([BROWSER, '--desktop-profiles'], check=True, stdout=sp.PIPE,
                        stdin=sp.DEVNULL, stderr=sp.DEVNULL, timeout=10)
        rows = json.loads(result.stdout)
        if not isinstance(rows, list):
            raise ValueError()
        for row in rows:
            if (not isinstance(row, dict) or not re.fullmatch('[A-Za-z0-9_-]{1,40}', row['profile'])
                    or not re.fullmatch('[A-Za-z]{2}|', row['country'])
                    or not isinstance(row['timezone'], str)):
                raise ValueError()
        if (len({identity(row) for row in rows}) != len(rows)
                or len({row['profile'] for row in rows}) != len(rows)):
            raise ValueError()
        return sorted(rows, key=lambda row: row['profile'].lower())
    except (OSError, sp.SubprocessError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise RuntimeError('Нужна сборка minibrowser с поддержкой туннелей. Проверьте MINIBROWSER_BIN.') from exc


def load_pair(name, store_id=None):
    pairs = profiles()
    if not pairs:
        raise RuntimeError(SERVER_HINT)
    for pair in pairs:
        if pair['profile'] == name and (store_id is None or store_id == pair['store_id']):
            return pair
    raise RuntimeError('Выбранный SSH-профиль изменён или недоступен. Откройте Claude US заново.')


def storage(pair, data=DATA):
    # The first version has just one home. Only its original UUID can reuse it.
    legacy = data / 'pair.json'
    if legacy.exists() or legacy.is_symlink():
        meta = legacy.lstat()
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.getuid() or meta.st_mode & 0o077:
            raise RuntimeError('Проверьте права на сохранённую привязку Claude US.')
        previous = json.loads(legacy.read_text())
        if identity(previous) == identity(pair) and previous['profile'] == pair['profile']:
            return 'claude-us-desktop-home', data / 'keyring.key'
    tag = identity(pair)
    return 'claude-us-home-' + tag, data / ('keyring-' + tag + '.key')


def terminate(proc):
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()


class Tunnel:
    def __init__(self, pair, quit_event, online):
        self.pair = pair
        self.quit = quit_event
        self.online = online
        self.lock = threading.Lock()
        self.port = None
        self.proc = None
        self.error = None
        self.offline_since = None

    def _listen(self, proc):
        try:
            for line in proc.stdout:
                msg = json.loads(line)
                with self.lock:
                    if self.proc is not proc:
                        return
                    if msg['status'] == 'ready' and type(msg.get('port')) is int and 0 < msg['port'] <= 65535:
                        self.port = msg['port']
                        self.offline_since = None
                        self.online.set()
                    elif msg['status'] == 'blocked':
                        self.port = None
                        self.online.clear()
                        self.offline_since = self.offline_since or time.monotonic()
                    else:
                        break
        except (OSError, ValueError, TypeError, KeyError):
            pass
        finally:
            with self.lock:
                if self.proc is proc:
                    self.online.clear()
                    self.port = None
                    self.error = 'minibrowser закрыл туннель. Проверьте SSH-профиль и откройте Claude US заново.'

    def check(self):
        with self.lock:
            if self.error:
                raise RuntimeError(self.error)
            if self.offline_since and time.monotonic() - self.offline_since >= 120:
                raise RuntimeError('Туннель недоступен 120 с. Прямой выход заблокирован.')

    def connect(self):
        with self.lock:
            proc, port = self.proc, self.port
            if not port or not self.online.is_set() or proc is None or proc.poll() is not None:
                raise OSError('Tunnel unavailable')
        sock = socket.create_connection(('127.0.0.1', port), timeout=10)
        with self.lock:
            if (proc is not self.proc or port != self.port or proc.poll() is not None
                    or not self.online.is_set()):
                sock.close()
                raise OSError('Tunnel changed')
        return sock

    def start(self):
        with self.lock:
            if self.proc is not None:
                raise RuntimeError('Туннель уже запущен.')
            self.error = self.offline_since = None
            cmd = [BROWSER, '--desktop-tunnel', self.pair['profile'], self.pair['store_id']]
            self.proc = sp.Popen(cmd, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.DEVNULL)
            threading.Thread(target=self._listen, args=(self.proc,), daemon=True).start()
        deadline = time.monotonic() + 75
        while not self.quit.is_set():
            self.check()
            if self.online.wait(.15):
                return
            if time.monotonic() >= deadline:
                raise RuntimeError('Нет соединения через выбранный профиль. Проверьте его в minibrowser.')

    def stop(self):
        with self.lock:
            proc, self.proc = self.proc, None
            self.online.clear()
            self.port = None
        if proc:
            # The browser, not the UI process, owns the shared SSH child.
            proc.stdin.close()
            try:
                proc.wait(timeout=5)
            except sp.TimeoutExpired:
                # The helper may still be in its bounded SSH/GeoIP check. Let
                # it release the shared tunnel normally once the check returns.
                threading.Thread(target=proc.wait, daemon=True).start()
