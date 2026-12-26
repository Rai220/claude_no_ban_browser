#!/usr/bin/env python3
"""Два окна на одном локальном сайте. Прокси не подключается к внешней сети."""
import contextlib
import os
import shutil
import queue
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

# Две страницы на разных поддоменах одного сайта. Окно входа видит cookies
# своего профиля и возвращает результат родителю только после записи в IndexedDB.
START = """<!doctype html><script>
const login = 'http://id.DOMAIN';
const popup = window.open(login + location.pathname, 'login');
onmessage = e => {
  if (e.origin === login && e.source === popup && e.data === 'ready')
    fetch(location.pathname + '/done');
};
if (!popup) fetch('/failure/popup');
</script>"""

LOGIN = """<!doctype html><script>
const [, who, stage] = location.pathname.split('/');
const fresh = stage === 'new';
const expected = fresh ? null : who;
function fail(reason) { fetch('/failure/' + reason); }
const openDB = indexedDB.open('demo', 1);
openDB.onerror = () => fail('open');
openDB.onupgradeneeded = () => openDB.result.createObjectStore('accounts');
openDB.onsuccess = () => {
  const db = openDB.result;
  const tx = db.transaction('accounts', 'readwrite');
  tx.onabort = () => fail('abort');
  const table = tx.objectStore('accounts');
  const previous = table.get('active');
  previous.onsuccess = () => {
    if ((previous.result ?? null) !== expected) return fail('indexedDB');
    if (localStorage.getItem('active') !== expected) return fail('localStorage');
    if (fresh) {
      table.put(who, 'active');
      localStorage.setItem('active', who);
    }
    tx.oncomplete = async () => {
      db.close();
      const response = await fetch(location.pathname + '/confirm');
      if (!response.ok) return;
      opener.postMessage('ready', 'http://app.DOMAIN');
      window.close();
    };
  };
};
</script>"""


class Proxy(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_CONNECT(self):
        if self.path not in (f'app.{self.server.domain}:80', f'id.{self.server.domain}:80'):
            self.send_error(502)
            return
        self.send_response_only(200)
        self.end_headers()
        self.handle_one_request()

    def fail(self, reason):
        self.server.results.put(reason)
        self.send_error(400)

    def do_GET(self):
        # WebKitGTK и WebView2 отправляют HTTP-прокси абсолютный URL.
        target = urlsplit(self.path)
        if target.netloc:
            if target.scheme != 'http' or target.netloc != self.headers.get('Host'):
                self.send_error(400)
                return
            self.path = target.path
        if self.path.startswith('/failure/'):
            return self.fail(self.path)
        name, stage = self.server.scenario
        base = f'/{name}/{stage}'
        app = 'app.' + self.server.domain
        login = 'id.' + self.server.domain
        host = self.headers.get('Host', '').removesuffix(':80')
        action = {
            (app, base): 'start', (login, base): 'login',
            (login, base + '/confirm'): 'confirm', (app, base + '/done'): 'done',
        }.get((host, self.path))
        if not action:
            self.send_error(404)
            return
        self.server.seen.append(action)
        # Проверяем входящий HTTP-заголовок до любой записи. JS не видит HttpOnly.
        cookies = SimpleCookie(self.headers.get('Cookie', ''))
        incoming = {k: v.value for k, v in cookies.items()}
        if any(v != name for v in incoming.values()):
            return self.fail(f'{name}/{action}: foreign cookie')
        if stage == 'new' and action != 'done':
            if incoming:
                return self.fail(f'{name}/{action}: expected empty cookie store')
        elif incoming.get('persistent') != name:
            return self.fail(f'{name}/{action}: missing persistent cookie')
        elif stage == 'new' and incoming.get('session') != name:
            return self.fail(f'{name}/{action}: session cookie missing in opener')

        self.send_response(200)
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Connection', 'close')
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        if action == 'confirm' and stage == 'new':
            flags = f'Domain={self.server.domain}; Path=/; HttpOnly; SameSite=Lax'
            self.send_header('Set-Cookie', f'persistent={name}; Max-Age=3600; {flags}')
            self.send_header('Set-Cookie', f'session={name}; {flags}')
        self.end_headers()
        page = {'start': START, 'login': LOGIN}.get(action, 'ok')
        self.wfile.write(page.replace('DOMAIN', self.server.domain).encode())
        if action == 'done':
            self.server.results.put('ok')


@contextlib.contextmanager
def temporary_home():
    # Процесс WebView2 может завершить запись немного позже самого окна.
    path = tempfile.mkdtemp()
    try:
        yield path
    finally:
        until = time.monotonic() + 15
        while os.path.exists(path):
            try:
                shutil.rmtree(path)
            except PermissionError:
                if os.name != 'nt' or time.monotonic() >= until:
                    raise
                time.sleep(.25)


def close_app(app):
    if app.poll() is not None:
        return
    if os.name == 'nt':
        # Дать WebView2 закрыть профиль и записать cookies перед повторным запуском.
        import ctypes
        from ctypes import wintypes
        user = ctypes.windll.user32
        callback = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        @callback
        def close(hwnd, unused):
            hwnd = wintypes.HWND(hwnd)
            pid = wintypes.DWORD()
            user.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if pid.value == app.pid and user.IsWindowVisible(hwnd):
                user.PostMessageW(hwnd, 0x0010, 0, 0)  # WM_CLOSE
            return True
        user.EnumWindows(close, 0)
        try:
            app.wait(timeout=6)
            return
        except subprocess.TimeoutExpired:
            pass
    app.terminate()
    app.wait(timeout=5)


def test(binary):
    with temporary_home() as home, ThreadingHTTPServer(('127.0.0.1', 0), Proxy) as server:
        server.domain = 'mb-' + uuid.uuid4().hex + '.local'
        server.results = queue.Queue()
        threading.Thread(target=server.serve_forever, daemon=True).start()
        env = dict(os.environ, MINIBROWSER_HOME=home, MINIBROWSER_DEBUG="1")
        proxy = f'http://127.0.0.1:{server.server_port}'
        try:
            for stage, order in [('new', ('alpha', 'beta')), ('reopen', ('beta', 'alpha'))]:
                processes = []
                try:
                    for name in order:
                        server.scenario = (name, stage)
                        server.seen = []
                        cmd = [binary, '--profile', name]
                        if stage == 'new':
                            cmd += ['--proxy', proxy]
                        cmd.append(f'http://app.{server.domain}/{name}/{stage}')
                        processes.append(subprocess.Popen(cmd, env=env))
                        try:
                            result = server.results.get(timeout=35)
                        except queue.Empty:
                            result = 'timeout'
                        if (result != 'ok' or server.seen != ['start', 'login', 'confirm', 'done']
                                or any(app.poll() is not None for app in processes)):
                            raise SystemExit(f'FAIL {name}/{stage}: {result}, steps={server.seen}')
                    if stage == 'new':
                        time.sleep(2)  # дать WebKit записать постоянные cookies на диск
                finally:
                    for app in processes:
                        close_app(app)
                    if os.name == 'nt':
                        time.sleep(2)
            print('PASS: two concurrent profiles, login popup, session/persistent HttpOnly cookies, '
                  'localStorage, IndexedDB, relaunch in reverse order')
        finally:
            server.shutdown()


if __name__ == '__main__':
    test(Path(sys.argv[1] if len(sys.argv) > 1 else 'target/debug/minibrowser').resolve())
