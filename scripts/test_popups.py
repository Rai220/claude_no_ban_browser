#!/usr/bin/env python3
"""Локальный тест minibrowser на macOS. Все ответы отдаёт тестовый CONNECT-прокси."""
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# Имена .local позволяют проверить обычный HTTP и в подписанном .app.
# Оба сайта обслуживает сам тестовый прокси, DNS ему не нужен.
START = """<!doctype html><title>Popup test</title>
<form method="post" action="http://mb-login.local/form" target="form-login">
  <input type="hidden" name="test" value="ok">
</form>
<script>
const login = 'http://mb-login.local';
const fail = reason => fetch('/fail-' + reason);
let child;
let step = 'callback';
onmessage = e => {
  if (e.origin !== login || e.data !== step || !e.source) return fail('message');
  if (child && child !== e.source) return fail('source');
  if (step === 'callback') {
    step = 'form';
    child = null;
    document.forms[0].submit();
  } else if (step === 'form') {
    step = 'blank';
    child = window.open('', 'initially-blank');
    if (!child) return fail('blank');
    child.location = login + '/blank';
  } else {
    window.open(login + '/isolated', '_blank', 'noopener');
  }
};
if (!navigator.userAgent.includes('AppleWebKit/') || navigator.userAgent.includes('Chrome/') || window.chrome || window.RTCPeerConnection) {
  fail('profile');
} else {
  child = window.open(login + '/login', 'auth');
  if (!child) fail('open');
}
</script>"""


class Proxy(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_CONNECT(self):
        # Не устанавливаем ни одного исходящего соединения, в том числе для GeoIP.
        if self.path not in ('mb-app.local:80', 'mb-login.local:80'):
            self.send_error(502)
            return
        self.send_response_only(200)
        self.end_headers()
        self.handle_one_request()

    def respond(self, html):
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.end_headers()
        self.wfile.write(html.encode())

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        if self.path != '/form' or data != b'test=ok':
            return self.server.finish('unexpected POST')
        self.do_GET()

    def do_GET(self):
        self.server.seen.append((self.command, self.path))
        ua = self.headers.get('User-Agent', '')
        if 'AppleWebKit/' not in ua or 'Chrome/' in ua:
            return self.server.finish('unexpected Chrome header')
        if self.path == '/start':
            self.respond(START)
        elif self.path == '/login':
            self.send_response(302)
            self.send_header('Set-Cookie', 'session=test; HttpOnly; Path=/; SameSite=Lax')
            self.send_header('Location', '/callback')
            self.end_headers()
        elif self.path in ('/callback', '/blank', '/form'):
            if self.path != '/form' and 'session=test' not in self.headers.get('Cookie', ''):
                return self.server.finish('missing cookie')
            self.respond("""<script>
function report() {
  opener.postMessage(location.pathname.slice(1), 'http://mb-app.local');
  window.close();
}
if (!opener || window.RTCPeerConnection || window.chrome) fetch('/fail-child');
else if (location.pathname === '/blank') {
  history.replaceState(null, '', '/blank?code=private-test-value');
  const nested = window.open('http://mb-app.local/nested', 'nested');
  if (!nested) fetch('/fail-nested');
  onmessage = e => {
    if (e.origin !== 'LOOPBACK' || e.source !== nested) return fetch('/fail-source');
    report();
  };
} else report();
</script>""".replace('LOOPBACK', self.server.loopback))
        elif self.path == '/nested':
            if self.headers.get('Cookie'):
                return self.server.finish('cookie shared with unrelated domain')
            self.send_response(302)
            self.send_header('Location', self.server.loopback + '/cli?code=private-test-value')
            self.end_headers()
        elif self.path == '/cli?code=private-test-value':
            if self.headers.get('Host') != f'127.0.0.1:{self.server.server_port}':
                return self.server.finish('wrong CLI callback host')
            self.respond("""<script>
opener.postMessage('nested', 'http://mb-login.local');
window.close();
</script>""")
        elif self.path == '/isolated':
            self.respond("""<script>
fetch(opener ? '/fail-noopener' : '/done').then(() => window.close());
</script>""")
        elif self.path == '/done' or self.path.startswith('/fail-'):
            self.respond('ok')
            self.server.finish(self.path)
        else:
            self.send_error(404)


def test(binary):
    done = threading.Event()
    results = []
    closed = threading.Event()
    log = []

    def read_log(stream):
        count = 0
        for line in stream:
            log.append(line)
            if ', Close)' in line:
                count += 1
                if count == 5:
                    closed.set()
        done.set()

    def finish(reason):
        results.append(reason)
        done.set()

    with tempfile.TemporaryDirectory() as home, ThreadingHTTPServer(('127.0.0.1', 0), Proxy) as proxy:
        proxy.seen, proxy.finish = [], finish
        proxy.loopback = f'http://127.0.0.1:{proxy.server_port}'
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        env = dict(os.environ, MINIBROWSER_HOME=home, MINIBROWSER_DEBUG='1')
        cmd = [binary, '--profile', 'popup-test', '--proxy',
               proxy.loopback, 'http://mb-app.local/start']
        with subprocess.Popen(cmd, env=env, stderr=subprocess.PIPE, text=True) as app:
            reader = threading.Thread(target=read_log, args=(app.stderr,), daemon=True)
            reader.start()
            try:
                done.wait(40)
                if results == ['/done']:
                    # Дождаться обработки webViewDidClose последней вкладки.
                    closed.wait(5)
            finally:
                app.terminate()
                app.wait(timeout=5)
                reader.join(timeout=2)
                proxy.shutdown()
        expected = [('GET', '/start'), ('GET', '/login'), ('GET', '/callback'),
                    ('POST', '/form'), ('GET', '/blank'), ('GET', '/nested'),
                    ('GET', '/cli?code=private-test-value'), ('GET', '/isolated'), ('GET', '/done')]
        trace = ''.join(log)
        opened = re.findall(r'PopupReady\((\d+)\)', trace)
        ended = re.findall(r'Page\((\d+), Close\)', trace)
        if (results != ['/done'] or proxy.seen != expected or
                len(opened) != 5 or sorted(opened) != sorted(ended) or
                f'Page({opened[2]}, ContentIpc)' not in trace or 'private-test-value' in trace):
            raise SystemExit(f'FAIL {results} {proxy.seen}\n{trace}')
        session = Path(home) / 'profiles/popup-test/session.json'
        if 'url' in json.loads(session.read_text()):
            raise SystemExit('FAIL: session contains a URL')
        print('PASS: window.open, redirect, cookies, postMessage, POST, about:blank, nested popup, CLI callback, noopener, close')


if __name__ == '__main__':
    test(Path(sys.argv[1] if len(sys.argv) > 1 else 'target/debug/minibrowser').resolve())
