"""Only local UI resources and a single WebSocket to the guest's display."""
import base64
import contextlib
import http.server
import os
from pathlib import Path
import secrets
import select
import subprocess
import threading


class Viewer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, cmd, directory, online):
        super().__init__(('127.0.0.1', 0), Handler)
        self.host = '127.0.0.1:%d' % self.server_port
        self.path = '/' + secrets.token_urlsafe(36) + '/'
        self.origin = 'http://' + self.host
        self.root = Path(directory).resolve()
        self.cmd = cmd
        self.online = online
        self.display = threading.Lock()
        self.stop = threading.Event()
        self.shown = threading.Event()

    def start(self):
        threading.Thread(target=self.serve_forever, daemon=True).start()
        return self.origin + self.path

    def close(self):
        self.stop.set()
        self.shutdown()
        self.server_close()

    def handle_error(self, request, client_address):
        pass  # never emit the private path, headers, or display contents


class Handler(http.server.BaseHTTPRequestHandler):
    rbufsize = 0
    timeout = 10

    def log_message(self, *args):
        pass

    def do_GET(self):
        server = self.server
        if self.headers.get('Host') != server.host or not self.path.startswith(server.path):
            return self.send_error(404)
        name = self.path[len(server.path):]
        if name == 'display':
            return self.display()
        if name == 'status':
            data = b'ready' if server.online.is_set() else b'offline'
            mime = 'text/plain'
        else:
            name = name or 'index.html'
            file = (server.root / name).resolve()
            if (not file.is_relative_to(server.root) or not file.is_file() or
                    (name != 'index.html' and file.suffix != '.js')):
                return self.send_error(404)
            data = file.read_bytes()
            mime = 'text/html' if name == 'index.html' else 'text/javascript'
        self.send_response(200)
        self.send_header('Content-Type', mime + '; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Security-Policy',
            "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; "
            "img-src 'self' data: blob:; connect-src 'self' ws://" + server.host +
            "; frame-ancestors 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(data)

    def display(self):
        server = self.server
        key = self.headers.get('Sec-WebSocket-Key', '')
        if (self.headers.get('Origin') != server.origin or
                self.headers.get('Upgrade', '').lower() != 'websocket' or
                self.headers.get('Sec-WebSocket-Version') != '13'):
            return self.send_error(403)
        try:
            if len(base64.b64decode(key, validate=True)) != 16:
                raise ValueError()
        except ValueError:
            return self.send_error(400)
        if not server.display.acquire(blocking=False):
            return self.send_error(409)
        # Forward only the handshake fields needed by websockify. No host cookies or URL.
        try:
            cmd = server.cmd + ['socat', 'STDIO', 'UNIX-CONNECT:/tmp/desktop.ws']
            proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, bufsize=0)
            try:
                request = ('GET / HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\n'
                           'Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n'
                           'Sec-WebSocket-Key: ' + key + '\r\n\r\n')
                self.connection.settimeout(20)
                proc.stdin.write(request.encode('ascii'))
                while not server.stop.is_set():
                    ready, _, _ = select.select([self.connection, proc.stdout], [], [], .5)
                    for channel in ready:
                        if channel is proc.stdout:
                            chunk = os.read(channel.fileno(), 65536)
                            if not chunk:
                                return
                            self.connection.sendall(chunk)
                            server.shown.set()
                        else:
                            chunk = memoryview(self.connection.recv(65536))
                            if not chunk:
                                return
                            while chunk:
                                chunk = chunk[os.write(proc.stdin.fileno(), chunk):]
            finally:
                with contextlib.suppress(OSError):
                    proc.stdin.close()
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(2)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                proc.stdout.close()
        finally:
            server.display.release()
