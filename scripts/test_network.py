#!/usr/bin/env python3
"""Smoke test of the launcher, country guard, SOCKS5 and recovery. No external traffic."""
import contextlib
import os
import queue
import socketserver
import subprocess
import sys
import threading
import time
from pathlib import Path

from test_profiles import close_app, temporary_home

HOST = b'mb-network.local'
URL = 'http://' + HOST.decode() + '/check'


class Socks(socketserver.StreamRequestHandler):
    timeout = 6

    def handle(self):
        # The only destination served is a synthetic HTTP page. In particular
        # all GeoIP lookups are refused, even if DNS would otherwise succeed.
        r, w = self.rfile, self.wfile
        hello = r.read(2)
        if len(hello) != 2 or hello[0] != 5:
            return
        methods = r.read(hello[1])
        if not self.server.online.is_set() or 0 not in methods:
            w.write(b'\x05\xff')
            return
        w.write(b'\x05\x00')
        if r.read(4) != b'\x05\x01\x00\x03':
            return
        size = r.read(1)
        if not size:
            return
        host, port = r.read(size[0]), int.from_bytes(r.read(2), 'big')
        if host != HOST or port != 80:
            w.write(b'\x05\x02\x00\x01' + b'\x00' * 6)
            return
        self.server.connections.put('attempt')
        w.write(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50')
        line = r.readline(4096)
        while r.readline(4096).strip():
            pass
        body = b'<!doctype html><title>ok</title>'
        if line.startswith(b'GET /check '):
            self.server.pages.put('loaded')
        w.write(b'HTTP/1.1 200 OK\r\nConnection: close\r\nCache-Control: no-store\r\n'
                + f'Content-Length: {len(body)}\r\n\r\n'.encode() + body)


@contextlib.contextmanager
def launch(env, *args):
    events = queue.Queue()
    with subprocess.Popen(args, env=env, stderr=subprocess.PIPE, text=True,
                          encoding='utf-8', errors='replace') as app:
        def read():
            for line in app.stderr:
                print(line.rstrip(), flush=True)
                events.put(line.rstrip())
            events.put(None)

        def wait_for(expected):
            until = time.monotonic() + 40
            while time.monotonic() < until:
                try:
                    line = events.get(timeout=max(0.1, until - time.monotonic()))
                except queue.Empty:
                    break
                if line is None:
                    break
                if expected in line:
                    return
            raise SystemExit(f'FAIL: did not observe {expected!r}, exit={app.poll()}')

        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        try:
            yield wait_for
        finally:
            close_app(app)
            reader.join(timeout=5)


def test(binary):
    with temporary_home() as home, socketserver.ThreadingTCPServer(('127.0.0.1', 0), Socks) as server:
        env = dict(os.environ, MINIBROWSER_HOME=home, MINIBROWSER_DEBUG='1')
        with launch(env, binary) as wait:
            wait('LauncherReady')
        server.daemon_threads = True
        server.online = threading.Event()
        server.connections, server.pages = queue.Queue(), queue.Queue()
        threading.Thread(target=server.serve_forever, daemon=True).start()
        proxy = f'socks5://127.0.0.1:{server.server_address[1]}'
        try:
            server.online.set()
            with launch(env, binary, '--profile', 'guard', '--proxy', proxy,
                        '--preset', 'DE', URL) as wait:
                wait('NetStatus(Timer, blocked)')
                wait('ToolbarIpc')
                if not server.connections.empty():
                    raise SystemExit('FAIL: request before country verification')
            server.online.clear()
            with launch(env, binary, '--profile', 'resume', '--proxy', proxy, URL) as wait:
                wait('NetStatus(Timer, blocked)')
                server.online.set()
                wait('NetStatus(Timer, ok)')
                server.pages.get(timeout=20)
                server.online.clear()
                wait('NetStatus(Timer, blocked)')
                server.online.set()
                wait('NetStatus(Timer, ok)')
                server.pages.get(timeout=20)
            print('PASS: launcher, blocked country, SOCKS5, outage, reload via recovered proxy')
        finally:
            server.shutdown()
            if os.name == 'nt':
                time.sleep(2)


if __name__ == '__main__':
    test(Path(sys.argv[1]).resolve())
