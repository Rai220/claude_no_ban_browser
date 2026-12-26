"""Linux xdg-open adapter. The guest never opens a port or accesses host files."""
import os
import socket
import subprocess
import sys
from pathlib import Path

PATH = '/tmp/claude-us-login.sock'
LIMIT = 16384


def listen():
    os.umask(0o077)
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(PATH)
        server.listen(3)
        print('READY', flush=True)
        while True:
            conn, _ = server.accept()
            with conn:
                try:
                    conn.settimeout(3)
                    line = conn.makefile('rb').readline(LIMIT + 1)
                    if not line.endswith(b'\n') or len(line) > LIMIT:
                        continue
                    sys.stdout.buffer.write(line)
                    sys.stdout.buffer.flush()
                    reply = sys.stdin.buffer.readline(16)
                    if not reply:
                        return
                    conn.sendall(b'LOCAL\n' if reply == b'LOCAL\n' else b'OK\n')
                except OSError:
                    continue


def forward(url):
    raw = url.encode()
    if len(raw) >= LIMIT or b'\n' in raw or b'\r' in raw:
        return 0
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(100)
        try:
            sock.connect(PATH)
            sock.sendall(raw + b'\n')
            return int(sock.makefile('rb').readline(16) == b'LOCAL\n')
        except OSError:
            return 0


def deliver():
    # Only the existing Linux instance can handle the agreed callback.
    url = sys.stdin.buffer.readline(LIMIT + 1).decode('ascii').rstrip('\n')
    if len(url) > LIMIT or not url.startswith('claude://login/google-auth?'):
        return 1
    pid = int(Path('/tmp/claude.pid').read_text())
    if not Path(f'/proc/{pid}/exe').samefile('/usr/lib/claude-desktop/claude-desktop'):
        return 1
    subprocess.run(['/usr/bin/python3', '-I', '/opt/check.py', '--launch'],
                   check=True, timeout=20, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    os.execv('/usr/bin/claude-desktop', ['claude-desktop', url])


if __name__ == '__main__':
    if sys.argv[1:] == ['listen']:
        listen()
    elif sys.argv[1:] == ['return']:
        sys.exit(deliver())
    elif len(sys.argv) == 3 and sys.argv[1] == 'open':
        sys.exit(forward(sys.argv[2]))
    else:
        sys.exit(2)
