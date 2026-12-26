"""Dedicated SSH transport for the paired profile. Keep a single proxy across reconnects."""
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess as sp
import threading
import time

from pair_config import resolve_pair

BROWSER = Path('/Applications/minibrowser.app/Contents/MacOS/minibrowser')
DATA = Path.home() / 'Library/Application Support/Claude US'


def load_pair():
    file = DATA / 'pair.json'
    try:
        for path, kind in ((DATA, stat.S_ISDIR), (file, stat.S_ISREG)):
            st = path.lstat()
            if not kind(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
                raise ValueError()
        cfg = json.loads(file.read_text())
        expected = resolve_pair(cfg['profile'], cfg['ssh_alias'], cfg['interface'])
        if cfg != expected or not BROWSER.is_file():
            raise ValueError()
        return cfg
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, sp.SubprocessError) as exc:
        raise RuntimeError('Проверьте привязку к SSH-профилю minibrowser в install.sh.') from exc


def terminate(proc):
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()


class Tunnel:
    def __init__(self, pair, quit_event):
        self.pair = pair
        self.quit = quit_event
        self.ssh = None
        self.active = None
        self.ready = threading.Condition()
        self.closed = False

    def stop(self):
        with self.ready:
            self.active = None
            self.closed = True
            self.ready.notify_all()
        terminate(self.ssh)

    def connect(self):
        with self.ready:
            def available():
                return self.closed or (self.active and self.active[0].poll() is None)
            if not self.ready.wait_for(available, timeout=15) or self.closed:
                raise OSError('Tunnel unavailable')
            ssh, port = self.active
        sock = socket.create_connection(('127.0.0.1', port), timeout=15)
        if ssh.poll() is not None:
            sock.close()
            raise OSError('Tunnel changed')
        return sock

    def command(self, port):
        args = ['/usr/bin/ssh', '-N', '-S', 'none', '-D', f'127.0.0.1:{port}',
                '-oBatchMode=yes', '-oExitOnForwardFailure=yes', '-oStrictHostKeyChecking=yes',
                '-oConnectTimeout=12', '-oServerAliveInterval=10', '-oServerAliveCountMax=5',
                '-oPermitLocalCommand=no', '-oForwardAgent=no', '-oForwardX11=no']
        iface = self.pair['interface']
        if iface:
            if not re.fullmatch('[A-Za-z0-9_.-]+', iface):
                raise ValueError('Invalid interface')
            args += ['-oProxyJump=none', f'-oProxyCommand="{BROWSER}" --ssh-transport %h %p {iface}']
        return args + ['--', self.pair['ssh_alias']]

    def start(self, child=None):
        limit = 120 if child else 30
        deadline = time.monotonic() + limit
        with self.ready:
            self.active = None
            self.closed = False

        def running():
            return not self.quit.is_set() and (not child or child.poll() is None)

        delay = 1
        while running() and time.monotonic() < deadline:
            with socket.socket() as temp:
                temp.bind(('127.0.0.1', 0))
                port = temp.getsockname()[1]
            self.ssh = sp.Popen(self.command(port), stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
            attempt = min(deadline, time.monotonic() + 15)
            while running() and self.ssh.poll() is None and time.monotonic() < attempt:
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=.5) as probe:
                        probe.sendall(b'\x05\x01\x00')
                        if probe.recv(2, socket.MSG_WAITALL) != b'\x05\x00':
                            raise OSError('SOCKS unavailable')
                except OSError:
                    self.quit.wait(.1)
                    continue
                if self.ssh.poll() is not None:
                    break
                with self.ready:
                    self.active = (self.ssh, port)
                    self.ready.notify_all()
                return True
            terminate(self.ssh)
            if running():
                self.quit.wait(max(0, min(delay, deadline - time.monotonic())))
                delay = min(delay * 2, 10)
        if not running():
            return False
        raise RuntimeError(f'SSH недоступен {limit} с. Прямой доступ заблокирован.')
