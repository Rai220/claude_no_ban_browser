"""Explicit, per-session capabilities. Host operations never come from the viewer page."""
import base64
import contextlib
import json
import os
from pathlib import Path
import queue
import secrets
import select
import socket
import stat
import subprocess as sp
import threading
import time

from mac_folder import Folder
from transport import browser_socket_path, terminate

REQUEST = 2 * 1024 * 1024
REPLY = 8 * 1024 * 1024
FOLDER = ('folder_list', 'folder_read', 'folder_write')
TAB = ('tab_view', 'tab_click', 'tab_scroll')


def encode(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(',', ':')).encode('utf8') + b'\n'


def error(text):
    return {'error': text}


def tab_request(pair, name, args):
    limits = {'tab_view': {}, 'tab_click': {'x': (0, 16384), 'y': (0, 16384)},
              'tab_scroll': {'dy': (-2000, 2000)}}[name]
    if set(args) != set(limits) or not all(type(args[k]) is int and lo <= args[k] <= hi
                                           for k, (lo, hi) in limits.items()):
        return error('Invalid tab arguments.')
    path = browser_socket_path(pair).with_name('v')
    for item, test in [(path.parent, stat.S_ISDIR), (path, stat.S_ISSOCK)]:
        st = item.lstat()
        if not test(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            return error('Private minibrowser channel unavailable.')
    request = {key: pair[key] for key in ('profile', 'store_id')}
    request.update(name=name, arguments=args)
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(55)
        client.connect(str(path))
        client.sendall(encode(request))
        with client.makefile('rb') as stream:
            line = stream.readline(REPLY + 1)
    if len(line) > REPLY or not line.endswith(b'\n'):
        raise ValueError()
    result = json.loads(line)
    if isinstance(result, dict) and ('content' in result or 'error' in result):
        return result
    raise ValueError()


class MacTools:
    def __init__(self, cmd, pair, online, quit_event, emit):
        self.cmd, self.pair, self.online, self.quit, self.emit = cmd, pair, online, quit_event, emit
        self.helper = None
        self.folder = None
        self.write = False
        self.tab_until = 0
        self.screen_until = 0
        self.frames = {}
        self.generation = 0
        self.lock = threading.RLock()
        self.approvals = {}

    def start(self):
        self.helper = sp.Popen(self.cmd + ['/usr/bin/python3', '-I', '/opt/tools_server.py', 'relay'],
                               stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.DEVNULL)
        if (not select.select([self.helper.stdout], [], [], 8)[0]
                or self.helper.stdout.readline(16) != b'READY\n'):
            raise RuntimeError('Не запустились локальные инструменты.')
        threading.Thread(target=self.serve, daemon=True).start()
        self.emit('TOOLS ready')

    def _revoke(self, which):
        with self.lock:
            self.generation += 1
            for answer in [*self.approvals.values(), *self.frames.values()]:
                with contextlib.suppress(queue.Full):
                    answer.put_nowait(False)
            if which in ('folder', 'all') and self.folder is not None:
                self.folder.close()
                self.folder = None
                self.write = False
            if which in ('screen', 'all'):
                self.screen_until = 0
            if which in ('tab', 'all'):
                self.tab_until = 0

    def check(self):
        if self.quit.is_set() or not self.online.is_set() or (self.helper and self.helper.poll() is not None):
            if self.folder or self.tab_until or self.screen_until:
                self._revoke('all')
                self.emit('TOOLS off')
        elif self.screen_until and time.monotonic() >= self.screen_until:
            self._revoke('screen')
            self.emit('TOOLS screen-off')
        elif self.tab_until and time.monotonic() >= self.tab_until:
            self._revoke('tab')
            self.emit('TOOLS tab-off')

    def action(self, line):
        # Only received via stdin of the trusted native wrapper. The MCP
        # request handler cannot select a folder or approve its own changes.
        with self.lock:
            self.check()
            if line.startswith('FRAME '):
                parts = line.split(' ', 2)
                if len(parts) == 3 and parts[1] in self.frames:
                    with contextlib.suppress(queue.Full):
                        self.frames[parts[1]].put_nowait(parts[2])
                return
            if line.startswith('WRITE '):
                parts = line.split()
                if len(parts) == 3 and parts[1] in self.approvals:
                    with contextlib.suppress(queue.Full):
                        self.approvals[parts[1]].put_nowait(parts[2] == 'yes')
                return
            if line == 'REVOKE':
                self._revoke('all')
                self.emit('TOOLS off')
                return
            if self.quit.is_set() or not self.online.is_set():
                self.emit('NOTICE Для доступа нужен активный туннель minibrowser.')
                return
            if line == 'SCREEN':
                self.screen_until = time.monotonic() + 300
                self.emit('TOOLS screen')
            elif line == 'SCREEN-OFF':
                self._revoke('screen')
                self.emit('TOOLS screen-off')
            elif line == 'TAB':
                self.tab_until = time.monotonic() + 300
                self.emit('TOOLS tab')
            elif line == 'TAB-OFF':
                self._revoke('tab')
                self.emit('TOOLS tab-off')
            elif line.startswith('FOLDER '):
                self._revoke('folder')
                self.emit('TOOLS folder-off')
                try:
                    _, mode, raw = line.split()
                    if mode not in ('ro', 'rw') or len(raw) > 8192:
                        raise ValueError()
                    path = Path(base64.b64decode(raw, validate=True).decode('utf8'))
                    if not path.is_absolute():
                        raise ValueError()
                    self.folder = Folder(path, writable=mode == 'rw')
                    self.write = mode == 'rw'
                except (ValueError, OSError, TypeError):
                    self.emit('NOTICE Выберите локальную рабочую папку без ссылок и скрытых каталогов.')
                    return
                self.emit('TOOLS folder-' + mode)

    def confirm_write(self, path, generation):
        if not isinstance(path, str) or len(path.encode('utf8')) > 800 or not path.isprintable():
            return False
        nonce = secrets.token_hex(12)
        with self.lock:
            if generation != self.generation or not self.write:
                return False
            answer = self.approvals[nonce] = queue.Queue(1)
        try:
            self.emit('CONFIRM ' + nonce + ' ' + base64.b64encode(path.encode()).decode())
            return answer.get(timeout=55)
        except queue.Empty:
            return False
        finally:
            with self.lock:
                self.approvals.pop(nonce, None)

    def snapshot(self, version):
        nonce = secrets.token_hex(12)
        with self.lock:
            if version != self.generation or not self.screen_until:
                return error('Screen access is off. Use the native Mac access menu to choose a display.')
            answer = self.frames[nonce] = queue.Queue(1)
        try:
            self.emit('SNAPSHOT ' + nonce)
            frame = answer.get(timeout=55)
            if not isinstance(frame, str) or frame == 'cancel' or len(frame) > 5_400_000:
                return error('Screen sharing cancelled.')
            if not base64.b64decode(frame, validate=True).startswith(b'\xff\xd8\xff'):
                return error('Invalid snapshot.')
            return {'content': [{'type': 'image', 'mimeType': 'image/jpeg', 'data': frame}]}
        except (queue.Empty, ValueError):
            return error('No approved snapshot.')
        finally:
            with self.lock:
                self.frames.pop(nonce, None)

    def dispatch(self, msg):
        if not isinstance(msg, dict) or set(msg) != {'name', 'arguments'}:
            return error('Invalid request.')
        name, args = msg['name'], msg['arguments']
        if not isinstance(args, dict) or not isinstance(name, str):
            return error('Invalid request.')
        with self.lock:
            self.check()
            if self.quit.is_set() or not self.online.is_set():
                return error('SSH tunnel offline. Access revoked.')
            version = self.generation
            if name == 'mac_view' and not args:
                if not self.screen_until:
                    return error('Screen access is off. Use the native Mac access menu to choose a display.')
            elif name in TAB:
                if not self.tab_until:
                    return error('Tab access is off. Use the Mac access menu and share a tab in minibrowser.')
            elif name in FOLDER:
                if self.folder is None:
                    return error('No Mac folder shared. Ask the user to choose a folder in the Mac access menu.')
                if name == 'folder_write' and not self.write:
                    return error('Read-only folder.')
            else:
                return error('Unknown tool.')
        try:
            if name == 'mac_view':
                result = self.snapshot(version)
            elif name in TAB:
                result = tab_request(self.pair, name, args)
            else:
                if name == 'folder_write' and not self.confirm_write(args.get('path'), version):
                    return error('Write not approved.')
                with self.lock:
                    self.check()
                    if version != self.generation or self.folder is None:
                        return error('Access revoked.')
                    data = self.folder.call(name, args)
                    result = {'content': [{'type': 'text', 'text': json.dumps(data, ensure_ascii=False)}]}
        except (TypeError, OSError, ValueError, OverflowError):
            return error('Share the active tab in the selected profile.' if name in TAB else
                         'File unavailable or outside permitted folder and size limits.')
        with self.lock:
            self.check()
            if version != self.generation:
                return error('Access revoked.')
            return result

    def serve(self):
        proc = self.helper
        try:
            while not self.quit.is_set():
                raw = proc.stdout.readline(REQUEST + 1)
                if not raw or len(raw) > REQUEST or not raw.endswith(b'\n'):
                    return
                try:
                    response = encode(self.dispatch(json.loads(raw)))
                except (TypeError, ValueError, RecursionError, OverflowError):
                    response = encode(error('Invalid input.'))
                if len(response) > REPLY:
                    response = encode(error('Result too large.'))
                proc.stdin.write(response)
                proc.stdin.flush()
        except OSError:
            pass
        finally:
            self._revoke('all')
            self.emit('TOOLS unavailable')

    def close(self):
        self._revoke('all')
        terminate(self.helper)
