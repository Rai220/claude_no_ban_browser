"""Native Windows process tree in a fresh AppContainer with no network capabilities."""
import contextlib
import ctypes as c
from ctypes import wintypes as w
import os
from pathlib import Path
import subprocess as sp
import sys
import threading
import time
import uuid

if sys.platform != 'win32':
    raise ImportError('Windows required')
import msvcrt

P, D, H, S = c.c_void_p, w.DWORD, w.HANDLE, c.c_size_t
kernel = c.WinDLL('kernel32', use_last_error=True)
security = c.WinDLL('advapi32', use_last_error=True)
userenv = c.WinDLL('userenv', use_last_error=True)


def api(lib, name, result, *args):
    func = getattr(lib, name)
    func.restype, func.argtypes = result, args
    return func


def check(value):
    if not value:
        raise c.WinError(c.get_last_error())
    return value


class Startup(c.Structure):
    _fields_ = [('cb', D), ('reserved', P), ('desktop', P), ('title', P),
                ('window', D * 7), ('flags', D), ('show', w.WORD), ('reserved2size', w.WORD),
                ('reserved2', P), ('stdin', H), ('stdout', H), ('stderr', H), ('attrs', P)]


class Proc(c.Structure):
    _fields_ = [('process', H), ('thread', H), ('pid', D), ('tid', D)]


class Caps(c.Structure):
    _fields_ = [('sid', P), ('caps', P), ('count', D), ('reserved', D)]


class JobInfo(c.Structure):
    _fields_ = [('time_limits', c.c_int64 * 2), ('flags', D), ('min_ws', S), ('max_ws', S),
                ('active', D), ('affinity', S), ('priority', D), ('scheduling', D),
                ('io', c.c_uint64 * 6), ('memory', S * 4)]


create_profile = api(userenv, 'CreateAppContainerProfile', w.LONG, w.LPCWSTR, w.LPCWSTR, w.LPCWSTR, P, D, P)
delete_profile = api(userenv, 'DeleteAppContainerProfile', w.LONG, w.LPCWSTR)
free_sid = api(security, 'FreeSid', P, P)
same_sid = api(security, 'EqualSid', w.BOOL, P, P)
sid_string = api(security, 'ConvertSidToStringSidW', w.BOOL, P, P)
free = api(kernel, 'LocalFree', P, P)
close = api(kernel, 'CloseHandle', w.BOOL, H)
make_job = api(kernel, 'CreateJobObjectW', H, P, P)
set_job = api(kernel, 'SetInformationJobObject', w.BOOL, H, D, P, D)
stop_job = api(kernel, 'TerminateJobObject', w.BOOL, H, D)
ctrl_handler = c.WINFUNCTYPE(w.BOOL, D)
console_hook = api(kernel, 'SetConsoleCtrlHandler', w.BOOL, ctrl_handler, w.BOOL)
init = api(kernel, 'InitializeProcThreadAttributeList', w.BOOL, P, D, D, P)
add = api(kernel, 'UpdateProcThreadAttribute', w.BOOL, P, D, S, P, S, P, P)
release = api(kernel, 'DeleteProcThreadAttributeList', None, P)
launch = api(kernel, 'CreateProcessW', w.BOOL, w.LPCWSTR, w.LPWSTR, P, P, w.BOOL, D, P, w.LPCWSTR, P, P)
assign = api(kernel, 'AssignProcessToJobObject', w.BOOL, H, H)
terminate = api(kernel, 'TerminateProcess', w.BOOL, H, D)
resume = api(kernel, 'ResumeThread', D, H)
wait = api(kernel, 'WaitForSingleObject', D, H, D)
code = api(kernel, 'GetExitCodeProcess', w.BOOL, H, P)
open_token = api(security, 'OpenProcessToken', w.BOOL, H, D, P)
get_token = api(security, 'GetTokenInformation', w.BOOL, H, D, P, D, P)


def token_info(token, kind):
    length = D()
    get_token(token, kind, None, 0, c.byref(length))
    check(length.value)
    buf = c.create_string_buffer(length.value)
    check(get_token(token, kind, buf, length, c.byref(length)))
    return buf


def verify(process, sid):
    token = H()
    check(open_token(process, 0x0008, c.byref(token)))
    try:
        container = token_info(token, 29)   # TokenIsAppContainer
        caps = token_info(token, 30)        # TokenCapabilities
        package = token_info(token, 31)     # TokenAppContainerSid
        if (D.from_buffer(container).value != 1 or D.from_buffer(caps).value != 0 or
                not same_sid(P.from_buffer(package), sid)):
            raise RuntimeError('Не подтверждена изоляция процесса Windows.')
    finally:
        close(token)


class Child:
    def __init__(self, handle, pipes):
        self.handle = handle
        self.stdin, self.stdout = pipes
        self.returncode = None

    def poll(self):
        if self.returncode is not None:
            return self.returncode
        result = wait(self.handle, 0)
        if result == 258:
            return None
        if result != 0:
            raise c.WinError(c.get_last_error())
        status = D()
        check(code(self.handle, c.byref(status)))
        self.returncode = status.value
        return self.returncode

    def wait(self, timeout=None):
        end = None if timeout is None else time.monotonic() + timeout
        while self.poll() is None:
            if end is not None and time.monotonic() >= end:
                raise TimeoutError('Windows child timed out')
            time.sleep(.05)
        return self.returncode

    def close(self):
        if self.handle:
            if self.poll() is None:
                terminate(self.handle, 1)
                wait(self.handle, 2000)
            close(self.handle)
            self.handle = None
        for pipe in (self.stdin, self.stdout):
            if pipe is not None:
                with contextlib.suppress(OSError):
                    pipe.close()


query_dos = api(kernel, 'QueryDosDeviceW', D, w.LPCWSTR, w.LPWSTR, D)
remove_dos = api(kernel, 'DefineDosDeviceW', w.BOOL, D, w.LPCWSTR, w.LPCWSTR)


def dos_target(name):
    buf = c.create_unicode_buffer(32768)
    if query_dos(name, buf, len(buf)):
        return buf.value
    if c.get_last_error() != 2:
        raise c.WinError(c.get_last_error())
    return None


class Guard:
    """Only grant access to the selected project and dedicated client directories."""
    def __init__(self):
        self.name = 'minibrowser.cli.' + uuid.uuid4().hex
        self.sid = P()
        self.job = None
        self.paths = []
        self.children = []
        self.granted_null = False
        self.drive = None
        self.cleaned = threading.Event()
        self.closing = threading.Event()
        self.handler = None

    def _window_closed(self, event):
        if event not in (2, 5, 6):  # Close window, logoff, shutdown
            return False
        self.closing.set()
        if self.job:
            stop_job(self.job, 1)
        self.cleaned.wait(4)
        return False

    def __enter__(self):
        if c.sizeof(P) != 8 or c.sizeof(Startup) != 112 or c.sizeof(JobInfo) != 144:
            raise RuntimeError('Нужна 64-разрядная версия Python для Windows.')
        status = create_profile(self.name, self.name, 'minibrowser', None, 0, c.byref(self.sid))
        if status < 0:
            raise c.WinError(status & 0xffff)
        try:
            text = w.LPWSTR()
            check(sid_string(self.sid, c.byref(text)))
            try:
                self.identifier = '*' + text.value
            finally:
                free(text)
            self.job = check(make_job(None, None))
            limits = JobInfo()
            limits.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            check(set_job(self.job, 9, c.byref(limits), c.sizeof(limits)))
            if os.isatty(0):
                self.handler = ctrl_handler(self._window_closed)
                check(console_hook(self.handler, True))
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def _acl(self, path, *args):
        exe = Path(os.environ['SystemRoot']) / 'System32/icacls.exe'
        sp.run([exe, path, *args, '/L', '/Q'], cwd=exe.parent, check=True,
               stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL,
               creationflags=sp.CREATE_NO_WINDOW, timeout=90)

    def grant(self, path, write=False):
        path = Path(path).resolve(strict=True)
        if (not path.is_dir() or path == path.parent or path.drive.startswith(chr(92)*2)
                or path == Path.home().resolve() or path in Path.home().resolve().parents):
            raise ValueError('Выберите отдельный каталог проекта.')
        mode = '(OI)(CI)' + ('M' if write else 'RX')
        self.paths.append(path)
        self._acl(path, '/grant', self.identifier + ':' + mode)

    def project(self, path):
        # Git for Windows resolves its working directory using the entire
        # parent chain. A temporary drive avoids granting any parent access.
        target = path.resolve(strict=True)
        self.grant(target, write=True)
        for letter in 'ZYXWVUTSRQPONMLKJIHGFED':
            drive = letter + ':'
            if dos_target(drive) is not None:
                continue
            subst = Path(os.environ['SystemRoot'])/'System32/subst.exe'
            result = sp.run([subst, drive, str(target)], cwd=subst.parent, stdin=sp.DEVNULL,
                            stdout=sp.DEVNULL, stderr=sp.DEVNULL, creationflags=sp.CREATE_NO_WINDOW, timeout=15)
            if result.returncode:
                continue
            raw = dos_target(drive)
            if raw is None or raw.casefold() != (chr(92) + '??' + chr(92) + str(target)).casefold():
                raise RuntimeError('Не удалось проверить временный диск проекта.')
            self.drive = drive, raw
            return Path(drive + chr(92))
        raise RuntimeError('Нет свободной буквы диска для локального проекта.')

    def check_null(self, helper, env):
        def available():
            with contextlib.closing(self.start([helper, '--win-nul'], helper.parent, env, pipes=True)) as probe:
                result = probe.wait(10)
                if result not in (0, 23):
                    raise RuntimeError('Не удалось проверить доступ к NUL.')
                return result == 0
        if not available():
            # Git uses the null device even for --version. Only the temporary
            # process SID can receive this grant, never a user or a group.
            null_permission(self.sid, True)
            self.granted_null = True
            if not available():
                raise RuntimeError('У Windows нет доступа к NUL для Git в этом сеансе.')

    def __exit__(self, *_):
        try:
            self._cleanup()
        finally:
            self.cleaned.set()
            if self.handler is not None:
                console_hook(self.handler, False)

    def _cleanup(self):
        failed = False
        if self.job:
            stop_job(self.job, 1)
            close(self.job)
            self.job = None
        for child in self.children:
            with contextlib.suppress(OSError):
                child.close()
        if self.drive:
            # Exact-match removal cannot unmap somebody else's replacement.
            if not remove_dos(1 | 2 | 4, *self.drive):
                failed = True
        for path in reversed(self.paths):
            try:
                self._acl(path, '/remove:g', self.identifier)
            except (OSError, sp.SubprocessError):
                failed = True
        if self.granted_null:
            try:
                null_permission(self.sid, False)
            except OSError:
                failed = True
        free_sid(self.sid)
        if delete_profile(self.name) < 0 or failed:
            print('Windows не подтвердила полную очистку временных разрешений.', file=sys.stderr)

    def start(self, argv, cwd, env, pipes=False):
        if not self.job or self.closing.is_set() or not Path(argv[0]).is_absolute():
            raise ValueError('Требуется полный путь к программе и действующий AppContainer.')
        cmd = c.create_unicode_buffer(sp.list2cmdline(list(map(str, argv))))
        items = sorted(env.items(), key=lambda item: item[0].upper())
        block = c.create_unicode_buffer(''.join(f'{k}={v}\0' for k, v in items) + '\0')
        si = Startup()
        si.cb = c.sizeof(si)
        pi = Proc()
        with contextlib.ExitStack() as cleanup, contextlib.ExitStack() as child_fds:
            caps = Caps(self.sid, None, 0, 0)
            attrs = [(0x20009, caps)]  # PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES
            inp = out = None
            if pipes:
                r, w_in = os.pipe()
                child_fds.callback(os.close, r)
                inp = cleanup.enter_context(os.fdopen(w_in, 'wb', buffering=0))
                r_out, w_out = os.pipe()
                child_fds.callback(os.close, w_out)
                out = cleanup.enter_context(os.fdopen(r_out, 'rb', buffering=0))
                err = child_fds.enter_context(open(os.devnull, 'wb', buffering=0))
                fds = [r, w_out, err.fileno()]
                for fd in fds:
                    os.set_inheritable(fd, True)
            else:
                # An AppContainer cannot use implicit console inheritance.
                # Pass only the interactive console handles in the allowlist.
                fds = [0, 1, 2]
                if not all(os.isatty(fd) for fd in fds):
                    raise RuntimeError('Нужен интерактивный терминал Windows.')
            handles = [msvcrt.get_osfhandle(fd) for fd in fds]
            if not pipes:
                for h in handles:
                    old = os.get_handle_inheritable(h)
                    os.set_handle_inheritable(h, True)
                    child_fds.callback(os.set_handle_inheritable, h, old)
            si.flags = 0x100  # STARTF_USESTDHANDLES
            si.stdin, si.stdout, si.stderr = handles
            attrs.append((0x20002, (H * len(handles))(*handles)))
            length = S()
            count = len(attrs)
            init(None, count, 0, c.byref(length))
            storage = c.create_string_buffer(check(length.value))
            si.attrs = c.addressof(storage)
            check(init(si.attrs, count, 0, c.byref(length)))
            child_fds.callback(release, si.attrs)
            for kind, v in attrs:
                check(add(si.attrs, 0, kind, c.byref(v), c.sizeof(v), None, None))
            # Verify the token and enforce lifetime for the whole job before
            # permitting even the first instruction of the client to run.
            flags = 0x80000 | 0x400 | 0x4  # EXTENDED_STARTUPINFO, UNICODE_ENVIRONMENT, SUSPENDED
            if pipes:
                flags |= sp.CREATE_NO_WINDOW
            check(launch(str(argv[0]), cmd, None, None, True, flags, block, str(cwd),
                         c.byref(si), c.byref(pi)))
            child_fds.callback(close, pi.thread)
            child = Child(pi.process, (inp, out))
            cleanup.callback(child.close)
            check(assign(self.job, pi.process))
            verify(pi.process, self.sid)
            if resume(pi.thread) != 1:
                raise RuntimeError('Не удалось запустить процесс в AppContainer.')
            self.children.append(child)
            cleanup.pop_all()
            return child


class Trustee(c.Structure):
    _fields_ = [('multiple', P), ('operation', D), ('form', D), ('type', D), ('name', P)]


class Entry(c.Structure):
    _fields_ = [('permissions', D), ('mode', D), ('inheritance', D), ('trustee', Trustee)]


def null_permission(sid, grant):
    """Grant only this one disposable SID access to the NUL sink on older Windows."""
    get = api(security, 'GetSecurityInfo', D, H, D, D, P, P, P, P, P)
    set_acl = api(security, 'SetSecurityInfo', D, H, D, D, P, P, P, P)
    change = api(security, 'SetEntriesInAclW', D, D, P, P, P)
    create = api(kernel, 'CreateFileW', H, w.LPCWSTR, D, D, P, D, D, H)
    handle = create('NUL', 0x60000, 7, None, 3, 0, None)
    if handle == P(-1).value:
        raise c.WinError(c.get_last_error())
    old, descriptor, acl = P(), P(), P()
    try:
        result = get(handle, 1, 4, None, None, c.byref(old), None, c.byref(descriptor))
        if result or not old:
            raise c.WinError(result or 5)
        rule = Entry(0x12019f if grant else 0, 1 if grant else 4, 0, Trustee(None, 0, 0, 0, sid))
        result = change(1, c.byref(rule), old, c.byref(acl))
        if result or not acl:
            raise c.WinError(result or 5)
        result = set_acl(handle, 1, 4, None, None, acl, None)
        if result:
            raise c.WinError(result)
    finally:
        if acl:
            free(acl)
        if descriptor:
            free(descriptor)
        close(handle)


@contextlib.contextmanager
def udp_check(env):
    """Fail closed if a datagram crosses the AppContainer boundary."""
    import socket
    import select
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as v4, \
            socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as v6:
        v4.bind(('127.0.0.1', 0))
        v6.bind(('::1', 0))
        for sock in (v4, v6):
            sock.settimeout(1)
            sock.sendto(b'local', sock.getsockname())
            if sock.recv(16) != b'local':
                raise RuntimeError('Не удалось проверить приём UDP.')
        yield dict(env, MB_PROBE4=str(v4.getsockname()[1]), MB_PROBE6=str(v6.getsockname()[1]))
        if select.select([v4, v6], [], [], .3)[0]:
            raise RuntimeError('AppContainer не изолирует UDP. Запуск запрещён.')
