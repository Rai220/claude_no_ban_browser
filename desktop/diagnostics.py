"""Privacy-preserving installer diagnostics. Only fixed labels and typed numbers leave this module."""
import errno
import http.client
import json
import os
import re
import shutil
import socket
import ssl
import subprocess as sp
import sys
from typing import Optional
from urllib.error import HTTPError, URLError


# Stable ASCII categories for the host. Never interpolate a match or pass a line through.
_RULES = (
    ('disk_full', ('no space left', 'disk full', 'not enough space on the disk', 'disk quota exceeded',
                   'недостаточно места на диске', 'нет места на устройстве')),
    ('tls_certificate', ('certificate_verify_failed', 'certificate verify failed', 'invalid certificate',
                         'certificate signed by unknown authority', 'certificate has expired',
                         'unable to get local issuer', 'self-signed certificate', 'ssl certificate problem')),
    ('podman_machine_missing', ('no podman machine', 'no such machine', 'machine not found',
                                'machine does not exist', 'машины ещё нет')),
    ('podman_missing', ('установите podman', 'podman: command not found', 'podman is not recognized')),
    ('podman_unavailable', ('cannot connect to podman', 'podman не запустился', 'сокет podman недоступен',
                            'проверьте podman, локальную машину', 'unable to connect to podman')),
    ('podman_rootless', ('rootless podman', 'в режиме rootless', 'rootless-машина')),
    ('wsl_unavailable', ('wsl_e_', 'wsl is not installed', 'wsl2 is not supported', 'hcs_e_')),
    ('image_missing', ('image not known', 'no such image', 'image does not exist', 'image not found',
                       'unable to find image', 'no image found', 'image not present',
                       'manifest unknown', 'нет готового образа', 'нет актуального окружения')),
    ('unsupported', ('exec format error', 'unsupported', 'unknown flag:', 'no matching manifest',
                     'неверная архитектура', 'нужна машина podman amd64', 'нужна архитектура',
                     'недопустимая архитектура', 'с архитектурой')),
    ('gpg_missing', ('установите gnupg', 'нужен gnupg', 'gpg: command not found', 'gpg is not recognized')),
    ('signature_invalid', ('bad signature', 'no public key', 'invalid signature', 'no valid openpgp',
                           'подпись индекса', 'подпись release.gpg', 'подпись anthropic',
                           'подписи не прошла', 'неверная подпись')),
    ('checksum_invalid', ('sha-256', 'sha256 mismatch', 'checksum mismatch', 'hash sum mismatch',
                          'контрольная сумма', 'контрольные суммы')),
    ('index_invalid', ('индекс anthropic повреждён', 'повреждён индекс', 'некорректный список пакетов',
                       'индексах debian', 'структуры индекса')),
    ('ssh_unavailable', ('tunnel unavailable', 'tunnel changed', 'ssh offline', 'туннель недоступен',
                         'нет действующего туннеля', 'туннель не подтверждён', 'закрыл туннель',
                         'нет соединения через выбранный профиль', 'permission denied (publickey)',
                         'host key verification failed', 'ssh handshake failed')),
    ('profile_changed', ('ssh-профиль измен', 'список профилей изменился')),
    ('timeout', ('timed out', 'timeout', 'deadline exceeded', 'истекло время ожидания')),
    ('network_unreachable', ('connection refused', 'connection reset', 'network is unreachable',
                             'could not resolve host', 'no route to host', 'failed to connect')),
    ('download_failed', ('загрузка через ssh', 'адрес загрузки', 'длина ответа', 'размер загрузки',
                         'проверка https', 'проверка адреса claude', 'download failed', 'curl: (')),
    ('access_denied', ('permission denied', 'access denied', 'access is denied', 'отказано в доступе')),
    ('busy', ('already in use', 'already running', 'уже занят', 'уже открыто', 'уже открыт')),
    ('isolation_failed', ('изоляция контейнера', 'изоляция cli', 'extra interface', 'unexpected connect result',
                          'не подтвердил штатный прокси', 'missing containment', 'excess capabilities')),
    ('cli_failed', ('не удалось установить claude code', 'не запустился контейнер cli',
                    'новая версия не прошла проверку', 'ошибка проверки выпуска')),
    ('desktop_failed', ('не удалось открыть claude desktop', 'контейнер claude us не запустился',
                        'нет подтверждения от claude desktop', 'не удалось запустить изолированный контейнер')),
)
_HTTP = re.compile(r'\b(?:http(?:/[12](?:\.[01])?)?|returned error:|http status[:=]?)\s+([45][0-9]{2})(?![\w]|\.[0-9])')


def _sample(value):
    if type(value) not in (str, bytes):
        return ''
    if len(value) > 16384:
        value = value[:8192] + (b'\n' if type(value) is bytes else '\n') + value[-8192:]
    if type(value) is bytes:
        value = value.decode('utf-8', 'replace')
    return value.lower()


def classify(text: str) -> Optional[str]:
    """Return a fixed snake_case category or None. No input substring is returned."""
    text = _sample(text)
    win = re.search(r'\[winerror ([0-9]{1,5})\]', text)
    if win and int(win[1]) in _WIN:
        return _WIN[int(win[1])]
    if _HTTP.search(text):
        return 'download_http'
    if re.search(r"\bmachine\b[^\n]{0,200}\b(?:does not exist|doesn't exist|not found|no such machine)\b", text):
        return 'podman_machine_missing'
    if re.search(r'\bimage\b[^\n]{0,200}\b(?:not known|does not exist|not found)\b', text):
        return 'image_missing'
    for category, patterns in _RULES:
        if any(pattern in text for pattern in patterns):
            return category
    return None


# Match only known source files and known call sites. Do not load source lines,
# format tracebacks, inspect locals or use the actual class name of user exceptions.
_SITES = {
    'browser_apps': 'main run status native_app cli_installed desktop_paths progress show',
    'runtime': '_json _windows_connection machine inspect claim browser_binary data_dir',
    'build': 'build main recipe_id stage',
    'launch': 'main select_profile image_id prepare_image run_session start validate inspect preflight metadata execute',
    'guest': 'main verify_binary verify_manifest fetch fetch_with_progress install smoke latest',
    'transport': 'profiles load_pair start check connect _listen storage',
    'bridge': 'socks connect serve',
    'deps': 'build_base architecture hashes recipe package_paths _offline _fetch _fetch_packages fetch_one',
    'download': '_verify _tunnel _address _copy download_file latest_desktop fetch_desktop _index _latest',
    'updates': 'resolve installed prepare install',
    'build_portable': 'build verified_copy stage_inputs unpack_viewer publish',
    'desktop': 'prepare smoke start start_app start_mac_services monitor test_isolation require_vendor_route',
    'portable': 'show run select_profile',
    'app_terminal': 'open_cli _mac_terminal',
    'window_server': 'start',
}
_SITES = {(name + '.py', func): name + '.' + func
          for name, funcs in _SITES.items() for func in funcs.split()}
_TYPES = (sp.CalledProcessError, sp.TimeoutExpired, sp.SubprocessError, HTTPError, URLError,
          ssl.SSLCertVerificationError, ssl.SSLError, socket.gaierror, TimeoutError, FileNotFoundError,
          PermissionError, BlockingIOError, ConnectionRefusedError, ConnectionResetError, ConnectionError,
          OSError, http.client.HTTPException, json.JSONDecodeError, UnicodeError, ValueError, RuntimeError,
          ImportError, KeyError, TypeError, Exception, BaseException)
_ERRNO = {errno.ENOSPC: 'disk_full', errno.EACCES: 'access_denied', errno.EPERM: 'access_denied',
          errno.ETIMEDOUT: 'timeout', errno.ECONNREFUSED: 'network_unreachable'}
_WIN = {2: 'file_missing', 3: 'file_missing', 5: 'access_denied', 32: 'busy', 39: 'disk_full',
        112: 'disk_full', 121: 'timeout', 193: 'unsupported', 206: 'path_too_long',
        10060: 'timeout', 10061: 'network_unreachable'}


def _site(exc):
    tb, site = exc.__traceback__, None
    while tb:
        code = tb.tb_frame.f_code
        base = code.co_filename.replace('\\', '/').rsplit('/', 1)[-1]
        site = _SITES.get((base, code.co_name), site)
        tb = tb.tb_next
    return site

def _details(exc):
    fields = []
    reason = ''
    category = None
    if isinstance(exc, (sp.CalledProcessError, sp.TimeoutExpired)):
        reason = _sample(exc.stderr)
        if isinstance(exc, sp.TimeoutExpired):
            category = 'timeout'
        elif type(exc.returncode) is int and -(2**31) <= exc.returncode < 2**32:
            fields.append(f'exit={exc.returncode}')
    elif isinstance(exc, HTTPError):
        if type(exc.code) is int and 400 <= exc.code <= 599:
            fields.append(f'http={exc.code}')
        category = 'download_http'
    elif isinstance(exc, URLError):
        reason = _sample(exc.reason)
        category = classify(reason) or 'download_failed'
    elif isinstance(exc, OSError):
        reason = _sample(exc.strerror or (exc.args[0] if exc.args else None))
        winerror = getattr(exc, 'winerror', None)
        if type(winerror) is int and 0 < winerror <= 65535:
            fields.append(f'winerror={winerror}')
            category = _WIN.get(winerror)
        if type(exc.errno) is int and -65535 <= exc.errno <= 65535:
            fields.append(f'errno={exc.errno}')
            category = category or _ERRNO.get(exc.errno)
        if isinstance(exc, ssl.SSLCertVerificationError):
            category = 'tls_certificate'
        elif isinstance(exc, ssl.SSLError):
            category = classify(reason) or 'tls_failed'
        elif isinstance(exc, TimeoutError):
            category = 'timeout'
        elif isinstance(exc, (ConnectionError, socket.gaierror)):
            category = 'network_unreachable'
        elif isinstance(exc, PermissionError):
            category = 'access_denied'
        elif isinstance(exc, BlockingIOError):
            category = 'busy'
    elif isinstance(exc, (RuntimeError, ValueError)) and exc.args:
        reason = _sample(exc.args[0])
    elif isinstance(exc, http.client.HTTPException):
        category = 'download_failed'
    status = _HTTP.search(reason)
    if status:
        fields.append('http=' + status[1])
    category = category or classify(reason)
    if category:
        fields.append('category=' + category)
    return fields


def describe(exc: BaseException) -> list[str]:
    """One line per cause, safe even if commands, paths and exception text contain credentials."""
    lines = []
    seen = set()
    while isinstance(exc, BaseException) and id(exc) not in seen and len(lines) < 6:
        seen.add(id(exc))
        try:
            kind = next(typ.__name__ for typ in _TYPES if isinstance(exc, typ))
            fields = [('cause=' if lines else 'error=') + kind]
            site = _site(exc)
            if site:
                fields.append('site=' + site)
            fields.extend(_details(exc))
            lines.append(' '.join(fields))
            inner = exc.__cause__
            if inner is None and isinstance(exc, URLError) and isinstance(exc.reason, BaseException):
                inner = exc.reason
            if inner is None and not exc.__suppress_context__:
                inner = exc.__context__
            exc = inner
        except Exception:
            break
    return lines or ['error=Exception']


def _tool_path(tool):
    if os.name != 'nt':
        return shutil.which(tool)
    # Python 3.9 shutil.which can implicitly search the current directory on Windows.
    # Restrict probes to local executable locations and ordinary absolute PATH entries.
    folders = []
    if tool == 'gpg':
        for var in ('ProgramFiles', 'ProgramFiles(x86)'):
            if os.environ.get(var):
                folders.extend(os.path.join(os.environ[var], pkg, 'bin') for pkg in ('GnuPG', 'Gpg4win'))
    folders.extend(os.environ.get('PATH', '').split(os.pathsep))
    cwd = os.path.normcase(os.path.realpath(os.getcwd()))
    for folder in folders:
        if not re.match(r'^[A-Za-z]:[\\/]', folder):
            continue
        path = os.path.join(folder, tool + '.exe')
        if os.path.isfile(path) and os.path.normcase(os.path.realpath(folder)) != cwd:
            return path
    return None


def _version(tool):
    # Only the local CLI banner. "podman version" without dashes would query a machine.
    try:
        exe = _tool_path(tool)
        if not exe:
            return 'missing'
        args = [exe]
        if tool == 'gpg':
            args += ['--no-options', '--no-autostart', '--disable-dirmngr', '--no-default-keyring']
        result = sp.run(args + ['--version'], stdin=sp.DEVNULL, stderr=sp.DEVNULL, stdout=sp.PIPE,
                        creationflags=getattr(sp, 'CREATE_NO_WINDOW', 0), timeout=1.5)
        if result.returncode:
            return 'unavailable'
        prefix = r'podman(?:\.exe)? version ' if tool == 'podman' else r'gpg(?:\.exe)? \(GnuPG(?:/[^()\s]{1,24})?\) '
        match = re.fullmatch(prefix + r'([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,4})(?:[-+][\w.-]{1,40})?',
                             result.stdout[:128].decode('ascii', 'replace').partition('\n')[0].rstrip('\r'))
        return match[1] if match else 'unknown'
    except sp.TimeoutExpired:
        return 'timeout'
    except (OSError, sp.SubprocessError, ValueError):
        return 'unavailable'


def environment() -> list[str]:
    """Fixed OS and architecture names, and versions of local tools only."""
    system = {'win32': 'Windows', 'darwin': 'macOS', 'linux': 'Linux'}.get(sys.platform, 'other')
    machine = (os.uname().machine if hasattr(os, 'uname') else
               os.environ.get('PROCESSOR_ARCHITEW6432') or os.environ.get('PROCESSOR_ARCHITECTURE', ''))
    arch = {'amd64': 'x86_64', 'x86_64': 'x86_64', 'arm64': 'arm64', 'aarch64': 'arm64',
            'x86': 'x86', 'i386': 'x86', 'i686': 'x86'}.get(machine.lower(), 'other')
    python = '.'.join(str(n) for n in sys.version_info[:3])
    return [f'os={system} arch={arch} python={python}', f'podman={_version("podman")} gpg={_version("gpg")}']
