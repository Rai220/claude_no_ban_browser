"""Verify Linux guest isolation, and require a live proxy before each app launch."""
import errno
import os
import re
from pathlib import Path
import socket
import subprocess
import sys

PROXY = 'http://127.0.0.1:17841'


def require(condition, error):
    if not condition:
        raise SystemExit(error)


def check_runtime():
    tz = os.environ.get('TZ', '')
    require(tz and len(tz) <= 128 and all(re.fullmatch('[A-Za-z0-9_+][A-Za-z0-9_+-]*', s)
            for s in tz.split('/')), 'profile timezone missing')
    zone = Path('/usr/share/zoneinfo') / tz
    require(zone.is_file() and zone.read_bytes() == Path('/etc/localtime').read_bytes(), 'wrong timezone')
    require(not os.environ.get('GOOGLE_API_KEY') and not Path('/run/dbus/system_bus_socket').exists()
            and not Path('/dev/gps').exists(), 'location service present')
    print('timezone', tz, 'no host location service')
    root = os.environ.get('MAC_HOME')
    if not root:
        return
    require(re.fullmatch(r'/Users/[A-Za-z0-9_][A-Za-z0-9_.-]*', root) is not None, 'bad host path')
    table = {}
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        left, right = line.split(' - ', 1)
        parts = left.split()
        table[parts[4]] = (right.split()[0], parts[5].split(','))
    kind, options = table.get(root, ('', []))
    mode = os.environ.get('MAC_HOME_MODE')
    require(kind == 'virtiofs' and mode in ('ro', 'rw') and mode in options, 'unexpected share')
    for name in filter(None, os.environ.get('MAC_MASKS', '').split(':')):
        kind, options = table.get(root + '/' + name, ('', []))
        require(kind in ('tmpfs', 'devtmpfs') and 'ro' in options, 'missing privacy mask')
    require(os.access(root, os.R_OK | os.X_OK), 'Mac folder unavailable')
    print('Mac home', mode, 'masks verified')


def check_container():
    require(sys.platform == 'linux' and os.path.isfile('/run/.containerenv'), 'Podman guest required')
    require(os.geteuid() == 1000, 'unexpected user')
    check_runtime()
    require([name for _, name in socket.if_nameindex()] == ['lo'], 'extra interface')
    require(not subprocess.check_output(['/usr/sbin/ip', 'route', 'show']), 'IPv4 route')
    require(not subprocess.check_output(['/usr/sbin/ip', '-6', 'route', 'show', 'default']), 'IPv6 default')
    with open('/proc/self/status') as f:
        fields = dict(line.split(':', 1) for line in f if ':' in line)
    require(int(fields['CapBnd'], 16) & ~(1 << 18) == 0, 'excess capabilities')
    require(int(fields['NoNewPrivs']) and int(fields['Seccomp']) == 2, 'missing containment')
    try:
        with socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM):
            raise SystemExit('AF_VSOCK present')
    except OSError as exc:
        require(exc.errno in {errno.EPERM, errno.EAFNOSUPPORT, errno.EACCES}, 'vsock check failed')
    for addr in ('1.1.1.1', '2606:4700:4700::1111'):
        for kind, port in [(socket.SOCK_STREAM, 443), (socket.SOCK_DGRAM, 53), (socket.SOCK_DGRAM, 443)]:
            with socket.socket(socket.AF_INET6 if ':' in addr else socket.AF_INET, kind) as s:
                s.settimeout(1)
                rc = s.connect_ex((addr, port))
                require(rc in {errno.EPERM, errno.EACCES, errno.ENETUNREACH, errno.EHOSTUNREACH},
                        f'unexpected connect result: {rc}')
                print(addr, kind.name, port, errno.errorcode[rc])
    with socket.create_connection(('127.0.0.1', 17841), 2):
        pass
    print('lo only, no default routes, VSOCK unavailable')


def check_launch():
    check_container()
    # The local CONNECT listener survives SSH loss. A TCP greeting alone is insufficient.
    probe = subprocess.run([
        '/usr/bin/curl', '-q', '--fail', '--silent', '--max-time', '12',
        '--proto', '=https', '--noproxy', '', '--proxy', PROXY,
        '--output', '/dev/null', '--write-out', '%{response_code}', 'https://downloads.claude.ai/claude-desktop/key.asc',
    ], env={}, timeout=15, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
    require(probe.returncode == 0 and probe.stdout == b'200', 'tunnel HTTPS check failed')


if __name__ == '__main__':
    if sys.argv[1:] == ['--launch']:
        check_launch()
    elif len(sys.argv) == 1:
        # The offline network test intentionally checks isolation with SSH stopped.
        check_container()
    else:
        raise SystemExit('unexpected check mode')
