"""Verify Linux guest isolation, and require a live proxy before each app launch."""
import errno
import os
import socket
import subprocess
import sys

PROXY = 'http://127.0.0.1:17841'


def require(condition, error):
    if not condition:
        raise SystemExit(error)


def check_container():
    require(sys.platform == 'linux' and os.path.isfile('/run/.containerenv'), 'Podman guest required')
    require(os.geteuid() == 1000, 'unexpected user')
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
        '--output', '/dev/null', '--write-out', '%{response_code}', 'https://example.com/',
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
