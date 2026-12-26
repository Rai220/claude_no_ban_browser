"""Validate the actual container before the graphical session starts."""
import errno
import os
import socket
import subprocess

def require(condition, error):
    if not condition:
        raise SystemExit(error)

require(os.geteuid() == 1000, "unexpected user")
require([name for _, name in socket.if_nameindex()] == ['lo'], "extra interface")
require(not subprocess.check_output(['ip', 'route', 'show']), "IPv4 route")
require(not subprocess.check_output(['ip', '-6', 'route', 'show', 'default']), "IPv6 default")
with open('/proc/self/status') as f:
    fields = dict(line.split(':', 1) for line in f if ':' in line)
require(int(fields['CapBnd'], 16) & ~(1 << 18) == 0, 'excess capabilities')
require(int(fields['NoNewPrivs']) and int(fields['Seccomp']) == 2, 'missing containment')
try:
    socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
except OSError as exc:
    require(exc.errno in {errno.EPERM, errno.EAFNOSUPPORT, errno.EACCES}, 'vsock check failed')
else:
    raise SystemExit("AF_VSOCK present")
for addr in ('1.1.1.1', '2606:4700:4700::1111'):
    for kind, port in [(socket.SOCK_STREAM, 443), (socket.SOCK_DGRAM, 53), (socket.SOCK_DGRAM, 443)]:
        with socket.socket(socket.AF_INET6 if ':' in addr else socket.AF_INET, kind) as s:
            s.settimeout(1)
            rc = s.connect_ex((addr, port))
            require(rc in {errno.EPERM, errno.EACCES, errno.ENETUNREACH, errno.EHOSTUNREACH}, f'unexpected connect result: {rc}')
            print(addr, kind.name, port, errno.errorcode[rc])
with socket.create_connection(('127.0.0.1', 17841), 2):
    pass
print('lo only, no default routes, VSOCK unavailable')
