"""Cross-platform fixtures without accounts or a Podman machine."""
import io
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bridge
import portable
import runtime


PAIR = {'profile': 'Demo', 'country': 'US', 'timezone': 'America/New_York', 'store_id': '1' * 32}


class RuntimeTests(unittest.TestCase):
    def test_redirected_legacy_console(self):
        output = io.BytesIO()
        legacy = io.TextIOWrapper(output, encoding='cp1252')
        with patch.object(sys, 'stdout', legacy), patch.object(sys, 'stderr', legacy):
            runtime.console_utf8()
            print('Профиль ОАЭ', flush=True)
        self.assertIn('Профиль ОАЭ', output.getvalue().decode('utf-8'))

    def test_windows_loopback_vm_only(self):
        machine = {'Name': runtime.VM, 'SSHConfig': {'Port': 59874, 'RemoteUsername': 'user'}}
        def route(url):
            return runtime._windows_connection(machine, [{'Name': runtime.VM, 'URI': url}])
        good = 'ssh://user@127.0.0.1:59874/run/user/1000/podman/podman.sock'
        self.assertEqual(route(good), runtime.VM)
        for bad in (good.replace('127.0.0.1', '192.0.2.1'), good.replace('59874', '22'),
                    good.replace('user@', 'root@'), good.replace('/run/user/1000', '/run'),
                    good.replace('ssh:', 'tcp:')):
            with self.assertRaises(RuntimeError):
                route(bad)

    def test_linux_engine_is_rootless_and_local(self):
        with patch.object(sys, 'platform', 'linux'), patch.object(runtime.shutil, 'which', return_value='/mock/podman'), \
                patch.object(runtime, '_json') as info, patch.dict(os.environ, {'CONTAINER_HOST': 'test'}):
            info.return_value = {'host': {'os': 'linux', 'security': {'rootless': True}}}
            self.assertEqual(runtime.machine(), ['/mock/podman', '--remote=false'])
            self.assertNotIn('CONTAINER_HOST', os.environ)
            info.return_value['host']['security']['rootless'] = False
            self.assertRaises(RuntimeError, runtime.machine)

    def test_workspace_is_opt_in(self):
        empty = portable.Workspace(PAIR)
        self.assertIn('--env=MB_PORTABLE=1', empty.args())
        self.assertFalse(any(arg.startswith('--mount=') for arg in empty.args()))
        self.assertRaises(ValueError, portable.Workspace, PAIR, None, True)
        self.assertRaises(ValueError, portable.Workspace, PAIR, Path.home(), True)
        with tempfile.TemporaryDirectory() as folder:
            mount = {'Type': 'bind', 'Destination': '/workspace',
                     'Source': str(Path(folder).resolve()), 'RW': False}
            home = {'Type': 'volume', 'Name': 'volume', 'Destination': '/home/claude', 'RW': True}
            meta = {'Mounts': [mount, home]}
            workspace = portable.Workspace(PAIR, folder)
            self.assertTrue(workspace.check(meta, 'volume'))
            self.assertFalse(empty.check(meta, 'volume'))
            self.assertFalse(workspace.check(meta, 'volume', test=True))
            mount['RW'] = True
            self.assertFalse(workspace.check(meta, 'volume'))
            self.assertTrue(portable.Workspace(PAIR, folder, True).check(meta, 'volume'))
            mount['Destination'] = '/opt'
            self.assertFalse(portable.Workspace(PAIR, folder, True).check(meta, 'volume'))

    def test_selection(self):
        with patch.object(portable.transport, 'profiles', return_value=[PAIR]):
            self.assertEqual(portable.select_profile(None), PAIR)
        with patch.object(portable.transport, 'profiles', return_value=[]):
            self.assertRaises(RuntimeError, portable.select_profile, None)
        with patch.object(portable.transport, 'profiles', return_value=[PAIR, PAIR]), \
                patch.object(sys, 'stdin', io.StringIO('2\n')):
            self.assertRaises(RuntimeError, portable.select_profile, None)

    def test_strict_mode_never_uses_host_dns(self):
        tunnel = Mock()
        tunnel.connect.side_effect = OSError('offline')
        with patch.object(socket, 'getaddrinfo') as dns, patch.object(socket, 'socket') as dial:
            with self.assertRaises(OSError):
                bridge.connect(tunnel, 'example.com', 443, ssh_only=True)
            tunnel.connect.assert_called_once()
            dns.assert_not_called()
            dial.assert_not_called()

    def test_portable_pipe_bidirectional_and_eof(self):
        data = bytes(range(256)) * 1024
        echo = 'import sys; b=sys.stdin.buffer.read(262144);sys.stdout.buffer.write(b);sys.stdout.buffer.flush()'
        with sp.Popen([sys.executable, '-IB', '-c', echo], stdin=sp.PIPE,
                      stdout=sp.PIPE, bufsize=0) as child:
            try:
                with bridge.pipe_socket(child) as sock:
                    sock.settimeout(8)
                    sock.sendall(data)
                    chunks = []
                    while block := sock.recv(65536):
                        chunks.append(block)
                    self.assertEqual(b''.join(chunks), data)
                self.assertEqual(child.wait(5), 0)
            finally:
                if child.poll() is None:
                    child.kill()

    def test_framed_child_without_tunnel(self):
        # Exercise binary process pipes using an inert guest and no real traffic.
        code = """
import sys,struct
msg=b'CONNECT example.com:443 HTTP/1.1'
sys.stdout.buffer.write(struct.pack('!II', (1<<31)+1,len(msg))+msg)
sys.stdout.buffer.flush()
channel,size=struct.unpack('!II',sys.stdin.buffer.read(8))
assert channel==1 and sys.stdin.buffer.read(size).startswith(b'HTTP/1.1 502')
"""
        with sp.Popen([sys.executable, '-IB', '-c', code], stdin=sp.PIPE,
                      stdout=sp.PIPE, bufsize=0) as child:
            try:
                fake = Mock()
                fake.connect.side_effect = OSError('simulated disconnect')
                worker = threading.Thread(target=bridge.serve, args=(child, fake, Mock()),
                                          kwargs={'ssh_only': True}, daemon=True)
                worker.start()
                self.assertEqual(child.wait(timeout=12), 0)
                worker.join(timeout=5)
                self.assertFalse(worker.is_alive())
                fake.connect.assert_called_once()
            finally:
                if child.poll() is None:
                    child.kill()


if __name__ == '__main__':
    unittest.main()
