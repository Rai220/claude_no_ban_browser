"""Cross-platform fixtures without accounts or a Podman machine."""
import io
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tarfile
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bridge
import portable
import runtime


PAIR = {'profile': 'Demo', 'country': 'US', 'timezone': 'America/New_York', 'store_id': '1' * 32}


class ImageBuildTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name) / 'Проба Windows'
        self.root.mkdir()
        (self.root / 'Containerfile').write_bytes(b'FROM scratch\nCOPY repo /repo\n')
        self.podman = str(Path(work.name).absolute() / 'podman.exe')
        self.vm = [self.podman, '--connection', runtime.VM]
        self.tag = 'localhost/mb-apt-plan:abcdef123456'
        self.machine = {'Name': runtime.VM, 'Rootful': False, 'State': 'running',
                        'SSHConfig': {'Port': 12345, 'RemoteUsername': 'user', 'IdentityPath': 'test-id'}}
        self.record = {'Name': runtime.VM, 'Identity': 'test-id',
                       'URI': 'ssh://user@127.0.0.1:12345/run/user/1000/podman/podman.sock'}
        self.info = {'host': {'os': 'linux', 'security': {'rootless': True}, 'hostname': 'fixture'},
                     'store': {'graphRoot': '/home/user/images', 'runRoot': '/run/user/1000'}}
        self.primary = sp.CalledProcessError(125, ['podman'], output=b'STEP 1/2', stderr=b'first error')

    def test_offline_build_and_windows_retry_use_one_context(self):
        (self.root / 'repo/dists').mkdir(parents=True)
        data = b'\x00\xff\n\r'
        (self.root / 'repo/dists/Packages.xz').write_bytes(data)
        (self.root.parent / 'unrelated').touch()
        progress = Mock()

        def run(args, **kw):
            self.assertTrue(kw['check'])
            self.assertEqual((kw['stdout'], kw['stderr']), (sp.PIPE, sp.PIPE))
            if 'build' in args:
                self.assertEqual(kw['cwd'], self.root.absolute())
                self.assertEqual(kw['stdin'], sp.DEVNULL)
                self.assertEqual(args, self.vm + ['build', '--network=none', '--pull=never',
                                                  '--http-proxy=false', '-t', self.tag, '-f', 'Containerfile', '.'])
                raise self.primary
            self.assertEqual(args[:-1], [self.podman, 'machine', 'ssh', '--username', 'user', runtime.VM])
            script = args[-1]
            self.assertNotIn(str(self.root), script)
            self.assertNotIn('/mnt/', script)
            self.assertIn('test "$(id -u)" = 1000', script)
            self.assertIn('mktemp -d /var/tmp/', script)
            self.assertIn('rm -rf -- "$work"', script)
            self.assertIn('/usr/bin/podman --remote=false build --network=none --pull=never '
                          '--http-proxy=false -t ' + self.tag + ' -f Containerfile .', script)
            self.assertLess(script.index('tar --no-same-owner -xf -'), script.index('--remote=false build'))
            with tarfile.open(fileobj=kw['stdin']) as archive:
                self.assertEqual(set(archive.getnames()), {'Containerfile', 'repo', 'repo/dists',
                                                           'repo/dists/Packages.xz'})
                self.assertEqual(archive.extractfile('repo/dists/Packages.xz').read(), data)
                self.assertEqual(archive.getmember('repo').mode, 0o755)
                self.assertEqual(archive.getmember('repo/dists/Packages.xz').mode, 0o644)

        with patch.object(sys, 'platform', 'win32'), patch.object(sp, 'run', side_effect=run) as invoke, \
                patch.object(runtime, '_json', side_effect=[[self.machine], [self.record], self.info, self.info]):
            runtime.build_image(self.vm, self.tag, self.root, progress=progress)
        self.assertEqual(invoke.call_count, 2)
        progress.assert_called_once_with('Повторная сборка внутри Podman…', 0, None)

    def test_retry_failure_preserves_both_errors(self):
        retry = sp.CalledProcessError(1, ['podman'], output=b'STEP 2/2', stderr=b'second error')
        with patch.object(sys, 'platform', 'win32'), patch.object(sp, 'run', side_effect=[self.primary, retry]), \
                patch.object(runtime, '_json', side_effect=[[self.machine], [self.record], self.info, self.info]), \
                self.assertRaises(sp.CalledProcessError) as caught:
            runtime.build_image(self.vm, self.tag, self.root)
        self.assertIs(caught.exception, retry)
        self.assertIs(caught.exception.__cause__, self.primary)

    def test_no_archive_sent_to_changed_or_rootful_machine(self):
        cases = [
            [[dict(self.machine, Rootful=True)]],
            [[dict(self.machine, Name='other')]],
            [[dict(self.machine, State='stopped')]],
            [[self.machine], [dict(self.record, URI=self.record['URI'].replace('127.0.0.1', '192.0.2.1'))]],
            [[self.machine], [dict(self.record, Identity='other')]],
            [[self.machine], [self.record], self.info, dict(self.info, store={'graphRoot': '/elsewhere'})],
            [[self.machine], [self.record], self.info, dict(self.info, host={'os': 'linux', 'security': {'rootless': False}})],
        ]
        for probes in cases:
            with patch.object(sys, 'platform', 'win32'), patch.object(runtime, '_json', side_effect=probes), \
                    patch.object(sp, 'run', side_effect=self.primary) as run, self.assertRaises(RuntimeError):
                runtime.build_image(self.vm, self.tag, self.root)
            run.assert_called_once()

    def test_unsafe_tags_and_contexts_are_rejected(self):
        with patch.object(sp, 'run') as run:
            for bad in ('localhost/bad:tag;id', 'localhost/a:1\n', 'localhost/a:$(echo)', 'registry/p:1', '../foo'):
                self.assertRaises(ValueError, runtime.build_image, self.vm, bad, self.root)
            run.assert_not_called()
        (self.root / '.private').touch()
        with self.assertRaises(ValueError):
            runtime._archive_context(self.root, io.BytesIO())

    def test_only_retry_windows_125_on_the_default_vm(self):
        for platform, code, vm in [('linux', 125, self.vm), ('darwin', 125, self.vm),
                                   ('win32', 1, self.vm), ('win32', 125, [self.podman, '--connection', 'other'])]:
            with patch.object(sys, 'platform', platform), patch.object(runtime, '_machine_build') as retry, \
                    patch.object(sp, 'run', side_effect=sp.CalledProcessError(code, ['podman'])), \
                    self.assertRaises(sp.CalledProcessError):
                runtime.build_image(vm, self.tag, self.root)
            retry.assert_not_called()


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
