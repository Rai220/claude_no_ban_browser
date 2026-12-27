"""Synthetic repository data only. No network, local GnuPG keyrings or vendor files."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
import hashlib
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import download as d

BODY = b'test release bytes'
VERSION = '21.1.10'
ARCH = 'amd64'
PATH = 'main/binary-amd64/Packages'
URL = d.APT + '/pool/main/c/claude-desktop/claude-desktop_21.1.10_amd64.deb'
DIGEST = hashlib.sha256(BODY).hexdigest()
VALID = f'[GNUPG:] VALIDSIG {d.FINGERPRINT} 2026-01-01 1 0 4 0 1 10 00 {d.FINGERPRINT}\n'.encode()


def entry(version, arch=ARCH):
    return (f'Package: claude-desktop\nVersion: {version}\nArchitecture: {arch}\n'
            f'Filename: pool/main/c/claude-desktop/claude-desktop_{version}_{arch}.deb\n'
            f'Size: {len(BODY)}\nSHA256: {DIGEST}\nDescription: test fixture\n continuation\n')


def index(packages, start=-1, end=3):
    now = datetime.now(timezone.utc)
    return ('Origin: Anthropic\nCodename: stable\nSuite: stable\n'
            f'Date: {format_datetime(now + timedelta(days=start))}\n'
            f'Valid-Until: {format_datetime(now + timedelta(days=end))}\n'
            f'SHA256:\n {hashlib.sha256(packages).hexdigest()} {len(packages)} {PATH}\n')


class Fixture(unittest.TestCase):
    def setUp(self):
        d._tls_context.cache_clear()
        self.addCleanup(d._tls_context.cache_clear)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.dest = self.directory / 'installer.deb'
        self.dest.write_bytes(b'original')
        self.packages = (entry('21.1.9') + '\n' + entry(VERSION)).encode()
        self.release = d.Release(VERSION, DIGEST, ARCH, URL, len(BODY),
                                 datetime.now(timezone.utc) + timedelta(hours=3))
        self.tunnel = self.mock(d.transport, 'Tunnel').return_value
        self.tunnel.quit.is_set.return_value = False
        self.tunnel.online.is_set.return_value = True
        self.remote = self.mock(d.bridge, 'socks')
        self.context = self.mock(d.ssl, 'create_default_context').return_value
        self.http = self.mock(d.http.client, 'HTTPResponse')
        self.dns = self.mock(d.bridge.socket, 'getaddrinfo')
        self.dns.side_effect = AssertionError('No host DNS permitted')
        self.dial = self.mock(d.bridge.socket, 'create_connection')
        self.dial.side_effect = AssertionError('No direct dial permitted')
        self.gpg = self.mock(d, '_binary', side_effect=lambda name: name)
        self.run_gpg = self.mock(d.subprocess, 'run')
        self.status = self.mock(d.subprocess, 'check_output', return_value=VALID)

    def mock(self, target, name, **kwargs):
        manager = patch.object(target, name, **kwargs)
        self.addCleanup(manager.stop)
        return manager.start()

    def reply(self, data, code=200, declared=None):
        reply = Mock(status=code, length=len(data) if declared is None else declared)
        reply.read.side_effect = io.BytesIO(data).read
        reply.getheader.return_value = 'identity'
        manager = Mock()
        manager.__enter__ = Mock(return_value=reply)
        manager.__exit__ = Mock(return_value=False)
        return manager

    def sequence(self, *data):
        self.http.side_effect = [self.reply(body) for body in data]

    def unchanged(self):
        self.assertEqual(self.dest.read_bytes(), b'original')
        self.assertEqual(list(self.directory.iterdir()), [self.dest])

    def test_chain_metadata_through_package(self):
        self.sequence(b'public key', index(self.packages).encode(), b'signature', self.packages, BODY)
        found = d.latest_desktop({}, ARCH)
        self.assertEqual((found.version, found.arch, found.sha256, found.url), (VERSION, ARCH, DIGEST, URL))
        self.assertEqual(d.fetch_desktop({}, found, self.dest), self.dest)
        self.assertEqual(self.dest.read_bytes(), BODY)
        self.assertEqual(self.remote.call_args_list, [call(self.tunnel, 'downloads.claude.ai', 443)] * 5)
        self.assertEqual(self.tunnel.start.call_count, 2)
        self.assertEqual(self.tunnel.stop.call_count, 2)
        self.assertTrue(all(kwargs['server_hostname'] == 'downloads.claude.ai'
                            for _, kwargs in self.context.wrap_socket.call_args_list))
        self.assertIn('--disable-dirmngr', self.run_gpg.call_args.args[0])
        self.assertEqual(self.status.call_args.args[0][0], 'gpgv')

    def test_download_reports_blocks_using_signed_size_even_without_content_length(self):
        body = b'A' * (256 * 1024 + 19)
        release = replace(self.release, size=len(body), sha256=hashlib.sha256(body).hexdigest())
        response = self.reply(body)
        response.__enter__.return_value.length = None
        self.http.side_effect = [response]
        progress = Mock()
        d.fetch_desktop({}, release, self.dest, progress=progress)
        label = 'Claude Desktop ' + VERSION
        self.assertEqual(progress.call_args_list, [
            call(label, 0, len(body)), call(label, 256 * 1024, len(body)), call(label, len(body), len(body))])
        self.assertEqual(self.dest.read_bytes(), body)

    def test_rootfs_progress_with_or_without_content_length(self):
        url = 'https://deb.debian.org/debian/rootfs.tar.gz'
        for declared in (len(BODY), None):
            response = self.reply(BODY)
            response.__enter__.return_value.length = declared
            self.http.side_effect = [response]
            progress = Mock()
            d.download_file(self.tunnel, url, self.dest, sha256=DIGEST, progress=progress, label='rootfs')
            self.assertEqual(progress.call_args_list,
                             [call('rootfs', 0, declared), call('rootfs', len(BODY), declared)])

    def test_failed_checksum_never_reports_completion(self):
        self.sequence(b'!' + BODY[1:])
        progress = Mock()
        with self.assertRaises(ValueError):
            d.fetch_desktop({}, self.release, self.dest, progress=progress)
        progress.assert_called_once_with('Claude Desktop ' + VERSION, 0, len(BODY))
        self.unchanged()

    def test_architecture_and_semantic_order(self):
        plus_other = self.packages.decode() + '\n' + entry('30.0.1', 'arm64')
        self.assertEqual(d._latest(plus_other, ARCH, self.release.valid_until, d.MIN_VERSION).version, VERSION)
        self.assertRaises(ValueError, d._latest, plus_other, ARCH, self.release.valid_until, '21.1.11')
        self.assertRaises(ValueError, d.latest_desktop, {}, 'arm')
        self.assertRaises(ValueError, d._latest, entry('1.0.1'), ARCH, self.release.valid_until, '0.0.1')

    def test_rejects_invalid_signed_metadata(self):
        sample = entry(VERSION)
        for text in (sample + '\n' + sample, sample.replace('pool/main', '/tmp'),
                     sample.replace(DIGEST, 'x' * 64), sample.replace('amd64', 'arm64'),
                     sample.replace('Version: ', 'Version: 0\nVersion: '), sample.replace(VERSION, '../other'),
                     sample.replace('Size: ', 'Size: -')):
            self.assertRaises(ValueError, d._latest, text, ARCH, self.release.valid_until, d.MIN_VERSION)
        release = index(self.packages)
        for invalid in (index(self.packages, end=-1), index(self.packages, start=1),
                        index(self.packages, end=50), release.replace('stable', 'test'),
                        release.replace('SHA256:', 'MD5Sum:'), release.replace('amd64', 'arm64'),
                        release + release, release.replace('Anthropic', 'unknown')):
            self.assertRaises(ValueError, d._index, invalid, ARCH)

    def test_bad_signature_stops_before_package_index(self):
        for status in (b'', VALID * 2, VALID.replace(d.FINGERPRINT.encode(), b'F' * 40),
                       VALID + b'[GNUPG:] REVKEYSIG key\n'):
            self.sequence(b'key', index(self.packages).encode(), b'signature')
            self.status.return_value = status
            self.assertRaises(ValueError, d.latest_desktop, {}, ARCH)
        self.status.side_effect = subprocess.CalledProcessError(1, 'gpgv')
        self.sequence(b'key', index(self.packages).encode(), b'signature')
        self.assertRaises(RuntimeError, d.latest_desktop, {}, ARCH)
        self.assertEqual(self.http.call_count, 15)
        self.assertEqual(self.tunnel.stop.call_count, 5)

    def test_no_gpg_and_windows_fallback(self):
        self.gpg.side_effect = lambda _: None
        with self.assertRaisesRegex(RuntimeError, 'Gpg4win'):
            d._verify(self.directory)
        self.gpg.side_effect = lambda name: 'gpg.exe' if name == 'gpg' else None
        d._verify(self.directory)
        args = self.status.call_args.args[0]
        self.assertEqual(args[0], 'gpg.exe')
        self.assertIn('--verify', args)
        self.assertIn('--no-auto-key-retrieve', args)

    def test_corrupt_index_and_truncated_package(self):
        self.sequence(b'key', index(self.packages).encode(), b'signature', b'!' + self.packages[1:])
        self.assertRaises(ValueError, d.latest_desktop, {}, ARCH)
        for body in (b'!' + BODY[1:], BODY[:-1], b'', BODY + b'!'):
            self.http.side_effect = [self.reply(body, declared=len(BODY))]
            self.assertRaises(ValueError, d.fetch_desktop, {}, self.release, self.dest)
            self.unchanged()

    def test_no_fallback_on_ssh_failure(self):
        self.tunnel.start.side_effect = RuntimeError('offline')
        self.assertRaises(RuntimeError, d.latest_desktop, {}, ARCH)
        self.remote.assert_not_called()
        self.tunnel.start.side_effect = None
        self.remote.side_effect = OSError('connection refused')
        self.assertRaises(RuntimeError, d.fetch_desktop, {}, self.release, self.dest)
        self.dns.assert_not_called()
        self.dial.assert_not_called()
        self.assertEqual(self.tunnel.stop.call_count, 2)
        self.unchanged()

    def test_redirect_offline_and_cancel_leave_no_partial(self):
        self.http.side_effect = [self.reply(BODY, code=302), self.reply(BODY), self.reply(BODY)]
        self.assertRaises(RuntimeError, d.fetch_desktop, {}, self.release, self.dest)
        self.tunnel.online.is_set.return_value = False
        self.assertRaises(RuntimeError, d.fetch_desktop, {}, self.release, self.dest)
        self.tunnel.online.is_set.return_value = True
        self.tunnel.quit.is_set.return_value = True
        self.assertRaises(RuntimeError, d.fetch_desktop, {}, self.release, self.dest)
        self.assertEqual(self.remote.call_count, 3)
        self.unchanged()

    def test_vendor_rejects_changed_destination_and_lease_expiry(self):
        for url in (URL.replace('https:', 'http:'), URL.replace('.ai/', '.ai.example.org/'),
                    URL.replace('amd64', 'arm64'), URL + '?q=1', URL + '#other',
                    URL.replace('downloads', 'other@downloads')):
            self.assertRaises(ValueError, d.fetch_desktop, {}, replace(self.release, url=url), self.dest)
        expired = replace(self.release, valid_until=datetime.now(timezone.utc) - timedelta(seconds=1))
        self.assertRaises(ValueError, d.fetch_desktop, {}, expired, self.dest)
        self.remote.assert_not_called()

    def test_bootstrap_uses_existing_ssh(self):
        url = 'https://raw.githubusercontent.com/debuerreotype/docker-debian-artifacts/example/rootfs.tar.xz'
        self.sequence(BODY)
        d.download_file(self.tunnel, url, self.dest, sha256=DIGEST)
        self.remote.assert_called_once_with(self.tunnel, 'raw.githubusercontent.com', 443)
        self.assertEqual(d._address('https://deb.debian.org/debian/pool/x/file~abc+123.deb'),
                         ('deb.debian.org', '/debian/pool/x/file~abc+123.deb'))
        self.tunnel.start.assert_not_called()
        self.tunnel.stop.assert_not_called()
        for value in (url + '?q', url + '#x', url + '/../other', url.replace('raw.', 'user@raw.'),
                      url.replace('.com', '.com:80'), url.replace('https:', 'http:')):
            self.assertRaises(ValueError, d.download_file, self.tunnel, value, self.dest)


if __name__ == '__main__':
    unittest.main()
