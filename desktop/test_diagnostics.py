"""Offline diagnostics tests. All program lookups, version probes and errors are fixtures."""
import errno
import os
from pathlib import Path
import ssl
import subprocess as sp
import sys
import unittest
from unittest.mock import Mock, patch
from urllib.error import URLError, HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parent))
import diagnostics as d

PRIVATE = r'C:\Users\PRIVATE_ACCOUNT\profile_123\id_ed25519'
UNTRUSTED = (PRIVATE + ' https://example.invalid/private?token=PRIVATE_CREDENTIAL 192.0.2.24 '
             'ssh://account@example.invalid:2222\n-----BEGIN OPENSSH PRIVATE KEY-----\n'
             'secret_source\n-----END OPENSSH PRIVATE KEY-----')


class Reports(unittest.TestCase):
    def report(self, exc):
        lines = d.describe(exc)
        self.assertIn(len(lines), range(1, 7))
        for line in lines:
            self.assertRegex(line, r'^(?:error|cause)=[A-Za-z0-9_]+(?: [a-z]+=[A-Za-z0-9_.-]+)*$')
            for marker in ('PRIVATE', 'profile_123', 'ssh://', 'secret_source', 'token', 'example.invalid',
                           '192.0.2.24', 'id_ed25519', 'account', '2222', 'InjectedName', 'Users'):
                self.assertNotIn(marker, line)
        return lines

    def test_nested_stderr_and_fixed_locations(self):
        # Only the known module/function pair can be reported. A path, arbitrary
        # function name and source text never appear in the diagnostic.
        ctx = dict(error=sp.CalledProcessError(125, ['podman', '--key', PRIVATE],
                                               output=UNTRUSTED, stderr=(UNTRUSTED + ' no space left on device').encode()))
        exec(compile("def _offline():\n    raise error\n", PRIVATE + '\\deps.py', 'exec'), ctx)
        try:
            try:
                ctx['_offline']()
            except sp.CalledProcessError as cause:
                raise RuntimeError('Не удалось установить Claude Code. ' + UNTRUSTED) from cause
        except RuntimeError as exc:
            self.assertEqual(self.report(exc), ['error=RuntimeError category=cli_failed',
                                                 'cause=CalledProcessError site=deps._offline exit=125 category=disk_full'])

    def test_implicit_context_suppression_and_cycles(self):
        e = RuntimeError(UNTRUSTED)
        e.__context__ = TimeoutError(UNTRUSTED)
        self.assertIn('category=timeout', self.report(e)[1])
        e.__suppress_context__ = True
        self.assertEqual(self.report(e), ['error=RuntimeError'])
        e.__cause__ = e
        self.assertEqual(self.report(e), ['error=RuntimeError'])
        e.__cause__ = None

    def test_never_formats_unknown_types_or_arguments(self):
        class InjectedName(RuntimeError):
            def __str__(self):
                raise AssertionError("must not be stringified")
        self.assertEqual(self.report(InjectedName(UNTRUSTED)), ['error=RuntimeError'])
        self.assertEqual(self.report(ValueError(InjectedName(UNTRUSTED))), ['error=ValueError'])
        exc = sp.CalledProcessError(InjectedName(), [UNTRUSTED], output=UNTRUSTED, stderr=InjectedName())
        self.assertEqual(self.report(exc), ['error=CalledProcessError'])
        self.assertEqual(self.report(sp.TimeoutExpired(UNTRUSTED, 10, stderr=UNTRUSTED)),
                         ['error=TimeoutExpired category=timeout'])

    def test_network_and_tls(self):
        cert = ssl.SSLCertVerificationError(1, UNTRUSTED)
        report = self.report(URLError(cert))
        self.assertEqual(report[0], 'error=URLError category=download_failed')
        self.assertIn('category=tls_certificate', report[1])
        self.assertIn('category=tls_failed', self.report(ssl.SSLError(1, UNTRUSTED))[0])
        self.assertIn('category=timeout', self.report(URLError('timed out ' + UNTRUSTED))[0])
        self.assertEqual(self.report(HTTPError(UNTRUSTED, 403, UNTRUSTED, {}, None)),
                         ['error=HTTPError http=403 category=download_http'])
        self.assertEqual(self.report(RuntimeError('Сервер загрузки ответил HTTP 429.' + UNTRUSTED)),
                         ['error=RuntimeError http=429 category=download_http'])
        self.assertIsNone(d.classify("HTTP 401.2.3.4 HTTP 5034567 HTTP 418token"))

    def test_os_errors_and_windows_codes(self):
        self.assertIn(f'errno={errno.ENOSPC} category=disk_full',
                      self.report(OSError(errno.ENOSPC, UNTRUSTED, PRIVATE))[0])
        exc = OSError(UNTRUSTED)
        exc.winerror = 206
        self.assertIn('winerror=206 category=path_too_long', self.report(exc)[0])
        exc.winerror = UNTRUSTED
        self.assertEqual(self.report(exc), ['error=OSError'])

    def test_classification_is_allowlisted(self):
        self.assertIsNone(d.classify(UNTRUSTED))
        self.assertIsNone(d.classify(''))
        self.assertIsNone(d.classify(None))
        for message, category in (
                ('Error: machine named "example" does not exist', 'podman_machine_missing'),
                ('cannot connect to Podman socket', 'podman_unavailable'),
                ('no space left on device', 'disk_full'),
                ('[WinError 112] user-provided message', 'disk_full'),
                ('no such image', 'image_missing'),
                ('image example not known', 'image_missing'),
                ('unsupported architecture', 'unsupported'),
                ('i/o timeout', 'timeout'),
                ('SSH offline or timeout', 'ssh_unavailable'),
                ('certificate verify failed', 'tls_certificate'),
                ('gpgv: BAD signature', 'signature_invalid'),
                ('Для проверки обновления установите GnuPG', 'gpg_missing'),
                ('Загрузка через SSH не удалась.', 'download_failed'),
                ('SHA-256 файла Claude Code не совпал с подписанным манифестом.', 'checksum_invalid'),
                ('curl: (22) The requested URL returned error: 503', 'download_http')):
            with self.subTest(category=category):
                text = UNTRUSTED + '\n' + message
                self.assertEqual(d.classify(text), category)
                error = sp.CalledProcessError(1, [UNTRUSTED], stderr=text.encode())
                self.assertIn('category=' + category, self.report(error)[0])


class Environment(unittest.TestCase):
    def setUp(self):
        lookup = patch.object(d, '_tool_path', side_effect=lambda tool: str(Path.cwd() / tool))
        self.lookup = lookup
        self.which = lookup.start()
        self.addCleanup(lookup.stop)
        version = patch.object(d.sp, 'run')
        self.run = version.start()
        self.addCleanup(version.stop)

    def test_local_version_flags_and_banner_filtering(self):
        self.run.side_effect = [
            Mock(returncode=0, stdout=('podman version 5.7.1\r\n' + UNTRUSTED).encode()),
            Mock(returncode=0, stdout=('gpg (GnuPG) 2.4.9\nHome: ' + UNTRUSTED).encode())]
        lines = d.environment()
        self.assertRegex(lines[0], r'^os=(Windows|Linux|macOS|other) arch=(x86_64|arm64|x86|other) python=[0-9.]+$')
        self.assertEqual(lines[1], 'podman=5.7.1 gpg=2.4.9')
        self.assertEqual(self.run.call_count, 2)
        podman, gpg = self.run.call_args_list
        self.assertEqual(podman.args[0][1:], ['--version'])
        self.assertEqual(gpg.args[0][1:], ['--no-options', '--no-autostart', '--disable-dirmngr',
                                           '--no-default-keyring', '--version'])
        for call in self.run.call_args_list:
            self.assertLessEqual(call.kwargs['timeout'], 2)
            self.assertFalse(call.kwargs.get('shell'))
            self.assertEqual(call.kwargs['stdin'], sp.DEVNULL)
            self.assertEqual(call.kwargs['stderr'], sp.DEVNULL)

    def test_unknown_versions_fail_closed(self):
        self.run.side_effect = [Mock(returncode=0, stdout=b'podman version 192.0.2.24\n'),
                                Mock(returncode=0, stdout=UNTRUSTED.encode())]
        self.assertEqual(d.environment()[1], 'podman=unknown gpg=unknown')
        self.run.side_effect = [sp.TimeoutExpired(UNTRUSTED, 1), OSError(UNTRUSTED)]
        self.assertEqual(d.environment()[1], 'podman=timeout gpg=unavailable')

    def test_local_windows_tool_search_skips_remote_and_relative_paths(self):
        self.lookup.stop()
        folders = ['.', r'\\example.invalid\tools', r'C:\Apps']
        with patch.object(os, 'name', 'nt'), patch.object(os, 'pathsep', ';'), \
                patch.dict(os.environ, PATH=';'.join(folders)), \
                patch.object(os.path, 'isfile', return_value=True) as check:
            expected = os.path.join(folders[-1], 'podman.exe')
            self.assertEqual(d._tool_path('podman'), expected)
            check.assert_called_once_with(expected)
        self.run.assert_not_called()

    def test_missing_tools_do_not_start_programs(self):
        self.which.side_effect = None
        self.which.return_value = None
        self.assertEqual(d.environment()[1], 'podman=missing gpg=missing')
        self.run.assert_not_called()


if __name__ == '__main__':
    unittest.main()
