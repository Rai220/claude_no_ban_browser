"""No real terminals, credentials, browser, or Podman."""
import os
from pathlib import Path
import shlex
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import app_terminal as term

STORE = '1' * 32
DASHED = '12345678-1234-5678-1234-0123456789ab'


class TerminalTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).absolute() / "Папка с ' & $(ignored)"
        self.root.mkdir()
        self.browser = self.root / 'minibrowser.exe'
        self.browser.touch()
        self.settings = {'MINIBROWSER_BIN': str(self.browser),
                         'MINIBROWSER_HOME': str(self.root / 'browser data'),
                         'MINIBROWSER_CLI_DATA': str(self.root / 'image pin')}
        env = patch.dict(os.environ, self.settings | {'MINIBROWSER_EXPECT_STORE_ID': 'stale'})
        env.start()
        self.addCleanup(env.stop)
        self.popen = self.replace(term.sp, 'Popen')
        self.run_cmd = self.replace(term.sp, 'run')
        self.which = self.replace(term.shutil, 'which')

    def replace(self, obj, field):
        p = patch.object(obj, field)
        self.addCleanup(p.stop)
        return p.start()

    def test_windows_new_console_and_pythonw(self):
        console = self.root / 'python.exe'
        console.touch()
        with patch.object(sys, 'platform', 'win32'), patch.object(sys, 'executable', str(self.root / 'pythonw.exe')), \
                patch.object(term.sp, 'CREATE_NEW_CONSOLE', 16, create=True):
            term.open_cli('Demo', STORE, 'us')
        argv = self.popen.call_args.args[0]
        self.assertEqual(argv, [str(console), '-IB', str(term.CLI), 'us', '--profile', 'Demo'])
        opts = self.popen.call_args.kwargs
        self.assertEqual(opts['creationflags'], 16)
        self.assertFalse(opts.get('shell'))
        for key, value in self.settings.items():
            self.assertEqual(opts['env'][key], value)
        self.assertEqual(opts['env']['MINIBROWSER_EXPECT_STORE_ID'], STORE)
        self.assertEqual(os.environ['MINIBROWSER_EXPECT_STORE_ID'], 'stale')

    def test_uses_native_windows_launcher_with_user_selected_project(self):
        with patch.object(sys, 'platform', 'win32'), patch.object(term.sp, 'CREATE_NEW_CONSOLE', 16, create=True):
            term.open_cli('Demo', STORE, 'uae', native=True, project=self.root)
        argv = self.popen.call_args.args[0]
        self.assertEqual(Path(argv[2]).name, 'win_cli.py')
        self.assertEqual(argv[-2:], ['Demo', STORE])
        self.assertEqual(self.popen.call_args.kwargs['env']['MINIBROWSER_PROJECT'], str(self.root))
        self.assertNotIn('shell', self.popen.call_args.kwargs)
        with self.assertRaises(RuntimeError):
            term.open_cli('Demo', STORE, 'uae', native=True)

    def test_linux_argv_and_default_data_dir(self):
        del os.environ['MINIBROWSER_HOME'], os.environ['MINIBROWSER_CLI_DATA']
        self.which.side_effect = lambda name: '/usr/bin/konsole' if name == 'konsole' else None
        with patch.object(sys, 'platform', 'linux'), patch.object(term.runtime, 'data_dir', return_value=self.root):
            term.open_cli('Demo', DASHED, 'uae')
        cmd = self.popen.call_args.args[0]
        self.assertEqual(cmd[:5], ['/usr/bin/konsole', '-e', '/usr/bin/env', '-u', 'MINIBROWSER_HOME'])
        self.assertEqual(cmd[-6:], [sys.executable, '-IB', str(term.CLI), 'uae', '--profile', 'Demo'])
        self.assertIn('MINIBROWSER_BIN=' + str(self.browser), cmd)
        self.assertIn('MINIBROWSER_EXPECT_STORE_ID=' + DASHED, cmd)
        self.assertIn('MINIBROWSER_CLI_DATA=' + str(self.root / 'cli'), cmd)
        self.assertFalse(self.popen.call_args.kwargs.get('shell'))

    def test_mac_explicit_terminal_and_quoted_command(self):
        with patch.object(sys, 'platform', 'darwin'):
            term.open_cli('Demo', STORE, 'us')
        argv = self.run_cmd.call_args.args[0]
        self.assertEqual(argv[:3], ['/usr/bin/open', '-a', '/System/Applications/Utilities/Terminal.app'])
        script = Path(argv[-1])
        self.addCleanup(script.unlink, missing_ok=True)
        if os.name != 'nt':
            self.assertEqual(script.stat().st_mode & 0o777, 0o700)
        lines = script.read_text(encoding='utf8').splitlines()
        self.assertEqual(lines[:2], ['#!/bin/sh', '/bin/rm -f "$0"'])
        args = shlex.split(lines[2])
        self.assertEqual(args[:4], ['exec', '/usr/bin/env', '-u', 'MINIBROWSER_HOME'])
        self.assertEqual(args[-6:], [sys.executable, '-IB', str(term.CLI), 'us', '--profile', 'Demo'])
        self.assertCountEqual(args[4:-6], [f'{k}={v}' for k, v in self.settings.items()]
                              + ['MINIBROWSER_EXPECT_STORE_ID=' + STORE])

    def test_mac_failed_open_removes_file_and_reports_no_paths(self):
        self.run_cmd.side_effect = OSError(str(self.browser))
        with patch.object(sys, 'platform', 'darwin'), self.assertRaises(RuntimeError) as caught:
            term.open_cli('Demo', STORE, 'us')
        self.assertFalse(Path(self.run_cmd.call_args.args[0][-1]).exists())
        self.assertNotIn(str(self.root), str(caught.exception))

    def test_invalid_inputs_and_missing_terminal(self):
        self.which.return_value = None
        with patch.object(sys, 'platform', 'linux'):
            for args in [('bad;cmd', STORE, 'us'), ('Demo', STORE + ';', 'us'), ('Demo', STORE, '--install'),
                         ('--other', STORE, 'us'), ('Demo', None, 'us')]:
                self.assertRaises(RuntimeError, term.open_cli, *args)
            self.which.assert_not_called()
            with self.assertRaisesRegex(RuntimeError, 'терминал'):
                term.open_cli('Demo', STORE, 'us')
            os.environ['MINIBROWSER_BIN'] = 'relative'
            with self.assertRaisesRegex(RuntimeError, 'minibrowser'):
                term.open_cli('Demo', STORE, 'us')
        self.popen.assert_not_called()
        self.run_cmd.assert_not_called()


if __name__ == '__main__':
    unittest.main()
