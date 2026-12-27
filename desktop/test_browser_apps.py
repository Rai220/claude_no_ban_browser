"""Exercise only local browser actions, without accessing real profiles or installing tools."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import ANY, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import browser_apps as apps

PAIR = dict(profile='Demo', country='AE', timezone='Asia/Dubai', store_id='3'*32)


class BrowserActions(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.output = Mock()
        self.profile = self.mock(apps.transport, 'load_pair', return_value=PAIR)
        self.machine = self.mock(apps.runtime, 'machine', return_value=['podman'])
        self.mock(apps, 'native_app', return_value=None)
        self.mock(apps.runtime, 'data_dir', return_value=self.folder)
        self.mock(apps.launch.build, 'PIN', new=self.folder/'cli'/'image-id')
        self.cli = self.mock(apps, 'cli_installed', return_value=False)
        self.install = self.mock(apps.launch, 'main', return_value=0)
        self.open_cli = self.mock(apps.app_terminal, 'open_cli')
        self.mock(apps.desktop, 'say')

    def mock(self, obj, name, **opts):
        ctx = patch.object(obj, name, **opts)
        self.addCleanup(ctx.stop)
        return ctx.start()

    def act(self, action):
        apps.run(action, PAIR['profile'], PAIR['store_id'], self.output)

    def test_missing_profile_does_not_run_installers(self):
        self.profile.side_effect = RuntimeError('unavailable')
        with self.assertRaises(RuntimeError):
            self.act('install-cli')
        self.machine.assert_not_called()
        self.install.assert_not_called()

    def test_status_does_not_download_or_run_programs(self):
        with patch.object(apps.download, 'latest_desktop') as fetch:
            self.act('status')
            fetch.assert_not_called()
        result = self.output.call_args.kwargs
        self.assertTrue(result['done'])
        self.assertFalse(result['desktop'] or result['cli'])
        self.install.assert_not_called()

    def test_cli_uses_exact_profile_and_region(self):
        self.cli.return_value = True
        self.act('install-cli')
        self.install.assert_called_once_with(['uae', '--profile', 'Demo', '--update'], progress=ANY)
        self.profile.assert_called_once_with('Demo', PAIR['store_id'])
        self.open_cli.assert_not_called()
        self.act('open-cli')
        self.open_cli.assert_called_once_with('Demo', PAIR['store_id'], 'uae')

    def test_cli_rejects_changed_store(self):
        with patch.dict(os.environ, MINIBROWSER_EXPECT_STORE_ID='4'*32):
            with self.assertRaises(RuntimeError):
                apps.launch.select_profile(apps.launch.options(['uae', '--profile', 'Demo']))

    def test_unknown_actions_and_countries_are_rejected(self):
        self.profile.return_value = dict(PAIR, country='')
        for action in ['install-desktop --unsafe', 'install-cli', 'open-cli']:
            with self.assertRaises(RuntimeError):
                self.act(action)
        self.machine.assert_not_called()
        self.install.assert_not_called()

    def test_windows_install_does_not_need_podman(self):
        with patch.object(sys, 'platform', 'win32'), patch.object(apps.win_cli, 'install') as install:
            self.act('install-native')
            install.assert_called_once_with(PAIR, ANY)
            self.assertTrue(self.output.call_args.kwargs['native'])
            self.machine.assert_not_called()

    def test_windows_native_project_and_identity_reach_terminal(self):
        with patch.object(sys, 'platform', 'win32'), patch.dict(os.environ, MINIBROWSER_PROJECT=str(self.folder)), \
                patch.object(apps.win_cli, 'installed', return_value=True):
            self.act('open-native')
        self.open_cli.assert_called_once_with('Demo', PAIR['store_id'], 'uae', native=True, project=str(self.folder))
        self.machine.assert_not_called()

    def test_install_and_open_separate(self):
        with patch.object(apps.desktop, 'Desktop') as cls:
            session = cls.return_value
            session.name = 'app'
            self.act('install-desktop')
            session.prepare.assert_called_once_with(None, mode='update', progress=ANY)
            session.start.assert_not_called()
            self.assertTrue(self.output.call_args.kwargs['desktop'])
            self.act('open-desktop')
            session.start.assert_called_once()
            self.assertEqual(session.close.call_count, 2)

    def test_failure_is_not_success(self):
        self.install.return_value = 1
        with self.assertRaises(RuntimeError):
            self.act('install-cli')
        self.assertFalse(any(c.kwargs.get('done') for c in self.output.call_args_list))

    def test_download_and_postcheck_are_separate(self):
        def stream(args, progress):
            progress('Claude Code 2.1.1', 1, 2)
            progress('Claude Code 2.1.1', 2, 2)
            return 0
        self.install.side_effect = stream
        with self.assertRaisesRegex(RuntimeError, 'проверить Claude Code'):
            self.act('install-cli')
        events = [c.kwargs for c in self.output.call_args_list]
        self.assertEqual([(e['downloaded'], e['total']) for e in events if 'downloaded' in e], [(1, 2), (2, 2)])
        self.assertTrue(events[-1]['message'].startswith('Проверяю установку'))

    def test_report_excludes_display_strings_and_samples_bytes(self):
        report = apps.Report()
        self.assertEqual(report.line('Проверяю версию через SSH · private-profile'), 'stage=desktop-metadata')
        self.assertIsNone(report.line('file:///secret/path/123'))
        self.assertEqual(report.line('Claude Code private', 12, 100), 'stage=cli-download bytes=12/100')
        self.assertIsNone(report.line('Claude Code private', 16, 100))
        self.assertEqual(report.line('Claude Code private', 100, 100), 'stage=cli-download bytes=100/100')

    def test_progress_is_throttled_but_completion_and_stage_are_immediate(self):
        calls = []
        report = apps.runtime.DownloadProgress(lambda *event: calls.append(event))
        with patch.object(apps.runtime.time, 'monotonic', return_value=1.0):
            for count in range(101):
                report('test', count, 100)
            report('checking', 0, None)
        self.assertEqual(calls, [('test', 0, 100), ('test', 100, 100), ('checking', 0, None)])


if __name__ == '__main__':
    unittest.main()
