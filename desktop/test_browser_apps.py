"""Exercise only local browser actions, without accessing real profiles or installing tools."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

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
        self.install.assert_called_once_with(['uae', '--profile', 'Demo', '--update'])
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

    def test_install_and_open_separate(self):
        with patch.object(apps.desktop, 'Desktop') as cls:
            session = cls.return_value
            session.name = 'app'
            self.act('install-desktop')
            session.prepare.assert_called_once_with(None, mode='update')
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


if __name__ == '__main__':
    unittest.main()
