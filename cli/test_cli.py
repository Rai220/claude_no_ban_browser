"""Offline contract tests: no installed CLI, real profiles or external sockets."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, call, patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'desktop' / 'guest')]
import build
import guest
import launch


def pair(code='US', key='a'):
    return {'profile': 'fixture', 'store_id': key * 32, 'country': code,
            'timezone': 'America/New_York' if code == 'US' else 'Asia/Dubai'}


def session(args=None, key='a'):
    return launch.Session(launch.options(['us', *(args or [])]), pair(key=key), ['local-podman'], 'a' * 64)


def inspected(item):
    return {
        'Id': 'b' * 64, 'Image': item.image, 'State': {'Running': True},
        'Config': {'User': '1000:1000', 'Labels': {'local.mb-cli.session': item.label}},
        'HostConfig': {'NetworkMode': 'none', 'Privileged': False, 'ReadonlyRootfs': True},
        'Mounts': [
            {'Type': 'volume', 'Name': item.key + '-home', 'RW': True, 'Destination': '/home/claude'},
            {'Type': 'volume', 'Name': item.key + '-dist', 'RW': False, 'Destination': '/opt/cli'},
        ],
    }


class LauncherTests(unittest.TestCase):
    def test_profiles_and_argv(self):
        with patch.dict(os.environ, {'CLAUDE_US_PROFILE': '', 'CLAUDE_UAE_PROFILE': ''}):
            self.assertEqual(launch.options(['us']).profile, 'us_harness')
            self.assertEqual(launch.options(['uae']).profile, 'uae_harness')
        with patch.dict(os.environ, {'CLAUDE_UAE_PROFILE': 'Work'}):
            self.assertEqual(launch.options(['uae']).profile, 'Work')
            args = launch.options(['uae', '--profile', 'Test', '--', '--install', 'x', '$HOME a'])
            self.assertEqual((args.profile, args.mode, args.args), ('Test', 'run', ['--install', 'x', '$HOME a']))
        with patch.object(launch.transport, 'load_pair', return_value=pair()):
            self.assertRaises(ValueError, launch.select_profile, launch.options(['uae']))
            self.assertEqual(launch.select_profile(launch.options(['us'])), pair())
        for args in (['foo'], ['us', '--profile', '../foo'], ['us', '--network-test', 'x'],
                     ['uae', '--install', 'stable'], ['us', '--project', str(Path.home())]):
            self.assertRaises(ValueError, launch.options, args)

    def test_network_isolation_and_separate_volumes(self):
        us, other = session(), session(key='b')
        self.assertNotEqual(us.key, other.key)
        cmd = us.command()
        self.assertIn('--network=none', cmd)
        self.assertIn('--pull=never', cmd)
        self.assertIn('--cap-drop=all', cmd)
        self.assertIn('--security-opt=no-new-privileges', cmd)
        self.assertIn('--http-proxy=false', cmd)
        self.assertIn('--volume=' + us.key + '-dist:/opt/cli:ro', cmd)
        self.assertIn('--volume=' + us.key + '-home:/home/claude:U', cmd)
        self.assertFalse(any(arg.startswith('--mount=') for arg in cmd))
        self.assertFalse(any(arg.startswith('--volume') for arg in session(['--network-test']).command()))
        install = session(['--install', '2.1.354'])
        self.assertIn('--volume=' + install.key + '-dist:/opt/cli:U', install.command())
        self.assertNotIn('/home/claude:U', ' '.join(install.command()))
        us.validate(inspected(us))
        for changed in ({'Privileged': True}, {'NetworkMode': 'host'}, {'ReadonlyRootfs': False}):
            bad = inspected(us)
            bad['HostConfig'].update(changed)
            self.assertRaises(RuntimeError, us.validate, bad)
        for key in ('Id', 'Image'):
            bad = inspected(us)
            bad[key] = 'unknown'
            self.assertRaises(RuntimeError, us.validate, bad)
        bad = inspected(us)
        bad['Mounts'][1]['RW'] = True
        self.assertRaises(RuntimeError, us.validate, bad)

    def test_project_explicit(self):
        with tempfile.TemporaryDirectory(prefix='demo project ') as tmp:
            s = session(['--project-ro', tmp, '-p', 'hello'])
            self.assertEqual(s.opts.args, ['-p', 'hello'])
            self.assertIn(f'--mount=type=bind,src={Path(tmp).resolve()},dst=/project,ro,bind-nonrecursive',
                          s.command())
            m = inspected(s)
            self.assertRaises(RuntimeError, s.validate, m)
            m['Mounts'].append({'Type':'bind', 'Destination':'/project', 'Source':str(Path(tmp).resolve()), 'RW':False})
            s.validate(m)
            m['Mounts'][-1]['RW'] = True
            self.assertRaises(RuntimeError, s.validate, m)
            self.assertRaises(ValueError, launch.options, ['us', '--project', tmp, '--network-test'])

    def test_browser_bridge_strict_and_no_offline_execution(self):
        s = session()
        with patch.object(launch.sp, 'Popen') as popen:
            s.tunnel = Mock()
            self.assertRaises(RuntimeError, s.start)
            popen.assert_not_called()
            self.assertRaises(RuntimeError, s.execute)
            popen.assert_not_called()
            s.online.set()
            s.probe = Mock(return_value=0)
            self.assertRaises(RuntimeError, s.preflight)  # local probe alone is insufficient
            s.inspect = Mock(return_value=inspected(s))
            s.preflight = Mock()
            popen.return_value.poll.return_value = None
            with patch.object(launch.threading, 'Thread') as thread:
                s.start()
                self.assertIs(thread.call_args.kwargs['target'], launch.bridge.serve)
                self.assertEqual(thread.call_args.kwargs['kwargs'], {'ssh_only': True})
                s.preflight.assert_called_once()
                s.link.is_alive.return_value = False
                self.assertRaises(RuntimeError, s.execute)
                popen.assert_called_once()

    def test_interactive_and_piped_stdio(self):
        for stdin, stdout, args, expected in (
            (True, True, [], ['-it']),
            (True, True, ['-p', 'hello'], []),
            (True, False, ['--print', 'hello'], []),
            (False, False, ['--print'], ['-i']),
        ):
            s = session(args)
            s.container, s.link, s.tunnel = Mock(), Mock(), Mock()
            s.container.poll.return_value = None
            s.cid = '1' * 64
            s.online.set()
            with patch.object(launch.sp, 'Popen') as popen, \
                    patch.object(sys.stdin, 'isatty', return_value=stdin), \
                    patch.object(sys.stdout, 'isatty', return_value=stdout):
                popen.return_value.poll.return_value = 0
                popen.return_value.returncode = 0
                self.assertEqual(s.execute(), 0)
                self.assertEqual(popen.call_args.args[0], s.vm + ['exec'] + expected +
                                 [s.cid, *launch.CLI, 'run', *args])

    def test_network_test_requires_non_vendor_egress_denied_too(self):
        s = session(['--network-test'])
        s.tunnel, s.preflight = Mock(), Mock()
        s.probe = Mock(side_effect=[0, 0, 1, 0])
        self.assertRaises(RuntimeError, s.diagnostic)
        s.probe = Mock(side_effect=[0, 0, 1, 56])
        with patch('sys.stdout', io.StringIO()):
            self.assertEqual(s.diagnostic(), 0)
        s.preflight.assert_called_once()

    def test_clean_build_context(self):
        with tempfile.TemporaryDirectory() as tmp:
            build.stage(Path(tmp))
            self.assertEqual({f.name for f in Path(tmp).iterdir()},
                             {'Containerfile', 'guest.py', 'check.py', 'bridge.py'})


class UpdateTests(unittest.TestCase):
    def test_missing_profile_precedes_build(self):
        with patch.object(launch.transport, 'load_pair', side_effect=RuntimeError('missing')), \
                patch.object(launch, 'machine') as podman, patch.object(build, 'build') as construct:
            with self.assertRaisesRegex(RuntimeError, 'server/README.md'):
                launch.main(['us', '--update'])
            podman.assert_not_called()
            construct.assert_not_called()

    def test_explicit_modes_and_semver(self):
        self.assertEqual(launch.options(['uae', '--check-update']).mode, 'check')
        self.assertEqual(launch.options(['uae', '--update']).mode, 'update')
        self.assertTrue(launch.newer('2.10.0', '2.9.555'))
        self.assertFalse(launch.newer('2.3.2', '2.3.2'))
        self.assertFalse(launch.newer('2.3.2', '3.0.0'))
        self.assertRaises(ValueError, launch.options, ['us', '--update', '1.2.3'])
        self.assertEqual(launch.options(['us', '--', '--update']).args, ['--update'])

    def test_image_absent_never_downloads_without_consent(self):
        opts = launch.options(['us'])
        with patch.object(launch, 'image_id', return_value=None), patch.object(launch, 'confirm') as confirm, \
                patch.object(build, 'build', return_value='new') as create:
            confirm.return_value = False
            self.assertRaises(RuntimeError, launch.prepare_image, opts, pair(), [])
            self.assertRaises(RuntimeError, launch.prepare_image,
                              launch.options(['us', '--check-update']), pair(), [])
            create.assert_not_called()
            confirm.return_value = True
            self.assertEqual(launch.prepare_image(opts, pair(), []), 'new')
            create.assert_called_once_with([], pair())
            self.assertEqual(launch.prepare_image(launch.options(['us', '--install', '2.1.354']), pair(), []), 'new')

    def test_image_upgrade_and_local_presence(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(build, 'PIN', Path(tmp) / 'pin'), \
                patch.object(subprocess, 'run') as probe:
            self.assertIsNone(launch.image_id([]))
            build.PIN.write_text('a' * 64 + '\n')
            self.assertIsNone(launch.image_id([]))
            probe.assert_not_called()
            build.PIN.write_text('a' * 64 + '\n' + build.recipe_id() + '\n')
            probe.return_value.returncode = 0
            self.assertEqual(launch.image_id(['podman']), 'a' * 64)
            self.assertEqual(probe.call_args.args[0], ['podman', 'image', 'exists', 'a' * 64])
            probe.return_value.returncode = 1
            self.assertIsNone(launch.image_id(['podman']))

    def test_build_through_ssh_only(self):
        fake, calls = Mock(), []

        def build_base(vm, profile, tag, folder):
            calls.append('ssh')
            self.assertEqual((vm, profile, tag), (['podman'], pair(), build.BASE))
            self.assertEqual([f.name for f in folder.iterdir()], ['Containerfile'])
            self.assertIn('FROM scratch', (folder / 'Containerfile').read_text())

        fake.build_base.side_effect = build_base

        def local(args, **kwargs):
            calls.append('offline')
            self.assertEqual(args[:4], ['podman', 'build', '--network=none', '--pull=never'])
            self.assertNotIn('apt-get', (Path(args[-1]) / 'Containerfile').read_text())

        with tempfile.TemporaryDirectory() as tmp, patch.object(build, 'PIN', Path(tmp) / 'pin'), \
                patch.dict(sys.modules, {'deps': fake}), patch.object(subprocess, 'run', side_effect=local), \
                patch.object(subprocess, 'check_output', return_value='b' * 64):
            self.assertEqual(build.build(['podman'], pair()), 'b' * 64)
            self.assertEqual(calls, ['ssh', 'offline'])

    def test_first_run_opt_in_and_exact_isolated_candidate(self):
        start, install, next_session = Mock(), Mock(), Mock()
        start.metadata.side_effect = [None, '2.10.0']
        install.execute.return_value = 0
        next_session.metadata.return_value = '2.10.0'
        next_session.execute.return_value = 23
        opts = launch.Options('us', 'fixture', 'run', ['hello'], Path('demo'), False)
        with patch.object(launch, 'Session', side_effect=[start, install, next_session]) as create, \
                patch.object(launch, 'interactive', return_value=True), patch.object(launch, 'confirm', return_value=True) as ask:
            self.assertEqual(launch.run_session(opts, pair(), [], 'image'), 23)
            ask.assert_called_once()
            self.assertEqual(create.call_args_list[1].args[0], launch.Options('us', 'fixture', 'install', ['2.10.0']))
            self.assertEqual(create.call_args_list[2].args[0], opts)
            start.execute.assert_not_called()
            next_session.metadata.assert_called_once_with('current')
            for item in (start, install, next_session):
                item.close.assert_called_once()

    def test_failed_update_reopens_old_pin(self):
        start, install, next_session = Mock(), Mock(), Mock()
        start.metadata.side_effect = ['2.9.0', '2.10.0']
        install.execute.return_value = 2
        next_session.metadata.return_value = '2.9.0'
        next_session.execute.return_value = 0
        with patch.object(launch, 'Session', side_effect=[start, install, next_session]), \
                patch.object(launch, 'interactive', return_value=True), patch.object(launch, 'confirm', return_value=True), \
                patch('sys.stderr', io.StringIO()):
            self.assertEqual(launch.run_session(launch.options(['us']), pair(), [], 'image'), 0)
            next_session.execute.assert_called_once()

    def test_no_automatic_downgrade_and_check_is_read_only(self):
        for action, current in (('--check-update', None), ('--update', '2.12.0')):
            holder = Mock()
            holder.metadata.side_effect = [current, '2.11.0']
            opts = launch.options(['us', action])
            with patch.object(launch, 'Session', return_value=holder), patch('sys.stdout', io.StringIO()):
                self.assertEqual(launch.run_session(opts, pair(), [], 'image'), 0)
                holder.execute.assert_not_called()
        cmd = session(['--check-update']).command()
        self.assertIn('--volume=mb-cli-' + 'a' * 32 + '-dist:/opt/cli:ro', cmd)

    def test_manual_update_uses_exact_signed_version(self):
        holder = Mock()
        holder.metadata.side_effect = ['2.1.123', '2.10.0']
        holder.execute.return_value = 0
        opts = launch.options(['uae', '--profile', 'fixture', '--update'])
        with patch.object(launch, 'Session', return_value=holder), patch('sys.stdout', io.StringIO()), \
                patch.object(launch, 'confirm') as ask:
            self.assertEqual(launch.run_session(opts, pair('AE'), [], 'image'), 0)
            ask.assert_not_called()
            holder.execute.assert_called_once()
            self.assertEqual(holder.opts, launch.Options('uae', 'fixture', 'install', ['2.10.0']))

    def test_no_verified_release_skips_offer_only_for_installed_cli(self):
        for current in (None, '2.1.123'):
            holder = Mock()
            holder.metadata.side_effect = [current, RuntimeError('invalid manifest')]
            holder.execute.return_value = 0
            opts = launch.options(['us'])
            with patch.object(launch, 'Session', return_value=holder), patch('sys.stderr', io.StringIO()), \
                    patch.object(launch, 'interactive', return_value=True), patch.object(launch, 'confirm') as ask:
                if current:
                    self.assertEqual(launch.run_session(opts, pair(), [], 'image'), 0)
                    holder.execute.assert_called_once()
                else:
                    self.assertRaises(RuntimeError, launch.run_session, opts, pair(), [], 'image')
                    holder.execute.assert_not_called()
                ask.assert_not_called()

    def test_decline_and_pipe_do_not_install(self):
        for initial in (None, '2.5.0'):
            for tty in (True, False):
                holder = Mock()
                holder.metadata.side_effect = [initial, '2.9.0']
                holder.execute.return_value = 0
                with patch.object(launch, 'Session', return_value=holder) as create, \
                        patch.object(launch, 'interactive', return_value=tty), patch.object(launch, 'confirm', return_value=False) as prompt:
                    if initial:
                        self.assertEqual(launch.run_session(launch.options(['us']), pair(), [], 'image'), 0)
                        holder.execute.assert_called_once()
                    else:
                        self.assertRaises(RuntimeError, launch.run_session, launch.options(['us']), pair(), [], 'image')
                        holder.execute.assert_not_called()
                    self.assertEqual(prompt.call_count, int(tty))
                    self.assertEqual(holder.metadata.call_count, 2 if tty else 1)
                    create.assert_called_once()


class ProgressTests(unittest.TestCase):
    def test_total_uses_only_final_headers(self):
        redirect = b'HTTP/1.1 302 Found\r\nContent-Length: 315\r\nLocation: https://example.invalid\r\n\r\n'
        self.assertEqual(guest.content_length(redirect + b'HTTP/2 200\r\ncontent-length: 321\r\n\r\n'), 321)
        for header in (b'', redirect, redirect + b'HTTP/2 200\r\nContent-Length: 5',
                       b'HTTP/2 200\ncontent-length: 14\ntransfer-encoding: chunked\n\n',
                       b'HTTP/2 200\ncontent-length: 11\ncontent-length: 12\n\n',
                       b'HTTP/2 200\ncontent-length: 9999999999\n\n'):
            self.assertIsNone(guest.content_length(header))

    def test_guest_reports_file_bytes_for_the_same_https_get(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(guest.sp, 'Popen') as popen, \
                patch('sys.stdout', io.StringIO()) as output:
            proc = popen.return_value.__enter__.return_value
            proc.returncode = None
            dest = Path(tmp) / 'claude'
            chunks = iter([2, 6, 9])
            headers = b'HTTP/2 302\nLocation: https://private.invalid\n\nHTTP/2 200\ncontent-length: 9\n\n'

            def receive(timeout):
                size = next(chunks)
                dest.write_bytes(b'x' * size)
                if size < 9:
                    raise subprocess.TimeoutExpired('fixture', timeout, output=headers)
                proc.returncode = 0
                return headers, None

            proc.communicate.side_effect = receive
            guest.fetch(guest.REPO + '/fixture', dest, 600, True)
            popen.assert_called_once()
            cmd = popen.call_args.args[0]
            self.assertIn('--location', cmd)
            self.assertEqual(cmd[cmd.index('--proxy') + 1], guest.PROXY)
            self.assertEqual(cmd[cmd.index('--noproxy') + 1], '')
            self.assertEqual(cmd[cmd.index('--proto-redir') + 1], '=https')
            self.assertEqual(popen.call_args.kwargs['env'], {})
            self.assertEqual(output.getvalue().splitlines(), ['MB-CLI 2 9', 'MB-CLI 6 9', 'MB-CLI 9 9'])

    def test_installer_only_forwards_numeric_status(self):
        s = session(['--install', '2.1.354'])
        s.container, s.link, s.tunnel = Mock(), Mock(), Mock()
        s.container.poll.return_value = None
        s.online.set()
        s.cid = '1' * 64
        with patch.object(launch.sp, 'Popen') as popen:
            proc = popen.return_value
            proc.stdout = io.BytesIO(b'private log\nMB-CLI 10 0\nMB-CLI 1 2\nMB-CLI 12 secret\n'
                                     b'MB-CLI 60 50\nMB-CLI 20 80\r\nMB-CLI 80 80\n')
            proc.poll.return_value = proc.returncode = 0
            progress = Mock()
            self.assertEqual(s.execute(progress), 0)
            self.assertEqual(popen.call_args.args[0][-3:], ['install', '2.1.354', '--progress'])
            self.assertEqual(popen.call_args.kwargs['stderr'], subprocess.DEVNULL)
            self.assertEqual(progress.call_args_list, [call('Claude Code 2.1.354', 10, None),
                                                      call('Claude Code 2.1.354', 20, 80),
                                                      call('Claude Code 2.1.354', 80, 80)])

    def test_main_passes_progress_to_image_build_and_update(self):
        holder, progress = Mock(), Mock()
        holder.metadata.side_effect = [None, '2.10.0']
        holder.execute.return_value = 0
        with patch.object(launch, 'select_profile', return_value=pair()), \
                patch.object(launch, 'machine', return_value=['podman']), \
                patch.object(launch, 'image_id', return_value=None), \
                patch.object(build, 'build', return_value='img') as build_image, \
                patch.object(launch, 'Session', return_value=holder), patch('sys.stdout', io.StringIO()):
            self.assertEqual(launch.main(['us', '--update'], progress=progress), 0)
            build_image.assert_called_once_with(['podman'], pair(), progress=progress)
            holder.execute.assert_called_once_with(progress)
            self.assertEqual(holder.opts.mode, 'install')

    def test_interactive_first_install_forwards_progress_only_to_installer(self):
        start, install, interactive = Mock(), Mock(), Mock()
        start.metadata.side_effect = [None, '2.10.0']
        install.execute.return_value = 0
        interactive.metadata.return_value = '2.10.0'
        interactive.execute.return_value = 0
        with patch.object(launch, 'Session', side_effect=[start, install, interactive]), \
                patch.object(launch, 'interactive', return_value=True), patch.object(launch, 'confirm', return_value=True):
            progress = Mock()
            self.assertEqual(launch.run_session(launch.options(['us']), pair(), [], 'img', progress=progress), 0)
            install.execute.assert_called_once_with(progress)
            interactive.execute.assert_called_once_with()


class GuestTests(unittest.TestCase):
    def test_signature_fingerprint_and_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            test = b'inert fixture'
            digest = hashlib.sha256(test).hexdigest()
            meta = {'version': '2.1.354', 'platforms': {'linux-arm64': {'checksum': digest}}}
            (p / 'manifest.json').write_text(json.dumps(meta))
            (p / 'fixture').write_bytes(test)
            valid = '[GNUPG:] VALIDSIG ' + guest.PRIMARY + ' 2026-01-01 1 0 4 0 1 10 00 ' + guest.PRIMARY
            with patch.object(guest.sp, 'run'), patch.object(guest.sp, 'check_output') as verified:
                verified.return_value = valid
                self.assertEqual(guest.verify_manifest(p, '2.1.354', 'linux-arm64'), digest)
                self.assertRaises(ValueError, guest.verify_manifest, p, '2.1.355', 'linux-arm64')
                verified.return_value = valid.replace(guest.PRIMARY, '0' * 40)
                self.assertRaises(ValueError, guest.verify_manifest, p, '2.1.354', 'linux-arm64')
            guest.verify_binary(p / 'fixture', digest)
            self.assertRaises(ValueError, guest.verify_binary, p / 'fixture', '0' * 64)

    def test_bad_update_keeps_pin(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(guest, 'DIST', Path(tmp)), \
                patch.object(guest, 'target', return_value='linux-x64'), \
                patch.object(guest, 'verify_manifest', return_value='0' * 64), \
                patch.object(guest, 'fetch', side_effect=lambda _, file, *a: file.write_bytes(b'demo')):
            (Path(tmp) / 'version').write_text('2.1.300')
            self.assertRaises(ValueError, guest.install, '2.1.354')
            self.assertEqual((Path(tmp) / 'version').read_text(), '2.1.300')
            self.assertFalse((Path(tmp) / '2.1.354').exists())

    def test_bad_smoke_never_switches_pin(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(guest, 'DIST', Path(tmp)), \
                patch.object(guest, 'target', return_value='linux-x64'), \
                patch.object(guest, 'manifest', return_value=hashlib.sha256(b'demo').hexdigest()), \
                patch.object(guest, 'fetch', side_effect=lambda _, file, *a:file.write_bytes(b'demo')), \
                patch.object(guest, 'smoke', side_effect=RuntimeError('failure')):
            pin = Path(tmp) / 'version'
            pin.write_text('2.1.300')
            self.assertRaises(RuntimeError, guest.install, '2.1.354')
            self.assertEqual(pin.read_text(), '2.1.300')
            self.assertFalse((Path(tmp) / '2.1.354').exists())

    def test_install_after_successful_smoke_and_missing_binary(self):
        def manifest(folder, release, arch):
            for name in ('manifest.json', 'manifest.json.sig', 'key.asc'):
                (folder / name).write_bytes(b'fixture')
            return hashlib.sha256(b'demo').hexdigest()

        with tempfile.TemporaryDirectory() as tmp, patch.object(guest, 'DIST', Path(tmp)), \
                patch.object(guest, 'target', return_value='linux-x64'), \
                patch.object(guest, 'manifest', side_effect=manifest), \
                patch.object(guest, 'fetch', side_effect=lambda _, file, *a: file.write_bytes(b'demo')), \
                patch.object(guest, 'check_launch') as check, patch.object(subprocess, 'check_output') as run, \
                patch('sys.stdout', io.StringIO()):
            pin = Path(tmp) / 'version'
            pin.write_text('2.1.300')
            self.assertIsNone(guest.installed())
            run.return_value = b'2.1.353 (Claude Code)'
            self.assertRaises(ValueError, guest.install, '2.1.354')
            self.assertEqual(pin.read_text(), '2.1.300')
            run.return_value = b'2.1.354 (Claude Code)'
            guest.install('2.1.354')
            self.assertEqual(guest.installed(), '2.1.354')
            self.assertEqual(check.call_count, 2)
            self.assertEqual(run.call_args.args[0][1:], ['--version'])
            self.assertEqual(run.call_args.kwargs['env']['HOME'], run.call_args.kwargs['cwd'])

    def test_offline_smoke_never_invokes_candidate(self):
        with patch.object(guest, 'check_launch', side_effect=SystemExit('offline')), \
                patch.object(subprocess, 'check_output') as execute:
            self.assertRaises(SystemExit, guest.smoke, Path('fake'), '2.1.354')
            execute.assert_not_called()

    def test_signed_discovery_required_and_marker_validated(self):
        for marker in ('2.1.354\n', '../../bad', 'evil'):
            with patch.object(guest, 'target', return_value='linux-x64'), \
                    patch.object(guest, 'fetch', side_effect=lambda _, file, *a:file.write_text(marker)), \
                    patch.object(guest, 'manifest', side_effect=ValueError('signature')) as manifest:
                self.assertRaises(ValueError, guest.latest)
                self.assertEqual(manifest.call_count, int(marker.startswith('2.')))

    def test_always_explicit_https_proxy(self):
        with patch.object(subprocess, 'run') as run:
            guest.fetch(guest.PUBLIC_KEY, '/dev/null')
            args = run.call_args.args[0]
            self.assertEqual(args[args.index('--proxy') + 1], 'http://127.0.0.1:17841')
            self.assertEqual(args[args.index('--noproxy') + 1], '')
            self.assertEqual(run.call_args.kwargs['env'], {})


if __name__ == '__main__':
    unittest.main()
