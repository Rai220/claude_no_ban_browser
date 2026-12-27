"""Exercise the Windows security boundary on disposable files. No CLI or user credentials."""
import os
from pathlib import Path
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import threading
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'desktop'))
import bridge
from win_guard import Guard, udp_check, dos_target


def smoke(binary):
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp).resolve()
        tools, project = folder / 'bin', folder / 'work area'
        tools.mkdir()
        project.mkdir()
        exe = tools / 'probe.exe'
        shutil.copyfile(binary, exe)
        env = {k: v for k, v in os.environ.items() if k.upper() in {
            'PATH', 'COMSPEC', 'SYSTEMROOT', 'WINDIR', 'PATHEXT', 'PROGRAMFILES', 'PROGRAMFILES(X86)'}}
        env.update(HOME=str(project), USERPROFILE=str(project), TEMP=str(project), TMP=str(project),
                   LOCALAPPDATA=str(project), APPDATA=str(project), HOMEDRIVE=project.drive,
                   HOMEPATH=str(project)[2:], USERNAME='native-test')
        failures = []
        with Guard() as guard:
            print('Profile created', flush=True)
            guard.grant(tools)
            original = project
            project = guard.project(project)
            guard.check_null(exe,env)
            print('ACL ready', flush=True)

            def test(name, *cmd):
                try:
                    child = guard.start(list(cmd), project, env, pipes=True)
                    child.stdin.close()
                    result = child.wait(20)
                    body = child.stdout.read(1000)
                    print(name, result, len(body), flush=True)
                    if result:
                        failures.append(name)
                    child.close()
                except OSError as e:
                    print(name, 'winerror', e.winerror, flush=True)
                    failures.append(name)
            sys32 = Path(os.environ['SystemRoot']) / 'System32'
            test('cmd', sys32/'cmd.exe', '/d', '/c', 'echo ok>fixture.txt')
            if not (project/'fixture.txt').is_file():
                failures.append('workspace')
            test('powershell', shutil.which('pwsh.exe'), '-NoProfile', '-NonInteractive', '-Command',
                 "$ErrorActionPreference='Stop'; Set-Content -LiteralPath result.txt -Value 'ok'; "
                 "git init -q; if ($LASTEXITCODE -ne 0) {exit 1}; git status --short; exit $LASTEXITCODE")
            if not (project/'result.txt').is_file():
                failures.append('powershell-project')
            test('git', shutil.which('git.exe'), '--version')
            # The client has a TTY. It captures command results for its tools,
            # including both stdout and stderr, unlike a bare interactive git.
            console = guard.start([shutil.which('pwsh.exe'), '-NoProfile', '-Command',
                "if ([Console]::IsInputRedirected -or [Console]::IsOutputRedirected) { exit 87 }; "
                "Write-Host 'Interactive console ready'; "
                "$status = git status --short 2>&1; if ($LASTEXITCODE -ne 0) {exit $LASTEXITCODE}; "
                "Set-Content -LiteralPath git-result.txt -Value $status"], project, env, pipes=False)
            if console.wait(30) or 'result.txt' not in (project / 'git-result.txt').read_text('utf-8'):
                failures.append('console-' + str(console.returncode))
            child = guard.start([exe,'--win-relay'], project, env, pipes=True)
            line = child.stdout.readline(80)
            if not line.startswith(b'PORT '):
                raise RuntimeError(f'No relay, exit {child.wait(3)}')
            port = int(line.split()[1])
            print('Relay ready',flush=True)
            requests = []

            def local_only(tunnel, host, dest, *, ssh_only):
                assert host == 'downloads.claude.ai' and dest == 443 and ssh_only
                requests.append(True)
                a, b = socket.socketpair()
                a.setblocking(False)
                def sink():
                    with b:
                        b.settimeout(8)
                        try:
                            b.recv(1)
                        except OSError:
                            pass
                threading.Thread(target=sink, daemon=True).start()
                return a

            with patch.object(bridge, 'connect', side_effect=local_only):
                link = threading.Thread(target=bridge.serve, args=(child, object(), lambda *_: None),
                                        kwargs={'ssh_only':True}, daemon=True)
                link.start()
                with udp_check(env) as probe_env:
                    env = probe_env
                    test('network', exe,'--win-probe',str(port))
                if not requests:
                    failures.append('relay')
                child.stdin.close()
                child.wait(4)
                link.join(4)
        if dos_target(project.drive) is not None or not (original/'.git').is_dir():
            failures.append('drive-cleanup')
        if failures:
            raise RuntimeError('Failed steps: '+', '.join(failures))
        print('PASS: native Git, PowerShell, workspace, blocked direct egress, broker IPC')


if __name__ == '__main__':
    if len(sys.argv) == 2:
        with tempfile.TemporaryDirectory() as tmp:
            result = Path(tmp) / 'report'
            run = sp.run([sys.executable, '-IB', __file__, sys.argv[1], result],
                         creationflags=sp.CREATE_NEW_CONSOLE, timeout=120)
            print(result.read_text('utf-8') if result.exists() else 'Console did not start.')
            sys.exit(run.returncode)
    report = Path(sys.argv[2])
    try:
        smoke(sys.argv[1])
        report.write_text('PASS: AppContainer, PowerShell 7, Git, workspace, console, direct network denial, SSH bridge fixture', 'utf-8')
    except Exception as exc:
        report.write_text(str(exc), 'utf-8')
        sys.exit(1)
