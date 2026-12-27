//! Local prerequisite checks. Installation is a separate, user-confirmed IPC action.
use std::env;
use std::io::Read;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(serde::Serialize)]
pub struct Component {
    pub id: &'static str,
    pub ready: bool,
}

const MACHINE: &str = "podman-machine-default";
const UNKNOWN: &str = "Неизвестный компонент Windows.";
const NEED_WINGET: &str = "Сначала установите App Installer из Microsoft Store.";
const CHECK_MACHINE: &str = "Проверьте podman-machine-default в Podman Desktop. Существующая машина не изменена.";

// Never use cmd.exe, bare executable names or the current directory to locate installers.
fn local(path: &Path) -> bool {
    path.is_absolute() && !path.as_os_str().to_string_lossy().starts_with(['/', '\\'])
}

fn windows() -> PathBuf {
    env::var_os("SystemRoot").map(PathBuf::from).filter(|p| local(p)).unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

fn find(locations: &[(&str, &str)]) -> Option<PathBuf> {
    locations
        .iter()
        .filter_map(|(var, relative)| {
            let base = PathBuf::from(env::var_os(var)?);
            local(&base).then(|| base.join(relative))
        })
        .find(|p| p.is_file())
}

// Also support non-default installations on PATH, excluding relative
// directories and aliases of the process working directory.
fn from_path(exe: &str) -> Option<PathBuf> {
    let cwd = env::current_dir().ok()?.canonicalize().ok()?;
    env::split_paths(&env::var_os("PATH")?)
        .filter(|dir| local(dir))
        .filter(|dir| dir.join(exe).is_file())
        .find(|dir| dir.canonicalize().is_ok_and(|path| path != cwd))
        .map(|dir| dir.join(exe))
}

fn winget() -> Option<PathBuf> {
    find(&[("LOCALAPPDATA", r"Microsoft\WindowsApps\winget.exe")])
}

pub fn podman() -> Option<PathBuf> {
    find(&[
        ("LOCALAPPDATA", r"Programs\Podman\podman.exe"),
        ("ProgramFiles", r"Podman\podman.exe"),
        ("ProgramFiles", r"RedHat\Podman\podman.exe"),
    ])
    .or_else(|| from_path("podman.exe"))
}

fn gpg() -> Option<PathBuf> {
    find(&[
        ("ProgramFiles", r"GnuPG\bin\gpg.exe"),
        ("ProgramFiles(x86)", r"GnuPG\bin\gpg.exe"),
        ("ProgramFiles", r"Gpg4win\bin\gpg.exe"),
        ("ProgramFiles(x86)", r"Gpg4win\bin\gpg.exe"),
    ])
    .or_else(|| from_path("gpg.exe"))
}

fn command(program: &Path, visible: bool) -> Command {
    let mut cmd = Command::new(program);
    cmd.current_dir(windows().join("System32"));
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Threading::{CREATE_NEW_CONSOLE, CREATE_NO_WINDOW};
        cmd.creation_flags(if visible { CREATE_NEW_CONSOLE } else { CREATE_NO_WINDOW });
    }
    #[cfg(not(windows))]
    let _ = visible;
    cmd
}

pub fn python_command() -> Option<Command> {
    let py = find(&[
        ("LOCALAPPDATA", r"Programs\Python\Launcher\py.exe"),
        ("SystemRoot", "py.exe"),
        ("LOCALAPPDATA", r"Microsoft\WindowsApps\py.exe"),
    ])
    .or_else(|| from_path("py.exe"))?;
    let mut cmd = command(&py, false);
    // Both the legacy launcher and the Python install manager can fetch a missing runtime.
    cmd.arg("-3")
        .env("PYTHON_MANAGER_AUTOMATIC_INSTALL", "false")
        .env_remove("PYLAUNCHER_ALLOW_INSTALL")
        .env_remove("PYLAUNCHER_ALWAYS_INSTALL")
        .env_remove("PYLAUNCHER_DRYRUN");
    Some(cmd)
}

fn podman_command(path: &Path, visible: bool) -> Command {
    let mut cmd = command(path, visible);
    for key in [
        "CONTAINER_HOST",
        "CONTAINER_CONNECTION",
        "CONTAINER_SSHKEY",
        "DOCKER_HOST",
        "PODMAN_HOST",
        "PODMAN_CONNECTIONS_CONF",
    ] {
        cmd.env_remove(key);
    }
    cmd
}

// Bounded hidden, non-interactive probes only. Do not echo command output to the UI.
fn probe(mut cmd: Command, args: &[&str]) -> Option<String> {
    let mut child = cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    let stdout = child.stdout.take()?;
    let read = std::thread::spawn(move || {
        let mut out = Vec::new();
        stdout.take(1 << 20).read_to_end(&mut out).ok()?;
        Some(out)
    });
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(s)) if s.success() => break,
            Ok(None) if start.elapsed() < Duration::from_secs(6) => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let bytes = read.join().ok()??;
    // Older wsl.exe versions use UTF-16LE even with stdout redirected.
    if bytes.contains(&0) {
        let chars = bytes.as_chunks::<2>().0.iter().copied().map(u16::from_le_bytes).collect::<Vec<_>>();
        Some(String::from_utf16_lossy(&chars))
    } else {
        String::from_utf8(bytes).ok()
    }
}

fn python_ready(version: &str) -> bool {
    version
        .trim()
        .strip_prefix("Python 3.")
        .and_then(|s| s.split('.').next())
        .and_then(|v| v.parse::<u16>().ok())
        .is_some_and(|minor| minor >= 9)
}

fn wsl2(status: &str) -> bool {
    // The label of "Default Version: 2" is localized. Never change the default.
    let default_two = status.lines().any(|s| s.rsplit_once([':', '：']).is_some_and(|(_, v)| v.trim() == "2"));
    // On an unsupported host --status may print both the default and a WSL2 warning.
    default_two && !status.lines().any(|s| s.trim().to_ascii_uppercase().starts_with("WSL2 "))
}

fn rootless(info: &str) -> bool {
    let Ok(rows) = serde_json::from_str::<Vec<serde_json::Value>>(info) else {
        return false;
    };
    rows.len() == 1 && rows[0]["Name"] == MACHINE && rows[0]["Rootful"] == false
}

pub fn status() -> Vec<Component> {
    let sys = windows().join("System32");
    let ssh = sys.join("OpenSSH");
    let python = python_command().and_then(|cmd| probe(cmd, &["-I", "-S", "--version"]));
    let wsl = probe(command(&sys.join("wsl.exe"), false), &["--status"]);
    let pod = podman().filter(|p| probe(podman_command(p, false), &["--version"]).is_some());
    let vm = pod.as_ref().and_then(|p| probe(podman_command(p, false), &["machine", "inspect", MACHINE]));
    let items = [
        ("winget", winget().is_some()),
        ("ssh", ssh.join("ssh.exe").is_file() && ssh.join("ssh-keygen.exe").is_file()),
        ("python", python.as_deref().is_some_and(python_ready)),
        ("wsl", wsl.as_deref().is_some_and(wsl2)),
        ("podman", pod.is_some()),
        ("machine", vm.as_deref().is_some_and(rootless)),
        ("gpg", gpg().is_some()),
        ("git", find(&[("ProgramFiles", r"Git\cmd\git.exe")]).is_some()),
        ("pwsh", find(&[("ProgramFiles", r"PowerShell\7\pwsh.exe")]).is_some()),
    ];
    items.into_iter().map(|(id, ready)| Component { id, ready }).collect()
}

fn package(id: &str) -> Option<&'static str> {
    match id {
        "python" => Some("Python.Python.3.12"),
        "podman" => Some("Podman.CLI"),
        "gpg" => Some("GnuPG.Gpg4win"),
        "git" => Some("Git.Git"),
        "pwsh" => Some("Microsoft.PowerShell"),
        _ => None,
    }
}

fn machine_missing(list: &str) -> bool {
    let Ok(rows) = serde_json::from_str::<Vec<serde_json::Value>>(list) else {
        return false;
    };
    rows.iter().all(|m| m["Name"].as_str().is_some_and(|s| !s.is_empty() && !s.eq_ignore_ascii_case(MACHINE)))
}

fn install_package(path: &Path, name: &'static str) -> Command {
    let mut cmd = command(path, true);
    cmd.args(["install", "--id", name, "--exact", "--source", "winget", "--interactive"]);
    cmd
}

fn init_machine(path: &Path, list: Option<&str>) -> Result<Command, String> {
    if !list.is_some_and(machine_missing) {
        return Err(CHECK_MACHINE.into());
    }
    let mut cmd = podman_command(path, true);
    cmd.args(["machine", "init", "--rootful=false", MACHINE]);
    Ok(cmd)
}

fn install_command(id: &str) -> Result<Command, String> {
    if let Some(name) = package(id) {
        return Ok(install_package(&winget().ok_or(NEED_WINGET)?, name));
    }
    if id == "machine" {
        let cli = podman().ok_or("Сначала установите Podman.")?;
        let list = probe(podman_command(&cli, false), &["machine", "list", "--format", "json"]);
        return init_machine(&cli, list.as_deref());
    }

    // Static scripts only. UAC applies to the system utilities, never to the browser.
    let script = match id {
        "winget" => r#"Start-Process -ErrorAction Stop 'ms-windows-store://pdp/?ProductId=9NBLGGH4NNS1'"#,
        "ssh" => {
            r#"$p=Start-Process -ErrorAction Stop -FilePath ([Environment]::SystemDirectory+'\dism.exe') -ArgumentList '/Online /Add-Capability /CapabilityName:OpenSSH.Client~~~~0.0.1.0 /NoRestart' -Verb RunAs -WindowStyle Normal -Wait -PassThru; exit $p.ExitCode"#
        }
        "wsl" => {
            r#"$p=Start-Process -ErrorAction Stop -FilePath ([Environment]::SystemDirectory+'\wsl.exe') -ArgumentList '--install --no-distribution' -Verb RunAs -WindowStyle Normal -Wait -PassThru; exit $p.ExitCode"#
        }
        _ => return Err(UNKNOWN.into()),
    };
    let mut cmd = command(&windows().join(r"System32\WindowsPowerShell\v1.0\powershell.exe"), false);
    cmd.args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script]);
    Ok(cmd)
}

pub fn install(id: &str) -> Result<(), String> {
    let result = install_command(id)?.status().map_err(|_| "Не удалось открыть установщик Windows.")?;
    match result.code() {
        Some(0) => Ok(()),
        Some(3010) => Err("Для продолжения перезагрузите Windows и повторите проверку.".into()),
        _ => Err("Установка отменена или завершилась с ошибкой. Проверьте компоненты Windows.".into()),
    }
}

/// WebView2 is required even for the setup panel. Fall back to a native prompt
/// only if the launcher cannot create its web view.
#[cfg(windows)]
pub fn offer_webview() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{IDYES, MB_ICONWARNING, MB_YESNO, MB_DEFBUTTON2, MessageBoxW};
    let manager = winget();
    let action = if manager.is_some() {
        "Установить Microsoft Edge WebView2 Runtime напрямую через WinGet?"
    } else {
        "Открыть в системном браузере страницу Microsoft для загрузки WebView2 Runtime?"
    };
    let message = format!("Не удалось открыть окно minibrowser. Для него нужен WebView2.\n\n{action}");
    let text: Vec<_> = message.encode_utf16().chain([0]).collect();
    let title: Vec<_> = "minibrowser".encode_utf16().chain([0]).collect();
    // SAFETY: Both buffers are terminated UTF-16 strings valid until the dialog closes.
    let answer = unsafe {
        MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2)
    };
    if answer != IDYES {
        return;
    }
    if let Some(path) = manager {
        let _ = install_package(&path, "Microsoft.EdgeWebView2Runtime").status();
    } else {
        let _ = command(&windows().join(r"System32\WindowsPowerShell\v1.0\powershell.exe"), false)
            .args(["-NoProfile", "-NonInteractive", "-Command",
                   "Start-Process 'https://developer.microsoft.com/microsoft-edge/webview2/'"])
            .status();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_installer_ids_and_elevation() {
        assert_eq!(package("python"), Some("Python.Python.3.12"));
        assert_eq!(package("podman"), Some("Podman.CLI"));
        assert_eq!(package("gpg"), Some("GnuPG.Gpg4win"));
        assert_eq!(package("git"), Some("Git.Git"));
        assert_eq!(package("pwsh"), Some("Microsoft.PowerShell"));
        for bad in ["", "Python", "podman --force", "ssh;whoami", "machine\n", "../winget"] {
            assert_eq!(install_command(bad).unwrap_err(), UNKNOWN);
        }
        for (id, text) in [
            ("ssh", "OpenSSH.Client~~~~0.0.1.0 /NoRestart"),
            ("wsl", "--install --no-distribution"),
            ("winget", "9NBLGGH4NNS1"),
        ] {
            let cmd = install_command(id).unwrap();
            let script = cmd.get_args().last().unwrap().to_string_lossy();
            assert!(script.contains(text));
            assert_eq!(script.contains("-Verb RunAs"), id != "winget");
        }
    }

    #[test]
    fn non_elevated_commands_are_fixed_and_machine_requires_confirmed_absence() {
        let path = Path::new(r"C:\Program Files\Podman\podman.exe");
        let packages = install_package(Path::new(r"C:\WindowsApps\winget.exe"), package("podman").unwrap());
        assert!(packages.get_args().eq([
            "install",
            "--id",
            "Podman.CLI",
            "--exact",
            "--source",
            "winget",
            "--interactive"
        ]));
        let vm = init_machine(path, Some("[]")).unwrap();
        assert!(vm.get_args().eq(["machine", "init", "--rootful=false", MACHINE]));
        for invalid in [None, Some("bad data"), Some(r#"[{"Name":"podman-machine-default","Rootful":true}]"#)] {
            assert!(init_machine(path, invalid).is_err());
        }
    }

    #[test]
    fn local_status_parsing() {
        assert!(python_ready("Python 3.12.7\r\n"));
        assert!(!python_ready("Python 3.8.10"));
        assert!(wsl2("Версия по умолчанию: 2\r\n"));
        assert!(!wsl2("Default Version: 1"));
        assert!(!wsl2("Default Version: 2\r\nWSL2 is not supported with your current machine configuration."));
        assert!(!local(Path::new(r".\py.exe")));
        assert!(!local(Path::new(r"\\remote\share\py.exe")));
        assert!(rootless(r#"[{"Name":"podman-machine-default","Rootful":false}]"#));
        assert!(!rootless(r#"[{"Name":"podman-machine-default","Rootful":true}]"#));
        assert!(machine_missing("[]"));
        assert!(!machine_missing(r#"[{"Name":"podman-machine-default"}]"#));
        assert!(!machine_missing(r#"[{}]"#));
        assert!(!machine_missing("null"));
    }
}
