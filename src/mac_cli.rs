//! Native Claude Code. Profile settings and version pins stay independent
//! from other Claude installations. Desktop alone uses Podman.
mod install;
pub(crate) mod proxy;
pub(crate) mod wrappers;

use crate::apps::{self, Context, Result};
use crate::profile::{self, Profile};
use proxy::Proxy;
use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

const TERMINAL: &str = "Claude Code — Терминал";
const USAGE: &str = "minibrowser --cli ИМЯ [--project ПАПКА] [--local-port ПОРТ] [--] [аргументы Claude Code]\nminibrowser --cli ИМЯ --network-test | --check-update | --update | --install ВЕРСИЯ";
const MISSING: &str =
    "Claude Code для macOS не найден. Нажмите «Установить…» в minibrowser или запустите команду с --update.";

fn directory() -> PathBuf {
    profile::base_dir().join("native-cli")
}
fn profile_dir(p: &Profile) -> Result<PathBuf> {
    Ok(directory().join(uuid::Uuid::from_bytes(p.store_identifier()?).simple().to_string()))
}
pub fn installed(p: &Profile) -> bool {
    install::current(p).is_ok_and(|state| state.is_some())
}

#[derive(Debug, PartialEq)]
enum Action {
    Run(Vec<String>),
    Test,
    Check,
    Update,
    Install(String),
}

struct Options {
    name: String,
    store: Option<String>,
    project: Option<String>,
    local_ports: Vec<u16>,
    action: Action,
}

fn version(v: &str) -> Option<[u32; 3]> {
    let mut parts = v.split('.');
    let mut numbers = [0; 3];
    for part in &mut numbers {
        let value = parts.next()?;
        if value.len() > 5 || !value.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *part = value.parse().ok()?;
    }
    parts.next().is_none().then_some(numbers)
}

fn project_path(path: &Path) -> Result<String> {
    let bad = "Выберите отдельную рабочую папку.";
    let folder = path.canonicalize().map_err(|_| bad)?;
    let home = dirs::home_dir().ok_or(bad)?.canonicalize().map_err(|_| bad)?;
    let text = folder.to_str().ok_or(bad)?;
    if !folder.is_dir() || home.starts_with(&folder) || text.contains(['\n', '\r']) {
        return Err(bad.into());
    }
    Ok(text.into())
}

fn options(args: &[String]) -> Result<Options> {
    let (name, mut rest) = args.split_first().ok_or(USAGE)?;
    profile::validate_name(name)?;
    let mut store = None;
    let mut project = None;
    let mut local_ports = Vec::new();
    while matches!(
        rest.first().map(String::as_str),
        Some("--store-id" | "--project" | "--project-ro" | "--local-port")
    ) {
        let [flag, value, tail @ ..] = rest else {
            return Err(USAGE.into());
        };
        match flag.as_str() {
            "--store-id" if store.is_none() && uuid::Uuid::parse_str(value).is_ok() => {
                store = Some(value.clone())
            }
            "--project-ro" => {
                return Err(
                    "У нативного CLI нет режима монтирования только для чтения. Запуск отменён.".into(),
                );
            }
            "--project" if !value.is_empty() && project.is_none() => {
                project = Some(project_path(Path::new(value))?)
            }
            "--local-port" if local_ports.len() < 32 => {
                let port = value
                    .parse::<u16>()
                    .ok()
                    .filter(|&p| p != 0)
                    .ok_or("Укажите TCP-порт localhost от 1 до 65535.")?;
                if !local_ports.contains(&port) {
                    local_ports.push(port);
                }
            }
            _ => return Err(USAGE.into()),
        }
        rest = tail;
    }
    let action = match rest.first().map(String::as_str) {
        Some("--network-test") if rest.len() == 1 => Action::Test,
        Some("--update") if rest.len() == 1 => Action::Update,
        Some("--check-update") if rest.len() == 1 => Action::Check,
        Some("--install") if rest.len() == 2 && version(&rest[1]).is_some() => {
            Action::Install(rest[1].clone())
        }
        Some("--network-test" | "--update" | "--check-update" | "--install") => return Err(USAGE.into()),
        Some("--") => Action::Run(rest[1..].to_vec()),
        _ => Action::Run(rest.to_vec()),
    };
    if (project.is_some() || !local_ports.is_empty()) && !matches!(action, Action::Run(_)) {
        return Err(USAGE.into());
    }
    Ok(Options {
        name: name.clone(),
        store,
        project,
        local_ports,
        action,
    })
}

fn interactive() -> bool {
    io::stdin().is_terminal() && io::stdout().is_terminal() && io::stderr().is_terminal()
}

fn confirm(text: &str) -> bool {
    if !interactive() {
        return false;
    }
    eprint!("{text} [да/Нет] ");
    let _ = io::stderr().flush();
    let mut answer = String::new();
    io::stdin().read_line(&mut answer).is_ok()
        && matches!(answer.trim().to_lowercase().as_str(), "да" | "д" | "yes" | "y")
}

pub fn install(ctx: &Context) -> Result<String> {
    install::change(ctx, None, false)
}

fn execute(
    ctx: Arc<Context>,
    binary: &Path,
    project: Option<&str>,
    args: &[String],
    local_ports: &[u16],
) -> Result<i32> {
    let base = profile_dir(&ctx.profile)?;
    let config = base.join("config");
    apps::private(&base)?;
    apps::private(&config)?;
    let relay = Proxy::start(ctx.clone())?;
    relay.preflight(&ctx, &config)?;
    let login = matches!(args,[a,b,..] if a=="auth" && b=="login");
    let mut cmd = relay.sandbox(&config, &ctx.zone()?, login, local_ports)?;
    cmd.arg(binary).args(args);
    if let Some(path) = project {
        cmd.current_dir(path).env("PWD", path);
    }
    let mut child = cmd
        .spawn()
        .map_err(|_| "Не удалось запустить нативный Claude Code в песочнице macOS.")?;
    let mut offline = None;
    loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|_| "Не удалось проверить процесс Claude Code.")?
        {
            return Ok(status
                .code()
                .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)));
        }
        if ctx.port().is_err() {
            if offline.is_none() {
                eprintln!("Нет SSH. Внешние соединения заблокированы, жду восстановления…");
            }
            let lost = offline.get_or_insert_with(Instant::now);
            if lost.elapsed() > Duration::from_secs(120) || !crate::desktop_tunnel::unchanged(&ctx.profile) {
                let _ = child.kill();
                let _ = child.wait();
                return Err("Подключение SSH недоступно или профиль изменён. Claude Code остановлен.".into());
            }
        } else if offline.take().is_some() {
            eprintln!("SSH восстановлен.");
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

pub fn main(args: &[String]) -> Result<i32> {
    let opts = options(args)?;
    let profile = Profile::load(&opts.name)?;
    if opts.store.as_ref().is_some_and(|id| id != &profile.store_id) {
        return Err("SSH-профиль заменён. Создайте команду заново для нужного профиля.".into());
    }
    let ctx = Arc::new(Context::native(profile, apps::terminal_reporter())?);
    match &opts.action {
        Action::Test => {
            let dir = tempfile::tempdir().map_err(|_| "Не удалось создать тестовый каталог.")?;
            Proxy::start(ctx.clone())?.test(&ctx, dir.path())?;
        }
        Action::Run(argv) => {
            let existing = install::current(&ctx.profile)?;
            let (_, file) = if let Some(pair) = existing {
                pair
            } else {
                if !confirm(
                    "Установить нативный Claude Code через SSH? При необходимости будут установлены Homebrew и GnuPG.",
                ) {
                    return Err(MISSING.into());
                }
                install(&ctx)?;
                install::current(&ctx.profile)?.ok_or(MISSING)?
            };
            return execute(ctx, &file, opts.project.as_deref(), argv, &opts.local_ports);
        }
        mode => {
            let release = if let Action::Install(v) = mode {
                Some(v.as_str())
            } else {
                None
            };
            println!(
                "{}",
                install::change(&ctx, release, matches!(mode, Action::Check))?
            );
        }
    }
    Ok(0)
}

fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn prefix(exe: &str, p: &Profile, home: Option<&str>) -> String {
    let mut command = "/usr/bin/env -u MINIBROWSER_HOME".to_owned();
    if let Some(home) = home {
        command += &format!(" {}", quote(&format!("MINIBROWSER_HOME={home}")));
    }
    command += &format!(
        " {} --cli {} --store-id {}",
        quote(exe),
        quote(&p.name),
        quote(&p.store_id)
    );
    command
}

fn script(exe: &str, p: &Profile, project: Option<&str>, home: Option<&str>) -> String {
    let mut command = prefix(exe, p, home);
    if let Some(folder) = project {
        command += &format!(" --project {}", quote(folder));
    }
    format!(
        r#"#!/bin/sh
/bin/unlink "$0"
cd / || exit 1
/bin/rmdir "${{0%/*}}"
printf '\033]0;%s\007' '{TERMINAL}'
exec {command}
"#
    )
}

fn command_file(command: &str) -> io::Result<(tempfile::TempDir, PathBuf)> {
    // Keep the recognizable name even when multiple windows start together.
    let dir = tempfile::Builder::new()
        .prefix("mb-cli-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let path = dir.path().join(format!("{TERMINAL}.command"));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o700)
        .open(&path)?;
    file.write_all(command.as_bytes())?;
    Ok((dir, path))
}

pub fn terminal(p: &Profile, project: Option<&Path>) -> Result<()> {
    const ERROR: &str = "Не удалось открыть Terminal для Claude Code.";
    if !crate::desktop_tunnel::unchanged(p) {
        return Err("Профиль SSH изменён.".into());
    }
    let executable = std::env::current_exe().map_err(|_| ERROR)?;
    let work;
    let path = if let Some(project) = project {
        project
    } else {
        work = profile_dir(p)?.join("work");
        apps::private(&work)?;
        &work
    };
    let folder = Some(project_path(path)?);
    let home = std::env::var_os("MINIBROWSER_HOME")
        .map(|_| {
            profile::base_dir()
                .canonicalize()
                .map_err(|_| ERROR)?
                .into_os_string()
                .into_string()
                .map_err(|_| ERROR)
        })
        .transpose()?;
    let command = script(
        executable.to_str().ok_or(ERROR)?,
        p,
        folder.as_deref(),
        home.as_deref(),
    );
    let (dir, path) = command_file(&command).map_err(|_| ERROR)?;
    if Command::new("/usr/bin/open")
        .args(["-a", "/System/Applications/Utilities/Terminal.app"])
        .arg(&path)
        .output()
        .is_ok_and(|r| r.status.success())
    {
        // Terminal reads the command asynchronously. It removes both paths itself.
        let _ = dir.keep();
        Ok(())
    } else {
        Err(ERROR.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    fn parse(args: &[&str]) -> Result<Options> {
        options(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn arguments_stop_at_separator_and_bind_storage() {
        let id = "1234567890abcdef1234567890abcdef";
        let opts = parse(&["Demo", "--store-id", id, "--", "--update", "a b"]).unwrap();
        assert_eq!(opts.store.as_deref(), Some(id));
        assert_eq!(opts.action, Action::Run(vec!["--update".into(), "a b".into()]));
        assert_eq!(parse(&["Demo", "--network-test"]).unwrap().action, Action::Test);
        assert_eq!(parse(&["Demo", "--check-update"]).unwrap().action, Action::Check);
        assert_eq!(parse(&["Demo", "--update"]).unwrap().action, Action::Update);
        assert_eq!(
            parse(&["Demo", "--install", "2.1.354"]).unwrap().action,
            Action::Install("2.1.354".into())
        );
        assert!(parse(&["demo", "--install", "../../bin"]).is_err());
        assert!(parse(&["demo", "--store-id", "invalid"]).is_err());
        assert!(parse(&["demo", "--project", "/"]).is_err());
        assert!(parse(&["demo", "--update", "bad"]).is_err());
        assert!(version("2.10.0") > version("2.9.999"));
    }

    #[test]
    fn local_access_is_explicit_and_limited_to_individual_tcp_ports() {
        assert!(parse(&["Demo"]).unwrap().local_ports.is_empty());
        let opts = parse(&[
            "Demo",
            "--local-port",
            "3000",
            "--local-port",
            "5432",
            "--",
            "--local-port",
            "6000",
        ])
        .unwrap();
        assert_eq!(opts.local_ports, [3000, 5432]);
        assert_eq!(
            opts.action,
            Action::Run(vec!["--local-port".into(), "6000".into()])
        );
        for port in ["0", "65536", "-1", "*", "80,443", "a"] {
            assert!(parse(&["Demo", "--local-port", port]).is_err());
        }
        assert!(parse(&["Demo", "--local-port", "3000", "--update"]).is_err());
    }

    #[test]
    fn terminal_title_and_self_removal() {
        let p = Profile {
            name: "Demo".into(),
            store_id: "0123456789abcdef0123456789abcdef".into(),
            proxy: Default::default(),
            identity: None,
            user_agent: None,
        };
        // The fixture substitutes a no-op for the browser. No Terminal or SSH.
        let command = script("/usr/bin/true", &p, Some("/a b'; echo unexpected; #"), None);
        let (dir, path) = command_file(&command).unwrap();
        assert_eq!(path.file_name().unwrap(), "Claude Code — Терминал.command");
        assert_eq!(dir.path().metadata().unwrap().mode() & 0o777, 0o700);
        assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o700);
        let result = Command::new("/bin/sh").arg(&path).output().unwrap();
        assert!(result.status.success());
        assert_eq!(result.stdout, format!("\x1b]0;{TERMINAL}\x07").as_bytes());
        assert!(!path.exists() && !dir.path().exists());
    }

    #[test]
    fn terminal_arguments_stay_single_quoted() {
        assert_eq!(quote("/folder/a'b; $(ignored)"), r"'/folder/a'\''b; $(ignored)'");
        assert!(parse(&["Demo", "--project-ro", "."]).is_err());
    }
}
