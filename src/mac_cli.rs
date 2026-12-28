//! Claude Code lives only in the Linux guest. The host owns the SSH lease,
//! validates the pinned image, and forwards terminal file descriptors.
use crate::apps::{self, Context, Result};
use crate::guest::{Client, Guest, Mount, is_id};
use crate::profile::{self, Profile};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

const TERMINAL: &str = "Claude Code — Терминал";
const BASE: &str = "localhost/minibrowser-cli-base:1";
const IMAGE: &str = "localhost/minibrowser-cli:1";
const RECIPE: &str = include_str!("../cli/Containerfile.base");
const INPUTS: &[(&str, &str)] = &[
    ("Containerfile", include_str!("../cli/Containerfile")),
    ("guest.py", include_str!("../cli/guest.py")),
    ("check.py", include_str!("../desktop/guest/check.py")),
    ("bridge.py", include_str!("../desktop/guest/bridge.py")),
];
const GUEST: [&str; 3] = ["/usr/bin/python3", "-IB", "/opt/guest.py"];
const BAD_PIN: &str = "Не удалось проверить локальный образ Claude Code.";
const FAILED: &str = "Не удалось запустить Claude Code в изолированном контейнере.";
const MISSING: &str = "Установите Claude Code в minibrowser или используйте --update.";
const USAGE: &str = "minibrowser --cli ИМЯ [--project КАТАЛОГ | --project-ro КАТАЛОГ] [--] [аргументы Claude Code]\nminibrowser --cli ИМЯ --network-test | --check-update | --update | --install ВЕРСИЯ";

fn directory() -> PathBuf {
    profile::base_dir().join("cli")
}

fn recipe_id() -> String {
    let mut hash = Sha256::new();
    for (name, content) in std::iter::once(&("Containerfile.base", RECIPE)).chain(INPUTS) {
        hash.update(name.as_bytes());
        hash.update([0]);
        hash.update(content.replace("\r\n", "\n").as_bytes());
        hash.update([0]);
    }
    let id = format!("{:x}", hash.finalize());
    // The historical fingerprint included host-side deps.py. Only allow this
    // exception for this protocol-compatible guest with the host half removed.
    if id == "ff36d5667c3679a92f477ed62ecbe7ac88c794ca36c73cd7c0ebdf600bc7b931" {
        "b501337272834806b2503ace623b66b00e4cbf5974e5a5519606ab1c495196c2".into()
    } else {
        id
    }
}

fn image_id(ctx: &Context) -> Result<Option<String>> {
    let file = directory().join("image-id");
    let input = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&file)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(BAD_PIN.into()),
    };
    let meta = input.metadata().map_err(|_| BAD_PIN)?;
    // SAFETY: geteuid takes no arguments.
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.mode() & 0o077 != 0
        || meta.uid() != unsafe { libc::geteuid() }
    {
        return Err(BAD_PIN.into());
    }
    let mut text = String::new();
    input.take(256).read_to_string(&mut text).map_err(|_| BAD_PIN)?;
    let mut lines = text.lines();
    let id = lines.next().unwrap_or("");
    if lines.next() != Some(recipe_id().as_str()) || lines.next().is_some() {
        return Ok(None);
    }
    if !is_id(id) {
        return Err(BAD_PIN.into());
    }
    if exists(ctx, "image", id)? {
        Ok(Some(id.to_owned()))
    } else {
        Ok(None)
    }
}

fn exists(ctx: &Context, kind: &str, name: &str) -> Result<bool> {
    let result = ctx
        .podman()?
        .args([kind, "exists", name])
        .output()
        .map_err(|_| BAD_PIN)?;
    match result.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err(BAD_PIN.into()),
    }
}

fn prepare(ctx: &Context, allow: impl FnOnce() -> bool) -> Result<String> {
    if let Some(id) = image_id(ctx)? {
        return Ok(id);
    }
    if !allow() {
        return Err(MISSING.into());
    }
    let dir = directory();
    apps::private(&dir)?;
    let _lock = apps::lock(&dir.join("install.lock"))?;
    if let Some(id) = image_id(ctx)? {
        return Ok(id);
    }
    crate::mac_build::ensure(ctx, BASE, RECIPE)?;
    let temp = tempfile::tempdir().map_err(|_| BAD_PIN)?;
    for (name, text) in INPUTS {
        let path = temp.path().join(name);
        fs::write(&path, text.replace("\r\n", "\n")).map_err(|_| BAD_PIN)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o644)).map_err(|_| BAD_PIN)?;
    }
    ctx.status("Собираю окружение Claude Code…");
    ctx.build(temp.path(), IMAGE)?;
    let output = ctx
        .podman()?
        .args(["image", "inspect", "--format", "{{.Id}}", IMAGE])
        .output()
        .map_err(|_| BAD_PIN)?;
    let digest = String::from_utf8_lossy(&output.stdout);
    let id = digest.trim().trim_start_matches("sha256:");
    if !output.status.success() || !is_id(id) {
        return Err(BAD_PIN.into());
    }
    crate::vault::write_private(
        &dir.join("image-id"),
        format!("{id}\n{}\n", recipe_id()).as_bytes(),
    )?;
    Ok(id.to_owned())
}

/// The status panel need not acquire SSH or run the vendor binary. Only check
/// the presence of the pinned distribution using the read-only guest script.
pub fn installed(ctx: &Context) -> Result<bool> {
    let Some(id) = image_id(ctx)? else {
        return Ok(false);
    };
    let dist = format!("mb-cli-{}-dist", ctx.uid()?);
    if !exists(ctx, "volume", &dist)? {
        return Ok(false);
    }
    let result = ctx
        .podman()?
        .args([
            "run",
            "--rm",
            "--pull=never",
            "--network=none",
            "--http-proxy=false",
            "--read-only",
            "--cap-drop=all",
            "--security-opt=no-new-privileges",
            "--userns=keep-id:uid=1000,gid=1000",
            "--user=1000:1000",
        ])
        .arg(format!("--volume={dist}:/opt/cli:ro"))
        .args([
            "--entrypoint=/usr/bin/python3",
            &id,
            "-IB",
            "-c",
            "import sys; sys.path.insert(0,'/opt'); import guest; sys.exit(not guest.installed())",
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(|_| BAD_PIN)?;
    match result.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err(BAD_PIN.into()),
    }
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
    project: Option<(String, bool)>,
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
    let bad = "Выберите отдельную рабочую папку без запятых и кавычек.";
    let folder = path.canonicalize().map_err(|_| bad)?;
    let home = dirs::home_dir().ok_or(bad)?.canonicalize().map_err(|_| bad)?;
    let text = folder.to_str().ok_or(bad)?;
    if !folder.is_dir() || home.starts_with(&folder) || text.contains([',', '"', '\n', '\r']) {
        return Err(bad.into());
    }
    Ok(text.into())
}

fn options(args: &[String]) -> Result<Options> {
    let (name, mut rest) = args.split_first().ok_or(USAGE)?;
    profile::validate_name(name)?;
    let mut store = None;
    let mut project = None;
    while matches!(
        rest.first().map(String::as_str),
        Some("--store-id" | "--project" | "--project-ro")
    ) {
        let [flag, value, tail @ ..] = rest else {
            return Err(USAGE.into());
        };
        match flag.as_str() {
            "--store-id" if store.is_none() && uuid::Uuid::parse_str(value).is_ok() => {
                store = Some(value.clone())
            }
            "--project" | "--project-ro" if !value.is_empty() && project.is_none() => {
                project = Some((project_path(Path::new(value))?, flag == "--project"))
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
    if project.is_some() && !matches!(action, Action::Run(_)) {
        return Err(USAGE.into());
    }
    Ok(Options {
        name: name.clone(),
        store,
        project,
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

fn start(ctx: Arc<Context>, image: &str, mode: &Action, project: Option<&(String, bool)>) -> Result<Guest> {
    let name = format!("mb-cli-{}", ctx.uid()?);
    let mut mounts = Vec::new();
    if !matches!(mode, Action::Test) {
        mounts.push(Mount::volume(
            format!("{name}-dist"),
            "/opt/cli",
            matches!(mode, Action::Install(_) | Action::Update),
        ));
    }
    if matches!(mode, Action::Run(_)) {
        mounts.push(Mount::volume(format!("{name}-home"), "/home/claude", true));
        if let Some((path, write)) = project {
            mounts.push(Mount::bind(path.clone(), "/project", *write));
        }
    }
    let name = if matches!(mode, Action::Test) {
        format!("{name}-check")
    } else {
        name
    };
    Guest::start(ctx, image, &name, Client::Cli, &mounts, &[])
}

fn metadata(guest: &Guest, what: &str) -> Result<Option<String>> {
    guest.ctx.check()?;
    let value = guest.output(&[GUEST[0], GUEST[1], GUEST[2], what])?;
    if what == "current" && value == "-" {
        return Ok(None);
    }
    version(&value).ok_or("Некорректный номер версии Claude Code.")?;
    Ok(Some(value))
}

fn wait(guest: &mut Guest, child: &mut Child) -> Result<i32> {
    loop {
        if !guest.alive() || guest.ctx.check().is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Сеанс Claude Code остановлен из-за потери SSH или локального канала.".into());
        }
        if let Some(status) = child.try_wait().map_err(|_| FAILED)? {
            return Ok(status.code().unwrap_or(1));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn progress(line: &str) -> Option<(u64, Option<u64>)> {
    let mut fields = line.strip_prefix("MB-CLI ")?.split(' ');
    let n = fields.next()?.parse::<u64>().ok()?;
    let total = fields.next()?.parse::<u64>().ok()?;
    if fields.next().is_some() || n > 1 << 30 || total > 1 << 30 || (total > 0 && total < n) {
        return None;
    }
    Some((n, (total > 0).then_some(total)))
}

fn install_version(guest: &mut Guest, release: &str) -> Result<()> {
    version(release).ok_or(USAGE)?;
    guest.ctx.check()?;
    guest
        .ctx
        .status("Проверка подписи и установка Claude Code через SSH…");
    let mut child = guest
        .exec(false)?
        .args(GUEST)
        .args(["install", release, "--progress"])
        .stdout(Stdio::piped())
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| FAILED)?;
    let pipe = child.stdout.take().ok_or(FAILED)?;
    let ctx = guest.ctx.clone();
    let label = format!("Claude Code {release}");
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(pipe).lines().map_while(std::result::Result::ok) {
            if let Some((n, size)) = progress(&line) {
                ctx.progress(&label, n, size);
            }
        }
    });
    let code = wait(guest, &mut child);
    let _ = reader.join();
    if code? != 0 || metadata(guest, "current")?.as_deref() != Some(release) {
        return Err("Проверка выпуска или установка Claude Code не завершена.".into());
    }
    guest.ctx.status("Claude Code установлен и проверен.");
    Ok(())
}

// Use a temporary guest home, never a user's session, when checking, downloading
// or testing a candidate. The guest switches pins only after signature, hash,
// HTTPS preflight and a successful invocation of the candidate's --version.
fn update(ctx: Arc<Context>, image: &str, mode: &Action) -> Result<()> {
    let auto = matches!(mode, Action::Run(_));
    let mut guest = start(
        ctx.clone(),
        image,
        if auto { &Action::Update } else { mode },
        None,
    )?;
    if let Action::Install(v) = mode {
        return install_version(&mut guest, v);
    }
    let current = metadata(&guest, "current")?;
    ctx.status("Проверяю доступный выпуск Claude Code через SSH…");
    let latest = match metadata(&guest, "latest") {
        Ok(Some(v)) => v,
        _ if auto && current.is_some() => {
            ctx.status("Не удалось проверить обновление. Открываю установленную версию.");
            return ctx.check();
        }
        _ => return Err("Не удалось получить подписанный манифест Claude Code через SSH.".into()),
    };
    if matches!(mode, Action::Check) {
        println!(
            "Claude Code · установлено {}, доступно {latest}",
            current.as_deref().unwrap_or("—")
        );
        return Ok(());
    }
    if current.as_deref().and_then(version) >= version(&latest) {
        ctx.status("Установлена актуальная версия Claude Code.");
        return Ok(());
    }
    if auto {
        let action = if current.is_some() {
            format!("Обновить Claude Code до {latest}")
        } else {
            format!("Установить Claude Code {latest}")
        };
        if !confirm(&format!("{action} через SSH «{}»?", ctx.profile.name)) {
            return if current.is_some() {
                Ok(())
            } else {
                Err("Установка отменена.".into())
            };
        }
    }
    match install_version(&mut guest, &latest) {
        Err(_) if auto && current.is_some() => {
            ctx.status("Обновление не завершено. Повторно проверю установленную версию.");
            ctx.check()
        }
        result => result,
    }
}

pub fn install(ctx: Arc<Context>) -> Result<()> {
    ctx.check()?;
    let image = prepare(&ctx, || true)?;
    update(ctx, &image, &Action::Update)
}

fn execute(ctx: Arc<Context>, image: &str, opts: &Options, args: &[String]) -> Result<i32> {
    let mut guest = start(ctx.clone(), image, &opts.action, opts.project.as_ref())?;
    metadata(&guest, "current")?.ok_or(MISSING)?;
    let mut cmd = ctx.podman()?;
    cmd.arg("exec");
    if io::stdin().is_terminal() {
        if io::stdout().is_terminal() && !args.iter().any(|s| matches!(s.as_str(), "-p" | "--print")) {
            cmd.arg("-it");
        } else {
            cmd.stdin(Stdio::null());
        }
    } else {
        cmd.arg("-i");
    }
    if opts.project.is_some() {
        cmd.arg("--workdir=/project");
    }
    if opts.store.is_some() && interactive() {
        // Keep the native launcher title even after the first prompt.
        cmd.arg("--env=CLAUDE_CODE_DISABLE_TERMINAL_TITLE=1");
    }
    cmd.arg(&guest.cid).args(GUEST).arg("run").args(args);
    ctx.check()?;
    let mut child = cmd.spawn().map_err(|_| FAILED)?;
    wait(&mut guest, &mut child)
}

pub fn main(args: &[String]) -> Result<i32> {
    let opts = options(args)?;
    let profile = Profile::load(&opts.name)?;
    if opts.store.as_ref().is_some_and(|id| id != &profile.store_id) {
        return Err("SSH-профиль изменился. Откройте его в minibrowser заново.".into());
    }
    let ctx = Arc::new(Context::new(profile, true, apps::terminal_reporter())?);
    let image = prepare(&ctx, || {
        matches!(opts.action, Action::Update | Action::Install(_))
            || (!matches!(opts.action, Action::Check)
                && confirm(&format!(
                    "Скачать окружение Claude Code через SSH «{}»?",
                    opts.name
                )))
    })?;
    match &opts.action {
        Action::Test => start(ctx, &image, &Action::Test, None)?.network_test()?,
        Action::Run(args) => {
            if interactive() {
                update(ctx.clone(), &image, &opts.action)?;
            }
            return execute(ctx, &image, &opts, args);
        }
        mode => update(ctx, &image, mode)?,
    }
    Ok(0)
}

fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn script(exe: &str, p: &Profile, project: Option<&str>, home: Option<&str>) -> String {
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
    let folder = project.map(project_path).transpose()?;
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
    fn numeric_progress_only() {
        assert_eq!(progress("MB-CLI 103 200"), Some((103, Some(200))));
        assert_eq!(progress("MB-CLI 103 0"), Some((103, None)));
        for bad in [
            "untrusted text",
            "MB-CLI -1 0",
            "MB-CLI 10 3",
            "MB-CLI 1 2 3",
            "MB-CLI 2 9999999999",
        ] {
            assert_eq!(progress(bad), None);
        }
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
        assert_eq!(
            recipe_id(),
            "b501337272834806b2503ace623b66b00e4cbf5974e5a5519606ab1c495196c2"
        );
    }
}
