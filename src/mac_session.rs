//! Lifecycle of the graphical client. The native window owns stdin. EOF closes
//! the guest, including while the SSH link is recovering.
use crate::{
    apps::{self, Context, Result},
    desktop_tunnel,
    guest::{Guest, Mount},
    mac_companion::Companion,
    mac_desktop,
    mac_tools::Tools,
    mac_viewer::Viewer,
    profile::Profile,
};
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::thread;
use std::time::{Duration, Instant};

const PROTECTED: &[&str] = &[
    "Applications",
    "Library",
    ".ssh",
    ".config",
    ".local",
    ".codex",
    ".claude",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".netrc",
    ".git-credentials",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".bash_profile",
    ".bashrc",
    ".profile",
];
const STOP: &str = "Сеанс закрыт.";
const INVALID: &str = "Неверные параметры запуска Desktop.";
const DENIED: &str = "Проверьте права на локальные настройки Desktop.";
pub fn say(line: &str) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

fn private_data(path: &Path, limit: u64) -> Result<Option<Vec<u8>>> {
    let m = match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(DENIED.into()),
        Ok(m) => m,
    };
    if !m.is_file()
        || m.nlink() != 1
        || m.mode() & 0o077 != 0
        || m.uid() != unsafe { libc::geteuid() }
        || m.len() > limit
    {
        return Err(DENIED.into());
    }
    fs::read(path).map(Some).map_err(|_| DENIED.into())
}

fn mode_path(p: &Profile) -> Result<PathBuf> {
    let tag = uuid::Uuid::from_bytes(p.store_identifier()?).simple();
    Ok(apps::desktop_dir()?.join(format!("home-{tag}.mode")))
}
fn file_mode(mode: &str) -> Result<&str> {
    match mode {
        "off" | "ro" | "rw" => Ok(mode),
        _ => Err("Неверный режим доступа к файлам.".into()),
    }
}
fn save_mode(p: &Profile, mode: &str) -> Result<()> {
    crate::vault::write_private(&mode_path(p)?, file_mode(mode)?.as_bytes())
}
fn mode_for(p: &Profile) -> Result<String> {
    let data = private_data(&mode_path(p)?, 8)?.unwrap_or_else(|| b"off".to_vec());
    Ok(file_mode(String::from_utf8_lossy(&data).trim())?.to_owned())
}

fn storage(ctx: &Context) -> Result<(String, PathBuf)> {
    let dir = apps::desktop_dir()?;
    let tag = ctx.uid()?;
    if let Some(data) = private_data(&dir.join("pair.json"), 8192)? {
        let p: Value = serde_json::from_slice(&data).map_err(|_| DENIED)?;
        if p["profile"] == ctx.profile.name
            && p["store_id"]
                .as_str()
                .and_then(|s| uuid::Uuid::parse_str(s).ok())
                .is_some_and(|id| id.simple().to_string() == tag)
        {
            return Ok(("claude-us-desktop-home".into(), dir.join("keyring.key")));
        }
    }
    Ok((
        format!("claude-us-home-{tag}"),
        dir.join(format!("keyring-{tag}.key")),
    ))
}
fn key(path: &Path, test: bool) -> Result<Vec<u8>> {
    if !test && let Some(k) = private_data(path, 64)? {
        if !crate::guest::is_id(&String::from_utf8_lossy(&k)) {
            return Err("Повреждён локальный ключ Desktop.".into());
        }
        return Ok(k);
    }
    let mut random = [0; 32];
    getrandom::getrandom(&mut random).map_err(|_| "Нет системного генератора ключей.")?;
    let k = random
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect::<String>()
        .into_bytes();
    if !test {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| DENIED)?;
        file.write_all(&k)
            .and_then(|_| file.sync_all())
            .map_err(|_| DENIED)?;
    }
    Ok(k)
}

fn access(mode: &str, mounts: &mut Vec<Mount>) -> Result<Vec<String>> {
    if file_mode(mode)? == "off" {
        return Ok(vec![]);
    }
    let path = dirs::home_dir().ok_or(DENIED)?;
    let name = path.file_name().and_then(|n| n.to_str()).ok_or(DENIED)?;
    if path.parent() != Some(Path::new("/Users"))
        || path.is_symlink()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        || path.metadata().map_err(|_| DENIED)?.uid() != unsafe { libc::geteuid() }
    {
        return Err(DENIED.into());
    }
    let mut masks = Vec::new();
    for n in PROTECTED {
        match path.join(n).symlink_metadata() {
            Ok(m) if m.is_file() || m.is_dir() => masks.push(*n),
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(DENIED.into()),
            _ => {}
        }
    }
    let base = path.to_str().ok_or(DENIED)?;
    mounts.push(Mount::bind(base.into(), base, mode == "rw"));
    let mut args = vec![
        format!("--env=MAC_HOME={base}"),
        format!("--env=MAC_HOME_MODE={mode}"),
        format!("--env=MAC_MASKS={}", masks.join(":")),
    ];
    if !masks.is_empty() {
        let list = masks
            .iter()
            .map(|m| format!("{base}/{m}"))
            .collect::<Vec<_>>()
            .join(":");
        args.push(format!("--security-opt=mask={list}"));
    }
    Ok(args)
}

struct Control {
    input: mpsc::Receiver<String>,
    quit: Arc<AtomicBool>,
}
impl Control {
    fn new(test: bool) -> Self {
        let (tx, input) = mpsc::channel();
        let quit = Arc::new(AtomicBool::new(false));
        if !test {
            let closed = quit.clone();
            thread::spawn(move || {
                for line in io::stdin().lock().lines().map_while(std::result::Result::ok) {
                    if line.len() > 12 * 1024 * 1024 || tx.send(line).is_err() {
                        break;
                    }
                }
                closed.store(true, Ordering::Release);
            });
        }
        Self { input, quit }
    }
    fn check(&self) -> Result<()> {
        if self.quit.load(Ordering::Acquire) {
            Err(STOP.into())
        } else {
            Ok(())
        }
    }
}
fn select(args: &[String], ctrl: &Control) -> Result<Profile> {
    let test = args.first().is_some_and(|s| s == "--network-test");
    match args {
        [flag, name, store] if flag == "--profile" => {
            return desktop_tunnel::profile(name, store).ok_or(INVALID.into());
        }
        [_, name] if test => return Profile::load(name),
        [] => {}
        [_] if test => {}
        _ => return Err(INVALID.into()),
    }
    let mut profiles = Vec::new();
    for (_, r) in Profile::list() {
        if let Ok(p) = r
            && let Some(c) = desktop_tunnel::choice(&p)
            && p.check_storage().is_ok()
        {
            let mut row = json!(c);
            row["access"] = json!(mode_for(&p)?);
            profiles.push((p, row));
        }
    }
    if profiles.is_empty() {
        return Err(
            "Создайте SSH-профиль в minibrowser. Инструкция доступна по кнопке «Настроить сервер».".into(),
        );
    }
    if test {
        if profiles.len() != 1 {
            return Err("Укажите имя проверяемого профиля.".into());
        }
        return Ok(profiles.remove(0).0);
    }
    say(&format!(
        "CHOOSE {}",
        json!(profiles.iter().map(|(_, r)| r).collect::<Vec<_>>())
    ));
    let answer = ctrl.input.recv().map_err(|_| STOP)?;
    let fields = answer.split_ascii_whitespace().collect::<Vec<_>>();
    let ["SELECT", name, id, mode] = fields.as_slice() else {
        return Err(INVALID.into());
    };
    let (profile, _) = profiles
        .into_iter()
        .find(|(p, _)| p.name == *name && p.store_id == *id)
        .ok_or(INVALID)?;
    if !desktop_tunnel::unchanged(&profile) {
        return Err(INVALID.into());
    }
    save_mode(&profile, mode)?;
    Ok(profile)
}

fn session(ctx: Arc<Context>, root: &Path, ctrl: &Control, test: bool) -> Result<()> {
    ctrl.check()?;
    let mode = if test {
        "off".to_owned()
    } else {
        mode_for(&ctx.profile)?
    };
    let (volume, keyfile) = storage(&ctx)?;
    let mut mounts = vec![];
    if !test {
        say(&format!("MAC-HOME {mode} {}", ctx.zone()?));
        mounts.push(Mount::volume(volume, "/home/claude", true));
    }
    let extra = access(&mode, &mut mounts)?;
    let image = fs::read_to_string(root.join("image-id")).map_err(|_| "Не найден образ Desktop.")?;
    let name = if test {
        format!("claude-us-check-{}", uuid::Uuid::new_v4().simple())
    } else {
        format!("claude-us-desktop-{}", ctx.uid()?)
    };
    let mut guest = Guest::start(ctx.clone(), image.trim(), &name, false, &mounts, &extra)?;
    if test {
        guest.network_test()?;
    }
    ctrl.check()?;
    let companion = if test {
        None
    } else {
        Some(Companion::start(ctx.clone(), &guest.cid)?)
    };
    let tools = if test {
        None
    } else {
        match Tools::start(ctx.clone(), &guest.cid) {
            Ok(tools) => Some(tools),
            Err(_) => {
                say("TOOLS unavailable");
                say("NOTICE Не удалось подключить локальные инструменты Mac.");
                None
            }
        }
    };
    ctx.status("Запускаю Claude Desktop…");
    let log = "/home/claude/.config/Claude/logs/main.log";
    let offset = guest
        .output(&["sh", "-c", &format!("stat -c %s {log} 2>/dev/null || echo 0")])?
        .parse::<u64>()
        .ok()
        .and_then(|x| x.checked_add(1))
        .ok_or("Не удалось проверить журнал запуска.")?;
    let secret = key(&keyfile, test)?;
    ctrl.check()?;
    guest.preflight()?;
    if !guest.alive() {
        return Err(STOP.into());
    }
    let mut app = guest
        .exec(true)?
        .args(["/bin/sh", "/opt/desktop.sh"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Не удалось запустить Desktop.")?;
    let result = (|| {
        app.stdin
            .take()
            .ok_or(STOP)?
            .write_all(&secret)
            .map_err(|_| STOP)?;
        let pin = "[egress-proxy] pinned to fixed proxy at 127.0.0.1:17841";
        let command = format!(
            "test -S /tmp/desktop.ws && wmctrl -lx | grep -qi com.anthropic.claude && tail -c +{offset} {log} | grep -qF '{pin}' && echo OK"
        );
        let started = Instant::now();
        loop {
            ctrl.check()?;
            if !guest.alive() || app.try_wait().map_err(|_| STOP)?.is_some() {
                return Err("Клиент завершился до появления окна.".to_owned());
            }
            if guest.output(&["sh", "-c", &command]).is_ok_and(|s| s == "OK") {
                break;
            }
            if started.elapsed() > Duration::from_secs(48) {
                return Err("Клиент не подтвердил фиксированный прокси.".into());
            }
            thread::sleep(Duration::from_millis(300));
        }
        if test {
            let t = Instant::now();
            while !guest.events.claude.load(Ordering::Acquire) {
                if t.elapsed() > Duration::from_secs(25) {
                    return Err("Нет подтверждения HTTPS от Claude Desktop.".into());
                }
                thread::sleep(Duration::from_millis(200));
            }
            ctx.status("PASS · окно Desktop открыто, фиксированный прокси и HTTPS через SSH подтверждены");
            return Ok(());
        }
        let view = Viewer::start(ctx.clone(), &guest.cid, &root.join("viewer"))?;
        say(&format!("URL {}", view.url));
        let t = Instant::now();
        let mut offline = None;
        loop {
            ctrl.check()?;
            if !guest.alive() {
                return Err("Связь с контейнером прервалась.".into());
            }
            if let Some(exit) = app.try_wait().map_err(|_| STOP)? {
                return if exit.success() {
                    Ok(())
                } else {
                    Err("Claude Desktop неожиданно завершился.".into())
                };
            }
            if let Some(c) = &companion {
                c.check()?;
            }
            if let Some(tools) = &tools {
                tools.check();
            }
            if ctx.port().is_err() {
                if offline.get_or_insert_with(Instant::now).elapsed() > Duration::from_secs(120) {
                    return Err("Туннель не восстановлен, сеанс закрыт.".into());
                }
            } else {
                offline = None;
            }
            if !view.shown() && t.elapsed() > Duration::from_secs(35) {
                return Err("Локальное окно не подключилось.".into());
            }
            match ctrl.input.recv_timeout(Duration::from_millis(250)) {
                Ok(line) => {
                    if let Some(next) = line.strip_prefix("NEXT-HOME ") {
                        if save_mode(&ctx.profile, next).is_ok() {
                            say("NOTICE Доступ к файлам изменится при следующем запуске.")
                        }
                    } else if line == "PROFILE" || line.starts_with("ANSWER ") {
                        if let Some(c) = &companion {
                            c.action(&line)
                        }
                    } else if let Some(tools) = &tools {
                        tools.action(&line)
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
            }
        }
    })();
    drop(tools);
    drop(companion);
    if app.try_wait().is_ok_and(|r| r.is_none()) {
        let _ = guest.output(&["pkill", "-TERM", "-o", "-x", "claude-desktop"]);
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(3) && app.try_wait().is_ok_and(|r| r.is_none()) {
            thread::sleep(Duration::from_millis(100));
        }
        let _ = app.kill();
    }
    let _ = app.wait();
    result
}

pub fn smoke(ctx: Context, candidate: &Path) -> Result<()> {
    session(Arc::new(ctx), candidate, &Control::new(true), true)
}

fn backend(args: &[String], test: bool, ctrl: &Control) -> Result<()> {
    let profile = select(args, ctrl)?;
    let uid = uuid::Uuid::from_bytes(profile.store_identifier()?).simple();
    let prefix = if test { "check" } else { "desktop" };
    let _lock = apps::lock(&apps::desktop_dir()?.join(format!("claude-us-{prefix}-{uid}.lock")))?;
    say(&format!("PROFILE {}", profile.name));
    ctrl.check()?;
    let ctx = Arc::new(Context::cancellable(
        profile,
        true,
        Arc::new(|message, bytes, total| {
            let suffix = match (bytes, total) {
                (Some(n), Some(t)) if t != 0 => format!(
                    " · {}% · {:.1} из {:.1} МиБ",
                    100 * n / t,
                    n as f64 / 1048576.,
                    t as f64 / 1048576.
                ),
                (Some(n), _) if n > 0 => format!(" · {:.1} МиБ", n as f64 / 1048576.),
                _ => String::new(),
            };
            say(&format!("STATUS {message}{suffix}"));
        }),
        ctrl.quit.clone(),
    )?);
    let resources = apps::resources()?;
    let mut selected = mac_desktop::resolve(&ctx, &resources)?;
    if !test {
        let current = selected.as_ref().map(|(_, v)| v.as_str()).unwrap_or_default();
        match mac_desktop::latest(&ctx, current) {
            Ok((version, size)) if current != version => {
                ctrl.check()?;
                say(&format!(
                    "UPDATE {}",
                    json!({"profile":ctx.profile.name,"current":current,"version":version,"size":size})
                ));
                let accepted = loop {
                    let reply = ctrl.input.recv().map_err(|_| STOP)?;
                    if reply == "skip" {
                        if selected.is_none() {
                            return Ok(());
                        }
                        break false;
                    }
                    if reply == "install" {
                        break true;
                    }
                };
                if accepted {
                    match mac_desktop::install(&ctx, &resources) {
                        Ok(()) => selected = mac_desktop::resolve(&ctx, &resources)?,
                        Err(_) if selected.is_some() => {
                            say("NOTICE Обновление не выполнено. Откроется прежняя версия.")
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
            Err(_) if selected.is_some() => {
                say("NOTICE Не удалось проверить обновления. Откроется установленная версия.")
            }
            Err(e) => return Err(e),
            _ => {}
        }
    }
    let (root, _) = selected.ok_or("Сначала установите Desktop в minibrowser.")?;
    session(ctx, &root, ctrl, test)
}

pub fn run(args: &[String]) -> Result<()> {
    let test = args.first().is_some_and(|s| s == "--network-test");
    let ctrl = Control::new(test);
    let result = backend(args, test, &ctrl);
    if let Err(e) = &result
        && !ctrl.quit.load(Ordering::Acquire)
        && e != STOP
    {
        say(&format!("ERROR {}", e.replace(['\r', '\n'], " ")));
        return result;
    }
    say("EXIT");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn test_session_never_uses_the_saved_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        let _ = key(&path, true).unwrap();
        assert!(!path.exists());
        let first = key(&path, false).unwrap();
        assert_eq!(first.len(), 64);
        assert_ne!(first, key(&path, true).unwrap());
        assert_eq!(first, key(&path, false).unwrap());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(key(&path, false).is_err());
        let link = dir.path().join("link");
        symlink(&path, &link).unwrap();
        assert!(private_data(&link, 64).is_err());
    }

    #[test]
    fn default_and_unknown_permissions_do_not_mount_mac_home() {
        let mut mounts = vec![];
        assert!(access("off", &mut mounts).unwrap().is_empty());
        assert!(access("all", &mut mounts).is_err());
        assert!(mounts.is_empty());
    }
}
