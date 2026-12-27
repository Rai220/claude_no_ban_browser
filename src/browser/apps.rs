//! Only the trusted toolbar may submit actions. Profiles and executable paths come from Rust.
use super::{App, NetState, Profile, UserEvent, js, json};
use serde::Deserialize;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::Instant;

#[derive(Default)]
pub(super) struct State {
    busy: &'static str,
    desktop: bool,
    cli: bool,
    native: bool,
    message: String,
    downloaded: Option<u64>,
    total: Option<u64>,
    error: bool,
    started: Option<Instant>,
    operation: &'static str,
    log: Vec<String>,
}

#[derive(Deserialize)]
pub(super) struct Update {
    done: bool,
    message: String,
    downloaded: Option<u64>,
    total: Option<u64>,
    diagnostic: Option<String>,
    #[serde(default)]
    error: bool,
    desktop: Option<bool>,
    cli: Option<bool>,
    native: Option<bool>,
}

impl State {
    fn begin(&mut self, task: &'static str) {
        self.started = Some(Instant::now());
        self.operation = task;
        if task != "status" || self.log.is_empty() {
            self.log = vec![format!("minibrowser {} | {} {} | {} | SSH",
                env!("CARGO_PKG_VERSION"), std::env::consts::OS, std::env::consts::ARCH, task)];
        }
    }

    fn record(&mut self, entry: &str) {
        let Some(start) = self.started else { return };
        if self.log.len() >= 120 { self.log.remove(1); }
        self.log.push(format!("+{:.1}s  {entry}", start.elapsed().as_secs_f32()));
    }
}

fn action(cmd: &str, target: &str) -> Option<(&'static str, &'static str)> {
    Some(match (cmd, target) {
        ("appStatus", "") => ("status", "status"),
        ("appInstall", "desktop") => ("install-desktop", "desktop"),
        ("appOpen", "desktop") => ("open-desktop", "desktop"),
        ("appInstall", "cli") => ("install-cli", "cli"),
        ("appOpen", "cli") => ("open-cli", "cli"),
        ("appOpen", "project") => ("open-project", "cli"),
        #[cfg(windows)]
        ("appInstall", "native") => ("install-native", "native"),
        #[cfg(windows)]
        ("appOpen", "native") => ("open-native", "native"),
        _ => return None,
    })
}

impl App {
    fn apps_status(&self) {
        let s = &self.apps;
        let info = json!({
            "profile": self.profile.name,
            "country": self.profile.identity.as_ref().map(|i| i.country.as_str()).unwrap_or(""),
            "ssh": self.profile.proxy.is_ssh(),
            "ready": self.net == NetState::Ok && self.profile.proxy.is_ssh(),
            "busy": s.busy, "error": s.error, "message": s.message,
            "downloaded": s.downloaded, "total": s.total,
            "log": s.log.join("\n"),
            "desktop": s.desktop, "cli": s.cli, "native": s.native,
        });
        self.ui(format!("ui.apps({})", js(info)));
    }

    pub(super) fn app_action(&mut self, cmd: &str, target: &str) {
        let Some((task, busy)) = action(cmd, target) else { return };
        if !self.apps.busy.is_empty() || self.net != NetState::Ok || !self.profile.proxy.is_ssh() {
            self.apps_status();
            return;
        }
        let project = if matches!(task, "open-native" | "open-project") {
            match crate::key_picker::choose_project(&self.pages.window) {
                Ok(Some(folder)) => Some(folder),
                result => {
                    self.apps.error = result.is_err();
                    self.apps.message = result.err().unwrap_or_else(|| "Открытие отменено.".into());
                    self.apps_status();
                    return;
                }
            }
        } else { None };
        self.apps.busy = busy;
        self.apps.begin(task);
        self.apps.downloaded = None;
        self.apps.total = None;
        self.apps.message.clear();
        self.apps.error = false;
        self.apps_status();
        let profile = self.profile.clone();
        let events = self.pages.events.clone();
        std::thread::spawn(move || {
            let send = |status| { let _ = events.send_event(UserEvent::Apps(status)); };
            if let Err(message) = run(&profile, task, project.as_deref(), &send) {
                send(Update { done: true, error: true, message, desktop: None, cli: None, native: None,
                              downloaded: None, total: None, diagnostic: Some("launcher=helper_unavailable".into()) });
            }
        });
    }

    pub(super) fn app_update(&mut self, update: Update) {
        // Only the dedicated diagnostic channel is copyable. UI text can contain profile data.
        if let Some(line) = &update.diagnostic {
            self.apps.record(line);
            if update.message.is_empty() && !update.done {
                self.apps_status();
                return;
            }
        }
        self.apps.downloaded = update.downloaded;
        self.apps.total = update.total;
        if update.done {
            if update.error || self.apps.operation != "status" {
                self.apps.record(if update.error { "result=failed" } else { "result=ok" });
                if self.profile.check_storage().is_ok() {
                    let path = self.profile.dir().join("installer.log");
                    let _ = crate::vault::write_private(&path, self.apps.log.join("\n").as_bytes());
                }
            }
            self.apps.started = None;
            self.apps.busy = "";
            self.apps.downloaded = None;
            self.apps.total = None;
        }
        if let Some(value) = update.desktop { self.apps.desktop = value; }
        if let Some(value) = update.cli { self.apps.cli = value; }
        if let Some(value) = update.native { self.apps.native = value; }
        self.apps.error = update.error;
        self.apps.message = update.message;
        self.apps_status();
    }
}

fn interpreter() -> Option<Command> {
    #[cfg(windows)]
    {
        crate::windows_setup::python_command().map(|mut cmd| {
            if let Some(podman) = crate::windows_setup::podman()
                && let Some(dir) = podman.parent()
            {
                let old = std::env::var_os("PATH").unwrap_or_default();
                let dirs = std::iter::once(dir.to_path_buf()).chain(std::env::split_paths(&old));
                if let Ok(path) = std::env::join_paths(dirs) {
                    cmd.env("PATH", path);
                }
            }
            cmd
        })
    }
    #[cfg(target_os = "macos")]
    {
        let mut cmd = Command::new("/usr/bin/python3");
        cmd.env("PATH", "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin");
        Some(cmd)
    }
    #[cfg(target_os = "linux")]
    Some(Command::new("python3"))
}

fn run(profile: &Profile, task: &str, project: Option<&std::path::Path>, send: &impl Fn(Update)) -> Result<(), String> {
    if !crate::desktop_tunnel::unchanged(profile) {
        return Err("Настройки профиля изменились. Откройте профиль заново.".into());
    }
    let exe = std::env::current_exe().map_err(|_| "Не найден minibrowser.")?;
    let root = crate::apps_assets::extract()?;
    let data = root.parent().ok_or("Не найден каталог данных.")?;
    let mut cmd = interpreter().ok_or("Откройте «Настройка Windows» и установите Python с командой py -3.")?;
    cmd.current_dir(&root)
        .args(["-IB", "desktop/browser_apps.py", task, &profile.name, &profile.store_id])
        .env_remove(crate::ENV_IDENTITY)
        .env_remove("TZ")
        .env("MINIBROWSER_BIN", exe)
        .env("MINIBROWSER_EXPECT_STORE_ID", &profile.store_id)
        .env("MINIBROWSER_CLI_DATA", data.join("cli"))
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    if std::env::var_os("MINIBROWSER_HOME").is_some() {
        cmd.env("MINIBROWSER_HOME", data);
    }
    cmd.env_remove("MINIBROWSER_PROJECT");
    if let Some(dir) = project {
        cmd.env("MINIBROWSER_PROJECT", dir);
    }
    let mut child = cmd.spawn().map_err(|_| "Нужен Python 3.9 или новее. В Windows проверьте команду py -3.")?;
    let reader = BufReader::new(child.stdout.take().expect("piped stdout"));
    let mut finished = false;
    for line in reader.lines().map_while(Result::ok) {
        if !finished && let Ok(update) = serde_json::from_str::<Update>(&line) {
            finished = update.done;
            send(update);
        }
    }
    // A portable Desktop process hosts the local viewer after reporting success.
    let _ = child.wait();
    if finished {
        Ok(())
    } else {
        Err("Служба приложений завершилась без ответа. Проверьте Python 3.9+ и Podman.".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn commands_have_fixed_arguments() {
        assert_eq!(action("appInstall", "cli"), Some(("install-cli", "cli")));
        assert_eq!(action("appOpen", "desktop"), Some(("open-desktop", "desktop")));
        assert_eq!(action("appStatus", ""), Some(("status", "status")));
        for name in ["", "cli --help", "../cli", "desktop\n", "unknown"] {
            assert!(action("appInstall", name).is_none());
        }
        assert!(action("run", "cli").is_none());
    }
}
