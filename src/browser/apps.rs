//! Only the trusted toolbar may submit actions. Profiles and executable paths come from Rust.
use super::{App, NetState, Profile, UserEvent, js, json};
use serde::Deserialize;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

#[derive(Default)]
pub(super) struct State {
    busy: &'static str,
    desktop: bool,
    cli: bool,
    message: String,
    error: bool,
}

#[derive(Deserialize)]
pub(super) struct Update {
    done: bool,
    message: String,
    #[serde(default)]
    error: bool,
    desktop: Option<bool>,
    cli: Option<bool>,
}

fn action(cmd: &str, target: &str) -> Option<(&'static str, &'static str)> {
    Some(match (cmd, target) {
        ("appStatus", "") => ("status", "status"),
        ("appInstall", "desktop") => ("install-desktop", "desktop"),
        ("appOpen", "desktop") => ("open-desktop", "desktop"),
        ("appInstall", "cli") => ("install-cli", "cli"),
        ("appOpen", "cli") => ("open-cli", "cli"),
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
            "desktop": s.desktop, "cli": s.cli,
        });
        self.ui(format!("ui.apps({})", js(info)));
    }

    pub(super) fn app_action(&mut self, cmd: &str, target: &str) {
        let Some((task, busy)) = action(cmd, target) else { return };
        if !self.apps.busy.is_empty() || self.net != NetState::Ok || !self.profile.proxy.is_ssh() {
            self.apps_status();
            return;
        }
        self.apps.busy = busy;
        self.apps.message.clear();
        self.apps.error = false;
        self.apps_status();
        let profile = self.profile.clone();
        let events = self.pages.events.clone();
        std::thread::spawn(move || {
            let send = |status| { let _ = events.send_event(UserEvent::Apps(status)); };
            if let Err(message) = run(&profile, task, &send) {
                send(Update { done: true, error: true, message, desktop: None, cli: None });
            }
        });
    }

    pub(super) fn app_update(&mut self, update: Update) {
        if update.done {
            self.apps.busy = "";
        }
        if let Some(value) = update.desktop { self.apps.desktop = value; }
        if let Some(value) = update.cli { self.apps.cli = value; }
        self.apps.error = update.error;
        self.apps.message = update.message;
        self.apps_status();
    }
}

fn interpreter() -> Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = Command::new("py.exe");
        cmd.arg("-3").creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
        cmd
    }
    #[cfg(target_os = "macos")]
    {
        let mut cmd = Command::new("/usr/bin/python3");
        cmd.env("PATH", "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin");
        cmd
    }
    #[cfg(target_os = "linux")]
    Command::new("python3")
}

fn run(profile: &Profile, task: &str, send: &impl Fn(Update)) -> Result<(), String> {
    if !crate::desktop_tunnel::unchanged(profile) {
        return Err("Настройки профиля изменились. Откройте профиль заново.".into());
    }
    let exe = std::env::current_exe().map_err(|_| "Не найден minibrowser.")?;
    let root = crate::apps_assets::extract()?;
    let data = root.parent().ok_or("Не найден каталог данных.")?;
    let mut cmd = interpreter();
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
