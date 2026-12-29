//! Only the trusted toolbar may submit actions. Profiles and executable paths come from Rust.
use super::{App, NetState, Profile, UserEvent, js, json};
use crate::{
    apps::{self, Context, Reporter},
    mac_cli, mac_desktop,
};
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[derive(Default)]
pub(super) struct State {
    busy: &'static str,
    desktop: bool,
    cli: bool,
    message: String,
    downloaded: Option<u64>,
    total: Option<u64>,
    error: bool,
    started: Option<Instant>,
    operation: &'static str,
    log: Vec<String>,
}

#[derive(Default)]
pub(super) struct Update {
    done: bool,
    message: String,
    downloaded: Option<u64>,
    total: Option<u64>,
    diagnostic: Option<String>,
    error: bool,
    desktop: Option<bool>,
    cli: Option<bool>,
}

impl State {
    fn begin(&mut self, task: &'static str) {
        self.started = Some(Instant::now());
        self.operation = task;
        if task != "status" || self.log.is_empty() {
            self.log = vec![format!(
                "minibrowser {} | {} {} | {} | SSH",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH,
                task
            )];
        }
    }

    fn record(&mut self, entry: &str) {
        let Some(start) = self.started else { return };
        if self.log.len() >= 120 {
            self.log.remove(1);
        }
        self.log
            .push(format!("+{:.1}s  {entry}", start.elapsed().as_secs_f32()));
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
            "desktop": s.desktop, "cli": s.cli,
            "commandName": mac_cli::wrappers::suggestion(&self.profile),
        });
        self.ui(format!("ui.apps({})", js(info)));
    }

    pub(super) fn create_command(&mut self, name: &str, path_for_zsh: bool) {
        if self.apps.busy.is_empty() && self.net == NetState::Ok && self.profile.proxy.is_ssh() {
            let result = mac_cli::wrappers::create(&self.profile, name, path_for_zsh);
            self.apps.error = result.is_err();
            self.apps.message = result.unwrap_or_else(|e| e);
        }
        self.apps_status();
    }

    pub(super) fn app_action(&mut self, cmd: &str, target: &str) {
        let Some((task, busy)) = action(cmd, target) else {
            return;
        };
        if !self.apps.busy.is_empty() || self.net != NetState::Ok || !self.profile.proxy.is_ssh() {
            self.apps_status();
            return;
        }
        let project = if task == "open-project" {
            match crate::key_picker::choose_project(&self.pages.window) {
                Ok(Some(folder)) => Some(folder),
                result => {
                    self.apps.error = result.is_err();
                    self.apps.message = result.err().unwrap_or_else(|| "Открытие отменено.".into());
                    self.apps_status();
                    return;
                }
            }
        } else {
            None
        };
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
            let notify = events.clone();
            let last = Mutex::new(String::new());
            let progress: Reporter = Arc::new(move |text, downloaded, total, note| {
                let stage = category(text);
                let mut old = last.lock().unwrap();
                let step = match (downloaded, total) {
                    (Some(n), Some(t)) if t > 0 => format!("stage={stage} percent={}", n * 10 / t * 10),
                    (Some(n), None) if stage == "podman" => {
                        format!("stage=podman received_mib={}", n / (32 * 1024 * 1024) * 32)
                    }
                    _ => format!("stage={stage}"),
                };
                let diagnostic = if let Some(note) = note {
                    // Only the typed, allowlisted diagnostic is safe to copy.
                    Some(note.as_str().to_owned())
                } else if step != *old {
                    *old = step.clone();
                    Some(step)
                } else {
                    None
                };
                let _ = notify.send_event(UserEvent::Apps(Update {
                    message: text.into(),
                    downloaded,
                    total,
                    diagnostic,
                    ..Default::default()
                }));
            });
            let update = match run(profile, task, project.as_deref(), progress) {
                Ok(update) => update,
                Err(message) => Update {
                    done: true,
                    error: true,
                    diagnostic: Some(format!("error={}", category(&message))),
                    message,
                    ..Default::default()
                },
            };
            let _ = events.send_event(UserEvent::Apps(update));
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
                self.apps.record(if update.error {
                    "result=failed"
                } else {
                    "result=ok"
                });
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
        if let Some(value) = update.desktop {
            self.apps.desktop = value;
        }
        if let Some(value) = update.cli {
            self.apps.cli = value;
        }
        self.apps.error = update.error;
        self.apps.message = update.message;
        self.apps_status();
    }
}

fn category(text: &str) -> &'static str {
    let lower = text.to_lowercase();
    for (pattern, code) in [
        ("индекс", "index"),
        ("подпис", "signature"),
        ("sha-256", "sha256"),
        ("пакеты debian", "apt-packages"),
        ("debian", "debian"),
        ("сборк", "build"),
        ("podman", "podman"),
        ("изол", "isolation"),
        ("https", "https"),
        ("скачив", "download"),
        ("ssh", "ssh"),
        ("claude code", "cli"),
        ("desktop", "desktop"),
        ("файл", "files"),
        ("место", "disk"),
    ] {
        if lower.contains(pattern) {
            return code;
        }
    }
    "runtime"
}

fn run(
    profile: Profile,
    task: &str,
    project: Option<&std::path::Path>,
    report: Reporter,
) -> Result<Update, String> {
    if !crate::desktop_tunnel::unchanged(&profile) {
        return Err("Настройки SSH изменились. Откройте профиль заново.".into());
    }
    let mut out = Update {
        done: true,
        ..Default::default()
    };
    if task == "open-desktop" {
        apps::open_window(&profile)?;
        out.message = "Открываю Claude Desktop…".into();
    } else if matches!(task, "open-cli" | "open-project") {
        mac_cli::terminal(&profile, project)?;
        out.message = "Открываю Claude Code — Терминал…".into();
    } else {
        match task {
            "status" => {
                out.cli = Some(mac_cli::installed(&profile));
                out.desktop = Some(mac_desktop::installed(&apps::resources()?)?);
            }
            "install-cli" => {
                let ctx = Context::native(profile, report)?;
                out.message = mac_cli::install(&ctx)?;
                out.cli = Some(true);
            }
            "install-desktop" => {
                let ctx = Context::desktop(profile, report, true)?;
                apps::install_desktop(&ctx)?;
                out.desktop = Some(true);
                out.message = "Claude Desktop установлен в папку приложений пользователя.".into();
            }
            _ => return Err("Неизвестная команда.".into()),
        }
    }
    Ok(out)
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
