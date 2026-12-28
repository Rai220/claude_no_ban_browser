//! Sensitive actions are available only in native menu items and dialogs.
use super::{Event, Events, ask, message, valid_nonce};
use base64::{Engine, engine::general_purpose::STANDARD};
use muda::{MenuItem, PredefinedMenuItem, Submenu};
use objc2::{AllocAnyThread, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSAlert, NSAlertSecondButtonReturn, NSImage, NSImageScaling, NSImageView, NSModalResponseOK, NSOpenPanel,
};
use objc2_foundation::{NSData, NSPoint, NSRect, NSSize, NSString};
use std::process::{Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(53);

struct Capture {
    id: String,
    alive: Arc<AtomicBool>,
    started: Instant,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

pub(super) struct Access {
    pub profile: String,
    home: Option<&'static str>,
    ready: bool,
    candidate: Option<String>,
    folder: Option<String>,
    write: bool,
    tab: bool,
    screen: bool,
    pending: Option<Capture>,
    disk_item: MenuItem,
    folder_item: MenuItem,
    screen_item: MenuItem,
    tab_item: MenuItem,
    revoke: MenuItem,
}

impl Access {
    pub fn new() -> Self {
        Self {
            profile: String::new(),
            home: None,
            ready: false,
            candidate: None,
            folder: None,
            write: false,
            tab: false,
            screen: false,
            pending: None,
            disk_item: MenuItem::with_id("home", "Файлы Mac…", false, None),
            folder_item: MenuItem::with_id("folder", "Выбрать папку для MCP…", false, None),
            screen_item: MenuItem::with_id("screen", "Разрешить снимки экрана…", false, None),
            tab_item: MenuItem::with_id("tab", "Разрешить работу с вкладкой…", false, None),
            revoke: MenuItem::with_id(
                "revoke",
                "Отключить доступ через MCP",
                false,
                "CmdOrCtrl+Shift+Period".parse().ok(),
            ),
        }
    }

    pub fn menu(&self) -> muda::Result<Submenu> {
        Submenu::with_items(
            "Доступ Mac",
            true,
            &[
                &self.disk_item,
                &PredefinedMenuItem::separator(),
                &self.folder_item,
                &self.screen_item,
                &self.tab_item,
                &PredefinedMenuItem::separator(),
                &self.revoke,
            ],
        )
    }

    pub fn title(&self) -> String {
        let mut title = crate::apps::WINDOW.to_owned();
        if !self.profile.is_empty() {
            title += &format!(" · {}", self.profile);
        }
        if let Some(mode @ ("ro" | "rw")) = self.home {
            title += if mode == "rw" {
                " · Mac с записью"
            } else {
                " · Mac для чтения"
            };
        }
        if let Some(folder) = &self.folder {
            title += &format!(
                " · {folder} ({})",
                if self.write {
                    "изменения"
                } else {
                    "чтение"
                }
            );
        }
        if self.screen {
            title += " · Экран по запросу";
        }
        if self.tab {
            title += " · Вкладка разрешена";
        }
        title
    }

    pub fn home(&mut self, value: &str) {
        let (mode, label) = match value.split_ascii_whitespace().next() {
            Some("ro") => ("ro", "только чтение"),
            Some("rw") => ("rw", "чтение и запись"),
            Some("off") => ("off", "отключены"),
            _ => return,
        };
        self.home = Some(mode);
        self.disk_item.set_enabled(true);
        self.disk_item.set_text(format!("Файлы Mac · {label}…"));
    }

    pub fn tools(&mut self, state: &str) {
        match state {
            "ready" => self.ready = true,
            "off" | "unavailable" => {
                self.tab = false;
                self.screen = false;
                self.pending = None;
                self.candidate = None;
                self.folder = None;
                self.write = false;
                if state == "unavailable" {
                    self.ready = false;
                }
            }
            "screen" => self.screen = true,
            "screen-off" => {
                self.screen = false;
                self.pending = None;
            }
            "tab" => self.tab = true,
            "tab-off" => self.tab = false,
            "folder-ro" | "folder-rw" => {
                self.folder = self.candidate.take();
                self.write = state == "folder-rw";
            }
            "folder-off" => {
                self.folder = None;
                self.write = false;
            }
            _ => return,
        }
        self.folder_item.set_text(if self.folder.is_some() {
            "Сменить папку MCP…"
        } else {
            "Выбрать папку для MCP…"
        });
        self.screen_item.set_text(if self.screen {
            "Отключить экран"
        } else {
            "Разрешить снимки экрана…"
        });
        self.tab_item.set_text(if self.tab {
            "Отключить вкладку"
        } else {
            "Разрешить работу с вкладкой…"
        });
        for item in [&self.folder_item, &self.screen_item, &self.tab_item] {
            item.set_enabled(self.ready);
        }
        self.revoke
            .set_enabled(self.ready && (self.folder.is_some() || self.tab || self.screen));
    }

    pub fn action(&mut self, id: &str) -> Option<String> {
        let profile = &self.profile;
        match id {
            "home" if self.home.is_some() => {
                let choice = ask(&format!("Файлы Mac · {profile}"),
                    "Режим изменится после перезапуска окна. При разрешении записи все процессы клиента могут изменять и удалять обычные файлы в домашней папке без подтверждения. Разрешения MCP задаются отдельно.",
                    &["Отмена", "Не подключать", "Только чтение", "Чтение и запись"]);
                match choice {
                    1 => Some("NEXT-HOME off".into()),
                    2 => Some("NEXT-HOME ro".into()),
                    3 => Some("NEXT-HOME rw".into()),
                    _ => None,
                }
            }
            _ if !self.ready => None,
            "revoke" => { self.tools("off"); Some("REVOKE".into()) }
            "tab" if self.tab => { self.tools("tab-off"); Some("TAB-OFF".into()) }
            "screen" if self.screen => { self.tools("screen-off"); Some("SCREEN-OFF".into()) }
            "tab" => (ask("Разрешить работу с одной вкладкой?",
                         &format!("На 5 минут разрешить Claude запрашивать снимки, прокрутку и нажатия в профиле «{profile}». В minibrowser отдельно разрешите нужную вкладку. Не открывайте на ней личные данные."),
                         &["Отмена","Разрешить"]) == 1).then(|| "TAB".into()),
            "screen" => (ask("Разрешить запросы снимков экрана?",
                         &format!("Профиль «{profile}» сможет запрашивать снимки в течение 5 минут. Каждый раз выберите область или окно и подтвердите передачу по предпросмотру. Для отмены нажмите Esc."),
                         &["Отмена","Разрешить"]) == 1).then(|| "SCREEN".into()),
            "folder" => self.choose_folder(),
            _ => None,
        }
    }

    fn choose_folder(&mut self) -> Option<String> {
        let panel = NSOpenPanel::openPanel(MainThreadMarker::new()?);
        panel.setCanChooseDirectories(true);
        panel.setCanChooseFiles(false);
        panel.setAllowsMultipleSelection(false);
        panel.setCanCreateDirectories(true);
        panel.setResolvesAliases(false);
        panel.setMessage(Some(&NSString::from_str(
            "Выберите рабочую папку в домашнем каталоге Mac.",
        )));
        panel.setPrompt(Some(&NSString::from_str("Далее")));
        if panel.runModal() != NSModalResponseOK {
            return None;
        }
        let path = panel.URL().filter(|url| url.isFileURL())?.to_file_path()?;
        let name = path.file_name()?.to_str()?;
        let answer = ask(
            &format!("Разрешить Claude доступ к «{name}»?"),
            &format!(
                "Профиль «{}» сможет читать текст файлов в папке и подпапках до закрытия окна. Содержимое может попасть в чат. Выберите папку без конфиденциальных данных.\n\nИзменения доступны для TXT, MD, CSV и TSV до 1 МиБ. Подтверждайте каждую запись отдельно.\n\n{}",
                self.profile,
                path.display()
            ),
            &["Отмена", "Только чтение", "Разрешить изменения"],
        );
        let mode = match answer {
            1 => "ro",
            2 => "rw",
            _ => return None,
        };
        self.candidate = Some(name.to_owned());
        Some(format!(
            "FOLDER {mode} {}",
            STANDARD.encode(path.to_str()?.as_bytes())
        ))
    }

    pub fn confirm(&self, args: &str, sent: Instant) -> Option<String> {
        let (id, data) = args.split_once(' ')?;
        if !valid_nonce(id) {
            return None;
        }
        let path = STANDARD
            .decode(data)
            .ok()
            .and_then(|p| String::from_utf8(p).ok())
            .filter(|p| !p.is_empty() && !p.chars().any(char::is_control));
        let allow = self.ready && self.write && sent.elapsed() < WAIT
            && self.folder.as_ref().zip(path).is_some_and(|(folder, path)| {
                ask("Разрешить запись файла?", &format!("Профиль «{}» просит записать файл в папке «{folder}». Существующий текст будет заменён.\n\n{path}", self.profile), &["Отмена","Записать"]) == 1
            }) && sent.elapsed() < WAIT;
        Some(format!("WRITE {id} {}", if allow { "yes" } else { "cancel" }))
    }

    pub fn snapshot(&mut self, id: &str, sent: Instant, events: Events) -> Option<String> {
        if !valid_nonce(id) {
            return None;
        }
        if !self.ready || !self.screen || self.pending.is_some() || sent.elapsed() >= WAIT {
            return Some(format!("FRAME {id} cancel"));
        }
        let alive = Arc::new(AtomicBool::new(true));
        let mut request = Capture {
            id: id.to_owned(),
            alive: alive.clone(),
            started: sent,
            worker: None,
        };
        let id = id.to_owned();
        request.worker = Some(std::thread::spawn(move || {
            let frame = capture(&alive, sent);
            if alive.load(Ordering::Acquire) {
                let _ = events.send_event(Event::Captured(id, frame));
            }
        }));
        self.pending = Some(request);
        None
    }

    pub fn preview(&mut self, id: &str, frame: Option<Vec<u8>>) -> Option<String> {
        if self.pending.as_ref()?.id != id {
            return None;
        }
        let pending = self.pending.take()?;
        let mut answer = "cancel".to_string();
        if self.ready
            && self.screen
            && pending.started.elapsed() < WAIT
            && let Some(bytes) = frame
            && preview(&bytes, &self.profile)
            && pending.started.elapsed() < WAIT
        {
            answer = STANDARD.encode(bytes);
        }
        Some(format!("FRAME {id} {answer}"))
    }
}

// Bound both tools to the lifetime of the request and the window.
fn tool(command: &mut Command, alive: &AtomicBool, sent: Instant) -> Option<()> {
    if !alive.load(Ordering::Acquire) || sent.elapsed() >= WAIT {
        return None;
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    while alive.load(Ordering::Acquire) && sent.elapsed() < WAIT {
        match child.try_wait() {
            Ok(Some(code)) => return code.success().then_some(()),
            Ok(None) => std::thread::sleep(Duration::from_millis(120)),
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    None
}

// No unattended capture. Every request starts the picker, and the exact
// scaled image needs a second, explicit confirmation before transmission.
fn capture(alive: &AtomicBool, sent: Instant) -> Option<Vec<u8>> {
    let dir = tempfile::tempdir().ok()?;
    let source = dir.path().join("selection.jpg");
    let target = dir.path().join("preview.jpg");
    tool(
        Command::new("/usr/sbin/screencapture")
            .args(["-i", "-x", "-t", "jpg"])
            .arg(&source),
        alive,
        sent,
    )?;
    if !source.is_file() {
        return None;
    }
    tool(
        Command::new("/usr/bin/sips")
            .args(["-s", "format", "jpeg", "-s", "formatOptions", "87", "-Z", "1440"])
            .arg(&source)
            .arg("--out")
            .arg(&target),
        alive,
        sent,
    )?;
    if target.metadata().ok()?.len() >= 4_000_000 {
        return None;
    }
    let bytes = std::fs::read(target).ok()?;
    bytes.starts_with(&[0xff, 0xd8, 0xff]).then_some(bytes)
}

fn preview(bytes: &[u8], profile: &str) -> bool {
    let Some(mtm) = MainThreadMarker::new() else {
        return false;
    };
    let Some(image) = NSImage::initWithData(NSImage::alloc(), &NSData::with_bytes(bytes)) else {
        message("Не удалось показать снимок. Передача отменена.");
        return false;
    };
    crate::macos::activate_self();
    let alert = NSAlert::new(mtm);
    alert.setMessageText(&NSString::from_str("Передать этот снимок Claude?"));
    alert.setInformativeText(&NSString::from_str(&format!(
        "Профиль «{profile}». В чат попадёт всё изображение, включая текст и уведомления."
    )));
    let view = NSImageView::initWithFrame(
        NSImageView::alloc(mtm),
        NSRect::new(NSPoint::ZERO, NSSize::new(620., 355.)),
    );
    view.setImageScaling(NSImageScaling::ScaleProportionallyUpOrDown);
    view.setImage(Some(&image));
    alert.setAccessoryView(Some(&view));
    alert.addButtonWithTitle(&NSString::from_str("Отмена"));
    alert.addButtonWithTitle(&NSString::from_str("Передать"));
    alert.runModal() == NSAlertSecondButtonReturn
}
