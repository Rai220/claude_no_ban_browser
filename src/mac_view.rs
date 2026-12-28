//! macOS window for the isolated Desktop session. The local display never
//! receives access to the profile picker, backend pipe or native access menu.
mod access;
mod display;
mod paste;
mod sound;
pub(crate) use sound::check as mic_check;

use crate::apps::WINDOW;
use crate::mac_session::Input;
use access::Access;
use display::Display;
use muda::{Menu, MenuItem, PredefinedMenuItem as P, Submenu};
use objc2::MainThreadMarker;
use objc2_app_kit::{NSAlert, NSAlertFirstButtonReturn};
use objc2_foundation::{NSString, NSUserDefaults};
use serde::{Deserialize, Serialize};
use sound::SoundMenu;
use std::io::{BufRead, BufReader};
use std::process::Stdio;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};
use tao::dpi::{LogicalPosition, LogicalSize};
use tao::event::{Event as TaoEvent, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::window::{Window, WindowBuilder};
use wry::{NewWindowResponse, PageLoadEvent, Rect, WebView, WebViewBuilder};

type Events = EventLoopProxy<Event>;
const BROKEN: &str =
    "Связь с локальной службой Claude Desktop прервана. Проверьте Podman и туннель minibrowser.";
const INVALID: &str = "Не удалось прочитать настройки профиля Claude Desktop.";

enum Event {
    Ready,
    Menu(String),
    MicrophonePermission(u64, Option<crate::mac_audio::MicGrant>),
    MicLevel(u64, Option<u16>),
    Select(String),
    Line(String, Instant),
    Captured(String, Option<Vec<u8>>),
    Filtered,
    Loaded,
    ViewFailed,
    RenderTimeout,
    Stopped,
}

#[derive(Deserialize, Serialize)]
struct Row {
    profile: String,
    store_id: String,
    timezone: String,
    country: String,
    access: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    index: usize,
    mode: String,
}

#[derive(Deserialize)]
struct Update {
    profile: String,
    version: String,
    size: u64,
    current: String,
}

fn valid_nonce(value: &str) -> bool {
    matches!(value.len(), 16 | 24 | 32) && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn selected(rows: &[Row], raw: &str) -> Option<(String, String)> {
    let selection: Selection = serde_json::from_str(raw).ok()?;
    let row = rows.get(selection.index)?;
    if !matches!(selection.mode.as_str(), "off" | "ro" | "rw")
        || crate::profile::validate_name(&row.profile).is_err()
        || uuid::Uuid::parse_str(&row.store_id).is_err()
    {
        return None;
    }
    Some((
        format!("SELECT {} {} {}", row.profile, row.store_id, selection.mode),
        row.store_id.clone(),
    ))
}

fn bounds(window: &Window) -> Rect {
    let size = window.inner_size().to_logical::<f64>(window.scale_factor());
    Rect {
        position: LogicalPosition::new(0., 0.).into(),
        size: size.into(),
    }
}

// For sensitive actions the first, default button always declines permission.
fn ask(title: &str, details: &str, options: &[&str]) -> usize {
    let Some(mtm) = MainThreadMarker::new() else {
        return 0;
    };
    crate::macos::activate_self();
    let alert = NSAlert::new(mtm);
    alert.setMessageText(&NSString::from_str(title));
    alert.setInformativeText(&NSString::from_str(details));
    for text in options {
        let button = alert.addButtonWithTitle(&NSString::from_str(text));
        if *text == "Отмена" || *text == "Позже" {
            button.setKeyEquivalent(&NSString::from_str("\u{1b}"));
        }
    }
    usize::try_from(alert.runModal() - NSAlertFirstButtonReturn).unwrap_or(0)
}

fn message(text: &str) {
    ask(WINDOW, text, &["Закрыть"]);
}

fn offer(raw: &str) -> Result<String, String> {
    let info: Update = serde_json::from_str(raw).map_err(|_| INVALID)?;
    let first = info.current.is_empty();
    let title = if first {
        format!("Скачать Claude Desktop {}?", info.version)
    } else {
        format!("Обновить Claude Desktop с {} до {}?", info.current, info.version)
    };
    let note = if first {
        "Если понадобятся дополнительные пакеты Debian, они скачаются через тот же туннель."
    } else {
        "Если отложить обновление, запустится текущая версия."
    };
    let details = format!(
        "Загрузка через SSH-профиль «{}», {:.1} МиБ.\n\n{note}",
        info.profile,
        info.size as f64 / 1048576.
    );
    let actions = if first {
        ["Отмена", "Скачать через SSH"]
    } else {
        ["Позже", "Обновить"]
    };
    Ok(if ask(&title, &details, &actions) == 1 {
        "install"
    } else {
        "skip"
    }
    .into())
}

fn oauth(args: &str, profile: &str, sent: Instant) -> Option<String> {
    let fields: Vec<_> = args.split_ascii_whitespace().collect();
    let [id, kind, name, host] = fields.as_slice() else {
        return None;
    };
    if !valid_nonce(id) {
        return None;
    }
    let fresh = || sent.elapsed() < Duration::from_secs(78);
    let result = if *name != profile || !fresh() || !matches!(*host, "claude.ai" | "claude.com") {
        0
    } else {
        match *kind {
            "login" => ask(
                "Открыть вход в minibrowser?",
                &format!(
                    "Claude Desktop запрашивает вход на {host}. Вкладка откроется в профиле «{name}». Продолжайте только в том случае, если вы сами начали вход."
                ),
                &["Отмена", "Открыть в minibrowser", "Открыть в контейнере"],
            ),
            "return" => ask(
                "Вернуться в Claude Desktop?",
                &format!(
                    "В профиле «{name}» завершён вход в Claude. Подтвердите возврат, если вы выбрали свой аккаунт."
                ),
                &["Отмена", "Вернуться в Claude Desktop"],
            ),
            _ => 0,
        }
    };
    let answer = match result {
        1 if fresh() => "yes",
        2 if fresh() => "local",
        _ => "cancel",
    };
    Some(format!("ANSWER {id} {answer}"))
}

fn menu(access: &Access, sound: &SoundMenu) -> muda::Result<Menu> {
    let close = MenuItem::with_id("close", "Закрыть окно", true, "CmdOrCtrl+W".parse().ok());
    let quit = MenuItem::with_id(
        "quit",
        "Завершить Claude Desktop",
        true,
        "CmdOrCtrl+Q".parse().ok(),
    );
    let app = Submenu::with_items(WINDOW, true, &[&P::hide(None), &P::separator(), &quit])?;
    let edit = Submenu::new("Правка", true);
    for (key, title) in [
        ("z", "Отменить"),
        ("y", "Повторить"),
        ("x", "Вырезать"),
        ("c", "Копировать"),
        ("v", "Вставить"),
        ("a", "Выбрать всё"),
        ("f", "Найти"),
        ("r", "Обновить"),
        ("l", "Адресная строка"),
        ("t", "Новая вкладка"),
    ] {
        edit.append(&MenuItem::with_id(
            key,
            title,
            true,
            format!("CmdOrCtrl+{key}").parse().ok(),
        ))?;
    }
    let login = Submenu::with_items(
        "Вход",
        true,
        &[
            &MenuItem::with_id("open", "Открыть Claude в minibrowser", true, None),
            &MenuItem::with_id("help", "Как войти через браузер", true, None),
        ],
    )?;
    let window = Submenu::with_items("Окно", true, &[&close, &P::minimize(None), &P::fullscreen(None)])?;
    Menu::with_items(&[&app, &edit, &login, &sound.menu()?, &access.menu()?, &window])
}

fn backend(args: &[String], events: Events, scale: u8) -> Result<mpsc::SyncSender<Input>, String> {
    let mut child = crate::self_command()?
        .arg("--desktop-backend")
        .args(args)
        .env("MINIBROWSER_DESKTOP_SCALE", scale.to_string())
        .current_dir(dirs::home_dir().ok_or(INVALID)?)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| BROKEN)?;
    let mut input = child.stdin.take().ok_or(BROKEN)?;
    let output = child.stdout.take().ok_or(BROKEN)?;
    let (send, lines) = mpsc::sync_channel::<Input>(16);
    std::thread::spawn(move || {
        for command in lines {
            if command.write_to(&mut input).is_err() {
                break;
            }
        }
    });
    std::thread::spawn(move || {
        for line in BufReader::new(output).lines().map_while(Result::ok) {
            if events.send_event(Event::Line(line, Instant::now())).is_err() {
                break;
            }
        }
        let _ = events.send_event(Event::Stopped);
        let _ = child.wait();
    });
    Ok(send)
}

struct App {
    window: Window,
    scale: u8,
    picker: WebView,
    display: Option<Display>,
    events: Events,
    input: Option<mpsc::SyncSender<Input>>,
    profile_rows: Vec<Row>,
    access: Access,
    sound: SoundMenu,
}

impl App {
    fn line(&mut self, line: &str, sent: Instant) -> Result<Option<String>, String> {
        let (kind, arg) = line.split_once(' ').unwrap_or((line, ""));
        match kind {
            "CHOOSE" if self.display.is_none() => {
                let rows: Vec<Row> = serde_json::from_str(arg).map_err(|_| INVALID)?;
                if rows.is_empty() {
                    return Err(INVALID.into());
                }
                let previous = NSUserDefaults::standardUserDefaults()
                    .stringForKey(&NSString::from_str("LastProfile"))
                    .map(|s| s.to_string());
                let index = rows
                    .iter()
                    .position(|r| previous.as_ref() == Some(&r.store_id))
                    .unwrap_or(0);
                self.picker
                    .evaluate_script(&format!("choose({},{index})", crate::js(&rows)))
                    .map_err(|_| INVALID)?;
                self.profile_rows = rows;
            }
            "SETUP" if self.display.is_none() => {
                let choice = ask(
                    "Установить недостающие компоненты Desktop?",
                    "Проверим Podman и GnuPG. Если нужно, установим их через Homebrew и создадим локальную машину Podman без прав root. Если Homebrew нет, его установщик откроется в Терминале.",
                    &["Отмена", "Продолжить"],
                );
                return Ok(Some(if choice == 1 { "prepare" } else { "skip" }.into()));
            }
            "UPDATE" if self.display.is_none() => return offer(arg).map(Some),
            "PROFILE" => {
                crate::profile::validate_name(arg)?;
                self.access.profile = arg.to_owned();
            }
            "MAC-HOME" => self.access.home(arg),
            "SPEAKERS" | "MIC" => self.sound.update(kind, arg, &self.events),
            "TOOLS" => self.access.tools(arg),
            "ASK" => return Ok(oauth(arg, &self.access.profile, sent)),
            "CONFIRM" => return Ok(self.access.confirm(arg, sent)),
            "SNAPSHOT" => return Ok(self.access.snapshot(arg, sent, self.events.clone())),
            "STATUS" => {
                let _ = self
                    .picker
                    .evaluate_script(&format!("statusText({})", crate::js(arg)));
            }
            "NOTICE" => message(arg),
            "ERROR" => return Err(arg.to_owned()),
            "RETURNED" => {
                crate::macos::activate_self();
                self.window.set_minimized(false);
                self.window.set_focus();
            }
            "URL" if self.display.is_none() => {
                self.display = Some(Display::new(&self.window, self.events.clone(), arg, self.scale)?);
                let events = self.events.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_secs(30));
                    let _ = events.send_event(Event::RenderTimeout);
                });
            }
            _ => {}
        }
        Ok(None)
    }

    fn menu(&mut self, id: &str) -> Option<Input> {
        match id {
            "open" if self.display.as_ref().is_some_and(|d| d.ready) => {
                return Some(Input::Line("PROFILE".into()));
            }
            "speaker" | "microphone" if self.display.as_ref().is_some_and(|d| d.ready) => {
                return self.sound.action(id);
            }
            "help" => message(
                "Нажмите Continue with Google в Claude Desktop и подтвердите «Открыть в minibrowser». Проверьте аккаунт и подтвердите возврат в приложение.\n\nДля входа по почте откройте ссылку из письма в выбранном профиле minibrowser и введите полученный код в Claude Desktop.",
            ),
            s if s.len() == 1 => {
                if let Some(display) = &self.display {
                    match display.shortcut(s) {
                        Ok(png) => return png.map(Input::Png),
                        Err(error) => message(error),
                    }
                }
            }
            _ => return self.access.action(id).map(Input::Line),
        }
        None
    }

    fn event(&mut self, event: Event) -> Result<bool, String> {
        let reply = match event {
            Event::Ready => None,
            Event::Menu(id) if id == "quit" || id == "close" => return Ok(false),
            Event::Menu(id) => self.menu(&id),
            Event::MicrophonePermission(id, grant) => {
                if let Some(tx) = self.input.as_ref() {
                    self.sound.permission(id, grant, tx, &self.events);
                }
                None
            }
            Event::MicLevel(id, peak) => {
                self.sound.level(id, peak);
                None
            }
            Event::Line(line, _) if matches!(line.as_str(), "EXIT" | "WINDOW-CLOSED") => return Ok(false),
            Event::Line(line, sent) => self.line(&line, sent)?.map(Input::Line),
            Event::Captured(id, frame) => self.access.preview(&id, frame).map(Input::Line),
            Event::Select(raw) if self.display.is_none() && !self.profile_rows.is_empty() => {
                let (command, id) = selected(&self.profile_rows, &raw).ok_or(INVALID)?;
                self.profile_rows.clear();
                // SAFETY: Both strings are ordinary property-list values.
                unsafe {
                    NSUserDefaults::standardUserDefaults()
                        .setObject_forKey(Some(&NSString::from_str(&id)), &NSString::from_str("LastProfile"));
                }
                Some(Input::Line(command))
            }
            Event::Select(_) => None,
            Event::Filtered => {
                self.display.as_ref().ok_or(INVALID)?.load()?;
                None
            }
            Event::Loaded => {
                self.display.as_mut().ok_or(INVALID)?.show()?;
                let _ = self.picker.set_visible(false);
                None
            }
            Event::RenderTimeout if self.display.as_ref().is_some_and(|d| d.ready) => None,
            Event::RenderTimeout | Event::ViewFailed => {
                return Err("Не удалось открыть защищённое локальное окно Claude Desktop.".into());
            }
            Event::Stopped => return Err(BROKEN.into()),
        };
        if let Some(command) = reply {
            self.input
                .as_ref()
                .ok_or(BROKEN)?
                .send(command)
                .map_err(|_| BROKEN)?;
        }
        self.window
            .set_title(&format!("{}{}", self.access.title(), self.sound.title()));
        Ok(true)
    }

    fn resize(&self) {
        let _ = self.picker.set_bounds(bounds(&self.window));
        if let Some(display) = &self.display {
            let _ = display.web.set_bounds(bounds(&self.window));
        }
    }
}

pub fn run(args: &[String]) -> Result<(), String> {
    let args = args.to_owned();
    if !args.is_empty()
        && !matches!(args.as_slice(), [flag, name, store] if flag=="--profile"
        && crate::profile::validate_name(name).is_ok() && uuid::Uuid::parse_str(store).is_ok())
    {
        return Err(INVALID.into());
    }
    let event_loop = EventLoopBuilder::<Event>::with_user_event().build();
    let events = event_loop.create_proxy();
    let access = Access::new();
    let sound = SoundMenu::new();
    let menu = menu(&access, &sound).map_err(|_| "Не удалось создать меню Claude Desktop.")?;
    menu.init_for_nsapp();
    let commands = events.clone();
    muda::MenuEvent::set_event_handler(Some(Arc::new(move |ev: muda::MenuEvent| {
        let _ = commands.send_event(Event::Menu(ev.id().0.clone()));
    })));
    let size = event_loop
        .primary_monitor()
        .map(|m| m.size().to_logical::<f64>(m.scale_factor()))
        .unwrap_or(LogicalSize::new(1280., 900.));
    let window = WindowBuilder::new()
        .with_title(WINDOW)
        .with_inner_size(LogicalSize::new(
            (size.width - 50.).clamp(640., 1200.),
            (size.height - 100.).clamp(450., 820.),
        ))
        .with_min_inner_size(LogicalSize::new(640., 450.))
        .build(&event_loop)
        .map_err(|_| "Не удалось создать окно Claude Desktop.")?;
    crate::macos::set_desktop_icon();
    let select = events.clone();
    let ready = events.clone();
    let picker = WebViewBuilder::new()
        .with_bounds(bounds(&window))
        .with_incognito(true)
        .with_html(include_str!("mac_view/picker.html"))
        .with_navigation_handler(crate::desktop::local_navigation())
        .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
        .with_ipc_handler(move |req| {
            if req.body().len() <= 128 {
                let _ = select.send_event(Event::Select(req.into_body()));
            }
        })
        .with_on_page_load_handler(move |event, _| {
            if matches!(event, PageLoadEvent::Finished) {
                let _ = ready.send_event(Event::Ready);
            }
        })
        .build_as_child(&window)
        .map_err(|_| "Не удалось открыть выбор профиля.")?;
    // GTK and Electron fix their scale at startup. Keep a 2x backing store
    // even when moving between a Retina display and an external 1x screen.
    let scale = if window.available_monitors().any(|m| m.scale_factor() > 1.) {
        2
    } else {
        1
    };
    let mut app = App {
        window,
        scale,
        picker,
        events,
        access,
        sound,
        display: None,
        input: None,
        profile_rows: Vec::new(),
    };
    crate::macos::activate_self();

    let mut closing = false;
    event_loop.run(move |event, _, control| {
        let _keep_menu = &menu;
        if closing {
            *control = ControlFlow::Exit;
            return;
        }
        *control = ControlFlow::Wait;
        let result = match event {
            TaoEvent::UserEvent(Event::Ready) if app.input.is_none() => {
                backend(&args, app.events.clone(), app.scale).map(|tx| {
                    app.input = Some(tx);
                    true
                })
            }
            TaoEvent::UserEvent(event) => app.event(event),
            TaoEvent::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => Ok(false),
            TaoEvent::WindowEvent {
                event: WindowEvent::Resized(_) | WindowEvent::ScaleFactorChanged { .. },
                ..
            } => {
                app.resize();
                return;
            }
            _ => return,
        };
        if !matches!(result, Ok(true)) {
            // EOF is the backend lifetime signal. Never block AppKit on cleanup.
            closing = true;
            app.sound.stop();
            app.input.take();
            app.access.tools("off");
            app.display.take();
            if let Err(text) = result {
                message(&text);
            }
            app.window.set_visible(false);
            *control = ControlFlow::Exit;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_actions_only_select_a_backend_row() {
        let id = "1234567890abcdef1234567890abcdef";
        let rows = [Row {
            profile: "Demo".into(),
            store_id: id.into(),
            timezone: "UTC".into(),
            country: "US".into(),
            access: "ro".into(),
        }];
        let (line, _) = selected(&rows, r#"{"index":0,"mode":"ro"}"#).unwrap();
        assert_eq!(line, format!("SELECT Demo {id} ro"));
        for bad in [
            r#"{"index":1,"mode":"rw"}"#,
            r#"{"index":0,"mode":"rw\nTAB"}"#,
            r#"{"index":0,"mode":"ro","profile":"Other"}"#,
        ] {
            assert!(selected(&rows, bad).is_none());
        }
    }

    #[test]
    fn unrelated_profile_cannot_approve_login() {
        let id = "1234567890abcdef";
        assert_eq!(
            oauth(&format!("{id} login Other claude.ai"), "Demo", Instant::now()),
            Some(format!("ANSWER {id} cancel"))
        );
        assert!(oauth("bad login Demo claude.ai", "Demo", Instant::now()).is_none());
    }
}
