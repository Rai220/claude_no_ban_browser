//! Окно профиля: панель (адрес, закладки, пароли, настройки) и страница.

use crate::identity::{self, Identity};
use crate::passwords::{Credential, PasswordStore};
use crate::profile::{Bookmark, Profile, ProfileLock, Session};
use crate::proxy::ProxySettings;
use crate::tunnel::Tunnel;
use crate::{ENV_IDENTITY, chrome, geoip, js, menu, spawn_launcher, spawn_profile};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::window::{Window, WindowBuilder};
use wry::dpi::{LogicalPosition, LogicalSize};
use wry::{NewWindowResponse, PageLoadEvent, Rect, WebView, WebViewBuilder};

const UI_HTML: &str = include_str!("ui.html");
const INJECT_JS: &str = include_str!("inject.js");
const TOOLBAR_HEIGHT: f64 = 44.0;
const PROXY_CHECK_INTERVAL: Duration = Duration::from_secs(5);
/// Как часто перепроверять страну внешнего IP (у ротируемых прокси IP меняется).
const GEOIP_RECHECK_INTERVAL: Duration = Duration::from_secs(10 * 60);
/// Пауза между повторами, если страна не совпала или сервис не ответил.
const GEOIP_RETRY_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug)]
enum UserEvent {
    ToolbarIpc(String),
    ContentIpc { frame_url: String, body: String },
    PageLoad { started: bool, url: String },
    Title(String),
    OpenUrl(String),
    /// Результат проверки сети: Ok(внешний IP, если проверялся) или причина блокировки.
    NetStatus(Result<NetOk, String>),
    Menu(String),
    /// Лаунчер просит показать окно (профиль уже открыт).
    Activate,
}

/// Сеть в порядке: каким прокси пользоваться WebKit и какой внешний IP.
#[derive(Debug, Clone, PartialEq)]
struct NetOk {
    /// Для SSH — локальный SOCKS5 туннеля, иначе прокси профиля.
    proxy: ProxySettings,
    exit: Option<geoip::ExitInfo>,
}

#[derive(Clone, PartialEq)]
enum NetState {
    Checking,
    Ok,
    Down(String),
}

struct App {
    window: Window,
    toolbar: WebView,
    content: Option<WebView>,
    profile: Profile,
    passwords: PasswordStore,
    bookmarks: Vec<Bookmark>,
    events: EventLoopProxy<UserEvent>,
    /// Разрешена ли сейчас навигация в контентном webview (false, когда прокси лежит).
    net_allowed: Arc<AtomicBool>,
    net: NetState,
    recheck: Option<mpsc::Sender<()>>,
    exit_info: Option<geoip::ExitInfo>,
    /// Прокси, с которым создан/создаётся контентный webview.
    effective_proxy: Option<ProxySettings>,
    /// SSH-туннель профиля (общий с потоком-сторожем).
    tunnel: Arc<std::sync::Mutex<Option<Tunnel>>>,
    toolbar_h: f64,
    toolbar_full: bool,
    last_url: String,
    title: String,
    pending_cred: Option<(String, Credential)>,
    /// Блокировка профиля; отпускается перед перезапуском окна.
    lock: Option<ProfileLock>,
}

// ---------------------------------------------------------------- утилиты

/// Origin (scheme://host:port) для http/https; для остального — None.
fn origin_of(u: &str) -> Option<String> {
    let url = url::Url::parse(u).ok()?;
    matches!(url.scheme(), "http" | "https").then(|| url.origin().ascii_serialization())
}

/// Превращает ввод в адресной строке в URL: адрес или поисковый запрос.
pub fn normalize_input(input: &str) -> String {
    let s = input.trim();
    if s.is_empty() {
        return String::new();
    }
    if s.contains("://") || s.starts_with("about:") || s.starts_with("data:") {
        return s.to_string();
    }
    let looks_like_host = !s.contains(char::is_whitespace)
        && (s.contains('.') || s.starts_with("localhost") || s.contains(':'));
    if looks_like_host {
        let local = s.starts_with("localhost") || s.starts_with("127.");
        return format!("{}://{s}", if local { "http" } else { "https" });
    }
    let q: String = url::form_urlencoded::byte_serialize(s.as_bytes()).collect();
    format!("https://duckduckgo.com/?q={q}")
}

fn macos_major_version() -> Option<u32> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let out = std::process::Command::new("sw_vers")
        .arg("-productVersion")
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .split('.')
        .next()?
        .parse()
        .ok()
}

/// Сторож сети (fail-closed). Каждые 5 с проверяет, что прокси отвечает; при
/// подключении, затем раз в 10 минут — что внешний IP находится в стране профиля.
/// Пока проверки не пройдены, страницы не загружаются.
fn start_net_guard(
    proxy: ProxySettings,
    country: Option<String>,
    tunnel: Arc<std::sync::Mutex<Option<Tunnel>>>,
    events: EventLoopProxy<UserEvent>,
) -> mpsc::Sender<()> {
    use std::time::Instant;
    let (tx, rx) = mpsc::channel::<()>();
    std::thread::spawn(move || {
        // Результат последней проверки IP, время следующей и прокси, через который проверяли.
        let mut geo: Result<Option<geoip::ExitInfo>, String> = Ok(None);
        let mut next_geo = Instant::now();
        let mut geo_via: Option<ProxySettings> = None;
        let mut forced = false;
        loop {
            // 1. Путь до сети: SSH-туннель (поднять/проверить/переподнять) или прокси.
            let path: Result<ProxySettings, String> = if proxy.is_ssh() {
                let mut slot = tunnel.lock().unwrap();
                match slot.as_mut() {
                    Some(t) => t.ensure(),
                    None => Tunnel::acquire(&proxy).map(|t| {
                        let port = t.port;
                        *slot = Some(t);
                        port
                    }),
                }
                .map(ProxySettings::local_socks)
            } else {
                proxy.check().map(|()| proxy.clone())
            };
            // 2. Страна внешнего IP — через тот же путь.
            let status = match path {
                Err(e) => {
                    next_geo = Instant::now(); // сеть вернётся — сразу перепроверить IP
                    Err(e)
                }
                Ok(via) => {
                    if let Some(cc) = &country
                        && (forced || Instant::now() >= next_geo || geo_via.as_ref() != Some(&via))
                    {
                        geo = geoip::verify(&via, cc).map(Some);
                        let wait = if geo.is_ok() { GEOIP_RECHECK_INTERVAL } else { GEOIP_RETRY_INTERVAL };
                        next_geo = Instant::now() + wait;
                        geo_via = Some(via.clone());
                    }
                    geo.clone().map(|exit| NetOk { proxy: via, exit })
                }
            };
            if events.send_event(UserEvent::NetStatus(status)).is_err() {
                return; // цикл событий завершён
            }
            forced = match rx.recv_timeout(PROXY_CHECK_INTERVAL) {
                Ok(()) => true,
                Err(mpsc::RecvTimeoutError::Timeout) => false,
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
            };
        }
    });
    tx
}

fn parse_json<T: serde::de::DeserializeOwned>(v: &Value) -> Result<T, String> {
    serde_json::from_value(v.clone()).map_err(|e| format!("неверные данные: {e}"))
}

// ---------------------------------------------------------------- App

impl App {
    fn sizes(&self) -> (f64, f64) {
        let s = self
            .window
            .inner_size()
            .to_logical::<f64>(self.window.scale_factor());
        (s.width, s.height)
    }

    fn content_rect(&self) -> Rect {
        let (w, h) = self.sizes();
        let top = if self.toolbar_full { h } else { self.toolbar_h.min(h) };
        Rect {
            position: LogicalPosition::new(0.0, top).into(),
            size: LogicalSize::new(w, (h - top).max(0.0)).into(),
        }
    }

    fn layout(&self) {
        let (w, h) = self.sizes();
        let th = if self.toolbar_full { h } else { self.toolbar_h.min(h) };
        let _ = self.toolbar.set_bounds(Rect {
            position: LogicalPosition::new(0.0, 0.0).into(),
            size: LogicalSize::new(w, th).into(),
        });
        if let Some(c) = &self.content {
            let _ = c.set_bounds(self.content_rect());
        }
    }

    fn ui(&self, script: String) {
        let _ = self.toolbar.evaluate_script(&script);
    }

    fn toast(&self, text: &str, is_err: bool) {
        self.ui(format!("ui.toast({}, {})", js(text), is_err));
    }

    fn push_profile_badge(&self) {
        let state = if self.profile.proxy.is_direct() {
            "direct"
        } else {
            match self.net {
                NetState::Ok => "ok",
                NetState::Down(_) => "bad",
                NetState::Checking => "",
            }
        };
        let mut text = self.profile.proxy.display();
        if let Some(id) = &self.profile.identity {
            text = format!("{} {} · {text}", identity::flag(&id.country), id.country);
        }
        if let (Some(x), NetState::Ok) = (&self.exit_info, &self.net) {
            text = format!("{text} · IP {} ({})", x.ip, x.country);
        }
        self.ui(format!(
            "ui.setProfile({}, {}, {})",
            js(&self.profile.name),
            js(text),
            js(state)
        ));
    }

    fn push_net_state(&self) {
        let why = match &self.net {
            NetState::Ok => Value::Null,
            NetState::Checking => json!(if self.profile.proxy.is_ssh() {
                "поднимаю SSH-туннель и проверяю страну внешнего IP…"
            } else {
                "проверка прокси и страны внешнего IP…"
            }),
            NetState::Down(e) => json!(e),
        };
        self.ui(format!("ui.setBlocked({why})"));
        self.push_profile_badge();
    }

    fn push_bookmarks(&self) {
        self.ui(format!(
            "ui.bookmarks({}, {})",
            js(&self.bookmarks),
            js(&self.last_url)
        ));
    }

    fn save_session(&self) {
        let (w, h) = self.sizes();
        let s = Session {
            url: self.last_url.starts_with("http").then(|| self.last_url.clone()),
            width: Some(w),
            height: Some(h),
        };
        let _ = self.profile.save_session(&s);
    }

    fn build_content(&self, url: &str) -> wry::Result<WebView> {
        let ev = self.events.clone();
        let ipc = move |req: wry::http::Request<String>| {
            let frame_url = req.uri().to_string();
            let _ = ev.send_event(UserEvent::ContentIpc {
                frame_url,
                body: req.into_body(),
            });
        };
        let ev = self.events.clone();
        let on_load = move |e: PageLoadEvent, url: String| {
            let started = matches!(e, PageLoadEvent::Started);
            let _ = ev.send_event(UserEvent::PageLoad { started, url });
        };
        let ev = self.events.clone();
        let on_title = move |t: String| {
            let _ = ev.send_event(UserEvent::Title(t));
        };
        let ev = self.events.clone();
        let on_new_window = move |url: String, _f| {
            // Без вкладок: target=_blank и window.open открываются в этом же окне.
            let _ = ev.send_event(UserEvent::OpenUrl(url));
            NewWindowResponse::Deny
        };
        let allowed = self.net_allowed.clone();
        let on_navigate = move |url: String| {
            let scheme = url.split(':').next().unwrap_or("").to_ascii_lowercase();
            match scheme.as_str() {
                "http" | "https" => allowed.load(Ordering::SeqCst),
                "about" | "data" | "blob" => true,
                _ => false, // file:, сторонние схемы приложений и т.п.
            }
        };

        let mut b = WebViewBuilder::new()
            .with_bounds(self.content_rect())
            .with_url(url)
            .with_ipc_handler(ipc)
            .with_on_page_load_handler(on_load)
            .with_document_title_changed_handler(on_title)
            .with_new_window_req_handler(on_new_window)
            .with_navigation_handler(on_navigate)
            .with_back_forward_navigation_gestures(true)
            .with_user_agent(self.user_agent());

        // Представляемся Chrome: UA, navigator.vendor/userAgentData, window.chrome.
        b = b.with_initialization_script_for_main_only(
            chrome::script(&self.user_agent(), !self.profile.proxy.is_direct()),
            false,
        );

        // Подмена страны/языка/пояса/геопозиции — во всех фреймах, до скриптов страницы.
        if let Some(id) = &self.profile.identity {
            b = b.with_initialization_script_for_main_only(identity::spoof_script(id), false);
        }
        b = b.with_initialization_script(INJECT_JS);

        // Cookies/кэш/localStorage — в каталоге профиля (profiles/<имя>/web).
        #[cfg(target_os = "macos")]
        {
            use wry::{WebViewBuilderExtDarwin, WebViewBuilderExtMacos};
            match crate::macos::webview_config_in(&self.profile.web_dir()) {
                Some(config) => b = b.with_webview_configuration(config),
                None => {
                    eprintln!("WebKit не поддерживает свою папку данных — хранилище в ~/Library/WebKit");
                    b = b.with_data_store_identifier(self.profile.store_identifier());
                }
            }
        }
        if let Some(p) = self.effective_proxy.as_ref().and_then(ProxySettings::to_wry) {
            b = b.with_proxy_config(p);
        }
        b.build_as_child(&self.window)
    }

    /// Флаг страны профиля (или, без подмены, страны внешнего IP) — первым в заголовке,
    /// чтобы окна разных профилей нельзя было перепутать.
    fn window_title(profile: &Profile, exit: Option<&geoip::ExitInfo>, page: &str) -> String {
        let country = profile
            .identity
            .as_ref()
            .map(|i| i.country.clone())
            .or_else(|| exit.map(|x| x.country.clone()))
            .unwrap_or_default();
        let flag = identity::flag(&country);
        let page = if page.trim().is_empty() { "minibrowser" } else { page.trim() };
        let prefix = if flag.is_empty() { String::new() } else { format!("{flag} ") };
        format!("{prefix}[{}] {page}", profile.name)
    }

    fn update_title(&self) {
        let t = Self::window_title(&self.profile, self.exit_info.as_ref(), &self.title);
        self.window.set_title(&t);
    }

    fn user_agent(&self) -> String {
        self.profile.user_agent.clone().unwrap_or_else(chrome::user_agent)
    }

    /// Выгружает страницу полностью — никакой сетевой активности, пока прокси лежит.
    fn kill_content(&mut self) {
        self.net_allowed.store(false, Ordering::SeqCst);
        if let Some(c) = self.content.take() {
            if let Ok(u) = c.url()
                && u.starts_with("http")
            {
                self.last_url = u;
            }
            let _ = c.load_url("about:blank");
            drop(c);
        }
        self.ui("ui.setLoading(false)".into());
    }

    fn ensure_content(&mut self) {
        if self.content.is_some() || self.net != NetState::Ok {
            return;
        }
        self.net_allowed.store(true, Ordering::SeqCst);
        match self.build_content(&self.last_url.clone()) {
            Ok(c) => {
                let _ = c.focus();
                self.content = Some(c);
            }
            Err(e) => self.toast(&format!("не удалось создать webview: {e}"), true),
        }
    }

    fn set_net(&mut self, state: NetState) {
        if self.net == state {
            return;
        }
        self.net = state;
        match self.net {
            NetState::Ok => self.ensure_content(),
            _ => self.kill_content(),
        }
        self.push_net_state();
    }

    fn navigate(&mut self, url: String) {
        if url.is_empty() {
            return;
        }
        self.last_url = url.clone();
        self.ui(format!("ui.setUrl({})", js(&url)));
        match &self.content {
            Some(c) => {
                let _ = c.load_url(&url);
            }
            None => self.toast("Сеть заблокирована: прокси профиля недоступен", true),
        }
    }

    fn content_eval(&self, script: &str) {
        if let Some(c) = &self.content {
            let _ = c.evaluate_script(script);
        }
    }

    /// Сохраняет новые настройки профиля и перезапускает окно (прокси и языки
    /// применяются только при создании процесса/хранилища WebKit).
    fn apply_profile_and_restart(&mut self, msg: &Value) -> Result<(), String> {
        let identity: Option<Identity> = parse_json(&msg["identity"])?;
        if let Some(i) = &identity {
            i.validate()?;
        }
        let mut prof = self.profile.clone();
        prof.identity = identity;
        prof.save()?;
        self.save_session();
        self.lock = None; // иначе новый процесс не сможет захватить профиль
        if let Err(e) = spawn_profile(&self.profile.name) {
            self.lock = self.profile.lock().ok();
            return Err(e);
        }
        std::process::exit(0);
    }

    // ------------------------------------------------ события

    fn on_toolbar(&mut self, body: &str) {
        let Ok(msg) = serde_json::from_str::<Value>(body) else {
            return;
        };
        let s = |k: &str| msg.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let idx = msg.get("i").and_then(Value::as_u64).map(|i| i as usize);
        match s("cmd").as_str() {
            "ready" => {
                self.push_net_state();
                self.push_bookmarks();
                self.ui(format!("ui.setUrl({})", js(&self.last_url)));
            }
            "height" => {
                let h = msg.get("h").and_then(Value::as_f64).unwrap_or(TOOLBAR_HEIGHT);
                self.toolbar_full = h < 0.0;
                self.toolbar_h = h.max(TOOLBAR_HEIGHT);
                self.layout();
            }
            "go" => self.navigate(normalize_input(&s("input"))),
            "home" => self.navigate(self.profile.home.clone()),
            "back" => self.content_eval("history.back()"),
            "forward" => self.content_eval("history.forward()"),
            "stop" => self.content_eval("window.stop()"),
            "reload" => {
                if let Some(c) = &self.content {
                    let _ = c.reload();
                }
            }
            "recheck" => {
                if let Some(tx) = &self.recheck {
                    let _ = tx.send(());
                }
            }

            // ---- закладки ----
            "bm_toggle" => {
                let url = self.last_url.clone();
                if !url.starts_with("http") {
                    return;
                }
                if let Some(pos) = self.bookmarks.iter().position(|b| b.url == url) {
                    self.bookmarks.remove(pos);
                } else {
                    let title = if self.title.trim().is_empty() { url.clone() } else { self.title.clone() };
                    self.bookmarks.push(Bookmark { title, url });
                }
                if let Err(e) = self.profile.save_bookmarks(&self.bookmarks) {
                    self.toast(&format!("Не удалось сохранить закладки: {e}"), true);
                }
                self.push_bookmarks();
            }
            "bm_open" => {
                if let Some(b) = idx.and_then(|i| self.bookmarks.get(i)) {
                    self.navigate(b.url.clone());
                }
            }
            "bm_delete" => {
                if let Some(i) = idx.filter(|&i| i < self.bookmarks.len()) {
                    self.bookmarks.remove(i);
                    let _ = self.profile.save_bookmarks(&self.bookmarks);
                    self.push_bookmarks();
                }
            }

            // ---- пароли ----
            "pw_list" => self.ui(format!("ui.passwords({})", js(self.passwords.index()))),
            "pw_reveal" => {
                let (origin, user) = (s("origin"), s("user"));
                if let Some(c) = self
                    .passwords
                    .get(&origin)
                    .into_iter()
                    .find(|c| c.username == user)
                {
                    self.ui(format!(
                        "ui.revealed({}, {}, {})",
                        js(&origin),
                        js(&user),
                        js(&c.password)
                    ));
                }
            }
            "pw_delete" => {
                if let Err(e) = self.passwords.delete(&s("origin"), &s("user")) {
                    self.toast(&format!("Ошибка удаления: {e}"), true);
                }
                self.ui(format!("ui.passwords({})", js(self.passwords.index())));
            }
            "pw_save_yes" => {
                if let Some((origin, cred)) = self.pending_cred.take() {
                    match self.passwords.save(&origin, cred) {
                        Ok(()) => self.toast(&format!("Пароль для {origin} сохранён"), false),
                        Err(e) => self.toast(&format!("Не удалось сохранить пароль: {e}"), true),
                    }
                }
            }
            "pw_save_no" => self.pending_cred = None,

            // ---- профили ----
            "prof_list" => {
                let presets: Vec<Value> = identity::presets()
                    .into_iter()
                    .map(|(name, id)| json!({ "name": name, "identity": id }))
                    .collect();
                let cur = json!({
                    "name": self.profile.name,
                    "proxy_text": self.profile.proxy.display(),
                    "identity": self.profile.identity,
                });
                self.ui(format!("ui.profiles({cur}, {})", js(presets)));
            }
            "prof_apply" => {
                if let Err(e) = self.apply_profile_and_restart(&msg) {
                    self.toast(&format!("Ошибка: {e}"), true);
                }
            }
            "open_launcher" => {
                if let Err(e) = spawn_launcher() {
                    self.toast(&e, true);
                }
            }
            _ => {}
        }
    }

    fn on_content(&mut self, frame_url: &str, body: &str) {
        let Ok(msg) = serde_json::from_str::<Value>(body) else {
            return;
        };
        let Some(content) = &self.content else { return };
        // Origin берём из URL фрейма, приславшего сообщение (его задаёт WebKit, а не
        // страница), и требуем совпадения с документом верхнего уровня —
        // так iframe чужого сайта не сможет выманить пароль.
        let page_url = content.url().unwrap_or_default();
        let (Some(origin), Some(page_origin)) = (origin_of(frame_url), origin_of(&page_url))
        else {
            return;
        };
        if origin != page_origin {
            return;
        }
        match msg.get("t").and_then(Value::as_str) {
            Some("cred") => {
                let cred = Credential {
                    username: msg["u"].as_str().unwrap_or("").to_string(),
                    password: msg["p"].as_str().unwrap_or("").to_string(),
                };
                if cred.password.is_empty() || self.passwords.is_known(&origin, &cred) {
                    return;
                }
                self.ui(format!("ui.askSave({}, {})", js(&origin), js(&cred.username)));
                self.pending_cred = Some((origin, cred));
            }
            Some("need_fill") => {
                if let Some(c) = self.passwords.get(&origin).into_iter().next() {
                    let _ = content.evaluate_script(&format!(
                        "window.__mbFill && window.__mbFill({}, {})",
                        js(&c.username),
                        js(&c.password)
                    ));
                }
            }
            Some("loc") => {
                self.last_url = page_url;
                self.push_bookmarks();
                self.ui(format!("ui.setUrl({})", js(&self.last_url)));
            }
            _ => {}
        }
    }

    fn handle(&mut self, ev: UserEvent) {
        if std::env::var_os("MINIBROWSER_DEBUG").is_some() {
            eprintln!("[{}] {ev:?}", self.profile.name);
        }
        match ev {
            UserEvent::ToolbarIpc(body) => self.on_toolbar(&body),
            UserEvent::ContentIpc { frame_url, body } => self.on_content(&frame_url, &body),
            UserEvent::PageLoad { started, url } => {
                if url.starts_with("http") {
                    self.last_url = url.clone();
                }
                self.ui(format!("ui.setUrl({}); ui.setLoading({started})", js(&url)));
                if !started {
                    self.push_bookmarks();
                    self.save_session(); // сессия пишется после каждой загрузки — переживёт и сбой
                }
            }
            UserEvent::Title(t) => {
                self.title = t.clone();
                self.update_title();
            }
            UserEvent::OpenUrl(url) => self.navigate(url),
            UserEvent::Activate => {
                self.window.set_minimized(false);
                self.window.set_visible(true);
                self.window.set_focus();
                crate::macos::activate_self();
            }
            UserEvent::NetStatus(r) => {
                let changed_ip = matches!(&r, Ok(x) if x.exit != self.exit_info);
                if let Ok(ok) = &r {
                    self.exit_info = ok.exit.clone();
                    if self.effective_proxy.as_ref() != Some(&ok.proxy) {
                        // Туннель переподнялся на другом порту — webview пересоздаётся
                        // (прокси WebKit задаётся только при создании).
                        self.effective_proxy = Some(ok.proxy.clone());
                        if self.content.is_some() {
                            self.kill_content();
                            self.ensure_content();
                        }
                    }
                }
                self.set_net(match r {
                    Ok(_) => NetState::Ok,
                    Err(e) => NetState::Down(e),
                });
                if changed_ip {
                    self.push_profile_badge();
                    self.update_title();
                }
            }
            UserEvent::Menu(id) => match id.as_str() {
                "focus_addr" => {
                    let _ = self.toolbar.focus();
                    self.ui("ui.focusAddr()".into());
                }
                "bookmark" => self.on_toolbar(r#"{"cmd":"bm_toggle"}"#),
                "reload" => self.on_toolbar(r#"{"cmd":"reload"}"#),
                "back" => self.on_toolbar(r#"{"cmd":"back"}"#),
                "forward" => self.on_toolbar(r#"{"cmd":"forward"}"#),
                "profiles" => self.on_toolbar(r#"{"cmd":"open_launcher"}"#),
                _ => {}
            },
        }
    }

    fn on_close(&self) {
        self.save_session();
        // Отпустить туннель: ssh гаснет, если им не пользуются другие окна.
        if let Some(t) = self.tunnel.lock().unwrap().take() {
            t.release();
        }
    }
}

/// На macOS WebKit берёт navigator.language и Accept-Language из настроек
/// процесса, поэтому перезапускаем себя с -AppleLanguages/-AppleLocale профиля.
#[cfg(target_os = "macos")]
pub fn reexec_with_identity(profile: &Profile, url: &Option<String>) {
    use std::os::unix::process::CommandExt;
    let Some(id) = &profile.identity else { return };
    if std::env::var(ENV_IDENTITY).is_ok_and(|v| v == profile.name) {
        return;
    }
    let Ok(exe) = std::env::current_exe() else { return };
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--profile").arg(&profile.name);
    if let Some(u) = url {
        cmd.arg(u);
    }
    cmd.args(id.apple_args())
        .env(ENV_IDENTITY, &profile.name)
        .env("TZ", &id.timezone);
    let err = cmd.exec(); // возвращается только при ошибке
    eprintln!("не удалось применить язык профиля: {err}");
}

#[cfg(not(target_os = "macos"))]
pub fn reexec_with_identity(_: &Profile, _: &Option<String>) {}

/// Открывает окно профиля в этом процессе (возвращается только при ошибке).
pub fn run(profile: Profile, url: Option<String>) -> Result<(), String> {
    // Прокси обязателен — без него окно не открывается.
    profile.validate()?;
    let lock = profile.lock()?;
    // Cookies и кэш прежних версий — из ~/Library/WebKit в каталог профиля.
    #[cfg(target_os = "macos")]
    if crate::macos::custom_store_supported()
        && let Err(e) = profile.migrate_legacy_store()
    {
        eprintln!("данные сайтов не перенесены: {e}");
    }
    let session = profile.load_session();

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let events = event_loop.create_proxy();

    let menu = menu::build(true);
    #[cfg(target_os = "macos")]
    menu.init_for_nsapp();
    crate::macos::set_app_icon();
    {
        let ev = events.clone();
        muda::MenuEvent::set_event_handler(Some(Arc::new(move |e: muda::MenuEvent| {
            let _ = ev.send_event(UserEvent::Menu(e.id().0.clone()));
        })));
    }

    let (w, h) = (
        session.width.unwrap_or(1200.0).clamp(480.0, 6000.0),
        session.height.unwrap_or(800.0).clamp(360.0, 4000.0),
    );
    let window = WindowBuilder::new()
        .with_title(App::window_title(&profile, None, ""))
        .with_inner_size(tao::dpi::LogicalSize::new(w, h))
        .build(&event_loop)
        .expect("не удалось создать окно");

    let toolbar = {
        let ev = events.clone();
        WebViewBuilder::new()
            .with_bounds(Rect {
                position: LogicalPosition::new(0.0, 0.0).into(),
                size: LogicalSize::new(w, TOOLBAR_HEIGHT).into(),
            })
            .with_html(UI_HTML)
            // Свои страницы ничего не хранят — ничего и не пишется в ~/Library/WebKit.
            .with_incognito(true)
            .with_ipc_handler(move |req: wry::http::Request<String>| {
                let _ = ev.send_event(UserEvent::ToolbarIpc(req.into_body()));
            })
            // Интерфейс браузера никогда не уходит в сеть.
            .with_navigation_handler(|url| url.starts_with("about:"))
            .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
            .build_as_child(&window)
            .expect("не удалось создать панель")
    };

    // При открытии окна — домашняя страница (myip.com: видно IP и страну выхода).
    // Запросы лаунчера «показать окно» (кнопка «Открыть» у уже открытого профиля).
    {
        let ev = events.clone();
        let p = profile.clone();
        let _ = p.take_activate_request(); // старый запрос, оставшийся с прошлого раза
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(250));
                if p.take_activate_request() && ev.send_event(UserEvent::Activate).is_err() {
                    return;
                }
            }
        });
    }

    let start_url = url.unwrap_or_else(|| profile.home.clone());
    let mut app = App {
        window,
        toolbar,
        content: None,
        passwords: PasswordStore::open(&profile),
        bookmarks: profile.load_bookmarks(),
        events: events.clone(),
        net_allowed: Arc::new(AtomicBool::new(false)),
        net: NetState::Checking,
        recheck: None,
        exit_info: None,
        effective_proxy: None,
        tunnel: Arc::new(std::sync::Mutex::new(None)),
        toolbar_h: TOOLBAR_HEIGHT,
        toolbar_full: false,
        last_url: start_url,
        title: String::new(),
        pending_cred: None,
        lock: Some(lock),
        profile,
    };

    let country = app.profile.identity.as_ref().map(|i| i.country.clone());
    if macos_major_version().is_some_and(|v| v < 14) {
        // WebKit поддерживает прокси только с macOS 14 — иначе трафик ушёл бы напрямую.
        app.set_net(NetState::Down(
            "для прокси в WebKit нужна macOS 14 или новее; работа заблокирована".into(),
        ));
    } else {
        app.recheck = Some(start_net_guard(
            app.profile.proxy.clone(),
            country,
            app.tunnel.clone(),
            events,
        ));
    }
    app.layout();

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        let _keep_menu_alive = &menu;
        match event {
            Event::UserEvent(ev) => app.handle(ev),
            Event::WindowEvent { event: WindowEvent::Resized(_), .. }
            | Event::WindowEvent { event: WindowEvent::ScaleFactorChanged { .. }, .. } => {
                app.layout()
            }
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => {
                app.on_close();
                *control_flow = ControlFlow::Exit;
            }
            // Cmd+Q
            Event::LoopDestroyed => app.on_close(),
            _ => {}
        }
    });
}
