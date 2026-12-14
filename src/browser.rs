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
    Page(usize, PageEvent),
    NetStatus(Result<NetOk, String>),
    Menu(String),
    Activate,
}

#[derive(Debug)]
enum PageEvent {
    ContentIpc { frame_url: String, body: String },
    PageLoad { started: bool, url: String },
    Title(String),
    OpenUrl(String),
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

struct Tab {
    id: usize,
    url: String, // Пустой адрес — локальная главная без сетевого WebView.
    title: String,
    loading: bool,
    view: Option<WebView>,
}

impl Tab {
    fn new(url: String) -> Self {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);
        Self {
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            url,
            title: String::new(),
            loading: false,
            view: None,
        }
    }
}

/// Сохраняем выбранную вкладку или выбираем соседнюю при её закрытии.
fn remove_tab(tabs: &mut Vec<Tab>, active: usize, index: usize) -> usize {
    tabs.remove(index);
    if tabs.is_empty() {
        tabs.push(Tab::new(String::new()));
    }
    if index < active { active - 1 } else { active.min(tabs.len() - 1) }
}

struct App {
    window: Window,
    toolbar: WebView,
    tabs: Vec<Tab>,
    active: usize,
    #[cfg(target_os = "macos")]
    store: std::cell::OnceCell<Option<objc2::rc::Retained<objc2_web_kit::WKWebsiteDataStore>>>,
    profile: Profile,
    passwords: PasswordStore,
    bookmarks: Result<Vec<Bookmark>, String>,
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
                    if forced || Instant::now() >= next_geo || geo_via.as_ref() != Some(&via) {
                        geo = match &country {
                            Some(cc) => geoip::verify(&via, cc).map(Some),
                            None => Ok(geoip::lookup(&via).ok()),
                        };
                        let wait = if matches!(geo, Ok(Some(_))) { GEOIP_RECHECK_INTERVAL } else { GEOIP_RETRY_INTERVAL };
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
        if let Some(c) = &self.tabs[self.active].view {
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
        self.ui(format!("ui.setBlocked({why}, {})", self.net == NetState::Checking));
        self.push_profile_badge();
        let exit = self.exit_info.as_ref().map(|x| json!({"ip":x.ip,"country":x.country}));
        self.ui(format!("ui.setExit({})", js(exit)));
    }

    fn push_bookmarks(&self) {
        match &self.bookmarks {
            Ok(list) => self.ui(format!("ui.bookmarks({}, {})", js(list), js(&self.tabs[self.active].url))),
            Err(e) => self.ui(format!("ui.bookmarkError({})", js(e))),
        }
    }

    fn update_bookmarks(&mut self, change: impl FnOnce(&mut Vec<Bookmark>)) {
        let Ok(mut next) = self.bookmarks.clone() else {
            self.push_bookmarks();
            return;
        };
        change(&mut next);
        match self.profile.save_bookmarks(&next) {
            Ok(()) => {
                self.bookmarks = Ok(next);
                self.push_bookmarks();
            }
            Err(e) => self.toast(&format!("Не удалось сохранить закладки: {e}"), true),
        }
    }

    fn save_session(&self) {
        let (w, h) = self.sizes();
        let s = Session {
            url: self.tabs[self.active].url.starts_with("http").then(|| self.tabs[self.active].url.clone()),
            width: Some(w),
            height: Some(h),
        };
        let _ = self.profile.save_session(&s);
    }

    fn build_content(&self, id: usize, url: &str) -> wry::Result<WebView> {
        let ev = self.events.clone();
        let ipc = move |req: wry::http::Request<String>| {
            let frame_url = req.uri().to_string();
            let _ = ev.send_event(UserEvent::Page(id, PageEvent::ContentIpc {
                frame_url,
                body: req.into_body(),
            }));
        };
        let ev = self.events.clone();
        let on_load = move |e: PageLoadEvent, url: String| {
            let started = matches!(e, PageLoadEvent::Started);
            let _ = ev.send_event(UserEvent::Page(id, PageEvent::PageLoad { started, url }));
        };
        let ev = self.events.clone();
        let on_title = move |t: String| {
            let _ = ev.send_event(UserEvent::Page(id, PageEvent::Title(t)));
        };
        let ev = self.events.clone();
        let on_new_window = move |url: String, _f| {
            let _ = ev.send_event(UserEvent::Page(id, PageEvent::OpenUrl(url)));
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
            match self.store.get_or_init(|| crate::macos::web_store_in(&self.profile.web_dir())) {
                // SAFETY: конфигурацию и хранилище создаём на главном потоке.
                Some(store) => unsafe {
                    // Общее хранилище профиля, отдельные скрипты и IPC каждой вкладки.
                    let config = objc2_web_kit::WKWebViewConfiguration::new(objc2::MainThreadMarker::new().unwrap());
                    config.setWebsiteDataStore(store);
                    b = b.with_webview_configuration(config);
                }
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
        let t = Self::window_title(&self.profile, self.exit_info.as_ref(), &self.tabs[self.active].title);
        self.window.set_title(&t);
    }

    fn user_agent(&self) -> String {
        self.profile.user_agent.clone().unwrap_or_else(chrome::user_agent)
    }

    fn push_tabs(&self) {
        let tabs: Vec<_> = self.tabs.iter().map(|t| {
            json!({"id": t.id, "url": t.url, "title": t.title, "loading": t.loading})
        }).collect();
        self.ui(format!("ui.tabs({}, {})", js(tabs), self.tabs[self.active].id));
        self.update_title();
    }

    fn show_active(&mut self) {
        self.pending_cred = None;
        self.ui("ui.switchTab()".into());
        self.ensure_content();
        if let Some(view) = &self.tabs[self.active].view {
            let _ = view.set_bounds(self.content_rect());
            let _ = view.set_visible(true);
            let _ = view.focus();
        } else {
            let _ = self.toolbar.focus();
        }
        self.push_tabs();
        self.push_bookmarks();
    }

    fn select_tab(&mut self, index: usize) {
        if index == self.active { return; }
        if let Some(view) = &self.tabs[self.active].view {
            let _ = view.set_visible(false);
        }
        self.active = index;
        self.show_active();
    }

    fn new_tab(&mut self, url: String) {
        let home = url.is_empty();
        self.tabs.push(Tab::new(url));
        self.select_tab(self.tabs.len() - 1);
        if home { self.ui("ui.focusAddr()".into()); }
    }

    fn close_tab(&mut self, index: usize) {
        let was_active = index == self.active;
        self.active = remove_tab(&mut self.tabs, self.active, index);
        if was_active {
            self.show_active();
        } else {
            self.push_tabs();
        }
    }

    fn kill_content(&mut self) {
        self.net_allowed.store(false, Ordering::SeqCst);
        for tab in &mut self.tabs {
            if let Some(view) = tab.view.take() {
                if let Ok(url) = view.url() && origin_of(&url).is_some() {
                    tab.url = url;
                }
                let _ = view.load_url("about:blank");
                // Поздние события старого WebView не попадут в новую страницу.
                *tab = Tab::new(std::mem::take(&mut tab.url));
            }
        }
        self.pending_cred = None;
        self.ui("ui.switchTab()".into());
        self.push_tabs();
    }

    fn ensure_content(&mut self) {
        let tab = &self.tabs[self.active];
        if tab.view.is_some() || tab.url.is_empty() || self.net != NetState::Ok {
            return;
        }
        self.net_allowed.store(true, Ordering::SeqCst);
        match self.build_content(tab.id, &tab.url) {
            Ok(c) => {
                let _ = c.focus();
                self.tabs[self.active].view = Some(c);
            }
            Err(e) => self.toast(&format!("не удалось создать webview: {e}"), true),
        }
    }

    fn set_net(&mut self, state: NetState) {
        if self.net == state { return; }
        self.net = state;
        match self.net {
            NetState::Ok => self.ensure_content(),
            _ => {
                self.exit_info = None;
                self.kill_content();
            }
        }
        self.push_net_state();
    }

    fn navigate(&mut self, url: String) {
        if url.is_empty() || matches!(self.net, NetState::Down(_)) { return; }
        let tab = &mut self.tabs[self.active];
        tab.url = url;
        tab.title.clear();
        if let Some(view) = &tab.view {
            let _ = view.load_url(&tab.url);
        } else {
            self.ensure_content();
        }
        self.push_tabs();
        self.push_bookmarks();
    }

    fn content_eval(&self, script: &str) {
        if let Some(c) = &self.tabs[self.active].view {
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
        match s("cmd").as_str() {
            "ready" => {
                self.push_net_state();
                self.push_bookmarks();
                self.push_tabs();
            }
            "height" => {
                let h = msg.get("h").and_then(Value::as_f64).unwrap_or(TOOLBAR_HEIGHT);
                self.toolbar_full = h < 0.0;
                self.toolbar_h = h.max(TOOLBAR_HEIGHT);
                self.layout();
            }
            "go" => self.navigate(normalize_input(&s("input"))),
            "home" => {
                self.tabs[self.active] = Tab::new(String::new());
                self.show_active();
            }
            "tab_new" => self.new_tab(String::new()),
            "tab_select" | "tab_close" => {
                if let Some(id) = msg["id"].as_u64()
                    && let Some(i) = self.tabs.iter().position(|t| t.id == id as usize)
                {
                    if msg["cmd"] == "tab_select" { self.select_tab(i); } else { self.close_tab(i); }
                }
            }
            "back" => self.content_eval("history.back()"),
            "forward" => self.content_eval("history.forward()"),
            "stop" => self.content_eval("window.stop()"),
            "reload" => {
                if let Some(c) = &self.tabs[self.active].view {
                    let _ = c.reload();
                } else if let Some(tx) = &self.recheck {
                    let _ = tx.send(());
                }
            }
            "recheck" => {
                if let Some(tx) = &self.recheck {
                    let _ = tx.send(());
                }
            }

            // ---- закладки ----
            "bm_toggle" => {
                let Some(url) = self.tabs[self.active].view.as_ref().and_then(|c| c.url().ok())
                    .filter(|u| origin_of(u).is_some()) else {
                    self.toast("В закладки можно добавить открытую страницу HTTP или HTTPS", true);
                    return;
                };
                let title = self.tabs[self.active].title.trim().to_owned();
                self.tabs[self.active].url = url.clone();
                self.update_bookmarks(|list| {
                    if let Some(i) = list.iter().position(|b| b.url == url) {
                        list.remove(i);
                    } else {
                        let title = if title.is_empty() { url.clone() } else { title };
                        list.push(Bookmark { title, url });
                    }
                });
            }
            "bm_open" | "bm_delete" | "bm_rename" => {
                let url = s("url");
                let Some(i) = self.bookmarks.as_ref().ok()
                    .and_then(|list| list.iter().position(|b| b.url == url)) else {
                    return;
                };
                match s("cmd").as_str() {
                    "bm_open" if origin_of(&url).is_some() => {
                        if msg["newTab"] == true { self.new_tab(url); } else { self.navigate(url); }
                    }
                    "bm_open" => self.toast("Закладка должна вести на HTTP или HTTPS", true),
                    "bm_delete" => self.update_bookmarks(|list| { list.remove(i); }),
                    _ => {
                        let title = s("title").trim().to_owned();
                        if !title.is_empty() {
                            self.update_bookmarks(|list| list[i].title = title);
                        }
                    }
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

    fn on_content(&mut self, i: usize, frame_url: &str, body: &str) {
        let Ok(msg) = serde_json::from_str::<Value>(body) else {
            return;
        };
        let Some(content) = &self.tabs[i].view else { return };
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
            Some("cred") if i == self.active => {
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
                self.tabs[i].url = page_url;
                if i == self.active { self.push_bookmarks(); }
                self.push_tabs();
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
            UserEvent::Page(id, event) => {
                let Some(i) = self.tabs.iter().position(|t| t.id == id && t.view.is_some()) else { return };
                match event {
                    PageEvent::ContentIpc { frame_url, body } => self.on_content(i, &frame_url, &body),
                    PageEvent::PageLoad { started, url } => {
                        self.tabs[i].url = url;
                        self.tabs[i].loading = started;
                        self.push_tabs();
                        if i == self.active {
                            self.push_bookmarks();
                            if !started { self.save_session(); }
                        }
                    }
                    PageEvent::Title(t) => {
                        self.tabs[i].title = t;
                        self.push_tabs();
                    }
                    PageEvent::OpenUrl(url) if origin_of(&url).is_some() => self.new_tab(url),
                    PageEvent::OpenUrl(_) => {}
                }
            }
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
                        if self.tabs.iter().any(|t| t.view.is_some()) {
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
                    self.push_net_state();
                    self.update_title();
                }
            }
            UserEvent::Menu(id) => match id.as_str() {
                "tab_new" => self.new_tab(String::new()),
                "tab_close" => self.close_tab(self.active),
                "tab_prev" => self.select_tab((self.active + self.tabs.len() - 1) % self.tabs.len()),
                "tab_next" => self.select_tab((self.active + 1) % self.tabs.len()),
                "focus_addr" => {
                    let _ = self.toolbar.focus();
                    self.ui("ui.focusAddr()".into());
                }
                "bookmarks" => {
                    let _ = self.toolbar.focus();
                    self.ui("ui.showBookmarks()".into());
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

    let mut app = App {
        window,
        toolbar,
        tabs: vec![Tab::new(url.unwrap_or_default())],
        active: 0,
        #[cfg(target_os = "macos")]
        store: std::cell::OnceCell::new(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closing_tabs_keeps_selection_and_returns_to_home() {
        let mut tabs: Vec<_> = ["a", "b", "c", "d"].into_iter().map(|u| Tab::new(u.into())).collect();
        let selected = tabs[1].id;
        let mut active = remove_tab(&mut tabs, 1, 0);
        assert_eq!(tabs[active].id, selected);
        active = remove_tab(&mut tabs, active, 2);
        assert_eq!(tabs[active].id, selected);
        active = remove_tab(&mut tabs, active, 0);
        assert_eq!(tabs[active].url, "c");
        let previous = tabs[active].id;
        active = remove_tab(&mut tabs, active, 0);
        assert_eq!(tabs.len(), 1);
        assert_ne!(tabs[active].id, previous);
        assert!(tabs[active].url.is_empty() && tabs[active].view.is_none());
    }
}
