//! Окно профиля: панель (адрес, закладки, пароли, настройки) и страница.

mod apps;
mod pages;
#[cfg(target_os = "macos")]
mod pair;
#[cfg(target_os = "macos")]
mod tab_control;

use crate::identity::{self, Identity};
use crate::passwords::{Credential, PasswordStore};
use crate::profile::{Bookmark, Profile, ProfileLock, Session};
use crate::proxy::ProxySettings;
use crate::tunnel::Tunnel;
#[cfg(target_os = "macos")]
use crate::ENV_IDENTITY;
use crate::{geoip, js, menu, spawn_launcher, spawn_profile};
use serde_json::{Value, json};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::Duration;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::window::WindowBuilder;
use wry::dpi::{LogicalPosition, LogicalSize};
use wry::{NewWindowResponse, Rect, WebView, WebViewBuilder};

const UI_HTML: &str = include_str!("ui.html");
const TOOLBAR_HEIGHT: f64 = 44.0;
const PROXY_CHECK_INTERVAL: Duration = Duration::from_secs(5);
/// Как часто перепроверять страну внешнего IP (у ротируемых прокси IP меняется).
const GEOIP_RECHECK_INTERVAL: Duration = Duration::from_secs(10 * 60);
/// Пауза между повторами, если страна не совпала или сервис не ответил.
const GEOIP_RETRY_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq)]
enum CheckTrigger {
    Timer,
    Reload,
    RetryButton,
}

enum UserEvent {
    ToolbarIpc(String),
    Apps(apps::Update),
    Page(usize, PageEvent),
    PopupReady(usize),
    NetStatus(CheckTrigger, Result<NetOk, String>),
    Menu(String),
    #[cfg(target_os = "macos")]
    DesktopOpen(pair::Request),
    #[cfg(target_os = "macos")]
    DesktopLink(bool),
    #[cfg(target_os = "macos")]
    TabControl(Box<tab_control::Event>),
    Activate,
}

// URL возврата, заголовки страниц и IPC могут содержать коды входа или пароли.
impl std::fmt::Debug for UserEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ToolbarIpc(_) => f.write_str("ToolbarIpc"),
            Self::Page(id, event) => {
                let kind = match event {
                    PageEvent::ContentIpc { .. } => "ContentIpc",
                    PageEvent::PageLoad { started: true, .. } => "Started",
                    PageEvent::PageLoad { .. } => "Finished",
                    PageEvent::Title(_) => "Title",
                    #[cfg(target_os = "macos")]
                    PageEvent::DesktopReturn(_) => "DesktopReturn",
                    PageEvent::Close => "Close",
                };
                write!(f, "Page({id}, {kind})")
            }
            Self::PopupReady(id) => write!(f, "PopupReady({id})"),
            Self::NetStatus(trigger, status) => {
                let state = if status.is_ok() { "ok" } else { "blocked" };
                write!(f, "NetStatus({trigger:?}, {state})")
            }
            Self::Menu(id) => write!(f, "Menu({id})"),
            #[cfg(target_os = "macos")]
            Self::DesktopOpen(_) => f.write_str("DesktopOpen"),
            #[cfg(target_os = "macos")]
            Self::DesktopLink(_) => f.write_str("DesktopLink"),
            #[cfg(target_os = "macos")]
            Self::TabControl(_) => f.write_str("TabControl"),
            Self::Apps(_) => f.write_str("Apps"),
            Self::Activate => f.write_str("Activate"),
        }
    }
}

enum PageEvent {
    ContentIpc { frame_url: String, body: String },
    PageLoad { started: bool, url: String },
    Title(String),
    #[cfg(target_os = "macos")]
    DesktopReturn(String),
    Close,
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
    opener: Option<usize>,
    #[cfg(target_os = "macos")]
    close_delegate: Option<objc2::rc::Retained<crate::macos::PopupDelegate>>,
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
            opener: None,
            #[cfg(target_os = "macos")]
            close_delegate: None,
        }
    }
}

/// Сохраняем выбранную вкладку или выбираем соседнюю при её закрытии.
fn remove_tab(tabs: &mut Vec<Tab>, active: usize, index: usize) -> usize {
    let closed = tabs.remove(index);
    if active == index
        && let Some(opener) = closed.opener
        && let Some(i) = tabs.iter().position(|t| t.id == opener)
    {
        return i;
    }
    if tabs.is_empty() {
        tabs.push(Tab::new(String::new()));
    }
    if index < active { active - 1 } else { active.min(tabs.len() - 1) }
}

struct App {
    pages: Rc<pages::Pages>,
    toolbar: WebView,
    apps: apps::State,
    tabs: Vec<Tab>,
    active: usize,
    profile: Profile,
    passwords: PasswordStore,
    bookmarks: Result<Vec<Bookmark>, String>,
    net: NetState,
    recheck: Option<mpsc::Sender<CheckTrigger>>,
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
    #[cfg(target_os = "macos")]
    desktop: Option<pair::Request>,
    #[cfg(target_os = "macos")]
    grant: Option<tab_control::Grant>,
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
) -> mpsc::Sender<CheckTrigger> {
    use std::time::Instant;
    let (tx, rx) = mpsc::channel::<CheckTrigger>();
    std::thread::spawn(move || {
        // Результат последней проверки IP, время следующей и прокси, через который проверяли.
        let mut geo: Result<Option<geoip::ExitInfo>, String> = Ok(None);
        let mut next_geo = Instant::now();
        let mut geo_via: Option<ProxySettings> = None;
        let mut trigger = CheckTrigger::Timer;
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
                    if trigger != CheckTrigger::Timer || Instant::now() >= next_geo || geo_via.as_ref() != Some(&via) {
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
            if events.send_event(UserEvent::NetStatus(trigger, status)).is_err() {
                return; // цикл событий завершён
            }
            trigger = match rx.recv_timeout(PROXY_CHECK_INTERVAL) {
                Ok(request) => request,
                Err(mpsc::RecvTimeoutError::Timeout) => CheckTrigger::Timer,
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
        let s = self.pages
            .window
            .inner_size()
            .to_logical::<f64>(self.pages.window.scale_factor());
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
        #[cfg(target_os = "linux")]
        self.pages.layout.resize(&self.pages.window, &self.toolbar, th, self.toolbar_full);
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
        use crate::proxy::ProxyKind;
        let kind = match self.profile.proxy.kind {
            ProxyKind::Ssh => "SSH",
            ProxyKind::Http => "HTTP",
            ProxyKind::Socks5 => "SOCKS5",
            ProxyKind::None => "без прокси",
        };
        let country = self.profile.identity.as_ref().map(|id| &id.country)
            .or_else(|| self.exit_info.as_ref().map(|x| &x.country));
        let label = match country {
            Some(cc) => format!("{} {cc} · {kind}", identity::flag(cc)),
            None => kind.to_string(),
        };
        let mut text = self.profile.proxy.display();
        if let (Some(x), NetState::Ok) = (&self.exit_info, &self.net) {
            text = format!("{text} · IP {} ({})", x.ip, x.country);
        }
        self.ui(format!(
            "ui.setProfile({}, {}, {}, {})",
            js(&self.profile.name),
            js(label),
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
            width: Some(w),
            height: Some(h),
        };
        let _ = self.profile.save_session(&s);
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
        #[cfg(target_os = "macos")]
        let t = if self.grant.is_some() { format!("🔴 Claude видит вкладку · {t}") } else { t };
        self.pages.window.set_title(&t);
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
        #[cfg(target_os = "macos")]
        self.revoke();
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
        #[cfg(target_os = "macos")]
        {
            self.desktop_cancel_tab(index);
            if index == self.active { self.revoke(); }
        }
        let was_active = index == self.active;
        self.active = remove_tab(&mut self.tabs, self.active, index);
        if was_active {
            self.show_active();
        } else {
            self.push_tabs();
        }
    }

    fn kill_content(&mut self) {
        #[cfg(target_os = "macos")]
        { self.desktop = None; self.revoke(); }
        self.pages.block();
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
        let Some(proxy) = self.effective_proxy.as_ref().and_then(ProxySettings::to_wry) else {
            self.toast("Сеть заблокирована: нет прокси для WebKit", true);
            return;
        };
        match self.pages.build(tab, self.content_rect(), &self.profile, proxy) {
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
                #[cfg(windows)]
                self.ui("ui.windowsTools()".into());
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
            op @ ("appStatus" | "appInstall" | "appOpen") => self.app_action(op, &s("app")),
            #[cfg(windows)]
            "windowsSetup" => {
                if crate::self_command()
                    .and_then(|mut c| c.arg("--windows-setup").spawn().map_err(|e| e.to_string()))
                    .is_err()
                {
                    self.toast("Не удалось открыть настройку Windows.", true);
                }
            }
            "go" => self.navigate(normalize_input(&s("input"))),
            "home" => {
                #[cfg(target_os = "macos")]
                { self.desktop_cancel_tab(self.active); self.revoke(); }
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
                    let _ = tx.send(CheckTrigger::Reload);
                }
            }
            "recheck" => {
                if !self.recheck.as_ref().is_some_and(|tx| tx.send(CheckTrigger::RetryButton).is_ok()) {
                    self.ui("ui.finishRecheck('Проверка подключения недоступна')".into());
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
                #[cfg(target_os = "macos")]
                self.revoke();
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
            UserEvent::Apps(update) => self.app_update(update),
            UserEvent::PopupReady(id) => {
                if let Some(tab) = self.pages.take_popup(id) && self.net == NetState::Ok {
                    self.tabs.push(tab);
                    self.select_tab(self.tabs.len() - 1);
                }
            }
            UserEvent::Page(id, event) => {
                let Some(i) = self.tabs.iter().position(|t| t.id == id && t.view.is_some()) else { return };
                match event {
                    PageEvent::ContentIpc { frame_url, body } => self.on_content(i, &frame_url, &body),
                    PageEvent::PageLoad { started, url } => {
                        #[cfg(target_os = "macos")]
                        if started && i == self.active { self.revoke(); }
                        if !url.is_empty() {
                            self.tabs[i].url = url;
                        }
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
                    #[cfg(target_os = "macos")]
                    PageEvent::DesktopReturn(url) => self.desktop_return(i, &url),
                    PageEvent::Close => self.close_tab(i),
                }
            }
            #[cfg(target_os = "macos")]
            UserEvent::DesktopOpen(request) => self.desktop_open(request),
            #[cfg(target_os = "macos")]
            UserEvent::TabControl(_) => (),
            #[cfg(target_os = "macos")]
            UserEvent::DesktopLink(_) => (), // Обрабатывается в цикле событий окна.
            UserEvent::Activate => {
                self.pages.window.set_minimized(false);
                self.pages.window.set_visible(true);
                self.pages.window.set_focus();
                crate::macos::activate_self();
            }
            UserEvent::NetStatus(trigger, r) => {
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
                #[cfg(target_os = "macos")]
                self.desktop_ready();
                // Даже если ошибка не изменилась и set_net не обновил интерфейс.
                if trigger == CheckTrigger::RetryButton {
                    self.ui("ui.finishRecheck()".into());
                }
                if changed_ip {
                    self.push_net_state();
                    self.update_title();
                }
            }
            UserEvent::Menu(id) => match id.as_str() {
                #[cfg(target_os = "macos")]
                "desktop_open" => {
                    if !pair::launch(&self.profile) {
                        self.toast("Не удалось открыть Claude US. Проверьте установку и привязку профиля.", true);
                    }
                }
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
    profile.check_storage()?;
    let lock = profile.lock()?;
    // Cookies и кэш прежних версий — из ~/Library/WebKit в каталог профиля.
    #[cfg(target_os = "macos")]
    if crate::macos::custom_store_supported() {
        profile.migrate_legacy_store()?;
    }
    let session = profile.load_session();

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let events = event_loop.create_proxy();

    let menu = menu::build(true);
    #[cfg(target_os = "macos")]
    menu.init_for_nsapp();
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

    let layout = crate::desktop::Layout::new(&window, &menu)?;
    crate::desktop::set_icon(&window);
    let toolbar = {
        let ev = events.clone();
        let mut context = crate::desktop::local_context();
        let builder = WebViewBuilder::new_with_web_context(&mut context)
            .with_bounds(Rect {
                position: LogicalPosition::new(0.0, 0.0).into(),
                size: LogicalSize::new(w, TOOLBAR_HEIGHT).into(),
            })
            .with_html(crate::desktop::local_html(UI_HTML))
            // Свои страницы ничего не хранят — ничего и не пишется в ~/Library/WebKit.
            .with_incognito(true)
            .with_ipc_handler(move |req: wry::http::Request<String>| {
                let _ = ev.send_event(UserEvent::ToolbarIpc(req.into_body()));
            })
            // Интерфейс браузера никогда не уходит в сеть.
            .with_navigation_handler(crate::desktop::local_navigation())
            .with_new_window_req_handler(|_, _| NewWindowResponse::Deny);
        layout.toolbar(builder, &window).map_err(|e| format!("не удалось создать панель: {e}"))?
    };

    #[cfg(windows)]
    crate::win::shortcuts(&toolbar, {
        let ev = events.clone();
        move |cmd| { let _ = ev.send_event(UserEvent::Menu(cmd.into())); }
    })?;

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
        pages: pages::Pages::new(window, layout, events.clone(), &profile)?,
        toolbar,
        apps: apps::State::default(),
        tabs: vec![Tab::new(url.unwrap_or_default())],
        active: 0,
        passwords: PasswordStore::open(&profile),
        bookmarks: profile.load_bookmarks(),
        net: NetState::Checking,
        recheck: None,
        exit_info: None,
        effective_proxy: None,
        tunnel: Arc::new(std::sync::Mutex::new(None)),
        toolbar_h: TOOLBAR_HEIGHT,
        toolbar_full: false,
        pending_cred: None,
        lock: Some(lock),
        #[cfg(target_os = "macos")]
        desktop: None,
        #[cfg(target_os = "macos")]
        grant: None,
        profile,
    };

    #[cfg(target_os = "macos")]
    pair::watch(&app.profile, events.clone());
    #[cfg(target_os = "macos")]
    let event_proxy = events.clone();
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
        #[cfg(target_os = "macos")]
        let active = app.grant.is_some();
        match event {
            #[cfg(target_os = "macos")]
            Event::UserEvent(UserEvent::DesktopLink(linked)) => {
                if !linked { app.revoke(); }
                menu::desktop_link(&menu, linked);
            }
            #[cfg(target_os = "macos")]
            Event::UserEvent(UserEvent::Menu(id)) if id == "desktop_tab" => app.toggle_grant(event_proxy.clone()),
            #[cfg(target_os = "macos")]
            Event::UserEvent(UserEvent::TabControl(control)) => app.control(*control),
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
        #[cfg(target_os = "macos")]
        {
            app.validate_grant();
            if active != app.grant.is_some() {
                menu::tab_grant(&menu, app.grant.is_some());
                app.update_title();
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn popup_returns_to_opener_without_stealing_background_focus() {
        let mut tabs = vec![Tab::new("parent".into()), Tab::new("other".into())];
        let mut popup = Tab::new("login".into());
        popup.opener = Some(tabs[0].id);
        tabs.push(popup);
        assert_eq!(remove_tab(&mut tabs, 2, 2), 0);

        let mut popup = Tab::new("login".into());
        popup.opener = Some(tabs[0].id);
        tabs.push(popup);
        assert_eq!(remove_tab(&mut tabs, 1, 2), 1);
    }

    #[test]
    fn auth_data_stays_out_of_debug_logs() {
        let url = "https://example.test/callback?code=private";
        let events = [
            UserEvent::ToolbarIpc(url.into()),
            UserEvent::Page(1, PageEvent::PageLoad { started: true, url: url.into() }),
            UserEvent::Page(1, PageEvent::Title(url.into())),
            #[cfg(target_os = "macos")]
            UserEvent::Page(1, PageEvent::DesktopReturn(url.into())),
            UserEvent::Page(2, PageEvent::ContentIpc {
                frame_url: url.into(),
                body: r#"{"t":"cred","p":"private"}"#.into(),
            }),
        ];
        assert!(!format!("{events:?}").contains("private"));
    }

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
