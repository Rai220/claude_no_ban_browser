//! Первый экран: список профилей, создание, изменение, удаление, проверка прокси.
//! Каждый профиль открывается отдельным процессом (spawn_profile).

use crate::identity::{self, Identity};
use crate::passwords::PasswordStore;
use crate::profile::Profile;
use crate::proxy::ProxySettings;
use crate::tunnel::{self, Tunnel};
use crate::{geoip, js, menu, spawn_profile};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::window::WindowBuilder;
use wry::{NewWindowResponse, WebView, WebViewBuilder};

const HTML: &str = include_str!("launcher.html");

#[derive(Debug)]
enum Ev {
    Ipc(String),
    CheckDone { token: u64, result: Result<String, String> },
    Resolved { token: u64, text: String },
    StoreRemoved { name: String, result: Result<(), String> },
    Tick,
}

struct Launcher {
    view: WebView,
    events: EventLoopProxy<Ev>,
}

fn parse<T: serde::de::DeserializeOwned>(v: &Value) -> Result<T, String> {
    serde_json::from_value(v.clone()).map_err(|e| format!("неверные данные: {e}"))
}

impl Launcher {
    fn ui(&self, script: String) {
        let _ = self.view.evaluate_script(&script);
    }

    fn toast(&self, text: &str, is_err: bool) {
        self.ui(format!("ui.toast({}, {is_err})", js(text)));
    }

    fn render(&self) {
        let profiles: Vec<Value> = Profile::list()
            .into_iter()
            .map(|(name, p)| {
                let running = Profile::is_running(&name);
                match p {
                    Ok(p) => json!({
                        "name": name,
                        "running": running,
                        "proxy": p.proxy,
                        "proxy_text": p.proxy.display(),
                        "country": p.identity.as_ref().map(|i| i.country.clone()),
                        "flag": p.identity.as_ref().map(|i| identity::flag(&i.country)),
                        "identity_text": p.identity.as_ref().map(|i| i.summary()),
                        "error": p.validate().err(),
                    }),
                    Err(e) => json!({ "name": name, "running": running, "error": e, "broken": true }),
                }
            })
            .collect();
        self.ui(format!("ui.render({})", js(profiles)));
    }

    fn on_ipc(&mut self, body: &str) {
        let Ok(msg) = serde_json::from_str::<Value>(body) else { return };
        let name = msg["name"].as_str().unwrap_or("").to_string();
        match msg["cmd"].as_str().unwrap_or("") {
            "ready" => {
                let presets: Vec<Value> = identity::presets()
                    .into_iter()
                    .map(|(title, id)| json!({ "name": title, "identity": id }))
                    .collect();
                self.ui(format!("ui.setPresets({})", js(presets)));
                self.render();
            }
            "open" => match self.open(&name) {
                Ok(true) => {}
                Ok(false) => self.toast(&format!("Профиль «{name}» открывается…"), false),
                Err(e) => self.toast(&e, true),
            },
            "save" => match self.save(&msg) {
                Ok(()) => {
                    self.ui("ui.closeForm()".into());
                    let note = if Profile::is_running(&name) { " — применится при следующем открытии окна" } else { "" };
                    self.toast(&format!("Профиль «{name}» сохранён{note}"), false);
                    self.render();
                }
                Err(e) => self.ui(format!("ui.formError({})", js(e))),
            },
            "delete" => {
                if let Err(e) = self.delete(&name) {
                    self.toast(&e, true);
                }
                self.render();
            }
            "check" => self.check(&msg),
            "resolve" => self.resolve(&msg),
            _ => {}
        }
    }

    /// Ok(true) — профиль уже был открыт, его окно выведено вперёд.
    fn open(&self, name: &str) -> Result<bool, String> {
        if Profile::is_running(name) {
            Profile::request_activate(name)?;
            if let Some(pid) = Profile::running_pid(name) {
                crate::macos::yield_and_activate(pid);
            }
            return Ok(true);
        }
        Profile::load(name)?.validate()?;
        spawn_profile(name)?;
        Ok(false)
    }

    fn save(&self, msg: &Value) -> Result<(), String> {
        let name = msg["name"].as_str().unwrap_or("").trim().to_string();
        let proxy: ProxySettings = parse::<ProxySettings>(&msg["proxy"])?.normalized();
        proxy.require()?;
        // identity: объект — задать, null — без подмены, "keep" — оставить как есть.
        let keep = msg["identity"].as_str() == Some("keep");
        let identity: Option<Identity> = if keep { None } else { parse(&msg["identity"])? };
        if msg["mode"] == "create" {
            Profile::create(&name, proxy, identity)?;
        } else {
            let mut p = Profile::load(&name)?;
            p.proxy = proxy;
            if !keep {
                p.identity = identity;
            }
            p.save()?;
        }
        Ok(())
    }

    fn delete(&self, name: &str) -> Result<(), String> {
        if Profile::is_running(name) {
            return Err(format!("Сначала закройте окно профиля «{name}»"));
        }
        let profile = Profile::load(name);
        if let Ok(p) = &profile {
            // Пароли — из связки ключей.
            let _ = PasswordStore::open(p).delete_all();
            // Cookies/кэш — хранилище WebKit (только если профиль хоть раз открывался).
            if p.dir().join(".lock").exists() {
                let id = p.store_identifier();
                let ev = self.events.clone();
                let n = name.to_string();
                remove_store(&id, move |result| {
                    let _ = ev.send_event(Ev::StoreRemoved { name: n, result });
                });
            }
        }
        match &profile {
            Ok(p) => p.delete_files()?,
            Err(_) => {
                // Повреждённый профиль: настроек не прочитать — просто удаляем каталог.
                let dir = crate::profile::profiles_dir().join(name);
                std::fs::remove_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            }
        }
        self.toast(&format!("Профиль «{name}» удалён"), false);
        Ok(())
    }

    /// Проверка прокси из формы: доступность + внешний IP и страна (в фоне).
    fn check(&self, msg: &Value) {
        let token = msg["token"].as_u64().unwrap_or(0);
        let proxy: Result<ProxySettings, String> =
            parse::<ProxySettings>(&msg["proxy"]).map(ProxySettings::normalized);
        let country = msg["country"].as_str().map(str::to_string).filter(|c| !c.is_empty());
        let ev = self.events.clone();
        std::thread::spawn(move || {
            let result = proxy.and_then(|p| {
                p.require()?;
                // Для SSH поднимаем (или переиспользуем) туннель на время проверки.
                let tunnel = if p.is_ssh() { Some(Tunnel::acquire(&p)?) } else { None };
                let via = match &tunnel {
                    Some(t) => ProxySettings::local_socks(t.port),
                    None => {
                        p.check()?;
                        p.clone()
                    }
                };
                let info = geoip::lookup(&via);
                drop(tunnel); // ssh гаснет, если им не пользуются открытые окна
                let info = info?;
                match country {
                    Some(cc) if !cc.eq_ignore_ascii_case(&info.country) => Err(format!(
                        "прокси работает, но IP {} в стране {}, а профиль — {}",
                        info.ip,
                        info.country,
                        cc.to_ascii_uppercase()
                    )),
                    _ => Ok(format!("работает · внешний IP {} · страна {}", info.ip, info.country)),
                }
            });
            let _ = ev.send_event(Ev::CheckDone { token, result });
        });
    }
}

impl Launcher {
    /// Подсказка в форме: какой Host из ~/.ssh/config, пользователь и ключ будут использованы.
    fn resolve(&self, msg: &Value) {
        let token = msg["token"].as_u64().unwrap_or(0);
        let Ok(p) = parse::<ProxySettings>(&msg["proxy"]).map(ProxySettings::normalized) else { return };
        let ev = self.events.clone();
        std::thread::spawn(move || {
            let text = if p.host.is_empty() {
                String::new()
            } else {
                match p.validate().and_then(|()| tunnel::resolve(&p)) {
                    Ok(r) => {
                        let home = dirs::home_dir().map(|h| h.display().to_string()).unwrap_or_default();
                        let keys: Vec<String> = r.keys.iter().map(|k| k.replacen(&home, "~", 1)).collect();
                        let src = match &r.alias {
                            Some(a) => format!("Host «{a}» из ~/.ssh/config: "),
                            None => String::new(),
                        };
                        let key = if keys.is_empty() {
                            "ключ: ssh-agent / стандартные".to_string()
                        } else {
                            format!("ключ {}", keys.join(", "))
                        };
                        format!("{src}{}@{}:{} · {key}", r.user, r.hostname, r.port)
                    }
                    Err(e) => format!("⚠ {e}"),
                }
            };
            let _ = ev.send_event(Ev::Resolved { token, text });
        });
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn remove_store(id: &[u8; 16], cb: impl FnOnce(Result<(), String>) + Send + 'static) {
    use wry::WebViewExtDarwin;
    WebView::remove_data_store(id, move |r| cb(r.map_err(|e| e.to_string())));
}

#[cfg(not(any(target_os = "macos", target_os = "ios")))]
fn remove_store(_: &[u8; 16], cb: impl FnOnce(Result<(), String>) + Send + 'static) {
    cb(Ok(()));
}

pub fn run() -> ! {
    let event_loop = EventLoopBuilder::<Ev>::with_user_event().build();
    let events = event_loop.create_proxy();

    let menu = menu::build(false);
    #[cfg(target_os = "macos")]
    menu.init_for_nsapp();
    crate::macos::set_app_icon();
    muda::MenuEvent::set_event_handler(Some(Arc::new(|_: muda::MenuEvent| {})));

    let window = WindowBuilder::new()
        .with_title("minibrowser — профили")
        .with_inner_size(tao::dpi::LogicalSize::new(760.0, 600.0))
        .with_min_inner_size(tao::dpi::LogicalSize::new(560.0, 420.0))
        .build(&event_loop)
        .expect("не удалось создать окно");

    let view = {
        let ev = events.clone();
        WebViewBuilder::new()
            .with_html(HTML)
            .with_ipc_handler(move |req: wry::http::Request<String>| {
                let _ = ev.send_event(Ev::Ipc(req.into_body()));
            })
            .with_navigation_handler(|url| url.starts_with("about:"))
            .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
            .build(&window)
            .expect("не удалось создать окно профилей")
    };

    // Раз в 2 с обновляем отметки «открыт».
    {
        let ev = events.clone();
        std::thread::spawn(move || {
            while ev.send_event(Ev::Tick).is_ok() {
                std::thread::sleep(Duration::from_secs(2));
            }
        });
    }

    // Туннели от упавших окон, которыми никто не пользуется, — погасить.
    std::thread::spawn(tunnel::cleanup_orphans);

    let mut app = Launcher { view, events };
    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        let _keep = (&menu, &window);
        match event {
            Event::UserEvent(Ev::Ipc(body)) => app.on_ipc(&body),
            Event::UserEvent(Ev::Tick) => app.render(),
            Event::UserEvent(Ev::CheckDone { token, result }) => {
                let (ok, text) = match result {
                    Ok(t) => (true, t),
                    Err(e) => (false, e),
                };
                app.ui(format!("ui.checkResult({token}, {ok}, {})", js(text)));
            }
            Event::UserEvent(Ev::Resolved { token, text }) => {
                app.ui(format!("ui.resolved({token}, {})", js(text)));
            }
            Event::UserEvent(Ev::StoreRemoved { name, result: Err(e) }) => {
                app.toast(&format!("«{name}»: не удалось удалить cookies: {e}"), true);
            }
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => {
                *control_flow = ControlFlow::Exit
            }
            _ => {}
        }
    })
}
