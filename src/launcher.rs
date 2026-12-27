//! Первый экран: список профилей, создание, изменение, удаление, проверка прокси.
//! Каждый профиль открывается отдельным процессом (spawn_profile).

use crate::identity::{self, Identity};
use crate::passwords::PasswordStore;
use crate::profile::Profile;
use crate::proxy::ProxySettings;
use crate::tunnel::{self, Tunnel};
use crate::{geoip, js, menu, spawn_profile, vault};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::window::WindowBuilder;
use wry::{NewWindowResponse, WebView, WebViewBuilder};

const HTML: &str = include_str!("launcher.html");

enum Ev {
    Ipc(String),
    KeyGenerated(Result<crate::ssh_keygen::Generated, String>),
    #[cfg(windows)]
    WindowsSetup(Vec<crate::windows_setup::Component>, Option<String>),
    CheckDone { token: u64, result: Result<String, String> },
    Resolved { token: u64, text: String },
    Tick,
}

struct Launcher {
    view: WebView,
    events: EventLoopProxy<Ev>,
    generating: bool,
    #[cfg(windows)]
    installing: bool,
}

fn parse<T: serde::de::DeserializeOwned>(v: &Value) -> Result<T, String> {
    serde_json::from_value(v.clone()).map_err(|e| format!("неверные данные: {e}"))
}

/// Текст ключа существует только в сообщениях «Проверить» и «Сохранить».
/// ProxySettings сериализуется в profile.json и никогда не получает этот текст.
fn submitted_proxy(msg: &Value) -> Result<(ProxySettings, Option<vault::PastedKey>), String> {
    let proxy = parse::<ProxySettings>(&msg["proxy"])?.normalized();
    proxy.require()?;
    let key = match msg.get("keyText") {
        None => None,
        Some(Value::String(text)) if proxy.is_ssh() && proxy.key.is_none() && proxy.vault_keys.is_empty() => {
            Some(vault::PastedKey::parse(text)?)
        }
        _ => return Err("Выберите один способ ввода ключа SSH.".into()),
    };
    Ok((proxy, key))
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

    fn on_ipc(&mut self, body: &str, window: &tao::window::Window) {
        let Ok(msg) = serde_json::from_str::<Value>(body) else { return };
        let name = msg["name"].as_str().unwrap_or("").to_string();
        match msg["cmd"].as_str().unwrap_or("") {
            "ready" => {
                if std::env::var_os("MINIBROWSER_DEBUG").is_some() {
                    eprintln!("LauncherReady");
                }
                let presets: Vec<Value> = identity::presets()
                    .into_iter()
                    .map(|(title, id)| json!({ "name": title, "identity": id }))
                    .collect();
                self.ui(format!("ui.setPresets({})", js(presets)));
                self.ui(format!("ui.serverScript({})", js(include_str!("../server/setup.sh").replace("\r\n", "\n"))));
                #[cfg(windows)]
                self.ui(format!("ui.windowsTools({})", std::env::args().nth(1).as_deref() == Some("--windows-setup")));
                self.render();
            }
            "generateKey" if !self.generating => {
                self.generating = true;
                let events = self.events.clone();
                std::thread::spawn(move || {
                    let _ = events.send_event(Ev::KeyGenerated(crate::ssh_keygen::generate()));
                });
            }
            #[cfg(windows)]
            action @ ("checkWindows" | "installWindows") if !self.installing => {
                let install = action == "installWindows";
                if install && msg["confirmedDirect"] != true { return; }
                let id = msg["component"].as_str().unwrap_or_default().to_owned();
                self.installing = true;
                let events = self.events.clone();
                std::thread::spawn(move || {
                    let error = if install { crate::windows_setup::install(&id).err() } else { None };
                    let _ = events.send_event(Ev::WindowsSetup(crate::windows_setup::status(), error));
                });
            }
            "open" => match self.open(&name) {
                Ok(true) => {}
                Ok(false) => self.toast(&format!("Профиль «{name}» открывается…"), false),
                Err(e) => self.toast(&e, true),
            },
            "save" => match Self::save(&msg) {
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
            "keySource" => {
                let Some(token) = msg["token"].as_u64() else { return };
                let path = Profile::load(&name).ok().and_then(|p| vault::display_path(&p));
                self.ui(format!("ui.keySource({token}, {})", js(path)));
            }
            "chooseKey" => {
                let Some(token) = msg["token"].as_u64() else { return };
                match crate::key_picker::choose(window) {
                    Ok(path) => self.ui(format!("ui.keyChosen({token}, {})", js(path))),
                    Err(e) => self.ui(format!("ui.keyChosen({token}, null, {})", js(e))),
                }
            }
            "check" => self.check(msg),
            "resolve" => self.resolve(&msg),
            _ => {}
        }
    }

    /// Ok(true) — профиль уже был открыт, его окно выведено вперёд.
    fn open(&self, name: &str) -> Result<bool, String> {
        let profile = Profile::load(name)?;
        profile.check_storage()?;
        if Profile::is_running(name) {
            Profile::request_activate(name)?;
            if let Some(pid) = Profile::running_pid(name) {
                crate::macos::yield_and_activate(pid);
            }
            return Ok(true);
        }
        profile.validate()?;
        spawn_profile(name)?;
        Ok(false)
    }

    fn save(msg: &Value) -> Result<(), String> {
        let name = msg["name"].as_str().unwrap_or("").trim().to_string();
        crate::profile::validate_name(&name)?;
        // identity: объект — задать, null — без подмены, "keep" — оставить как есть.
        let keep = msg["identity"].as_str() == Some("keep");
        let identity: Option<Identity> = if keep { None } else { parse(&msg["identity"])? };
        if let Some(i) = &identity {
            i.validate()?;
        }
        let existing = if msg["mode"] == "create" {
            if Profile::exists(&name) {
                return Err(format!("Профиль «{name}» уже существует."));
            }
            None
        } else {
            Some(Profile::load(&name)?)
        };
        let (mut proxy, pasted) = submitted_proxy(msg)?;
        let source = if pasted.is_some() { Some(None) } else { proxy.key.clone().map(Some) };
        if let Some(key) = pasted {
            proxy.vault_keys = vec![key.import()?];
        } else if proxy.is_ssh() {
            proxy = store_ssh_keys(proxy)?;
        } else {
            proxy.vault_keys.clear();
        }
        let result = if let Some(mut p) = existing {
            p.proxy = proxy;
            if !keep {
                p.identity = identity;
            }
            p.save().map(|()| p)
        } else {
            Profile::create(&name, proxy, identity)
        };
        let changed = result.as_ref().ok().and_then(|p| source.map(|path| (p.store_id.as_str(), path)));
        sync_keys(changed);
        result.map(|_| ())
    }

    fn delete(&self, name: &str) -> Result<(), String> {
        Profile::check_name(name)?;
        if Profile::is_running(name) {
            return Err(format!("Сначала закройте окно профиля «{name}»"));
        }
        let profile = Profile::load(name);
        // Даже при повреждённом profile.json не оставляем пароли будущему
        // профилю с тем же именем. Общую старую папку WebKit не удаляем.
        PasswordStore::forget_profile(name)?;
        #[cfg(target_os = "macos")]
        if let Ok(p) = &profile && p.check_storage().is_ok() {
            // Cookies/кэш прежних версий, ещё не перенесённые из ~/Library/WebKit.
            // Нынешние лежат в каталоге профиля и удаляются вместе с ним.
            for dir in p.legacy_store_dirs() {
                let _ = std::fs::remove_dir_all(dir);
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
        sync_keys(None);
        self.toast(&format!("Профиль «{name}» удалён"), false);
        Ok(())
    }

    /// Проверка прокси из формы: доступность + внешний IP и страна (в фоне).
    fn check(&self, msg: Value) {
        let token = msg["token"].as_u64().unwrap_or(0);
        let country = msg["country"].as_str().map(str::to_string).filter(|c| !c.is_empty());
        let ev = self.events.clone();
        std::thread::spawn(move || {
            let proxy = submitted_proxy(&msg);
            drop(msg);
            let result = proxy.and_then(|(p, key)| {
                // Для SSH поднимаем (или переиспользуем) туннель на время проверки.
                let tunnel = if let Some(key) = key {
                    Some(Tunnel::check_key(&p, &key)?)
                } else if p.is_ssh() {
                    Some(Tunnel::acquire(&p)?)
                } else {
                    p.check()?;
                    None
                };
                let via = tunnel.as_ref().map(|t| ProxySettings::local_socks(t.port)).unwrap_or(p);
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
        let pasted = msg["pasted"].as_bool().unwrap_or(false);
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
                        let key = if pasted {
                            "вставленный ключ".to_string()
                        } else if !p.vault_keys.is_empty() {
                            format!("ключ в хранилище браузера: {}", p.vault_keys.join(", "))
                        } else if keys.is_empty() {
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

/// Копирует SSH-ключи профиля в хранилище браузера, чтобы профиль не зависел от
/// ~/.ssh: явно указанный файл или те ключи, что ssh взял бы сам (по ~/.ssh/config).
/// Заодно фиксирует пользователя, порт и адрес, найденные в ~/.ssh/config.
/// Нет файлов ключей (только ssh-agent) — профиль остаётся на ключах ssh.
fn store_ssh_keys(mut p: ProxySettings) -> Result<ProxySettings, String> {
    if let Some(path) = p.key.take() {
        p.vault_keys = vec![vault::import_ssh_key(std::path::Path::new(&path))?];
    } else if !p.vault_keys.is_empty() {
        let data = vault::read()?;
        if let Some(missing) = p.vault_keys.iter().find(|k| !data.ssh_keys.contains_key(*k)) {
            return Err(format!("ключа «{missing}» нет в хранилище — укажите файл ключа"));
        }
        return Ok(p);
    } else {
        p.validate()?;
        let r = tunnel::resolve(&p)?;
        if r.keys.is_empty() {
            return Ok(p);
        }
        p.vault_keys = r
            .keys
            .iter()
            .map(|k| vault::import_ssh_key(std::path::Path::new(k)))
            .collect::<Result<_, _>>()?;
        if p.user.is_none() && !r.user.is_empty() {
            p.user = Some(r.user.clone());
        }
        if p.port == 0 {
            p.port = r.port;
        }
        if r.alias.as_deref() == Some(p.host.as_str()) {
            p.host = r.hostname.clone(); // имя Host из ~/.ssh/config → сам адрес
        }
    }
    Ok(p)
}

/// Однократно при запуске: SSH-профили, ключи которых ещё в ~/.ssh, переводятся
/// на хранилище браузера.
fn migrate_keys_to_vault() {
    for (name, p) in Profile::list() {
        let Ok(mut p) = p else { continue };
        if !p.proxy.is_ssh() || !p.proxy.vault_keys.is_empty() {
            continue;
        }
        match store_ssh_keys(p.proxy.clone()) {
            Ok(proxy) if !proxy.vault_keys.is_empty() => {
                p.proxy = proxy;
                if let Err(e) = p.save() {
                    eprintln!("«{name}»: {e}");
                }
            }
            Ok(_) => {}
            Err(e) => eprintln!("«{name}»: ключ не перенесён в хранилище: {e}"),
        }
    }
}

/// Ключи в хранилище, которыми не пользуется ни один профиль, — удалить.
fn sync_keys(change: Option<(&str, Option<String>)>) {
    let mut used = std::collections::BTreeMap::new();
    for (_, p) in Profile::list() {
        match p {
            Ok(p) => { used.entry(p.store_id).or_insert_with(Vec::new).extend(p.proxy.vault_keys); }
            // Настройки профиля не читаются — неизвестно, какие ключи ему нужны.
            Err(_) => return,
        }
    }
    if let Err(e) = vault::sync_key_paths(&used, change) {
        eprintln!("хранилище ключей: {e}");
    }
}

pub fn run() -> ! {
    let event_loop = EventLoopBuilder::<Ev>::with_user_event().build();
    let events = event_loop.create_proxy();

    let menu = menu::build(false);
    #[cfg(target_os = "macos")]
    menu.init_for_nsapp();
    muda::MenuEvent::set_event_handler(Some(Arc::new(|_: muda::MenuEvent| {})));

    let window = WindowBuilder::new()
        .with_title(concat!("minibrowser ", env!("CARGO_PKG_VERSION"), " — профили"))
        .with_inner_size(tao::dpi::LogicalSize::new(760.0, 600.0))
        .with_min_inner_size(tao::dpi::LogicalSize::new(560.0, 420.0))
        .build(&event_loop)
        .expect("не удалось создать окно");

    crate::desktop::set_icon(&window);
    if std::env::var_os("MINIBROWSER_DEBUG").is_some() {
        eprintln!("LauncherWindow");
    }
    let view = {
        let ev = events.clone();
        let mut context = crate::desktop::local_context();
        let builder = WebViewBuilder::new_with_web_context(&mut context)
            .with_html(crate::desktop::local_html(HTML))
            .with_on_page_load_handler(|event, _| {
                if std::env::var_os("MINIBROWSER_DEBUG").is_some() {
                    eprintln!("LauncherPage(finished={})", matches!(event, wry::PageLoadEvent::Finished));
                }
            })
            .with_incognito(true)
            .with_ipc_handler(move |req: wry::http::Request<String>| {
                let _ = ev.send_event(Ev::Ipc(req.into_body()));
            })
            .with_navigation_handler(crate::desktop::local_navigation())
            .with_new_window_req_handler(|_, _| NewWindowResponse::Deny);
        crate::desktop::launcher(builder, &window).unwrap_or_else(|_| {
            #[cfg(windows)]
            crate::windows_setup::offer_webview();
            eprintln!("Не удалось создать окно профилей.");
            std::process::exit(1)
        })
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
    std::thread::spawn(migrate_keys_to_vault);

    let mut app = Launcher {
        view, events, generating: false,
        #[cfg(windows)]
        installing: false,
    };
    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        let _keep = (&menu, &window);
        match event {
            Event::UserEvent(Ev::Ipc(body)) => app.on_ipc(&body, &window),
            Event::UserEvent(Ev::Tick) => app.render(),
            #[cfg(windows)]
            Event::UserEvent(Ev::WindowsSetup(components, error)) => {
                app.installing = false;
                app.ui(format!("ui.windowsStatus({}, {})", js(components), js(error)));
            }
            Event::UserEvent(Ev::KeyGenerated(result)) => {
                app.generating = false;
                match result {
                    Ok(key) => app.ui(format!("ui.keyGenerated({}, null)", js(key))),
                    Err(e) => app.ui(format!("ui.keyGenerated(null, {})", js(e))),
                }
            }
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
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => {
                *control_flow = ControlFlow::Exit
            }
            _ => {}
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{base_dir, tests::Home};
    use std::fs;

    #[test]
    fn pasted_key_stays_out_of_profile_and_errors() {
        let _home = Home::new();
        let dir = base_dir();
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("temporary");
        let generated = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f"])
            .arg(&file)
            .status();
        if matches!(&generated, Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
            return;
        }
        assert!(generated.unwrap().success());
        let key = fs::read_to_string(&file).unwrap();
        let mut msg = json!({
            "proxy":{"kind":"ssh","host":"example.test","user":"test","port":22},
            "mode":"create","name":"demo","identity":null,"keyText":key
        });
        let (proxy, pasted) = submitted_proxy(&msg).unwrap();
        assert!(pasted.is_some() && proxy.key.is_none() && proxy.vault_keys.is_empty());
        assert!(!dir.join("vault.bin").exists());
        Launcher::save(&msg).unwrap();
        let profile = Profile::load("demo").unwrap();
        assert!(profile.proxy.key.is_none());
        assert_eq!(profile.proxy.vault_keys.len(), 1);
        let path = profile.dir().join("profile.json");
        let contents = fs::read_to_string(&path).unwrap();
        assert!(!contents.contains("keyText") && !contents.contains("PRIVATE KEY"));
        assert!(!contents.contains(key.lines().nth(1).unwrap()));

        msg["mode"] = json!("edit");
        msg["keyText"] = json!("not-a-private-key");
        assert!(!Launcher::save(&msg).unwrap_err().contains("not-a-private-key"));
        assert!(fs::read_to_string(&path).unwrap() == contents);
        msg["keyText"] = json!(key);
        msg["proxy"]["key"] = json!(file);
        assert!(Launcher::save(&msg).is_err());
        msg.as_object_mut().unwrap().remove("keyText");
        Launcher::save(&msg).unwrap();
        assert_eq!(Profile::load("demo").unwrap().proxy.vault_keys, profile.proxy.vault_keys);
        assert_eq!(vault::display_path(&profile).as_deref(), file.to_str());
        // The same key can be selected from a different folder in each profile.
        let other = dir.join("other path");
        fs::copy(&file, &other).unwrap();
        let mut second = msg.clone();
        second["name"] = json!("other");
        second["mode"] = json!("create");
        second["proxy"]["key"] = json!(other);
        Launcher::save(&second).unwrap();
        let profile2 = Profile::load("other").unwrap();
        assert_eq!(profile.proxy.vault_keys, profile2.proxy.vault_keys);
        fs::remove_file(&file).unwrap();
        assert_eq!(vault::display_path(&profile2).as_deref(), other.to_str());
        assert_eq!(vault::display_path(&profile).as_deref(), file.to_str());
        msg["proxy"] = json!(profile.proxy);
        Launcher::save(&msg).unwrap();
        assert_eq!(vault::display_path(&Profile::load("demo").unwrap()).as_deref(), file.to_str());
        msg["proxy"]["vault_keys"] = json!([]);
        msg["proxy"]["key"] = json!(key);
        let error = Launcher::save(&msg).unwrap_err();
        assert!(!error.contains("PRIVATE KEY"));
        assert!(fs::read_dir(dir.join("tunnels")).unwrap()
            .all(|f| f.unwrap().path().extension().is_none_or(|ext| ext != "key")));
    }
}
