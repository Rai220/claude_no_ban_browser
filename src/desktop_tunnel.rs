//! Канал локального клиента Claude US. SSH, его ключи и проверка страны остаются
//! в minibrowser. Закрытие stdin снимает только нашу долю общей блокировки.
use crate::{geoip, profile::Profile, proxy::ProxySettings, tunnel::Tunnel};
use serde::Serialize;
use std::io::{self, Read, Write};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::thread;
use std::time::{Duration, Instant};

const CHECK: Duration = Duration::from_secs(2);
const GEO_CHECK: Duration = Duration::from_secs(600);
const GEO_RETRY: Duration = Duration::from_secs(30);

#[derive(Serialize)]
struct Choice {
    profile: String,
    store_id: String,
    country: String,
    timezone: String,
}

fn choice(profile: &Profile) -> Option<Choice> {
    if !profile.proxy.is_ssh() || profile.validate().is_err() {
        return None;
    }
    let country = profile
        .identity
        .as_ref()
        .map(|i| i.country.clone())
        .unwrap_or_default();
    if profile.identity.is_some()
        && (country.len() != 2 || !country.bytes().all(|c| c.is_ascii_alphabetic()))
    {
        return None;
    }
    let name = profile.identity.as_ref().map_or("UTC", |id| id.timezone.as_str());
    // На Windows нет системной /usr/share/zoneinfo. Для любой ОС отдаём точное
    // написание IANA, чтобы путь в Linux-контейнере совпадал с учётом регистра.
    let (timezone, _) = jiff_tzdb::get(name)?;
    Some(Choice {
        profile: profile.name.clone(),
        store_id: profile.store_id.clone(),
        country,
        timezone: timezone.to_owned(),
    })
}

fn profile(name: &str, store_id: &str) -> Option<Profile> {
    let p = Profile::load(name).ok()?;
    if p.store_id != store_id || choice(&p).is_none() {
        return None;
    }
    p.check_storage().ok()?;
    Some(p)
}

fn matches(selected: &Profile, current: &Profile) -> bool {
    selected.name == current.name
        && selected.store_id == current.store_id
        && selected.proxy == current.proxy
        && selected.identity == current.identity
}

pub(crate) fn unchanged(p: &Profile) -> bool {
    profile(&p.name, &p.store_id).is_some_and(|now| matches(p, &now))
}

#[derive(Serialize, Copy, Clone, PartialEq)]
#[serde(tag = "status", rename_all = "lowercase")]
enum Status {
    Ready { port: u16 },
    Blocked,
    Invalid,
}

fn send(message: impl Serialize) -> bool {
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, &message).is_ok()
        && out.write_all(b"\n").is_ok()
        && out.flush().is_ok()
}

fn watch_parent(mut input: impl Read + Send + 'static) -> Arc<AtomicBool> {
    let shutdown = Arc::new(AtomicBool::new(false));
    let signal = shutdown.clone();
    let owner = thread::current();
    thread::spawn(move || {
        // Канал однонаправленный. И EOF, и явная команда закрытия завершают сеанс.
        let _ = input.read(&mut [0]);
        signal.store(true, Ordering::Release);
        owner.unpark();
    });
    shutdown
}

/// Запросы GeoIP могут ждать ответа до 30 с. Не держим SSH и процесс Desktop,
/// если пользователь закрыл приложение во время проверки.
fn verified(p: &Profile, port: u16, cancelled: &dyn Fn() -> bool) -> bool {
    let Some(identity) = &p.identity else {
        return true;
    };
    let country = identity.country.clone();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(geoip::verify(&ProxySettings::local_socks(port), &country).is_ok());
    });
    while !cancelled() {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(ok) => return ok,
            Err(mpsc::RecvTimeoutError::Disconnected) => return false,
            Err(mpsc::RecvTimeoutError::Timeout) => (),
        }
    }
    false
}

fn run(name: &str, store_id: &str) {
    let Some(selected) = profile(name, store_id) else {
        send(Status::Invalid);
        return;
    };
    let shutdown = watch_parent(io::stdin());
    let cancelled = || shutdown.load(Ordering::Acquire);
    let mut tunnel: Option<Tunnel> = None;
    let mut route = None;
    let mut geo_ok = false;
    let mut recheck = Instant::now();
    let mut last = None;
    let mut notify = |status| {
        if last == Some(status) {
            return true;
        }
        last = Some(status);
        send(status)
    };
    while !cancelled() {
        if !unchanged(&selected) {
            send(Status::Invalid);
            return;
        }
        if tunnel.is_none() {
            tunnel = Tunnel::acquire_until(&selected.proxy, &cancelled).ok();
        }
        let Some(t) = tunnel.as_mut() else {
            if cancelled() || !notify(Status::Blocked) {
                return;
            }
            thread::park_timeout(CHECK);
            continue;
        };
        let Some(pid) = t.active_pid() else {
            if !notify(Status::Blocked) {
                return;
            }
            route = None;
            if t.ensure_until(&cancelled).is_err() {
                thread::park_timeout(CHECK);
            }
            continue;
        };
        let current = (pid, t.port);
        if route != Some(current) {
            if route.is_some() && !notify(Status::Blocked) {
                return;
            }
            route = Some(current);
            recheck = Instant::now();
        }
        if Instant::now() >= recheck {
            geo_ok = verified(&selected, t.port, &cancelled);
            if cancelled() {
                return;
            }
            if !unchanged(&selected) {
                send(Status::Invalid);
                return;
            }
            if t.active_pid() != Some(pid) {
                if !notify(Status::Blocked) {
                    return;
                }
                route = None;
                continue;
            }
            recheck = Instant::now() + if geo_ok { GEO_CHECK } else { GEO_RETRY };
        }
        if !notify(if geo_ok {
            Status::Ready { port: t.port }
        } else {
            Status::Blocked
        }) {
            return;
        }
        thread::park_timeout(CHECK);
    }
}

pub fn handle(args: &[String]) -> bool {
    match args {
        [cmd] if cmd == "--desktop-profiles" => {
            let profiles: Vec<_> = Profile::list()
                .into_iter()
                .filter_map(|(_, result)| {
                    let p = result.ok()?;
                    let info = choice(&p)?;
                    p.check_storage().ok()?;
                    Some(info)
                })
                .collect();
            send(profiles);
        }
        [cmd, name, store_id] if cmd == "--desktop-tunnel" => run(name, store_id),
        _ => return false,
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Profile {
        let mut proxy = ProxySettings::parse("ssh://alice@example.invalid:443").unwrap();
        proxy.vault_keys.push("private-key-reference".into());
        Profile {
            name: "Demo".into(),
            proxy,
            identity: None,
            user_agent: None,
            store_id: uuid::Uuid::new_v4().simple().to_string(),
        }
    }

    #[test]
    fn catalog_is_ssh_only_and_excludes_sensitive_settings() {
        let mut p = fixture();
        assert_eq!(
            serde_json::to_value(choice(&p)).unwrap(),
            serde_json::json!({"profile":"Demo","store_id":p.store_id,"country":"","timezone":"UTC"})
        );
        p.identity = Some(crate::identity::presets().remove(0).1);
        assert_eq!(choice(&p).unwrap().country.len(), 2);
        assert_eq!(choice(&p).unwrap().timezone, "America/New_York");
        p.identity.as_mut().unwrap().timezone = "Unknown/Invalid".into();
        assert!(choice(&p).is_none());
        p.identity.as_mut().unwrap().timezone = "asia/dubai".into();
        assert_eq!(choice(&p).unwrap().timezone, "Asia/Dubai");
        p.identity.as_mut().unwrap().timezone = "/etc/localtime".into();
        assert!(choice(&p).is_none());
        p.identity.as_mut().unwrap().timezone = "UTC".into();
        p.identity.as_mut().unwrap().country.clear();
        assert!(choice(&p).is_none());
        p.identity = None;
        p.store_id = "bogus".into();
        assert!(choice(&p).is_none());
        p.store_id = uuid::Uuid::new_v4().to_string();
        p.proxy = ProxySettings::local_socks(1080);
        assert!(choice(&p).is_none());
    }

    #[test]
    fn selection_is_bound_to_exact_profile_and_settings() {
        let p = fixture();
        let mut other = p.clone();
        assert!(matches(&p, &other));
        other.name = "demo".into();
        assert!(!matches(&p, &other));
        other = p.clone();
        other.store_id = uuid::Uuid::new_v4().to_string();
        assert!(!matches(&p, &other));
        other = p.clone();
        other.proxy.interface = Some("lo0".into());
        assert!(!matches(&p, &other));
        other = p.clone();
        other.proxy.host = "other.invalid".into();
        assert!(!matches(&p, &other));
    }

    #[test]
    fn parent_eof_or_explicit_close_releases_lease() {
        for input in [&b""[..], &b"close\n"[..]] {
            let flag = watch_parent(input);
            assert!(crate::flock::eventually(|| flag.load(Ordering::Acquire)));
        }
    }

    #[test]
    fn status_only_reports_local_port_or_failure() {
        assert_eq!(
            serde_json::to_string(&Status::Ready { port: 5555 }).unwrap(),
            r#"{"status":"ready","port":5555}"#
        );
        assert_eq!(
            serde_json::to_string(&Status::Blocked).unwrap(),
            r#"{"status":"blocked"}"#
        );
        assert_eq!(
            serde_json::to_string(&Status::Invalid).unwrap(),
            r#"{"status":"invalid"}"#
        );
    }
}
