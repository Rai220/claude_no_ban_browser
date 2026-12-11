//! Проверка внешнего IP: запрос идёт через тот же прокси, что и у профиля,
//! и сравнивает страну выхода со страной профиля.

use crate::proxy::{ProxyKind, ProxySettings};
use serde_json::Value;
use std::time::Duration;

/// Сервисы определения IP/страны: (URL, поле IP, поле кода страны).
/// Опрашиваются по очереди до первого успешного ответа.
const SERVICES: &[(&str, &str, &str)] = &[
    ("https://api.country.is/", "ip", "country"),
    ("https://ipinfo.io/json", "ip", "country"),
    ("https://ipwho.is/", "ip", "country_code"),
];

#[derive(Debug, Clone, PartialEq)]
pub struct ExitInfo {
    pub ip: String,
    pub country: String,
}

fn agent(proxy: &ProxySettings) -> Result<ureq::Agent, String> {
    let p = match proxy.kind {
        ProxyKind::None => None,
        // Для SSH сюда передаётся local_socks(порт туннеля), а не сам SSH.
        ProxyKind::Ssh => return Err("геопроверка SSH идёт через локальный SOCKS5 туннеля".into()),
        // socks5h — DNS тоже резолвится на стороне прокси, без утечки DNS.
        ProxyKind::Socks5 => Some(format!("socks5h://{}:{}", proxy.host, proxy.port)),
        ProxyKind::Http => Some(format!("http://{}:{}", proxy.host, proxy.port)),
    };
    let p = p
        .map(|u| ureq::Proxy::new(&u).map_err(|e| format!("прокси: {e}")))
        .transpose()?;
    // Явное значение (даже None) отключает чтение прокси из переменных окружения.
    let cfg = ureq::Agent::config_builder()
        .proxy(p)
        .timeout_global(Some(Duration::from_secs(10)))
        .user_agent("Mozilla/5.0")
        .build();
    Ok(cfg.new_agent())
}

/// Определяет IP и страну выхода через прокси профиля.
pub fn lookup(proxy: &ProxySettings) -> Result<ExitInfo, String> {
    let agent = agent(proxy)?;
    let mut errors = Vec::new();
    for (url, ip_key, cc_key) in SERVICES {
        let res = agent
            .get(*url)
            .call()
            .and_then(|mut r| r.body_mut().read_json::<Value>());
        match res {
            Ok(v) => {
                let ip = v[ip_key].as_str().unwrap_or("").to_string();
                let country = v[cc_key].as_str().unwrap_or("").to_ascii_uppercase();
                if !ip.is_empty() && country.len() == 2 {
                    return Ok(ExitInfo { ip, country });
                }
                errors.push(format!("{url}: неожиданный ответ"));
            }
            Err(e) => errors.push(format!("{url}: {e}")),
        }
    }
    Err(format!("не удалось определить внешний IP ({})", errors.join("; ")))
}

/// Ok — страна выхода совпадает с ожидаемой; Err — описание проблемы.
pub fn verify(proxy: &ProxySettings, expected_country: &str) -> Result<ExitInfo, String> {
    let info = lookup(proxy)?;
    if info.country.eq_ignore_ascii_case(expected_country) {
        Ok(info)
    } else {
        Err(format!(
            "внешний IP {} находится в стране {}, а профиль настроен на {}",
            info.ip,
            info.country,
            expected_country.to_ascii_uppercase()
        ))
    }
}
