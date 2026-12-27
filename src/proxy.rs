//! Конфигурация прокси профиля и проверка его доступности.

use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyKind {
    /// Прямое соединение — разрешено только если явно выбрано в профиле.
    #[default]
    None,
    Http,
    Socks5,
    /// SSH-туннель: браузер сам поднимает `ssh -D` (SOCKS5 на 127.0.0.1).
    Ssh,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxySettings {
    pub kind: ProxyKind,
    #[serde(default)]
    pub host: String,
    /// Для SSH — порт SSH (0 — из ~/.ssh/config или 22).
    #[serde(default)]
    pub port: u16,
    /// SSH: пользователь (None — из ~/.ssh/config или root).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// SSH: путь к ключу (None — из ~/.ssh/config, ssh-agent или стандартные ключи).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// SSH: ключи из хранилища браузера (имена в vault). Если заданы — используются
    /// только они, файлы из ~/.ssh не нужны.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vault_keys: Vec<String>,
    /// SSH: сетевой интерфейс для соединения с сервером, например en0 — в обход VPN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
}

const TIMEOUT: Duration = Duration::from_secs(4);

impl ProxySettings {
    pub fn is_direct(&self) -> bool {
        self.kind == ProxyKind::None
    }

    pub fn is_ssh(&self) -> bool {
        self.kind == ProxyKind::Ssh
    }

    /// Локальный SOCKS5 (конец SSH-туннеля).
    pub fn local_socks(port: u16) -> Self {
        Self { kind: ProxyKind::Socks5, host: "127.0.0.1".into(), port, ..Default::default() }
    }

    /// Пустые строки → None, ~ в пути ключа раскрывается.
    pub fn normalized(mut self) -> Self {
        let clean = |v: Option<String>| v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        self.host = self.host.trim().to_string();
        self.user = clean(self.user);
        self.interface = clean(self.interface);
        self.vault_keys.retain(|k| !k.trim().is_empty());
        self.key = clean(self.key).map(|k| match k.strip_prefix("~/") {
            Some(rest) => dirs::home_dir().map(|h| h.join(rest).display().to_string()).unwrap_or(k),
            None => k,
        });
        self
    }

    /// Разбор строки вида `socks5://127.0.0.1:1080`, `http://host:3128`,
    /// `ssh://[user@]host[:port]` или `none`.
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if s.is_empty() || s.eq_ignore_ascii_case("none") || s.eq_ignore_ascii_case("direct") {
            return Ok(Self::default());
        }
        let (scheme, rest) = s
            .split_once("://")
            .ok_or_else(|| format!("ожидается scheme://host:port, получено «{s}»"))?;
        let kind = match scheme.to_ascii_lowercase().as_str() {
            "http" => ProxyKind::Http,
            "socks5" | "socks5h" | "socks" => ProxyKind::Socks5,
            "ssh" => {
                let rest = rest.trim_end_matches('/');
                let (user, hostport) = match rest.rsplit_once('@') {
                    Some((u, h)) => (Some(u.to_string()), h),
                    None => (None, rest),
                };
                let (host, port) = match hostport.rsplit_once(':') {
                    Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => {
                        (h, p.parse().map_err(|_| format!("неверный порт «{p}»"))?)
                    }
                    _ => (hostport, 0),
                };
                let host = host.trim_start_matches('[').trim_end_matches(']').to_string();
                let p = Self { kind: ProxyKind::Ssh, host, port, user, ..Default::default() };
                p.validate()?;
                return Ok(p);
            }
            other => return Err(format!("неподдерживаемый тип прокси «{other}»")),
        };
        let rest = rest.trim_end_matches('/');
        let (host, port) = rest
            .rsplit_once(':')
            .ok_or_else(|| "не указан порт прокси".to_string())?;
        let port: u16 = port.parse().map_err(|_| format!("неверный порт «{port}»"))?;
        let host = host.trim_start_matches('[').trim_end_matches(']').to_string();
        let p = Self { kind, host, port, ..Default::default() };
        p.validate()?;
        Ok(p)
    }

    /// Прокси обязателен: без него профиль не создаётся и не запускается.
    pub fn require(&self) -> Result<(), String> {
        if self.is_direct() {
            return Err("у профиля должен быть прокси — без прокси браузер не запускается".into());
        }
        self.validate()
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.is_direct() {
            return Ok(());
        }
        if self.host.trim().is_empty() {
            return Err(if self.is_ssh() { "не указан SSH-сервер" } else { "не указан адрес прокси" }.into());
        }
        let bad = |s: &str| s.chars().any(|c| c.is_whitespace() || "\"'`$;|&<>%".contains(c));
        if bad(&self.host) {
            return Err("недопустимые символы в адресе".into());
        }
        if !self.is_ssh() {
            if self.port == 0 {
                return Err("не указан порт прокси".into());
            }
            return Ok(());
        }
        if self.user.as_deref().is_some_and(bad) {
            return Err("недопустимые символы в имени пользователя".into());
        }
        if !cfg!(target_os = "macos") && self.interface.is_some() {
            return Err("привязка SSH к интерфейсу доступна только в macOS".into());
        }
        if let Some(i) = &self.interface
            && !i.chars().all(|c| c.is_ascii_alphanumeric())
        {
            return Err("интерфейс: имя вида en0".into());
        }
        if let Some(k) = &self.key {
            if k.contains("PRIVATE KEY-----") || k.contains(['\n', '\r']) {
                return Err("Для текста ключа выберите «Вставить ключ».".into());
            }
            if !std::path::Path::new(k).is_file() {
                return Err(format!("файл ключа не найден: {k}"));
            }
        }
        Ok(())
    }

    pub fn display(&self) -> String {
        match self.kind {
            ProxyKind::None => "без прокси".into(),
            ProxyKind::Http => format!("HTTP {}:{}", self.host, self.port),
            ProxyKind::Socks5 => format!("SOCKS5 {}:{}", self.host, self.port),
            ProxyKind::Ssh => {
                let mut s = String::from("SSH ");
                if let Some(u) = &self.user {
                    s += &format!("{u}@");
                }
                s += &self.host;
                if self.port != 0 {
                    s += &format!(":{}", self.port);
                }
                if let Some(i) = &self.interface {
                    s += &format!(" через {i}");
                }
                if !self.vault_keys.is_empty() {
                    s += " · ключ в хранилище";
                }
                s
            }
        }
    }

    pub fn to_wry(&self) -> Option<wry::ProxyConfig> {
        let ep = wry::ProxyEndpoint {
            host: self.host.clone(),
            port: self.port.to_string(),
        };
        match self.kind {
            // SSH сам по себе не прокси для WebKit — используется local_socks(порт туннеля).
            ProxyKind::None | ProxyKind::Ssh => None,
            ProxyKind::Http => Some(wry::ProxyConfig::Http(ep)),
            ProxyKind::Socks5 => Some(wry::ProxyConfig::Socks5(ep)),
        }
    }

    /// Проверяет, что прокси отвечает. Для SOCKS5 выполняется рукопожатие,
    /// для HTTP — TCP-подключение. Ошибка означает, что работать через профиль нельзя.
    pub fn check(&self) -> Result<(), String> {
        if self.is_direct() {
            return Ok(());
        }
        if self.is_ssh() {
            return Err("SSH-туннель проверяется через tunnel::Tunnel".into());
        }
        self.validate()?;
        let addr = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|e| format!("не удалось разрешить {}: {e}", self.host))?
            .next()
            .ok_or_else(|| format!("нет адресов для {}", self.host))?;
        let mut stream = TcpStream::connect_timeout(&addr, TIMEOUT)
            .map_err(|e| format!("{} недоступен: {e}", self.display()))?;
        stream.set_read_timeout(Some(TIMEOUT)).ok();
        stream.set_write_timeout(Some(TIMEOUT)).ok();

        if self.kind == ProxyKind::Socks5 {
            // Приветствие SOCKS5: версия 5, один метод — «без аутентификации».
            stream
                .write_all(&[0x05, 0x01, 0x00])
                .map_err(|e| format!("SOCKS5: ошибка записи: {e}"))?;
            let mut reply = [0u8; 2];
            stream
                .read_exact(&mut reply)
                .map_err(|e| format!("SOCKS5: нет ответа: {e}"))?;
            match reply {
                [0x05, 0x00] => {}
                [0x05, 0xFF] => {
                    return Err("SOCKS5-прокси требует аутентификацию (не поддерживается)".into());
                }
                _ => return Err(format!("SOCKS5: неожиданный ответ {reply:02x?}")),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_variants() {
        let p = ProxySettings::parse("socks5://127.0.0.1:1080").unwrap();
        assert_eq!(p.kind, ProxyKind::Socks5);
        assert_eq!(p.host, "127.0.0.1");
        assert_eq!(p.port, 1080);
        assert_eq!(ProxySettings::parse("http://[::1]:3128").unwrap().host, "::1");
        assert!(ProxySettings::parse("none").unwrap().is_direct());
        assert!(ProxySettings::parse("ftp://x:1").is_err());
        assert!(ProxySettings::parse("http://x").is_err());
        let s = ProxySettings::parse("ssh://root@198.51.100.10:443").unwrap();
        assert_eq!((s.kind, s.user.as_deref(), s.host.as_str(), s.port), (ProxyKind::Ssh, Some("root"), "198.51.100.10", 443));
        let s = ProxySettings::parse("ssh://my_server").unwrap();
        assert_eq!((s.host.as_str(), s.port, s.user), ("my_server", 0, None));
        assert!(ProxySettings::parse("ssh://evil;rm").is_err());
    }

    #[test]
    fn unreachable_proxy_fails() {
        // Порт 1 на localhost почти наверняка закрыт.
        let p = ProxySettings::parse("socks5://127.0.0.1:1").unwrap();
        assert!(p.check().is_err());
    }
}
