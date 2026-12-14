//! Профили: у каждого свой каталог, обязательный прокси, своё хранилище
//! cookies/кэша (`web/` в каталоге профиля), свои пароли и закладки.

use crate::identity::Identity;
use crate::proxy::ProxySettings;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Profile {
    #[serde(skip)]
    pub name: String,
    #[serde(default)]
    pub proxy: ProxySettings,
    /// Страна/язык/пояс/геопозиция; None — без подмены (реальные значения системы).
    #[serde(default)]
    pub identity: Option<Identity>,
    /// Свой User-Agent; None — Chrome для macOS по умолчанию (см. chrome.rs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    /// Идентификатор хранилища WebKit в ~/Library/WebKit — прежнее место данных сайтов
    /// (до переноса в `web/`) и запасной вариант, если WebKit не умеет свою папку.
    pub store_id: String,
}

pub fn base_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("MINIBROWSER_HOME") {
        return PathBuf::from(dir);
    }
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("minibrowser")
}

pub fn profiles_dir() -> PathBuf {
    base_dir().join("profiles")
}

pub fn validate_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 40
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if ok {
        Ok(())
    } else {
        Err("название профиля: 1–40 символов, латиница, цифры, «-» и «_»".into())
    }
}

/// Держит блокировку профиля, пока профиль открыт в этом процессе.
pub struct ProfileLock(#[allow(dead_code)] fs::File);

impl Profile {
    pub fn dir(&self) -> PathBuf {
        dir_of(&self.name)
    }

    pub fn exists(name: &str) -> bool {
        config_path(name).is_file()
    }

    pub fn load(name: &str) -> Result<Self, String> {
        validate_name(name)?;
        let path = config_path(name);
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("не удалось прочитать {}: {e}", path.display()))?;
        let mut p: Profile = serde_json::from_str(&text)
            .map_err(|e| format!("повреждён {}: {e}", path.display()))?;
        p.name = name.to_string();
        Ok(p)
    }

    /// Профиль пригоден к запуску: прокси задан, остальные настройки корректны.
    pub fn validate(&self) -> Result<(), String> {
        self.proxy.require()?;
        if let Some(i) = &self.identity {
            i.validate()?;
        }
        Ok(())
    }

    pub fn create(
        name: &str,
        proxy: ProxySettings,
        identity: Option<Identity>,
    ) -> Result<Self, String> {
        validate_name(name)?;
        if Self::exists(name) {
            return Err(format!("профиль «{name}» уже существует"));
        }
        let p = Profile {
            name: name.to_string(),
            proxy,
            identity,
            user_agent: None,
            store_id: uuid::Uuid::new_v4().simple().to_string(),
        };
        p.save()?;
        Ok(p)
    }

    pub fn save(&self) -> Result<(), String> {
        self.validate()?;
        write_json(&config_path(&self.name), self)
    }

    /// Удаляет каталог профиля (настройки, закладки, сессию). Cookies WebKit
    /// и пароли из связки ключей удаляет вызывающий код.
    pub fn delete_files(&self) -> Result<(), String> {
        fs::remove_dir_all(self.dir()).map_err(|e| format!("{}: {e}", self.dir().display()))
    }

    // ---- блокировка «профиль открыт» ----

    /// Захватывает профиль для этого процесса. Ошибка — профиль уже открыт.
    /// Блокировка снимается ОС автоматически, даже если процесс упал.
    pub fn lock(&self) -> Result<ProfileLock, String> {
        fs::create_dir_all(self.dir()).map_err(|e| e.to_string())?;
        let f = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.dir().join(".lock"))
            .map_err(|e| e.to_string())?;
        match crate::flock::try_exclusive(&f) {
            Ok(true) => {
                // PID владельца — чтобы лаунчер мог вывести окно на передний план.
                use std::io::Write;
                let mut f = f;
                let _ = f.set_len(0);
                let _ = write!(f, "{}", std::process::id());
                let _ = f.flush();
                Ok(ProfileLock(f))
            }
            Ok(false) => Err(format!("профиль «{}» уже открыт в другом окне", self.name)),
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn is_running(name: &str) -> bool {
        let Ok(f) = fs::OpenOptions::new()
            .write(true)
            .open(dir_of(name).join(".lock"))
        else {
            return false;
        };
        matches!(crate::flock::try_exclusive(&f), Ok(false))
    }

    /// PID процесса, в котором профиль открыт.
    pub fn running_pid(name: &str) -> Option<i32> {
        if !Self::is_running(name) {
            return None;
        }
        fs::read_to_string(dir_of(name).join(".lock")).ok()?.trim().parse().ok()
    }

    /// Попросить открытое окно профиля выйти на передний план.
    pub fn request_activate(name: &str) -> Result<(), String> {
        fs::write(activate_flag(name), b"").map_err(|e| e.to_string())
    }

    /// Окно профиля проверяет, не просили ли его показаться (и снимает запрос).
    pub fn take_activate_request(&self) -> bool {
        fs::remove_file(activate_flag(&self.name)).is_ok()
    }

    // ---- закладки ----

    pub fn load_bookmarks(&self) -> Result<Vec<Bookmark>, String> {
        let path = self.dir().join("bookmarks.json");
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    pub fn save_bookmarks(&self, b: &[Bookmark]) -> Result<(), String> {
        write_json(&self.dir().join("bookmarks.json"), &b)
    }

    // ---- сессия: последняя страница и размер окна ----

    pub fn load_session(&self) -> Session {
        read_json(&self.dir().join("session.json")).unwrap_or_default()
    }

    pub fn save_session(&self, s: &Session) -> Result<(), String> {
        write_json(&self.dir().join("session.json"), s)
    }

    /// Cookies, localStorage, IndexedDB, кэш — в каталоге профиля.
    pub fn web_dir(&self) -> PathBuf {
        self.dir().join("web")
    }

    /// Где лежало хранилище WebKit до переноса в `web/` (бандл и голый бинарник).
    pub fn legacy_store_dirs(&self) -> Vec<PathBuf> {
        let Ok(id) = uuid::Uuid::parse_str(&self.store_id) else { return Vec::new() };
        let Some(home) = dirs::home_dir() else { return Vec::new() };
        let ids = [id.hyphenated().to_string(), id.hyphenated().to_string().to_uppercase()];
        ["local.minibrowser", "minibrowser"]
            .iter()
            .flat_map(|app| ids.iter().map(move |i| (app, i)))
            .map(|(app, i)| home.join("Library/WebKit").join(app).join("WebsiteDataStore").join(i))
            .filter(|p| p.is_dir())
            .collect()
    }

    /// Переносит cookies и кэш из ~/Library/WebKit в `web/` (однократно, профиль
    /// должен быть захвачен этим процессом). Из нескольких копий берётся свежая.
    pub fn migrate_legacy_store(&self) -> Result<(), String> {
        let legacy = self.legacy_store_dirs();
        if legacy.is_empty() {
            return Ok(());
        }
        let web = self.web_dir();
        if !web.exists() {
            let mtime = |p: &PathBuf| {
                let cookies = p.join("Cookies/Cookies.binarycookies");
                fs::metadata(if cookies.exists() { cookies } else { p.clone() })
                    .and_then(|m| m.modified())
                    .ok()
            };
            let newest = legacy.iter().max_by_key(|p| mtime(p)).cloned().unwrap_or_default();
            fs::rename(&newest, &web).map_err(|e| format!("перенос {}: {e}", newest.display()))?;
        }
        for p in legacy {
            let _ = fs::remove_dir_all(p);
        }
        Ok(())
    }

    pub fn store_identifier(&self) -> [u8; 16] {
        uuid::Uuid::parse_str(&self.store_id)
            .map(|u| *u.as_bytes())
            .unwrap_or_else(|_| {
                // Не должно случаться, но на всякий случай — детерминированно от имени.
                let mut id = [0u8; 16];
                for (i, b) in self.name.bytes().enumerate() {
                    id[i % 16] ^= b;
                }
                id
            })
    }

    /// Все профили, включая повреждённые (с текстом ошибки).
    pub fn list() -> Vec<(String, Result<Profile, String>)> {
        let mut out = Vec::new();
        if let Ok(rd) = fs::read_dir(profiles_dir()) {
            for entry in rd.flatten() {
                if let Some(name) = entry.file_name().to_str()
                    && validate_name(name).is_ok()
                    && entry.path().is_dir()
                {
                    out.push((name.to_string(), Profile::load(name)));
                }
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

fn dir_of(name: &str) -> PathBuf {
    profiles_dir().join(name)
}

fn activate_flag(name: &str) -> PathBuf {
    dir_of(name).join(".activate")
}

fn config_path(name: &str) -> PathBuf {
    dir_of(name).join("profile.json")
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Bookmark {
    pub title: String,
    pub url: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Session {
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub width: Option<f64>,
    #[serde(default)]
    pub height: Option<f64>,
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    serde_json::from_str(&fs::read_to_string(path).ok()?).ok()
}

/// Атомарная запись: во временный файл, затем rename.
fn write_json<T: Serialize + ?Sized>(path: &Path, v: &T) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let text = serde_json::to_string_pretty(v).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, text).map_err(|e| format!("{}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::ProxyKind;

    #[test]
    fn proxy_is_mandatory_and_lock_is_exclusive() {
        let dir = std::env::temp_dir().join(format!("mb-test-{}", uuid::Uuid::new_v4()));
        // SAFETY: единственный тест, трогающий окружение; других потоков с env нет.
        unsafe { std::env::set_var("MINIBROWSER_HOME", &dir) };

        assert!(Profile::create("direct", ProxySettings::default(), None).is_err());
        let proxy = ProxySettings { kind: ProxyKind::Socks5, host: "127.0.0.1".into(), port: 1080, ..Default::default() };
        let p = Profile::create("usa", proxy, None).unwrap();
        assert!(Profile::create("usa", p.proxy.clone(), None).is_err(), "дубликат имени");
        use crate::flock::eventually;
        assert!(eventually(|| !Profile::is_running("usa")));
        let mut lock = None;
        assert!(eventually(|| { lock = p.lock().ok(); lock.is_some() }));
        assert!(Profile::is_running("usa"));
        assert!(p.lock().is_err(), "второй захват должен падать");
        drop(lock);
        assert!(eventually(|| !Profile::is_running("usa")), "после закрытия профиль свободен");
        assert_eq!(Profile::list().len(), 1);
        assert!(p.load_bookmarks().unwrap().is_empty());
        let saved = vec![Bookmark { title: "Поиск".into(), url: "https://example.org/".into() }];
        p.save_bookmarks(&saved).unwrap();
        assert_eq!(p.load_bookmarks().unwrap(), saved);
        let other = Profile::create("other", p.proxy.clone(), None).unwrap();
        assert!(other.load_bookmarks().unwrap().is_empty());
        other.delete_files().unwrap();
        p.save_bookmarks(&[]).unwrap();
        assert!(p.load_bookmarks().unwrap().is_empty());
        fs::write(p.dir().join("bookmarks.json"), "[").unwrap();
        assert!(p.load_bookmarks().is_err());
        p.delete_files().unwrap();
        assert!(Profile::list().is_empty());
        let _ = fs::remove_dir_all(dir);
    }
}
