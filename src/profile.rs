//! Профили: у каждого свой каталог, обязательный прокси, своё хранилище
//! cookies/кэша (`web/` в каталоге профиля), свои пароли и закладки.

use crate::identity::Identity;
use crate::proxy::ProxySettings;
use serde::{Deserialize, Serialize};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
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
    /// Свой User-Agent; None — стандартный User-Agent WebKit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    /// Идентификатор хранилища WebKit в ~/Library/WebKit — прежнее место данных сайтов
    /// (до переноса в `web/`) и запасной вариант, если WebKit не умеет свою папку.
    pub store_id: String,
}

#[cfg(test)]
thread_local! {
    static TEST_HOME: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

pub fn base_dir() -> PathBuf {
    #[cfg(test)]
    if let Some(dir) = TEST_HOME.with_borrow(Clone::clone) {
        return dir;
    }
    if let Some(dir) = std::env::var_os("MINIBROWSER_HOME") {
        return PathBuf::from(dir);
    }
    #[cfg(windows)]
    let root = dirs::data_local_dir();
    #[cfg(not(windows))]
    let root = dirs::config_dir();
    root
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
    #[cfg(windows)]
    if is_device_name(name) {
        return Err("это имя зарезервировано в Windows".into());
    }
    if ok {
        Ok(())
    } else {
        Err("название профиля: 1–40 символов, латиница, цифры, «-» и «_»".into())
    }
}

#[cfg(any(windows, test))]
fn is_device_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || matches!(upper.as_bytes(), [b'C', b'O', b'M', b'1'..=b'9'] | [b'L', b'P', b'T', b'1'..=b'9'])
}

/// Держит блокировку профиля, пока профиль открыт в этом процессе.
pub struct ProfileLock(#[allow(dead_code)] fs::File);

// Пути внутри профиля не должны вести в хранилище другого профиля.
fn check_private_path(path: &Path) -> Result<(), String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    #[cfg(unix)]
    let linked = meta.is_symlink() || (meta.is_file() && meta.nlink() > 1);
    #[cfg(windows)]
    let linked = crate::win::is_linked(path, &meta).map_err(|e| format!("{}: {e}", path.display()))?;
    if linked {
        return Err(format!("путь профиля не должен быть ссылкой: {}", path.display()));
    }
    Ok(())
}

impl Profile {
    pub fn dir(&self) -> PathBuf {
        dir_of(&self.name)
    }

    pub fn exists(name: &str) -> bool {
        config_path(name).is_file()
    }

    pub fn check_name(name: &str) -> Result<(), String> {
        validate_name(name)?;
        // На томах macOS без учёта регистра Demo и demo могут указывать на
        // один каталог. Не открываем его под другим именем даже из CLI.
        if !fs::read_dir(profiles_dir()).map_err(|e| e.to_string())?
            .any(|entry| entry.is_ok_and(|e| e.file_name() == name))
        {
            return Err(format!("профиль «{name}» не найден, проверьте регистр имени"));
        }
        check_private_path(&dir_of(name))
    }

    pub fn load(name: &str) -> Result<Self, String> {
        Self::check_name(name)?;
        Self::load_exact(name)
    }

    fn load_exact(name: &str) -> Result<Self, String> {
        let path = config_path(name);
        check_private_path(&path)?;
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
        self.store_identifier()?;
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
        let p = Profile {
            name: name.to_string(),
            proxy,
            identity,
            user_agent: None,
            store_id: uuid::Uuid::new_v4().simple().to_string(),
        };
        p.validate()?;
        fs::create_dir_all(profiles_dir()).map_err(|e| e.to_string())?;
        // Даже без profile.json старая папка может содержать cookies и закладки.
        fs::create_dir(p.dir()).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                format!("каталог профиля «{name}» уже существует, выберите другое имя")
            } else {
                e.to_string()
            }
        })?;
        if let Err(e) = p.save() {
            let _ = fs::remove_dir(p.dir()); // только если он по-прежнему пуст
            return Err(e);
        }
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

    // ---- сессия: размер окна ----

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

    pub fn check_storage(&self) -> Result<(), String> {
        let id = self.store_identifier()?;
        for (name, other) in Self::list() {
            if name != self.name && other.is_ok_and(|p| p.store_identifier().ok() == Some(id)) {
                return Err(format!("профили «{}» и «{name}» имеют одинаковый store_id", self.name));
            }
        }
        let dir = self.dir();
        for path in [
            "web", "web/Cookies", "web/Cookies/Cookies.binarycookies", "web/Origins",
            "web/LocalStorage", "web/IndexedDB", "web/NetworkCache", "web/CacheStorage",
            "web/cookies", "web/Default", "web/EBWebView", "web/EBWebView/Default",
            "session.json", "bookmarks.json", ".lock",
        ] {
            check_private_path(&dir.join(path))?;
        }
        Ok(())
    }

    /// Где лежало хранилище WebKit до переноса в `web/` (бандл и голый бинарник).
    #[cfg(target_os = "macos")]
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
    #[cfg(target_os = "macos")]
    pub fn migrate_legacy_store(&self) -> Result<(), String> {
        let web = self.web_dir();
        if web.try_exists().map_err(|e| e.to_string())? {
            return Ok(());
        }
        let mtime = |p: &PathBuf| {
            let cookies = p.join("Cookies/Cookies.binarycookies");
            fs::metadata(if cookies.exists() { cookies } else { p.clone() })
                .and_then(|m| m.modified())
                .ok()
        };
        if let Some(newest) = self.legacy_store_dirs().into_iter().max_by_key(mtime) {
            check_private_path(&newest)?;
            fs::rename(&newest, &web).map_err(|e| format!("перенос {}: {e}", newest.display()))?;
            self.check_storage()?;
        }
        Ok(())
    }

    pub fn store_identifier(&self) -> Result<[u8; 16], String> {
        uuid::Uuid::parse_str(&self.store_id)
            .ok()
            .filter(|id| !id.is_nil())
            .map(|id| id.into_bytes())
            .ok_or_else(|| format!("профиль «{}»: неверный store_id", self.name))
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
                    let profile = check_private_path(&entry.path()).and_then(|_| Self::load_exact(name));
                    out.push((name.to_string(), profile));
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
pub(crate) mod tests {
    use super::*;
    use crate::passwords::{Credential, PasswordStore};
    use crate::proxy::ProxyKind;

    pub(crate) struct Home(PathBuf);

    impl Home {
        pub(crate) fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("mb-test-{}", uuid::Uuid::new_v4()));
            TEST_HOME.set(Some(dir.clone()));
            Self(dir)
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            TEST_HOME.set(None);
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn proxy() -> ProxySettings {
        ProxySettings { kind: ProxyKind::Socks5, host: "127.0.0.1".into(), port: 1080, ..Default::default() }
    }

    #[test]
    fn windows_device_names() {
        for name in ["CoN", "nul", "COM2", "LPT9", "aux", "prn"] {
            assert!(is_device_name(name));
        }
        for name in ["controller", "com10", "laptop", "alpha", "COM"] {
            assert!(!is_device_name(name));
        }
    }

    #[test]
    fn profile_name_is_exact_and_creating_a_profile_never_reuses_old_data() {
        let _home = Home::new();
        let p = Profile::create("Demo", proxy(), None).unwrap();
        assert!(Profile::load("demo").is_err());
        assert!(Profile::check_name("demo").is_err());
        assert_eq!(Profile::load("Demo").unwrap().store_id, p.store_id);
        fs::remove_file(config_path("Demo")).unwrap();
        fs::create_dir(p.web_dir()).unwrap();
        assert!(Profile::create("Demo", proxy(), None).is_err());
        assert!(p.web_dir().exists());
    }

    #[test]
    fn store_ids_and_cookie_paths_must_be_distinct() {
        let _home = Home::new();
        let a = Profile::create("alpha", proxy(), None).unwrap();
        let mut b = Profile::create("beta", proxy(), None).unwrap();
        assert_ne!(a.store_id, b.store_id);
        a.check_storage().unwrap();
        b.check_storage().unwrap();
        fs::create_dir_all(a.web_dir().join("Cookies")).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(a.web_dir(), b.web_dir()).unwrap();
            assert!(b.check_storage().is_err());
            fs::remove_file(b.web_dir()).unwrap();
        }
        fs::create_dir_all(b.web_dir().join("Cookies")).unwrap();
        let cookies = "Cookies/Cookies.binarycookies";
        fs::write(a.web_dir().join(cookies), []).unwrap();
        fs::hard_link(a.web_dir().join(cookies), b.web_dir().join(cookies)).unwrap();
        assert!(a.check_storage().is_err() && b.check_storage().is_err());
        fs::remove_file(b.web_dir().join(cookies)).unwrap();
        b.store_id = uuid::Uuid::nil().to_string();
        assert!(b.validate().is_err());
        b.store_id = "broken".into();
        assert!(b.validate().is_err());
        b.store_id = uuid::Uuid::parse_str(&a.store_id).unwrap().to_string();
        write_json(&config_path("beta"), &b).unwrap();
        assert!(a.check_storage().is_err() && b.check_storage().is_err());
    }

    #[test]
    fn same_origin_has_separate_autofill_and_preferences() {
        let _home = Home::new();
        let a = Profile::create("alpha", proxy(), None).unwrap();
        let mut b = Profile::create("beta", proxy(), None).unwrap();
        b.proxy.port = 9999;
        b.save().unwrap();
        assert_eq!(Profile::load("alpha").unwrap().proxy.port, 1080);
        a.save_session(&Session { width: Some(700.0), height: None }).unwrap();
        assert!(b.load_session().width.is_none());
        let site = "https://example.org";
        let account = |name: &str| Credential { username: name.into(), password: "sample".into() };
        PasswordStore::open(&a).save(site, account("first")).unwrap();
        assert!(PasswordStore::open(&b).get(site).is_empty());
        PasswordStore::open(&b).save(site, account("second")).unwrap();
        assert_eq!(PasswordStore::open(&a).get(site), &[account("first")]);
        PasswordStore::forget_profile(&a.name).unwrap();
        assert!(PasswordStore::open(&a).get(site).is_empty());
        assert_eq!(PasswordStore::open(&b).get(site), &[account("second")]);
    }

    #[test]
    fn proxy_is_mandatory_and_lock_is_exclusive() {
        let _home = Home::new();

        assert!(Profile::create("direct", ProxySettings::default(), None).is_err());
        let p = Profile::create("usa", proxy(), None).unwrap();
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
    }
}
