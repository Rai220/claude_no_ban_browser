//! Локальное сопряжение с Claude US. Запросы не попадают в аргументы процесса,
//! .activate или журнал. Ответ возвращается по тому же соединению.
use super::{App, NetState, Profile, Tab, UserEvent};
use serde::Deserialize;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tao::event_loop::EventLoopProxy;
use url::Url;

const LIMIT: usize = 16 * 1024;
const TTL: Duration = Duration::from_secs(300);
const REJECTED: &[u8] = b"{\"status\":\"rejected\"}\n";
const OPENED: &[u8] = b"{\"status\":\"opened\"}\n";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Open {
    profile: String,
    store_id: String,
    url: String,
}

pub(super) fn directory() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("MINIBROWSER_HOME") {
        return Some(PathBuf::from(home).join("desktop"));
    }
    Some(dirs::home_dir()?.join("Library/Application Support/Claude US"))
}

fn uid() -> libc::uid_t {
    // SAFETY: geteuid не принимает указателей.
    unsafe { libc::geteuid() }
}

fn private_dir(dir: &Path) -> bool {
    dir.is_absolute()
        && fs::symlink_metadata(dir)
            .is_ok_and(|m| m.is_dir() && m.uid() == uid() && m.mode() & 0o777 == 0o700)
}

fn private_file(m: &fs::Metadata) -> bool {
    m.is_file() && m.uid() == uid() && m.nlink() == 1 && m.mode() & 0o777 == 0o600
}

pub(super) fn enabled(dir: &Path) -> bool {
    private_dir(dir) && fs::symlink_metadata(dir.join("enabled")).is_ok_and(|m| private_file(&m))
}

fn current(profile: &Profile) -> bool {
    profile.proxy.is_ssh()
        && Profile::load(&profile.name).is_ok_and(|saved| {
            saved.store_id == profile.store_id
                && saved.proxy == profile.proxy
                && saved.identity == profile.identity
                && saved.user_agent == profile.user_agent
        })
}

pub(super) fn paired(profile: &Profile) -> bool {
    directory().is_some_and(|dir| enabled(&dir))
        && current(profile)
        && profile.check_storage().is_ok()
}

// В sockaddr_un на macOS помещается до 103 байт пути и завершающий ноль.
// Оба варианта содержат полный UUID. Короткий путь нужен для длинного HOME.
pub(super) fn socket_directory(dir: &Path, profile: &Profile) -> Option<PathBuf> {
    let key = uuid::Uuid::from_bytes(profile.store_identifier().ok()?).simple();
    let folder = dir.join(format!("p-{key}"));
    if folder.join("s").as_os_str().len() <= 103 {
        Some(folder)
    } else {
        Some(PathBuf::from(format!("/tmp/minibrowser-{}-{key}", uid())))
    }
}

pub(super) fn launch(profile: &Profile) -> bool {
    if !paired(profile) {
        return false;
    }
    let Some(home) = dirs::home_dir() else {
        return false;
    };
    let path = home.join("Applications/Claude US.app");
    path.join("Contents/MacOS/ClaudeUS").is_file()
        && std::process::Command::new("/usr/bin/open")
            .arg("-n")
            .arg(path)
            .arg("--args")
            .arg("--profile")
            .arg(&profile.name)
            .arg(&profile.store_id)
            .status()
            .is_ok_and(|s| s.success())
}

// Фиксированный authority также исключает userinfo, нестандартные порты,
// экранированные имена, неоднозначный разбор обратных косых и пробелов.
fn https(s: &str, host: &str) -> Option<Url> {
    if s.len() > LIMIT
        || !s.starts_with(&format!("https://{host}/"))
        || s.chars()
            .any(|c| c == '\\' || c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let u = Url::parse(s).ok()?;
    let path = s
        .strip_prefix(&format!("https://{host}"))?
        .split('?')
        .next()?;
    if !s.is_ascii() || s.contains('#') || path.contains('%') || path != u.path() {
        return None;
    }
    (u.host_str() == Some(host)).then_some(u)
}

fn allowed(s: &str) -> bool {
    s == "https://claude.ai/login"
        || https(s, "claude.com").is_some_and(|u| u.path() == "/cai/login/app-google-auth")
        || https(s, "claude.ai").is_some_and(|u| u.path() == "/login/app-google-auth")
}

pub(super) fn callback(s: &str) -> bool {
    s.len() < LIMIT - 64
        && s.is_ascii()
        && !s.contains('#')
        && !s
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
        && s.strip_prefix("claude://login/google-auth?")
            .is_some_and(|query| !query.is_empty())
        && Url::parse(s).is_ok()
}

fn same_user(stream: &UnixStream) -> bool {
    let (mut peer, mut group) = (0, 0);
    // SAFETY: сокет открыт, оба указателя действительны до возврата getpeereid.
    unsafe { libc::getpeereid(stream.as_raw_fd(), &mut peer, &mut group) == 0 && peer == uid() }
}

pub(super) fn connected(stream: &UnixStream) -> bool {
    let mut byte = 0u8;
    // SAFETY: буфер на один байт, MSG_PEEK не потребляет данные. На входе допустима одна строка.
    let n = unsafe {
        libc::recv(
            stream.as_raw_fd(),
            (&mut byte as *mut u8).cast(),
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock
}

pub(super) fn read_message(stream: &UnixStream) -> Option<Vec<u8>> {
    if !same_user(stream) {
        return None;
    }
    // В Darwin accept() может наследовать O_NONBLOCK слушающего сокета.
    stream.set_nonblocking(false).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    let mut line = Vec::new();
    let mut input = BufReader::new(stream.take(LIMIT as u64));
    input.read_until(b'\n', &mut line).ok()?;
    if !line.ends_with(b"\n") || !input.buffer().is_empty() {
        return None;
    }
    Some(line)
}

fn read_request(stream: &UnixStream, profile: &Profile) -> Option<String> {
    let request: Open = serde_json::from_slice(&read_message(stream)?).ok()?;
    (request.profile == profile.name
        && request.store_id == profile.store_id
        && allowed(&request.url))
    .then_some(request.url)
}

pub(super) struct Listener {
    pub(super) socket: UnixListener,
    path: PathBuf,
    _lock: File,
}

impl Listener {
    fn bind(dir: &Path) -> io::Result<Self> {
        Self::named(dir, "s", "browser.lock")
    }

    pub(super) fn named(dir: &Path, name: &str, lock: &str) -> io::Result<Self> {
        match fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e),
        }
        if !private_dir(dir) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        // Старый процесс профиля может завершаться одновременно с открытием нового.
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(dir.join(lock))?;
        if !private_file(&lock.metadata()?) || !crate::flock::try_exclusive(&lock)? {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        let path = dir.join(name);
        if let Ok(m) = fs::symlink_metadata(&path) {
            if !m.file_type().is_socket() || m.uid() != uid() {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            fs::remove_file(&path)?;
        }
        let socket = UnixListener::bind(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket,
            path,
            _lock: lock,
        })
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub(super) struct Request {
    stream: Arc<UnixStream>,
    until: Instant,
    url: String,
    root: Option<usize>,
}

pub(super) fn watch(profile: &Profile, events: EventLoopProxy<UserEvent>) {
    if !profile.proxy.is_ssh() {
        return;
    }
    let Some(dir) = directory() else {
        return;
    };
    let Some(folder) = socket_directory(&dir, profile) else {
        return;
    };
    let p = profile.clone();
    std::thread::spawn(move || {
        let mut listener = None;
        let mut active = Weak::<UnixStream>::new();
        let mut until = Instant::now();
        loop {
            std::thread::sleep(Duration::from_millis(250));
            let ready =
                enabled(&dir) && current(&p) && (listener.is_none() || private_dir(&folder));
            if let Some(peer) = active.upgrade()
                && (!ready || Instant::now() >= until || !connected(&peer))
            {
                let _ = peer.shutdown(std::net::Shutdown::Both);
                active = Weak::new();
            }
            if !ready {
                if listener.take().is_some()
                    && events.send_event(UserEvent::DesktopLink(false)).is_err()
                {
                    break;
                }
                continue;
            }
            if listener.is_none() {
                let Ok(bound) = Listener::bind(&folder) else {
                    continue;
                };
                listener = Some(bound);
                if events.send_event(UserEvent::DesktopLink(true)).is_err() {
                    break;
                }
            }
            let Some(server) = &listener else {
                continue;
            };
            let Ok((mut stream, _)) = server.socket.accept() else {
                continue;
            };
            let url = read_request(&stream, &p);
            if stream
                .set_write_timeout(Some(Duration::from_millis(200)))
                .is_err()
            {
                continue;
            }
            let Some(url) = url.filter(|_| active.upgrade().is_none() && paired(&p)) else {
                let _ = stream.write_all(REJECTED);
                continue;
            };
            let stream = Arc::new(stream);
            active = Arc::downgrade(&stream);
            until = Instant::now() + TTL;
            let request = Request {
                stream,
                until,
                url,
                root: None,
            };
            if events.send_event(UserEvent::DesktopOpen(request)).is_err() {
                break;
            }
        }
    });
}

fn is_source(tab: &Tab, root: usize, origin: &str) -> bool {
    (tab.id == root || tab.opener == Some(root))
        && (https(origin, "claude.ai").is_some_and(|u| u.path().starts_with("/login/"))
            || https(origin, "claude.com").is_some_and(|u| u.path().starts_with("/cai/login/")))
}

impl App {
    pub(super) fn desktop_open(&mut self, mut request: Request) {
        if !paired(&self.profile)
            || matches!(self.net, NetState::Down(_))
            || !connected(&request.stream)
            || Instant::now() >= request.until
        {
            let _ = (&*request.stream).write_all(REJECTED);
            return;
        }
        if self.net == NetState::Checking {
            // Не подтверждаем открытие, пока профиль не проверил сеть.
            self.desktop = Some(request);
            return;
        }
        if !self.open_login_tab(&mut request) {
            let _ = (&*request.stream).write_all(REJECTED);
            return;
        }
        if (&*request.stream).write_all(OPENED).is_ok() {
            self.desktop = request.root.map(|_| request);
            self.handle(UserEvent::Activate);
        }
    }

    fn open_login_tab(&mut self, request: &mut Request) -> bool {
        let auth = request.url != "https://claude.ai/login";
        self.new_tab(std::mem::take(&mut request.url));
        let tab = &self.tabs[self.active];
        request.root = auth.then_some(tab.id);
        tab.view.is_some()
    }

    pub(super) fn desktop_ready(&mut self) {
        if let Some(request) = self.desktop.take() {
            if request.root.is_none() {
                self.desktop_open(request);
            } else if self.net == NetState::Ok
                && connected(&request.stream)
                && Instant::now() < request.until
                && paired(&self.profile)
            {
                self.desktop = Some(request);
            }
        }
    }

    pub(super) fn desktop_return(&mut self, i: usize, url: &str) {
        let Some(request) = &self.desktop else {
            return;
        };
        let Some(root) = request.root else {
            return;
        };
        let Some(current) = self.tabs[i].view.as_ref().and_then(|v| v.url().ok()) else {
            return;
        };
        if self.net != NetState::Ok
            || !callback(url)
            || !is_source(&self.tabs[i], root, &current)
            || !self.tabs.iter().any(|t| t.id == root && t.view.is_some())
            || Instant::now() >= request.until
            || !paired(&self.profile)
            || !connected(&request.stream)
        {
            return;
        }
        let mut line = serde_json::json!({"status":"return", "url":url}).to_string();
        line.push('\n');
        if line.len() <= LIMIT {
            let _ = (&*request.stream).write_all(line.as_bytes());
        }
        self.desktop = None;
    }

    pub(super) fn desktop_cancel_tab(&mut self, i: usize) {
        if self
            .desktop
            .as_ref()
            .is_some_and(|r| r.root == Some(self.tabs[i].id))
        {
            self.desktop = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            // Короткий путь не зависит от ограничения sun_path для длинного TMPDIR.
            let path = Path::new("/tmp").join(format!("mb-{}", uuid::Uuid::new_v4().simple()));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn explicit_login_targets_only() {
        for good in [
            "https://claude.ai/login",
            "https://claude.ai/login/app-google-auth",
            "https://claude.com/cai/login/app-google-auth?fixture=demo",
        ] {
            assert!(allowed(good), "{good}");
        }
        for bad in [
            "http://claude.ai/login",
            "https://claude.com/cai/login/app-google-auth-other",
            "https://claude.com/cai/login/app-google-auth#extra",
            "https://claude.com/other",
            "https://claude.ai/login?foo=bar",
            "https://claude.com/other/../cai/login/app-google-auth",
            "https://claude.ai:9000/login",
            "https://name@claude.ai/login",
            "https://claude.ai@example.org/login",
            "https://claude.ai.example.org/login",
            "https://claude.ai/login-other",
            "https://claude.ai/desktop/../settings",
            "https://claude.ai/auth/\n",
            "https://accounts.google.com/o/oauth2/auth",
            "https://accounts.google.com/o/oauth2/auth?redirect_uri=https://claude.ai.example.org/x",
            "https://accounts.google.com/o/oauth2/auth?redirect_uri=https://claude.ai/a&redirect_uri=https://claude.ai/b",
            "https://accounts.google.com/o/oauth2/auth?redirect_uri=http://claude.ai/a",
            "https://accounts.google.com/other?redirect_uri=https://claude.ai/a",
        ] {
            assert!(!allowed(bad), "{bad}");
        }
    }

    #[test]
    fn only_auth_tab_and_its_own_popup_can_return() {
        assert!(callback("claude://login/google-auth?state=a"));

        for s in [
            "claude://claude.ai/",
            "claude://login/google-auth",
            "claude://claude.ai/oauth/callback?x=1#extra",
            "claude://claude.ai:443/desktop/callback",
            "claude://login/google-auth/other",
            "claude://other/desktop/callback",
            "claude://user@claude.ai/desktop/callback",
            "https://claude.ai/oauth/callback",
            "claude://login/google-auth?x=\n",
        ] {
            assert!(!callback(s));
        }
        let root = Tab::new(String::new());
        let mut child = Tab::new(String::new());
        let here = "https://claude.ai/login/popup-google-auth";
        assert!(is_source(&root, root.id, here));
        assert!(is_source(
            &root,
            root.id,
            "https://claude.com/cai/login/popup-google-auth"
        ));
        assert!(!is_source(&root, root.id, "https://claude.ai/new"));
        assert!(!is_source(&child, root.id, here));
        child.opener = Some(root.id);
        assert!(is_source(&child, root.id, here));
        assert!(!is_source(&child, root.id, "https://other.example/"));
        assert!(!is_source(&child, root.id, "http://claude.ai/login"));
        assert!(!is_source(&root, root.id, "https://claude.ai:444/login"));
    }

    #[test]
    fn private_marker_and_socket_directory() {
        let tmp = Temp::new();
        let path = tmp.0.join("enabled");
        assert!(!enabled(&tmp.0));
        fs::write(&path, b"").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(enabled(&tmp.0));
        fs::set_permissions(&tmp.0, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!enabled(&tmp.0));
        fs::set_permissions(&tmp.0, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!enabled(&tmp.0));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let other = tmp.0.join("other");
        fs::rename(&path, &other).unwrap();
        symlink(&other, &path).unwrap();
        assert!(!enabled(&tmp.0));
        fs::remove_file(&path).unwrap();
        fs::hard_link(&other, &path).unwrap();
        assert!(!enabled(&tmp.0));

        let folder = tmp.0.join("socket");
        let real = tmp.0.join("real");
        fs::DirBuilder::new().mode(0o700).create(&real).unwrap();
        symlink(&real, &folder).unwrap();
        assert!(Listener::bind(&folder).is_err());
        assert!(!real.join("s").exists());
    }

    fn profile(name: &str) -> Profile {
        Profile {
            name: name.to_owned(),
            proxy: crate::proxy::ProxySettings::parse("ssh://fixture.invalid:22").unwrap(),
            identity: None,
            user_agent: None,
            store_id: uuid::Uuid::new_v4().simple().to_string(),
        }
    }

    fn open_json(profile: &Profile) -> Vec<u8> {
        let mut request = serde_json::to_vec(&serde_json::json!({
            "profile":profile.name,"store_id":profile.store_id,"url":"https://claude.ai/login"
        }))
        .unwrap();
        request.push(b'\n');
        request
    }

    #[test]
    fn distinct_endpoints_and_exact_pair_required() {
        let tmp = Temp::new();
        let first = profile("Demo");
        let second = profile("Other");
        let one = socket_directory(&tmp.0, &first).unwrap();
        let two = socket_directory(&tmp.0, &second).unwrap();
        let a = Listener::bind(&one).unwrap();
        let b = Listener::bind(&two).unwrap();
        assert_ne!(a.path, b.path);
        assert!(private_dir(&one));
        assert!(private_dir(&two));
        let mut renamed = first.clone();
        renamed.name = "demo".into();
        let replaced = profile("Demo");
        for (listener, owner, request, ok) in [
            (&a, &first, &second, false),
            (&b, &second, &first, false),
            (&a, &first, &renamed, false),
            (&a, &first, &replaced, false),
            (&a, &first, &first, true),
            (&b, &second, &second, true),
        ] {
            let mut client = UnixStream::connect(&listener.path).unwrap();
            let (peer, _) = listener.socket.accept().unwrap();
            client.write_all(&open_json(request)).unwrap();
            assert_eq!(read_request(&peer, owner).is_some(), ok);
        }
    }

    #[test]
    fn darwin_socket_path_limits_count_bytes() {
        let mut p = profile("Demo");
        let id = p.store_id.clone();
        p.store_id = uuid::Uuid::parse_str(&id)
            .unwrap()
            .hyphenated()
            .to_string()
            .to_uppercase();
        let normal = PathBuf::from(format!("/{}", "a".repeat(65)));
        assert_eq!(
            socket_directory(&normal, &p).unwrap(),
            normal.join(format!("p-{id}"))
        );
        let long = PathBuf::from(format!("/{}", "я".repeat(33)));
        assert_eq!(
            socket_directory(&long, &p).unwrap(),
            PathBuf::from(format!("/tmp/minibrowser-{}-{id}", uid()))
        );
        p.store_id = "../bad".into();
        assert!(socket_directory(&normal, &p).is_none());
    }

    #[test]
    fn private_socket_rejects_extra_data_and_detects_cancellation() {
        let tmp = Temp::new();
        let server = Listener::bind(&tmp.0).unwrap();
        assert!(Listener::bind(&tmp.0).is_err());
        assert_eq!(fs::metadata(&server.path).unwrap().mode() & 0o777, 0o600);
        let profile = profile("Demo");
        let valid = open_json(&profile);
        let mut client = UnixStream::connect(&server.path).unwrap();
        let (peer, _) = server.socket.accept().unwrap();
        client.write_all(&valid).unwrap();
        assert_eq!(
            read_request(&peer, &profile).as_deref(),
            Some("https://claude.ai/login")
        );
        peer.set_nonblocking(true).unwrap();
        assert!(connected(&peer));
        drop(client);
        assert!(crate::flock::eventually(|| !connected(&peer)));
        for data in [
            [valid.as_slice(), valid.as_slice()].concat(),
            b"{\"url\":\"https://claude.ai/login\",\"extra\":true}\n".to_vec(),
            b"{\"url\":\"https://other.example/\"}\n".to_vec(),
            vec![b' '; LIMIT],
        ] {
            let mut client = UnixStream::connect(&server.path).unwrap();
            let (peer, _) = server.socket.accept().unwrap();
            let writer = std::thread::spawn(move || {
                client
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                client.write_all(&data).unwrap();
            });
            assert!(read_request(&peer, &profile).is_none());
            writer.join().unwrap();
        }
    }
}
