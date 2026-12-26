//! Локальное сопряжение с Claude US. Запросы не попадают в аргументы процесса,
//! .activate или журнал. Ответ возвращается по тому же соединению.
use super::{App, NetState, Profile, Tab, UserEvent};
use serde::Deserialize;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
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
struct Pair {
    profile: String,
    store_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Open {
    url: String,
}

fn directory() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("MINIBROWSER_HOME") {
        return Some(PathBuf::from(home).join("desktop"));
    }
    Some(dirs::home_dir()?.join("Library/Application Support/Claude US"))
}

fn uid() -> libc::uid_t {
    // SAFETY: geteuid не принимает указателей.
    unsafe { libc::geteuid() }
}

fn selected(dir: &Path, profile: &Profile) -> bool {
    if !profile.proxy.is_ssh() || !dir.is_absolute() {
        return false;
    }
    let private = |m: &fs::Metadata| m.uid() == uid() && m.mode() & 0o077 == 0;
    if !fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir() && private(&m)) {
        return false;
    }
    let Ok(file) = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join("pair.json"))
    else {
        return false;
    };
    if !file
        .metadata()
        .is_ok_and(|m| m.is_file() && private(&m) && m.nlink() == 1 && m.len() <= 4096)
    {
        return false;
    }
    serde_json::from_reader::<_, Pair>(file.take(4097))
        .is_ok_and(|p| p.profile == profile.name && p.store_id == profile.store_id)
}

fn paired(profile: &Profile) -> bool {
    directory().is_some_and(|dir| selected(&dir, profile))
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
            .arg(path)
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

fn connected(stream: &UnixStream) -> bool {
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

fn read_request(stream: &UnixStream) -> Option<String> {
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
    let request: Open = serde_json::from_slice(&line).ok()?;
    allowed(&request.url).then_some(request.url)
}

struct Listener {
    socket: UnixListener,
    path: PathBuf,
    _lock: File,
}

impl Listener {
    fn bind(dir: &Path) -> io::Result<Self> {
        // Два профиля могут заметить смену пары в разном порядке.
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(dir.join("browser.lock"))?;
        if !lock.metadata()?.is_file() || !crate::flock::try_exclusive(&lock)? {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        let path = dir.join("browser.sock");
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
    let p = profile.clone();
    std::thread::spawn(move || {
        let mut listener = None;
        let mut active = Weak::<UnixStream>::new();
        let mut until = Instant::now();
        loop {
            std::thread::sleep(Duration::from_millis(250));
            let paired = selected(&dir, &p);
            if let Some(peer) = active.upgrade()
                && (!paired || Instant::now() >= until || !connected(&peer))
            {
                let _ = peer.shutdown(std::net::Shutdown::Both);
                active = Weak::new();
            }
            if !paired {
                if listener.take().is_some()
                    && events.send_event(UserEvent::DesktopLink(false)).is_err()
                {
                    break;
                }
                continue;
            }
            if listener.is_none() {
                let Ok(bound) = Listener::bind(&dir) else {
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
            let url = read_request(&stream);
            if stream
                .set_write_timeout(Some(Duration::from_millis(200)))
                .is_err()
            {
                continue;
            }
            let Some(url) = url.filter(|_| active.upgrade().is_none() && selected(&dir, &p)) else {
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
    use std::os::unix::fs::{DirBuilderExt, symlink};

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
    fn private_pair_selects_exactly_one_ssh_profile() {
        let tmp = Temp::new();
        let path = tmp.0.join("pair.json");
        let mut p = Profile {
            name: "Demo".to_string(),
            proxy: crate::proxy::ProxySettings::parse("ssh://fixture.invalid:22").unwrap(),
            identity: None,
            user_agent: None,
            store_id: uuid::Uuid::new_v4().simple().to_string(),
        };
        let json = serde_json::json!({"profile":p.name, "store_id":p.store_id, "ssh_alias":"test"});
        fs::write(&path, json.to_string()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(selected(&tmp.0, &p));
        p.name = "demo".into();
        assert!(!selected(&tmp.0, &p));
        p.name = "Demo".into();
        let old = std::mem::take(&mut p.store_id);
        assert!(!selected(&tmp.0, &p));
        p.store_id = old;
        fs::set_permissions(&tmp.0, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!selected(&tmp.0, &p));
        fs::set_permissions(&tmp.0, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!selected(&tmp.0, &p));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let other = tmp.0.join("other");
        fs::rename(&path, &other).unwrap();
        symlink(&other, &path).unwrap();
        assert!(!selected(&tmp.0, &p));
        fs::remove_file(&path).unwrap();
        fs::rename(other, path).unwrap();
        p.proxy = crate::proxy::ProxySettings::local_socks(9000);
        assert!(!selected(&tmp.0, &p));
    }

    #[test]
    fn private_socket_rejects_extra_data_and_detects_cancellation() {
        let tmp = Temp::new();
        let server = Listener::bind(&tmp.0).unwrap();
        assert!(Listener::bind(&tmp.0).is_err());
        assert_eq!(fs::metadata(&server.path).unwrap().mode() & 0o777, 0o600);
        let valid = b"{\"url\":\"https://claude.ai/login\"}\n";
        let mut client = UnixStream::connect(&server.path).unwrap();
        let (peer, _) = server.socket.accept().unwrap();
        client.write_all(valid).unwrap();
        assert_eq!(
            read_request(&peer).as_deref(),
            Some("https://claude.ai/login")
        );
        peer.set_nonblocking(true).unwrap();
        assert!(connected(&peer));
        drop(client);
        assert!(crate::flock::eventually(|| !connected(&peer)));
        for data in [
            [valid.as_slice(), valid].concat(),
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
            assert!(read_request(&peer).is_none());
            writer.join().unwrap();
        }
    }
}
