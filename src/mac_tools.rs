//! Session-scoped Mac tools. The native window grants a capability through action().
//! The guest gets a distinct, strictly typed request pipe and cannot approve a request.
mod folder;

use crate::apps::{Context, desktop_dir};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use folder::Folder;
use serde_json::{Map, Value, json};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::time::{Duration, Instant};

const REQUEST: u64 = 2 * 1024 * 1024;
const REPLY: u64 = 8 * 1024 * 1024;
const TTL: Duration = Duration::from_secs(300);
const WAIT: Duration = Duration::from_secs(55);
const INVALID: &str = "Invalid request.";
const REVOKED: &str = "Access revoked.";
const OFFLINE: &str = "SSH tunnel offline. Access revoked.";
const NO_TAB: &str = "Tab access is off. Use the Mac access menu and share a tab in minibrowser.";
const NO_SCREEN: &str = "Screen access is off. Choose a display in the Mac access menu.";
const NO_FOLDER: &str = "No Mac folder shared. Choose a folder in the Mac access menu.";
const NO_WRITE: &str = "Write not approved.";
const DENIED: &str = "File unavailable or outside permitted folder and size limits.";
const CHANNEL: &str = "Private minibrowser channel unavailable.";
const START_FAILED: &str = "Не удалось запустить локальные инструменты Mac.";
type Answer<T> = Result<T, &'static str>;

struct Helper(Child);

impl Helper {
    fn stop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        self.stop();
    }
}

trait Host: Send + Sync {
    fn online(&self) -> bool;
    fn emit(&self, line: &str);
    fn tab(&self) -> Option<(PathBuf, &str, &str)>;
    fn folder(&self, path: &Path, write: bool) -> io::Result<Folder> {
        Folder::open(path, write)
    }
}

struct Native {
    ctx: Arc<Context>,
    helper: Arc<Mutex<Helper>>,
}

impl Host for Native {
    fn online(&self) -> bool {
        self.ctx.check().is_ok()
            && self
                .helper
                .lock()
                .is_ok_and(|mut p| matches!(p.0.try_wait(), Ok(None)))
    }

    fn emit(&self, line: &str) {
        crate::mac_session::say(line);
    }

    fn tab(&self) -> Option<(PathBuf, &str, &str)> {
        let p = &self.ctx.profile;
        let dir = crate::browser::pair::socket_directory(&desktop_dir().ok()?, p)?;
        Some((dir.join("v"), &p.name, &p.store_id))
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Grant {
    Folder,
    Screen,
    Tab,
    All,
}

struct Pending {
    kind: &'static str,
    nonce: String,
    reply: mpsc::SyncSender<String>,
}

#[derive(Default)]
struct Grants {
    folder: Option<Folder>,
    screen: Option<Instant>,
    tab: Option<Instant>,
    generation: u64,
    pending: Option<Pending>,
    tab_channel: Option<UnixStream>,
    closed: bool,
}

impl Grants {
    fn revoke(&mut self, which: Grant) {
        self.generation = self.generation.wrapping_add(1);
        // Disconnect pending confirmations immediately, including stale UI replies.
        self.pending = None;
        if let Some(stream) = self.tab_channel.take() {
            let _ = stream.shutdown(Shutdown::Both);
        }
        if matches!(which, Grant::All | Grant::Folder) {
            self.folder = None;
        }
        if matches!(which, Grant::All | Grant::Tab) {
            self.tab = None;
        }
        if matches!(which, Grant::All | Grant::Screen) {
            self.screen = None;
        }
    }
}

struct Broker {
    host: Box<dyn Host>,
    grants: Mutex<Grants>,
}

impl Broker {
    fn state(&self) -> MutexGuard<'_, Grants> {
        self.grants.lock().unwrap_or_else(|e| {
            let mut state = e.into_inner();
            state.closed = true;
            state.revoke(Grant::All);
            state
        })
    }

    fn close(&self) {
        let mut state = self.state();
        if !state.closed {
            state.closed = true;
            state.revoke(Grant::All);
            self.host.emit("TOOLS unavailable");
        }
    }

    fn check(&self, state: &mut Grants) -> Answer<()> {
        if state.closed || !self.host.online() {
            if state.folder.is_some() || state.screen.is_some() || state.tab.is_some() {
                state.revoke(Grant::All);
                self.host.emit("TOOLS off");
            }
            return Err(OFFLINE);
        }
        let now = Instant::now();
        if state.screen.is_some_and(|until| now >= until) {
            state.revoke(Grant::Screen);
            self.host.emit("TOOLS screen-off");
        }
        if state.tab.is_some_and(|until| now >= until) {
            state.revoke(Grant::Tab);
            self.host.emit("TOOLS tab-off");
        }
        Ok(())
    }

    fn current(&self, version: u64) -> Answer<MutexGuard<'_, Grants>> {
        let mut state = self.state();
        self.check(&mut state)?;
        if state.generation != version {
            return Err(REVOKED);
        }
        Ok(state)
    }

    fn action(&self, line: &str) {
        let mut state = self.state();
        if line == "REVOKE" {
            state.revoke(Grant::All);
            self.host.emit("TOOLS off");
            return;
        }
        if self.check(&mut state).is_err() {
            self.host
                .emit("NOTICE Для доступа нужен активный туннель minibrowser.");
            return;
        }
        let now = Instant::now();
        match line {
            "SCREEN" => {
                state.screen = Some(now + TTL);
                self.host.emit("TOOLS screen");
            }
            "SCREEN-OFF" => {
                state.revoke(Grant::Screen);
                self.host.emit("TOOLS screen-off");
            }
            "TAB" => {
                state.tab = Some(now + TTL);
                self.host.emit("TOOLS tab");
            }
            "TAB-OFF" => {
                state.revoke(Grant::Tab);
                self.host.emit("TOOLS tab-off");
            }
            _ if line.starts_with("FOLDER ") => {
                state.revoke(Grant::Folder);
                self.host.emit("TOOLS folder-off");
                let folder = line[7..].split_once(' ').and_then(|(mode, raw)| {
                    if !matches!(mode, "ro" | "rw") || raw.len() > 8192 {
                        return None;
                    }
                    let path = String::from_utf8(BASE64.decode(raw).ok()?).ok()?;
                    let folder = self.host.folder(Path::new(&path), mode == "rw").ok()?;
                    Some((folder, mode))
                });
                if let Some((folder, mode)) = folder.filter(|_| self.host.online()) {
                    state.folder = Some(folder);
                    self.host.emit(&format!("TOOLS folder-{mode}"));
                } else {
                    self.host
                        .emit("NOTICE Выберите локальную рабочую папку без ссылок и скрытых каталогов.");
                }
            }
            _ => {
                let Some((kind, rest)) = line.split_once(' ') else {
                    return;
                };
                let Some((nonce, answer)) = rest.split_once(' ') else {
                    return;
                };
                if answer.len() <= 5_400_000
                    && state
                        .pending
                        .as_ref()
                        .is_some_and(|p| p.kind == kind && p.nonce == nonce)
                    && let Some(p) = state.pending.take()
                {
                    let _ = p.reply.try_send(answer.to_owned());
                }
            }
        }
    }

    fn approve(&self, version: u64, path: Option<&str>) -> Answer<String> {
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let (tx, rx) = mpsc::sync_channel(1);
        {
            let mut state = self.current(version)?;
            if state.pending.is_some() {
                return Err(INVALID);
            }
            let (kind, message) = if let Some(file) = path {
                ("WRITE", format!("CONFIRM {nonce} {}", BASE64.encode(file)))
            } else {
                ("FRAME", format!("SNAPSHOT {nonce}"))
            };
            state.pending = Some(Pending {
                kind,
                nonce: nonce.clone(),
                reply: tx,
            });
            self.host.emit(&message);
        }
        let answer = rx.recv_timeout(WAIT);
        let mut state = self.current(version)?;
        if state.pending.as_ref().is_some_and(|p| p.nonce == nonce) {
            state.pending = None;
        }
        answer.map_err(|_| REVOKED)
    }

    fn snapshot(&self, version: u64) -> Answer<Value> {
        let frame = self.approve(version, None)?;
        if frame == "cancel" {
            return Err("Screen sharing cancelled.");
        }
        if !BASE64
            .decode(&frame)
            .is_ok_and(|data| data.starts_with(b"\xff\xd8\xff"))
        {
            return Err("Invalid snapshot.");
        }
        Ok(json!({"content":[{"type":"image","mimeType":"image/jpeg","data":frame}]}))
    }

    fn tab_request(&self, version: u64, name: &str, args: &Map<String, Value>) -> Answer<Value> {
        let number = |field: &str| args.get(field).and_then(Value::as_i64);
        let valid = match name {
            "tab_view" => args.is_empty(),
            "tab_click" => {
                args.len() == 2
                    && matches!(number("x"), Some(0..=16384))
                    && matches!(number("y"), Some(0..=16384))
            }
            "tab_scroll" => args.len() == 1 && matches!(number("dy"), Some(-2000..=-1 | 1..=2000)),
            _ => false,
        };
        if !valid {
            return Err("Invalid tab arguments.");
        }
        let (path, profile, store) = self.host.tab().ok_or(CHANNEL)?;
        let mut stream = private_channel(&path).map_err(|_| CHANNEL)?;
        let request = json!({"profile":profile, "store_id":store, "name":name, "arguments":args});
        {
            let mut state = self.current(version)?;
            let cancel = stream.try_clone().map_err(|_| CHANNEL)?;
            writeln!(stream, "{request}").map_err(|_| CHANNEL)?;
            state.tab_channel = Some(cancel);
        }
        let result = read_json(&mut BufReader::new(stream), REPLY);
        self.current(version)?.tab_channel = None;
        result
            .filter(|v| v["content"].is_array() || v["error"].is_string())
            .ok_or(CHANNEL)
    }

    fn dispatch(&self, msg: &Value) -> Answer<Value> {
        if msg.as_object().is_none_or(|m| m.len() != 2) {
            return Err(INVALID);
        }
        let tool = msg["name"].as_str().ok_or(INVALID)?;
        let args = msg["arguments"].as_object().ok_or(INVALID)?;
        let mut state = self.state();
        self.check(&mut state)?;
        let version = state.generation;
        let result = match tool {
            "mac_view" if args.is_empty() => {
                if state.screen.is_none() {
                    return Err(NO_SCREEN);
                }
                drop(state);
                self.snapshot(version)?
            }
            "tab_view" | "tab_click" | "tab_scroll" => {
                if state.tab.is_none() {
                    return Err(NO_TAB);
                }
                drop(state);
                self.tab_request(version, tool, args)?
            }
            "folder_list" | "folder_read" | "folder_write" => {
                let folder = state.folder.as_ref().ok_or(NO_FOLDER)?;
                let path = if tool == "folder_list" && args.is_empty() {
                    "."
                } else {
                    args.get("path").and_then(Value::as_str).ok_or(INVALID)?
                };
                let data = match (tool, args.len()) {
                    ("folder_list", 0 | 1) => folder.list(path),
                    ("folder_read", 1) => folder.read(path),
                    ("folder_write", 2) => {
                        let text = args.get("text").and_then(Value::as_str).ok_or(INVALID)?;
                        let plan = folder.prepare(path, text).map_err(|_| DENIED)?;
                        drop(state);
                        if self.approve(version, Some(path))? != "yes" {
                            return Err(NO_WRITE);
                        }
                        state = self.current(version)?;
                        state
                            .folder
                            .as_ref()
                            .ok_or(REVOKED)?
                            .commit(plan, || self.host.online())
                    }
                    _ => return Err(INVALID),
                }
                .map_err(|_| DENIED)?;
                drop(state);
                json!({"content":[{"type":"text","text":data.to_string()}]})
            }
            _ => return Err("Unknown tool."),
        };
        drop(self.current(version)?);
        Ok(result)
    }

    fn serve(&self, mut input: impl BufRead, mut output: impl Write) {
        while let Some(msg) = read_json(&mut input, REQUEST) {
            let answer = self.dispatch(&msg).unwrap_or_else(|s| json!({"error":s}));
            let mut payload = answer.to_string();
            if payload.len() >= REPLY as usize {
                payload = r#"{"error":"Result too large."}"#.into();
            }
            if writeln!(output, "{payload}")
                .and_then(|()| output.flush())
                .is_err()
            {
                break;
            }
        }
        self.close();
    }
}

fn read_json(input: &mut impl BufRead, limit: u64) -> Option<Value> {
    let mut raw = Vec::new();
    let n = input.take(limit + 1).read_until(b'\n', &mut raw).ok()?;
    if n as u64 > limit || raw.last() != Some(&b'\n') {
        return None;
    }
    // A malformed complete request gets an error. Losing the line boundary
    // instead breaks the channel, so a later client cannot receive its reply.
    Some(serde_json::from_slice(&raw).unwrap_or(Value::Null))
}

fn private_channel(path: &Path) -> io::Result<UnixStream> {
    let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
    let parent = fs::symlink_metadata(path.parent().ok_or_else(denied)?)?;
    let socket = fs::symlink_metadata(path)?;
    // SAFETY: geteuid has no arguments.
    let uid = unsafe { libc::geteuid() };
    if !parent.is_dir()
        || !socket.file_type().is_socket()
        || [parent, socket]
            .iter()
            .any(|m| m.uid() != uid || m.mode() & 0o077 != 0)
    {
        return Err(denied());
    }
    let stream = UnixStream::connect(path)?;
    let (mut peer, mut group) = (0, 0);
    // SAFETY: stream is connected and both output pointers are valid.
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut peer, &mut group) } != 0 || peer != uid {
        return Err(denied());
    }
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    stream.set_read_timeout(Some(WAIT))?;
    Ok(stream)
}

pub struct Tools {
    broker: Arc<Broker>,
    helper: Arc<Mutex<Helper>>,
}

impl Tools {
    pub fn start(ctx: Arc<Context>, cid: &str) -> Result<Self, String> {
        ctx.check()?;
        let command = [cid, "/usr/bin/python3", "-I", "/opt/tools_server.py"];
        let mut helper = Helper(
            ctx.podman()?
                .args(["exec", "-i"])
                .args(command)
                .arg("relay")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|_| START_FAILED)?,
        );
        let input = helper.0.stdout.take().ok_or(START_FAILED)?;
        let output = helper.0.stdin.take().ok_or(START_FAILED)?;
        let (tx, rx) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .spawn(move || {
                let mut reader = BufReader::new(input);
                let mut line = [0; 6];
                if reader.read_exact(&mut line).is_ok() && &line == b"READY\n" {
                    let _ = tx.send(reader);
                }
            })
            .map_err(|_| START_FAILED)?;
        let input = rx
            .recv_timeout(Duration::from_secs(8))
            .map_err(|_| START_FAILED)?;

        ctx.check()?;
        let mut setup = Helper(
            ctx.podman()?
                .arg("exec")
                .args(command)
                .arg("configure")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|_| START_FAILED)?,
        );
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            ctx.check()?;
            match setup.0.try_wait().map_err(|_| START_FAILED)? {
                Some(status) if status.success() => break,
                Some(_) => return Err(START_FAILED.into()),
                None if Instant::now() >= deadline => return Err(START_FAILED.into()),
                None => std::thread::sleep(Duration::from_millis(100)),
            }
        }
        let helper = Arc::new(Mutex::new(helper));
        let native = Native {
            ctx,
            helper: helper.clone(),
        };
        if !native.online() {
            return Err(START_FAILED.into());
        }
        let broker = Arc::new(Broker {
            host: Box::new(native),
            grants: Mutex::default(),
        });
        let worker = broker.clone();
        let ready = broker.state();
        std::thread::Builder::new()
            .spawn(move || worker.serve(input, output))
            .map_err(|_| START_FAILED)?;
        broker.host.emit("TOOLS ready");
        drop(ready);
        Ok(Self { broker, helper })
    }

    pub fn action(&self, line: &str) {
        self.broker.action(line);
    }

    pub fn check(&self) {
        let running = self
            .helper
            .lock()
            .is_ok_and(|mut p| matches!(p.0.try_wait(), Ok(None)));
        if running {
            let _ = self.broker.check(&mut self.broker.state());
        } else {
            self.broker.close();
        }
    }
}

impl Drop for Tools {
    fn drop(&mut self) {
        self.broker.close();
        if let Ok(mut helper) = self.helper.lock() {
            helper.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    struct Fake {
        home: PathBuf,
        online: Arc<AtomicBool>,
        events: mpsc::Sender<String>,
    }

    impl Host for Fake {
        fn online(&self) -> bool {
            self.online.load(Ordering::Acquire)
        }
        fn emit(&self, line: &str) {
            self.events.send(line.to_owned()).unwrap();
        }
        fn tab(&self) -> Option<(PathBuf, &str, &str)> {
            Some((self.home.join("v"), "example", "fixture"))
        }
        fn folder(&self, path: &Path, write: bool) -> io::Result<Folder> {
            Folder::open_in(path, &self.home, write)
        }
    }

    struct Fixture {
        _tmp: tempfile::TempDir,
        home: PathBuf,
        online: Arc<AtomicBool>,
        events: mpsc::Receiver<String>,
        broker: Arc<Broker>,
    }

    impl Fixture {
        fn new() -> Self {
            let tmp = tempfile::tempdir_in("/tmp").unwrap();
            let home = tmp.path().canonicalize().unwrap();
            fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
            let online = Arc::new(AtomicBool::new(true));
            let (tx, events) = mpsc::channel();
            let host = Fake {
                home: home.clone(),
                online: online.clone(),
                events: tx,
            };
            let broker = Arc::new(Broker {
                host: Box::new(host),
                grants: Mutex::default(),
            });
            Self {
                _tmp: tmp,
                home,
                online,
                events,
                broker,
            }
        }
        fn event(&self) -> String {
            self.events.recv_timeout(Duration::from_secs(2)).unwrap()
        }
        fn pending(&self, request: Value) -> thread::JoinHandle<Answer<Value>> {
            let worker = self.broker.clone();
            thread::spawn(move || worker.dispatch(&request))
        }
        fn folder(&self, mode: &str) {
            let path = self.home.join("chosen");
            fs::create_dir_all(&path).unwrap();
            self.broker.action(&format!(
                "FOLDER {mode} {}",
                BASE64.encode(path.to_str().unwrap())
            ));
            assert_eq!(self.event(), "TOOLS folder-off");
            assert_eq!(self.event(), format!("TOOLS folder-{mode}"));
        }
    }

    #[test]
    fn no_guest_grants_or_ambient_access() {
        let t = Fixture::new();
        for name in [
            "SCREEN",
            "TAB",
            "REVOKE",
            "WRITE",
            "FOLDER",
            "folder_list",
            "mac_view",
            "tab_view",
            "shell",
        ] {
            assert!(t.broker.dispatch(&json!({"name":name, "arguments":{}})).is_err());
        }
        assert!(t.events.try_recv().is_err());
        let mut out = Vec::new();
        let raw = b"{\"name\":\"SCREEN\",\"arguments\":{}}\n{\"name\":\"mac_view\",\"arguments\":{}}\n";
        t.broker.serve(raw.as_slice(), &mut out);
        let replies: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(replies.len(), 2);
        assert!(replies.iter().all(|v| v["error"].is_string()));
        assert_eq!(t.event(), "TOOLS unavailable");
        assert!(read_json(&mut &b"{}"[..], REQUEST).is_none());
        assert!(read_json(&mut &b"{}\n"[..], 2).is_none());
    }

    #[test]
    fn fresh_write_confirmation_for_each_change() {
        let t = Fixture::new();
        let file = t.home.join("chosen/note.txt");
        t.folder("ro");
        let request = json!({"name":"folder_write","arguments":{"path":"note.txt","text":"private message"}});
        assert!(t.broker.dispatch(&request).is_err());
        assert!(t.events.try_recv().is_err());
        t.folder("rw");
        for answer in ["cancel", "yes"] {
            let worker = t.pending(request.clone());
            let prompt = t.event();
            let fields: Vec<_> = prompt.split(' ').collect();
            assert_eq!(fields.len(), 3);
            assert_eq!(fields[0], "CONFIRM");
            assert_eq!(BASE64.decode(fields[2]).unwrap(), b"note.txt");
            assert!(!prompt.contains("private message"));
            t.broker.action("WRITE stale yes");
            t.broker.action(&format!("FRAME {} yes", fields[1]));
            t.broker.action(&format!("WRITE {} {answer}", fields[1]));
            assert_eq!(worker.join().unwrap().is_ok(), answer == "yes");
            assert_eq!(file.exists(), answer == "yes");
        }
        assert_eq!(fs::read_to_string(&file).unwrap(), "private message");
        let worker = t.pending(request);
        let prompt = t.event();
        t.broker.action("REVOKE");
        t.broker
            .action(&format!("WRITE {} yes", prompt.split(' ').nth(1).unwrap()));
        assert!(worker.join().unwrap().is_err());
        assert!(
            t.broker
                .dispatch(&json!({"name":"folder_list","arguments":{}}))
                .is_err()
        );
    }

    #[test]
    fn frames_require_approval_and_expire_on_time_or_ssh_loss() {
        for action in ["cancel", "timeout", "offline", "bad", "yes"] {
            let t = Fixture::new();
            t.broker.action("SCREEN");
            assert_eq!(t.event(), "TOOLS screen");
            let view = json!({"name":"mac_view","arguments":{}});
            let worker = t.pending(view.clone());
            let prompt = t.event();
            let id = prompt.strip_prefix("SNAPSHOT ").unwrap();
            let frame = BASE64.encode(b"\xff\xd8\xff synthetic");
            match action {
                "cancel" => t.broker.action(&format!("FRAME {id} cancel")),
                "timeout" => t.broker.state().screen = Some(Instant::now()),
                "offline" => t.online.store(false, Ordering::Release),
                "bad" => t.broker.action(&format!("FRAME {id} dGVzdA==")),
                _ => {}
            }
            t.broker.action(&format!("FRAME {id} {frame}"));
            let result = worker.join().unwrap();
            if action == "yes" {
                assert_eq!(result.unwrap()["content"][0]["data"], frame);
            } else {
                assert!(result.is_err());
            }
            t.online.store(true, Ordering::Release);
            if matches!(action, "timeout" | "offline") {
                assert!(t.broker.dispatch(&view).is_err());
            }
            t.broker.action("SCREEN-OFF");
            assert!(t.broker.dispatch(&view).is_err());
        }
    }

    #[test]
    fn offline_revokes_both_tab_and_folder_until_a_new_native_grant() {
        let t = Fixture::new();
        t.folder("rw");
        t.broker.action("TAB");
        assert_eq!(t.event(), "TOOLS tab");
        let view = json!({"name":"tab_view","arguments":{}});
        t.online.store(false, Ordering::Release);
        assert_eq!(t.broker.dispatch(&view), Err(OFFLINE));
        assert_eq!(t.event(), "TOOLS off");
        t.online.store(true, Ordering::Release);
        assert_eq!(t.broker.dispatch(&view), Err(NO_TAB));
        assert_eq!(
            t.broker.dispatch(&json!({"name":"folder_list", "arguments":{}})),
            Err(NO_FOLDER)
        );
    }

    #[test]
    fn tab_socket_has_exact_profile_operations_and_bounds() {
        let t = Fixture::new();
        t.broker.action("TAB");
        assert_eq!(t.event(), "TOOLS tab");
        for args in [
            json!({"x":false,"y":0}),
            json!({"x":16385,"y":0}),
            json!({"x":0,"y":1,"js":"invalid"}),
        ] {
            assert!(
                t.broker
                    .dispatch(&json!({"name":"tab_click","arguments":args}))
                    .is_err()
            );
        }
        let path = t.home.join("v");
        let listener = UnixListener::bind(&path).unwrap();
        let req = json!({"name":"tab_scroll","arguments":{"dy":120}});
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(t.broker.dispatch(&req), Err(CHANNEL));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let got = read_json(&mut BufReader::new(&stream), REQUEST).unwrap();
            assert_eq!(
                got,
                json!({"profile":"example","store_id":"fixture","name":"tab_scroll","arguments":{"dy":120}})
            );
            writeln!(stream, "{}", json!({"content":[{"type":"text","text":"ok"}]})).unwrap();
        });
        let result = t.broker.dispatch(&req).unwrap();
        assert_eq!(result["content"][0]["text"], "ok");
        worker.join().unwrap();
        t.broker.state().tab = Some(Instant::now());
        assert_eq!(t.broker.dispatch(&req), Err(NO_TAB));
        assert_eq!(t.event(), "TOOLS tab-off");
    }
}
