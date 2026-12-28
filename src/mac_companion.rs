//! Desktop sign-in broker. Only the paired browser sees the request URL.
//! The one-time callback returns over the same user-owned socket after a second confirmation.
use crate::{
    apps::{self, Context},
    browser::pair,
    mac_session::say,
};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const LOGIN: &str = "https://claude.ai/login";
const LIMIT: usize = 16 * 1024;
const FAILED: &str = "Недоступен канал входа через minibrowser.";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer {
    Yes,
    Local,
    Cancel,
}

struct Prompt {
    token: String,
    answer: mpsc::SyncSender<Answer>,
}

impl Prompt {
    fn respond(&self, line: &str) {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("ANSWER") || fields.next() != Some(&self.token) {
            return;
        }
        let choice = match (fields.next(), fields.next()) {
            (Some("yes"), None) => Answer::Yes,
            (Some("local"), None) => Answer::Local,
            (Some("cancel"), None) => Answer::Cancel,
            _ => return,
        };
        let _ = self.answer.try_send(choice);
    }
}

struct State {
    ctx: Arc<Context>,
    cid: String,
    stop: AtomicBool,
    prompt: Mutex<Option<Prompt>>,
    request: Mutex<Option<JoinHandle<()>>>,
    connection: Mutex<Option<UnixStream>>,
}

pub struct Companion {
    state: Arc<State>,
    helper: Mutex<Child>,
    listener: Option<JoinHandle<()>>,
}

fn line(input: &mut impl BufRead) -> io::Result<String> {
    let mut text = String::new();
    input.take(LIMIT as u64).read_line(&mut text)?;
    if text.pop() != Some('\n') {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(text)
}

fn login_host(url: &str) -> Option<&'static str> {
    if url.len() >= LIMIT - 64 || !pair::allowed(url) {
        return None;
    }
    Some(if url.starts_with("https://claude.com/") {
        "claude.com"
    } else {
        "claude.ai"
    })
}

fn connect(dir: &Path) -> io::Result<UnixStream> {
    let socket = dir.join("s");
    let parent = fs::symlink_metadata(dir)?;
    // SAFETY: geteuid takes no arguments.
    let uid = unsafe { libc::geteuid() };
    if !parent.is_dir() || parent.uid() != uid || parent.mode() & 0o777 != 0o700 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let info = fs::symlink_metadata(&socket)?;
    if !info.file_type().is_socket() || info.uid() != uid || info.mode() & 0o777 != 0o600 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let s = UnixStream::connect(socket)?;
    if !pair::same_user(&s) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    s.set_read_timeout(Some(Duration::from_secs(55)))?;
    Ok(s)
}

#[derive(serde::Deserialize)]
#[serde(tag = "status", rename_all = "lowercase", deny_unknown_fields)]
enum Reply {
    Opened,
    Return { url: String },
}

fn exchange(
    mut socket: UnixStream,
    profile: &str,
    store_id: &str,
    url: &str,
    opened: impl FnOnce(),
) -> io::Result<Option<String>> {
    if login_host(url).is_none() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut message =
        serde_json::to_vec(&serde_json::json!({ "profile":profile, "store_id":store_id, "url":url }))?;
    message.push(b'\n');
    if message.len() > LIMIT {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    socket.write_all(&message)?;
    let mut input = BufReader::new(socket);
    if !matches!(serde_json::from_str(&line(&mut input)?), Ok(Reply::Opened)) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    opened();
    if url == LOGIN {
        // Menu command opens the profile only. Never arm a callback from it.
        return Ok(None);
    }
    input.get_ref().set_read_timeout(Some(Duration::from_secs(300)))?;
    let Ok(reply) = line(&mut input) else {
        return Ok(None);
    };
    match serde_json::from_str(&reply) {
        Ok(Reply::Return { url }) if pair::callback(&url) => Ok(Some(url)),
        _ => Ok(None),
    }
}

impl State {
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    fn online(&self) -> bool {
        !self.stopped() && self.ctx.check().is_ok()
    }

    fn guest(&self, action: &str) -> Result<Command, String> {
        let mut cmd = self.ctx.podman()?;
        cmd.args([
            "exec",
            "-i",
            &self.cid,
            "python3",
            "-I",
            "/opt/handoff.py",
            action,
        ])
        .stdin(Stdio::piped())
        .stderr(Stdio::null());
        Ok(cmd)
    }

    fn ask(&self, kind: &str, host: &str) -> Answer {
        let token = uuid::Uuid::new_v4().simple().to_string();
        let (answer, rx) = mpsc::sync_channel(1);
        {
            let mut prompt = self.prompt.lock().unwrap();
            if prompt.is_some() || !self.online() {
                return Answer::Cancel;
            }
            *prompt = Some(Prompt {
                token: token.clone(),
                answer,
            });
        }
        say(&format!("ASK {token} {kind} {} {host}", self.ctx.profile.name));
        let reply = rx.recv_timeout(Duration::from_secs(80)).unwrap_or(Answer::Cancel);
        self.prompt.lock().unwrap().take();
        reply
    }

    fn listen(self: Arc<Self>, mut input: impl BufRead, mut output: impl Write, ready: mpsc::Sender<()>) {
        if line(&mut input).as_deref().ok() != Some("READY") || ready.send(()).is_err() {
            return;
        }
        while !self.stopped() {
            let Ok(url) = line(&mut input) else { break };
            let answer = match login_host(&url) {
                None => Answer::Local,
                Some(_) if url == LOGIN => Answer::Cancel,
                Some(host) => self.ask("login", host),
            };
            let reply: &[u8] = if answer == Answer::Local {
                b"LOCAL\n"
            } else {
                b"OK\n"
            };
            if output.write_all(reply).and_then(|_| output.flush()).is_err() {
                break;
            }
            if answer == Answer::Yes {
                self.open(url);
            }
        }
    }

    fn browser_socket(&self) -> Option<UnixStream> {
        let dir = pair::socket_directory(&pair::directory()?, &self.ctx.profile)?;
        let mut started = false;
        for _ in 0..60 {
            if !self.online() {
                return None;
            }
            match connect(&dir) {
                Ok(s) => return Some(s),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                    ) => {}
                Err(_) => return None,
            }
            if !started {
                // Browser arguments contain only the profile name. No links, codes or tokens.
                let mut child = Command::new(apps::browser_exe().ok()?)
                    .arg("--profile")
                    .arg(&self.ctx.profile.name)
                    .env_remove(crate::ENV_IDENTITY)
                    .env_remove("TZ")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .process_group(0)
                    .spawn()
                    .ok()?;
                thread::spawn(move || {
                    let _ = child.wait();
                });
                started = true;
            }
            thread::sleep(Duration::from_millis(200));
        }
        None
    }

    fn deliver(&self, callback: &str) -> Result<(), ()> {
        if !pair::callback(callback) || !self.online() {
            return Err(());
        }
        let mut child = self
            .guest("return")
            .map_err(|_| ())?
            .stdout(Stdio::null())
            .spawn()
            .map_err(|_| ())?;
        let deadline = Instant::now() + Duration::from_secs(20);
        let sent = writeln!(child.stdin.take().expect("piped stdin"), "{callback}").is_ok();
        while sent && !self.stopped() && self.ctx.port().is_ok() && Instant::now() < deadline {
            match child.try_wait() {
                Ok(Some(status)) => return if status.success() { Ok(()) } else { Err(()) },
                Ok(None) => thread::sleep(Duration::from_millis(100)),
                Err(_) => break,
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        Err(())
    }

    fn request(&self, url: &str) -> Result<(), ()> {
        let socket = self.browser_socket().ok_or(())?;
        {
            let mut live = self.connection.lock().unwrap();
            if !self.online() {
                return Err(());
            }
            *live = Some(socket.try_clone().map_err(|_| ())?);
        }
        let profile = &self.ctx.profile;
        let response = exchange(socket, &profile.name, &profile.store_id, url, || say("OPENED"));
        self.connection.lock().unwrap().take();
        if let Some(link) = response.map_err(|_| ())?
            && self.ask("return", "claude.ai") == Answer::Yes
        {
            self.deliver(&link)?;
            say("RETURNED");
        }
        Ok(())
    }

    fn open(self: &Arc<Self>, url: String) {
        let mut pending = self.request.lock().unwrap();
        if self.stopped() {
            return;
        }
        if pending.as_ref().is_some_and(|worker| !worker.is_finished()) {
            say("NOTICE Вход уже открыт в minibrowser. Закройте вкладку, чтобы начать заново.");
            return;
        }
        let state = self.clone();
        *pending = Some(thread::spawn(move || {
            if state.request(&url).is_err() && !state.stopped() {
                say("NOTICE Проверьте подключение и версию minibrowser. Повторите вход из Claude Desktop.");
            }
        }));
    }
}

impl Companion {
    pub fn start(ctx: Arc<Context>, cid: &str) -> Result<Self, String> {
        let state = Arc::new(State {
            ctx,
            cid: cid.to_owned(),
            stop: AtomicBool::new(false),
            prompt: Mutex::new(None),
            request: Mutex::new(None),
            connection: Mutex::new(None),
        });
        let mut child = state
            .guest("listen")?
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|_| FAILED)?;
        let read = BufReader::new(child.stdout.take().expect("piped stdout"));
        let write = child.stdin.take().expect("piped stdin");
        let mut companion = Self {
            state: state.clone(),
            helper: Mutex::new(child),
            listener: None,
        };
        let (ready, rx) = mpsc::channel();
        companion.listener = Some(
            thread::Builder::new()
                .spawn(move || state.listen(read, write, ready))
                .map_err(|_| FAILED)?,
        );
        rx.recv_timeout(Duration::from_secs(10)).map_err(|_| FAILED)?;
        companion.check()?;
        Ok(companion)
    }

    pub fn check(&self) -> Result<(), String> {
        if self.listener.as_ref().is_none_or(JoinHandle::is_finished)
            || self
                .helper
                .lock()
                .unwrap()
                .try_wait()
                .map_err(|_| FAILED)?
                .is_some()
        {
            return Err(FAILED.into());
        }
        Ok(())
    }

    pub fn action(&self, line: &str) {
        if line == "PROFILE" {
            self.state.open(LOGIN.into());
        } else if let Some(prompt) = self.state.prompt.lock().unwrap().as_ref() {
            prompt.respond(line);
        }
    }
}

impl Drop for Companion {
    fn drop(&mut self) {
        self.state.stop.store(true, Ordering::Release);
        self.state.prompt.lock().unwrap().take();
        if let Some(s) = self.state.connection.lock().unwrap().take() {
            let _ = s.shutdown(Shutdown::Both);
        }
        let helper = self.helper.get_mut().unwrap();
        let _ = helper.kill();
        let _ = helper.wait();
        if let Some(thread) = self.listener.take() {
            let _ = thread.join();
        }
        if let Some(thread) = self.state.request.lock().unwrap().take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    const START: &str = "https://claude.com/cai/login/app-google-auth?fixture=local";
    const RETURN: &str = "claude://login/google-auth?fixture=return";

    #[test]
    fn exact_endpoints_and_complete_frames_only() {
        assert_eq!(login_host(START), Some("claude.com"));
        assert_eq!(login_host(LOGIN), Some("claude.ai"));
        for bad in [
            START.replace("https:", "http:"),
            START.replace("claude.com", "claude.com.invalid"),
            START.replace("/cai", "/other/../cai"),
            format!("{START}#x"),
            RETURN.into(),
        ] {
            assert!(login_host(&bad).is_none());
        }
        for bad in ["{}".into(), format!("{}\n", "x".repeat(LIMIT))] {
            assert!(line(&mut bad.as_bytes()).is_err());
        }
    }

    #[test]
    fn answers_are_scoped_and_single_use() {
        let (answer, receiver) = mpsc::sync_channel(1);
        let prompt = Prompt {
            token: "one".into(),
            answer,
        };
        for bad in [
            "ANSWER two yes",
            "ANSWER one yes again",
            "ANSWER one unknown",
            "OTHER one local",
        ] {
            prompt.respond(bad);
            assert!(receiver.try_recv().is_err());
        }
        prompt.respond("ANSWER one cancel");
        prompt.respond("ANSWER one yes");
        assert!(receiver.recv().unwrap() == Answer::Cancel);
    }

    #[test]
    fn paired_profile_only_arms_an_explicit_login() {
        for (url, link, accept) in [
            (START, RETURN, true),
            (LOGIN, RETURN, false),
            (START, "claude://other?q=x", false),
        ] {
            let (client, mut server) = UnixStream::pair().unwrap();
            writeln!(server, "{}", serde_json::json!({"status":"opened"})).unwrap();
            writeln!(server, "{}", serde_json::json!({"status":"return","url":link})).unwrap();
            let mut opened = false;
            let answer = exchange(client, "fixture", "local", url, || opened = true).unwrap();
            assert!(opened);
            assert_eq!(answer.as_deref(), accept.then_some(RETURN));
            let request: serde_json::Value =
                serde_json::from_str(&line(&mut BufReader::new(server)).unwrap()).unwrap();
            assert_eq!(
                request,
                serde_json::json!({"profile":"fixture","store_id":"local","url":url})
            );
        }
    }

    #[test]
    fn private_socket_only() {
        let temp = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .unwrap();
        let path = temp.path().join("s");
        let _listener = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(connect(temp.path()).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(connect(temp.path()).is_ok());
    }
}
