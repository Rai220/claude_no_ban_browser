//! Host end of the framed Podman stdio channel. No TCP port is exposed by the guest.
use crate::apps::{Context, Result};
use serde_json::Value;
use std::collections::HashMap;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
    mpsc::{self, Receiver, SyncSender},
};
use std::thread;
use std::time::{Duration, Instant};

const VENDOR: &[&str] = &[
    "claude.ai",
    "claude.com",
    "claude.dev",
    "claude.site",
    "claudeusercontent.com",
    "claudeusercontent.net",
    "claudemcpcontent.com",
    "anthropic.com",
    "anthropic.ai",
    "anthropicusercontent.com",
];
const DENY: &[&str] = &[
    "localhost",
    "local",
    "localdomain",
    "lan",
    "internal",
    "home",
    "corp",
    "arpa",
    "onion",
    "invalid",
    "test",
    "geolocation.googleapis.com",
    "location.googleapis.com",
    "location.services.mozilla.com",
    "location.apple.com",
    "gs-loc.apple.com",
];
const VENDOR_TEST: &str = "https://downloads.claude.ai/claude-desktop/key.asc";
const DIRECT_TEST: &str = "https://example.com/";

fn destination(line: &[u8], strict: bool) -> io::Result<(String, u16, bool)> {
    let s = std::str::from_utf8(line).map_err(|_| invalid())?;
    let rest = s.strip_prefix("CONNECT ").ok_or_else(invalid)?;
    let (authority, http) = rest.split_once(' ').ok_or_else(invalid)?;
    let (name, port) = authority.rsplit_once(':').ok_or_else(invalid)?;
    let host = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    let suffix = host.rsplit_once('.').ok_or_else(invalid)?.1;
    let subdomain = |s: &&str| host == *s || host.strip_suffix(*s).is_some_and(|p| p.ends_with('.'));
    if !matches!(http, "HTTP/1.0" | "HTTP/1.1")
        || host.len() > 253
        || !(suffix.bytes().all(|b| b.is_ascii_alphabetic()) || suffix.starts_with("xn--"))
        || host.split('.').any(|s| {
            s.is_empty()
                || s.len() > 63
                || s.starts_with('-')
                || s.ends_with('-')
                || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || DENY.iter().any(subdomain)
        || port.len() > 5
        || !port.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(invalid());
    }
    let via = strict || VENDOR.iter().any(subdomain);
    Ok((
        host,
        port.parse::<u16>().ok().filter(|p| *p != 0).ok_or_else(invalid)?,
        via,
    ))
}

fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            !v.is_loopback()
                && !v.is_private()
                && !v.is_link_local()
                && !v.is_documentation()
                && a != 0
                && a < 224
                && !(a == 100 && (64..128).contains(&b))
                && !(a == 198 && (b == 18 || b == 19))
                && !(a == 192 && ((b == 0 && c == 0) || (b == 88 && c == 99)))
        }
        IpAddr::V6(v) => {
            let [a, b, ..] = v.segments();
            (0x2000..0x4000).contains(&a)
                && a != 0x2002
                && !(a == 0x2001 && (b <= 0x1ff || b == 0xdb8))
                && (a & 0xfff0) != 0x3ff0
        }
    }
}
// Resolve once and connect to those exact IPs. Reject a mixed result in its
// entirety, including a canonical name classified as protected or local.
fn direct_addresses(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    use std::ffi::{CStr, CString};
    let name = CString::new(format!("{host}.")).map_err(|_| invalid())?;
    let mut result = std::ptr::null_mut();
    // SAFETY: zero is a valid initial value for all fields of addrinfo.
    let mut hints: libc::addrinfo = unsafe { std::mem::zeroed() };
    hints.ai_flags = libc::AI_CANONNAME;
    hints.ai_socktype = libc::SOCK_STREAM;
    hints.ai_protocol = libc::IPPROTO_TCP;
    // SAFETY: getaddrinfo borrows a NUL-terminated name, hints, and an output pointer.
    if unsafe { libc::getaddrinfo(name.as_ptr(), std::ptr::null(), &hints, &mut result) } != 0
        || result.is_null()
    {
        return Err(invalid());
    }
    struct Answers(*mut libc::addrinfo);
    impl Drop for Answers {
        fn drop(&mut self) {
            // SAFETY: this is the unmodified head of the list returned by getaddrinfo.
            unsafe { libc::freeaddrinfo(self.0) };
        }
    }
    let answers = Answers(result);
    let mut current = answers.0;
    let mut addresses = Vec::new();
    // SAFETY: the OS owns the linked list, strings, and family-specific
    // sockaddr structures until Answers is dropped. No pointers escape.
    unsafe {
        while let Some(a) = current.as_ref() {
            if !a.ai_canonname.is_null() {
                let canonical = CStr::from_ptr(a.ai_canonname).to_str().map_err(|_| invalid())?;
                let request = format!("CONNECT {canonical}:{port} HTTP/1.1");
                if destination(request.as_bytes(), false)?.2 {
                    return Err(invalid());
                }
            }
            if a.ai_addr.is_null() {
                return Err(invalid());
            }
            let ip = match a.ai_family {
                libc::AF_INET if a.ai_addrlen as usize >= size_of::<libc::sockaddr_in>() => {
                    let v = &*a.ai_addr.cast::<libc::sockaddr_in>();
                    IpAddr::from(v.sin_addr.s_addr.to_ne_bytes())
                }
                libc::AF_INET6 if a.ai_addrlen as usize >= size_of::<libc::sockaddr_in6>() => {
                    let v = &*a.ai_addr.cast::<libc::sockaddr_in6>();
                    if v.sin6_scope_id != 0 {
                        return Err(invalid());
                    }
                    IpAddr::from(v.sin6_addr.s6_addr)
                }
                _ => return Err(invalid()),
            };
            if !public(ip) {
                return Err(invalid());
            }
            addresses.push(SocketAddr::new(ip, port));
            current = a.ai_next;
        }
    }
    Ok(addresses)
}

fn dial(ctx: &Context, host: &str, port: u16, ssh: bool) -> io::Result<TcpStream> {
    let timeout = Duration::from_secs(20);
    if !ssh {
        let addresses = direct_addresses(host, port)?;
        let start = Instant::now();
        for addr in addresses {
            let Some(left) = timeout.checked_sub(start.elapsed()) else {
                break;
            };
            if let Ok(socket) = TcpStream::connect_timeout(&addr, left.min(Duration::from_secs(5))) {
                return Ok(socket);
            }
        }
        return Err(invalid());
    }
    // The name goes in the SOCKS request, including for DNS resolution.
    let local = ctx.port().map_err(|_| invalid())?;
    let mut socket = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], local)), timeout)?;
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;
    socket.write_all(&[5, 1, 0])?;
    let mut hello = [0; 2];
    socket.read_exact(&mut hello)?;
    if hello != [5, 0] {
        return Err(invalid());
    }
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend(host.as_bytes());
    req.extend(port.to_be_bytes());
    socket.write_all(&req)?;
    let mut reply = [0; 4];
    socket.read_exact(&mut reply)?;
    if reply[..3] != [5, 0, 0] {
        return Err(invalid());
    }
    let n = match reply[3] {
        1 => 4,
        4 => 16,
        3 => {
            socket.read_exact(&mut hello[..1])?;
            hello[0] as usize
        }
        _ => return Err(invalid()),
    };
    socket.read_exact(&mut vec![0; n + 2])?;
    if ctx.port() != Ok(local) {
        return Err(invalid());
    }
    Ok(socket)
}

#[derive(Default)]
pub struct Evidence {
    pub vendor: AtomicBool,
    pub direct: AtomicBool,
    pub claude: AtomicBool,
    pub closed: AtomicBool,
}
const OPEN: u32 = 1 << 31;
const ACK: u32 = u32::MAX;
const BLOCK: usize = 32_768;
const BATCH: usize = 8;
const WINDOW: usize = 2 * BATCH;
const LIMIT: usize = 128;
const OK: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
const FAIL: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";

// HEADER = !II (channel, byte count). None is ACK and an empty payload is CLOSE.
type Frame = (u32, Option<Vec<u8>>);

fn invalid() -> io::Error {
    io::Error::from(ErrorKind::InvalidData)
}

fn read_frame(input: &mut impl Read) -> io::Result<Option<Frame>> {
    let mut header = [0; 8];
    if input.read(&mut header[..1])? == 0 {
        return Ok(None);
    }
    input.read_exact(&mut header[1..])?;
    let id = u32::from_be_bytes(header[..4].try_into().unwrap());
    let len = u32::from_be_bytes(header[4..].try_into().unwrap());
    // Only the guest may open a channel.
    if id & !OPEN == 0 {
        return Err(invalid());
    }
    if len == ACK {
        return Ok(Some((id, None)));
    }
    if len as usize > BLOCK {
        return Err(invalid());
    }
    let mut data = vec![0; len as usize];
    input.read_exact(&mut data)?;
    Ok(Some((id, Some(data))))
}

fn write_frame(out: &mut impl Write, (id, data): Frame) -> io::Result<()> {
    let len = data.as_ref().map_or(ACK, |block| block.len() as u32);
    out.write_all(&id.to_be_bytes())?;
    out.write_all(&len.to_be_bytes())?;
    if let Some(data) = data {
        out.write_all(&data)?;
    }
    out.flush()
}

struct Stream {
    data: SyncSender<Vec<u8>>,
    credit: SyncSender<()>,
}

struct Relay {
    streams: Mutex<HashMap<u32, Stream>>,
    output: SyncSender<Frame>,
}

impl Relay {
    fn send(&self, id: u32, data: Option<Vec<u8>>) -> io::Result<()> {
        self.output
            .send((id, data))
            .map_err(|_| ErrorKind::BrokenPipe.into())
    }

    fn remove(&self, id: u32) {
        self.streams.lock().unwrap().remove(&id);
    }

    fn incoming(
        self: &Arc<Self>,
        mut input: impl Read,
        ctx: &Arc<Context>,
        strict: bool,
        events: &Arc<Evidence>,
    ) -> io::Result<()> {
        while let Some((id, block)) = read_frame(&mut input)? {
            let mut streams = self.streams.lock().unwrap();
            if id & OPEN != 0 {
                let id = id ^ OPEN;
                let request = block.ok_or_else(invalid)?;
                if streams.contains_key(&id) {
                    return Err(invalid());
                }
                if streams.len() >= LIMIT {
                    drop(streams);
                    self.send(id, Some(Vec::new()))?;
                    continue;
                }
                let (data, queue) = mpsc::sync_channel(WINDOW + 1);
                let (credit, granted) = mpsc::sync_channel(2);
                credit.send(()).unwrap();
                credit.send(()).unwrap();
                streams.insert(id, Stream { data, credit });
                drop(streams);
                let (worker, context, seen) = (self.clone(), ctx.clone(), events.clone());
                thread::Builder::new().spawn(move || {
                    if let Ok((host, port, via)) = destination(&request, strict)
                        && let Ok(socket) = dial(&context, &host, port, via)
                    {
                        if port == 443 {
                            match host.as_str() {
                                "downloads.claude.ai" if via => seen.vendor.store(true, Ordering::Release),
                                "example.com" if !via => seen.direct.store(true, Ordering::Release),
                                "claude.ai" | "assets-proxy.anthropic.com" if via => {
                                    seen.claude.store(true, Ordering::Release)
                                }
                                _ => {}
                            }
                        }
                        let _ = worker.session(id, socket, queue, granted);
                    } else {
                        let _ = worker.send(id, Some(FAIL.to_vec()));
                    }
                    worker.remove(id);
                    let _ = worker.send(id, Some(Vec::new()));
                })?;
                continue;
            }
            let Some(stream) = streams.get(&id) else {
                continue;
            };
            // Never block the pipe reader on a stalled local consumer. Removing
            // the senders lets the worker finish queued writes before shutdown.
            let keep = match block {
                None => stream.credit.try_send(()).is_ok(),
                Some(data) => !data.is_empty() && stream.data.try_send(data).is_ok(),
            };
            if !keep {
                streams.remove(&id);
            }
        }
        Ok(())
    }

    fn upload(&self, id: u32, mut socket: &TcpStream, first: Vec<u8>, credit: Receiver<()>) {
        let mut pending = Some(first).filter(|d| !d.is_empty());
        let mut buf = vec![0; BLOCK];
        // One token grants exactly BATCH frames. Initially two tokens are available.
        while credit.recv().is_ok() {
            for _ in 0..BATCH {
                let data = if let Some(bytes) = pending.take() {
                    bytes
                } else {
                    loop {
                        match socket.read(&mut buf) {
                            Ok(0) => return,
                            Ok(n) => break buf[..n].to_vec(),
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                                if !self.streams.lock().unwrap().contains_key(&id) {
                                    return;
                                }
                            }
                            Err(_) => return,
                        }
                    }
                };
                if self.send(id, Some(data)).is_err() {
                    return;
                }
            }
        }
    }

    fn download(&self, id: u32, mut socket: &TcpStream, queue: Receiver<Vec<u8>>) -> io::Result<()> {
        let mut count = 0;
        for block in queue {
            socket.write_all(&block)?;
            count += 1;
            if count == BATCH {
                self.send(id, None)?;
                count = 0;
            }
        }
        Ok(())
    }

    fn session(
        &self,
        id: u32,
        socket: TcpStream,
        queue: Receiver<Vec<u8>>,
        credit: Receiver<()>,
    ) -> io::Result<()> {
        socket.set_write_timeout(Some(Duration::from_secs(60)))?;
        socket.set_read_timeout(Some(Duration::from_millis(500)))?;
        thread::scope(|scope| {
            let tx = thread::Builder::new().spawn_scoped(scope, || {
                self.upload(id, &socket, OK.to_vec(), credit);
                self.remove(id);
            });
            if tx.is_ok() {
                let _ = self.download(id, &socket, queue);
            }
            self.remove(id);
            let _ = socket.shutdown(Shutdown::Both);
        });
        Ok(())
    }
}

fn attach(ctx: Arc<Context>, child: &mut Child, strict: bool) -> Arc<Evidence> {
    let events = Arc::new(Evidence::default());
    let mut sink = child.stdin.take().unwrap();
    let source = child.stdout.take().unwrap();
    let (output, frames) = mpsc::sync_channel(WINDOW);
    let relay = Arc::new(Relay {
        streams: Mutex::new(HashMap::new()),
        output,
    });
    let write_events = events.clone();
    thread::spawn(move || {
        for frame in frames {
            if write_frame(&mut sink, frame).is_err() {
                break;
            }
        }
        write_events.closed.store(true, Ordering::Release);
    });
    let read_events = events.clone();
    thread::spawn(move || {
        let _ = relay.incoming(source, &ctx, strict, &read_events);
        read_events.closed.store(true, Ordering::Release);
        relay.streams.lock().unwrap().clear();
    });
    events
}
pub struct Mount {
    pub source: String,
    pub dest: String,
    pub bind: bool,
    pub writable: bool,
}
impl Mount {
    pub fn volume(name: String, dst: &str, writable: bool) -> Self {
        Self {
            source: name,
            dest: dst.into(),
            bind: false,
            writable,
        }
    }
    pub fn bind(path: String, dst: &str, writable: bool) -> Self {
        Self {
            source: path,
            dest: dst.into(),
            bind: true,
            writable,
        }
    }
    fn option(&self) -> String {
        let mode = if self.writable { "rw" } else { "ro" };
        if self.bind {
            format!(
                "--mount=type=bind,src={},dst={},{mode},bind-nonrecursive",
                self.source, self.dest
            )
        } else {
            format!(
                "--volume={}:{}:{}",
                self.source,
                self.dest,
                if self.writable { "U" } else { "ro" }
            )
        }
    }
}
pub struct Guest {
    pub ctx: Arc<Context>,
    pub cid: String,
    child: Child,
    pub events: Arc<Evidence>,
    strict: bool,
}
pub fn is_id(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn validate(meta: &Value, image: &str, expected: &[Mount]) -> bool {
    let host = &meta["HostConfig"];
    if host["NetworkMode"] != "none"
        || host["Privileged"] != false
        || host["ReadonlyRootfs"] != true
        || meta["Config"]["User"] != "1000:1000"
        || meta["Image"] != image
        || !meta["Id"].as_str().is_some_and(is_id)
    {
        return false;
    }
    let Some(mounts) = meta["Mounts"].as_array() else {
        return false;
    };
    let mut seen = std::collections::HashSet::new();
    let mut to_check = expected.len();
    for m in mounts {
        let Some(dest) = m["Destination"].as_str() else {
            return false;
        };
        if !seen.insert(dest) {
            return false;
        }
        if m["Type"] == "tmpfs"
            && (matches!(dest, "/tmp" | "/run" | "/dev/shm")
                || (dest == "/home/claude" && !expected.iter().any(|e| e.dest == dest)))
        {
            continue;
        }
        let Some(e) = expected.iter().find(|e| e.dest == dest) else {
            return false;
        };
        if m["RW"] != e.writable {
            return false;
        }
        if e.bind {
            if m["Type"] != "bind"
                || m["Source"] != e.source
                || !matches!(m["Propagation"].as_str(), Some("private" | "rprivate"))
            {
                return false;
            }
        } else if m["Type"] != "volume" || m["Name"] != e.source {
            return false;
        }
        to_check -= 1;
    }
    to_check == 0
}
impl Guest {
    pub fn start(
        ctx: Arc<Context>,
        image: &str,
        name: &str,
        strict: bool,
        mounts: &[Mount],
        extra: &[String],
    ) -> Result<Self> {
        if !is_id(image) {
            return Err("Неверный ID образа.".into());
        }
        ctx.check()?;
        ctx.status("Проверяю изоляцию сети…");
        let zone = ctx.zone()?;
        let mark = uuid::Uuid::new_v4().simple().to_string();
        let mut cmd = ctx.podman()?;
        cmd.args([
            "run",
            "--rm",
            "-i",
            "--pull=never",
            "--network=none",
            "--http-proxy=false",
            "--read-only",
            "--log-driver=none",
            "--init",
            "--cap-drop=all",
            "--security-opt=no-new-privileges",
            "--stop-timeout=3",
            "--env=GOOGLE_API_KEY=",
        ])
        .arg(format!("--name={name}"))
        .arg(format!("--hostname={name}"))
        .arg(format!("--label=local.minibrowser.session={mark}"))
        .arg(format!("--tz={zone}"))
        .arg(format!("--env=TZ={zone}"));
        if strict {
            cmd.arg("--user=1000:1000");
        } else {
            cmd.args(["--cap-add=SYS_CHROOT", "--shm-size=512m", "--pids-limit=1024"]);
        }
        if strict || mounts.iter().any(|m| m.bind) {
            cmd.arg("--userns=keep-id:uid=1000,gid=1000");
        }
        if !mounts.iter().any(|m| m.dest == "/home/claude") {
            cmd.arg("--tmpfs=/home/claude:rw,mode=1777");
        }
        cmd.args(mounts.iter().map(Mount::option)).args(extra).arg(image);
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "Не удалось запустить изолированное приложение.")?;
        let events = attach(ctx.clone(), &mut child, strict);
        let mut session = Self {
            ctx,
            cid: String::new(),
            child,
            events,
            strict,
        };
        for _ in 0..100 {
            if !session.alive() {
                break;
            }
            let info = session
                .ctx
                .podman()?
                .args(["container", "inspect", name])
                .output()
                .map_err(|_| "Не удалось проверить контейнер.")?;
            if info.status.success()
                && let Ok(rows) = serde_json::from_slice::<Value>(&info.stdout)
            {
                let meta = &rows[0];
                if meta["Config"]["Labels"]["local.minibrowser.session"] != mark {
                    return Err("Окно этого профиля уже открыто.".into());
                }
                if let Some(id) = meta["Id"].as_str().filter(|s| is_id(s)) {
                    session.cid = id.to_string();
                }
                if meta["State"]["Running"] == true {
                    if !validate(meta, image, mounts) {
                        return Err("Изоляция контейнера не подтверждена.".into());
                    }
                    session.preflight()?;
                    return Ok(session);
                }
            }
            thread::sleep(Duration::from_millis(200));
        }
        Err("Контейнер не запущен. Проверьте Podman и другие окна профиля.".into())
    }
    pub fn alive(&mut self) -> bool {
        !self.events.closed.load(Ordering::Acquire) && matches!(self.child.try_wait(), Ok(None))
    }
    pub fn exec(&self, interactive: bool) -> Result<Command> {
        let mut cmd = self.ctx.podman()?;
        cmd.arg("exec");
        if interactive {
            cmd.arg("-i");
        }
        cmd.arg(&self.cid);
        Ok(cmd)
    }
    pub fn output(&self, args: &[&str]) -> Result<String> {
        let r = self
            .exec(false)?
            .args(args)
            .stdin(Stdio::null())
            .output()
            .map_err(|_| "Ошибка работы с контейнером.")?;
        if !r.status.success() {
            return Err(format!(
                "Команда в контейнере завершилась с кодом {}.",
                r.status.code().unwrap_or(-1)
            ));
        }
        Ok(String::from_utf8_lossy(&r.stdout).trim().into())
    }
    pub fn preflight(&self) -> Result<()> {
        self.ctx.check()?;
        self.events.vendor.store(false, Ordering::Release);
        self.output(&["python3", "-I", "/opt/check.py", "--launch"])
            .map_err(|_| "Не прошла проверка сетевой изоляции и HTTPS через SSH.")?;
        if !self.events.vendor.load(Ordering::Acquire) {
            return Err("Не подтверждён маршрут Claude через SSH.".into());
        }
        self.ctx.check()
    }
    fn probe(&self, url: &str) -> Result<bool> {
        let ret = self
            .exec(false)?
            .args([
                "curl",
                "-q",
                "--silent",
                "--fail",
                "--max-time",
                "15",
                "--noproxy",
                "",
                "--proxy",
                "http://127.0.0.1:17841",
                url,
            ])
            .output()
            .map_err(|_| "Не удалось проверить сеть.")?;
        match ret.status.code() {
            Some(0) => Ok(true),
            Some(22 | 56) => Ok(false),
            _ => Err("Проверка HTTPS не завершена.".into()),
        }
    }
    pub fn network_test(&self) -> Result<()> {
        self.preflight()?;
        if !self.probe(DIRECT_TEST)? {
            return Err("Проверка внешнего HTTPS не прошла.".into());
        }
        if !self.strict && !self.events.direct.load(Ordering::Acquire) {
            return Err("Прямой маршрут не подтверждён.".into());
        }
        self.ctx.disconnect();
        let result = (|| {
            self.output(&["python3", "-I", "/opt/check.py"])?;
            if self.probe(VENDOR_TEST)? || self.probe(DIRECT_TEST)? == self.strict {
                return Err("Ошибка проверки блокировки без SSH.".to_owned());
            }
            Ok(())
        })();
        self.ctx.reconnect()?;
        result?;
        self.preflight()?;
        self.ctx
            .status("PASS · прямые IPv4 и IPv6 закрыты, потеря SSH проверена, маршрут восстановлен");
        Ok(())
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        if !self.cid.is_empty()
            && let Ok(mut cmd) = self.ctx.podman()
        {
            let _ = cmd.args(["stop", "-t", "2", &self.cid]).output();
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn route(host: &str, strict: bool) -> io::Result<bool> {
        destination(format!("CONNECT {host}:443 HTTP/1.1").as_bytes(), strict).map(|t| t.2)
    }

    #[test]
    fn routing_keeps_vendor_dns_remote_and_default_cli_strict() {
        for domain in VENDOR {
            for name in [domain.to_string(), format!("api.{}.", domain.to_uppercase())] {
                assert!(route(&name, false).unwrap());
                assert!(route(&name, true).unwrap());
            }
        }
        for host in ["example.com", "myclaude.ai", "claude.ai.example.net"] {
            assert!(!route(host, false).unwrap());
            assert!(route(host, true).unwrap());
        }
        for host in [
            "local",
            "host.local",
            "a.b.internal",
            "a.127",
            "127.0.0.1",
            "[::1]",
            "localhost.",
            "x..claude.ai",
            "x.claude.ai..",
            "geolocation.googleapis.com",
            "foo@claude.ai",
            "-a.b",
            "a.b:443",
        ] {
            assert!(route(host, false).is_err(), "{host}");
            assert!(route(host, true).is_err(), "{host}");
        }
        for line in [
            "GET claude.ai:443 HTTP/1.1",
            "CONNECT example.com:0 HTTP/1.1",
            "CONNECT example.com:65536 HTTP/1.1",
            "CONNECT example.com:443 HTTP/1.1\r\n",
        ] {
            assert!(destination(line.as_bytes(), false).is_err());
        }
    }

    #[test]
    fn only_global_numeric_addresses_after_resolution() {
        for ip in [
            "::1",
            "fe80::3",
            "::ffff:127.0.0.1",
            "2002:aaaa::",
            "2001:db8::1",
            "fc00::1",
            "10.0.0.1",
            "127.0.0.1",
            "192.168.0.2",
            "100.64.0.2",
            "169.254.1.1",
            "0.0.0.0",
            "224.0.0.1",
        ] {
            assert!(!public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "2606:4700:4700::1111"] {
            assert!(public(ip.parse().unwrap()));
        }
    }

    #[test]
    fn framing_boundaries_and_ack() {
        let mut bytes = vec![];
        let frames = [
            (OPEN | 1, Some(b"example".to_vec())),
            (1, Some(vec![1; BLOCK])),
            (1, None),
            (1, Some(vec![])),
        ];
        for f in frames.iter().cloned() {
            write_frame(&mut bytes, f).unwrap()
        }
        let mut src = &bytes[..];
        for f in frames {
            assert_eq!(read_frame(&mut src).unwrap(), Some(f))
        }
        assert_eq!(read_frame(&mut src).unwrap(), None);
        for (id, n) in [(0u32, 0u32), (OPEN, 1), (1, BLOCK as u32 + 1), (1, 1)] {
            let header = [id.to_be_bytes(), n.to_be_bytes()].concat();
            assert!(read_frame(&mut header.as_slice()).is_err());
        }
    }

    #[test]
    fn wrong_mount_image_or_network_blocks_launch() {
        let digest = "a".repeat(64);
        let expected = [Mount::bind("/Users/test/Project".into(), "/project", false)];
        let meta = json!({"Id":"b".repeat(64),"Image":digest,"Config":{"User":"1000:1000"},
            "HostConfig":{"NetworkMode":"none","Privileged":false,"ReadonlyRootfs":true},
            "Mounts":[{"Type":"bind","Destination":"/project","Source":"/Users/test/Project","Propagation":"rprivate","RW":false}]});
        assert!(validate(&meta, &digest, &expected));
        for (pointer, value) in [
            ("/Image", json!("stale")),
            ("/HostConfig/NetworkMode", json!("bridge")),
            ("/HostConfig/Privileged", json!(true)),
            ("/Mounts/0/RW", json!(true)),
            ("/Mounts/0/Source", json!("/Users/test")),
            ("/Config/User", json!("0:0")),
        ] {
            let mut bad = meta.clone();
            *bad.pointer_mut(pointer).unwrap() = value;
            assert!(!validate(&bad, &digest, &expected));
        }
        assert!(!validate(&meta, &digest, &[]));
    }
}
