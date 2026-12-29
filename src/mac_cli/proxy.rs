//! External connections use a loopback CONNECT listener and the active SSH
//! lease. Access to other local TCP ports is opt-in for each invocation.
use crate::apps::{Context, Result};
use crate::guest::{TunnelStream, destination};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::thread;
use std::time::Duration;

const DENIED: &str = "Не удалось запустить сетевую песочницу macOS. Прямой запуск запрещён.";
const RELAY: &str = "Не удалось открыть локальный прокси SSH-профиля.";
const LIMIT: u64 = 16 * 1024;
const TIMEOUT: Duration = Duration::from_secs(15);

fn request(reader: &mut impl BufRead) -> io::Result<(String, u16)> {
    let mut head = reader.take(LIMIT);
    let mut line = Vec::new();
    head.read_until(b'\n', &mut line)?;
    let dst = destination(line.strip_suffix(b"\r\n").ok_or(io::ErrorKind::InvalidData)?)?;
    loop {
        line.clear();
        head.read_until(b'\n', &mut line)?;
        if line == b"\r\n" {
            return Ok(dst);
        }
        if !line.ends_with(b"\r\n") || !line.contains(&b':') {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
}

// One instance per listener. Only count ciphertext delivered to the local
// process. Do not collect destination names, headers or request contents.
#[derive(Default)]
pub(crate) struct Traffic {
    received: AtomicU64,
    active: AtomicU64,
    failed: AtomicU64,
    timeout: AtomicBool,
}
impl Traffic {
    pub fn received(&self) -> u64 {
        self.received.load(Ordering::Relaxed)
    }
    pub fn active(&self) -> bool {
        self.active.load(Ordering::Relaxed) > 0
    }
    pub fn failures(&self) -> u64 {
        self.failed.load(Ordering::Relaxed)
    }
    pub fn timed_out(&self) -> bool {
        self.timeout.load(Ordering::Relaxed)
    }
}

fn copy(
    mut input: impl Read,
    mut output: &TcpStream,
    route: &TunnelStream<'_>,
    stop: &AtomicBool,
    count: Option<&AtomicU64>,
) {
    let mut data = [0; 32768];
    while !stop.load(Ordering::Acquire) && route.check().is_ok() {
        match input.read(&mut data) {
            Ok(0) => break,
            Ok(n) => {
                if stop.load(Ordering::Acquire)
                    || route.check().is_err()
                    || output.write_all(&data[..n]).is_err()
                {
                    break;
                }
                if let Some(bytes) = count {
                    bytes.fetch_add(n as u64, Ordering::Relaxed);
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) => {}
            Err(_) => break,
        }
    }
    let _ = output.shutdown(Shutdown::Both);
}

fn handle(mut socket: TcpStream, ctx: &Context, stop: &AtomicBool, traffic: &Traffic) -> io::Result<()> {
    socket.set_nonblocking(false)?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    socket.set_write_timeout(Some(TIMEOUT))?;
    let mut input = BufReader::new(socket.try_clone()?);
    let route = request(&mut input).and_then(|(host, port)| TunnelStream::open(ctx, &host, port));
    if let Err(e) = &route {
        traffic.failed.fetch_add(1, Ordering::Relaxed);
        if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) {
            traffic.timeout.store(true, Ordering::Relaxed);
        }
    }
    let Ok(route) = route else {
        return socket.write_all(b"HTTP/1.1 502 Tunnel unavailable\r\nConnection: close\r\n\r\n");
    };
    for stream in [&socket, &route.socket] {
        stream.set_read_timeout(Some(Duration::from_millis(500)))?;
        stream.set_write_timeout(Some(Duration::from_secs(60)))?;
    }
    route.check()?;
    socket.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    traffic.active.fetch_add(1, Ordering::Relaxed);
    thread::scope(|scope| {
        scope.spawn(|| copy(input, &route.socket, &route, stop, None));
        copy(&route.socket, &socket, &route, stop, Some(&traffic.received));
    });
    traffic.active.fetch_sub(1, Ordering::Relaxed);
    Ok(())
}

pub struct Proxy {
    port: u16,
    pub(crate) traffic: Arc<Traffic>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Proxy {
    pub fn start(ctx: Arc<Context>) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|_| RELAY)?;
        listener.set_nonblocking(true).map_err(|_| RELAY)?;
        let port = listener.local_addr().map_err(|_| RELAY)?.port();
        let stop = Arc::new(AtomicBool::new(false));
        let closed = stop.clone();
        let traffic = Arc::new(Traffic::default());
        let stats = traffic.clone();
        let worker = thread::Builder::new()
            .spawn(move || {
                let mut handlers = Vec::<thread::JoinHandle<()>>::new();
                while !closed.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((socket, addr)) => {
                            handlers.retain(|t| !t.is_finished());
                            if !addr.ip().is_loopback() || handlers.len() >= 128 {
                                continue;
                            }
                            let (ctx, flag, meter) = (ctx.clone(), closed.clone(), stats.clone());
                            if let Ok(h) = thread::Builder::new().spawn(move || {
                                let _ = handle(socket, &ctx, &flag, &meter);
                            }) {
                                handlers.push(h);
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(12))
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            })
            .map_err(|_| RELAY)?;
        Ok(Self {
            port,
            traffic,
            stop,
            worker: Some(worker),
        })
    }

    pub(crate) fn address(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn network_policy(&self) -> String {
        format!(
            r#"(version 1)
(allow default)
(deny network*)
(allow network-bind (local ip "localhost:*"))
(allow network-outbound (remote tcp "localhost:{}"))
(deny appleevent-send)
(deny mach-lookup (global-name "com.apple.mDNSResponder")
                  (global-name "com.apple.dnssd.service")
                  (global-name "com.apple.system.DirectoryService.libinfo_v1")
                  (global-name "com.apple.coreservices.launchservicesd")
                  (global-name "com.apple.lsd.mapdb")
                  (global-name "com.apple.nsurlsessiond"))
(deny process-exec (literal "/usr/bin/open") (literal "/usr/bin/osascript") (literal "/bin/launchctl"))
"#,
            self.port
        )
    }

    // Podman reserves a local port during machine init. This does not grant
    // connections to anything other than this launcher's own CONNECT listener.
    pub(crate) fn installer_policy(&self) -> String {
        let mut policy = self.network_policy();
        policy.push_str(r#"(allow network-inbound (local tcp "localhost:*"))"#);
        policy
    }

    pub(crate) fn installer(&self, program: &Path) -> Command {
        let policy = self.installer_policy();
        let mut command = Command::new("/usr/bin/sandbox-exec");
        command.args(["-p", &policy]).arg(program);
        command
    }

    pub fn sandbox(&self, config: &Path, zone: &str, login: bool, local_ports: &[u16]) -> Result<Command> {
        let home = dirs::home_dir()
            .ok_or(DENIED)?
            .canonicalize()
            .map_err(|_| DENIED)?;
        Ok(self.sandbox_for(&home, config, zone, login, local_ports))
    }

    fn sandbox_for(
        &self,
        home: &Path,
        config: &Path,
        zone: &str,
        login: bool,
        local_ports: &[u16],
    ) -> Command {
        let mut policy = self.network_policy();
        policy.push_str(
            r#"(deny file-read* file-write* (literal (param "USER_JSON"))
                             (subpath (param "USER_CONFIG"))
                             (subpath (param "USER_DESKTOP")))
"#,
        );
        if login {
            policy.push_str("(allow network-inbound (local tcp \"localhost:*\"))\n");
        }
        for port in local_ports {
            policy.push_str(&format!(
                "(allow network-outbound (remote tcp \"localhost:{port}\"))\n(allow network-inbound (local tcp \"localhost:{port}\"))\n"
            ));
        }
        let mut cmd = Command::new("/usr/bin/sandbox-exec");
        // Keep paths out of SBPL source, even when the home directory contains quotes.
        for (key, suffix) in [
            ("USER_JSON=", ".claude.json"),
            ("USER_CONFIG=", ".claude"),
            ("USER_DESKTOP=", "Library/Application Support/Claude"),
        ] {
            let mut parameter = std::ffi::OsString::from(key);
            parameter.push(home.join(suffix));
            cmd.arg("-D").arg(parameter);
        }
        cmd.args(["-p", &policy]);
        for (k, _) in std::env::vars_os() {
            let key = k.to_string_lossy().to_ascii_uppercase();
            if key.ends_with("_PROXY")
                || key.starts_with("ANTHROPIC_")
                || key.starts_with("CLAUDE_")
                || key.starts_with("MINIBROWSER_")
                || key.starts_with("DYLD_")
                || key.starts_with("LC_")
                || matches!(
                    key.as_str(),
                    "CLAUDECODE" | "NODE_OPTIONS" | "BUN_OPTIONS" | "LANGUAGE"
                )
            {
                cmd.env_remove(k);
            }
        }
        let url = self.address();
        for key in [
            "HTTPS_PROXY",
            "HTTP_PROXY",
            "ALL_PROXY",
            "https_proxy",
            "http_proxy",
            "all_proxy",
        ] {
            cmd.env(key, &url);
        }
        // A local request should never be sent to the external relay. The
        // kernel still denies loopback ports not listed in the policy.
        let local = "localhost,127.0.0.1,::1";
        cmd.env("NO_PROXY", local)
            .env("no_proxy", local)
            .env("LANG", "en_US.UTF-8")
            .env("CLAUDE_CONFIG_DIR", config)
            .env("DISABLE_AUTOUPDATER", "1")
            .env("DISABLE_UPDATES", "1")
            .env("TZ", zone);
        cmd
    }

    fn probe(&self, config: &Path, zone: &str, online: bool) -> Result<()> {
        let out = self
            .sandbox(config, zone, false, &[])?
            .args([
                "/usr/bin/curl",
                "-q",
                "--fail",
                "--silent",
                "--max-time",
                "20",
                "--output",
                "/dev/null",
                "--write-out",
                "%{http_connect} %{response_code}",
                "--noproxy",
                "",
                "--proxy",
                &self.address(),
                "https://example.com/",
            ])
            .stdin(Stdio::null())
            .output()
            .map_err(|_| DENIED)?;
        if online && out.status.success() && out.stdout == b"200 200" {
            return Ok(());
        }
        if !online && matches!(out.status.code(), Some(22 | 56)) && out.stdout == b"502 000" {
            return Ok(());
        }
        Err("Не подтверждён выход через SSH или блокировка при обрыве. Claude Code не запущен.".into())
    }

    pub fn preflight(&self, ctx: &Context, config: &Path) -> Result<()> {
        if self.worker.as_ref().is_none_or(|h| h.is_finished()) {
            return Err(RELAY.into());
        }
        ctx.check()?;
        self.probe(config, &ctx.zone()?, true)?;
        ctx.check()
    }

    pub fn test(&self, ctx: &Context, config: &Path) -> Result<()> {
        let zone = ctx.zone()?;
        self.preflight(ctx, config)?;
        let status = self
            .sandbox(config, &zone, false, &[])?
            .arg(std::env::current_exe().map_err(|_| DENIED)?)
            .arg("--cli-network-probe")
            .stdin(Stdio::null())
            .status()
            .map_err(|_| DENIED)?;
        if !status.success() {
            return Err(DENIED.into());
        }
        ctx.status("PASS · HTTPS через SSH, прямые TCP и UDP для IPv4 и IPv6 запрещены macOS");
        ctx.status("PASS · getaddrinfo разрешил localhost и не вернул адрес для example.com");
        ctx.disconnect();
        let blocked = self.probe(config, &zone, false);
        ctx.reconnect()?;
        blocked?;
        self.preflight(ctx, config)?;
        ctx.status("PASS · без SSH получен 502, после восстановления HTTPS снова работает");
        Ok(())
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

// Invoked as a sandboxed child only for --network-test. Documentation-only
// IP destinations, no payload. A timeout or missing route is not a sandbox denial.
pub fn probe_direct() -> Result<i32> {
    for (target, local) in [("192.0.2.1:443", "127.0.0.1:0"), ("[2001:db8::1]:443", "[::1]:0")] {
        let addr = target.parse::<SocketAddr>().map_err(|_| DENIED)?;
        let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(1)).err();
        let udp = UdpSocket::bind(local).map_err(|_| DENIED)?.connect(addr).err();
        for err in [tcp, udp] {
            if !matches!(
                err.and_then(|e| e.raw_os_error()),
                Some(libc::EPERM | libc::EACCES)
            ) {
                return Err(DENIED.into());
            }
        }
    }
    // On macOS ToSocketAddrs for a hostname uses getaddrinfo. Check a positive
    // control as well. This tests the result of the API, not packets on the wire.
    if !("localhost", 443)
        .to_socket_addrs()
        .is_ok_and(|mut a| a.any(|x| x.ip().is_loopback()))
    {
        return Err("В песочнице не удалось разрешить localhost.".into());
    }
    if ("example.com", 443)
        .to_socket_addrs()
        .is_ok_and(|mut a| a.next().is_some())
    {
        return Err("Системный резолвер вернул адрес example.com в песочнице Claude Code.".into());
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn proxy(port: u16) -> Proxy {
        Proxy {
            port,
            traffic: Arc::default(),
            stop: Arc::new(AtomicBool::new(false)),
            worker: None,
        }
    }

    #[test]
    fn installer_process_and_children_only_reach_the_selected_proxy() {
        let relay = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let other = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let proxy = proxy(relay.local_addr().unwrap().port());
        let connect = |to: &TcpListener| {
            proxy
                .installer(Path::new("/bin/sh"))
                .args([
                    "-c",
                    r#"/usr/bin/nc -z -w 2 127.0.0.1 "$1" && exit 0
exit 1"#,
                    "--",
                    &to.local_addr().unwrap().port().to_string(),
                ])
                .output()
                .unwrap()
                .status
                .success()
        };
        assert!(connect(&relay));
        assert!(!connect(&other));
        let mut command = proxy.installer(Path::new("/usr/bin/true"));
        assert_eq!(command.get_program(), "/usr/bin/sandbox-exec");
        assert!(command.status().unwrap().success());
    }

    #[test]
    fn standard_user_data_stays_private_and_profile_remains_writable() {
        let root = tempfile::Builder::new()
            .prefix("test home '\" ")
            .tempdir()
            .unwrap();
        let home = root.path().canonicalize().unwrap();
        let config = home.join("separate profile");
        let proxy = proxy(31857);
        for name in [
            ".claude.json",
            ".claude/data",
            "Library/Application Support/Claude/data",
            "separate profile/settings.json",
        ] {
            let file = home.join(name);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, "before").unwrap();
            let out = proxy.sandbox_for(&home, &config, "UTC", false, &[])
                .args(["/bin/sh", "-c", r#"
                    test "$CLAUDE_CONFIG_DIR" = "$2" && test "$LANG" = en_US.UTF-8 && test "$TZ" = UTC || exit 2
                    /bin/cat "$1" 2>/dev/null
                    printf after >> "$1"
                    exit 0
                "#, "--"]).arg(&file).arg(&config).output().unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            if file.starts_with(&config) {
                assert_eq!(out.stdout, b"before");
                assert_eq!(std::fs::read(&file).unwrap(), b"beforeafter");
            } else {
                assert!(out.stdout.is_empty());
                assert_eq!(std::fs::read(&file).unwrap(), b"before");
            }
        }
    }

    #[test]
    fn only_selected_local_ports_are_available() {
        let home = tempfile::tempdir().unwrap();
        let listener = || TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let (relay, server, other) = (listener(), listener(), listener());
        let port = |listener: &TcpListener| listener.local_addr().unwrap().port();
        let proxy = proxy(port(&relay));
        let connect = |dest: &TcpListener, ports: &[u16]| {
            proxy
                .sandbox_for(home.path(), home.path(), "UTC", false, ports)
                .args([
                    "/usr/bin/nc",
                    "-z",
                    "-w",
                    "2",
                    "127.0.0.1",
                    &port(dest).to_string(),
                ])
                .output()
                .unwrap()
                .status
                .success()
        };
        assert!(connect(&relay, &[]));
        assert!(!connect(&server, &[]));
        assert!(connect(&server, &[port(&server)]));
        assert!(!connect(&other, &[port(&server)]));
    }

    #[test]
    fn accepts_connect_preserves_tunnel_bytes_and_limits_headers() {
        let mut wire = &b"CONNECT Example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\nTLS"[..];
        assert_eq!(request(&mut wire).unwrap(), ("example.com".into(), 443));
        assert_eq!(wire, b"TLS");
        for s in [
            "GET / HTTP/1.1\r\n\r\n",
            "CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n",
            "CONNECT localhost:9 HTTP/1.1\r\n\r\n",
            "CONNECT example.com:443 HTTP/1.1\r\n",
            &format!(
                "CONNECT example.com:443 HTTP/1.1\r\nX: {}\r\n\r\n",
                "a".repeat(16384)
            ),
        ] {
            assert!(request(&mut s.as_bytes()).is_err());
        }
    }
}
