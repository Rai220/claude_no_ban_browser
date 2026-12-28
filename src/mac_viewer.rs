//! Ephemeral loopback viewer for the native window. Never log the private URL or display data.
use crate::apps::Context;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const LIMIT: usize = 16 * 1024;
const FAILED: &str = "Не удалось открыть локальное окно Claude Desktop.";

pub struct Viewer {
    pub url: String,
    state: Arc<Server>,
    worker: Option<JoinHandle<()>>,
}

struct Server {
    ctx: Arc<Context>,
    cid: String,
    root: PathBuf,
    host: String,
    prefix: String,
    stop: AtomicBool,
    shown: AtomicBool,
    display: Mutex<Option<Child>>,
}

impl Viewer {
    pub fn start(ctx: Arc<Context>, cid: &str, directory: &Path) -> Result<Self, String> {
        let root = directory.canonicalize().map_err(|_| FAILED)?;
        if !root.is_dir() || directory.is_symlink() {
            return Err(FAILED.into());
        }
        let socket = TcpListener::bind(("127.0.0.1", 0)).map_err(|_| FAILED)?;
        socket.set_nonblocking(true).map_err(|_| FAILED)?;
        let host = socket.local_addr().map_err(|_| FAILED)?.to_string();
        let mut nonce = [0u8; 36];
        getrandom::getrandom(&mut nonce).map_err(|_| FAILED)?;
        let prefix = format!("/{}/", URL_SAFE_NO_PAD.encode(nonce));
        let url = format!("http://{host}{prefix}");
        let state = Arc::new(Server {
            ctx,
            cid: cid.into(),
            root,
            host,
            prefix,
            stop: AtomicBool::new(false),
            shown: AtomicBool::new(false),
            display: Mutex::new(None),
        });
        let listener = state.clone();
        let worker = thread::Builder::new()
            .spawn(move || listener.serve(socket))
            .map_err(|_| FAILED)?;
        Ok(Self {
            url,
            state,
            worker: Some(worker),
        })
    }

    pub fn shown(&self) -> bool {
        self.state.shown.load(Ordering::Acquire)
    }
}

impl Drop for Viewer {
    fn drop(&mut self) {
        self.state.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

struct Request {
    path: String,
    headers: HashMap<String, String>,
}

fn line(input: &mut impl BufRead, limit: &mut usize) -> io::Result<String> {
    let mut s = String::new();
    *limit -= input.take(*limit as u64).read_line(&mut s)?;
    s.strip_suffix("\r\n")
        .map(str::to_owned)
        .ok_or(io::ErrorKind::InvalidData.into())
}

impl Request {
    fn read(input: &mut impl BufRead) -> io::Result<Self> {
        let mut limit = LIMIT;
        let start = line(input, &mut limit)?;
        let path = start
            .strip_prefix("GET ")
            .and_then(|s| s.strip_suffix(" HTTP/1.1"))
            .ok_or(io::ErrorKind::InvalidData)?
            .to_owned();
        let mut headers = HashMap::new();
        loop {
            let s = line(input, &mut limit)?;
            if s.is_empty() {
                return Ok(Self { path, headers });
            }
            let (name, value) = s.split_once(':').ok_or(io::ErrorKind::InvalidData)?;
            if !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                || headers
                    .insert(name.to_ascii_lowercase(), value.trim().to_owned())
                    .is_some()
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
    }

    fn header(&self, key: &str) -> &str {
        self.headers.get(key).map(String::as_str).unwrap_or_default()
    }

    fn route(&self, host: &str, prefix: &str) -> Option<&str> {
        if self.header("host") != host {
            return None;
        }
        self.path.strip_prefix(prefix)
    }

    fn handshake(&self, host: &str) -> Option<String> {
        let key = self.header("sec-websocket-key");
        if self.header("origin") != format!("http://{host}")
            || !self.header("upgrade").eq_ignore_ascii_case("websocket")
            || !self
                .header("connection")
                .split(',')
                .any(|s| s.trim().eq_ignore_ascii_case("upgrade"))
            || self.header("sec-websocket-version") != "13"
            || STANDARD.decode(key).ok()?.len() != 16
        {
            return None;
        }
        // Neither the request path, browser cookies nor any optional WebSocket extensions cross the pipe.
        Some(format!(
            "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\n\
            Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n"
        ))
    }
}

fn asset(root: &Path, name: &str) -> Option<(Vec<u8>, &'static str)> {
    // The window and its JS must upgrade together, including when reusing
    // a previously installed Linux client. Only noVNC belongs to the image.
    match name {
        "" | "index.html" => {
            return Some((include_bytes!("../desktop/web/index.html").to_vec(), "text/html"));
        }
        "viewer.js" => {
            return Some((
                include_bytes!("../desktop/web/viewer.js").to_vec(),
                "text/javascript",
            ));
        }
        _ if name.ends_with(".js") && (name.starts_with("core/") || name.starts_with("vendor/")) => {}
        _ => return None,
    };
    let mut path = root.to_path_buf();
    for part in name.split('/') {
        if part.is_empty()
            || part.starts_with('.')
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        {
            return None;
        }
        path.push(part);
        if path.is_symlink() {
            return None;
        }
    }
    let meta = path.metadata().ok()?;
    if !meta.is_file() || meta.len() > 32 * 1024 * 1024 {
        return None;
    }
    Some((fs::read(path).ok()?, "text/javascript"))
}

fn prepare_stream(stream: &TcpStream) -> io::Result<()> {
    // На macOS accept может наследовать O_NONBLOCK от слушающего сокета.
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(20)))
}

fn reject(mut stream: &TcpStream, status: &str) -> io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
}

impl Server {
    fn serve(self: Arc<Self>, socket: TcpListener) {
        let mut clients: Vec<(TcpStream, JoinHandle<()>)> = Vec::new();
        while !self.stop.load(Ordering::Acquire) {
            match socket.accept() {
                Ok((stream, _)) => {
                    clients.retain(|(_, thread)| !thread.is_finished());
                    if clients.len() >= 48 {
                        continue;
                    }
                    let Ok(control) = stream.try_clone() else { continue };
                    let state = self.clone();
                    if let Ok(worker) = thread::Builder::new().spawn(move || {
                        let _ = state.handle(&stream);
                        let _ = stream.shutdown(Shutdown::Both);
                    }) {
                        clients.push((control, worker));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(15)),
                Err(_) => break,
            }
        }
        for (client, _) in &clients {
            let _ = client.shutdown(Shutdown::Both);
        }
        self.stop_display();
        for (_, worker) in clients {
            let _ = worker.join();
        }
    }

    fn handle(&self, mut stream: &TcpStream) -> io::Result<()> {
        prepare_stream(stream)?;
        let mut reader = BufReader::new(stream);
        let req = Request::read(&mut reader)?;
        let Some(name) = req.route(&self.host, &self.prefix) else {
            return reject(stream, "404 Not Found");
        };
        let (data, mime) = match name {
            "display" => {
                let Some(request) = req.handshake(&self.host) else {
                    return reject(stream, "403 Forbidden");
                };
                return self.display(reader, &request);
            }
            "status" => {
                let status = if self.ctx.port().is_ok() {
                    "ready"
                } else {
                    "offline"
                };
                (status.as_bytes().to_vec(), "text/plain")
            }
            _ => match asset(&self.root, name) {
                Some(file) => file,
                None => return reject(stream, "404 Not Found"),
            },
        };
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: {mime}; charset=utf-8\r\nContent-Length: {}\r\n\
            Connection: close\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n\
            X-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; script-src 'self'; \
            style-src 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' ws://{}; \
            frame-ancestors 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'\r\n\r\n",
            data.len(),
            self.host
        )?;
        stream.write_all(&data)
    }

    fn stop_display(&self) {
        if let Some(child) = self.display.lock().unwrap().as_mut() {
            let _ = child.kill();
        }
    }

    fn display(&self, mut reader: BufReader<&TcpStream>, request: &str) -> io::Result<()> {
        let socket = *reader.get_ref();
        let mut stream = socket;
        stream.set_read_timeout(None)?;
        let mut slot = self.display.lock().unwrap();
        if self.stop.load(Ordering::Acquire) || slot.is_some() {
            return reject(stream, "409 Conflict");
        }
        let mut child = self
            .ctx
            .podman()
            .map_err(io::Error::other)?
            .args([
                "exec",
                "-i",
                &self.cid,
                "socat",
                "STDIO",
                "UNIX-CONNECT:/tmp/desktop.ws",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut tx = child.stdin.take().expect("stdin piped");
        let mut rx = BufReader::new(child.stdout.take().expect("stdout piped"));
        *slot = Some(child);
        drop(slot);
        let finish = || {
            let _ = socket.shutdown(Shutdown::Both);
            self.stop_display();
        };
        let result = thread::scope(|scope| {
            scope.spawn(move || {
                if tx.write_all(request.as_bytes()).is_ok() {
                    let _ = io::copy(&mut reader, &mut tx);
                }
                finish();
            });
            let result = relay(&mut rx, &mut stream, &self.shown);
            finish();
            result
        });
        if let Some(mut child) = self.display.lock().unwrap().take() {
            let _ = child.wait();
        }
        result
    }
}

fn relay(input: &mut impl BufRead, output: &mut impl Write, shown: &AtomicBool) -> io::Result<()> {
    let mut limit = LIMIT;
    let status = line(input, &mut limit)?;
    if !status.starts_with("HTTP/1.1 101 ") && !status.starts_with("HTTP/1.0 101 ") {
        return Err(io::ErrorKind::InvalidData.into());
    }
    write!(output, "{status}\r\n")?;
    shown.store(true, Ordering::Release);
    io::copy(input, output).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "127.0.0.1:23077";
    const PREFIX: &str = "/fixture/";
    fn handshake() -> String {
        format!(
            "GET {PREFIX}display HTTP/1.1\r\nHost: {HOST}\r\nOrigin: http://{HOST}\r\n\
            Connection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
            Sec-WebSocket-Key: {}\r\nCookie: must-stay-local\r\n\r\n",
            STANDARD.encode([3u8; 16])
        )
    }

    #[test]
    fn accepted_connection_waits_for_later_input() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_nonblocking(true).unwrap();
        prepare_stream(&stream).unwrap();
        let sender = thread::spawn(move || {
            thread::sleep(Duration::from_millis(25));
            client.write_all(b"x").unwrap();
        });
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        assert_eq!(&byte, b"x");
        sender.join().unwrap();
    }

    #[test]
    fn only_same_origin_and_minimal_fields() {
        let input = handshake();
        let req = Request::read(&mut input.as_bytes()).unwrap();
        assert_eq!(req.route(HOST, PREFIX), Some("display"));
        assert_eq!(req.route("evil.test", PREFIX), None);
        assert_eq!(req.route(HOST, "/other/"), None);
        let outgoing = req.handshake(HOST).unwrap();
        assert!(outgoing.starts_with("GET / HTTP/1.1\r\nHost: localhost\r\n"));
        for forbidden in [HOST, PREFIX, "Origin", "Cookie", "must-stay-local"] {
            assert!(!outgoing.contains(forbidden));
        }
        for bad in [
            input.replace("http://", "https://"),
            input.replace("keep-alive, Upgrade", "close"),
            input.replace("websocket", "other"),
            input.replace("Version: 13", "Version: 12"),
            input.replace(&STANDARD.encode([3u8; 16]), "bad"),
        ] {
            assert!(
                Request::read(&mut bad.as_bytes())
                    .unwrap()
                    .handshake(HOST)
                    .is_none()
            );
        }
    }

    #[test]
    fn reject_ambiguous_or_oversized_headers() {
        for bad in [
            handshake().replace("GET", "POST"),
            handshake().replace("Origin:", "host: x\r\nOrigin:"),
            handshake().replace("fixture", &"x".repeat(LIMIT)),
            handshake().trim_end().to_owned(),
        ] {
            assert!(Request::read(&mut bad.as_bytes()).is_err());
        }
    }

    #[test]
    fn serve_only_viewer_assets() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir(root.join("core")).unwrap();
        for name in [
            "index.html",
            "viewer.js",
            "core/rfb.js",
            "outside.js",
            "core/image-id",
        ] {
            fs::write(root.join(name), "example").unwrap();
        }
        std::os::unix::fs::symlink(root.join("outside.js"), root.join("core/link.js")).unwrap();
        assert_eq!(
            asset(root, "").unwrap().0,
            include_bytes!("../desktop/web/index.html")
        );
        assert_eq!(
            asset(root, "viewer.js").unwrap().0,
            include_bytes!("../desktop/web/viewer.js")
        );
        assert_eq!(asset(root, "core/rfb.js").unwrap().1, "text/javascript");
        for name in [
            "core/link.js",
            "outside.js",
            "core/../viewer.js",
            "core/%2e%2e/foo.js",
            "core/image-id",
        ] {
            assert!(asset(root, name).is_none());
        }
    }

    #[test]
    fn shown_requires_upgrade_response() {
        let shown = AtomicBool::new(false);
        let mut data = Vec::new();
        assert!(relay(&mut &b"HTTP/1.1 403 Forbidden\r\n\r\n"[..], &mut data, &shown).is_err());
        assert!(!shown.load(Ordering::Acquire));
        let response = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n\x82\x01x";
        relay(&mut &response[..], &mut data, &shown).unwrap();
        assert_eq!(data, response);
        assert!(shown.load(Ordering::Acquire));
    }
}
