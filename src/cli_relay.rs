//! Guest side of desktop/bridge.py. This process only binds loopback and passes
//! CONNECT streams over the two inherited pipes. Routing and DNS stay with the parent.
use std::collections::HashMap;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::sync::{
    Arc, Mutex,
    mpsc::{self, Receiver, SyncSender},
};
use std::thread;
use std::time::{Duration, Instant};

const OPEN: u32 = 1 << 31;
const ACK: u32 = u32::MAX;
const BLOCK: usize = 32_768;
const BATCH: usize = 8;
const WINDOW: usize = 2 * BATCH;
const LIMIT: usize = 128;
const BAD: &[u8] = b"HTTP/1.1 400 CONNECT required\r\nConnection: close\r\n\r\n";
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
    if id == 0 || id & OPEN != 0 {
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

// Keep bytes coalesced with the request (e.g. a TLS ClientHello). Never forward
// the HTTP headers or use the authority to resolve or dial an address here.
fn read_head(mut socket: &TcpStream, timeout: Duration) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let deadline = Instant::now() + timeout;
    let mut buf = vec![0; BLOCK];
    let mut used: usize = 0;
    while used < BLOCK {
        let left = deadline
            .checked_duration_since(Instant::now())
            .ok_or(ErrorKind::TimedOut)?;
        socket.set_read_timeout(Some(left))?;
        let start = used.saturating_sub(3);
        let n = socket.read(&mut buf[used..])?;
        if n == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        used += n;
        if let Some(offset) = buf[start..used].windows(4).position(|s| s == b"\r\n\r\n") {
            let end = start + offset + 4;
            let first = buf[..end]
                .windows(2)
                .position(|s| s == b"\r\n")
                .ok_or_else(invalid)?;
            socket.set_read_timeout(None)?;
            return Ok((buf[..first].to_vec(), buf[end..used].to_vec()));
        }
    }
    Err(invalid())
}

fn is_connect(line: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(line) else {
        return false;
    };
    let Some((target, version)) = text
        .strip_prefix("CONNECT ")
        .and_then(|s| s.split_once(' '))
    else {
        return false;
    };
    let Some((host, port)) = target.rsplit_once(':') else {
        return false;
    };
    matches!(version, "HTTP/1.0" | "HTTP/1.1")
        && (1..=253).contains(&host.len())
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && (1..=5).contains(&port.len())
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p != 0)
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

    fn incoming(&self, mut input: impl Read) -> io::Result<()> {
        while let Some((id, block)) = read_frame(&mut input)? {
            let mut streams = self.streams.lock().unwrap();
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

    fn download(
        &self,
        id: u32,
        mut socket: &TcpStream,
        queue: Receiver<Vec<u8>>,
    ) -> io::Result<()> {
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
        mut socket: TcpStream,
        queue: Receiver<Vec<u8>>,
        credit: Receiver<()>,
    ) -> io::Result<()> {
        socket.set_write_timeout(Some(Duration::from_secs(60)))?;
        let (line, first) = match read_head(&socket, Duration::from_secs(15)) {
            Ok(pair) if is_connect(&pair.0) => pair,
            _ => return socket.write_all(BAD),
        };
        // On Windows shutdown() may not wake a blocking recv in another
        // thread. Recheck the channel periodically without expiring idle streams.
        socket.set_read_timeout(Some(Duration::from_millis(500)))?;
        self.send(id | OPEN, Some(line))?;
        thread::scope(|scope| {
            let tx = thread::Builder::new().spawn_scoped(scope, || {
                self.upload(id, &socket, first, credit);
                self.remove(id);
            });
            if tx.is_ok() {
                let _ = self.download(id, &socket, queue);
            }
            self.remove(id);
            let _ = socket.shutdown(Shutdown::Both);
        });
        self.send(id, Some(Vec::new()))
    }

    fn accept(self: Arc<Self>, listener: TcpListener) -> io::Result<()> {
        let mut id = 0;
        for connection in listener.incoming() {
            let mut socket = match connection {
                Ok(socket) => socket,
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::ConnectionAborted
                            | ErrorKind::ConnectionReset
                            | ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            };
            let _ = socket.set_nodelay(true);
            id = id % (OPEN - 1) + 1;
            let (data, queue) = mpsc::sync_channel(WINDOW);
            let (credit, granted) = mpsc::sync_channel(2);
            for _ in 0..2 {
                credit.try_send(()).unwrap();
            }
            {
                let mut streams = self.streams.lock().unwrap();
                if streams.len() >= LIMIT || streams.contains_key(&id) {
                    drop(streams);
                    let _ = socket.set_write_timeout(Some(Duration::from_secs(1)));
                    let _ = socket.write_all(FAIL);
                    continue;
                }
                streams.insert(id, Stream { data, credit });
            }
            let relay = self.clone();
            let worker = thread::Builder::new().spawn(move || {
                let _ = relay.session(id, socket, queue, granted);
                relay.remove(id);
            });
            if worker.is_err() {
                self.remove(id);
            }
        }
        Ok(())
    }
}

/// Entry point of a dedicated relay process. The caller exits immediately on
/// return, including when the parent closes stdin with an active TCP session.
pub fn serve() -> io::Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let mut out = io::BufWriter::with_capacity(BLOCK + 8, io::stdout());
    writeln!(out, "PORT {}", listener.local_addr()?.port())?;
    out.flush()?;

    let (output, frames) = mpsc::sync_channel(WINDOW);
    let relay = Arc::new(Relay {
        streams: Mutex::new(HashMap::new()),
        output,
    });
    let (done, wait) = mpsc::channel();
    let reader = relay.clone();
    let input_done = done.clone();
    thread::Builder::new().spawn(move || {
        let _ = input_done.send(reader.incoming(io::stdin().lock()));
    })?;
    let output_done = done.clone();
    thread::Builder::new().spawn(move || {
        let _ = output_done.send(
            frames
                .into_iter()
                .try_for_each(|f| write_frame(&mut out, f)),
        );
    })?;
    thread::Builder::new().spawn(move || {
        let _ = done.send(relay.accept(listener));
    })?;
    wait.recv().map_err(|_| ErrorKind::BrokenPipe)?
}

/// Only a loopback CONNECT probe. The host-side bridge verifies the SSH route.
pub fn probe(port: u16) -> io::Result<()> {
    let mut socket =
        TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, port).into(), Duration::from_secs(5))?;
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    socket.write_all(
        b"CONNECT downloads.claude.ai:443 HTTP/1.1\r\nHost: downloads.claude.ai:443\r\n\r\n",
    )?;
    let (line, _) = read_head(&socket, Duration::from_secs(30))?;
    let mut fields = line.split(|b| *b == b' ');
    if matches!(fields.next(), Some(b"HTTP/1.1" | b"HTTP/1.0")) && fields.next() == Some(b"200") {
        Ok(())
    } else {
        Err(ErrorKind::ConnectionRefused.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(frames: impl IntoIterator<Item = Frame>) -> Vec<u8> {
        let mut bytes = Vec::new();
        for f in frames {
            write_frame(&mut bytes, f).unwrap();
        }
        bytes
    }

    #[test]
    fn binary_protocol_limits_and_order() {
        let mut wire = &encode([(7, None), (7, Some(vec![0, 255])), (7, Some(vec![]))])[..];
        assert_eq!(&wire[..8], &[0, 0, 0, 7, 255, 255, 255, 255]);
        assert_eq!(read_frame(&mut wire).unwrap(), Some((7, None)));
        assert_eq!(
            read_frame(&mut wire).unwrap(),
            Some((7, Some(vec![0, 255])))
        );
        assert_eq!(read_frame(&mut wire).unwrap(), Some((7, Some(vec![]))));
        assert_eq!(read_frame(&mut wire).unwrap(), None);
        for packet in [
            encode([(OPEN | 1, Some(vec![1]))]),
            encode([(0, None)]),
            encode([(1, Some(vec![0; BLOCK + 1]))]),
            vec![0; 6],
            vec![0, 0, 0, 1, 0, 0, 0, 2, 0],
        ] {
            assert!(read_frame(&mut packet.as_slice()).is_err());
        }
    }

    #[test]
    fn connect_request_only() {
        assert!(is_connect(b"CONNECT relay.example:443 HTTP/1.1"));
        for bad in [
            "GET / HTTP/1.1",
            "CONNECT relay.example:0 HTTP/1.1",
            "CONNECT relay.example:65536 HTTP/1.1",
            "CONNECT bad@example.org:443 HTTP/1.0",
            "CONNECT example.org:443 HTTP/1.1\nextra",
            "CONNECT example.org:443 HTTP/2",
        ] {
            assert!(!is_connect(bad.as_bytes()));
        }
    }

    #[test]
    fn probe_requires_http_200_over_loopback() {
        for status in ["200", "2000", "407", "502"] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            let host = thread::spawn(move || {
                let mut peer = listener.accept().unwrap().0;
                let (line, _) = read_head(&peer, Duration::from_secs(3)).unwrap();
                assert_eq!(line, b"CONNECT downloads.claude.ai:443 HTTP/1.1");
                write!(peer, "HTTP/1.1 {status} synthetic\r\n\r\n").unwrap();
            });
            assert_eq!(probe(port).is_ok(), status == "200");
            host.join().unwrap();
        }
    }

    #[test]
    fn stream_respects_credit_and_forwards_only_the_first_line() {
        let (output, frames) = mpsc::sync_channel(WINDOW);
        let relay = Arc::new(Relay {
            streams: Mutex::new(HashMap::new()),
            output,
        });
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let socket = listener.accept().unwrap().0;
        let (data, queue) = mpsc::sync_channel(WINDOW);
        let (credit, granted) = mpsc::sync_channel(2);
        credit.send(()).unwrap();
        credit.send(()).unwrap();
        relay
            .streams
            .lock()
            .unwrap()
            .insert(1, Stream { data, credit });
        let worker = relay.clone();
        let session = thread::spawn(move || worker.session(1, socket, queue, granted));
        #[track_caller]
        fn next_frame(rx: &Receiver<Frame>) -> Frame {
            rx.recv_timeout(Duration::from_secs(5)).unwrap()
        }
        client.set_nodelay(true).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client
            .write_all(b"CONNECT example.org:443 HTTP/1.1\r\nX-Test: discard\r\n\r\n0")
            .unwrap();
        assert_eq!(
            next_frame(&frames),
            (1 | OPEN, Some(b"CONNECT example.org:443 HTTP/1.1".to_vec()))
        );
        assert_eq!(next_frame(&frames), (1, Some(vec![b'0'])));
        for i in 1..WINDOW {
            client.write_all(&[i as u8]).unwrap();
            assert_eq!(next_frame(&frames), (1, Some(vec![i as u8])));
        }
        client.write_all(&[42]).unwrap();
        assert!(matches!(
            frames.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        relay.incoming(encode([(1, None)]).as_slice()).unwrap();
        assert_eq!(next_frame(&frames), (1, Some(vec![42])));
        relay
            .incoming(encode((0..BATCH).map(|_| (1, Some(vec![3])))).as_slice())
            .unwrap();
        let mut answer = [0; BATCH];
        client.read_exact(&mut answer).unwrap();
        assert_eq!(answer, [3; BATCH]);
        assert_eq!(next_frame(&frames), (1, None));
        relay
            .incoming(encode([(1, Some(Vec::new()))]).as_slice())
            .unwrap();
        assert_eq!(next_frame(&frames), (1, Some(Vec::new())));
        session.join().unwrap().unwrap();
    }
}
