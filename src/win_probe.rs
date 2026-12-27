//! Run after token verification. TCP must be refused by the OS. UDP sends can
//! report success before filtering, so the parent also tests actual delivery
//! to loopback receivers outside the compartment (both IP families).
use std::io;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

fn denied(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(10013 | 10047 | 10049 | 10051 | 10065))
}

pub fn check() -> Result<(), u8> {
    for (local, dest, receiver) in [("127.0.0.1:0", "192.0.2.1:443", "MB_PROBE4"),
                                     ("[::1]:0", "[2001:db8::1]:443", "MB_PROBE6")] {
        let addr: SocketAddr = dest.parse().unwrap();
        match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
            Err(e) if denied(&e) => (),
            _ => return Err(21),
        }
        let port = std::env::var(receiver).ok().and_then(|s| s.parse::<u16>().ok()).ok_or(22)?;
        let mut loopback = local.parse::<SocketAddr>().unwrap();
        loopback.set_port(port);
        match UdpSocket::bind(local).and_then(|s| s.send_to(b"minibrowser", loopback)) {
            Ok(11) => (),
            Err(e) if denied(&e) => (),
            _ => return Err(22),
        }
    }
    Ok(())
}
