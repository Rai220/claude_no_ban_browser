//! Run the prerequisite installer with a restricted network, continuously
//! drain its output, and monitor the profile while the tool is running.
use super::diagnostic::{self, Cause, Step};
use crate::apps::{self, Context, Result};
use crate::mac_cli::proxy::Proxy;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const IDLE: Duration = Duration::from_secs(120);
const TAIL: usize = 16 * 1024;
const POLL: Duration = Duration::from_millis(250);

// A local decompression or VM configuration phase must not consume the
// network timeout for the next connection.
#[derive(Default)]
struct Watch {
    since: Option<Instant>,
    bytes: u64,
}

impl Watch {
    fn idle(&mut self, active: bool, bytes: u64, now: Instant) -> Duration {
        if !active || bytes != self.bytes {
            self.since = None;
            self.bytes = bytes;
        }
        if !active {
            return Duration::ZERO;
        }
        now.duration_since(*self.since.get_or_insert(now))
    }
}

fn drain(reader: &mut impl Read, tail: &mut Vec<u8>) {
    // Limit work per poll even if a subprocess writes indefinitely.
    let mut buf = [0u8; 8192];
    for _ in 0..64 {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                tail.drain(..(tail.len() + n).saturating_sub(TAIL));
                tail.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

fn stop(child: &mut Child) -> Option<ExitStatus> {
    // The command was started in a new process group. Never signal other
    // Podman processes, the user's shell, or an existing VM.
    let pgid = -(child.id() as i32);
    // SAFETY: child is unreaped, so its process group id cannot be reused.
    unsafe {
        libc::kill(pgid, libc::SIGTERM);
    }
    for _ in 0..30 {
        if let Ok(Some(status)) = child.try_wait() {
            return Some(status);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    // SAFETY: the child has not been reaped.
    unsafe {
        libc::kill(pgid, libc::SIGKILL);
    }
    child.wait().ok()
}

fn spawn(proxy: &Proxy, program: &Path, args: &[&str]) -> io::Result<(Child, io::PipeReader)> {
    let (read, write) = io::pipe()?;
    // SAFETY: read owns the live read end of this private pipe. The writer
    // stays blocking. A grandchild holding it cannot block us after exit.
    if unsafe { libc::fcntl(read.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } == -1 {
        return Err(io::Error::last_os_error());
    }
    let mut command = proxy.installer(program);
    let url = proxy.address();
    apps::quiet(&mut command);
    for key in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
        command.env(key, &url);
    }
    let child = command
        .args(args)
        .env("HOMEBREW_NO_ANALYTICS", "1")
        .env("HOMEBREW_NO_AUTO_UPDATE", "1")
        .env("HOMEBREW_NO_INSTALL_CLEANUP", "1")
        .env("NO_PROXY", "localhost,127.0.0.1,::1")
        .env("no_proxy", "localhost,127.0.0.1,::1")
        .current_dir("/")
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(write.try_clone()?)
        .stderr(write)
        .spawn()?;
    Ok((child, read))
}

pub(super) fn execute(ctx: &Context, program: &Path, args: &[&str], step: Step) -> Result<()> {
    ctx.check()?;
    // Fresh listener for each tool. Counters exclude the Homebrew bootstrap,
    // previous package installs and any traffic from the browser or CLI.
    let proxy = Proxy::start(std::sync::Arc::new(ctx.clone()))?;
    let (mut child, mut pipe) = spawn(&proxy, program, args)
        .map_err(|_| diagnostic::report(ctx, step, None, &[], Some(Cause::Sandbox), 0))?;
    let mut tail = Vec::with_capacity(TAIL);
    let mut watch = Watch::default();
    let mut bytes = 0;
    let mut waiting = false;
    let mut forced = None;
    let status = loop {
        drain(&mut pipe, &mut tail);
        let current = proxy.traffic.received();
        let idle = watch.idle(proxy.traffic.active(), current, Instant::now());
        if current != bytes {
            waiting = false;
            bytes = current;
            ctx.progress(step.label(), bytes, None);
        } else if !waiting && idle >= Duration::from_secs(10) {
            waiting = true;
            ctx.progress("Ожидаю данные через SSH…", bytes, None);
        }
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Err(_) => {
                forced = Some(Cause::Other);
                break stop(&mut child);
            }
            Ok(None) => {}
        }
        if ctx.check().is_err() {
            forced = Some(Cause::Ssh);
        } else if idle >= IDLE {
            forced = Some(Cause::Timeout);
        }
        if forced.is_some() {
            break stop(&mut child);
        }
        std::thread::sleep(POLL);
    };
    drain(&mut pipe, &mut tail);
    bytes = proxy.traffic.received();
    if forced.is_none() && ctx.check().is_err() {
        forced = Some(Cause::Ssh);
    }
    if forced.is_none() && status.is_some_and(|s| s.success()) {
        step.done(ctx, bytes);
        return Ok(());
    }
    if forced.is_none() && proxy.traffic.timed_out() {
        forced = Some(Cause::Timeout);
    }
    if forced.is_none() && proxy.traffic.failures() > 0 && diagnostic::cause(&tail) == Cause::Other {
        forced = Some(Cause::Proxy);
    }
    Err(diagnostic::report(ctx, step, status, &tail, forced, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn timeout_applies_only_to_an_active_connection_without_new_bytes() {
        let mut watch = Watch::default();
        let now = Instant::now();
        assert_eq!(watch.idle(true, 10, now), Duration::ZERO);
        assert_eq!(watch.idle(true, 10, now + IDLE), IDLE);
        assert_eq!(watch.idle(true, 11, now + IDLE), Duration::ZERO);
        assert_eq!(watch.idle(false, 11, now + IDLE * 2), Duration::ZERO);
        assert_eq!(watch.idle(true, 11, now + IDLE * 4), Duration::ZERO);
    }

    #[test]
    fn drain_limits_memory_but_keeps_the_error_after_verbose_progress() {
        let mut input = vec![b'a'; TAIL * 5];
        input.extend_from_slice(b"Error: no space left on device");
        let mut captured = Vec::new();
        drain(&mut &input[..], &mut captured);
        assert_eq!(captured.len(), TAIL);
        assert!(captured.ends_with(b"Error: no space left on device"));
    }
}
