//! Audio stays on Podman exec pipes. The guest cannot open a host device.
//! Input is available by default. A guest recorder, an active tunnel and
//! macOS permission are all required before opening the physical microphone.
pub(crate) mod device;
use crate::{
    guest::{ExecPipe as Pipe, Guest},
    mac_session::say,
};
use device::{Device, STEREO};
use objc2_av_foundation::{AVAuthorizationStatus, AVCaptureDevice, AVMediaTypeAudio};
use std::io::{BufReader, Read, Write};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

// A successful reply is consumed by the process which asked macOS.
// Never rely on a separately launched helper refreshing its permission cache.
pub(crate) struct MicGrant(());

pub(crate) fn request_access(done: impl Fn(Option<MicGrant>) + Send + Sync + 'static) {
    if !std::env::current_exe().is_ok_and(|path| path.ends_with("Contents/MacOS/ClaudeUS")) {
        return done(None);
    }
    // SAFETY: the media type is AVFoundation's audio constant. The completion
    // can run on any queue, so the caller dispatches it to the UI event loop.
    unsafe {
        let Some(media) = AVMediaTypeAudio else {
            return done(None);
        };
        match AVCaptureDevice::authorizationStatusForMediaType(media) {
            AVAuthorizationStatus::Authorized => done(Some(MicGrant(()))),
            AVAuthorizationStatus::NotDetermined => {
                let completion = block2::RcBlock::new(move |allowed: objc2::runtime::Bool| {
                    done(allowed.as_bool().then_some(MicGrant(())));
                });
                AVCaptureDevice::requestAccessForMediaType_completionHandler(media, &completion);
            }
            _ => done(None),
        }
    }
}

pub(crate) fn peak(data: &[u8]) -> u16 {
    data.as_chunks::<2>()
        .0
        .iter()
        .map(|pair| i16::from_le_bytes(*pair).unsigned_abs())
        .max()
        .unwrap_or(0)
}

impl Pipe {
    fn audio(guest: &Guest, action: &str) -> Result<Self, ()> {
        let input = action == "mic";
        let mut cmd = guest.exec(true).map_err(|_| ())?;
        if input {
            cmd.args(["/bin/sh", "/opt/audio.sh", "mic"]);
        } else {
            cmd.args([
                "/usr/bin/python3",
                "-I",
                "-c",
                include_str!("../desktop/guest/audio_stream.py"),
                action,
            ]);
        }
        cmd.stdin(Stdio::piped())
            .stdout(if input { Stdio::null() } else { Stdio::piped() })
            .stderr(Stdio::null())
            .spawn()
            .map(Self)
            .map_err(|_| ())
    }
}

// Drop the hardware queue before closing the Podman child.
struct Sound {
    device: Device,
    pipe: Pipe,
}

impl Sound {
    fn output(guest: &Guest) -> Result<Self, ()> {
        let mut pipe = Pipe::audio(guest, "speakers")?;
        let mut stdout = pipe.0.stdout.take().ok_or(())?;
        let (device, tx) = Device::speakers()?;
        thread::Builder::new()
            .spawn(move || {
                let mut frame = [0; STEREO];
                while stdout.read_exact(&mut frame).is_ok() {
                    if let Err(std::sync::mpsc::TrySendError::Disconnected(_)) = tx.try_send(frame) {
                        break;
                    }
                }
            })
            .map_err(|_| ())?;
        Ok(Self { device, pipe })
    }

    fn failed(&mut self) -> bool {
        self.device.failed() || !self.pipe.alive()
    }
}

// The backend owns the guest pipe, never the physical microphone. Each new
// recording gets its own id. Late frames from an old queue cannot cross sessions.
struct MicSink {
    sender: std::sync::mpsc::SyncSender<Vec<u8>>,
    pipe: Pipe,
}

impl MicSink {
    fn start(guest: &Guest) -> Result<Self, ()> {
        let mut pipe = Pipe::audio(guest, "mic")?;
        let mut stdin = pipe.0.stdin.take().ok_or(())?;
        let (sender, queue) = std::sync::mpsc::sync_channel::<Vec<u8>>(8);
        thread::Builder::new()
            .spawn(move || {
                for frame in queue {
                    if stdin.write_all(&frame).is_err() {
                        break;
                    }
                }
            })
            .map_err(|_| ())?;
        Ok(Self { pipe, sender })
    }
}

struct Watch {
    pipe: Pipe,
    last: Arc<Mutex<(Instant, bool)>>,
}

impl Watch {
    fn start(guest: &Guest) -> Result<Self, ()> {
        let mut pipe = Pipe::audio(guest, "watch")?;
        let stdout = pipe.0.stdout.take().ok_or(())?;
        let last = Arc::new(Mutex::new((Instant::now(), false)));
        let state = last.clone();
        thread::Builder::new()
            .spawn(move || {
                let mut source = BufReader::new(stdout);
                let mut pair = [0; 2];
                while source.read_exact(&mut pair).is_ok() {
                    let running = match &pair {
                        b"1\n" => true,
                        b"0\n" => false,
                        _ => break,
                    };
                    *state.lock().unwrap() = (Instant::now(), running);
                }
            })
            .map_err(|_| ())?;
        Ok(Self { pipe, last })
    }
    fn recording(&mut self) -> Option<bool> {
        let (time, active) = *self.last.lock().unwrap();
        (self.pipe.alive() && time.elapsed() < Duration::from_secs(3)).then_some(active)
    }
}

// A failed device is retried. Only an explicit mute disables automatic recovery.
const RETRY: Duration = Duration::from_secs(2);

struct Link<T> {
    stream: Option<T>,
    retry: Option<Instant>,
}

impl<T> Default for Link<T> {
    fn default() -> Self {
        Self {
            stream: None,
            retry: None,
        }
    }
}

impl<T> Link<T> {
    fn poll(
        &mut self,
        needed: bool,
        now: Instant,
        failed: impl FnOnce(&mut T) -> bool,
        start: impl FnOnce() -> Result<T, ()>,
    ) -> bool {
        if !needed {
            self.stream = None;
            self.retry = None;
            return false;
        }
        if self.stream.as_mut().is_some_and(failed) {
            self.stream = None;
            self.retry = Some(now + RETRY);
        }
        if self.stream.is_none() && self.retry.is_none_or(|t| now >= t) {
            self.stream = start().ok();
            self.retry = self.stream.is_none().then_some(now + RETRY);
        }
        self.stream.is_some()
    }
}

fn requested(muted: bool, online: bool, demand: Option<bool>) -> bool {
    !muted && online && demand == Some(true)
}

#[derive(Default)]
pub struct Audio {
    microphone: Link<MicSink>,
    recording_id: u64,
    watch: Link<Watch>,
    speakers: Link<Sound>,
    output_muted: bool,
    mic_muted: bool,
    last_output: &'static str,
    last_input: &'static str,
}

fn announce(previous: &mut &'static str, state: &'static str) {
    if *previous != state {
        *previous = state;
        say(state);
    }
}

impl Audio {
    pub fn start(guest: &Guest) -> Self {
        let mut audio = Self::default();
        audio.check(guest);
        audio
    }

    pub fn action(&mut self, guest: &Guest, command: &str) {
        match command {
            "AUDIO speakers-on" => self.output_muted = false,
            "AUDIO speakers-off" => self.output_muted = true,
            "AUDIO mic-off" => self.mic_muted = true,
            "AUDIO mic-on" => self.mic_muted = false,
            _ => return,
        }
        self.check(guest);
    }

    pub fn forward(&self, guest: &Guest, id: u64, bytes: Vec<u8>) {
        if id == self.recording_id
            && !self.mic_muted
            && guest.ctx.port().is_ok()
            && let Some(sink) = &self.microphone.stream
        {
            let _ = sink.sender.try_send(bytes);
        }
    }

    pub fn check(&mut self, guest: &Guest) {
        let now = Instant::now();
        let online = guest.ctx.port().is_ok();
        let listening = !self.mic_muted && online;
        self.watch.poll(
            listening,
            now,
            |watch| watch.recording().is_none(),
            || Watch::start(guest),
        );
        let demand = self.watch.stream.as_mut().and_then(Watch::recording);
        let needed = requested(self.mic_muted, online, demand);
        if !needed {
            // Stop the UI's capture before waiting for a slow guest pipe.
            let state = match demand {
                _ if self.mic_muted => "MIC off",
                Some(false) if online => "MIC ready",
                _ => "MIC waiting",
            };
            announce(&mut self.last_input, state);
        }
        let open = self
            .microphone
            .poll(needed, now, |sink| !sink.pipe.alive(), || MicSink::start(guest));
        if open && self.last_input != "MIC capture" {
            self.recording_id = self.recording_id.wrapping_add(1).max(1);
            self.last_input = "MIC capture";
            say(&format!("MIC capture {}", self.recording_id));
        } else if needed && !open {
            announce(&mut self.last_input, "MIC waiting");
        }

        let playing = self
            .speakers
            .poll(!self.output_muted, now, Sound::failed, || Sound::output(guest));
        let output = if self.output_muted {
            "SPEAKERS off"
        } else if playing {
            "SPEAKERS on"
        } else {
            "SPEAKERS waiting"
        };
        announce(&mut self.last_output, output);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn devices_are_enabled_on_every_launch_but_not_opened_before_start() {
        let audio = Audio::default();
        assert!(!audio.output_muted && !audio.mic_muted);
        assert!(audio.microphone.stream.is_none());
    }

    #[test]
    fn only_a_current_request_on_an_online_unmuted_session_arms_capture() {
        assert!(!requested(false, true, Some(false)));
        assert!(!requested(false, false, Some(true)));
        assert!(!requested(false, true, None));
        assert!(requested(false, true, Some(true)));
        assert!(!requested(true, true, Some(true)));
    }

    #[test]
    fn startup_failure_and_disconnect_recover_without_manual_enable() {
        let t = Instant::now();
        let mut link = Link::default();
        assert!(!link.poll(true, t, |_| false, || Err(())));
        assert!(!link.poll(true, t, |_| false, || panic!("retry too soon")));
        assert!(link.poll(true, t + RETRY, |_| false, || Ok(1)));
        assert!(link.poll(true, t + RETRY, |_| false, || panic!("duplicate stream")));
        assert!(!link.poll(true, t + RETRY, |_| true, || panic!("retry too soon")));
        assert!(link.poll(true, t + 2 * RETRY, |_| false, || Ok(2)));
        assert_eq!(link.stream, Some(2));
    }

    #[test]
    fn mute_or_no_recording_request_closes_the_stream_and_cancels_retries() {
        let t = Instant::now();
        let mut link = Link::default();
        assert!(link.poll(true, t, |_| false, || Ok(())));
        assert!(!link.poll(false, t, |_| false, || panic!("muted")));
        assert!(link.stream.is_none());
        assert!(!link.poll(true, t, |_| false, || Err(())));
        assert!(!link.poll(false, t + RETRY, |_| false, || panic!("muted")));
        assert!(link.retry.is_none());
        assert!(link.poll(true, t + RETRY, |_| false, || Ok(())));
    }
}
