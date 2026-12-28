//! Permission, hardware capture and the recording indicator all belong to
//! the GUI process. The guest only requests a source. No microphone JS IPC.
use super::{Event, Events, Input, message};
use crate::mac_audio::{MicGrant, device::Device, request_access};
use muda::{MenuItem, Submenu};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::time::{Duration, Instant};

const DENIED: &str = "В настройках macOS откройте «Конфиденциальность и безопасность → Микрофон» и разрешите доступ Claude Desktop.";

pub(super) struct SoundMenu {
    playback: MenuItem,
    input: MenuItem,
    output_enabled: bool,
    mic_enabled: bool,
    reconnecting: bool,
    request: Option<u64>,
    pending: bool,
    denied: bool,
    device: Option<Device>,
    level: Option<u16>,
}

impl SoundMenu {
    pub fn new() -> Self {
        Self {
            playback: MenuItem::with_id("speaker", "Выключить звук", false, None),
            input: MenuItem::with_id("microphone", "Отключить микрофон", false, None),
            output_enabled: true,
            mic_enabled: true,
            reconnecting: false,
            request: None,
            pending: false,
            denied: false,
            device: None,
            level: None,
        }
    }

    pub fn menu(&self) -> muda::Result<Submenu> {
        Submenu::with_items("Звук", true, &[&self.playback, &self.input])
    }

    pub fn title(&self) -> &'static str {
        if self.device.is_some() {
            match self.level {
                None => " · ● Микрофон включён",
                Some(0) => " · ● Микрофон · нет сигнала",
                Some(1..=99) => " · ● Микрофон ▁",
                Some(100..=799) => " · ● Микрофон ▁▃",
                Some(800..=3999) => " · ● Микрофон ▁▃▅",
                _ => " · ● Микрофон ▁▃▅▇",
            }
        } else if self.reconnecting {
            " · Восстанавливаю звук…"
        } else {
            ""
        }
    }

    pub fn stop(&mut self) {
        self.request = None;
        self.device = None;
        self.level = None;
    }

    pub fn update(&mut self, kind: &str, value: &str, events: &Events) {
        match kind {
            "SPEAKERS" => {
                self.output_enabled = value != "off";
                self.reconnecting = value == "waiting";
                self.playback.set_enabled(true);
                self.playback.set_text(if self.output_enabled {
                    "Выключить звук"
                } else {
                    "Включить звук"
                });
            }
            "MIC" => {
                self.stop();
                self.mic_enabled = value != "off";
                self.input.set_enabled(true);
                self.input.set_text(if self.mic_enabled {
                    "Отключить микрофон"
                } else {
                    "Включить микрофон"
                });
                if let Some(id) = value
                    .strip_prefix("capture ")
                    .and_then(|v| v.parse::<u64>().ok())
                    .filter(|v| *v > 0)
                {
                    self.request = Some(id);
                    self.authorize(events);
                }
            }
            _ => {}
        }
    }

    pub fn action(&mut self, id: &str) -> Option<Input> {
        let command = match id {
            "speaker" => {
                self.playback.set_enabled(false);
                if self.output_enabled {
                    "AUDIO speakers-off"
                } else {
                    "AUDIO speakers-on"
                }
            }
            "microphone" => {
                self.input.set_enabled(false);
                if self.mic_enabled {
                    self.stop();
                    self.mic_enabled = false;
                    "AUDIO mic-off"
                } else {
                    "AUDIO mic-on"
                }
            }
            _ => return None,
        };
        Some(Input::Line(command.into()))
    }

    fn authorize(&mut self, events: &Events) {
        let Some(id) = self.request else { return };
        if self.pending || !self.mic_enabled {
            return;
        }
        self.pending = true;
        let events = events.clone();
        request_access(move |grant| {
            let _ = events.send_event(Event::MicrophonePermission(id, grant));
        });
    }

    pub fn permission(&mut self, id: u64, grant: Option<MicGrant>, tx: &SyncSender<Input>, events: &Events) {
        self.pending = false;
        // A pre-permission recording can end while the system sheet is open.
        // Never start from a stale grant, including after mute or SSH loss.
        if self.request != Some(id) || !self.mic_enabled {
            self.authorize(events);
            return;
        }
        let Some(grant) = grant else {
            if !self.denied {
                self.denied = true;
                message(DENIED);
            }
            return;
        };
        let events = events.clone();
        match capture(grant, id, tx.clone(), move |peak| {
            let _ = events.send_event(Event::MicLevel(id, peak));
        }) {
            Ok(device) => self.device = Some(device),
            Err(error) => message(&error),
        }
    }

    pub fn level(&mut self, id: u64, peak: Option<u16>) {
        if self.request != Some(id) || self.device.is_none() {
            return;
        }
        if peak.is_none() {
            self.stop();
            message("Нет данных от микрофона Mac. Проверьте устройство ввода в настройках звука.");
        } else {
            self.level = peak;
        }
    }
}

fn capture(
    grant: MicGrant,
    id: u64,
    tx: SyncSender<Input>,
    meter: impl Fn(Option<u16>) + Send + 'static,
) -> Result<Device, String> {
    let (device, rx) = Device::microphone(grant).map_err(|status|
        format!("Не удалось открыть микрофон Mac (Core Audio, код {status}). Проверьте устройство ввода в настройках звука."))?;
    std::thread::Builder::new()
        .spawn(move || {
            let mut time = Instant::now();
            let mut peak = 0;
            loop {
                match rx.recv_timeout(Duration::from_secs(2)) {
                    Ok((len, frame)) => {
                        let data = &frame[..len];
                        peak = peak.max(crate::mac_audio::peak(data));
                        if let Err(TrySendError::Disconnected(_)) = tx.try_send(Input::Mic(id, data.to_vec()))
                        {
                            return;
                        }
                        if time.elapsed() >= Duration::from_millis(250) {
                            meter(Some(peak));
                            time = Instant::now();
                            peak = 0;
                        }
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        meter(None);
                        return;
                    }
                }
            }
        })
        .map_err(|_| "Не удалось запустить передачу звука с микрофона.")?;
    Ok(device)
}

// Explicit local diagnostic. No guest, sockets, user profile, or audio files.
// Exercise the same GUI permission, queue, framing and decoder. Emit only totals.
pub(crate) fn check() -> Result<(), String> {
    use objc2_foundation::{NSDate, NSRunLoop};
    use std::sync::mpsc;
    let mtm = objc2::MainThreadMarker::new().ok_or("Нужен главный поток macOS.")?;
    let _app = objc2_app_kit::NSApplication::sharedApplication(mtm);
    let loop_ = NSRunLoop::currentRunLoop();
    let (tx, rx) = mpsc::sync_channel(1);
    request_access(move |grant| {
        let _ = tx.try_send(grant);
    });
    let deadline = Instant::now() + Duration::from_secs(90);
    let grant = loop {
        if let Ok(result) = rx.try_recv() {
            break result.ok_or(DENIED)?;
        }
        if Instant::now() >= deadline {
            return Err("Нет ответа на запрос доступа к микрофону.".into());
        }
        loop_.runUntilDate(&NSDate::dateWithTimeIntervalSinceNow(0.03));
    };
    let (tx, rx) = mpsc::sync_channel(16);
    let device = capture(grant, 1, tx, |_| {})?;
    let (mut frames, mut samples, mut nonzero, mut peak) = (0usize, 0usize, 0usize, 0u16);
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let Ok(cmd) = rx.recv_timeout(Duration::from_millis(25)) else {
            continue;
        };
        let mut wire = Vec::new();
        cmd.write_to(&mut wire)
            .map_err(|_| "Ошибка записи данных микрофона.")?;
        let Ok(Input::Mic(1, data)) = Input::read_from(wire.as_slice()) else {
            return Err("Ошибка чтения данных микрофона.".into());
        };
        frames += 1;
        samples += data.len() / 2;
        nonzero += data
            .as_chunks::<2>()
            .0
            .iter()
            .filter(|pair| **pair != [0, 0])
            .count();
        peak = peak.max(crate::mac_audio::peak(&data));
    }
    drop(device);
    println!("Desktop microphone: frames={frames} samples={samples} nonzero={nonzero} peak={peak}");
    if samples < 48000 || nonzero == 0 {
        return Err("Проверьте выбранное устройство ввода Mac. Сигнал не получен.".into());
    }
    Ok(())
}
