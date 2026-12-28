//! Core Audio owns the device clock. Callbacks never wait for Podman or disk.
//! 10 ms PCM packets, signed 16-bit little endian. No system volume changes.
use objc2_audio_toolbox::*;
use objc2_core_audio_types::{
    AudioStreamBasicDescription, AudioStreamPacketDescription, AudioTimeStamp, kAudioFormatFlagIsPacked,
    kAudioFormatFlagIsSignedInteger, kAudioFormatLinearPCM,
};
use std::ffi::c_void;
use std::ptr::{self, NonNull};
use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
    mpsc::{Receiver, SyncSender, sync_channel},
};
use std::time::{Duration, Instant};

pub const MONO: usize = 480 * 2;
pub const STEREO: usize = MONO * 2;
const BUFFERS: u32 = 3;
const BACKLOG: usize = 8;
pub type Frame = (usize, [u8; MONO]);

enum Direction {
    Play(Mutex<Receiver<[u8; STEREO]>>),
    Record(SyncSender<Frame>),
}

struct Callback {
    direction: Direction,
    failed: AtomicBool,
    played: AtomicBool,
}

impl Callback {
    fn fill(&self, bytes: &mut [u8]) {
        self.played.store(true, Ordering::Relaxed);
        if let Direction::Play(receiver) = &self.direction
            && let Ok(receiver) = receiver.try_lock()
            && let Ok(frame) = receiver.try_recv()
            && frame.len() == bytes.len()
        {
            bytes.copy_from_slice(&frame);
            return;
        }
        bytes.fill(0);
    }

    fn capture(&self, bytes: &[u8]) {
        if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
            return;
        }
        if let Direction::Record(sender) = &self.direction {
            for chunk in bytes.chunks(MONO) {
                let mut frame = [0; MONO];
                frame[..chunk.len()].copy_from_slice(chunk);
                let _ = sender.try_send((chunk.len(), frame));
            }
        }
    }
}

unsafe extern "C-unwind" fn playback(user: *mut c_void, queue: AudioQueueRef, buf: AudioQueueBufferRef) {
    // SAFETY: the callback state outlives synchronous disposal. Core Audio gives
    // us exclusive access to this buffer until we enqueue it again.
    unsafe {
        let state = &*user.cast::<Callback>();
        let data = &mut *buf;
        if data.mAudioDataBytesCapacity < STEREO as u32 {
            state.failed.store(true, Ordering::Release);
            return;
        }
        state.fill(std::slice::from_raw_parts_mut(
            data.mAudioData.as_ptr().cast(),
            STEREO,
        ));
        data.mAudioDataByteSize = STEREO as u32;
        if AudioQueueEnqueueBuffer(queue, buf, 0, ptr::null()) != 0 {
            state.failed.store(true, Ordering::Release);
        }
    }
}

unsafe extern "C-unwind" fn record(
    user: *mut c_void,
    queue: AudioQueueRef,
    buf: AudioQueueBufferRef,
    _: NonNull<AudioTimeStamp>,
    _: u32,
    _: *const AudioStreamPacketDescription,
) {
    // SAFETY: the recording queue owns the bytes and keeps them readable until re-enqueue.
    unsafe {
        let state = &*user.cast::<Callback>();
        let data = &*buf;
        let len = data.mAudioDataByteSize.min(data.mAudioDataBytesCapacity) as usize;
        state.capture(std::slice::from_raw_parts(data.mAudioData.as_ptr().cast(), len));
        if AudioQueueEnqueueBuffer(queue, buf, 0, ptr::null()) != 0 {
            state.failed.store(true, Ordering::Release);
        }
    }
}

pub struct Device {
    queue: AudioQueueRef,
    state: Box<Callback>,
    last_playback: Option<Instant>,
}

impl Device {
    pub fn speakers() -> Result<(Self, SyncSender<[u8; STEREO]>), ()> {
        let (tx, rx) = sync_channel(BACKLOG);
        Ok((Self::start(Direction::Play(Mutex::new(rx))).map_err(|_| ())?, tx))
    }

    pub fn microphone(_permission: super::MicGrant) -> Result<(Self, Receiver<Frame>), i32> {
        let (tx, rx) = sync_channel(BACKLOG);
        Ok((Self::start(Direction::Record(tx))?, rx))
    }

    fn start(direction: Direction) -> Result<Self, i32> {
        let input = matches!(direction, Direction::Record(_));
        let channels = if input { 1 } else { 2 };
        let mut format = AudioStreamBasicDescription {
            mSampleRate: 48000.0,
            mFormatID: kAudioFormatLinearPCM,
            mFormatFlags: kAudioFormatFlagIsSignedInteger | kAudioFormatFlagIsPacked,
            mBytesPerPacket: channels * 2,
            mFramesPerPacket: 1,
            mBytesPerFrame: channels * 2,
            mChannelsPerFrame: channels,
            mBitsPerChannel: 16,
            mReserved: 0,
        };
        let mut state = Box::new(Callback {
            direction,
            failed: AtomicBool::new(false),
            played: AtomicBool::new(false),
        });
        let user = ptr::from_mut(&mut *state).cast::<c_void>();
        let mut queue = ptr::null_mut();
        // SAFETY: the format is fixed-size PCM. None selects Core Audio's internal
        // callback thread. Moving the box leaves its callback pointer stable.
        unsafe {
            let desc = NonNull::from(&mut format);
            let out = NonNull::from(&mut queue);
            let status = if input {
                AudioQueueNewInput(desc, Some(record), user, None, None, 0, out)
            } else {
                AudioQueueNewOutput(desc, Some(playback), user, None, None, 0, out)
            };
            if status != 0 || queue.is_null() {
                return Err(status);
            }
            let mut device = Self {
                queue,
                state,
                last_playback: (!input).then(Instant::now),
            };
            for _ in 0..BUFFERS {
                let mut buf = ptr::null_mut();
                let status = AudioQueueAllocateBuffer(queue, MONO as u32 * channels, NonNull::from(&mut buf));
                if status != 0 || buf.is_null() {
                    return Err(status);
                }
                if input {
                    let status = AudioQueueEnqueueBuffer(queue, buf, 0, ptr::null());
                    if status != 0 {
                        return Err(status);
                    }
                } else {
                    playback(user, queue, buf);
                }
            }
            if device.failed() {
                return Err(-1);
            }
            let status = AudioQueueStart(queue, ptr::null());
            if status != 0 {
                return Err(status);
            }
            Ok(device)
        }
    }

    pub fn failed(&mut self) -> bool {
        // Some route changes stop output callbacks without an enqueue error.
        // Even when the guest is silent, a healthy output queue consumes silence.
        if let Some(last) = &mut self.last_playback {
            if self.state.played.swap(false, Ordering::Relaxed) {
                *last = Instant::now();
            } else if last.elapsed() > Duration::from_secs(3) {
                return true;
            }
        }
        self.state.failed.load(Ordering::Acquire)
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        // SAFETY: only the owner disposes the queue, never from a callback.
        // Synchronous disposal drains callbacks before the state is released.
        unsafe { AudioQueueDispose(self.queue, true) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn playback_silence_on_underrun_and_capture_bounds() {
        let (tx, rx) = sync_channel(1);
        let sink = Callback {
            direction: Direction::Play(Mutex::new(rx)),
            failed: AtomicBool::new(false),
            played: AtomicBool::new(false),
        };
        let mut out = [42; STEREO];
        sink.fill(&mut out);
        assert_eq!(out, [0; STEREO]);
        tx.send([7; STEREO]).unwrap();
        sink.fill(&mut out);
        assert_eq!(out, [7; STEREO]);
        let (tx, rx) = sync_channel(1);
        let mic = Callback {
            direction: Direction::Record(tx),
            failed: AtomicBool::new(false),
            played: AtomicBool::new(false),
        };
        mic.capture(&[1; MONO + 1]);
        mic.capture(&[2; 5]);
        assert!(rx.try_recv().is_err());
        mic.capture(&[3; MONO]);
        mic.capture(&[4; MONO]);
        assert_eq!(rx.try_recv().unwrap(), (MONO, [3; MONO]));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn large_hardware_buffers_are_split_without_losing_samples() {
        let (tx, rx) = sync_channel(2);
        let source = Callback {
            direction: Direction::Record(tx),
            failed: AtomicBool::new(false),
            played: AtomicBool::new(false),
        };
        let mut frame = [17; 1024];
        frame[MONO..].fill(42);
        source.capture(&frame);
        let (n, start) = rx.try_recv().unwrap();
        assert_eq!(n, MONO);
        assert_eq!(&start[..n], &frame[..MONO]);
        let (n, end) = rx.try_recv().unwrap();
        assert_eq!(n, 64);
        assert_eq!(&end[..n], &frame[MONO..]);
    }

    #[test]
    #[ignore = "requires a Mac audio output device"]
    fn play_silence_on_default_device() {
        let (mut dev, tx) = Device::speakers().expect("Core Audio output");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
        let mut frames = 0;
        while frames < 20 && std::time::Instant::now() < deadline {
            if tx.try_send([0; STEREO]).is_ok() {
                frames += 1;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(frames, 20);
        assert!(!dev.failed());
    }
}
