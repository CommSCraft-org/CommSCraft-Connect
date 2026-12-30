//! The Windows and macOS backend: cpal (WASAPI, CoreAudio). The device runs its own stream on
//! its own thread (a cpal stream is not `Send` everywhere); between it and the caller a bounded
//! queue of mono 16-bit samples ([`FRAMES`] frames). The device runs at its own format and
//! rate (changing a device's rate would change it for every other program on macOS), converted
//! here ([`Resampler`]); only 16-bit and float samples are taken. An overrun drops the oldest
//! samples, an underrun plays silence; a device that is gone or a stalled one ends the stream
//! with an error instead of blocking for ever, glitches (xruns, a rerouted default device) do
//! not.

use std::collections::VecDeque;
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{Data, SampleFormat, StreamConfig, SupportedStreamConfig};

use crate::resample::Resampler;
use crate::{dev, frame_samples, name_ok, Config, Error, MAX_DEVICES};

/// The sound devices the system lists (outputs, then inputs), each by its stable ID (cpal's
/// `DeviceId`, `wasapi:{…}` on Windows), which [`open_device`] opens it by, with the name the
/// system shows; two devices of the same name thus stay apart. A device whose ID or name
/// cannot be read is left out, and none when the system cannot list them. Each list is read
/// up to a bound, so a system with very many devices cannot make it long.
pub fn devices() -> Vec<Device> {
    let host = cpal::default_host();
    let seen = |d: cpal::Device, playback: bool| {
        let id = d.id().ok()?.to_string();
        let label = d.description().ok()?.name().to_string();
        Some((id, label, playback))
    };
    let outputs = host.output_devices().into_iter().flatten();
    let inputs = host.input_devices().into_iter().flatten();
    listed(
        outputs
            .take(2 * MAX_DEVICES)
            .filter_map(|d| seen(d, true))
            .chain(inputs.take(2 * MAX_DEVICES).filter_map(|d| seen(d, false))),
    )
}

/// A sound device the system lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// What it is opened by ([`Config::device`]): its stable ID.
    pub name: String,
    /// The name the system shows.
    pub label: String,
    /// A speaker (output).
    pub playback: bool,
    /// A microphone (input).
    pub capture: bool,
}

/// The listed devices of the (ID, shown name, playback) the system gave, in its order: IDs or
/// names [`Config::validate`] would refuse, empty ones and `default` (that is the system's
/// choice) are left out, an ID that is both an output and an input is one device with both,
/// and at most [`MAX_DEVICES`] are kept.
pub(crate) fn listed(found: impl IntoIterator<Item = (String, String, bool)>) -> Vec<Device> {
    let ok = |s: &str| !s.is_empty() && s != "default" && s.trim() == s && name_ok(s);
    let mut out: Vec<Device> = Vec::new();
    for (name, label, playback) in found {
        if !ok(&name) || !ok(&label) {
            continue;
        }
        if let Some(d) = out.iter_mut().find(|d| d.name == name) {
            d.playback |= playback;
            d.capture |= !playback;
        } else if out.len() < MAX_DEVICES {
            out.push(Device {
                name,
                label,
                playback,
                capture: !playback,
            });
        }
    }
    out
}

/// The queue holds this many frames (as ALSA's buffer does on Linux).
const FRAMES: usize = 4;
/// No samples moved for this long: the device stopped.
const STALL: Duration = Duration::from_secs(2);
/// How long the system may take to open a stream.
const OPEN: Duration = Duration::from_secs(5);

struct Queue {
    samples: VecDeque<i16>,
    failed: Option<String>,
}

struct Shared {
    queue: Mutex<Queue>,
    moved: Condvar,
    /// The most samples queued.
    cap: usize,
}

impl Shared {
    fn new(cap: usize) -> Arc<Shared> {
        Arc::new(Shared {
            queue: Mutex::new(Queue {
                samples: VecDeque::with_capacity(cap),
                failed: None,
            }),
            moved: Condvar::new(),
            cap: cap.max(1),
        })
    }

    /// A panicking callback cannot leave the queue inconsistent (plain samples), so a poisoned
    /// lock is taken as it is.
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until `ready` holds, the stream failed or it stalled.
    fn wait(&self, ready: impl Fn(&Queue) -> bool) -> Result<MutexGuard<'_, Queue>, Error> {
        let deadline = Instant::now() + STALL;
        let mut q = self.lock();
        loop {
            if let Some(e) = &q.failed {
                return Err(Error::Device(e.clone()));
            }
            if ready(&q) {
                return Ok(q);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Error::Device("the audio device stopped".into()));
            }
            q = self
                .moved
                .wait_timeout(q, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// A stream error: only one that ends the stream counts (a glitch passes; a stream that
    /// silently stops is caught by [`STALL`]).
    fn error(&self, e: &cpal::Error) {
        use cpal::ErrorKind as K;
        if matches!(
            e.kind(),
            K::DeviceNotAvailable
                | K::HostUnavailable
                | K::PermissionDenied
                | K::StreamInvalidated
                | K::ResourceExhausted
        ) {
            self.lock().failed = Some(e.to_string());
            self.moved.notify_all();
        }
    }
}

/// The device `name` (`default`: the system's) for capture (`input`) or playback, and its own
/// format (16-bit or float samples).
fn open_device(name: &str, input: bool) -> Result<(cpal::Device, SupportedStreamConfig), Error> {
    let host = cpal::default_host();
    let d = if name == "default" {
        if input {
            host.default_input_device()
        } else {
            host.default_output_device()
        }
        .ok_or_else(|| Error::Device("no audio device".into()))?
    } else {
        // A listed device by its stable ID; else by the name the system shows (the terminal
        // client, a name typed in).
        let by_id = name
            .parse::<cpal::DeviceId>()
            .ok()
            .filter(|id| id.host() == host.id())
            .and_then(|id| host.device_by_id(&id))
            .filter(|d| {
                if input {
                    d.supports_input()
                } else {
                    d.supports_output()
                }
            });
        let named = |d: &cpal::Device| d.description().is_ok_and(|x| x.name() == name);
        match by_id {
            Some(d) => Some(d),
            None if input => host.input_devices().map_err(dev)?.find(named),
            None => host.output_devices().map_err(dev)?.find(named),
        }
        .ok_or_else(|| Error::Device(format!("no audio device {name:?}")))?
    };
    let f = if input {
        d.default_input_config().map_err(dev)?
    } else {
        d.default_output_config().map_err(dev)?
    };
    if !matches!(f.sample_format(), SampleFormat::I16 | SampleFormat::F32) {
        return Err(Error::Device(format!(
            "the audio device's samples ({}) are not taken",
            f.sample_format()
        )));
    }
    Ok((d, f))
}

/// The rate conversion between the codec and the device, where they differ.
struct Convert {
    resampler: Option<Resampler>,
    out: Vec<i16>,
}

impl Convert {
    fn new(from: u32, to: u32, codec: u32, capacity: usize) -> Result<Convert, Error> {
        let resampler = if from == to {
            None
        } else {
            let device = if from == codec { to } else { from };
            Some(Resampler::new(from, to).ok_or(Error::Rate {
                wanted: codec,
                got: device,
            })?)
        };
        Ok(Convert {
            resampler,
            out: Vec::with_capacity(capacity),
        })
    }

    fn apply<'a>(&'a mut self, samples: &'a [i16]) -> &'a [i16] {
        match self.resampler.as_mut() {
            Some(r) => {
                self.out.clear();
                r.process(samples, &mut self.out);
                &self.out
            }
            None => samples,
        }
    }
}

/// A stream running on its own thread; dropped, it stops before the drop returns (so the next
/// device opens on a free one).
struct Running {
    stop: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// The stream on its own thread until the returned [`Running`] is dropped.
fn run(
    build: impl FnOnce() -> Result<cpal::Stream, Error> + Send + 'static,
) -> Result<Running, Error> {
    let (opened, result) = mpsc::channel();
    let (stop, stopped) = mpsc::channel::<()>();
    let thread = std::thread::Builder::new()
        .name("audio device".into())
        .spawn(move || {
            match build().and_then(|s| s.play().map(|()| s).map_err(dev)) {
                Ok(stream) => {
                    let _ = opened.send(Ok(()));
                    // Until the owner drops its sender; the stream stops with it.
                    let _ = stopped.recv();
                    drop(stream);
                }
                Err(e) => {
                    let _ = opened.send(Err(e));
                }
            }
        })
        .map_err(dev)?;
    match result.recv_timeout(OPEN) {
        Ok(Ok(())) => Ok(Running {
            stop: Some(stop),
            thread: Some(thread),
        }),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(Error::Device("the audio device did not open".into())),
    }
}
/// Mono 16-bit from the device's interleaved samples.
fn mono_in(data: &Data, channels: usize, out: &mut Vec<i16>) {
    out.clear();
    let ch = channels.max(1);
    match data.sample_format() {
        SampleFormat::I16 => {
            if let Some(s) = data.as_slice::<i16>() {
                out.extend(s.chunks(ch).map(|f| {
                    let sum: i32 = f.iter().map(|&x| i32::from(x)).sum();
                    i16::try_from(sum / ch as i32).unwrap_or(0)
                }));
            }
        }
        SampleFormat::F32 => {
            if let Some(s) = data.as_slice::<f32>() {
                out.extend(s.chunks(ch).map(|f| {
                    let mean = f.iter().sum::<f32>() / ch as f32;
                    (mean * 32767.0).round().clamp(-32768.0, 32767.0) as i16
                }));
            }
        }
        _ => {}
    }
}

/// The device's interleaved samples from mono 16-bit (`take` gives the next or silence).
fn mono_out(data: &mut Data, channels: usize, mut take: impl FnMut() -> i16) {
    let ch = channels.max(1);
    match data.sample_format() {
        SampleFormat::I16 => {
            if let Some(s) = data.as_slice_mut::<i16>() {
                for f in s.chunks_mut(ch) {
                    f.fill(take());
                }
            }
        }
        SampleFormat::F32 => {
            if let Some(s) = data.as_slice_mut::<f32>() {
                for f in s.chunks_mut(ch) {
                    f.fill(f32::from(take()) / 32768.0);
                }
            }
        }
        _ => {}
    }
}

/// Microphone.
pub struct Capture {
    shared: Arc<Shared>,
    frame: usize,
    _stream: Running,
}

impl Capture {
    /// Opens the capture device of `cfg` and starts it (resampled to the asked rate when the
    /// device runs at another).
    pub fn open(cfg: &Config) -> Result<Self, Error> {
        cfg.validate()?;
        // Windows and macOS name a device's microphone and speaker differently: no microphone
        // chosen is the system's, not one named like the speaker.
        let name = if cfg.capture_device.is_empty() {
            "default"
        } else {
            &cfg.capture_device
        };
        let (d, f) = open_device(name, true)?;
        let frame = cfg.frame_samples();
        let shared = Shared::new(frame * FRAMES);
        let device_frame = frame_samples(f.sample_rate(), cfg.frame_ms);
        let mut convert = Convert::new(f.sample_rate(), cfg.rate, cfg.rate, shared.cap)?;
        let (into, failed) = (shared.clone(), shared.clone());
        let channels = usize::from(f.channels());
        let (format, config): (SampleFormat, StreamConfig) = (f.sample_format(), f.config());
        let stream = run(move || {
            let mut mono = Vec::with_capacity(device_frame * FRAMES);
            d.build_input_stream_raw(
                config,
                format,
                move |data: &Data, _: &cpal::InputCallbackInfo| {
                    mono_in(data, channels, &mut mono);
                    let samples = convert.apply(&mono);
                    // Overrun: the oldest go (first, so the queue never grows past its size).
                    let new = samples
                        .get(samples.len().saturating_sub(into.cap)..)
                        .unwrap_or(&[]);
                    let mut q = into.lock();
                    let over = (q.samples.len() + new.len()).saturating_sub(into.cap);
                    let over = over.min(q.samples.len());
                    q.samples.drain(..over);
                    q.samples.extend(new.iter().copied());
                    drop(q);
                    into.moved.notify_all();
                },
                move |e| failed.error(&e),
                Some(OPEN),
            )
            .map_err(dev)
        })?;
        Ok(Capture {
            shared,
            frame,
            _stream: stream,
        })
    }

    /// Samples per frame read.
    pub fn frame_samples(&self) -> usize {
        self.frame
    }

    /// Blocks until one frame is read; `out` is resized to the frame.
    pub fn read_frame(&mut self, out: &mut Vec<i16>) -> Result<(), Error> {
        let frame = self.frame;
        let mut q = self.shared.wait(|q| q.samples.len() >= frame)?;
        out.clear();
        let n = frame.min(q.samples.len());
        out.extend(q.samples.drain(..n));
        Ok(())
    }
}

/// Speaker.
pub struct Playback {
    shared: Arc<Shared>,
    frame: usize,
    convert: Convert,
    /// How long the device takes to play what it holds (after the queue is empty).
    latency: Duration,
    _stream: Running,
}

impl Playback {
    /// Opens the playback device of `cfg` (resampled from the asked rate when the device runs at
    /// another).
    pub fn open(cfg: &Config) -> Result<Self, Error> {
        cfg.validate()?;
        let (d, f) = open_device(&cfg.device, false)?;
        // The queue holds device samples: four frames at the device's rate.
        let device_frame = frame_samples(f.sample_rate(), cfg.frame_ms);
        let shared = Shared::new(device_frame * FRAMES);
        let convert = Convert::new(cfg.rate, f.sample_rate(), cfg.rate, shared.cap)?;
        let (from, failed) = (shared.clone(), shared.clone());
        let channels = usize::from(f.channels());
        let (format, config): (SampleFormat, StreamConfig) = (f.sample_format(), f.config());
        let stream = run(move || {
            d.build_output_stream_raw(
                config,
                format,
                move |data: &mut Data, _: &cpal::OutputCallbackInfo| {
                    let mut q = from.lock();
                    // Underrun: silence.
                    mono_out(data, channels, || q.samples.pop_front().unwrap_or(0));
                    drop(q);
                    from.moved.notify_all();
                },
                move |e| failed.error(&e),
                Some(OPEN),
            )
            .map_err(dev)
        })?;
        Ok(Playback {
            shared,
            frame: cfg.frame_samples(),
            convert,
            latency: Duration::from_millis(u64::from(cfg.frame_ms) * FRAMES as u64),
            _stream: stream,
        })
    }

    /// Samples per frame written.
    pub fn frame_samples(&self) -> usize {
        self.frame
    }

    /// Blocks until `samples` are queued.
    pub fn write(&mut self, samples: &[i16]) -> Result<(), Error> {
        let samples = self.convert.apply(samples);
        let (shared, cap) = (&self.shared, self.shared.cap);
        // In pieces of at most the queue's size, each once there is room for it.
        for piece in samples.chunks(cap) {
            let mut q = shared.wait(|q| q.samples.len() + piece.len() <= cap)?;
            q.samples.extend(piece.iter().copied());
        }
        Ok(())
    }

    /// Plays out what is queued: the queue, then what the device holds (as ALSA's drain waits
    /// for the device on Linux).
    pub fn drain(&mut self) -> Result<(), Error> {
        drop(self.shared.wait(|q| q.samples.is_empty())?);
        std::thread::sleep(self.latency);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listed_devices_are_checked_merged_and_bounded() {
        let found = [
            ("wasapi:{1}", "Speakers (USB Audio)", true),
            ("wasapi:{2}", "Microphone (USB Audio)", false),
            ("wasapi:{3}", "Headset (Bluetooth)", true),
            ("wasapi:{3}", "Headset (Bluetooth)", false),
            ("wasapi:{1}", "Speakers (USB Audio)", true),
            // Two devices of the same name stay apart.
            ("wasapi:{4}", "Speakers (USB Audio)", true),
            ("default", "Default", true),
            ("wasapi:{5}", "", false),
            ("", "Nameless", false),
            ("wasapi:{6}", " padded", true),
            ("wasapi:{7}", "Mic\u{202E}evil", false),
            ("wasapi:{8}\n", "Line", true),
        ];
        let got = listed(
            found
                .iter()
                .map(|(n, l, p)| (n.to_string(), l.to_string(), *p)),
        );
        let want = |name: &str, label: &str, playback, capture| Device {
            name: name.into(),
            label: label.into(),
            playback,
            capture,
        };
        assert_eq!(
            got,
            [
                want("wasapi:{1}", "Speakers (USB Audio)", true, false),
                want("wasapi:{2}", "Microphone (USB Audio)", false, true),
                want("wasapi:{3}", "Headset (Bluetooth)", true, true),
                want("wasapi:{4}", "Speakers (USB Audio)", true, false),
            ]
        );
        let many = (0..200).map(|i| (format!("wasapi:{i}"), format!("dev{i}"), i % 2 == 0));
        assert_eq!(listed(many).len(), MAX_DEVICES);
    }

    /// The system's own list (on the CI runner often empty): every device has a name the
    /// adapter takes and is an output or an input.
    #[test]
    fn the_system_devices_are_listed_by_names_the_adapter_takes() {
        let list = devices();
        assert!(list.len() <= MAX_DEVICES);
        for d in &list {
            let cfg = Config {
                device: d.name.clone(),
                ..Config::default()
            };
            assert_eq!(cfg.validate(), Ok(()), "{d:?}");
            assert!(d.playback || d.capture, "{d:?}");
        }
    }
}
