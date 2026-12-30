//! Audio device adapter (L2): microphone and speaker. Linux through the ALSA API, Windows
//! (WASAPI) and macOS (CoreAudio) through cpal; the same blocking frame interface on all three.
//!
//! Linux, ALSA/PipeWire: on PipeWire systems the ALSA device
//! `default` is routed to PipeWire by its ALSA plugin (pipewire-alsa), so one backend covers both;
//! sample-rate conversion is left to ALSA `plug`/PipeWire. Windows and macOS: the device runs
//! at its own format and rate (shared-mode audio); the samples are mixed down to mono, converted
//! to 16 bit and to the codec's rate here ([`resample`]). System libraries only behind adapter
//! crates – this is the only crate that links the audio system (through the safe APIs of the
//! `alsa` and `cpal` crates; `unsafe_code` stays forbidden here as everywhere).
//!
//! Security by design and robustness: the device name is checked; only mono 16-bit PCM at the
//! codec rates (8000, 16000, 44100, 48000 Hz) with frames of 10 … 60 ms; the negotiated rate must equal the
//! requested one (no silent mismatch; Windows and macOS convert instead); buffers are bounded
//! (4 frames); under-/overruns are recovered instead of failing the call. The adapter only
//! moves samples; it never interprets data from the network.

#![warn(missing_docs)]

/// Why a device could not be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The configuration is refused before a device is opened (what is wrong).
    BadConfig(&'static str),
    /// The device could not be opened or configured (the audio system's error text).
    Device(String),
    /// The device runs at another rate than requested.
    Rate {
        /// The rate asked for.
        wanted: u32,
        /// The rate the device runs at.
        got: u32,
    },
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::BadConfig(w) => write!(f, "audio configuration: {w}"),
            Error::Device(e) => write!(f, "audio device: {e}"),
            Error::Rate { wanted, got } => {
                write!(f, "audio device runs at {got} Hz, not {wanted} Hz")
            }
        }
    }
}

/// Device and frame layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Device name (Linux: the ALSA name; Windows and macOS: the device's name as the system
    /// shows it); `default` follows the system (PipeWire on current Linux desktops).
    pub device: String,
    /// The microphone's device when it is another one (empty: `device`).
    pub capture_device: String,
    /// 8000 (G.711), 16000 (G.722), 44100 (the alert sounds' master rate) or 48000 (Opus, RFC 7587 §4.1).
    pub rate: u32,
    /// Frame duration in milliseconds (RTP packet time, [MS-RTP] §2.2.1: 20 ms usual).
    pub frame_ms: u32,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            device: "default".into(),
            capture_device: String::new(),
            rate: 16000,
            frame_ms: 20,
        }
    }
}

impl Config {
    /// Checks the device names, the rate (8000, 16000, 44100 or 48000 Hz) and the frame length
    /// (10, 20, 30, 40 or 60 ms).
    pub fn validate(&self) -> Result<(), Error> {
        let name_ok =
            !self.device.is_empty() && name_ok(&self.device) && name_ok(&self.capture_device);
        if !name_ok {
            return Err(Error::BadConfig("device name"));
        }
        if !matches!(self.rate, 8000 | 16000 | 44100 | 48000) {
            return Err(Error::BadConfig("rate must be 8000, 16000, 44100 or 48000"));
        }
        if !matches!(self.frame_ms, 10 | 20 | 30 | 40 | 60) {
            return Err(Error::BadConfig("frame must be 10, 20, 30, 40 or 60 ms"));
        }
        Ok(())
    }

    /// Samples per frame (mono).
    pub fn frame_samples(&self) -> usize {
        frame_samples(self.rate, self.frame_ms)
    }

    /// The microphone's device.
    pub fn capture_name(&self) -> &str {
        if self.capture_device.is_empty() {
            &self.device
        } else {
            &self.capture_device
        }
    }
}

/// Whether `d` may name a device. ALSA names are plain (`hw:1,0`, `plughw:CARD=USB`); Windows
/// and macOS name devices as shown to the user ("Microphone (USB Audio)").
pub(crate) fn name_ok(d: &str) -> bool {
    d.len() <= 128
        && d.chars().all(|c| {
            if cfg!(target_os = "linux") {
                c.is_ascii_alphanumeric() || ":,._-=".contains(c)
            } else {
                // No control, format or bidi characters (they would reorder or hide what the
                // name shows), no whitespace but the space.
                !c.is_control()
                    && (c == ' ' || !c.is_whitespace())
                    && !matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
                        | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
            }
        })
}

/// Most sound devices listed (design; Linux: in the desktop client).
pub const MAX_DEVICES: usize = 64;

/// Samples in a frame of `ms` milliseconds at `rate` Hz (mono).
fn frame_samples(rate: u32, ms: u32) -> usize {
    usize::try_from(rate / 1000 * ms).unwrap_or(0)
}

fn dev(e: impl std::fmt::Display) -> Error {
    Error::Device(e.to_string())
}

#[cfg(any(not(target_os = "linux"), test))]
mod resample;

#[cfg(target_os = "linux")]
mod alsa_io;
#[cfg(target_os = "linux")]
pub use alsa_io::{Capture, Playback};
#[cfg(not(target_os = "linux"))]
mod cpal_io;
#[cfg(not(target_os = "linux"))]
pub use cpal_io::{devices, Capture, Device, Playback};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_is_checked() {
        let ok = Config::default();
        assert_eq!(ok.validate(), Ok(()));
        assert_eq!(ok.frame_samples(), 320);
        let g711 = Config {
            rate: 8000,
            ..Config::default()
        };
        assert_eq!(g711.frame_samples(), 160);
        // Opus calls run the devices at 48 kHz (a call's rate follows its codec).
        let opus = Config {
            rate: 48000,
            ..Config::default()
        };
        assert_eq!(opus.validate(), Ok(()));
        assert_eq!(opus.frame_samples(), 960);
        for bad in [
            Config {
                device: if cfg!(target_os = "linux") {
                    "hw:0;rm -rf".into()
                } else {
                    "Mic\u{202E}(USB)".into()
                },
                ..Config::default()
            },
            Config {
                device: String::new(),
                ..Config::default()
            },
            Config {
                capture_device: "x".repeat(129),
                ..Config::default()
            },
            Config {
                rate: 22050,
                ..Config::default()
            },
            Config {
                frame_ms: 7,
                ..Config::default()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
            assert!(matches!(
                Capture::open(&bad).err(),
                Some(Error::BadConfig(_))
            ));
        }
    }
}
