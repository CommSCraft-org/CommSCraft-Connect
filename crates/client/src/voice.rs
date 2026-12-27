//! Local processing of the microphone in calls and meetings (MCE-01, beyond Windows parity):
//! acoustic echo cancellation, noise suppression and automatic gain control, before encoding.
//! `sonora` does the work – a pure Rust port of WebRTC's audio processing module (BSD-3-Clause):
//! no C library, no downloads, nothing leaves the device.
//!
//! The processing runs at the codec's own rate (G.722: 16 kHz, G.711: 8 kHz) in blocks of 10 ms;
//! what the speaker plays is the echo reference (the far end). A failure of the processing never
//! cuts the microphone off: the call goes on with the unprocessed audio (design).

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

use sonora::config::{
    EchoCanceller, GainController2, NoiseSuppression, NoiseSuppressionLevel as Ns,
};
use sonora::{AudioProcessing, Config, StreamConfig};

/// How strongly noise is suppressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NoiseLevel {
    /// None.
    #[default]
    Off,
    /// Low.
    Low,
    /// Moderate.
    Moderate,
    /// High.
    High,
}

/// What is applied to the microphone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoiceSettings {
    /// Echo cancellation.
    pub echo_cancellation: bool,
    /// Noise suppression.
    pub noise: NoiseLevel,
    /// Digital gain control.
    pub gain_control: bool,
}

impl Default for VoiceSettings {
    /// Minimally invasive (#251): the echo is cancelled (others would hear themselves), noise
    /// suppression and gain control only when chosen.
    fn default() -> Self {
        VoiceSettings {
            echo_cancellation: true,
            noise: NoiseLevel::Off,
            gain_control: false,
        }
    }
}

impl VoiceSettings {
    /// Whether anything is applied.
    pub fn any(&self) -> bool {
        self.echo_cancellation || self.noise != NoiseLevel::Off || self.gain_control
    }
}

/// The settings for the calls of this process: the interfaces set them, every call's media
/// thread follows them (also during the call).
static SETTINGS: Mutex<Option<VoiceSettings>> = Mutex::new(None);
static GENERATION: AtomicU32 = AtomicU32::new(0);

/// Sets the processing for running and later calls.
pub fn set_settings(s: VoiceSettings) {
    if let Ok(mut g) = SETTINGS.lock() {
        *g = Some(s);
    }
    GENERATION.fetch_add(1, Ordering::Relaxed);
}

/// The settings in force.
pub fn settings() -> VoiceSettings {
    SETTINGS.lock().ok().and_then(|g| *g).unwrap_or_default()
}

fn generation() -> u32 {
    GENERATION.load(Ordering::Relaxed)
}

/// The processing of one call.
pub struct Voice {
    rate: u32,
    apm: Option<AudioProcessing>,
    settings: VoiceSettings,
    generation: u32,
    /// The processing failed once: from then on the audio passes unprocessed.
    failed: bool,
    /// Follows the settings of the process (`new`); fixed settings otherwise (`with`).
    follows: bool,
}

fn config(s: &VoiceSettings) -> Config {
    Config {
        echo_canceller: s.echo_cancellation.then(EchoCanceller::default),
        noise_suppression: match s.noise {
            NoiseLevel::Off => None,
            NoiseLevel::Low => Some(Ns::Low),
            NoiseLevel::Moderate => Some(Ns::Moderate),
            NoiseLevel::High => Some(Ns::High),
        }
        .map(|level| NoiseSuppression {
            level,
            ..NoiseSuppression::default()
        }),
        // The digital gain only: we do not move the microphone's hardware volume.
        gain_controller2: s.gain_control.then(|| GainController2 {
            input_volume_controller: false,
            adaptive_digital: Some(Default::default()),
            ..GainController2::default()
        }),
        ..Config::default()
    }
}

impl Voice {
    /// The processing for a call at `rate` Hz (8000 or 16000) with the settings in force.
    pub fn new(rate: u32) -> Self {
        let mut v = Self::with(rate, settings());
        v.follows = true;
        v
    }

    /// The processing for a call at `rate` Hz with these settings.
    pub fn with(rate: u32, settings: VoiceSettings) -> Self {
        let mut v = Voice {
            rate,
            apm: None,
            settings,
            generation: generation(),
            failed: false,
            follows: false,
        };
        v.build();
        v
    }

    fn build(&mut self) {
        self.apm =
            (self.settings.any() && matches!(self.rate, 8000 | 16000 | 32000 | 48000)).then(|| {
                let sc = StreamConfig::new(self.rate, 1);
                AudioProcessing::builder()
                    .config(config(&self.settings))
                    .capture_config(sc)
                    .render_config(sc)
                    .build()
            });
    }

    /// Picks up settings changed since (cheap when nothing changed).
    fn follow(&mut self) {
        let g = generation();
        if self.follows && g != self.generation {
            self.generation = g;
            let s = settings();
            if s != self.settings {
                self.settings = s;
                match self.apm.as_mut() {
                    Some(apm) if s.any() => apm.apply_config(config(&s)),
                    _ => self.build(),
                }
            }
        }
    }

    /// Whether the processing runs.
    pub fn active(&self) -> bool {
        self.apm.is_some() && !self.failed
    }

    fn block(&self) -> usize {
        (self.rate / 100) as usize
    }

    /// What the speaker plays (the echo reference), in place unchanged.
    pub fn render(&mut self, frame: &[i16]) {
        self.follow();
        if !self.active() || !self.settings.echo_cancellation {
            return;
        }
        let n = self.block();
        let mut scratch = vec![0i16; n];
        let ok = self.run(|apm| {
            frame
                .chunks_exact(n)
                .all(|b| apm.process_render_i16(b, &mut scratch).is_ok())
        });
        if !ok {
            self.failed = true;
        }
    }

    /// The microphone's frame, processed in place (unchanged when off or failed).
    pub fn capture(&mut self, frame: &mut [i16]) {
        self.follow();
        if !self.active() {
            return;
        }
        let n = self.block();
        if !frame.len().is_multiple_of(n) {
            return;
        }
        let mut out = frame.to_vec();
        let ok = self.run(|apm| {
            frame
                .chunks_exact(n)
                .zip(out.chunks_exact_mut(n))
                .all(|(src, dst)| apm.process_capture_i16(src, dst).is_ok())
        });
        if ok {
            frame.copy_from_slice(&out);
        } else {
            self.failed = true;
        }
    }

    /// Runs the processing; a panic in it counts as a failure (the audio then passes unprocessed).
    fn run(&mut self, f: impl FnOnce(&mut AudioProcessing) -> bool) -> bool {
        let Some(apm) = self.apm.as_mut() else {
            return false;
        };
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(apm))).unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A deterministic noise source (xorshift), amplitude ±a.
    fn noise(seed: &mut u32, a: i32) -> i16 {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 17;
        *seed ^= *seed << 5;
        ((*seed % (2 * a as u32 + 1)) as i32 - a) as i16
    }

    fn energy(s: &[i16]) -> f64 {
        s.iter().map(|&x| f64::from(x) * f64::from(x)).sum::<f64>() / s.len().max(1) as f64
    }

    /// Off passes the audio through unchanged.
    #[test]
    fn off_passes_through() {
        let off = VoiceSettings {
            echo_cancellation: false,
            noise: NoiseLevel::Off,
            gain_control: false,
        };
        let mut v = Voice::with(16000, off);
        assert!(!v.active());
        let mut seed = 7;
        let orig: Vec<i16> = (0..320).map(|_| noise(&mut seed, 3000)).collect();
        let mut f = orig.clone();
        v.render(&orig);
        v.capture(&mut f);
        assert_eq!(f, orig);
    }

    /// The microphone hears the speaker (the far end, delayed and quieter): after the echo
    /// canceller has adapted, the echo in the processed microphone is far lower than before.
    #[test]
    fn echo_is_cancelled() {
        let on = VoiceSettings {
            echo_cancellation: true,
            noise: NoiseLevel::Off,
            gain_control: false,
        };
        let mut v = Voice::with(16000, on);
        assert!(v.active());
        let mut seed = 11;
        let far: Vec<i16> = (0..16000 * 8).map(|_| noise(&mut seed, 6000)).collect();
        // Echo path: 40 ms delay (640 samples), half the level.
        let delay = 640;
        let (mut before, mut after) = (0.0, 0.0);
        for (i, chunk) in far.as_chunks::<320>().0.iter().enumerate() {
            v.render(chunk);
            let start = i * 320;
            let mut mic: Vec<i16> = (start..start + 320)
                .map(|k| if k >= delay { far[k - delay] / 2 } else { 0 })
                .collect();
            let raw = energy(&mic);
            v.capture(&mut mic);
            // The last two seconds, after adaptation.
            if i >= 300 {
                before += raw;
                after += energy(&mic);
            }
        }
        assert!(!v.failed);
        assert!(after < before / 10.0, "echo {before} → {after}");
    }

    /// Stationary noise in the microphone is suppressed.
    #[test]
    fn noise_is_suppressed() {
        let ns = VoiceSettings {
            echo_cancellation: false,
            noise: NoiseLevel::High,
            gain_control: false,
        };
        let mut v = Voice::with(8000, ns);
        let mut seed = 5;
        let (mut before, mut after) = (0.0, 0.0);
        for i in 0..400 {
            let mut f: Vec<i16> = (0..160).map(|_| noise(&mut seed, 800)).collect();
            let raw = energy(&f);
            v.capture(&mut f);
            if i >= 200 {
                before += raw;
                after += energy(&f);
            }
        }
        // High: about 18 dB ([`NoiseSuppressionLevel`]); at least 12 dB here.
        assert!(after < before / 16.0, "noise {before} → {after}");
    }

    /// Settings changed during a call are followed; a frame of the wrong length passes unchanged.
    #[test]
    fn settings_are_followed() {
        set_settings(VoiceSettings {
            echo_cancellation: false,
            noise: NoiseLevel::Off,
            gain_control: false,
        });
        let mut v = Voice::new(16000);
        assert!(!v.active());
        set_settings(VoiceSettings {
            echo_cancellation: false,
            noise: NoiseLevel::Moderate,
            gain_control: false,
        });
        let mut odd = vec![100i16; 77];
        v.capture(&mut odd);
        assert!(v.active());
        assert_eq!(odd, vec![100i16; 77]);
        set_settings(VoiceSettings::default());
        assert_eq!(settings(), VoiceSettings::default());
    }
}
