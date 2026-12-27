//! The call audio cut into utterances for the transcriber: speech is collected until a pause
//! of [`PAUSE_MS`]; after [`SOFT_MAX_MS`] of it a short breath ([`BREATH_MS`]) is enough, and
//! at [`HARD_MAX_MS`] it is cut anyway – so captions follow continuous talk within a few
//! seconds (I-21) instead of waiting for the end of a long sentence. Silence alone gives
//! nothing. Speech is told by its level against a slowly following noise floor (design –
//! Whisper itself decides about speech once more).

/// The pause that ends an utterance (design).
pub const PAUSE_MS: usize = 500;
/// From this length on, a short breath ends the utterance (design).
pub const SOFT_MAX_MS: usize = 5000;
/// The breath that ends a long utterance (design).
pub const BREATH_MS: usize = 200;
/// The longest utterance: cut here even while speech goes on (design; below the
/// transcriber's [`crate::MAX_SEGMENT_S`]).
pub const HARD_MAX_MS: usize = 8000;
/// Speech shorter than this is dropped (a click, a cough; design).
const MIN_SPEECH_MS: usize = 300;
/// How much louder than the noise floor speech is (factor on the RMS; design).
const SPEECH_FACTOR: f32 = 3.0;
/// The quietest level counted as speech (RMS of -1 … 1 samples; design).
const MIN_LEVEL: f32 = 0.004;

/// Cuts the call audio into utterances (see the module header).
pub struct Segmenter {
    rate: usize,
    buf: Vec<f32>,
    speech_ms: usize,
    pause_ms: usize,
    floor: f32,
}

impl Segmenter {
    /// For audio at 16 kHz (the transcriber's rate).
    pub fn new() -> Self {
        Segmenter {
            rate: 16_000,
            buf: Vec::new(),
            speech_ms: 0,
            pause_ms: 0,
            floor: MIN_LEVEL,
        }
    }

    /// Adds a frame of 16-bit samples at `rate` (8000 or 16000 Hz; 8 kHz is doubled linearly).
    /// Returns a finished utterance (16 kHz, -1 … 1) when one ended.
    pub fn push(&mut self, frame: &[i16], rate: u32) -> Option<Vec<f32>> {
        let f: Vec<f32> = frame.iter().map(|&s| f32::from(s) / 32768.0).collect();
        let f = match rate {
            16_000 => f,
            8_000 => {
                let mut up = Vec::with_capacity(f.len() * 2);
                for (i, &s) in f.iter().enumerate() {
                    let next = f.get(i + 1).copied().unwrap_or(s);
                    up.push(s);
                    up.push((s + next) / 2.0);
                }
                up
            }
            _ => return None,
        };
        if f.is_empty() {
            return None;
        }
        let ms = f.len() * 1000 / self.rate;
        let rms = (f.iter().map(|s| s * s).sum::<f32>() / f.len() as f32).sqrt();
        let speech = rms > MIN_LEVEL && rms > self.floor * SPEECH_FACTOR;
        if !speech {
            // The noise floor follows quiet frames slowly.
            self.floor = (0.95 * self.floor + 0.05 * rms).max(MIN_LEVEL / SPEECH_FACTOR);
        }
        if speech {
            self.speech_ms += ms;
            self.pause_ms = 0;
            self.buf.extend_from_slice(&f);
        } else if !self.buf.is_empty() {
            self.pause_ms += ms;
            self.buf.extend_from_slice(&f);
        }
        let len_ms = self.buf.len() * 1000 / self.rate;
        let ended = self.pause_ms >= PAUSE_MS
            || (len_ms >= SOFT_MAX_MS && self.pause_ms >= BREATH_MS)
            || len_ms >= HARD_MAX_MS;
        if ended && !self.buf.is_empty() {
            let enough = self.speech_ms >= MIN_SPEECH_MS;
            let out = std::mem::take(&mut self.buf);
            self.speech_ms = 0;
            self.pause_ms = 0;
            return enough.then_some(out);
        }
        None
    }
}

impl Default for Segmenter {
    fn default() -> Self {
        Self::new()
    }
}
