//! Live captions on Linux; the shared types and the documentation are in the parent module.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Mutex;

use crate::infer::{Client, Route, LANGUAGE as K_LANGUAGE, TRANSLATE as K_TRANSLATE};
use commscraft_captions::{model_dir, model_present};

static ENABLED: AtomicBool = AtomicBool::new(false);
/// The own microphone is transcribed as well (only while a transcript with everyone's consent
/// runs, owner decision of 2026-12-01).
static OWN: AtomicBool = AtomicBool::new(false);
/// Raised whenever captions or the own microphone are switched off: a stream started before
/// gets no caption any more – also after switching on again (issue #318).
static GENERATION: AtomicU64 = AtomicU64::new(0);
/// The language to transcribe in ("de", "en", …), or `None` to detect it.
static LANGUAGE: Mutex<Option<String>> = Mutex::new(None);
/// The language captions are translated into ("en", "de"), or `None` (MCE-04, local).
static TRANSLATE_TO: Mutex<Option<String>> = Mutex::new(None);
/// The model helper of this process, and how often it was started (a feed's stream belongs to
/// one start).
static HELPER: Mutex<Option<Client>> = Mutex::new(None);
static STARTS: AtomicU64 = AtomicU64::new(0);

/// Transcribe the own microphone too (for the transcript).
pub fn set_own(on: bool) {
    if !on {
        GENERATION.fetch_add(1, Ordering::SeqCst);
    }
    OWN.store(on, Ordering::SeqCst);
}

/// Whether the own microphone is transcribed.
pub fn own() -> bool {
    OWN.load(Ordering::Relaxed)
}

fn configure(key: &str, value: Option<&str>) {
    if let Ok(Some(h)) = HELPER.lock().as_deref() {
        h.config(key, value.unwrap_or_default());
    }
}

/// Translate the captions into `to` ("en", "de"), or not (`None`).
pub fn set_translation(to: Option<&str>) {
    if let Ok(mut g) = TRANSLATE_TO.lock() {
        *g = to.map(str::to_string);
    }
    configure(K_TRANSLATE, to);
}

/// Captions on or off for running and later calls.
pub fn set_enabled(on: bool) {
    if !on {
        GENERATION.fetch_add(1, Ordering::SeqCst);
    }
    ENABLED.store(on, Ordering::SeqCst);
}

/// Whether captions are on.
pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

/// The language of the captions (`None`: detected per utterance).
pub fn set_language(l: Option<&str>) {
    if let Ok(mut g) = LANGUAGE.lock() {
        *g = l.map(str::to_string);
    }
    configure(K_LANGUAGE, l);
}

/// Whether the model files are in place (for the interface's "unavailable" state).
pub fn available() -> bool {
    model_dir().is_some_and(|d| model_present(&d))
}

/// The running helper, started (and given the settings) when there is none or it ended.
fn with_helper<T>(f: impl FnOnce(&mut Client, u64) -> T) -> Option<T> {
    let mut g = HELPER.lock().ok()?;
    if !g.as_mut().is_some_and(Client::alive) {
        let c = Client::start().ok()?;
        let language = LANGUAGE.lock().ok().and_then(|l| l.clone());
        let translate = TRANSLATE_TO.lock().ok().and_then(|t| t.clone());
        c.config(K_LANGUAGE, language.as_deref().unwrap_or_default());
        c.config(K_TRANSLATE, translate.as_deref().unwrap_or_default());
        STARTS.fetch_add(1, Ordering::SeqCst);
        *g = Some(c);
    }
    let start = STARTS.load(Ordering::SeqCst);
    g.as_mut().map(|c| f(c, start))
}

/// What a stream was opened for: it gets captions only while that still holds.
#[derive(Clone, Copy)]
struct Live {
    generation: u64,
    mine: bool,
}

impl Live {
    /// Captions (and, for the own microphone, the transcript) are still on and were not
    /// switched off since the stream started.
    fn holds(self) -> bool {
        GENERATION.load(Ordering::SeqCst) == self.generation && enabled() && (!self.mine || own())
    }
}

/// Audio collected before it is sent (design: 100 ms per message).
const BATCH_MS: u64 = 100;

/// A call's feed into the captions.
pub struct Feed {
    /// The helper start and stream number of this feed, while it runs.
    stream: Option<(u64, u8, Live)>,
    /// Fed with the own microphone: runs only while [`own`] is set.
    mine: bool,
    /// Captions of this call (or a notice when they cannot be made).
    out: Sender<Result<String, String>>,
    buf: Vec<i16>,
}

impl Feed {
    /// `out` receives the captions (`Ok`) and, once, why there are none (`Err`).
    pub fn new(out: Sender<Result<String, String>>) -> Self {
        Feed {
            stream: None,
            mine: false,
            out,
            buf: Vec::new(),
        }
    }

    /// The feed of the own microphone (transcript only, never shown as a caption).
    pub fn own(out: Sender<Result<String, String>>) -> Self {
        let mut f = Self::new(out);
        f.mine = true;
        f
    }

    fn close(&mut self) {
        self.buf.clear();
        if let Some((start, stream, _)) = self.stream.take() {
            if let Ok(Some(c)) = HELPER.lock().as_deref() {
                if STARTS.load(Ordering::SeqCst) == start {
                    c.close(stream);
                }
            }
        }
    }

    /// One frame of what the speaker plays (the other side), at `rate` Hz.
    pub fn feed(&mut self, frame: &[i16], rate: u32) {
        let switched_off = !enabled() || (self.mine && !own());
        if switched_off || self.stream.is_some_and(|(_, _, l)| !l.holds()) {
            // Switched off: the stream ends; its queued audio is dropped by the helper.
            self.close();
            if switched_off {
                return;
            }
        }
        self.buf.extend_from_slice(frame);
        if (self.buf.len() as u64) * 1000 < u64::from(rate) * BATCH_MS {
            return;
        }
        let samples = std::mem::take(&mut self.buf);
        let (out, mine, current) = (self.out.clone(), self.mine, self.stream);
        self.stream = with_helper(|c, start| {
            let (s, l) = match current {
                Some((st, s, l)) if st == start => (s, l),
                // A new stream (also after the helper was started again).
                _ => {
                    let l = Live {
                        generation: GENERATION.load(Ordering::SeqCst),
                        mine,
                    };
                    let s = c.open(Route {
                        out,
                        live: Box::new(move || l.holds()),
                    })?;
                    (s, l)
                }
            };
            c.audio(s, rate, samples);
            Some((start, s, l))
        })
        .flatten();
    }
}

impl Drop for Feed {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The switches are process-wide: these tests run one after the other.
    static SERIAL: Mutex<()> = Mutex::new(());

    #[test]
    fn switching_off_ends_a_stream_for_good() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        set_enabled(true);
        let live = Live {
            generation: GENERATION.load(Ordering::SeqCst),
            mine: false,
        };
        assert!(live.holds());
        set_enabled(false);
        assert!(!live.holds());
        // Switched on again: the old stream stays stopped (its queue is not transcribed).
        set_enabled(true);
        assert!(!live.holds());
        set_enabled(false);
    }

    #[test]
    fn the_own_microphone_stops_with_the_transcript() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        set_enabled(true);
        set_own(true);
        let mine = Live {
            generation: GENERATION.load(Ordering::SeqCst),
            mine: true,
        };
        assert!(mine.holds());
        set_own(false);
        assert!(!mine.holds());
        set_own(true);
        assert!(!mine.holds());
        set_own(false);
        set_enabled(false);
    }

    /// Switched off, a feed sends nothing and starts no helper.
    #[test]
    fn a_switched_off_feed_starts_nothing() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        set_enabled(false);
        let (tx, _rx) = std::sync::mpsc::channel();
        let mut f = Feed::new(tx);
        for _ in 0..20 {
            f.feed(&[1000; 320], 16_000);
        }
        assert!(f.stream.is_none() && f.buf.is_empty());
    }
}
