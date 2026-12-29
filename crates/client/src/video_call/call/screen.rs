//! A shared screen's pictures to the encoder, on Linux and Windows: the rate, the size the
//! viewer asks for and the encoder; where the pictures come from is a [`ScreenSource`].

use super::*;

/// The size we send a screen at: the source's aspect inside what the viewer allows (at most
/// 1920×1080, design), even sides of at least 16.
fn screen_size(src: (u32, u32), allowed: (u32, u32)) -> (u32, u32) {
    let (mw, mh) = (allowed.0.clamp(16, 1920), allowed.1.clamp(16, 1080));
    let (sw, sh) = (src.0.max(1), src.1.max(1));
    let (w, h) = if u64::from(sw) * u64::from(mh) > u64::from(sh) * u64::from(mw) {
        (mw, (u64::from(mw) * u64::from(sh) / u64::from(sw)) as u32)
    } else {
        ((u64::from(mh) * u64::from(sw) / u64::from(sh)) as u32, mh)
    };
    ((w.max(16) / 2) * 2, (h.max(16) / 2) * 2)
}

/// Where a shared screen's pictures come from: the screen cast portal (Linux), the desktop
/// through GDI (Windows).
pub(super) trait ScreenSource {
    /// The next picture as I420 of the size `size` picks for the source's size. `due_at`: from
    /// when on (`now_ms`) a picture is wanted, judged when it comes (one before is dropped);
    /// `repeat`: the last one is wanted again when nothing new comes (a key frame asked for, or
    /// a still screen). `None`: nothing to send now; an error ends the share.
    fn next(
        &mut self,
        due_at: u64,
        repeat: bool,
        size: &dyn Fn(u32, u32) -> (u32, u32),
    ) -> Result<Option<vf::Picture>, String>;
}

/// The desktop through GDI (Windows, SR-112), at most 15 pictures a second; it delivers one
/// whether the screen changed or not, and one not wanted now is let go unscaled. A capture that
/// fails (a locked screen, the secure desktop of an elevation prompt, monitors changing) does
/// not end the share: the last picture stays, and the desktop is opened again a second later.
#[cfg(windows)]
pub(super) struct DesktopScreen {
    grab: Option<vf::ScreenGrab>,
    last: Option<vf::Picture>,
    retry_at: u64,
}

#[cfg(windows)]
impl DesktopScreen {
    pub(super) fn open() -> Result<DesktopScreen, String> {
        let grab = vf::ScreenGrab::open(15).map_err(|e| format!("{e:?}"))?;
        Ok(DesktopScreen {
            grab: Some(grab),
            last: None,
            retry_at: 0,
        })
    }
}

#[cfg(windows)]
impl ScreenSource for DesktopScreen {
    fn next(
        &mut self,
        due_at: u64,
        repeat: bool,
        size: &dyn Fn(u32, u32) -> (u32, u32),
    ) -> Result<Option<vf::Picture>, String> {
        if self.grab.is_none() && now_ms() >= self.retry_at {
            self.grab = vf::ScreenGrab::open(15).ok();
            self.retry_at = now_ms() + 1000;
        }
        let Some(grab) = self.grab.as_mut() else {
            // Not capturable now: the last picture again when it is asked for.
            std::thread::sleep(Duration::from_millis(200));
            let again = repeat && now_ms() >= due_at;
            return Ok(self.last.as_ref().filter(|_| again).cloned());
        };
        match grab.next_picture(|w, h| (now_ms() >= due_at).then(|| size(w, h))) {
            Ok(Some((_, picture))) => {
                self.last = Some(picture.clone());
                Ok(Some(picture))
            }
            Ok(None) => Ok(None),
            Err(_) => {
                self.grab = None;
                self.retry_at = now_ms() + 1000;
                Ok(None)
            }
        }
    }
}

/// A notice of the share: the reason cut to what may be shown.
fn stopped(id: u32, what: &str, reason: &str) -> FromVideo {
    FromVideo::Notice(
        id,
        format!(
            "{what} stopped: {}",
            reason.chars().take(200).collect::<String>()
        ),
    )
}

/// Screen pictures to the encoder (function 43), from the source `source` makes: one stream (no simulcast), at most 15 a second
/// (design: a desktop changes little), sized by [`screen_size`]; the encoder is rebuilt when the
/// source or the request changes.
#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_screen<S: ScreenSource>(
    source: impl FnOnce() -> Result<S, String> + Send + 'static,
    out: SyncSender<(u8, Vec<u8>, u32)>,
    stop: Arc<AtomicBool>,
    idr: Arc<AtomicBool>,
    targets: Arc<Mutex<Vec<Target>>>,
    events: Sender<FromVideo>,
    id: u32,
    codec: vf::VideoCodec,
) {
    std::thread::spawn(move || {
        if vf::init().is_err() {
            return;
        }
        // Made in this thread: FFmpeg's scalers stay in the thread that made them.
        let mut source = match source() {
            Ok(s) => s,
            Err(e) => {
                let _ = events.send(stopped(id, "screen capture", &e));
                return;
            }
        };
        // The encoder with the size and bit rate it was opened for.
        let mut state: Option<((u32, u32, u32), vf::Encoder)> = None;
        let mut opened_at = 0u64;
        let mut hardware = hardware_allowed();
        let mut next_due = 0u64;
        let mut announced = false;
        let mut last_sent = 0u64;
        while !stop.load(Ordering::Relaxed) {
            let now = now_ms();
            let t = targets
                .lock()
                .ok()
                .and_then(|t| t.first().copied())
                .unwrap_or(SCREEN_START);
            let fps = t.fps.clamp(1, 15);
            // The last picture again when a key frame is asked for or nothing new came for a
            // while (the viewer may have joined after the first key frame).
            let repeat = idr.load(Ordering::Relaxed) || now.saturating_sub(last_sent) >= REPEAT_MS;
            let allowed = (t.width.max(1280), t.height.max(720));
            let picture = match source.next(next_due, repeat, &|w, h| screen_size((w, h), allowed))
            {
                Ok(Some(p)) => p,
                Ok(None) => continue,
                Err(e) => {
                    let _ = events.send(stopped(id, "screen capture", &e));
                    return;
                }
            };
            let now = now_ms();
            next_due = now + 1000 / u64::from(fps) - 5;
            let size = (picture.width, picture.height);
            // A new encoder means a key frame: only for a new size or a clearly other rate, and
            // a higher one not sooner than SCREEN_REBUILD_MS after the last (`screen_rebuild_due`).
            let bitrate = match &state {
                Some(((w, h, b), _))
                    if (*w, *h) == size
                        && !screen_rebuild_due(*b, t.bitrate, now.saturating_sub(opened_at)) =>
                {
                    *b
                }
                _ => t.bitrate,
            };
            let key = (size.0, size.1, bitrate);
            if state.as_ref().is_none_or(|(k, _)| *k != key) {
                // The old encoder (and its GPU session) goes before the new one is opened.
                drop(state.take());
                let target = Target {
                    width: size.0,
                    height: size.1,
                    fps,
                    bitrate,
                };
                let enc = encoder_for(codec, target, hardware, true).or_else(|_| {
                    hardware = false;
                    encoder_for(codec, target, false, true)
                });
                match enc {
                    Ok(e) => {
                        if !announced {
                            announced = true;
                            let _ = events.send(FromVideo::Notice(
                                id,
                                format!("sharing the screen at {}x{}", size.0, size.1),
                            ));
                        }
                        state = Some((key, e));
                        opened_at = now;
                        idr.store(true, Ordering::Relaxed);
                    }
                    Err(e) => {
                        let _ = events.send(stopped(id, "screen encoder", &format!("{e:?}")));
                        return;
                    }
                }
            }
            let Some((_, enc)) = state.as_mut() else {
                continue;
            };
            let key = idr.swap(false, Ordering::Relaxed);
            let ts = (now as u32).wrapping_mul(90);
            last_sent = now;
            match enc.encode(&picture, key) {
                Ok(units) => {
                    for au in units {
                        let _ = out.try_send((0, au, ts));
                    }
                }
                Err(e) => {
                    let _ = events.send(stopped(id, "screen encoder", &format!("{e:?}")));
                    return;
                }
            }
        }
    });
}

/// The least time before a shared screen's encoder opens anew for a higher rate (design).
const SCREEN_REBUILD_MS: u64 = 10_000;

/// Whether a shared screen's encoder is opened anew for the bit rate `want`: below 60 % of
/// `open` at once, above 160 % once the last encoder is [`SCREEN_REBUILD_MS`] old.
fn screen_rebuild_due(open: u32, want: u32, age_ms: u64) -> bool {
    let (open, want) = (u64::from(open), u64::from(want));
    // Lower at once (a stream above a viewer's limit reaches no one), higher only after a while.
    want * 10 < open * 6 || (age_ms >= SCREEN_REBUILD_MS && want * 10 > open * 16)
}

/// A still screen's last picture is sent again after this long (design: the viewer sees a
/// late joiner's picture within a second, at little cost).
const REPEAT_MS: u64 = 1000;

#[cfg(test)]
mod screen_tests {
    use super::*;

    /// A shared screen's encoder opens anew only for a clearly other rate, and not too often.
    #[test]
    fn a_shared_screen_rebuilds_its_encoder_rarely() {
        assert!(!screen_rebuild_due(1_000_000, 700_000, 60_000));
        assert!(screen_rebuild_due(1_000_000, 500_000, 60_000));
        assert!(screen_rebuild_due(1_000_000, 1_700_000, SCREEN_REBUILD_MS));
        assert!(!screen_rebuild_due(1_000_000, 1_500_000, 60_000));
        assert!(screen_rebuild_due(1_000_000, 100_000, 0), "lower at once");
        assert!(!screen_rebuild_due(
            1_000_000,
            1_700_000,
            SCREEN_REBUILD_MS - 1
        ));
    }

    #[test]
    fn screen_size_keeps_the_aspect() {
        assert_eq!(screen_size((2560, 1440), (1920, 1200)), (1920, 1080));
        assert_eq!(screen_size((1920, 1200), (1920, 1200)), (1728, 1080));
        assert_eq!(screen_size((800, 1280), (1280, 720)), (450, 720));
        assert_eq!(screen_size((1, 1), (5, 5)), (16, 16));
    }
}
