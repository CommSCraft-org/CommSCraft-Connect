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

/// The desktop or one monitor through GDI (Windows, SR-112), at most 15 pictures a second; it
/// delivers one whether the screen changed or not, and one not wanted now is let go unscaled. A
/// capture that fails (a locked screen, the secure desktop of an elevation prompt, monitors
/// changing) does not end the share: the last picture stays, and the area is opened again a
/// second later.
#[cfg(windows)]
pub(super) struct DesktopScreen {
    /// The monitor's area, or `None` for the whole desktop.
    area: Option<(i32, i32, u32, u32)>,
    grab: Option<vf::ScreenGrab>,
    last: Option<vf::Picture>,
    retry_at: u64,
    /// When the monitor's place is checked again (a changed layout ends the share).
    check_at: u64,
}

#[cfg(windows)]
impl DesktopScreen {
    pub(super) fn open(area: Option<(i32, i32, u32, u32)>) -> Result<DesktopScreen, String> {
        let grab = Self::grab(area).map_err(|e| format!("{e:?}"))?;
        Ok(DesktopScreen {
            area,
            grab: Some(grab),
            last: None,
            retry_at: 0,
            check_at: now_ms() + 1000,
        })
    }

    fn grab(area: Option<(i32, i32, u32, u32)>) -> Result<vf::ScreenGrab, vf::Error> {
        vf::ScreenGrab::open_with(15, area)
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
        // A monitor unplugged or moved: what takes its place now was not picked.
        if let Some(area) = self.area.filter(|_| now_ms() >= self.check_at) {
            self.check_at = now_ms() + 1000;
            if !crate::screen::monitor_there(area) {
                return Err("the shared monitor is no longer there".into());
            }
        }
        if self.grab.is_none() && now_ms() >= self.retry_at {
            self.grab = Self::grab(self.area).ok();
            self.retry_at = now_ms() + 1000;
        }
        let Some(grab) = self.grab.as_mut() else {
            // Not capturable now: the last picture again when it is asked for.
            std::thread::sleep(Duration::from_millis(200));
            let again = repeat && now_ms() >= due_at;
            return Ok(self.last.as_ref().filter(|_| again).cloned());
        };
        match grab.next_picture(|w, h| (now_ms() >= due_at).then(|| size(w, h))) {
            Ok(Some(picture)) => {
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

/// One window (Windows, SR-112): its own picture as the desktop window manager composes it
/// (what covers it is not shown), at most 15 a second. A minimised window keeps its last
/// picture; a window that is gone ends the share.
#[cfg(windows)]
pub(super) struct WindowScreen {
    window: xcap::Window,
    /// The window's process: a handle that belongs to another one is no longer this window.
    pid: u32,
    last: Option<vf::Picture>,
    /// The converter and the size it converts to.
    converter: Option<((u32, u32), vf::RgbConverter)>,
}

#[cfg(windows)]
impl WindowScreen {
    pub(super) fn open(id: u32, pid: u32) -> Result<WindowScreen, String> {
        let window = crate::screen::window(id, pid).ok_or("the shared window is gone")?;
        Ok(WindowScreen {
            window,
            pid,
            last: None,
            converter: None,
        })
    }
}

#[cfg(windows)]
impl ScreenSource for WindowScreen {
    fn next(
        &mut self,
        due_at: u64,
        repeat: bool,
        size: &dyn Fn(u32, u32) -> (u32, u32),
    ) -> Result<Option<vf::Picture>, String> {
        // Taken only when due: a window's picture costs more than the desktop's.
        let wait = due_at.saturating_sub(now_ms()).min(200);
        std::thread::sleep(Duration::from_millis(wait));
        if now_ms() < due_at {
            return Ok(None);
        }
        // A closed window's handle names no process any more, a reused one another process.
        if self.window.pid().map_or(true, |p| p != self.pid) {
            return Err("the shared window was closed".into());
        }
        let minimised = || self.window.is_minimized().unwrap_or(true);
        // Beyond the screen bound the share ends before a picture is taken (refused, not cut).
        let size_now = self
            .window
            .width()
            .and_then(|w| Ok((w, self.window.height()?)));
        if !minimised() && size_now.is_ok_and(|(w, h)| w > 0 && h > 0 && !vf::screen_size_ok(w, h))
        {
            return Err("the shared window is larger than a screen can be shared".into());
        }
        // A picture taken while the window was being minimised is only its title bar: it
        // counts only if the window is still shown afterwards.
        let image = (!minimised())
            .then(|| self.window.capture_image().ok())
            .flatten()
            .filter(|_| !minimised());
        let Some(image) = image else {
            // Minimised or busy: the last picture again when it is asked for, no busy loop.
            std::thread::sleep(Duration::from_millis(200));
            return Ok(self.last.as_ref().filter(|_| repeat).cloned());
        };
        let (w, h) = image.dimensions();
        // Checked again: the window may have grown between the check and the picture.
        if !vf::screen_size_ok(w, h) {
            return Err("the shared window is larger than a screen can be shared".into());
        }
        let stride = w.checked_mul(4).ok_or("window too large")?;
        let to = size(w, h);
        let picture = convert(
            &mut self.converter,
            to,
            (w, h, stride),
            vf::Rgb4::Rgba,
            image.as_raw(),
        )?;
        if let Some(p) = &picture {
            self.last = Some(p.clone());
        }
        Ok(picture)
    }
}

/// `data` (`w` × `h`, `stride` bytes a row, in `layout`) as I420 of the size `to`, through the
/// converter kept in `slot` (made anew when the size changes); a picture that does not convert
/// is skipped.
#[cfg(any(windows, target_os = "linux"))]
pub(super) fn convert(
    slot: &mut Option<((u32, u32), vf::RgbConverter)>,
    to: (u32, u32),
    (w, h, stride): (u32, u32, u32),
    layout: vf::Rgb4,
    data: &[u8],
) -> Result<Option<vf::Picture>, String> {
    let converter = match slot {
        Some((size, c)) if *size == to => c,
        _ => {
            let c = vf::RgbConverter::new(to).map_err(|e| format!("{e:?}"))?;
            &mut slot.insert((to, c)).1
        }
    };
    Ok(converter.convert(w, h, stride, layout, data).ok())
}

/// The source the user picked on Windows.
#[cfg(windows)]
pub(super) struct PickedScreen {
    /// `None` once the picture goes over RDP (the grabber is given up).
    screen: Option<Picked>,
    /// Beside a share over RDP: set once the picture goes over RDP (no more pictures here).
    to_rdp: Option<Arc<AtomicBool>>,
}

#[cfg(windows)]
enum Picked {
    Desktop(DesktopScreen),
    Window(WindowScreen),
}

#[cfg(windows)]
impl PickedScreen {
    pub(super) fn open(capture: crate::screen::Capture) -> Result<PickedScreen, String> {
        use crate::screen::Source;
        let screen = match capture.source {
            Source::Window { id, pid } => Picked::Window(WindowScreen::open(id, pid)?),
            ref source @ (Source::Desktop | Source::Monitor { .. }) => {
                Picked::Desktop(DesktopScreen::open(source.area())?)
            }
        };
        Ok(PickedScreen {
            screen: Some(screen),
            to_rdp: capture.to_rdp,
        })
    }
}

#[cfg(windows)]
impl ScreenSource for PickedScreen {
    fn next(
        &mut self,
        due_at: u64,
        repeat: bool,
        size: &dyn Fn(u32, u32) -> (u32, u32),
    ) -> Result<Option<vf::Picture>, String> {
        // The picture goes over RDP now: the screen is not taken twice.
        if self
            .to_rdp
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Relaxed))
        {
            self.screen = None;
        }
        match &mut self.screen {
            Some(Picked::Desktop(s)) => s.next(due_at, repeat, size),
            Some(Picked::Window(s)) => s.next(due_at, repeat, size),
            None => {
                std::thread::sleep(Duration::from_millis(200));
                Ok(None)
            }
        }
    }
}

/// The end of the share: the reason cut to what may be shown.
fn stopped(id: u32, what: &str, reason: &str) -> FromVideo {
    FromVideo::ShareEnded(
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
