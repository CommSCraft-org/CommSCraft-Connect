//! The Linux part of video calls: the camera through the desktop's Camera portal (the Flatpak,
//! issue #257) and the shared screen (the screen cast portal).

use super::*;

/// Inside the Flatpak sandbox (it has no `/dev/video*`, issue #257).
fn sandboxed() -> bool {
    std::path::Path::new("/.flatpak-info").exists()
}

/// The camera through the desktop's Camera portal: in the sandbox, or when chosen.
pub(super) fn portal_wanted(device: &str) -> bool {
    sandboxed() || device == "portal"
}

/// Whether the Camera portal offers a camera.
pub(super) fn portal_camera_present() -> bool {
    commscraft_screen_capture::camera_present()
}

/// Opens the camera through the Camera portal (`device`: the `/dev/videoN` chosen, if any).
pub(super) fn camera_portal(device: &str) -> Result<CameraSource, String> {
    let chosen = device.starts_with("/dev/video").then_some(device);
    let c = commscraft_screen_capture::start_camera_portal(WIDTH, HEIGHT, FPS, chosen)
        .map_err(|e| e.to_string())?;
    let conv = vf::RgbConverter::new((WIDTH, HEIGHT)).map_err(|e| format!("{e:?}"))?;
    Ok(CameraSource::Portal(c, conv))
}

/// The next picture of the Camera portal, at most two seconds away.
pub(super) fn portal_picture(
    c: &mut crate::screen::Capture,
    conv: &mut vf::RgbConverter,
) -> Result<vf::Picture, String> {
    let f = c
        .frames
        .recv_timeout(Duration::from_secs(2))
        .map_err(|_| "no picture from the camera portal".to_string())?;
    let layout = match f.pixels {
        commscraft_screen_capture::Pixels::Yuy2 => vf::Rgb4::Yuyv,
        commscraft_screen_capture::Pixels::Bgrx => vf::Rgb4::Bgrx,
        commscraft_screen_capture::Pixels::Rgbx => vf::Rgb4::Rgbx,
        commscraft_screen_capture::Pixels::Bgra => vf::Rgb4::Bgra,
        commscraft_screen_capture::Pixels::Rgba => vf::Rgb4::Rgba,
    };
    conv.convert(f.width, f.height, f.stride, layout, &f.data)
        .map_err(|e| format!("{e:?}"))
}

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

/// Screen frames to the encoder (function 43): one stream (no simulcast), at most 15 frames a
/// second (design: a desktop changes little), sized by [`screen_size`]; the encoder is rebuilt
/// when the source or the request changes.
#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_screen(
    capture: crate::screen::Capture,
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
        // The encoder with the size and bit rate it was opened for.
        let mut state: Option<((u32, u32, u32), vf::RgbConverter, vf::Encoder)> = None;
        let mut opened_at = 0u64;
        let mut hardware = hardware_allowed();
        let mut next_due = 0u64;
        let mut announced = false;
        // The desktop sends a picture only when the screen changes: the last one is sent again
        // when a key frame is asked for or nothing new came for a while (the viewer may have
        // joined after the first key frame).
        let mut last: Option<commscraft_screen_capture::Frame> = None;
        let mut last_sent = 0u64;
        while !stop.load(Ordering::Relaxed) {
            let f = match capture.frames.recv_timeout(Duration::from_millis(200)) {
                Ok(f) => {
                    last = Some(f.clone());
                    f
                }
                Err(_) => {
                    let due = idr.load(Ordering::Relaxed)
                        || now_ms().saturating_sub(last_sent) >= REPEAT_MS;
                    match (due, &last) {
                        (true, Some(f)) => f.clone(),
                        _ => continue,
                    }
                }
            };
            let now = now_ms();
            let t = targets
                .lock()
                .ok()
                .and_then(|t| t.first().copied())
                .unwrap_or(SCREEN_START);
            let fps = t.fps.clamp(1, 15);
            if now < next_due {
                continue;
            }
            next_due = now + 1000 / u64::from(fps) - 5;
            let size = screen_size((f.width, f.height), (t.width.max(1280), t.height.max(720)));
            // A new encoder means a key frame: only for a new size or a clearly other rate, and
            // a higher one not sooner than SCREEN_REBUILD_MS after the last (`screen_rebuild_due`).
            let bitrate = match &state {
                Some(((w, h, b), _, _))
                    if (*w, *h) == size
                        && !screen_rebuild_due(*b, t.bitrate, now.saturating_sub(opened_at)) =>
                {
                    *b
                }
                _ => t.bitrate,
            };
            let key = (size.0, size.1, bitrate);
            if state.as_ref().is_none_or(|(k, _, _)| *k != key) {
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
                match (vf::RgbConverter::new(size), enc) {
                    (Ok(c), Ok(e)) => {
                        if !announced {
                            announced = true;
                            let _ = events.send(FromVideo::Notice(
                                id,
                                format!("sharing the screen at {}x{}", size.0, size.1),
                            ));
                        }
                        state = Some((key, c, e));
                        opened_at = now;
                        idr.store(true, Ordering::Relaxed);
                    }
                    (_, Err(e)) | (Err(e), _) => {
                        let _ = events.send(FromVideo::Notice(
                            id,
                            format!("screen encoder stopped: {e:?}"),
                        ));
                        return;
                    }
                }
            }
            let Some((_, conv, enc)) = state.as_mut() else {
                continue;
            };
            let layout = match f.pixels {
                commscraft_screen_capture::Pixels::Bgrx => vf::Rgb4::Bgrx,
                commscraft_screen_capture::Pixels::Rgbx => vf::Rgb4::Rgbx,
                commscraft_screen_capture::Pixels::Bgra => vf::Rgb4::Bgra,
                commscraft_screen_capture::Pixels::Rgba => vf::Rgb4::Rgba,
                commscraft_screen_capture::Pixels::Yuy2 => vf::Rgb4::Yuyv,
            };
            let Ok(picture) = conv.convert(f.width, f.height, f.stride, layout, &f.data) else {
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
                    let _ = events.send(FromVideo::Notice(
                        id,
                        format!("screen encoder stopped: {e:?}"),
                    ));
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
