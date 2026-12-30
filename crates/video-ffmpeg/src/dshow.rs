//! Cameras on Windows: listed through the Windows Runtime's device enumeration (video capture
//! devices), opened through FFmpeg's DirectShow input (`dshow`) by their name.
//!
//! Security by design: the name is the only thing handed to FFmpeg, and only in the form
//! `video=NAME`; a name that could change that form (a `:` starts the next device in
//! DirectShow's syntax), control, format or bidi characters (a name that reorders or hides what
//! it shows could pass for another camera), empty or overlong names are refused before FFmpeg
//! sees them, and such a camera is not listed. As on Linux the camera is asked for raw YUYV
//! pictures, so no compressed (MJPEG) camera data is decoded. Listing needs no `unsafe` here: the
//! `windows` crate's Windows Runtime calls are safe Rust.
//!
//! Inference (open): the enumeration's name is the friendly name DirectShow lists for the same
//! camera; both come from the device's registered friendly name. If a camera's names differ, it
//! fails to open with FFmpeg's message, and the call goes on without sending video.
//!
//! The checks are plain functions, tested on every platform; only the list needs Windows.

#[cfg(windows)]
use windows::Devices::Enumeration::{DeviceClass, DeviceInformation};

use super::{infrared, CameraDevice, Error, MAX_CAMERAS, MAX_CAMERA_LABEL};

/// Held while FFmpeg opens a DirectShow input. Inference from a repeatable crash: opens from
/// several threads at once (each enumerating the capture devices through COM inside FFmpeg)
/// ended the test process with an access violation in about a third of the runs; one at a time,
/// never. Reading pictures is not serialized.
#[cfg(windows)]
static OPENING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Taken around FFmpeg's open and close of a DirectShow input (see [`OPENING`]), waiting at most
/// [`OPEN_WAIT`]: `None` when another open or close still holds it then (a driver that never
/// answers must not stop every later camera for good).
#[cfg(windows)]
pub(crate) fn open_guard() -> Option<std::sync::MutexGuard<'static, ()>> {
    let deadline = std::time::Instant::now() + OPEN_WAIT;
    loop {
        match OPENING.try_lock() {
            Ok(g) => return Some(g),
            Err(std::sync::TryLockError::Poisoned(p)) => return Some(p.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(std::sync::TryLockError::WouldBlock) => return None,
        }
    }
}

/// How long a camera's open or close waits for another one's (design).
#[cfg(windows)]
const OPEN_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Longest camera name passed to DirectShow (design: longer names are not listed).
const MAX_NAME: usize = 128;

/// Whether `name` may be handed to DirectShow as `video=NAME`.
pub(crate) fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= MAX_NAME
        && name.trim() == name
        && !name.chars().any(|c| {
            c == ':'
                || c == '"'
                || c.is_control()
                || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
        })
}

/// The DirectShow input for camera `name`: its URL and FFmpeg's name of the input; the camera is
/// asked for YUYV through `opts`.
pub(crate) fn input(
    name: &str,
    opts: &mut ffmpeg_next::Dictionary,
) -> Result<(String, &'static str), Error> {
    if !name_ok(name) {
        return Err(Error::BadParameter("camera device"));
    }
    opts.set("pixel_format", "yuyv422");
    Ok((format!("video={name}"), "dshow"))
}

/// The cameras Windows lists as video capture devices, enabled ones only, in Windows' order.
/// Infrared cameras (Windows Hello) and names DirectShow could not be given are left out; of
/// cameras with the same name only the first is listed (DirectShow opens the first by that name).
///
/// The enumeration runs on a thread of its own, one at a time; its result is kept for
/// [`LIST_FRESH`], as the window asks for the list often. A caller that starts an enumeration
/// waits for it at most [`LIST_WAIT`]; while it is still running, callers get the last list (or
/// none) at once and no second one is started, so a hanging enumeration blocks no caller for
/// good and costs one thread. Open: the cause of a hang seen once in about 200 test runs, where
/// the enumeration never completed on a thread that had just opened a camera through DirectShow.
#[cfg(windows)]
pub fn cameras() -> Vec<CameraDevice> {
    use std::sync::mpsc::TryRecvError;
    let mut state = LISTING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = std::time::Instant::now();
    if let Some(rx) = &state.running {
        match rx.try_recv() {
            Ok(list) => {
                state.running = None;
                state.last = Some((now, list));
            }
            Err(TryRecvError::Empty) => return state.last_list(),
            Err(TryRecvError::Disconnected) => state.running = None,
        }
    }
    if let Some((at, list)) = &state.last {
        if now.duration_since(*at) < LIST_FRESH {
            return list.clone();
        }
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("camera-list".into())
        .spawn(move || {
            let list = DeviceInformation::FindAllAsyncDeviceClass(DeviceClass::VideoCapture)
                .and_then(|op| op.join())
                .map(|list| {
                    listed(
                        list.into_iter()
                            .filter(|d| d.IsEnabled().unwrap_or(false))
                            .filter_map(|d| d.Name().ok().map(|n| n.to_string_lossy())),
                    )
                })
                .unwrap_or_default();
            // The receiver may be gone.
            let _ = tx.send(list);
        });
    if spawned.is_err() {
        return state.last_list();
    }
    match rx.recv_timeout(LIST_WAIT) {
        Ok(list) => {
            state.last = Some((std::time::Instant::now(), list.clone()));
            list
        }
        Err(_) => {
            state.running = Some(rx);
            state.last_list()
        }
    }
}

/// The camera list's state between calls.
#[cfg(windows)]
struct Listing {
    /// The enumeration still running.
    running: Option<std::sync::mpsc::Receiver<Vec<CameraDevice>>>,
    /// The last list and when it came.
    last: Option<(std::time::Instant, Vec<CameraDevice>)>,
}

#[cfg(windows)]
impl Listing {
    fn last_list(&self) -> Vec<CameraDevice> {
        self.last
            .as_ref()
            .map(|(_, l)| l.clone())
            .unwrap_or_default()
    }
}

#[cfg(windows)]
static LISTING: std::sync::Mutex<Listing> = std::sync::Mutex::new(Listing {
    running: None,
    last: None,
});

/// How long [`cameras`] waits for an enumeration it starts (design).
#[cfg(windows)]
const LIST_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// How long a list is used again before Windows is asked anew (design).
#[cfg(windows)]
const LIST_FRESH: std::time::Duration = std::time::Duration::from_secs(2);

/// The listed cameras of the names Windows gave (in its order).
pub(crate) fn listed(names: impl IntoIterator<Item = String>) -> Vec<CameraDevice> {
    let mut out: Vec<CameraDevice> = Vec::new();
    for name in names {
        if !name_ok(&name) || infrared(&name) || out.iter().any(|c| c.path == name) {
            continue;
        }
        out.push(CameraDevice {
            label: name.chars().take(MAX_CAMERA_LABEL).collect(),
            path: name,
        });
        if out.len() == MAX_CAMERAS {
            break;
        }
    }
    out
}
