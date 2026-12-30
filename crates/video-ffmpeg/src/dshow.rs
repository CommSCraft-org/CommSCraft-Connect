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

/// Taken by [`crate::Camera::open`] around FFmpeg's open of a DirectShow input (see [`OPENING`]).
#[cfg(windows)]
pub(crate) fn open_guard() -> std::sync::MutexGuard<'static, ()> {
    OPENING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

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
/// The enumeration runs on a thread of its own and is waited for at most [`LIST_WAIT`] (none
/// listed after that), so the caller – the window's thread among them – is never blocked for
/// good. Open: the cause of a hang seen once in about 200 test runs, where the asynchronous
/// enumeration never completed on a thread that had just opened a camera through DirectShow.
#[cfg(windows)]
pub fn cameras() -> Vec<CameraDevice> {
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
            // The receiver may have stopped waiting.
            let _ = tx.send(list);
        });
    spawned
        .ok()
        .and_then(|_| rx.recv_timeout(LIST_WAIT).ok())
        .unwrap_or_default()
}

/// How long [`cameras`] waits for Windows' list (design).
#[cfg(windows)]
const LIST_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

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
