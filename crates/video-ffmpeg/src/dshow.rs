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

/// Held while FFmpeg opens a DirectShow input. Inference from a repeatable crash: two opens at
/// once (each enumerating the capture devices through COM inside FFmpeg) end the process with
/// an access violation; one at a time they do not. Reading pictures is not serialized.
#[cfg(windows)]
pub(crate) static OPENING: std::sync::Mutex<()> = std::sync::Mutex::new(());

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
#[cfg(windows)]
pub fn cameras() -> Vec<CameraDevice> {
    DeviceInformation::FindAllAsyncDeviceClass(DeviceClass::VideoCapture)
        .and_then(|op| op.join())
        .map(|list| {
            listed(
                list.into_iter()
                    .filter(|d| d.IsEnabled().unwrap_or(false))
                    .filter_map(|d| d.Name().ok().map(|n| n.to_string_lossy())),
            )
        })
        .unwrap_or_default()
}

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
