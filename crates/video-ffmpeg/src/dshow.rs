//! Cameras on Windows: listed through the Windows Runtime's device enumeration (video capture
//! devices), opened through FFmpeg's DirectShow input (`dshow`) by their name.
//!
//! Security by design: the name is the only thing handed to FFmpeg, and only in the form
//! `video=NAME`; a name that could change that form (a `:` starts the next device in
//! DirectShow's syntax, control characters, empty or overlong names) is refused before FFmpeg
//! sees it, and such a camera is not listed. As on Linux the camera is asked for raw YUYV
//! pictures, so no compressed (MJPEG) camera data is decoded. Listing needs no `unsafe` here: the
//! `windows` crate's Windows Runtime calls are safe Rust.
//!
//! Inference (open): the enumeration's name is the friendly name DirectShow lists for the same
//! camera; both come from the device's registered friendly name. If a camera's names differ, it
//! fails to open with FFmpeg's message, and the call goes on without sending video.

use windows::Devices::Enumeration::{DeviceClass, DeviceInformation};

use super::{infrared, CameraDevice, Error, MAX_CAMERAS, MAX_CAMERA_LABEL};

/// Longest camera name passed to DirectShow (design: longer names are not listed).
const MAX_NAME: usize = 128;

/// Whether `name` may be handed to DirectShow as `video=NAME`.
pub(crate) fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= MAX_NAME
        && name.trim() == name
        && !name.chars().any(|c| c == ':' || c == '"' || c.is_control())
}

/// The URL of the DirectShow input for camera `name`.
pub(crate) fn url(name: &str) -> Result<String, Error> {
    if !name_ok(name) {
        return Err(Error::BadParameter("camera device"));
    }
    Ok(format!("video={name}"))
}

/// The cameras Windows lists as video capture devices, enabled ones only, in Windows' order.
/// Infrared cameras (Windows Hello) and names DirectShow could not be given are left out; of
/// cameras with the same name only the first is listed (DirectShow opens the first by that name).
pub fn cameras() -> Vec<CameraDevice> {
    let names = DeviceInformation::FindAllAsyncDeviceClass(DeviceClass::VideoCapture)
        .and_then(|op| op.join())
        .map(|list| {
            list.into_iter()
                .filter(|d| d.IsEnabled().unwrap_or(false))
                .filter_map(|d| d.Name().ok().map(|n| n.to_string_lossy()))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    listed(names)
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
