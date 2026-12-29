//! The stand-in on Windows and macOS: no camera or video yet, so a video call fails with the reason
//! and the call goes on with audio only. Same signatures as `linux.rs`.

use std::net::IpAddr;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{self, Sender};
use std::sync::Arc;

use commscraft_call_media as cm;

use super::{E2ee, FromVideo, Preview, ToVideo, VideoHandle};

const NOT_YET: &str = "video is not available on this platform yet";

/// Does nothing here.
pub fn set_data_saver(_: bool) {}

/// The call goes on without video: told once; what is sent to the stream goes nowhere.
pub fn spawn_with(
    id: u32,
    _: IpAddr,
    _: Option<cm::Relay>,
    _: Option<cm::BwmConfig>,
    _: String,
    _: E2ee,
    events: Sender<FromVideo>,
) -> VideoHandle {
    let (tx, _) = mpsc::channel::<ToVideo>();
    let _ = events.send(FromVideo::Failed(id, NOT_YET.into()));
    VideoHandle { tx }
}

/// No capture exists on this platform, so this is never called.
pub fn spawn_sharing(
    _: u32,
    _: IpAddr,
    _: Option<cm::Relay>,
    _: Option<cm::BwmConfig>,
    capture: crate::screen::Capture,
    _: E2ee,
    _: Sender<FromVideo>,
) -> VideoHandle {
    match capture {}
}

/// No camera is used here yet.
pub fn default_camera() -> String {
    // Never empty: an empty device means viewing a shared screen.
    "none".into()
}

/// A preview that reports at once that there is no video.
pub fn start_preview(_: &str) -> Preview {
    let (_, frames) = mpsc::sync_channel(1);
    let (fail_tx, failed) = mpsc::channel();
    let _ = fail_tx.send(NOT_YET.to_string());
    Preview {
        frames,
        failed,
        stop: Arc::new(AtomicBool::new(false)),
    }
}
