//! The video of a call in the interactive mode (function 28): one media thread per video stream
//! (gathering, ICE, SRTP, H.264 UC payload, feedback) with a camera/encoder thread and a
//! decoder/window thread. The messages to and from a stream are the same on every platform;
//! the streams run on Linux (FFmpeg, the sandboxed window process), on Windows and macOS a
//! stream says at once that video is not there yet (being ported).
//!
//! Security by design: the camera is opened only once the video stream is negotiated and closed
//! when it ends; every queue between threads is bounded (pictures and access units are dropped,
//! never queued without limit); the window shows only decoded pictures of the negotiated stream;
//! a missing camera, encoder or window does not end the call – the user is told.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Arc;

use commscraft_sdp as sdp;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;

pub enum ToVideo {
    /// The negotiated video stream: start ICE, camera, decoder.
    Start {
        video: Box<sdp::video::NegotiatedVideo>,
        controlling: bool,
    },
    Hold(bool),
    /// In a meeting: the media source ID of the video to watch (CA-12, CA-13).
    Source(u32),
    /// At a CommSCraft Core's forwarding unit: the media source IDs to watch in the further
    /// slots besides the main video, in slot order (at most `media::video::MAX_SLOTS`; missing
    /// slots are freed). Nothing without the unit's terms.
    Slots(Vec<u32>),
    /// Picture control through signalling (function 31, PL-50).
    Control(commscraft_session::media_control::VideoControl),
    /// The SFrame keys of a new epoch of an end-to-end meeting (SR-104).
    E2eeKey(Box<commscraft_e2ee::media::EpochKey>),
    Stop,
}

pub enum FromVideo {
    /// Gathering done: our video stream for the INVITE or the 200 OK.
    Ready(u32, Box<sdp::video::VideoLocal>),
    /// ICE selected the path: the newer description for the final offer.
    Selected(u32, Box<sdp::video::VideoLocal>),
    /// Something the user should know (no camera, no window); the call goes on.
    Notice(u32, String),
    /// In a meeting: no picture from the watched source for a while (watch another one).
    Stalled(u32),
    /// The peer takes no PLI: ask it for a full picture through SIP INFO (PL-50).
    PictureUpdate(u32),
    /// A received picture as RGBA (embedded mode): width, height, pixels.
    Frame(u32, u32, u32, Vec<u8>),
    /// A received picture of a further slot (forwarding unit; embedded mode): slot, width,
    /// height, pixels.
    SlotFrame(u32, u8, u32, u32, Vec<u8>),
    /// Our own camera picture, small, for the self view (embedded mode).
    SelfFrame(u32, u32, u32, Vec<u8>),
    Failed(u32, String),
}

pub struct VideoHandle {
    pub tx: Sender<ToVideo>,
}

/// End to end (SR-104): which SFrame key context a stream takes, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum E2ee {
    /// Not end to end.
    Off,
    /// The meeting's camera video.
    Camera,
    /// A shared screen at a CommSCraft Core's sharing MCU (its own key context).
    Screen,
}

impl E2ee {
    /// `context` when `on`, else [`E2ee::Off`].
    pub fn when(on: bool, context: E2ee) -> E2ee {
        if on {
            context
        } else {
            E2ee::Off
        }
    }
}

/// The camera's picture for the options' video page, as the Windows client shows it: the
/// chosen camera (V4L2, or the Camera portal in the Flatpak) in a thread of its own, about
/// 15 pictures a second as RGBA at most [`crate::video_window::SELF_VIEW_WIDTH`] wide. Dropping
/// it closes the camera.
pub struct Preview {
    /// (width, height, RGBA) – only the newest picture waits.
    pub frames: Receiver<(u32, u32, Vec<u8>)>,
    /// Why the camera could not be opened, once.
    pub failed: Receiver<String>,
    pub(crate) stop: Arc<AtomicBool>,
}

impl Drop for Preview {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Spawns the video stream of a call. An empty `camera` means viewing a shared screen: receive
/// only, with the request of `wanted_screen`.
pub fn spawn(
    id: u32,
    local_ip: std::net::IpAddr,
    relay: Option<commscraft_call_media::Relay>,
    bwm: Option<commscraft_call_media::BwmConfig>,
    camera: String,
    events: Sender<FromVideo>,
) -> VideoHandle {
    spawn_with(id, local_ip, relay, bwm, camera, E2ee::Off, events)
}

#[cfg(not(target_os = "linux"))]
mod elsewhere {
    use std::net::IpAddr;
    use std::sync::atomic::AtomicBool;
    use std::sync::mpsc::{self, Sender};
    use std::sync::Arc;

    use commscraft_call_media as cm;

    use super::{E2ee, FromVideo, Preview, ToVideo, VideoHandle};

    const NOT_YET: &str = "video is not available on this platform yet";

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
}
#[cfg(not(target_os = "linux"))]
pub use elsewhere::*;
