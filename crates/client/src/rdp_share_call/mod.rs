//! Sharing the own screen over RDP (function 43), so the viewer may get control: the data
//! stream of application sharing (`CallMedia::prepare_data`, MS-RTASPF over ICE-TCP), the RDP
//! sharer (`commscraft-rdp-share`) and the capture of the RemoteDesktop portal, whose session
//! also carries the viewer's keyboard and pointer.
//!
//! Beside a video-based share (as the Windows client shares a desktop, observed in the lab) the
//! RDP session starts without a picture: it carries the viewer's request for control, and the
//! picture follows once the viewer has control and the call switched to RDP
//! ([`ToShare::Resume`]); the frames then come to this side of the split capture.
//!
//! Security by design: the viewer's input reaches the desktop only while the user has given it
//! control (the sharer drops it otherwise), only through the portal the user allowed, and every
//! key and button held is released when control ends or the share stops.
//!
//! Runs on Linux; on Windows and macOS the stand-in refuses the share (being ported).

use std::sync::mpsc::Sender;

use commscraft_sdp as sdp;

// The platform's part: Linux, or the stand-in that says what is not there yet.
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(not(target_os = "linux"))]
mod unsupported;
#[cfg(not(target_os = "linux"))]
pub use unsupported::*;

/// Commands to a screen sharing thread.
pub enum ToShare {
    /// The viewer's answer: start ICE (we offered, so we are the controlling side).
    Start {
        /// The negotiated RDP stream.
        rdp: Box<sdp::screen::NegotiatedRdp>,
    },
    /// The user's answer to the viewer's request for control.
    AnswerControl(bool),
    /// Give the viewer control without a request (`true`) or take it back.
    GiveControl(bool),
    /// The call switched from video to RDP: the picture goes over RDP from now on.
    Resume,
    /// Ends the sharing thread.
    Stop,
}

/// Reports of a screen sharing thread (with its call id).
pub enum FromShare {
    /// Our data stream for the offer.
    Ready(u32, Box<sdp::Local>),
    /// ICE chose the path: the final offer (IC-07).
    Selected(u32, Box<sdp::Local>),
    /// Something to tell the user.
    Notice(u32, String),
    /// The viewer asks for control: answer with [`ToShare::AnswerControl`].
    ControlRequest(u32),
    /// Whether the viewer has control now.
    Control(u32, bool),
    /// The share ended (the reason).
    Ended(u32, String),
}

/// The handle of a screen sharing thread.
pub struct ShareHandle {
    /// Where its commands go.
    pub tx: Sender<ToShare>,
}
