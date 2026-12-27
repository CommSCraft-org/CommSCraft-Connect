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
//! The messages are the same on every platform; the share runs on Linux (its capture is the
//! RemoteDesktop portal), not yet on Windows and macOS.

use std::sync::mpsc::Sender;

use commscraft_sdp as sdp;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;

pub enum ToShare {
    /// The viewer's answer: start ICE (we offered, so we are the controlling side).
    Start {
        rdp: Box<sdp::screen::NegotiatedRdp>,
    },
    /// The user's answer to the viewer's request for control.
    AnswerControl(bool),
    /// Give the viewer control without a request (`true`) or take it back.
    GiveControl(bool),
    /// The call switched from video to RDP: the picture goes over RDP from now on.
    Resume,
    Stop,
}

pub enum FromShare {
    /// Our data stream for the offer.
    Ready(u32, Box<sdp::Local>),
    /// ICE chose the path: the final offer (IC-07).
    Selected(u32, Box<sdp::Local>),
    Notice(u32, String),
    /// The viewer asks for control: answer with [`ToShare::AnswerControl`].
    ControlRequest(u32),
    /// Whether the viewer has control now.
    Control(u32, bool),
    /// The share ended (the reason).
    Ended(u32, String),
}

pub struct ShareHandle {
    pub tx: Sender<ToShare>,
}

#[cfg(not(target_os = "linux"))]
mod elsewhere {
    use std::net::IpAddr;
    use std::sync::mpsc::Sender;

    use super::{FromShare, ShareHandle};
    use crate::screen::{Capture, Switch};

    /// No capture exists on this platform, so this is never called.
    pub fn spawn(
        _: u32,
        _: IpAddr,
        _: String,
        _: String,
        capture: Capture,
        _: Option<Switch>,
        _: Sender<FromShare>,
    ) -> ShareHandle {
        match capture {}
    }
}
#[cfg(not(target_os = "linux"))]
pub use elsewhere::*;
