//! Viewing a window shared over RDP (function 43): the data stream of application sharing
//! (`CallMedia::prepare_data`, MS-RTASPF over ICE-TCP), the RDP viewer (`commscraft-rdp-view`)
//! and the window (the video window's helper process in its raw mode).
//!
//! The RDP bytes are decoded here, in memory-safe Rust with panics of the decoder caught by the
//! adapter; the pictures go to the sandboxed window process, scaled down to what it shows.
//!
//! The messages are the same on every platform; the viewing runs on Linux (the window is the
//! sandboxed video window process); on Windows and macOS it ends at once (being ported).

use std::sync::mpsc::Sender;

use commscraft_rdp_view as rv;
pub use commscraft_rdp_view::Button;
use commscraft_sdp as sdp;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;

pub enum ToRdp {
    /// The answered RDP stream: start ICE and the viewer.
    Start {
        rdp: Box<sdp::screen::NegotiatedRdp>,
        controlling: bool,
    },
    /// Ask the sharer for control (`true`) or give it back ([MS-RDPEMC] §2.2.4.3).
    Control(bool),
    /// Mouse and keyboard for the shared screen; sent only while we have control.
    Input(Vec<RemoteInput>),
    Stop,
}

/// Input for the shared screen; positions as fractions of the picture (0 … 1), mapped here to
/// the sharer's screen.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RemoteInput {
    Move {
        x: f32,
        y: f32,
    },
    Button {
        x: f32,
        y: f32,
        button: rv::Button,
        down: bool,
    },
    Wheel {
        x: f32,
        y: f32,
        delta: i16,
    },
    Key {
        scancode: u8,
        extended: bool,
        down: bool,
    },
    Unicode {
        unit: u16,
        down: bool,
    },
}

pub enum FromRdp {
    /// Our data stream for the 200 OK (or, in a meeting, the offer).
    Ready(u32, Box<sdp::Local>),
    /// ICE chose the path and we offered (a meeting): the final offer (IC-07).
    Selected(u32, Box<sdp::Local>),
    Notice(u32, String),
    /// We may (or may no longer) use mouse and keyboard on the shared screen.
    Control(u32, bool),
    /// The sharer answered a control request without granting it (its reason code).
    ControlRefused(u32, u32),
    /// The viewing ended (the reason).
    Ended(u32, String),
}

pub struct RdpHandle {
    pub tx: Sender<ToRdp>,
}

#[cfg(not(target_os = "linux"))]
mod elsewhere {
    use std::net::IpAddr;
    use std::sync::mpsc::{self, Sender};

    use super::{FromRdp, RdpHandle, ToRdp};
    use crate::video_call::FromVideo;

    /// The viewing ends at once: not there yet on this platform.
    pub fn spawn(
        id: u32,
        _: IpAddr,
        _: String,
        events: Sender<FromRdp>,
        _: Sender<FromVideo>,
    ) -> RdpHandle {
        let (tx, _) = mpsc::channel::<ToRdp>();
        let _ = events.send(FromRdp::Ended(
            id,
            "viewing a shared screen is not available on this platform yet".into(),
        ));
        RdpHandle { tx }
    }
}
#[cfg(not(target_os = "linux"))]
pub use elsewhere::*;
