//! Viewing a window shared over RDP (function 43): the data stream of application sharing
//! (`CallMedia::prepare_data`, MS-RTASPF over ICE-TCP), the RDP viewer (`commscraft-rdp-view`)
//! and the window (the video window's helper process in its raw mode).
//!
//! The RDP bytes are decoded here, in memory-safe Rust with panics of the decoder caught by the
//! adapter; the pictures go to the sandboxed window process, scaled down to what it shows.
//!
//! Runs on Linux; on Windows and macOS the stand-in ends the viewing at once (being ported).

use std::sync::mpsc::Sender;

use commscraft_rdp_view as rv;
pub use commscraft_rdp_view::Button;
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

/// Commands to a screen viewer thread.
pub enum ToRdp {
    /// The answered RDP stream: start ICE and the viewer.
    Start {
        /// The negotiated RDP stream.
        rdp: Box<sdp::screen::NegotiatedRdp>,
        /// Whether we are the controlling ICE agent.
        controlling: bool,
    },
    /// Ask the sharer for control (`true`) or give it back ([MS-RDPEMC] §2.2.4.3).
    Control(bool),
    /// Mouse and keyboard for the shared screen; sent only while we have control.
    Input(Vec<RemoteInput>),
    /// Ends the viewer thread.
    Stop,
}

/// Input for the shared screen; positions as fractions of the picture (0 … 1), mapped here to
/// the sharer's screen.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RemoteInput {
    /// The pointer moved.
    Move {
        /// Column (0 … 1).
        x: f32,
        /// Row (0 … 1).
        y: f32,
    },
    /// A mouse button.
    Button {
        /// Column (0 … 1).
        x: f32,
        /// Row (0 … 1).
        y: f32,
        /// The button.
        button: rv::Button,
        /// Pressed (`true`) or released.
        down: bool,
    },
    /// The wheel.
    Wheel {
        /// Column (0 … 1).
        x: f32,
        /// Row (0 … 1).
        y: f32,
        /// The rotation.
        delta: i16,
    },
    /// A key by its scancode.
    Key {
        /// The scancode.
        scancode: u8,
        /// An extended key.
        extended: bool,
        /// Pressed (`true`) or released.
        down: bool,
    },
    /// A character (UTF-16 code unit).
    Unicode {
        /// The code unit.
        unit: u16,
        /// Pressed (`true`) or released.
        down: bool,
    },
}

/// Reports of a screen viewer thread (with its call id).
pub enum FromRdp {
    /// Our data stream for the 200 OK (or, in a meeting, the offer).
    Ready(u32, Box<sdp::Local>),
    /// ICE chose the path and we offered (a meeting): the final offer (IC-07).
    Selected(u32, Box<sdp::Local>),
    /// Something to tell the user.
    Notice(u32, String),
    /// We may (or may no longer) use mouse and keyboard on the shared screen.
    Control(u32, bool),
    /// The sharer answered a control request without granting it (its reason code).
    ControlRefused(u32, u32),
    /// The viewing ended (the reason).
    Ended(u32, String),
}

/// The handle of a screen viewer thread.
pub struct RdpHandle {
    /// Where its commands go.
    pub tx: Sender<ToRdp>,
}
