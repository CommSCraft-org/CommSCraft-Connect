//! The stand-in on Windows and macOS: the own screen cannot be shared over RDP yet. Same signatures as
//! `linux.rs`.

use std::net::IpAddr;
use std::sync::mpsc::Sender;

use super::{FromShare, ShareHandle};
use crate::screen::{Capture, Switch};

/// The share ends at once with the reason: sharing over RDP is not there yet on this platform
/// (`screen::start` refuses it already, so this is not reached).
pub fn spawn(
    id: u32,
    _: IpAddr,
    _: String,
    _: String,
    _: Capture,
    _: Option<Switch>,
    events: Sender<FromShare>,
) -> ShareHandle {
    let _ = events.send(FromShare::Ended(
        id,
        "sharing over RDP is not available on this platform yet".into(),
    ));
    ShareHandle {
        tx: std::sync::mpsc::channel().0,
    }
}
