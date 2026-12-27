//! The stand-in on Windows and macOS: the own screen cannot be shared yet. Same signatures as
//! `linux.rs`.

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
