//! The stand-in on Windows and macOS (the messages are in the parent module).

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
