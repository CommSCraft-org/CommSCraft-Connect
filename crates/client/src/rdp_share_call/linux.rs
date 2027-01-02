//! Sharing the own screen on Linux: the RemoteDesktop portal's capture, whose session also
//! carries the viewer's keyboard and pointer. The session itself is in `session.rs`; the
//! shared types and the documentation are in the parent module.

use std::time::Duration;

use commscraft_rdp_share::{self as rs, inject};
use commscraft_screen_capture as sc;

use super::session::{Desktop, Ended, Frame};

/// The portal's capture as the session's desktop.
pub(super) struct Portal(sc::Capture);

/// The desktop for the share; made in the share's thread.
pub(super) fn open(capture: sc::Capture) -> Result<Portal, String> {
    Ok(Portal(capture))
}

fn format_of(p: sc::Pixels) -> Option<rs::Format> {
    match p {
        // A shared window comes with alpha (GNOME); the planes sent have no alpha
        // ([MS-RDPEGDI] §2.2.2.5.1 without the alpha plane), so the fourth byte is unused.
        sc::Pixels::Bgrx | sc::Pixels::Bgra => Some(rs::Format::Bgrx),
        sc::Pixels::Rgbx | sc::Pixels::Rgba => Some(rs::Format::Rgbx),
        sc::Pixels::Yuy2 => None,
    }
}

fn frame(f: sc::Frame) -> Frame {
    Frame {
        width: f.width,
        height: f.height,
        stride: f.stride,
        format: format_of(f.pixels),
        data: f.data,
    }
}

impl Desktop for Portal {
    fn next(&mut self, wait: Duration) -> Result<Option<Frame>, Ended> {
        super::session::next(&self.0.frames, wait).map(|f| f.map(frame))
    }

    fn newest(&mut self) -> Result<Option<Frame>, Ended> {
        super::session::newest(&self.0.frames).map(|f| f.map(frame))
    }

    fn takes_input(&self) -> bool {
        self.0
            .remote()
            .is_some_and(|r| r.devices() != (false, false))
    }

    /// Puts the mapped input on the desktop through the portal; the first error is reported.
    fn apply(&mut self, list: &[inject::DesktopInput], frame: (u32, u32)) -> Option<String> {
        let remote = self.0.remote()?;
        for e in list {
            let r = match *e {
                inject::DesktopInput::PointerTo { x, y } => remote.pointer_to(x, y, frame),
                inject::DesktopInput::Button { code, down } => remote.button(code, down),
                inject::DesktopInput::Axis { vertical, steps } => remote.axis(vertical, steps),
                inject::DesktopInput::Key { code, down } => remote.key(code, down),
                inject::DesktopInput::Keysym { sym, down } => remote.keysym(sym, down),
            };
            if let Err(e) = r {
                return Some(e.to_string());
            }
        }
        None
    }
}
