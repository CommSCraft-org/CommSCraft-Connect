//! The own screen for sharing it (function 43): on Linux the desktop portal's capture
//! (`commscraft-screen-capture`); on Windows and macOS nothing can be captured yet, so no
//! [`Capture`] exists there and a share is refused with the reason.

#[cfg(target_os = "linux")]
pub use commscraft_screen_capture::{Capture, Switch};

/// A capture: none exists on this platform yet.
#[cfg(not(target_os = "linux"))]
pub enum Capture {}

/// The switch of a split capture: none exists on this platform yet.
#[cfg(not(target_os = "linux"))]
pub enum Switch {}

/// Starts the capture the user picks in the ScreenCast portal, or with `remote` in the
/// RemoteDesktop portal (keyboard and pointer for a viewer in control). A PipeWire node in
/// `COMMSCRAFT_SCREEN_NODE` skips the dialog (tests with a video test source; no input then).
#[cfg(target_os = "linux")]
pub fn start(remote: bool) -> Result<Capture, String> {
    use commscraft_screen_capture as sc;
    let node = std::env::var("COMMSCRAFT_SCREEN_NODE")
        .ok()
        .and_then(|n| n.trim().parse::<u32>().ok());
    match node {
        Some(node) => sc::start(sc::Source::Node(node)),
        None if remote => sc::start_remote_portal(true),
        None => sc::start_portal(true),
    }
    .map_err(|e| e.to_string())
}

/// Refused: sharing the screen is not there yet on this platform.
#[cfg(not(target_os = "linux"))]
pub fn start(_remote: bool) -> Result<Capture, String> {
    Err("sharing the screen is not available on this platform yet".into())
}
