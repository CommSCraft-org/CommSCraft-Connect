//! The stand-in on macOS: nothing can be captured yet, so no [`Capture`] exists and a
//! share is refused with the reason. Same signatures as `linux.rs`.

/// A capture: none exists on this platform yet.
pub enum Capture {}

/// The switch of a split capture: none exists on this platform yet.
pub enum Switch {}

/// Refused: sharing the screen is not there yet on this platform.
pub fn start(_remote: bool) -> Result<Capture, String> {
    Err("sharing the screen is not available on this platform yet".into())
}

/// Refused: sharing a window is not there yet on this platform.
pub fn start_window(_remote: bool) -> Result<Capture, String> {
    Err("sharing a window is not available on this platform yet".into())
}
