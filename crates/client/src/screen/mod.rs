//! The own screen for sharing it (function 43): the desktop portal's capture
//! (`commscraft-screen-capture`).
//!
//! Runs on Linux and on Windows (the whole desktop through GDI); on macOS the stand-in refuses
//! a share with the reason (being ported).

// The platform's part: Linux, Windows, or the stand-in that says what is not there yet.
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;
#[cfg(not(any(target_os = "linux", windows)))]
mod unsupported;
#[cfg(not(any(target_os = "linux", windows)))]
pub use unsupported::*;

/// Windows shares the whole desktop only so far: a single window (which a meeting that takes a
/// single application requires) is refused with the reason.
#[cfg(windows)]
pub fn start_window(_remote: bool) -> Result<Capture, String> {
    Err("sharing a single window is not available on Windows yet".into())
}
