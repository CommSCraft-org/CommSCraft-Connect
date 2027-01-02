//! The own screen for sharing it (function 43): the desktop portal's capture
//! (`commscraft-screen-capture`).
//!
//! Runs on Linux and on Windows (the desktop, a monitor or a window the user picks); on macOS
//! the stand-in refuses a share with the reason (being ported).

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

/// Windows without a picker (the terminal client): a single window (which a meeting that takes
/// a single application requires) is picked in the desktop client's share picker
/// ([`start_source`]); here it is refused with the reason, as is a window with control (which
/// takes the main monitor on Windows, [`start_control`]).
#[cfg(windows)]
pub fn start_window(remote: bool) -> Result<Capture, String> {
    if remote {
        return Err(windows::ONLY_MAIN.into());
    }
    Err("a single window is picked in the desktop client's share picker on Windows".into())
}
