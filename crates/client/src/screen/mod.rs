//! The own screen for sharing it (function 43): the desktop portal's capture
//! (`commscraft-screen-capture`).
//!
//! Runs on Linux; on Windows and macOS the stand-in refuses a share with the reason (being
//! ported).

// The platform's part: Linux, or the stand-in that says what is not there yet.
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(not(target_os = "linux"))]
mod unsupported;
#[cfg(not(target_os = "linux"))]
pub use unsupported::*;
