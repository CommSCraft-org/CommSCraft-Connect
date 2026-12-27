//! The own screen for sharing it (function 43): on Linux the desktop portal's capture
//! (`commscraft-screen-capture`); on Windows and macOS nothing can be captured yet, so no
//! [`Capture`] exists there and a share is refused with the reason.

// The platform's part: Linux, or the stand-in that says what is not there yet.
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(not(target_os = "linux"))]
mod unsupported;
#[cfg(not(target_os = "linux"))]
pub use unsupported::*;
