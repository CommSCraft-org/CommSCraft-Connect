//! Opus for calls (RFC 6716, RTP payload RFC 7587) through the system's FFmpeg: registered with
//! the media core once, if the FFmpeg has `libopus`. Offers then list Opus before the SfB
//! codecs; an SfB peer or server ignores it and answers with G.722 or G.711 as before.
//!
//! Diagnosis: `COMMSCRAFT_NO_OPUS=1` leaves Opus out (offers exactly as without it).
//!
//! Runs on Linux; on Windows and macOS the stand-in leaves Opus out (being ported).

// The platform's part: Linux, or the stand-in that says what is not there yet.
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(not(target_os = "linux"))]
mod unsupported;
#[cfg(not(target_os = "linux"))]
pub use unsupported::*;
