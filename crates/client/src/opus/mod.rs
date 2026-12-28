//! Opus for calls (RFC 6716, RTP payload RFC 7587) through the system's FFmpeg: registered with
//! the media core once, if the FFmpeg has `libopus`. Offers then list Opus before the SfB
//! codecs; an SfB peer or server ignores it and answers with G.722 or G.711 as before.
//!
//! Diagnosis: `COMMSCRAFT_NO_OPUS=1` leaves Opus out (offers exactly as without it).
//!
//! Runs on Linux and Windows (the FFmpeg the program ships there); on macOS the stand-in leaves
//! Opus out (being ported).

// FFmpeg's Opus where the client has FFmpeg, or the stand-in that says what is not there yet.
#[cfg(any(target_os = "linux", windows))]
mod ffmpeg;
#[cfg(any(target_os = "linux", windows))]
pub use ffmpeg::*;
#[cfg(not(any(target_os = "linux", windows)))]
mod unsupported;
#[cfg(not(any(target_os = "linux", windows)))]
pub use unsupported::*;
