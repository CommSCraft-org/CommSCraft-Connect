//! Live captions of a call (MCE-04, local): what the other side says, written out on this
//! device with Whisper. The interfaces switch captions on or off for the process; each call's
//! media thread feeds its playout into a [`Feed`]. The model itself runs in a sandboxed helper
//! process ([`crate::infer`]): a feed sends its audio there as a numbered stream and gets the
//! captions back.
//!
//! Nothing is sent elsewhere or stored here: the text goes to the interface only (and to a
//! transcript the participants agreed to). Without the model files the helper says once where
//! they belong.
//!
//! Runs on Linux; on Windows and macOS the stand-in keeps captions switched off (being ported).

// The platform's part: Linux, or the stand-in that says what is not there yet.
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(not(target_os = "linux"))]
mod unsupported;
#[cfg(not(target_os = "linux"))]
pub use unsupported::*;
