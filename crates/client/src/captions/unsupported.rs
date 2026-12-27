//! The stand-in on Windows and macOS: no live captions yet (the recognizer runs in a sandboxed
//! helper process of Linux). Same signatures as `linux.rs`.

use std::sync::mpsc::Sender;

/// Does nothing here.
pub fn set_own(_: bool) {}
/// Never on here.
pub fn own() -> bool {
    false
}
/// Does nothing here.
pub fn set_translation(_: Option<&str>) {}
/// Does nothing here.
pub fn set_enabled(_: bool) {}
/// Never on here.
pub fn enabled() -> bool {
    false
}
/// Does nothing here.
pub fn set_language(_: Option<&str>) {}
/// Never available here.
pub fn available() -> bool {
    false
}

/// Takes the audio and writes nothing.
pub struct Feed;

impl Feed {
    /// A feed that writes nothing.
    pub fn new(_: Sender<Result<String, String>>) -> Self {
        Feed
    }
    /// A feed that writes nothing.
    pub fn own(_: Sender<Result<String, String>>) -> Self {
        Feed
    }
    /// Drops the audio.
    pub fn feed(&mut self, _: &[i16], _: u32) {}
}
