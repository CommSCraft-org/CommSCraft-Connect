//! The stand-in on Windows and macOS: no live captions yet (the recognizer runs in a sandboxed
//! helper process of Linux). Same signatures as `linux.rs`.

use std::sync::mpsc::Sender;

pub fn set_own(_: bool) {}
pub fn own() -> bool {
    false
}
pub fn set_translation(_: Option<&str>) {}
pub fn set_enabled(_: bool) {}
pub fn enabled() -> bool {
    false
}
pub fn set_language(_: Option<&str>) {}
pub fn available() -> bool {
    false
}

/// Takes the audio and writes nothing.
pub struct Feed;

impl Feed {
    pub fn new(_: Sender<Result<String, String>>) -> Self {
        Feed
    }
    pub fn own(_: Sender<Result<String, String>>) -> Self {
        Feed
    }
    pub fn feed(&mut self, _: &[i16], _: u32) {}
}
