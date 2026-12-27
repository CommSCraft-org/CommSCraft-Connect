//! The client runtime shared by the command-line tool and the desktop client: discovery with
//! the trust model and the endpoint ID (`setup`), the media thread of a call (`calls`),
//! ringing, notification sounds and music on hold (`cues`), and the address book web service
//! (`directory`), the video of a call with its sandboxed window process (`video_call`,
//! `video_window`), viewing a window shared over RDP (`rdp_call`) and the content of a meeting
//! (`meeting_content`). These are adapters with threads, devices and sockets; the protocol state
//! machines stay in their own crates.
//!
//! Windows and macOS (being ported): audio calls, sign-in, chat, presence, meetings and their
//! content build there; video, screen sharing, the Opus codec (both through FFmpeg) and live
//! captions (in the sandboxed helper process) are Linux only for now, and `captions` and
//! `opus` say so (nothing to switch on, no Opus offered).

pub mod address_book;
pub mod auth_policy;
pub mod backlog;
pub mod calls;
#[cfg(target_os = "linux")]
pub mod captions;
pub mod cues;
pub mod directory;
pub mod dl_cache;
pub mod e2ee_member;
pub mod exchange;
pub mod file_call;
#[cfg(target_os = "linux")]
pub mod infer;
pub mod meeting_content;
pub mod models;
pub mod openh264;
#[cfg(target_os = "linux")]
pub mod opus;
pub mod photos;
pub use commscraft_private_file as private_file;
pub mod quality;
#[cfg(target_os = "linux")]
pub mod rdp_call;
#[cfg(target_os = "linux")]
pub mod rdp_share_call;
pub mod recording;
pub mod setup;
pub mod signin;
pub mod tlsdsk;
pub mod transcript;
pub mod transfer;
pub mod ucwa;
#[cfg(target_os = "linux")]
pub mod video_call;
#[cfg(target_os = "linux")]
pub mod video_split;
#[cfg(target_os = "linux")]
pub mod video_window;
pub mod voice;
pub mod web_token;
pub mod xdg;

/// Live captions on Windows and macOS: not there yet (the recognizer runs in the sandboxed
/// helper process of Linux).
#[cfg(not(target_os = "linux"))]
pub mod captions {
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
}

/// Opus on Windows and macOS: not offered yet (its codec is FFmpeg's).
#[cfg(not(target_os = "linux"))]
pub mod opus {
    pub fn enable() {}
}
