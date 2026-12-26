//! The client runtime shared by the command-line tool and the desktop client: discovery with
//! the trust model and the endpoint ID (`setup`), the media thread of a call (`calls`),
//! ringing, notification sounds and music on hold (`cues`), and the address book web service
//! (`directory`), the video of a call with its sandboxed window process (`video_call`,
//! `video_window`), viewing a window shared over RDP (`rdp_call`) and the content of a meeting
//! (`meeting_content`). These are adapters with threads, devices and sockets; the protocol state
//! machines stay in their own crates.

pub mod address_book;
pub mod auth_policy;
pub mod backlog;
pub mod calls;
pub mod captions;
pub mod cues;
pub mod directory;
pub mod dl_cache;
pub mod e2ee_member;
pub mod exchange;
pub mod file_call;
pub mod infer;
pub mod meeting_content;
pub mod models;
pub mod openh264;
pub mod opus;
pub mod photos;
pub mod private_file;
pub mod quality;
pub mod rdp_call;
pub mod rdp_share_call;
pub mod recording;
pub mod setup;
pub mod signin;
pub mod tlsdsk;
pub mod transcript;
pub mod transfer;
pub mod ucwa;
pub mod video_call;
pub mod video_split;
pub mod video_window;
pub mod voice;
pub mod web_token;
pub mod xdg;
