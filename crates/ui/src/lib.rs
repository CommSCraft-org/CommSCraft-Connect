//! CommSCraft's desktop interface (egui): theme, view model, views and demo fixtures.
//!
//! This crate draws state and reports intents; it has no protocol, network or file code. The
//! protocol core never depends on it. Adapters turn session events into [`model::AppEvent`]s and
//! [`app::UiIntent`]s into session commands.

#![warn(missing_docs)]

pub mod app;
pub mod content;
pub mod demo;
pub mod emoticons;
pub mod format;
pub mod model;
mod nav;
pub mod notes;
pub mod order;
pub mod remote_input;
pub mod slides;
pub mod spell;
pub mod text;
pub mod theme;
mod views;
pub mod widgets;

pub use app::{CommsUi, GlobalKey, ShareChoice, ShareKind, UiIntent};
/// Installs the Lucide icon font into font definitions (see `views::icons`).
pub use views::icons::install as install_icons;
pub use views::main_window::MAX_PINNED;

/// `name@domain` or `sip:name@domain` → `sip:name@domain` (the check of the sign-in form).
pub fn normalise_address(text: &str) -> Option<String> {
    views::chats::normalise_address(text)
}
