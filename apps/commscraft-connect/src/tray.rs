//! The notification area icon (Linux; none on Windows yet): a StatusNotifierItem (`org.kde.StatusNotifierItem`, the
//! freedesktop StatusNotifierItem specification) with its menu over DBusMenu
//! (`com.canonical.dbusmenu`), registered at the desktop's `org.kde.StatusNotifierWatcher`.
//! KDE Plasma, Xfce, Cinnamon, MATE, Budgie, LXQt and waybar host it; GNOME with the extension
//! "AppIndicator and KStatusNotifierItem Support". Without a host there is no icon and closing
//! the window quits as before.
//!
//! The menu: open CommSCraft, the own status, notifications off, quit. The icon is the owner's
//! tray icon (`assets/branding/tray`), symbolic so the host colours it for its panel; the own
//! status is an overlay dot where the host shows overlays (the tool tip names it everywhere).
//! Hosts that cannot read the icon file get the brand icon with the dot as pixmaps.
//!
//! Security by design: the item is registered with the connection's unique name (no
//! well-known name to own, so the Flatpak needs only `--talk-name=org.kde.StatusNotifierWatcher`);
//! only fixed menu IDs are acted on, anything else from the bus is ignored; the menu carries no
//! contact data (the tool tip shows the own status only).

use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};

use commscraft_ui::model::Presence;

// The StatusNotifierItem over D-Bus (Linux).
#[cfg(target_os = "linux")]
mod sni;

/// What the user chose in the icon's menu (or by clicking the icon).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub enum TrayEvent {
    Open,
    Presence(Presence),
    Mute(bool),
    Quit,
}

/// The statuses the menu offers, as the Windows client's status menu.
pub const STATUSES: [Presence; 6] = [
    Presence::Available,
    Presence::Busy,
    Presence::DoNotDisturb,
    Presence::BeRightBack,
    Presence::Away,
    Presence::Offline,
];

/// What the icon and its menu show.
#[derive(Debug, Clone, PartialEq)]
pub struct Shown {
    pub presence: Presence,
    pub muted: bool,
    pub signed_in: bool,
    /// Labels: open, the statuses (in [`STATUSES`] order), notifications off, quit.
    pub open: String,
    pub statuses: Vec<String>,
    pub mute: String,
    pub quit: String,
    /// The tool tip's text (the own status).
    pub status_text: String,
}

/// A running icon: what the user chose, and updates of what it shows.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct Tray {
    events: Mutex<Option<Receiver<TrayEvent>>>,
    updates: Mutex<Sender<Shown>>,
}

impl Tray {
    /// Registers the icon; `None` without a host (no watcher on the session bus).
    #[cfg(target_os = "linux")]
    pub fn start(shown: Shown, icon: Option<(u32, u32, Vec<u8>)>) -> Option<Tray> {
        let (events, updates) = sni::start(shown, icon)?;
        Some(Tray {
            events: Mutex::new(Some(events)),
            updates: Mutex::new(updates),
        })
    }

    /// No notification area icon on Windows yet: closing the window quits, as without a host.
    #[cfg(not(target_os = "linux"))]
    pub fn start(_: Shown, _: Option<(u32, u32, Vec<u8>)>) -> Option<Tray> {
        None
    }

    /// What the user chooses, for a thread of its own (the window may draw no frames while it
    /// is covered or closed); `None` after the first call.
    pub fn take_events(&self) -> Option<Receiver<TrayEvent>> {
        let mut slot = self.events.lock().ok()?;
        slot.take()
    }

    pub fn show(&self, s: Shown) {
        if let Ok(tx) = self.updates.lock() {
            let _ = tx.send(s);
        }
    }
}

pub type Shared = Arc<Tray>;
