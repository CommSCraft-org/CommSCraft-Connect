//! The notification area icon. On Linux a StatusNotifierItem (`org.kde.StatusNotifierItem`, the
//! freedesktop StatusNotifierItem specification) with its menu over DBusMenu
//! (`com.canonical.dbusmenu`), registered at the desktop's `org.kde.StatusNotifierWatcher`.
//! KDE Plasma, Xfce, Cinnamon, MATE, Budgie, LXQt and waybar host it; GNOME with the extension
//! "AppIndicator and KStatusNotifierItem Support". Without a host there is no icon and closing
//! the window quits as before. On Windows the shell's notification area (`Shell_NotifyIconW`
//! through `tray-icon`, see `win`).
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

use std::sync::mpsc::Receiver;
#[cfg(not(windows))]
use std::sync::mpsc::Sender;
use std::sync::Mutex;

use commscraft_ui::model::Presence;

// The icon's pictures (both platforms).
#[cfg(any(target_os = "linux", windows))]
mod picture;
// The StatusNotifierItem over D-Bus (Linux).
#[cfg(target_os = "linux")]
mod sni;
// The shell's notification area (Windows).
#[cfg(windows)]
mod win;

/// What the user chose in the icon's menu (or by clicking the icon).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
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

/// An entry of the menu, as both platforms number it; only these are acted on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
enum Entry {
    Open,
    /// The status at this place in [`STATUSES`].
    Status(usize),
    Mute,
    Quit,
}

#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
impl Entry {
    /// What a click on the entry means while the menu shows `s`: a status only while signed
    /// in, and only one of [`STATUSES`].
    fn chosen(self, s: &Shown) -> Option<TrayEvent> {
        match self {
            Entry::Open => Some(TrayEvent::Open),
            Entry::Mute => Some(TrayEvent::Mute(!s.muted)),
            Entry::Quit => Some(TrayEvent::Quit),
            Entry::Status(i) => STATUSES
                .get(i)
                .filter(|_| s.signed_in)
                .map(|p| TrayEvent::Presence(*p)),
        }
    }
}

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
#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
pub struct Tray {
    events: Mutex<Option<Receiver<TrayEvent>>>,
    /// The icon's own thread takes the updates (Linux).
    #[cfg(not(windows))]
    updates: Mutex<Sender<Shown>>,
    /// The icon itself, on the main thread whose message loop serves it (Windows).
    #[cfg(windows)]
    icon: win::Icon,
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

    /// Adds the icon to the notification area; `None` if the shell refuses it. Called on the
    /// main thread, as the icon's window lives in its message loop.
    #[cfg(windows)]
    pub fn start(shown: Shown, icon: Option<(u32, u32, Vec<u8>)>) -> Option<Tray> {
        let (events, icon) = win::start(shown, icon)?;
        Some(Tray {
            events: Mutex::new(Some(events)),
            icon,
        })
    }

    /// No notification area icon elsewhere yet: closing the window quits, as without a host.
    #[cfg(not(any(target_os = "linux", windows)))]
    pub fn start(_: Shown, _: Option<(u32, u32, Vec<u8>)>) -> Option<Tray> {
        None
    }

    /// What the user chooses, for a thread of its own (the window may draw no frames while it
    /// is covered or closed); `None` after the first call.
    pub fn take_events(&self) -> Option<Receiver<TrayEvent>> {
        let mut slot = self.events.lock().ok()?;
        slot.take()
    }

    #[cfg(not(windows))]
    pub fn show(&self, s: Shown) {
        if let Ok(tx) = self.updates.lock() {
            let _ = tx.send(s);
        }
    }

    #[cfg(windows)]
    pub fn show(&self, s: Shown) {
        self.icon.show(s);
    }
}

/// The icon as the app keeps it; on Windows it stays on the main thread.
#[cfg(not(windows))]
pub type Shared = std::sync::Arc<Tray>;
#[cfg(windows)]
pub type Shared = std::rc::Rc<Tray>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn menu_entries_map_to_choices() {
        let s = Shown {
            presence: Presence::Busy,
            muted: false,
            signed_in: true,
            open: "Open".into(),
            statuses: STATUSES.iter().map(|p| format!("{p:?}")).collect(),
            mute: "Mute".into(),
            quit: "Quit".into(),
            status_text: "Busy".into(),
        };
        assert_eq!(Entry::Open.chosen(&s), Some(TrayEvent::Open));
        assert_eq!(Entry::Mute.chosen(&s), Some(TrayEvent::Mute(true)));
        assert_eq!(Entry::Quit.chosen(&s), Some(TrayEvent::Quit));
        assert_eq!(
            Entry::Status(2).chosen(&s),
            Some(TrayEvent::Presence(Presence::DoNotDisturb))
        );
        assert_eq!(Entry::Status(STATUSES.len()).chosen(&s), None);
        let out = Shown {
            signed_in: false,
            ..s
        };
        assert_eq!(Entry::Status(0).chosen(&out), None);
    }
}
