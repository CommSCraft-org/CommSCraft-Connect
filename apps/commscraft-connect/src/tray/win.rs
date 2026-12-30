//! The notification area icon on Windows: `Shell_NotifyIconW` and its context menu through
//! `tray-icon` and `muda` (safe APIs over Win32). The icon's window lives on the thread that
//! adds it – the main thread, whose message loop (winit's, while the window runs and while it is
//! hidden behind the icon) delivers its clicks. A left click opens CommSCraft, the right button
//! opens the menu: open CommSCraft, the own status, notifications off, quit.
//!
//! Security by design: only the fixed menu IDs below are acted on (anything else is ignored);
//! the menu and the tool tip carry no contact data (the tool tip shows the own status only), and
//! the tool tip is cut to what the shell's field holds with its terminating NUL.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};

use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

use super::picture::{marked, Icon as Picture};
use super::{Entry, Shown, TrayEvent, STATUSES};

/// Menu item IDs (fixed; nothing else is acted on).
const ID_OPEN: &str = "open";
const ID_MUTE: &str = "mute";
const ID_QUIT: &str = "quit";
/// A status's ID: this prefix and its place in [`STATUSES`].
const ID_STATUS: &str = "status-";
/// The icon's size: the shell scales it down for the notification area (16 px at 100 %).
const SIZE: u32 = 32;
/// `NOTIFYICONDATAW::szTip` holds 128 UTF-16 units with the terminating NUL.
const TIP_UNITS: usize = 127;

/// The entry an ID stands for.
fn entry(id: &str) -> Option<Entry> {
    match id {
        ID_OPEN => Some(Entry::Open),
        ID_MUTE => Some(Entry::Mute),
        ID_QUIT => Some(Entry::Quit),
        // Exactly the IDs `start` gave the statuses (no `+4`, no `004`).
        _ => (0..STATUSES.len())
            .find(|i| id == format!("{ID_STATUS}{i}"))
            .map(Entry::Status),
    }
}

/// The tool tip: the program and the own status, cut to [`TIP_UNITS`] UTF-16 units on a
/// character boundary.
fn tip(s: &Shown) -> String {
    let mut out = String::new();
    let mut units = 0;
    for c in format!("CommSCraft Connect – {}", s.status_text).chars() {
        units += c.len_utf16();
        if units > TIP_UNITS {
            break;
        }
        out.push(c);
    }
    out
}

/// The icon with the dot of the own status (none while signed out).
fn picture(base: Option<&Picture>, s: &Shown) -> Option<tray_icon::Icon> {
    let rgba = marked(base?, SIZE, s.signed_in.then_some(s.presence))?;
    tray_icon::Icon::from_rgba(rgba, SIZE, SIZE).ok()
}

/// The running icon and the menu items whose labels and marks follow [`Shown`].
pub(super) struct Icon {
    tray: TrayIcon,
    open: MenuItem,
    statuses: Vec<CheckMenuItem>,
    mute: CheckMenuItem,
    quit: MenuItem,
    base: Option<Picture>,
    /// What the menu shows, read by the click handler (another thread may call it).
    shown: Arc<Mutex<Shown>>,
    /// A click toggled a mark (muda checks and unchecks on its own): set them again.
    stale: Arc<AtomicBool>,
}

/// Adds the icon and its menu; `None` if the shell refuses them.
pub(super) fn start(
    shown: Shown,
    icon: Option<(u32, u32, Vec<u8>)>,
) -> Option<(Receiver<TrayEvent>, Icon)> {
    let base = icon.map(|(w, h, rgba)| Picture { w, h, rgba });
    // Labels, marks, the tool tip and the picture come from `show` below.
    let open = MenuItem::with_id(ID_OPEN, "", true, None);
    let statuses: Vec<CheckMenuItem> = (0..STATUSES.len())
        .map(|i| CheckMenuItem::with_id(format!("{ID_STATUS}{i}"), "", false, false, None))
        .collect();
    let mute = CheckMenuItem::with_id(ID_MUTE, "", true, false, None);
    let quit = MenuItem::with_id(ID_QUIT, "", true, None);
    let menu = Menu::new();
    menu.append(&open).ok()?;
    menu.append(&PredefinedMenuItem::separator()).ok()?;
    for item in &statuses {
        menu.append(item).ok()?;
    }
    menu.append(&PredefinedMenuItem::separator()).ok()?;
    menu.append(&mute).ok()?;
    menu.append(&PredefinedMenuItem::separator()).ok()?;
    menu.append(&quit).ok()?;
    let tray = TrayIconBuilder::new()
        .with_id("commscraft-connect")
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .build()
        .ok()?;

    let (tx, events) = mpsc::channel();
    let shared = Arc::new(Mutex::new(shown.clone()));
    let shown_now = shown;
    let stale = Arc::new(AtomicBool::new(false));
    let (menu_tx, menu_shown, menu_stale) = (tx.clone(), shared.clone(), stale.clone());
    MenuEvent::set_event_handler(Some(Arc::new(move |e: MenuEvent| {
        menu_stale.store(true, Ordering::Relaxed);
        let chosen = menu_shown
            .lock()
            .ok()
            .and_then(|s| entry(e.id().as_ref())?.chosen(&s));
        if let Some(c) = chosen {
            let _ = menu_tx.send(c);
        }
    })));
    TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
        let left_click = matches!(
            e,
            TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } | TrayIconEvent::DoubleClick {
                button: MouseButton::Left,
                ..
            }
        );
        if left_click {
            let _ = tx.send(TrayEvent::Open);
        }
    }));
    let icon = Icon {
        tray,
        open,
        statuses,
        mute,
        quit,
        base,
        shown: shared,
        stale,
    };
    icon.show(shown_now);
    Some((events, icon))
}

impl Icon {
    /// After a click: the marks as [`Shown`] has them, whatever the click toggled.
    pub(super) fn refresh(&self) {
        if self.stale.swap(false, Ordering::Relaxed) {
            if let Some(s) = self.shown.lock().ok().map(|s| s.clone()) {
                self.show(s);
            }
        }
    }

    /// Brings the icon, its tool tip and its menu in line with `s`.
    pub(super) fn show(&self, s: Shown) {
        self.open.set_text(&s.open);
        for (i, (item, p)) in self.statuses.iter().zip(STATUSES).enumerate() {
            item.set_text(s.statuses.get(i).map_or("", String::as_str));
            item.set_enabled(s.signed_in);
            item.set_checked(s.signed_in && p == s.presence);
        }
        self.mute.set_text(&s.mute);
        self.mute.set_checked(s.muted);
        self.quit.set_text(&s.quit);
        let _ = self.tray.set_tooltip(Some(tip(&s)));
        let _ = self.tray.set_icon(picture(self.base.as_ref(), &s));
        if let Ok(mut shown) = self.shown.lock() {
            *shown = s;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commscraft_ui::model::Presence;

    fn shown(status_text: &str) -> Shown {
        Shown {
            presence: Presence::Away,
            muted: true,
            signed_in: true,
            open: "Open".into(),
            statuses: STATUSES.iter().map(|p| format!("{p:?}")).collect(),
            mute: "Mute".into(),
            quit: "Quit".into(),
            status_text: status_text.into(),
        }
    }

    #[test]
    fn only_the_fixed_menu_ids_are_acted_on() {
        assert_eq!(entry(ID_OPEN), Some(Entry::Open));
        assert_eq!(entry(ID_MUTE), Some(Entry::Mute));
        assert_eq!(entry(ID_QUIT), Some(Entry::Quit));
        assert_eq!(entry("status-4"), Some(Entry::Status(4)));
        let s = shown("Away");
        assert_eq!(
            entry("status-4").and_then(|e| e.chosen(&s)),
            Some(TrayEvent::Presence(Presence::Away))
        );
        assert_eq!(entry("status-9").and_then(|e| e.chosen(&s)), None);
        for bad in [
            "",
            "status-",
            "status--1",
            "status-x",
            "status-+4",
            "status-004",
            "status-06",
            "Open",
            "quit ",
            "1001",
        ] {
            assert_eq!(entry(bad).and_then(|e| e.chosen(&s)), None, "{bad:?}");
        }
    }

    #[test]
    fn the_tool_tip_fits_the_shell_field() {
        assert_eq!(tip(&shown("Away")), "CommSCraft Connect – Away");
        // Characters outside the BMP take two UTF-16 units each: never split, never over.
        for text in ["x".repeat(300), "😀".repeat(100)] {
            let t = tip(&shown(&text));
            assert!(t.encode_utf16().count() <= TIP_UNITS, "{t}");
            assert!(t.starts_with("CommSCraft Connect – "));
        }
    }

    #[test]
    fn the_icon_carries_the_status_dot() {
        let base = Picture {
            w: 64,
            h: 64,
            rgba: [10u8, 20, 30, 255].repeat(64 * 64),
        };
        assert!(picture(Some(&base), &shown("Away")).is_some());
        assert!(picture(None, &shown("Away")).is_none());
    }
}
