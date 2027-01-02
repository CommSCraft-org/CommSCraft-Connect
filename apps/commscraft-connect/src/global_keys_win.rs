//! The global shortcuts for mute and push-to-talk on Windows (MCE-06): Ctrl+Shift+M and
//! Ctrl+Shift+Space, the same as the desktop portal is asked for on Linux, registered with the
//! system (`RegisterHotKey` through `global-hotkey`, tauri-apps, MIT or Apache-2.0; its Win32
//! calls stay inside it) while the user has them on. They count also while another window has
//! the focus; push-to-talk also reports the key's release. A shortcut another program holds
//! already is not taken (the shortcuts inside the window stay).
//!
//! Security by design: no keyboard hook – the system reports only these two key combinations,
//! nothing else typed anywhere is seen. The shortcuts live on the main thread (their hidden
//! window is served by winit's message loop there) and are given back to the system when the
//! user turns them off or the client ends.

use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Mutex, Once};

use commscraft_ui::GlobalKey;
use global_hotkey::hotkey::{Code, HotKey, Modifiers};
use global_hotkey::{GlobalHotKeyEvent, GlobalHotKeyManager, HotKeyState};

/// Where the system's events go while shortcuts are bound: the channel and the repaint of the
/// window (the library takes one event handler for the whole process, set once).
type Route = (Sender<GlobalKey>, crate::desktop::Repaint);
static ROUTE: Mutex<Option<Route>> = Mutex::new(None);
static HANDLER: Once = Once::new();

/// The bound shortcuts while kept; dropped, they are given back to the system.
pub struct GlobalKeys {
    manager: Option<GlobalHotKeyManager>,
    rx: Receiver<GlobalKey>,
}

impl GlobalKeys {
    /// Registers the two shortcuts (the descriptions are for the Linux portal's dialog; Windows
    /// shows none). Must run on the main thread.
    pub fn start(_mute: &str, _talk: &str, repaint: crate::desktop::Repaint) -> GlobalKeys {
        let (tx, rx) = std::sync::mpsc::channel();
        if let Ok(mut route) = ROUTE.lock() {
            *route = Some((tx, repaint));
        }
        HANDLER.call_once(|| {
            GlobalHotKeyEvent::set_event_handler(Some(|e: GlobalHotKeyEvent| {
                let Ok(route) = ROUTE.lock() else {
                    return;
                };
                let pressed = e.state() == HotKeyState::Pressed;
                if crate::session::verbose() {
                    // The shortcut's id and its state only.
                    eprintln!("global shortcut {}: pressed {pressed}", e.id());
                }
                if let (Some((tx, repaint)), Some(k)) = (route.as_ref(), key(e.id(), pressed)) {
                    if tx.send(k).is_ok() {
                        repaint();
                    }
                }
            }));
        });
        GlobalKeys {
            manager: bind().map_err(|e| eprintln!("global shortcuts: {e}")).ok(),
            rx,
        }
    }

    /// The shortcuts pressed or released since the last call.
    pub fn take(&self) -> Vec<GlobalKey> {
        self.rx.try_iter().take(64).collect()
    }
}

impl Drop for GlobalKeys {
    fn drop(&mut self) {
        // Each on its own: one that was never registered (another program holds it) does not
        // keep the other from being given back.
        if let Some(m) = self.manager.take() {
            for k in hotkeys() {
                let _ = m.unregister(k);
            }
        }
        if let Ok(mut route) = ROUTE.lock() {
            *route = None;
        }
    }
}

/// The shortcuts, registered; each that another program holds is left out with the reason.
fn bind() -> Result<GlobalHotKeyManager, String> {
    let manager = GlobalHotKeyManager::new().map_err(|e| e.to_string())?;
    for k in hotkeys() {
        if let Err(e) = manager.register(k) {
            eprintln!("global shortcuts: {k}: {e}");
        }
    }
    Ok(manager)
}

/// Mute and push-to-talk: Ctrl+Shift+M and Ctrl+Shift+Space (as asked of the Linux portal).
fn hotkeys() -> [HotKey; 2] {
    let mods = Modifiers::CONTROL | Modifiers::SHIFT;
    [
        HotKey::new(Some(mods), Code::KeyM),
        HotKey::new(Some(mods), Code::Space),
    ]
}

/// The key an event stands for: mute on its press, push-to-talk on its press and release.
fn key(id: u32, pressed: bool) -> Option<GlobalKey> {
    let [mute, talk] = hotkeys().map(|k| k.id());
    match (id, pressed) {
        (i, true) if i == mute => Some(GlobalKey::ToggleMute),
        (i, true) if i == talk => Some(GlobalKey::TalkDown),
        (i, false) if i == talk => Some(GlobalKey::TalkUp),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mute counts on its press only, push-to-talk on its press and release; other ids are
    /// not ours.
    #[test]
    fn events_map_to_keys() {
        let [m, t] = hotkeys().map(|k| k.id());
        assert_eq!(key(m, true), Some(GlobalKey::ToggleMute));
        assert_eq!(key(m, false), None);
        assert_eq!(key(t, true), Some(GlobalKey::TalkDown));
        assert_eq!(key(t, false), Some(GlobalKey::TalkUp));
        let other = (1..=2).map(|d| m.wrapping_add(d)).find(|i| *i != t);
        assert_eq!(other.and_then(|o| key(o, true)), None);
    }

    /// The two shortcuts are the ones asked of the Linux portal, and differ.
    #[test]
    fn the_shortcuts_are_ctrl_shift_m_and_space() {
        let [m, t] = hotkeys();
        assert_ne!(m.id(), t.id());
        for (k, key) in [(m, "keym"), (t, "space")] {
            let name = k.to_string().to_lowercase();
            assert!(name.contains("control") && name.contains("shift") && name.contains(key));
        }
    }
}
