//! The desktop's global shortcuts for mute and push-to-talk (MCE-06): the XDG Desktop Portal
//! `org.freedesktop.portal.GlobalShortcuts` binds them after the user confirms them in the
//! desktop's own dialog, and reports them pressed and released also while another window has the
//! focus. Without the portal (or when the user declines) nothing happens; the shortcuts inside
//! the window stay.
//!
//! Security by design: the application never reads the keyboard outside its window; the desktop
//! only reports the two shortcuts the user confirmed. A thread of its own holds the portal
//! session and sends the events through a channel; it ends when the channel's receiver is gone.

use std::sync::mpsc::{Receiver, Sender};

use commscraft_ui::GlobalKey;

/// The shortcut's ids at the portal.
const MUTE: &str = "mute";
const TALK: &str = "push-to-talk";

/// The bound shortcuts while kept; dropped, the thread ends at the next event.
pub struct GlobalKeys {
    rx: Receiver<GlobalKey>,
}

impl GlobalKeys {
    /// Asks the desktop for the two shortcuts, with their descriptions in the user's language.
    pub fn start(mute: &str, talk: &str, repaint: crate::desktop::Repaint) -> GlobalKeys {
        let (tx, rx) = std::sync::mpsc::channel();
        let (mute, talk) = (mute.to_string(), talk.to_string());
        let _ = std::thread::Builder::new()
            .name("global-keys".into())
            .spawn(move || {
                if let Err(e) = futures_lite::future::block_on(run(&mute, &talk, &tx, &repaint)) {
                    eprintln!("global shortcuts: {e}");
                }
            });
        GlobalKeys { rx }
    }

    /// The shortcuts pressed or released since the last call.
    pub fn take(&self) -> Vec<GlobalKey> {
        self.rx.try_iter().take(64).collect()
    }
}

/// The key a shortcut id stands for, pressed (`true`) or released.
fn key(id: &str, pressed: bool) -> Option<GlobalKey> {
    match (id, pressed) {
        (MUTE, true) => Some(GlobalKey::ToggleMute),
        (TALK, true) => Some(GlobalKey::TalkDown),
        (TALK, false) => Some(GlobalKey::TalkUp),
        _ => None,
    }
}

async fn run(
    mute: &str,
    talk: &str,
    tx: &Sender<GlobalKey>,
    repaint: &crate::desktop::Repaint,
) -> Result<(), ashpd::Error> {
    use ashpd::desktop::global_shortcuts::{GlobalShortcuts, NewShortcut};
    use futures_lite::StreamExt;
    let proxy = GlobalShortcuts::new().await?;
    let session = proxy.create_session(Default::default()).await?;
    let shortcuts = [
        NewShortcut::new(MUTE, mute).preferred_trigger("CTRL+SHIFT+m"),
        NewShortcut::new(TALK, talk).preferred_trigger("CTRL+SHIFT+space"),
    ];
    proxy
        .bind_shortcuts(&session, &shortcuts, None, Default::default())
        .await?
        .response()?;
    let pressed = proxy
        .receive_activated()
        .await?
        .map(|a| key(a.shortcut_id(), true));
    let released = proxy
        .receive_deactivated()
        .await?
        .map(|d| key(d.shortcut_id(), false));
    let mut events = pressed.or(released);
    while let Some(event) = events.next().await {
        if let Some(k) = event {
            if tx.send(k).is_err() {
                break;
            }
            repaint();
        }
    }
    let _ = session.close().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortcut_ids_map_to_keys() {
        assert_eq!(key(MUTE, true), Some(GlobalKey::ToggleMute));
        assert_eq!(key(MUTE, false), None);
        assert_eq!(key(TALK, true), Some(GlobalKey::TalkDown));
        assert_eq!(key(TALK, false), Some(GlobalKey::TalkUp));
        assert_eq!(key("other", true), None);
    }
}
