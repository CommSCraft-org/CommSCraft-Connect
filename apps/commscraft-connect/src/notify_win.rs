//! Desktop notifications on Windows: the system's toast notifications (WinRT
//! `Windows.UI.Notifications`: `ToastNotificationManager.CreateToastNotifier(appId)`,
//! `ToastNotification` with its `Activated` and `Dismissed` events, `ToastNotifier.Hide`),
//! through Microsoft's windows-rs and its safe projections. A program without a package names
//! itself by an application user model ID registered under
//! `HKCU\Software\Classes\AppUserModelId` (display name and icon); the toasts' buttons reach the
//! running process through the events (no COM activator: a click while CommSCraft is not running
//! starts nothing).
//!
//! Security by design: one thread of its own; the toast is built as XML from escaped text, so a
//! message cannot add elements; only the title, a short text and fixed action IDs are shown;
//! events are matched to the toasts this thread made, by the tag it gave them.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::time::Duration;

use windows::core::{IInspectable, Interface, Ref, HSTRING};

use commscraft_xml::escape;
use windows::Data::Xml::Dom::XmlDocument;
use windows::Foundation::TypedEventHandler;
use windows::UI::Notifications::{
    NotificationSetting, ToastActivatedEventArgs, ToastDismissalReason, ToastDismissedEventArgs,
    ToastNotification, ToastNotificationManager, ToastNotifier,
};

use super::{Reply, Request, Show, DEFAULT_ACTION, MAX_BODY};

/// The application user model ID (a program without a package names itself so).
const APP_ID: &str = "CommSCraft.Connect";
/// Where it is registered (per user).
const APP_ID_KEY: &str = r"Software\Classes\AppUserModelId\CommSCraft.Connect";
/// Most toasts kept for closing them later (design); the oldest go first.
const MAX_KEPT: usize = 64;
/// Most buttons on a toast (the toast schema allows five).
const MAX_ACTIONS: usize = 5;
/// How often the notification setting is read again at the latest (design).
const SETTING_EVERY: Duration = Duration::from_secs(1);
/// The group of our toasts in the notification centre.
const GROUP: &str = "commscraft";

/// Registers the ID, creates the notifier and starts the thread; `None` without the system's
/// toast notifications. While they are off for CommSCraft, `off` is set and the interface shows
/// its own window.
pub(super) fn start(
    rx: Receiver<Request>,
    replies: Sender<Reply>,
    activated: Arc<AtomicBool>,
    off: Arc<AtomicBool>,
) -> Option<()> {
    register();
    // The notifier lives on the thread that uses it: it is bound to its creator's apartment
    // (a call from another thread fails with RPC_E_WRONG_THREAD).
    let (ready_tx, ready) = std::sync::mpsc::sync_channel::<bool>(1);
    std::thread::Builder::new()
        .name("notify".into())
        .spawn(move || {
            let Some(notifier) = notifier() else {
                let _ = ready_tx.send(false);
                return;
            };
            // Off at the start too is only a state: switched on later, the toasts follow.
            off.store(switched_off(&notifier), Ordering::Relaxed);
            let _ = ready_tx.send(true);
            requests(&notifier, &rx, &replies, &activated, &off);
        })
        .ok()?;
    ready.recv().ok()?.then_some(())
}

/// The notifier for our ID; `None` without WinRT's toast notifications.
fn notifier() -> Option<ToastNotifier> {
    ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(APP_ID)).ok()
}

/// Whether the toasts are read as off for CommSCraft (by the user, by policy, for all
/// programs). Only a setting read as off counts: for a program without a package the call may
/// fail (the setting is then not known; the toasts show).
fn switched_off(notifier: &ToastNotifier) -> bool {
    notifier
        .Setting()
        .is_ok_and(|s| s != NotificationSetting::Enabled)
}

/// The ID's display name and icon (the brand icon, written to the local data folder).
fn register() {
    let Ok(key) = windows_registry::CURRENT_USER.create(APP_ID_KEY) else {
        return;
    };
    let _ = key.set_string("DisplayName", "CommSCraft Connect");
    if let Some(icon) = icon_file() {
        let _ = key.set_string("IconUri", &icon);
    }
}

/// Writes the brand icon to the local data folder (once, or when it changed); its path, or
/// `None` if it cannot.
fn icon_file() -> Option<String> {
    let dir = commscraft_client::xdg::dir(commscraft_client::xdg::Kind::Data)?;
    std::fs::create_dir_all(&dir).ok()?;
    let file = dir.join("notification-icon.png");
    if std::fs::read(&file).ok().as_deref() != Some(crate::ICON) {
        std::fs::write(&file, crate::ICON).ok()?;
    }
    file.to_str().map(str::to_string)
}

fn requests(
    notifier: &ToastNotifier,
    rx: &Receiver<Request>,
    replies: &Sender<Reply>,
    activated: &Arc<AtomicBool>,
    off: &AtomicBool,
) {
    // Our toasts by tag, with whether they ring (a call: never pushed out by others).
    let mut kept: BTreeMap<u64, (ToastNotification, bool)> = BTreeMap::new();
    let mut held = Held::default();
    let history = ToastNotificationManager::History().ok();
    // Toasts of an earlier run: nothing would answer their buttons any more (and their tags
    // would meet ours).
    if let Some(h) = &history {
        let _ = h.ClearWithId(&HSTRING::from(APP_ID));
    }
    loop {
        // The setting is read again at least every `SETTING_EVERY`, so the interface's
        // choice between the toasts and its own window follows it.
        let r = match rx.recv_timeout(SETTING_EVERY) {
            Ok(r) => Some(r),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        let was_off = off.load(Ordering::Relaxed);
        let now_off = switched_off(notifier);
        off.store(now_off, Ordering::Relaxed);
        if was_off && !now_off {
            for s in held.take() {
                show(notifier, &mut kept, s, replies, activated);
            }
        }
        match r {
            Some(Request::Show(s)) if now_off => held.offer(s),
            Some(Request::Show(s)) => show(notifier, &mut kept, s, replies, activated),
            Some(Request::Close(tag)) => {
                held.close(tag);
                if let Some((toast, _)) = kept.remove(&tag) {
                    let _ = notifier.Hide(&toast);
                }
                // A toast that went to the notification centre stays there after `Hide`.
                if let Some(h) = &history {
                    let _ = h.RemoveGroupedTagWithId(
                        &HSTRING::from(tag.to_string()),
                        &HSTRING::from(GROUP),
                        &HSTRING::from(APP_ID),
                    );
                }
            }
            None => {}
        }
    }
}

/// Ringing calls that came while the toasts were off: shown once they are on again, unless
/// closed meanwhile (the interface showed them in its own window). Messages and invitations
/// are not held: they would come late, after the interface's own window showed them; a
/// ringing call is still open until its toast is closed.
#[derive(Default)]
struct Held(BTreeMap<u64, Show>);

impl Held {
    /// Keeps a ringing call (at most [`MAX_KEPT`], the oldest go first); anything else is let go.
    fn offer(&mut self, s: Show) {
        if !s.urgent {
            return;
        }
        self.0.insert(s.tag, s);
        while self.0.len() > MAX_KEPT {
            self.0.pop_first();
        }
    }

    /// The call was closed meanwhile: it is not shown later.
    fn close(&mut self, tag: u64) {
        self.0.remove(&tag);
    }

    /// The calls to show now, oldest first; none are kept.
    fn take(&mut self) -> impl Iterator<Item = Show> {
        std::mem::take(&mut self.0).into_values()
    }
}

/// Shows one toast and keeps it for closing; calls are never pushed out by others.
fn show(
    notifier: &ToastNotifier,
    kept: &mut BTreeMap<u64, (ToastNotification, bool)>,
    s: Show,
    replies: &Sender<Reply>,
    activated: &Arc<AtomicBool>,
) {
    let Some(toast) = toast(&s, replies, activated) else {
        return;
    };
    let shown = notifier.Show(&toast);
    if crate::session::verbose() {
        eprintln!(
            "notification {}: shown {:?}",
            s.tag,
            shown.as_ref().map_err(|e| e.code())
        );
    }
    if shown.is_ok() {
        kept.insert(s.tag, (toast, s.urgent));
        while kept.len() > MAX_KEPT {
            let Some(old) = kept.iter().find(|(_, (_, ring))| !ring).map(|(t, _)| *t) else {
                break;
            };
            kept.remove(&old);
        }
    }
}

/// One toast with its events.
fn toast(
    s: &Show,
    replies: &Sender<Reply>,
    activated: &Arc<AtomicBool>,
) -> Option<ToastNotification> {
    let doc = XmlDocument::new().ok()?;
    doc.LoadXml(&HSTRING::from(toast_xml(s))).ok()?;
    let toast = ToastNotification::CreateToastNotification(&doc).ok()?;
    let tag = s.tag;
    toast.SetTag(&HSTRING::from(tag.to_string())).ok()?;
    toast.SetGroup(&HSTRING::from(GROUP)).ok()?;
    let (tx, flag) = (replies.clone(), activated.clone());
    toast
        .Activated(&TypedEventHandler::new(
            move |_, args: Ref<IInspectable>| {
                let action = args
                    .as_ref()
                    .and_then(|a| a.cast::<ToastActivatedEventArgs>().ok())
                    .and_then(|a| a.Arguments().ok())
                    .map(|a| a.to_string_lossy())
                    .unwrap_or_else(|| DEFAULT_ACTION.to_string());
                if crate::session::verbose() {
                    eprintln!("notification {tag}: {action}");
                }
                // The interface brings its window to the front (`take_activated`).
                flag.store(true, Ordering::Relaxed);
                let _ = tx.send((tag, action));
                Ok(())
            },
        ))
        .ok()?;
    let tx = replies.clone();
    toast
        .Dismissed(&TypedEventHandler::new(
            move |_, args: Ref<ToastDismissedEventArgs>| {
                let by_user = args
                    .as_ref()
                    .and_then(|a| a.Reason().ok())
                    .is_some_and(|r| r == ToastDismissalReason::UserCanceled);
                if crate::session::verbose() {
                    eprintln!("notification {tag}: dismissed (by the user: {by_user})");
                }
                if by_user {
                    let _ = tx.send((tag, "closed".into()));
                }
                Ok(())
            },
        ))
        .ok()?;
    Some(toast)
}

/// The toast's XML (toast schema, template `ToastGeneric`): the title, the text, the buttons;
/// silent, since CommSCraft plays its own sounds; a ringing call as an incoming call, which
/// stays on screen until it is answered or declined.
fn toast_xml(s: &Show) -> String {
    let body: String = s.body.chars().take(MAX_BODY).collect();
    let mut x = format!(
        "<toast launch=\"{}\"{}><visual><binding template=\"ToastGeneric\"><text>{}</text><text>{}</text></binding></visual><audio silent=\"true\"/>",
        DEFAULT_ACTION,
        if s.urgent { " scenario=\"incomingCall\"" } else { "" },
        escape(&s.summary),
        escape(&body),
    );
    if !s.actions.is_empty() {
        x.push_str("<actions>");
        for (id, label) in s.actions.iter().take(MAX_ACTIONS) {
            let _ = write!(
                x,
                "<action content=\"{}\" arguments=\"{}\" activationType=\"foreground\"/>",
                escape(label),
                escape(id)
            );
        }
        x.push_str("</actions>");
    }
    x.push_str("</toast>");
    x
}

#[cfg(test)]
mod tests {
    use super::*;

    fn show(summary: &str, body: &str, actions: &[(&str, &str)], urgent: bool) -> Show {
        Show {
            tag: 1,
            summary: summary.into(),
            body: body.into(),
            actions: actions
                .iter()
                .map(|(a, l)| (a.to_string(), l.to_string()))
                .collect(),
            urgent,
        }
    }

    /// A message cannot add elements or attributes to the toast.
    #[test]
    fn the_text_cannot_change_the_toast() {
        let x = toast_xml(&show(
            "Eve <x/>",
            "</text><action arguments=\"answer\"/>\" & '\u{1}",
            &[],
            false,
        ));
        assert!(x.contains("<text>Eve &lt;x/&gt;</text>"));
        assert!(x.contains(
            "&lt;/text&gt;&lt;action arguments=&quot;answer&quot;/&gt;&quot; &amp; &apos;</text>"
        ));
        assert!(!x.contains("<actions>"));
        assert!(!x.contains('\u{1}'));
    }

    /// A call rings as an incoming call with its buttons; at most five.
    #[test]
    fn a_call_has_its_buttons() {
        let a = [
            ("answer", "Answer"),
            ("decline", "Decline"),
            ("a3", "3"),
            ("a4", "4"),
            ("a5", "5"),
            ("a6", "6"),
        ];
        let x = toast_xml(&show("Bob", "Call", &a, true));
        assert!(x.starts_with("<toast launch=\"default\" scenario=\"incomingCall\">"));
        assert!(x.contains(
            "<action content=\"Answer\" arguments=\"answer\" activationType=\"foreground\"/>"
        ));
        assert_eq!(x.matches("<action ").count(), MAX_ACTIONS);
        assert!(x.contains("<audio silent=\"true\"/>"));
    }

    /// While the toasts are off only ringing calls are held, at most `MAX_KEPT`, the oldest
    /// let go first; a closed one is not shown later, and taking them empties the store.
    #[test]
    fn only_ringing_calls_are_held_while_off() {
        let mut held = Held::default();
        held.offer(show("Bob", "message", &[], false));
        assert_eq!(held.take().count(), 0);
        for tag in 0..(MAX_KEPT as u64 + 3) {
            held.offer(Show {
                tag,
                ..show("Bob", "Call", &[], true)
            });
        }
        held.close(5);
        let tags: Vec<u64> = held.take().map(|s| s.tag).collect();
        assert_eq!(tags.len(), MAX_KEPT - 1);
        assert_eq!(tags.first(), Some(&3));
        assert!(!tags.contains(&5));
        assert_eq!(held.take().count(), 0);
    }

    /// The text is cut to its bound.
    #[test]
    fn the_text_is_bounded() {
        let x = toast_xml(&show("Bob", &"a".repeat(MAX_BODY * 3), &[], false));
        assert!(x.contains(&format!("<text>{}</text>", "a".repeat(MAX_BODY))));
        assert!(!x.contains(&"a".repeat(MAX_BODY + 1)));
    }
}
