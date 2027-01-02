//! Desktop notifications. Linux: over the session bus, the Desktop Notifications Specification 1.2
//! (`org.freedesktop.Notifications`: `Notify`, `CloseNotification`, the signals `ActionInvoked`,
//! `ActivationToken` and `NotificationClosed`) – the standard notification service of Linux desktops, which a
//! Flatpak reaches with `--talk-name=org.freedesktop.Notifications`. Next to the notification
//! area icon (`tray`). Windows: the system's toast notifications (`win`); elsewhere the
//! interface shows its own window.
//!
//! Security by design: two threads of their own; only the title, a short text and fixed action
//! IDs leave the process (the text is the start of the newest message, as the toast of the
//! Windows client shows it); the service's signals are matched to the IDs we got back, anything
//! else is ignored.

use std::collections::HashMap;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};

#[cfg(target_os = "linux")]
use futures_lite::StreamExt;

#[cfg(target_os = "linux")]
const DEST: &str = "org.freedesktop.Notifications";
#[cfg(target_os = "linux")]
const PATH: &str = "/org/freedesktop/Notifications";
/// The text of a message notification is cut to this many characters (design).
#[cfg(any(target_os = "linux", windows))]
const MAX_BODY: usize = 200;

/// A notification to show.
#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
pub struct Show {
    pub tag: u64,
    pub summary: String,
    pub body: String,
    /// Action ID and label.
    pub actions: Vec<(String, String)>,
    pub urgent: bool,
}

#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
enum Request {
    Show(Show),
    Close(u64),
}

/// What happened to a notification: an action (or `default`), or `closed` by the user.
pub type Reply = (u64, String);

#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
pub struct Notifier {
    tx: Mutex<Sender<Request>>,
    replies: Mutex<Receiver<Reply>>,
    /// Set when an action on one of our notifications brought the window to the front with
    /// its activation token (signal `ActivationToken`, sent before `ActionInvoked`).
    activated: Arc<std::sync::atomic::AtomicBool>,
    /// Set while the system has the notifications off for CommSCraft (Windows, read before
    /// each toast): the interface then shows its own window.
    off: Arc<std::sync::atomic::AtomicBool>,
}

// The system's toast notifications (Windows).
#[cfg(windows)]
#[path = "notify_win.rs"]
mod win;

/// The service's IDs of our notifications, and ours for them.
#[cfg(target_os = "linux")]
type Ids = Arc<Mutex<HashMap<u32, u64>>>;

impl Notifier {
    /// Connects to the notification service; `None` without one (the interface then shows its
    /// own window).
    #[cfg(target_os = "linux")]
    pub fn start() -> Option<Notifier> {
        let conn = futures_lite::future::block_on(async {
            let c = zbus::Connection::session().await.ok()?;
            c.call_method(Some(DEST), PATH, Some(DEST), "GetServerInformation", &())
                .await
                .ok()?;
            Some(c)
        })?;
        let ids: Ids = Arc::new(Mutex::new(HashMap::new()));
        let (tx, rx) = std::sync::mpsc::channel::<Request>();
        let (reply_tx, replies) = std::sync::mpsc::channel::<Reply>();
        let activated = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let activated1 = activated.clone();
        let (c1, ids1) = (conn.clone(), ids.clone());
        std::thread::Builder::new()
            .name("notify".into())
            .spawn(move || requests(&c1, &ids1, &rx))
            .ok()?;
        std::thread::Builder::new()
            .name("notify-signals".into())
            .spawn(move || {
                futures_lite::future::block_on(signals(&conn, &ids, &reply_tx, &activated1))
            })
            .ok()?;
        Some(Notifier {
            tx: Mutex::new(tx),
            replies: Mutex::new(replies),
            activated,
            off: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }

    /// The system's toast notifications; `None` without them. While they are off for
    /// CommSCraft, [`Self::shows`] is false and the interface shows its own window.
    #[cfg(windows)]
    pub fn start() -> Option<Notifier> {
        let (tx, rx) = std::sync::mpsc::channel::<Request>();
        let (reply_tx, replies) = std::sync::mpsc::channel::<Reply>();
        let activated = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let off = Arc::new(std::sync::atomic::AtomicBool::new(false));
        win::start(rx, reply_tx, activated.clone(), off.clone())?;
        Some(Notifier {
            tx: Mutex::new(tx),
            replies: Mutex::new(replies),
            activated,
            off,
        })
    }

    /// No notification service here: the interface shows its own window.
    #[cfg(not(any(target_os = "linux", windows)))]
    pub fn start() -> Option<Notifier> {
        None
    }

    pub fn show(&self, s: Show) {
        if let Ok(tx) = self.tx.lock() {
            let _ = tx.send(Request::Show(s));
        }
    }

    pub fn close(&self, tag: u64) {
        if let Ok(tx) = self.tx.lock() {
            let _ = tx.send(Request::Close(tag));
        }
    }

    /// Whether the system shows our notifications (false while they are off for CommSCraft).
    pub fn shows(&self) -> bool {
        !self.off.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Whether a notification brought the window to the front since the last call.
    pub fn take_activated(&self) -> bool {
        self.activated
            .swap(false, std::sync::atomic::Ordering::Relaxed)
    }

    /// What happened to our notifications since the last call.
    pub fn replies(&self) -> Vec<Reply> {
        self.replies
            .lock()
            .map(|r| r.try_iter().take(16).collect())
            .unwrap_or_default()
    }
}

#[cfg(target_os = "linux")]
fn requests(conn: &zbus::Connection, ids: &Ids, rx: &Receiver<Request>) {
    while let Ok(r) = rx.recv() {
        match r {
            Request::Show(s) => {
                let body: String = s.body.chars().take(MAX_BODY).collect();
                let actions: Vec<&str> = s
                    .actions
                    .iter()
                    .flat_map(|(id, label)| [id.as_str(), label.as_str()])
                    .collect();
                let mut hints: HashMap<&str, zbus::Variant<'_>> = HashMap::new();
                // Urgency 2 (critical) keeps a ringing call on screen until it is answered.
                hints.insert(
                    "urgency",
                    zbus::Variant::from(if s.urgent { 2u8 } else { 1u8 }),
                );
                hints.insert(
                    "category",
                    zbus::Variant::from(if s.urgent { "call" } else { "im.received" }),
                );
                hints.insert(
                    "desktop-entry",
                    zbus::Variant::from("io.github.CommSCraft_org.Connect"),
                );
                let args = (
                    "CommSCraft Connect",
                    0u32,
                    "io.github.CommSCraft_org.Connect",
                    s.summary.as_str(),
                    body.as_str(),
                    actions,
                    hints,
                    -1i32,
                );
                let call = conn.call_method(Some(DEST), PATH, Some(DEST), "Notify", &args);
                let id = futures_lite::future::block_on(call)
                    .ok()
                    .and_then(|m| m.body().deserialize::<u32>().ok());
                if let (Some(id), Ok(mut map)) = (id, ids.lock()) {
                    map.insert(id, s.tag);
                }
            }
            Request::Close(tag) => {
                let id = ids.lock().ok().and_then(|mut map| {
                    let id = map.iter().find(|(_, t)| **t == tag).map(|(i, _)| *i)?;
                    map.remove(&id);
                    Some(id)
                });
                if let Some(id) = id {
                    let call =
                        conn.call_method(Some(DEST), PATH, Some(DEST), "CloseNotification", &id);
                    let _ = futures_lite::future::block_on(call);
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
async fn signals(
    conn: &zbus::Connection,
    ids: &Ids,
    tx: &Sender<Reply>,
    activated: &std::sync::atomic::AtomicBool,
) {
    let Ok(rule) = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .interface(DEST)
        .path(PATH)
        .build()
    else {
        return;
    };
    let Ok(mut stream) = zbus::MessageStream::for_match_rule(rule, conn, None).await else {
        return;
    };
    while let Some(Ok(m)) = stream.next().await {
        let member = m
            .header()
            .member()
            .map(|n| n.to_string())
            .unwrap_or_default();
        match member.as_str() {
            "ActionInvoked" => {
                let Ok((id, action)) = m.body().deserialize::<(u32, String)>() else {
                    continue;
                };
                let tag = ids.lock().ok().and_then(|map| map.get(&id).copied());
                if let Some(tag) = tag {
                    let _ = tx.send((tag, action));
                }
            }
            "ActivationToken" => {
                let Ok((id, t)) = m.body().deserialize::<(u32, String)>() else {
                    continue;
                };
                let ours = ids.lock().is_ok_and(|map| map.contains_key(&id));
                if ours && commscraft_wayland_activation::token_ok(&t) {
                    // At once, here: the window's own frame loop stands still while it is
                    // covered.
                    let r = commscraft_wayland_activation::global().activate(&t);
                    if std::env::var_os("COMMSCRAFT_VERBOSE").is_some() {
                        eprintln!("notification: activation with the token: {r:?}");
                    }
                    if r.is_ok() {
                        activated.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }
            "NotificationClosed" => {
                let Ok((id, reason)) = m.body().deserialize::<(u32, u32)>() else {
                    continue;
                };
                let tag = ids.lock().ok().and_then(|mut map| map.remove(&id));
                // Reason 2: dismissed by the user (the others: expired, closed by us, other).
                if let (Some(tag), 2) = (tag, reason) {
                    let _ = tx.send((tag, "closed".into()));
                }
            }
            _ => {}
        }
    }
}

/// What the interface tells the session worker for its notifications: when it last drew a frame
/// (a hidden, minimised or locked window gets none under Wayland) and whether message
/// notifications are off (option, or quiet while Do Not Disturb).
#[derive(Clone)]
pub struct UiState {
    pub last_frame_ms: Arc<std::sync::atomic::AtomicU64>,
    /// The session of the conversation in front in a focused window (`NO_SESSION`: none). As
    /// in the Windows client, a new message alerts unless its conversation is that one.
    pub seen_session: Arc<std::sync::atomic::AtomicU64>,
    pub messages_quiet: Arc<std::sync::atomic::AtomicBool>,
    /// "Notifications off" in the notification area icon's menu: no notifications for
    /// messages and invitations (calls still ring and show).
    pub muted: Arc<std::sync::atomic::AtomicBool>,
}

/// A window that drew no frame for this long is taken as not seen (design).
const UNSEEN_MS: u64 = 3000;

/// Most 1:1 conversations whose peer is kept for message notifications (design).
const MAX_PEERS: usize = 1000;

/// No conversation in front in a focused window.
pub const NO_SESSION: u64 = u64::MAX;

/// Whether the user sees this session's conversation: the window drew a frame lately and the
/// conversation is the one in front in a focused window. Frames alone do not tell: presence
/// updates repaint the windows all the time while they lie behind others (many contacts).
fn conversation_seen(last_frame_ms: u64, now_ms: u64, seen_session: u64, session: u32) -> bool {
    now_ms.saturating_sub(last_frame_ms) < UNSEEN_MS && seen_session == u64::from(session)
}

/// What a notification of the worker is about.
#[derive(Clone)]
enum About {
    Call(u32),
    Invitation(String),
    Text(u32),
}

/// What the user chose in a notification, for the worker to carry out.
pub enum Chosen {
    AnswerCall(u32),
    AnswerVideo(u32),
    ViewScreen(u32),
    HangUp(u32),
    Join(String),
    /// Show the conversation of this session.
    Open(u32),
}

/// The notifications of the session worker: it sees every event, so incoming calls and
/// invitations are shown – and answered – even while the window gets no frames; new messages
/// while the window is not seen.
pub struct WorkerNotes {
    notifier: Arc<Notifier>,
    ui: UiState,
    t: &'static commscraft_ui::text::Texts,
    shown: HashMap<u64, About>,
    next: u64,
    /// Calls that offer video or share a screen (set after `CallStarted`).
    kinds: HashMap<u32, (bool, bool)>,
    /// The callers of ringing calls.
    callers: HashMap<u32, String>,
    /// The peers of 1:1 conversations (their messages carry no sender of their own).
    peers: HashMap<u32, String>,
}

fn short(uri: &str) -> String {
    uri.strip_prefix("sip:")
        .unwrap_or(uri)
        .chars()
        .take(80)
        .collect()
}

impl WorkerNotes {
    pub fn new(
        notifier: Arc<Notifier>,
        ui: UiState,
        t: &'static commscraft_ui::text::Texts,
    ) -> Self {
        WorkerNotes {
            notifier,
            ui,
            t,
            shown: HashMap::new(),
            next: 1,
            kinds: HashMap::new(),
            callers: HashMap::new(),
            peers: HashMap::new(),
        }
    }

    fn seen(&self, session: u32) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        conversation_seen(
            self.ui.last_frame_ms.load(Relaxed),
            now_ms(),
            self.ui.seen_session.load(Relaxed),
            session,
        )
    }

    fn show(
        &mut self,
        about: About,
        summary: String,
        body: String,
        actions: Vec<(&str, &str)>,
        urgent: bool,
    ) {
        if !matches!(about, About::Call(_))
            && self.ui.muted.load(std::sync::atomic::Ordering::Relaxed)
        {
            return;
        }
        let tag = self.next;
        self.next += 1;
        self.notifier.show(Show {
            tag,
            summary,
            body,
            actions: actions
                .into_iter()
                .map(|(a, l)| (a.to_string(), l.to_string()))
                .collect(),
            urgent,
        });
        self.shown.insert(tag, about);
    }

    fn close_where(&mut self, f: impl Fn(&About) -> bool) {
        let tags: Vec<u64> = self
            .shown
            .iter()
            .filter(|(_, a)| f(a))
            .map(|(t, _)| *t)
            .collect();
        for tag in tags {
            self.shown.remove(&tag);
            self.notifier.close(tag);
        }
    }

    /// Looks at one event of the worker.
    pub fn observe(&mut self, e: &commscraft_ui::model::AppEvent) {
        use commscraft_ui::model::{AppEvent, CallKind};
        let t = self.t;
        match e {
            AppEvent::CallStarted {
                id,
                peer,
                incoming: true,
                ..
            } => {
                let (video, screen) = self.kinds.get(id).copied().unwrap_or((false, false));
                self.callers.insert(*id, peer.clone());
                self.ring(*id, peer, video, screen);
            }
            AppEvent::CallOffersVideo { id } => {
                self.kinds.entry(*id).or_default().0 = true;
                self.reshow_call(*id);
            }
            AppEvent::CallKind { id, kind } => {
                self.kinds.entry(*id).or_default().1 = *kind == CallKind::Screen;
                self.reshow_call(*id);
            }
            AppEvent::CallConnected { id, .. } | AppEvent::CallEnded { id, .. } => {
                let id = *id;
                self.kinds.remove(&id);
                self.callers.remove(&id);
                self.close_where(|a| matches!(a, About::Call(c) if *c == id));
            }
            AppEvent::Invitation(inv) => {
                let body = if inv.subject.is_empty() {
                    t.invites_to_meeting.to_string()
                } else {
                    format!("{}: {}", t.invites_to_meeting, inv.subject)
                };
                self.show(
                    About::Invitation(inv.focus.clone()),
                    short(&inv.from),
                    body,
                    vec![("join", t.join), ("decline", t.decline)],
                    false,
                );
            }
            AppEvent::ConversationStarted { session, peer, .. } => {
                if self.peers.len() < MAX_PEERS {
                    self.peers.insert(*session, peer.clone());
                }
            }
            AppEvent::ConversationEnded { session } => {
                self.peers.remove(session);
            }
            AppEvent::Text {
                session,
                sender,
                text,
                ..
            } => {
                // 1:1 messages carry no sender of their own: the conversation's peer sent it.
                let Some(who) = sender.clone().or_else(|| self.peers.get(session).cloned()) else {
                    return;
                };
                let verbose = std::env::var_os("COMMSCRAFT_VERBOSE").is_some();
                let quiet = self
                    .ui
                    .messages_quiet
                    .load(std::sync::atomic::Ordering::Relaxed);
                if self.seen(*session) || quiet {
                    if verbose {
                        // Diagnosis: why a message raised no notification.
                        let why = if quiet {
                            "message alerts are off or quiet"
                        } else {
                            "its conversation is in front in a focused window"
                        };
                        eprintln!(
                            "notification: none for the message from {} ({why})",
                            short(&who)
                        );
                    }
                    return;
                }
                if verbose {
                    eprintln!("notification: message from {}", short(&who));
                }
                let session = *session;
                // One notification per conversation: the newest message replaces the last.
                self.close_where(|a| matches!(a, About::Text(s) if *s == session));
                self.show(
                    About::Text(session),
                    short(&who),
                    text.clone(),
                    vec![(DEFAULT_ACTION, t.open)],
                    false,
                );
            }
            _ => {}
        }
    }

    fn ring(&mut self, id: u32, peer: &str, video: bool, screen: bool) {
        let t = self.t;
        let what = if screen {
            t.screen_offered
        } else if video {
            t.incoming_video_call
        } else {
            t.incoming_call
        };
        let mut actions = Vec::new();
        if screen {
            actions.push(("screen", t.view_screen));
        } else {
            actions.push(("answer", t.answer));
            if video {
                actions.push(("video", t.answer_video));
            }
        }
        actions.push(("decline", t.decline));
        self.show(
            About::Call(id),
            short(peer),
            what.to_string(),
            actions,
            true,
        );
    }

    /// The call's kind became known after it started ringing: show it with the right buttons.
    fn reshow_call(&mut self, id: u32) {
        let shown = self
            .shown
            .values()
            .any(|a| matches!(a, About::Call(c) if *c == id));
        let Some(summary) = self.callers.get(&id).cloned().filter(|_| shown) else {
            return;
        };
        let (video, screen) = self.kinds.get(&id).copied().unwrap_or((false, false));
        self.close_where(|a| matches!(a, About::Call(c) if *c == id));
        self.ring(id, &summary, video, screen);
    }

    /// The actions chosen since the last call.
    pub fn chosen(&mut self) -> Vec<Chosen> {
        let replies = self.notifier.replies();
        let mut out = Vec::new();
        for (tag, action) in replies {
            let Some(about) = self.shown.get(&tag).cloned() else {
                continue;
            };
            if action == "closed" {
                self.shown.remove(&tag);
                continue;
            }
            let c = match (about, action.as_str()) {
                (About::Call(id), "answer") => Some(Chosen::AnswerCall(id)),
                (About::Call(id), "video") => Some(Chosen::AnswerVideo(id)),
                (About::Call(id), "screen") => Some(Chosen::ViewScreen(id)),
                (About::Call(id), "decline") => Some(Chosen::HangUp(id)),
                (About::Invitation(focus), "join") => Some(Chosen::Join(focus)),
                (About::Text(s), DEFAULT_ACTION) => Some(Chosen::Open(s)),
                _ => None,
            };
            self.shown.remove(&tag);
            out.extend(c);
        }
        out
    }
}

/// Milliseconds since the Unix epoch (for the last frame of the interface).
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The action of clicking a notification itself (Desktop Notifications Specification).
pub const DEFAULT_ACTION: &str = "default";

#[cfg(test)]
mod tests {
    use super::*;

    /// A message alert shows unless its conversation is in front in a focused window that
    /// drew lately.
    #[test]
    fn seen_needs_the_conversation_in_front() {
        assert!(conversation_seen(10_000, 11_000, 7, 7));
        assert!(
            !conversation_seen(10_000, 11_000, 8, 7),
            "another conversation in front"
        );
        assert!(
            !conversation_seen(10_000, 11_000, NO_SESSION, 7),
            "no window focused"
        );
        assert!(
            !conversation_seen(10_000, 20_000, 7, 7),
            "no frame for long: hidden"
        );
    }
}
