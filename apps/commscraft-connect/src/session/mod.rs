//! The session adapter: one worker thread owns the SIP connection, the session engine and the
//! media threads of calls. The interface sends it [`ToWorker`] commands and receives typed
//! [`AppEvent`]s; nothing in the egui frame waits for the network.
//!
//! Security by design: TLS is always verified (system trust store); discovery uses only targets
//! in the user's SIP domain, domains the user trusts for this account in `~/.config/CommSCraft-Connect/trusted-domains.d/`,
//! or an Autodiscover target the user trusts in the dialog (remembered there);
//! the password goes into the registrar's wiped container at once; both queues are bounded.
//! Calls go only to SIP addresses chosen in the interface (no telephony).
//!
//! Where things are: this file holds the worker ([`Worker`], [`ToWorker`]), the session's state
//! (`Session`) and `run` (sign-in, then the session loop); `commands` what the interface asks
//! for, `events` what the engine reports, `media` the call threads, `content` meeting content,
//! `rooms`, `offline` (messages by mail), `trust` (questions to the user) and `convert` the
//! translations between the engine's and the interface's terms.

use commscraft_client::{
    calls, cues, file_call, meeting_content, rdp_call, rdp_share_call, setup, video_call,
};
use commscraft_net::{OsRandom, SipConnection, TlsClient};
use commscraft_presence as pres;
use commscraft_register::{Config as RegConfig, Password, Registrar};
use commscraft_session::{Command as C, Engine, Event as E, Output};
use commscraft_ui::app::SignIn;
use commscraft_ui::model::{
    AppEvent, Appointment, Busy, CallKind, Capabilities, Connection, Contact, ConvKey, Gate,
    Meeting, NoticeKind, Participant, Presence, Profile, Reason, RoomPost, ShareControl, Source,
    VideoState,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod commands;
mod content;
mod convert;
mod events;
mod media;
mod offline;
mod rooms;
mod trust;

pub use convert::*;

/// A running screen capture handed to the worker (the portal's dialog ran in the interface).
pub struct ScreenCapture(pub commscraft_screen_capture::Capture);

impl std::fmt::Debug for ScreenCapture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ScreenCapture")
    }
}

/// Commands from the interface (conversation keys already resolved where known).
#[derive(Debug)]
pub enum ToWorker {
    SetPresence(Presence),
    /// The user's location ("set your location"); empty clears it.
    SetLocation(String),
    /// Share the captured screen or window with `to` (function 43).
    ShareScreen {
        to: String,
        /// In a meeting: its conversation (the application sharing MCU), not a peer.
        conference: Option<u32>,
        capture: ScreenCapture,
    },
    StartConversation {
        key: ConvKey,
        peer: String,
    },
    SendText {
        key: ConvKey,
        session: Option<u32>,
        text: String,
    },
    /// High priority for a conversation's messages (kept for a conversation not started yet).
    SetUrgent {
        key: ConvKey,
        session: Option<u32>,
        urgent: bool,
    },
    Typing {
        key: ConvKey,
        session: Option<u32>,
        typing: bool,
    },
    EndConversation {
        key: ConvKey,
        session: Option<u32>,
    },
    StartGroup {
        invite: Vec<String>,
    },
    InviteToGroup {
        session: u32,
        peer: String,
    },
    JoinConference {
        focus: String,
    },
    RefreshMeetings,
    /// Schedule the own static meeting ([MS-CONFPRO] addConference static="true").
    CreateStaticMeeting,
    /// Share the captured screen with `to` over RDP, so the viewer may get control (function 43,
    /// side B).
    ShareRdp {
        to: String,
        capture: ScreenCapture,
    },
    /// Share the captured screen in meeting `conversation` over RDP to its application sharing
    /// MCU, so attendees may get control (function 43, [MS-CONFAS] v20240423 §3.2.5.1).
    ShareConferenceRdp {
        conversation: u32,
        capture: ScreenCapture,
    },
    /// The user's answer to the viewer's request for control of our screen.
    AnswerControl {
        call: u32,
        yes: bool,
    },
    /// Give the viewer control of our screen without a request, or take it back.
    GiveControl {
        call: u32,
        on: bool,
    },
    /// Grant the viewer's requests for control without asking (or ask again).
    AutoControl {
        call: u32,
        on: bool,
    },
    /// Ask for control of a screen shared with us over RDP, or give it back ([MS-RDPEMC]).
    RemoteControl {
        call: u32,
        on: bool,
    },
    /// Mouse and keyboard for that screen.
    RemoteInput {
        call: u32,
        input: Vec<rdp_call::RemoteInput>,
    },
    CallUser {
        peer: String,
    },
    AnswerCall {
        id: u32,
    },
    HangUp {
        id: u32,
    },
    Hold {
        id: u32,
        hold: bool,
    },
    Mute {
        id: u32,
        muted: bool,
    },
    /// Video into an active 1:1 audio call (`on`), or the call back to audio only.
    CallVideo {
        id: u32,
        on: bool,
    },
    /// Blind transfer (REFER) to an address.
    Transfer {
        id: u32,
        peer: String,
    },
    /// Address book search on the server (MS-DLX).
    Search {
        text: String,
    },
    /// A call with audio and video (function 28).
    VideoCall {
        peer: String,
    },
    AnswerVideo {
        id: u32,
    },
    /// Send this file to `to`.
    SendFile {
        to: String,
        path: std::path::PathBuf,
    },
    /// Take an offered file, or decline it / stop a transfer (the transfer's ID).
    FileDecision {
        id: u32,
        accept: bool,
    },
    /// View the screen or window someone shares (function 43).
    ViewScreen {
        id: u32,
    },
    /// The content of a meeting conversation (function 44).
    JoinContent {
        session: u32,
    },
    LeaveContent {
        session: u32,
    },
    Vote {
        session: u32,
        content: i64,
        choice: i64,
    },
    /// New meeting content; the content connection is joined first when needed.
    CreateContent {
        session: u32,
        content: commscraft_ui::content::NewContent,
    },
    /// Drawing on a whiteboard of the meeting content.
    Draw {
        session: u32,
        content: i64,
        draw: commscraft_ui::content::Draw,
    },
    /// A presentation read and encoded (by `commscraft-odp`), to present in an end-to-end
    /// meeting; the notes stay here.
    Present {
        session: u32,
        title: String,
        slides: Vec<commscraft_meeting_content::slides::Slide>,
        pictures: Vec<commscraft_meeting_content::slides::Picture>,
        notes: Vec<Vec<String>>,
    },
    /// The slide of a presentation shown to everybody.
    PresentSlide {
        session: u32,
        content: i64,
        at: usize,
    },
    /// The new text of shared notes (end-to-end meetings), edited from `version`.
    EditNote {
        session: u32,
        content: i64,
        version: u64,
        text: String,
    },
    /// Local settings the worker follows: the camera (empty: the default), sounds.
    Settings {
        camera: String,
        sounds: bool,
        quiet_busy: bool,
        /// Save IM conversations in the Conversation History folder (unless the server decides).
        save_history: bool,
        /// The ALSA device for calls (empty: the default).
        audio_device: String,
        /// The look of our messages (`SetMessageStyle`).
        message_style: commscraft_im::html::Style,
        /// The microphone when it is another device (empty: the same).
        mic_device: String,
        /// The device that rings and plays the alerts (empty: the default).
        ring_device: String,
        /// The user's location (published with the presence).
        location: String,
        /// Decline conversations from people outside the own domain who are not contacts.
        block_strangers: bool,
        /// The own picture shown to others.
        show_my_picture: bool,
    },
    /// Tones in a call (DTMF, RFC 4733).
    Dtmf {
        id: u32,
        digits: String,
    },
    /// Back to the automatic state.
    ResetStatus,
    /// Set the call forwarding, the team call group and who else rings.
    SetForwarding(commscraft_ui::model::CallForwarding),
    /// Add or remove a delegate (PR-21).
    SetDelegate {
        uri: String,
        add: bool,
    },
    /// Call `peer` as the delegate of `boss` (AE-38).
    CallOnBehalf {
        peer: String,
        boss: String,
    },
    /// The user's answer to the trust question shown last (issues #313, #314).
    AnswerTrust(bool),
    /// Join a meeting by its https link.
    JoinMeetingLink(String),
    /// Read the Conversation History folder.
    LoadHistory,
    /// Read one of its entries.
    OpenHistory {
        id: String,
    },
    /// Rate an ended call.
    RateCall {
        id: u32,
        stars: u8,
    },
    /// Attended transfer to another call's party.
    TransferToCall {
        id: u32,
        target: u32,
    },
    /// Join the audio of a meeting (group conversation by session ID).
    JoinMeetingAudio {
        session: u32,
    },
    /// Join a meeting with audio and video.
    JoinMeetingVideo {
        session: u32,
    },
    /// View what is shared in a meeting.
    ViewMeetingScreen {
        session: u32,
    },
    /// Accept a meeting member's new end-to-end key after comparing the safety number.
    AcceptE2eeKey {
        session: u32,
        uri: String,
    },
    ScheduleMeeting {
        subject: String,
        minutes: u64,
        access: commscraft_ui::model::MeetingAccess,
        join: bool,
    },
    ChangeMeeting {
        conference_id: String,
        subject: String,
        minutes: u64,
        access: commscraft_ui::model::MeetingAccess,
    },
    CancelMeeting {
        conference_id: String,
    },
    /// A presenter's command in a meeting.
    ConferenceCommand {
        session: u32,
        command: commscraft_ui::model::ConfCommand,
    },
    /// The listener's own volume for one forwarded participant of a meeting.
    ParticipantVolume {
        session: u32,
        user: String,
        percent: u16,
    },
    /// How active the user is at keyboard and mouse.
    MachineActivity(pres::MachineActivity),
    /// The speaker and microphone for calls changed without a settings change: a chosen device
    /// was unplugged (empty: the default) or plugged in again (MCE-05).
    AudioDevices {
        audio_device: String,
        mic_device: String,
    },
    /// The personal note (empty: removed).
    SetNote(String),
    /// The members of a distribution group (address book).
    ExpandGroup {
        email: String,
    },
    /// A change of the contact list or of a privacy relationship, by names as the interface
    /// knows them.
    Contacts(ContactChange),
    /// Persistent chat: connect, list our rooms, join them.
    LoadRooms,
    SendToRoom {
        room: String,
        text: String,
    },
    SignOut,
}

/// Commands waiting in the queue at most (the interface drops and tells when it is full).
/// Where the body of a password grant (or the refusal) goes back to the photo thread.
type GrantReply = mpsc::Sender<Result<zeroize::Zeroizing<String>, String>>;
/// The answer to a UCWA password grant the user did not agree to (issue #350).
const DECLINED_GRANT: &str = "the password sign-in for photos was not allowed";
const COMMAND_QUEUE: usize = 256;
/// Events waiting for the interface at most; the worker waits when it is full.
const EVENT_QUEUE: usize = 4096;
/// Commands taken per loop round, so incoming SIP is never starved.
const COMMANDS_PER_ROUND: usize = 32;
/// The registration must succeed within this time.
const SIGN_IN_LIMIT: Duration = Duration::from_secs(120);

pub struct Worker {
    tx: SyncSender<ToWorker>,
    rx: Receiver<AppEvent>,
}

impl Worker {
    /// Starts signing in. The password moves into the worker; `retention` is the user's choice
    /// to remember the identity provider sign-in, shared with the window.
    pub fn start(
        form: SignIn,
        retention: crate::oidc_signin::Retention,
        ca: Option<Vec<u8>>,
        repaint: Box<dyn Fn() + Send>,
        notes: Option<crate::notify::WorkerNotes>,
    ) -> Self {
        let (tx, cmd_rx) = mpsc::sync_channel(COMMAND_QUEUE);
        let (ev_tx, rx) = mpsc::sync_channel(EVENT_QUEUE);
        std::thread::spawn(move || {
            let out = Out {
                tx: ev_tx,
                repaint,
                notes: notes.map(std::sync::Mutex::new),
                connected: std::sync::atomic::AtomicBool::new(false),
                peers: std::sync::Mutex::new(Vec::new()),
            };
            out.event(AppEvent::Connection(Connection::Connecting));
            // As the Windows client: a connection lost after the sign-in is built anew by
            // itself, at growing intervals, until it works or the user signs out – but never
            // after the server rejected the credentials (the account could be locked) or the
            // client.
            let mut attempt = 0u32;
            let mut carry = OfflineIm::default();
            // The home pool a registrar sent us to: used for the next sign-in only (after a
            // later loss the search starts anew, the home pool may have changed).
            let mut home: Option<(String, u16)> = None;
            let mut hops = 0u32;
            // The identity provider sign-in (SR-84), kept across the connections of this run.
            let mut oidc: Option<crate::oidc_signin::OidcState> = None;
            loop {
                out.connected
                    .store(false, std::sync::atomic::Ordering::Relaxed);
                let target = home.take();
                let result = run(
                    form.clone(),
                    ca.as_deref(),
                    target.as_ref(),
                    &cmd_rx,
                    &out,
                    &mut carry,
                    &mut oidc,
                    &retention,
                );
                let reached = out.connected.load(std::sync::atomic::Ordering::Relaxed);
                let (lost, why) = match result {
                    Ok(()) => {
                        out.event(AppEvent::Connection(Connection::SignedOut));
                        break;
                    }
                    Err(Ended::Failed(why)) => (false, why),
                    Err(Ended::Lost(why)) => (true, why),
                    Err(Ended::Renew) => {
                        if verbose() {
                            eprintln!("renewing the connection before the sign-in token ends");
                        }
                        attempt = 0;
                        hops = 0;
                        continue;
                    }
                    Err(Ended::Redirected {
                        host,
                        port,
                        in_user_domain,
                    }) => {
                        let trusted = setup::Trust::load(&form.address, &[]).trusts(&host);
                        if follow_redirect(in_user_domain, trusted, hops) {
                            // At once, without counting as a failed attempt.
                            hops += 1;
                            if verbose() {
                                eprintln!("following the redirect to the home pool {host}:{port}");
                            }
                            home = Some((host, port));
                            continue;
                        }
                        (
                            false,
                            if hops >= MAX_REDIRECTS {
                                "too many redirects between servers".to_string()
                            } else {
                                format!(
                                    "the server sent the sign-in to {host}:{port}, outside your SIP domain and not trusted"
                                )
                            },
                        )
                    }
                };
                hops = 0;
                if reached {
                    attempt = 0;
                }
                if !(reached || attempt > 0) || final_failure(&why) {
                    out.event(AppEvent::Connection(if lost {
                        Connection::Disconnected(why)
                    } else {
                        Connection::Failed(why)
                    }));
                    break;
                }
                attempt += 1;
                let wait = reconnect_delay(attempt);
                out.event(AppEvent::Capabilities(Capabilities::offline()));
                out.event(AppEvent::Connection(Connection::Reconnecting {
                    why,
                    attempt,
                    in_secs: wait,
                }));
                if signed_out_while_waiting(&cmd_rx, wait) {
                    out.event(AppEvent::Connection(Connection::SignedOut));
                    break;
                }
                out.event(AppEvent::Connection(Connection::Connecting));
            }
            // No new connection follows: what still waits for a missed-conversation mail is
            // not delivered, and the interface says so.
            for peer in carry.give_up() {
                out.event(AppEvent::OfflineSent { peer, ok: false });
            }
            out.event(AppEvent::Capabilities(Capabilities::offline()));
        });
        Self { tx, rx }
    }

    /// Hands a command to the worker; false when the queue is full or the worker ended.
    pub fn send(&self, c: ToWorker) -> bool {
        self.tx.try_send(c).is_ok()
    }

    /// The worker's command queue, for a thread that acts without the window (the
    /// notification area icon, the screen sharing dialog).
    pub fn sender(&self) -> SyncSender<ToWorker> {
        self.tx.clone()
    }

    /// The events that arrived (at most `max` per call).
    pub fn events(&self, max: usize) -> Vec<AppEvent> {
        self.rx.try_iter().take(max).collect()
    }
}

struct Out {
    tx: SyncSender<AppEvent>,
    repaint: Box<dyn Fn() + Send>,
    /// Desktop notifications: every event passes them (`notify`).
    notes: Option<std::sync::Mutex<crate::notify::WorkerNotes>>,
    /// The current sign-in got as far as `Connected` (a later loss is reconnected).
    connected: std::sync::atomic::AtomicBool,
    /// People a call started with: their presence (and so their name) is fetched (I-19).
    peers: std::sync::Mutex<Vec<String>>,
}

impl Out {
    fn event(&self, e: AppEvent) {
        if let AppEvent::CallStarted { peer, .. } = &e {
            if peer.starts_with("sip:") {
                if let Ok(mut p) = self.peers.lock() {
                    if p.len() < 64 {
                        p.push(peer.clone());
                    }
                }
            }
        }
        if matches!(e, AppEvent::Connection(Connection::Connected)) {
            self.connected
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        if let Some(Ok(mut n)) = self.notes.as_ref().map(|n| n.lock()) {
            n.observe(&e);
        }
        let _ = self.tx.send(e);
        (self.repaint)();
    }

    fn notice(&self, kind: NoticeKind, text: impl Into<String>) {
        self.event(AppEvent::Notice(kind, text.into(), now()));
    }
}

enum Ended {
    /// Before the registration: the sign-in failed.
    Failed(String),
    /// After it: the connection or registration was lost.
    Lost(String),
    /// The registrar sent the sign-in to the user's home pool (a signed 301).
    Redirected {
        host: String,
        port: u16,
        in_user_domain: bool,
    },
    /// The identity provider's token runs out soon: a new connection with fresh tokens
    /// (SR-84), at once and without a notice.
    Renew,
}

/// When the move to a new connection did not work: a new sign-in this many seconds before the
/// token ends.
const RENEW_LAST: u64 = 20;
/// Seconds before the next try of a move that failed.
const RENEW_RETRY: u64 = 15;

/// What a new connection of a token sign-in needs (make-before-break, SR-84).
struct Renewal {
    /// The WebSocket URL (for the DPoP proof) and its path.
    url: String,
    path: String,
    target: (String, u16),
    template: RegConfig,
    account: String,
    /// The user's choice to remember the sign-in, shared with the window (SR-84).
    retention: crate::oidc_signin::Retention,
}

/// Redirects followed in a row at most (a loop between pools ends here).
const MAX_REDIRECTS: u32 = 3;

/// Whether a redirect to `host` is followed: inside the user's SIP domain, or to a server the
/// user already trusts for the account (as for Autodiscover targets, CON-16); never more than
/// [`MAX_REDIRECTS`] in a row.
fn follow_redirect(in_user_domain: bool, trusted: bool, hops: u32) -> bool {
    hops < MAX_REDIRECTS && (in_user_domain || trusted)
}

/// Seconds before reconnect attempt `n` (from 1): 5, 15, 30, then every minute (design).
fn reconnect_delay(n: u32) -> u64 {
    match n {
        0 | 1 => 5,
        2 => 15,
        3 => 30,
        _ => 60,
    }
}

/// Endings after which signing in again by itself would not help or could harm: the server
/// rejected the credentials (repeating could lock the account), blocks this client's version,
/// or the authentication itself failed (register `Failure`).
fn final_failure(why: &str) -> bool {
    [
        "AuthenticationRejected",
        "VersionBlocked",
        "NoSupportedChallenge",
        "Ntlm(",
        "Auth(",
        "PolicyRefused(",
    ]
    .iter()
    .any(|p| why.starts_with(p))
}

/// Waits `secs` before the next attempt; true when the user signs out meanwhile (or the
/// interface is gone). Other commands are dropped: nothing can be done while offline.
fn signed_out_while_waiting(cmds: &Receiver<ToWorker>, secs: u64) -> bool {
    let until = Instant::now() + Duration::from_secs(secs);
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        match cmds.recv_timeout(left) {
            Ok(ToWorker::SignOut) => return true,
            Ok(_) => {}
            Err(mpsc::RecvTimeoutError::Timeout) => return false,
            Err(mpsc::RecvTimeoutError::Disconnected) => return true,
        }
    }
}

/// What the user set on a meeting's call. A call joined again after the meeting's media
/// server was lost keeps it: the microphone stays muted, the call held, the camera off.
#[derive(Debug, Default, Clone, Copy)]
struct MeetingChoice {
    muted: bool,
    held: bool,
    video_off: bool,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Whether a contact belongs to the user's own SIP domain (its presence comes from the own
/// pool, so it may name the organisation's Exchange server).
fn same_organisation(contact: &str, own_domain: &str) -> bool {
    let contact = contact.trim().trim_start_matches("sip:");
    contact.rsplit_once('@').is_some_and(|(user, domain)| {
        !user.is_empty() && commscraft_url::in_domain(domain, own_domain)
    })
}

pub(crate) fn verbose() -> bool {
    std::env::var_os("COMMSCRAFT_VERBOSE").is_some()
}

/// With `COMMSCRAFT_VERBOSE`: one line per SIP message – method or status and CSeq, never
/// headers that could carry secrets.
fn trace(dir: &str, m: &commscraft_sip_msg::Message) {
    if !verbose() {
        return;
    }
    let what = match (m.method(), m.status_code()) {
        (Some(method), _) => method.to_string(),
        (None, Some(code)) => code.to_string(),
        _ => "?".into(),
    };
    let cseq = m
        .cseq()
        .ok()
        .flatten()
        .map(|c| format!("{} {}", c.number, c.method))
        .unwrap_or_default();
    eprintln!("{dir} {what} ({cseq})");
}

/// Offline IM: the messages waiting per contact (lower-case SIP URI), each list with the time of
/// its first message. Bounded: at most [`OFFLINE_PEERS`] contacts and
/// [`commscraft_ews::offline_im::MAX_MESSAGES`] messages each.
#[derive(Debug, Default)]
struct OfflineQueue(BTreeMap<String, (u64, Vec<commscraft_ews::offline_im::Message>)>);

/// Offline IM state that outlives one connection: a connection lost and built anew keeps the
/// waiting messages, so they still go once signed in again.
#[derive(Debug, Default)]
struct OfflineIm {
    /// The messages waiting per contact.
    queue: OfflineQueue,
    /// Interface conversations whose contact is signed out.
    keys: BTreeMap<ConvKey, String>,
    /// Mails handed to the Exchange thread whose result has not come yet.
    pending: BTreeSet<String>,
}

impl OfflineIm {
    /// Everything that waits or is unconfirmed, for an end without a new connection: these
    /// contacts' messages are shown as not delivered.
    fn give_up(&mut self) -> Vec<String> {
        let mut peers: Vec<String> = std::mem::take(&mut self.pending).into_iter().collect();
        peers.extend(self.queue.due(u64::MAX).into_iter().map(|(p, _)| p));
        self.keys.clear();
        peers.sort();
        peers.dedup();
        peers
    }
}

/// How long the end of a session waits for mails already handed to the Exchange thread
/// (design: as long as signing out may take).
const OFFLINE_WAIT: Duration = Duration::from_secs(10);

/// At most this many signed-out contacts wait at once (design).
const OFFLINE_PEERS: usize = 32;

impl OfflineQueue {
    /// Adds a message; false when it was dropped (too many contacts or messages).
    fn push(&mut self, peer: &str, t: u64, text: String) -> bool {
        use commscraft_ews::offline_im::{Message, MAX_MESSAGES};
        let peer = peer.to_ascii_lowercase();
        if !self.0.contains_key(&peer) && self.0.len() >= OFFLINE_PEERS {
            return false;
        }
        let waiting = self.0.entry(peer).or_insert_with(|| (t, Vec::new()));
        if waiting.1.len() >= MAX_MESSAGES {
            return false;
        }
        waiting.1.push(Message { time: t, text });
        true
    }

    /// The mails that are due: two minutes after the first message (documented), at once when
    /// a mail is full.
    fn due(&mut self, now: u64) -> Vec<(String, Vec<commscraft_ews::offline_im::Message>)> {
        use commscraft_ews::offline_im::{DELAY_SECS, MAX_MESSAGES};
        let ready: Vec<String> = self
            .0
            .iter()
            .filter(|(_, (first, m))| {
                now >= first.saturating_add(DELAY_SECS) || m.len() >= MAX_MESSAGES
            })
            .map(|(p, _)| p.clone())
            .collect();
        ready
            .into_iter()
            .filter_map(|p| self.0.remove(&p).map(|(_, m)| (p, m)))
            .collect()
    }

    /// Everything is due now (signing out).
    fn hurry(&mut self) {
        for w in self.0.values_mut() {
            w.0 = 0;
        }
    }
}

struct Session {
    engine: Engine<OsRandom>,
    conn: SipConnection,
    local_ip: std::net::IpAddr,
    /// Session conversation → our key (conversations we opened).
    opened: BTreeMap<u32, ConvKey>,
    keys: BTreeMap<ConvKey, u32>,
    groups: BTreeSet<u32>,
    group_titles: BTreeMap<u32, String>,
    services: Option<Box<commscraft_provisioning::ServerConfiguration>>,
    /// The offline address book ([MS-ABS]), searched before the web search.
    address_book: Option<Box<commscraft_abs::book::AddressBook>>,
    media_tx: mpsc::Sender<calls::FromMedia>,
    media: BTreeMap<u32, calls::MediaHandle>,
    media_of_call: BTreeMap<u32, u32>,
    /// Packets received at a media stream's previous live figures (MCE-03).
    live_received: BTreeMap<u32, u64>,
    pending_out: BTreeMap<u32, String>,
    /// Audio streams being prepared for a meeting's audio: media ID → conversation.
    pending_conf: BTreeMap<u32, u32>,
    /// The audio call of each meeting (conversation → call), for recording it.
    conf_call: BTreeMap<u32, u32>,
    /// What the user set on each meeting's call (conversation →), while its audio is joined.
    meeting_choice: BTreeMap<u32, MeetingChoice>,
    /// Meeting calls whose media server was lost (call → conversation): joined again when
    /// they end.
    media_lost: BTreeMap<u32, u32>,
    /// Meetings recorded (their call's audio is recorded when it starts).
    recorded: BTreeSet<u32>,
    /// A forwarding unit's participants: per conversation each one's audio SSRC (the roster's
    /// `src-id`), and the volumes the user set (conversation, lower-case URI → percent).
    audio_ssrcs: BTreeMap<u32, BTreeMap<String, u32>>,
    volumes: BTreeMap<(u32, String), u16>,
    /// The own phone state last asked for (I-17).
    phone_state: Option<pres::PhoneActivity>,
    pending_in: BTreeMap<u32, u32>,
    /// The routing rules the server keeps (the base for a change from the options).
    routing: commscraft_presence::Forwarding,
    /// The user's delegates as the server keeps them (PR-21).
    delegate_list: Vec<String>,
    /// A call on someone's behalf waiting for its media (media ID → peer, boss; AE-38).
    pending_on_behalf: BTreeMap<u32, (String, String)>,
    /// A transfer we follow (media ID → the transferred call and the target).
    pending_transfer: BTreeMap<u32, (u32, String)>,
    /// Media of ended calls whose figures are still to come (media ID → call), for the quality
    /// report (QE-01); bounded.
    ended_media: BTreeMap<u32, u32>,
    /// SD-51: media prepared while a call rings (media ID → call) and the early answer of a
    /// call (call → media ID, local), sent again in the 200.
    early_in: BTreeMap<u32, u32>,
    early_ready: BTreeMap<u32, (u32, Box<commscraft_sdp::Local>)>,
    outgoing: BTreeSet<u32>,
    next_media: u32,
    cues: cues::Cues,
    signed_in: bool,
    signing_out: Option<Instant>,
    profile: Profile,
    certificate_tried: bool,
    /// The sign-in came with a password (a certificate can be got with it).
    password_given: bool,
    /// Rooms whose history was asked for (once per room and sign-in).
    room_history: BTreeSet<String>,
    /// The rooms were loaded on their own after the sign-in (once; as the Windows client lists
    /// the followed rooms at once); `rooms_quiet`: without the notices of a load the user asked
    /// for.
    rooms_loaded: bool,
    rooms_quiet: bool,
    v: Videos,
    files: Files,
    /// Ringing and alert sounds (the options); fewer while busy.
    sounds: bool,
    /// The user's choice to keep IM conversations in Exchange.
    save_history: bool,
    /// Conversations from strangers are declined (the options).
    block_strangers: bool,
    /// The ALSA device for calls (empty: the default).
    audio_device: String,
    /// The microphone's ALSA device when it is another one (empty: the same).
    mic_device: String,
    /// IM conversations as they go, for the Conversation History folder (function 49).
    transcripts: BTreeMap<u32, commscraft_ews::history::Conversation>,
    /// The Exchange item IDs of the listed history entries.
    history_ids: BTreeMap<String, commscraft_ews::ucs::ItemId>,
    /// Conversations opened in the interface whose first message has not been written yet.
    unstarted: BTreeMap<ConvKey, String>,
    /// Offline IM: the 1:1 conversations this side opened, with the contact (a refusal with
    /// 480 turns their messages into a missed-conversation mail).
    started_with: BTreeMap<u32, String>,
    /// Offline IM: what waits for the missed-conversation mails; kept across a reconnection.
    offline_im: OfflineIm,
    /// Conversations whose messages go with high priority (the composer's "!").
    urgent_keys: BTreeSet<ConvKey>,
    quiet_busy: bool,
    content_tx: mpsc::Sender<meeting_content::FromContent>,
    /// Meeting content connections by conversation, with the users they named.
    content: BTreeMap<u32, (meeting_content::ContentHandle, BTreeMap<i64, String>)>,
    /// Content connections that are ready (cMeetingReady), and content waiting for one.
    content_ready: BTreeSet<u32>,
    pending_content: BTreeMap<u32, Vec<commscraft_psom::ocp::NewContent>>,
    /// The content of end-to-end meetings (at a CommSCraft Core), by conversation: no
    /// content server, the members' MLS group carries it.
    e2ee_content: BTreeMap<u32, crate::e2ee_content::E2eeContent>,
    /// The thread that fetches contact photos (started once signed in).
    photos: Option<crate::photos::Photos>,
    photo_ntlm: mpsc::Sender<crate::photos::NtlmAsk>,
    photo_done: mpsc::Sender<crate::photos::Done>,
    /// When the appointments are asked for next (`None`: now) and how often in a row that failed.
    calendar_next: Option<Instant>,
    calendar_failures: u32,
    /// The appointments arrived at least once.
    calendar_ok: bool,
    /// The contact list's addresses (their photos are asked for once provisioning is known).
    contact_uris: Vec<String>,
    /// EWS endpoints from contactCards already passed to the photo thread (bounded).
    ews_hints: Vec<String>,
    /// The last contact list (group IDs for changes from the interface).
    contact_list: Option<pres::ContactList>,
    /// The Exchange identifiers behind a contact list kept in Exchange.
    ucs_ids: commscraft_client::exchange::UcsIds,
    /// Contact lists from Exchange handed to the engine and not yet seen back as its event.
    exchange_lists: u32,
    /// Join the meeting being scheduled once the server confirms it (meet now).
    join_scheduled: bool,
    tls: TlsClient,
    trust: setup::Trust,
    /// Domains the user was asked about in this run (asked once; issue #313).
    trust_asked: Vec<String>,
    /// EWS endpoints from colleagues' contact cards waiting for the user's yes, by domain.
    trust_pending: Vec<(String, String)>,
    /// The domain of the question on screen, and the questions after it (domain, host, named
    /// by the own server's provisioning).
    trust_asking: Option<String>,
    trust_queue: Vec<(String, String, bool)>,
    /// Hosts of provisioned web services the user was asked about (the question on screen is
    /// one of them when its domain is listed here).
    trust_provisioned: Vec<String>,
    /// Token services the user agreed to send the password to (UCWA password grant, #350).
    grant_consent: setup::GrantConsent,
    /// Password grants waiting for the user's answer (token service host, reply), the host of
    /// the question on screen and the hosts the user said no to in this run.
    grant_waiting: Vec<(String, GrantReply)>,
    grant_asking: Option<String>,
    grant_declined: Vec<String>,
    /// End-to-end meetings (SR-102, SR-103): the Core key fingerprints the server announced
    /// (empty at Skype for Business), and the SFrame keys of each meeting's last epochs, for
    /// audio streams started later.
    e2ee_announced: Vec<[u8; 48]>,
    e2ee_keys: BTreeMap<u32, Vec<commscraft_session::E2eeKey>>,
}

/// The file transfers: their threads by ID (the ID the interface knows), the call of each, the
/// transfer of each call, and the sends waiting for their data stream.
struct Files {
    tx: mpsc::Sender<file_call::FromFile>,
    handles: BTreeMap<u32, file_call::FileHandle>,
    call_of: BTreeMap<u32, u32>,
    of_call: BTreeMap<u32, u32>,
    pending_send: BTreeMap<u32, (String, commscraft_session::ft::FileInfo)>,
}

impl Files {
    fn new(tx: mpsc::Sender<file_call::FromFile>) -> Self {
        Self {
            tx,
            handles: BTreeMap::new(),
            call_of: BTreeMap::new(),
            of_call: BTreeMap::new(),
            pending_send: BTreeMap::new(),
        }
    }
}

/// A share as video with RDP beside it, before its call: the video stream and the descriptions
/// of both streams once ready.
#[derive(Default)]
struct HybridReady {
    video_id: u32,
    video: Option<Box<commscraft_sdp::video::VideoLocal>>,
    data: Option<Box<commscraft_sdp::Local>>,
}

/// The video streams and RDP viewers of the calls (function 28, function 43).
struct Videos {
    video_tx: mpsc::Sender<video_call::FromVideo>,
    rdp_tx: mpsc::Sender<rdp_call::FromRdp>,
    share_tx: mpsc::Sender<rdp_share_call::FromShare>,
    /// Our screen shared over RDP: share → its sharer, share → whom (until the call goes out),
    /// share → call, and the control shown per call.
    rdp_shares: BTreeMap<u32, rdp_share_call::ShareHandle>,
    rdp_share_to: BTreeMap<u32, String>,
    /// Share → meeting, until its call goes out; meeting → share, until the call is known.
    rdp_share_conf: BTreeMap<u32, u32>,
    conf_rdp_share: BTreeMap<u32, u32>,
    rdp_share_call: BTreeMap<u32, u32>,
    share_control: BTreeMap<u32, ShareControl>,
    /// Our screen shared as video with an RDP session beside it (the viewer may ask for
    /// control, then the call switches to RDP): share → its video stream and what is ready of
    /// both descriptions (until the call goes out), video stream → share, and the calls.
    hybrid_ready: BTreeMap<u32, HybridReady>,
    hybrid_video: BTreeMap<u32, u32>,
    hybrid_calls: BTreeSet<u32>,
    /// The camera device (`COMMSCRAFT_CAMERA`, else the first camera); opened only once a video
    /// stream is negotiated.
    camera: String,
    handles: BTreeMap<u32, video_call::VideoHandle>,
    of_call: BTreeMap<u32, u32>,
    /// Audio stream → video stream of a video call that is not sent yet.
    for_audio: BTreeMap<u32, u32>,
    ready_audio: BTreeMap<u32, Box<commscraft_sdp::Local>>,
    ready_video: BTreeMap<u32, Box<commscraft_sdp::video::VideoLocal>>,
    /// Video stream → the screen sharing call it will view.
    pending_screen: BTreeMap<u32, u32>,
    /// Our screen being shared: video stream → to whom (the call starts once it is ready).
    pending_share: BTreeMap<u32, (String, Option<u32>)>,
    /// Our screen stream for a meeting, waiting for the call to the sharing MCU: conversation →
    /// stream.
    conf_share_video: BTreeMap<u32, u32>,
    /// Video streams being prepared for an active call (video added): stream → call.
    pending_add: BTreeMap<u32, u32>,
    /// Video streams being prepared for video the other side adds: stream → call.
    pending_accept: BTreeMap<u32, u32>,
    /// Calls sharing our screen: connected when the answer starts the video (no picture of
    /// theirs to show).
    own_shares: BTreeSet<u32>,
    /// Offered screen shares: call → only RDP offered.
    screen_offers: BTreeMap<u32, bool>,
    rdp: BTreeMap<u32, rdp_call::RdpHandle>,
    pending_rdp: BTreeMap<u32, u32>,
    rdp_call_of: BTreeMap<u32, u32>,
    /// Screen shares we view whose stream is not negotiated yet: they have no audio answer, so
    /// the negotiated stream is what connects them.
    viewing: BTreeSet<u32>,
    /// Meetings in which someone shares (conversation), and the screen video source if the
    /// sharing is announced as video (CA-13); without a source a window is shared over RDP.
    sharing: BTreeSet<u32>,
    screen_source: BTreeMap<u32, u32>,
    /// Viewing a meeting's shared screen: receive-only video being prepared (video ID →
    /// conversation), then the conversation's video ID until its viewing call is known.
    conf_screen_pending: BTreeMap<u32, u32>,
    conf_screen_video: BTreeMap<u32, u32>,
    /// The video ID of the meeting screen being viewed, by conversation (source changes).
    conf_viewing: BTreeMap<u32, u32>,
    /// Screen streams of end-to-end meetings (shared or viewed): video ID → conversation,
    /// for the keys of each new epoch (SR-104).
    e2ee_screens: BTreeMap<u32, u32>,
    /// Viewing a meeting's shared window over RDP: RDP ID → conversation, and the viewer by
    /// conversation until its call is known.
    conf_rdp_pending: BTreeMap<u32, u32>,
    conf_rdp: BTreeMap<u32, (u32, rdp_call::RdpHandle)>,
    /// The meeting video we watch, by conversation: our video ID and the source asked for
    /// (CA-13), and the senders to choose from.
    conf_video: BTreeMap<u32, (u32, Option<u32>)>,
    video_candidates: BTreeMap<u32, Vec<u32>>,
    /// Per meeting conversation: the URI of each candidate's video source (MSI → URI), for the
    /// gallery's slots at a forwarding unit; and the slots sent last (MSIs in slot order).
    video_uris: BTreeMap<u32, BTreeMap<u32, String>>,
    slots_sent: BTreeMap<u32, Vec<u32>>,
}

impl Videos {
    fn new(
        video_tx: mpsc::Sender<video_call::FromVideo>,
        rdp_tx: mpsc::Sender<rdp_call::FromRdp>,
        share_tx: mpsc::Sender<rdp_share_call::FromShare>,
    ) -> Self {
        Self {
            video_tx,
            rdp_tx,
            share_tx,
            rdp_shares: BTreeMap::new(),
            rdp_share_to: BTreeMap::new(),
            rdp_share_conf: BTreeMap::new(),
            conf_rdp_share: BTreeMap::new(),
            rdp_share_call: BTreeMap::new(),
            share_control: BTreeMap::new(),
            hybrid_ready: BTreeMap::new(),
            hybrid_video: BTreeMap::new(),
            hybrid_calls: BTreeSet::new(),
            camera: crate::desktop::default_camera(),
            handles: BTreeMap::new(),
            of_call: BTreeMap::new(),
            for_audio: BTreeMap::new(),
            ready_audio: BTreeMap::new(),
            ready_video: BTreeMap::new(),
            pending_screen: BTreeMap::new(),
            pending_share: BTreeMap::new(),
            pending_add: BTreeMap::new(),
            pending_accept: BTreeMap::new(),
            own_shares: BTreeSet::new(),
            screen_offers: BTreeMap::new(),
            rdp: BTreeMap::new(),
            pending_rdp: BTreeMap::new(),
            rdp_call_of: BTreeMap::new(),
            viewing: BTreeSet::new(),
            sharing: BTreeSet::new(),
            screen_source: BTreeMap::new(),
            conf_screen_pending: BTreeMap::new(),
            conf_share_video: BTreeMap::new(),
            conf_screen_video: BTreeMap::new(),
            conf_viewing: BTreeMap::new(),
            e2ee_screens: BTreeMap::new(),
            conf_rdp_pending: BTreeMap::new(),
            conf_rdp: BTreeMap::new(),
            conf_video: BTreeMap::new(),
            video_candidates: BTreeMap::new(),
            video_uris: BTreeMap::new(),
            slots_sent: BTreeMap::new(),
        }
    }
}

/// How often the appointments are asked for (design).
const CALENDAR_EVERY: Duration = Duration::from_secs(15 * 60);

/// The wait after `failures` failed attempts in a row: 1, 2, 4, 8 minutes, then 15.
fn calendar_retry(failures: u32) -> Duration {
    let minutes = 1u64 << failures.saturating_sub(1).min(4);
    Duration::from_secs(minutes * 60).min(CALENDAR_EVERY)
}

fn trace_line(l: &str) {
    if verbose() {
        eprintln!("{l}");
    }
}

/// Waits for the user's answer to the trust question before the sign-in (at most five minutes;
/// signing out or no answer is a no). Other commands cannot apply before the sign-in and are
/// dropped.
fn wait_for_trust(cmds: &Receiver<ToWorker>) -> bool {
    let until = Instant::now() + Duration::from_secs(300);
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        match cmds.recv_timeout(left) {
            Ok(ToWorker::AnswerTrust(yes)) => return yes,
            Ok(ToWorker::SignOut) | Err(_) => return false,
            Ok(_) => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run(
    form: SignIn,
    ca: Option<&[u8]>,
    home: Option<&(String, u16)>,
    cmds: &Receiver<ToWorker>,
    out: &Out,
    carry: &mut OfflineIm,
    oidc: &mut Option<crate::oidc_signin::OidcState>,
    retention: &crate::oidc_signin::Retention,
) -> Result<(), Ended> {
    let fail = |s: String| Ended::Failed(s);
    let aor = form.address.clone();
    let user_domain = aor
        .rsplit_once('@')
        .map(|(_, d)| d.to_ascii_lowercase())
        .ok_or_else(|| fail("the SIP address has no domain".into()))?;
    let password = Password::new(form.password);
    let mut rng = OsRandom::new().map_err(|e| fail(e.to_string()))?;
    let epid = setup::load_or_create_epid(&mut rng).map_err(fail)?;
    let tls = TlsClient::new(ca).map_err(|e| fail(e.to_string()))?;
    let mut trust = setup::Trust::load(&aor, &[]);
    // A CommSCraft Core named by the SIP domain's well-known document: SIP over WebSocket.
    let mut websocket = None;
    let mut commscraft = None;
    let targets = if let Some(h) = home {
        // The home pool named by the signed redirect of the registrar.
        vec![h.clone()]
    } else if let Some(t) = form
        .server
        .trim()
        .is_empty()
        .then(|| {
            setup::discover_websocket(&tls, &user_domain, &mut |line: &str| {
                if verbose() {
                    eprintln!("{line}");
                }
            })
        })
        .flatten()
    {
        websocket = Some(t.target.path.clone());
        let target = vec![(t.target.host.clone(), t.target.port)];
        commscraft = Some(t);
        target
    } else if form.server.trim().is_empty() {
        let mut log = |line: &str| {
            if verbose() {
                eprintln!(
                    "{}",
                    line.chars().filter(|c| !c.is_control()).collect::<String>()
                );
            }
        };
        // A server outside the SIP domain that the user's own Autodiscover named over verified
        // HTTPS: used only after the user agreed in the prompt, as the Windows client asks
        // (its TrustModelData, KB 2531068); the yes is remembered for the account (issues
        // #313, #314). Servers from anywhere else are never offered.
        let mut confirm =
            |host: &str, _user_domain: &str, named_by: &str, trust: &mut setup::Trust| {
                let domain = host.to_string();
                out.event(AppEvent::TrustQuestion(
                    commscraft_ui::model::TrustQuestion {
                        host: host.to_string(),
                        domain: domain.clone(),
                        user_domain: user_domain.clone(),
                        named_by: named_by.to_string(),
                        from_presence: false,
                        from_provisioning: false,
                        password_grant: false,
                    },
                ));
                let yes = wait_for_trust(cmds);
                if yes {
                    if verbose() {
                        eprintln!("trusting {domain}: the user agreed (named by {named_by})");
                    }
                    trust.remember(&domain);
                }
                yes
            };
        setup::discover(
            &tls,
            &aor,
            &user_domain,
            &mut trust,
            &mut setup::Discovery {
                log: &mut log,
                verbose: false,
                confirm: &mut confirm,
            },
        )
        .map_err(fail)?
    } else {
        // A server named by hand: no discovery says where the client is, so inside (an earlier
        // sign-in of this process may have set outside). A home pool keeps the location of the
        // discovery that led to it.
        commscraft_client::calls::OUTSIDE.store(false, std::sync::atomic::Ordering::Relaxed);
        vec![parse_server(&form.server).ok_or_else(|| fail("server: host:port expected".into()))?]
    };
    if targets.is_empty() {
        return Err(fail("no SIP access point found for the domain".into()));
    }
    // SR-96: AES-256-GCM over SDES only where the CommSCraft Core announces it.
    commscraft_client::calls::SRTP_GCM.store(
        commscraft.as_ref().is_some_and(|c| c.srtp_gcm),
        std::sync::atomic::Ordering::Relaxed,
    );
    // SR-85: DTLS-SRTP only where the CommSCraft Core announces it.
    commscraft_client::calls::DTLS_SRTP.store(
        commscraft.as_ref().is_some_and(|c| c.dtls_srtp),
        std::sync::atomic::Ordering::Relaxed,
    );
    // SR-86: RFC 8656 TURN only where the CommSCraft Core announces it.
    commscraft_client::calls::TURN_RFC8656.store(
        commscraft.as_ref().is_some_and(|c| c.turn_rfc8656),
        std::sync::atomic::Ordering::Relaxed,
    );
    // ICE after RFC 8445 at a CommSCraft Core (MS-ICE2 at Skype for Business).
    commscraft_client::calls::ICE_RFC8445
        .store(commscraft.is_some(), std::sync::atomic::Ordering::Relaxed);
    commscraft_client::calls::SFU.store(
        commscraft.as_ref().is_some_and(|c| c.sfu),
        std::sync::atomic::Ordering::Relaxed,
    );
    commscraft_client::calls::set_relay_tls(&tls);
    // SR-84: the browser sign-in at the server's identity provider – tokens instead of a password.
    // The token for the server's web services ends with this run.
    let _web_token = commscraft_client::web_token::Guard;
    // SR-90: the administrator's authentication policy for this account; a policy file that is
    // there but unsafe or invalid ends the sign-in (fail closed).
    let auth = commscraft_client::auth_policy::for_account(&aor).map_err(fail)?;
    if form.browser && !auth.sip.oauth {
        return Err(fail(
            "the authentication policy allows no sign-in in the browser".into(),
        ));
    }
    let signed_url = if form.browser {
        let no_idp =
            || fail("the server names no identity provider for a sign-in in the browser".into());
        let server = commscraft.as_ref().ok_or_else(no_idp)?;
        let idp = server.idp.as_ref().ok_or_else(no_idp)?;
        let signed_out = std::cell::Cell::new(false);
        let cancelled = || {
            while let Ok(c) = cmds.try_recv() {
                if matches!(c, ToWorker::SignOut) {
                    signed_out.set(true);
                }
            }
            signed_out.get()
        };
        let mut open = |url: &str| {
            out.notice(
                NoticeKind::Info,
                "Sign in in the browser window that opened (your organization's sign-in page).",
            );
            crate::desktop::open_browser(url)
        };
        let source =
            crate::oidc_signin::ensure(&tls, &aor, idp, retention, oidc, &mut open, &cancelled);
        if signed_out.get() {
            return Ok(());
        }
        let source = source.map_err(|e| fail(format!("sign-in at the identity provider: {e}")))?;
        if verbose() {
            eprintln!("identity provider sign-in: {source:?}");
        }
        Some(server.url())
    } else {
        None
    };
    let mut conn = None;
    let mut last = String::new();
    // The access point that took us (a new connection goes there for make-before-break).
    let mut reached_at: Option<(String, u16)> = None;
    for (host, port) in &targets {
        let attempt = match (&websocket, oidc.as_ref(), &signed_url) {
            (Some(path), Some(o), Some(url)) => {
                let make = || o.headers(url);
                tls.connect_ws_with(host, *port, path, Duration::from_secs(10), Some(&make))
            }
            (Some(path), _, _) => tls.connect_ws(host, *port, path, Duration::from_secs(10)),
            (None, _, _) => tls.connect(host, *port, Duration::from_secs(10)),
        };
        match attempt {
            Ok(c) => {
                conn = Some(c);
                reached_at = Some((host.clone(), *port));
                if let (Some(o), Some(_)) = (oidc.as_ref(), &signed_url) {
                    o.publish(&aor);
                }
                break;
            }
            Err(commscraft_net::NetError::Unauthorized(e)) if signed_url.is_some() => {
                // Refused token: new ones on the next attempt (refresh or browser).
                if let Some(o) = oidc.as_mut() {
                    o.refused();
                }
                return Err(Ended::Lost(format!(
                    "the server refused the sign-in token ({})",
                    e.unwrap_or_else(|| "no reason".into())
                )));
            }
            Err(e) => last = format!("{host}:{port}: {e}"),
        }
    }
    let mut conn = conn.ok_or_else(|| fail(format!("no server reachable ({last})")))?;
    if form.compression {
        // Function 3: NEGOTIATE before any other SIP message ([MS-SIPCOMP] §3.1.4.1, CP-01); a
        // server that declines leaves the connection uncompressed (CP-03).
        let mut tag = [0u8; 8];
        commscraft_register::Random::fill(&mut rng, &mut tag);
        let tag: String = tag.iter().map(|b| format!("{b:02x}")).collect();
        let on = conn
            .negotiate_compression(&aor, &tag)
            .map_err(|e| fail(format!("SIP compression: {e}")))?;
        trace_line(if on {
            "SIP compression on (LZ77-8K)"
        } else {
            "SIP compression declined, going on uncompressed"
        });
    }
    let local = conn.local_addr().map_err(|e| fail(e.to_string()))?;
    let host = match local {
        std::net::SocketAddr::V4(v4) => v4.ip().to_string(),
        std::net::SocketAddr::V6(v6) => format!("[{}]", v6.ip()),
    };
    let ua = format!("CommSCraft/{}", env!("CARGO_PKG_VERSION"));
    // Without a user name the sign-in address is the account, as the Windows client does it:
    // the user principal name `name@domain` with an empty NTLM domain (interop: Active
    // Directory takes the UPN as NTLM user name, observed in the lab).
    let user = match form.user.trim() {
        "" => aor.trim_start_matches("sip:").to_string(),
        u => u.to_string(),
    };
    let ntlm_domain = if form.user.trim().is_empty() {
        String::new()
    } else {
        form.domain.trim().to_string()
    };
    let password_given = !password.reveal().is_empty();
    let cfg = RegConfig {
        aor: aor.clone(),
        registrar_uri: format!("sip:{user_domain}"),
        epid: epid.clone(),
        local_host: host.clone(),
        local_port: local.port(),
        user_agent: ua.clone(),
        user: user.clone(),
        domain: ntlm_domain,
        workstation: "COMMSCRAFT".into(),
        subnet: None,
        policy: commscraft_sipae::Policy::default(),
        ntlm_legacy: false,
        auth,
        transport: if conn.is_websocket() {
            commscraft_register::Transport::Wss
        } else {
            commscraft_register::Transport::Tls
        },
    };
    // Function 5: the principal (UPN, else the domain field when it is a DNS name, else the SIP
    // domain; see `user_principal`, as in the CLI); the ticket cache is used when it holds a
    // ticket for it, else the password.
    // A policy without NTLM needs Kerberos: it is used then even if not chosen in the form.
    let kerberos = (form.kerberos || (!auth.sip.ntlm && auth.sip.kerberos)).then(|| {
        Box::new(commscraft_gssapi::Kerberos::new(
            commscraft_gssapi::Credentials::Password {
                principal: commscraft_gssapi::user_principal(&user, &form.domain, &user_domain),
                password: zeroize::Zeroizing::new(password.reveal().to_string()),
            },
        ))
    });
    // The registration of a later connection (make-before-break) is built from the same.
    let reg_template = cfg.clone();
    let mut reg =
        Registrar::new(cfg, password, rng).map_err(|e| fail(format!("configuration: {e:?}")))?;
    if signed_url.is_some() {
        // The handshake carried the token the server accepted: no MS-SIPAE on this connection.
        reg = reg.with_transport_binding();
    } else if let Some(k) = kerberos {
        reg = reg.with_kerberos(k);
    }
    // When to open the next connection with fresh tokens.
    let mut renew_at = signed_url
        .as_ref()
        .and(oidc.as_ref())
        .map(|o| (o.renew_at(), o.tokens.expires_at));
    let renewal = match (&signed_url, &websocket, &reached_at) {
        (Some(url), Some(path), Some(at)) => Some(Renewal {
            url: url.clone(),
            path: path.clone(),
            target: at.clone(),
            template: reg_template,
            account: aor.clone(),
            retention: retention.clone(),
        }),
        _ => None,
    };
    // Function 6: the account's user certificate and the trust anchors of the connection.
    if form.tls_dsk && signed_url.is_none() {
        let dir = commscraft_client::tlsdsk::identity_dir(&aor)
            .ok_or_else(|| fail("no place for the TLS-DSK certificate".into()))?;
        reg = reg.with_tls_dsk(Box::new(commscraft_tlsdsk::TlsDsk::new(dir, tls.roots())));
    }
    let ecfg = commscraft_session::Config {
        aor: aor.clone(),
        epid,
        via_host: format!("{host}:{}", local.port()),
        local_ip: local.ip(),
        user_agent: ua,
        machine_name: "CommSCraft".into(),
    };
    conn.set_timeout(Duration::from_millis(100))
        .map_err(|e| fail(e.to_string()))?;
    let (media_tx, media_rx) = mpsc::channel();
    let (video_tx, video_rx) = mpsc::channel();
    let (rdp_tx, rdp_rx) = mpsc::channel();
    let (share_tx, share_rx) = mpsc::channel();
    let (file_tx, file_rx) = mpsc::channel();
    let (content_tx, content_rx) = mpsc::channel();
    let (ntlm_tx, ntlm_rx) = mpsc::channel::<crate::photos::NtlmAsk>();
    let (thumb_tx, thumb_rx) = mpsc::channel::<crate::photos::Done>();
    let (cues, cue_notices) = cues::Cues::from_env();
    for n in cue_notices {
        out.notice(NoticeKind::Info, n);
    }
    let mut s = Session {
        engine: Engine::new(ecfg, reg),
        conn,
        local_ip: local.ip(),
        opened: BTreeMap::new(),
        keys: BTreeMap::new(),
        groups: BTreeSet::new(),
        group_titles: BTreeMap::new(),
        services: None,
        address_book: None,
        media_tx,
        media: BTreeMap::new(),
        media_of_call: BTreeMap::new(),
        live_received: BTreeMap::new(),
        pending_out: BTreeMap::new(),
        pending_conf: BTreeMap::new(),
        conf_call: BTreeMap::new(),
        meeting_choice: BTreeMap::new(),
        media_lost: BTreeMap::new(),
        recorded: BTreeSet::new(),
        audio_ssrcs: BTreeMap::new(),
        volumes: BTreeMap::new(),
        phone_state: None,
        pending_in: BTreeMap::new(),
        pending_transfer: BTreeMap::new(),
        routing: commscraft_presence::Forwarding::default(),
        delegate_list: Vec::new(),
        pending_on_behalf: BTreeMap::new(),
        ended_media: BTreeMap::new(),
        early_in: BTreeMap::new(),
        early_ready: BTreeMap::new(),
        outgoing: BTreeSet::new(),
        next_media: 1,
        cues,
        signed_in: false,
        signing_out: None,
        profile: Profile::default(),
        certificate_tried: false,
        room_history: BTreeSet::new(),
        rooms_loaded: false,
        rooms_quiet: false,
        password_given,
        v: Videos::new(video_tx, rdp_tx, share_tx),
        files: Files::new(file_tx),
        sounds: true,
        save_history: true,
        block_strangers: false,
        audio_device: String::new(),
        mic_device: String::new(),
        transcripts: BTreeMap::new(),
        history_ids: BTreeMap::new(),
        unstarted: BTreeMap::new(),
        started_with: BTreeMap::new(),
        offline_im: std::mem::take(carry),
        urgent_keys: BTreeSet::new(),
        quiet_busy: false,
        content_tx,
        content: BTreeMap::new(),
        content_ready: BTreeSet::new(),
        e2ee_content: BTreeMap::new(),
        pending_content: BTreeMap::new(),
        photos: None,
        photo_ntlm: ntlm_tx,
        photo_done: thumb_tx,
        calendar_next: None,
        calendar_failures: 0,
        calendar_ok: false,
        contact_uris: Vec::new(),
        ews_hints: Vec::new(),
        contact_list: None,
        ucs_ids: Default::default(),
        exchange_lists: 0,
        join_scheduled: false,
        tls,
        trust,
        trust_asked: Vec::new(),
        trust_pending: Vec::new(),
        trust_asking: None,
        trust_queue: Vec::new(),
        trust_provisioned: Vec::new(),
        grant_consent: setup::GrantConsent::load(&aor),
        grant_waiting: Vec::new(),
        grant_asking: None,
        grant_declined: Vec::new(),
        e2ee_announced: commscraft
            .as_ref()
            .map(|c| c.e2ee.clone())
            .unwrap_or_default(),
        e2ee_keys: BTreeMap::new(),
    };
    let started = Instant::now();
    let mut outputs = s.engine.start(now());
    let mut last_tick = Instant::now();
    let mut last_path_check = Instant::now();
    // The loop runs in a closure so that every way out passes the offline IM ending below.
    let result = (|| -> Result<(), Ended> {
        loop {
            if let Some(done) = s.handle_outputs(std::mem::take(&mut outputs), out)? {
                s.stop_media();
                return done;
            }
            if !s.signed_in && started.elapsed() > SIGN_IN_LIMIT {
                return Err(fail("no answer to the sign-in within 120 s".into()));
            }
            // SR-84: renew before the token ends – between calls; during a call as late as it
            // still works (the server closes the connection at the token's end).
            // SR-84: before the token ends, a new connection with fresh tokens takes over
            // (make-before-break: calls, conversations and subscriptions go on); when that does
            // not work, a new sign-in just before the end.
            if let (Some((at, end)), Some(r)) = (renew_at, renewal.as_ref()) {
                let t = now();
                if s.signing_out.is_none() && t >= at && s.engine.is_quiet() {
                    match s.renew_connection(r, oidc) {
                        Ok(()) => {
                            if verbose() {
                                eprintln!("moved to a new connection with fresh sign-in tokens");
                            }
                            renew_at = oidc.as_ref().map(|o| (o.renew_at(), o.tokens.expires_at));
                        }
                        Err(e) => {
                            if verbose() {
                                eprintln!("renewal on a new connection failed ({e})");
                            }
                            // Again in a while, or a new sign-in at the end.
                            renew_at = Some((t.saturating_add(RENEW_RETRY), end));
                        }
                    }
                }
                if s.signing_out.is_none() && t.saturating_add(RENEW_LAST) >= end {
                    s.stop_media();
                    return Err(Ended::Renew);
                }
            }
            if s.signing_out
                .is_some_and(|t| t.elapsed() > Duration::from_secs(10))
            {
                s.stop_media();
                return Ok(());
            }
            let mut search = None;
            for _ in 0..COMMANDS_PER_ROUND {
                match cmds.try_recv() {
                    // Only the newest search of a round runs (the user is still typing).
                    Ok(ToWorker::Search { text }) => search = Some(text),
                    Ok(c) => outputs.extend(s.command(c, out)),
                    Err(TryRecvError::Empty) => break,
                    // The window closed: sign out.
                    Err(TryRecvError::Disconnected) => {
                        if s.signing_out.is_none() {
                            outputs.extend(s.command(ToWorker::SignOut, out));
                        }
                        break;
                    }
                }
            }
            if let Some(text) = search {
                s.search(&text, out);
            }
            // Actions chosen in desktop notifications (also while the window gets no frames).
            let chosen = match out.notes.as_ref().map(|n| n.lock()) {
                Some(Ok(mut n)) => n.chosen(),
                _ => Vec::new(),
            };
            for c in chosen {
                use crate::notify::Chosen;
                let cmd = match c {
                    Chosen::AnswerCall(id) => Some(ToWorker::AnswerCall { id }),
                    Chosen::AnswerVideo(id) => Some(ToWorker::AnswerVideo { id }),
                    Chosen::ViewScreen(id) => Some(ToWorker::ViewScreen { id }),
                    Chosen::HangUp(id) => Some(ToWorker::HangUp { id }),
                    Chosen::Join(focus) => Some(ToWorker::JoinConference { focus }),
                    Chosen::Open(session) => {
                        out.event(AppEvent::OpenSession { session });
                        None
                    }
                };
                if let Some(cmd) = cmd {
                    outputs.extend(s.command(cmd, out));
                }
            }
            while let Ok(m) = media_rx.try_recv() {
                outputs.extend(s.media_event(m, out));
            }
            while let Ok(v) = video_rx.try_recv() {
                frame_taken(&v);
                outputs.extend(s.video_event(v, out));
            }
            while let Ok(r) = rdp_rx.try_recv() {
                outputs.extend(s.rdp_event(r, out));
            }
            while let Ok(r) = share_rx.try_recv() {
                outputs.extend(s.share_event(r, out));
            }
            while let Ok(f) = file_rx.try_recv() {
                outputs.extend(s.file_event(f, out));
            }
            while let Ok(c) = content_rx.try_recv() {
                meeting_content::taken(&c);
                s.content_event(c, out);
            }
            // The photo thread's NTLM steps, with the signed-in registrar.
            while let Ok(a) = ntlm_rx.try_recv() {
                match a {
                    crate::photos::NtlmAsk::Ntlm {
                        negotiate,
                        challenge,
                        cert,
                        reply,
                    } => {
                        let r = s
                            .engine
                            .http_ntlm(&negotiate, &challenge, now(), cert.as_deref());
                        let _ = reply.send(r);
                    }
                    crate::photos::NtlmAsk::Kerberos { host, cert, reply } => {
                        let _ = reply.send(s.engine.http_kerberos(&host, cert.as_deref()));
                    }
                    crate::photos::NtlmAsk::UsesKerberos { reply } => {
                        let _ = reply.send(s.engine.uses_http_kerberos());
                    }
                    // UW-12: the password grant's body, built where the password is kept – only
                    // for a token service the user agreed to (issue #350); else the user is asked.
                    crate::photos::NtlmAsk::PasswordGrant { host, reply } => {
                        if s.grant_consent.allows(&host) {
                            let _ = reply.send(s.grant_body());
                        } else if s.grant_declined.contains(&host) || s.grant_waiting.len() >= 8 {
                            let _ = reply.send(Err(DECLINED_GRANT.into()));
                        } else {
                            s.grant_waiting.push((host, reply));
                            s.ask_trust(out);
                        }
                    }
                }
            }
            while let Ok(d) = thumb_rx.try_recv() {
                match d {
                    crate::photos::Done::Thumb(t) => out.event(AppEvent::ContactPhoto {
                        uri: t.uri,
                        side: t.side,
                        rgba: t.rgba,
                    }),
                    crate::photos::Done::Calendar(Ok((availability, oof))) => {
                        s.calendar_failures = 0;
                        s.calendar_ok = true;
                        let t = now();
                        // Function 16: the own calendar state for the others (the session sends only
                        // what changed since the last publication).
                        let policy = s
                            .services
                            .as_deref()
                            .map(|c| c.calendar.clone())
                            .unwrap_or_default();
                        let aor = s.engine.aor().to_string();
                        let own = commscraft_client::exchange::presence_calendar(
                            &aor,
                            availability.as_ref(),
                            oof.as_ref(),
                            &policy,
                            t,
                        );
                        outputs.extend(s.engine.command(C::PublishCalendar(Box::new(own)), t));
                        let hours = availability
                            .as_ref()
                            .is_some_and(|a| a.working_hours.is_some());
                        out.event(AppEvent::WorkingHoursKnown(hours));
                        let events = availability.map(|a| a.events);
                        trace_line(&format!(
                            "calendar: {} appointments, working hours {}, automatic replies {}",
                            events.as_ref().map_or(0, Vec::len),
                            if hours { "known" } else { "unknown" },
                            if oof.as_ref().is_some_and(|o| o.active(t)) {
                                "on"
                            } else {
                                "off"
                            }
                        ));
                        out.event(AppEvent::Calendar {
                            appointments: events.map(|l| l.iter().map(appointment_of).collect()),
                            out_of_office: oof.filter(|o| o.active(t)).map(|o| o.message),
                        })
                    }
                    crate::photos::Done::Calendar(Err(e)) => {
                        // Asked for again soon: after one minute, then doubling up to the regular
                        // 15 minutes (design; Exchange may be reached only once its endpoint is known).
                        s.calendar_failures = s.calendar_failures.saturating_add(1);
                        let wait = calendar_retry(s.calendar_failures);
                        trace_line(&format!("calendar: {e} – again in {} s", wait.as_secs()));
                        s.calendar_next = Some(Instant::now() + wait);
                        if !s.calendar_ok {
                            out.event(AppEvent::CalendarUnavailable);
                        }
                    }
                    crate::photos::Done::AddressBook(r) => match r {
                        Ok((book, how)) => {
                            trace_line(&format!(
                                "address book: {} entries ({how})",
                                book.contacts.len()
                            ));
                            s.address_book = Some(book);
                        }
                        Err(e) => trace_line(&format!("address book not loaded: {e}")),
                    },
                    crate::photos::Done::HistoryList(r) => {
                        if let Ok(l) = &r {
                            s.history_ids =
                                l.iter().map(|e| (e.id.id.clone(), e.id.clone())).collect();
                        }
                        out.event(AppEvent::History(r.map(|l| {
                            l.into_iter()
                                .map(|e| commscraft_ui::model::HistoryEntry {
                                    id: e.id.id,
                                    subject: e.subject,
                                    at: e.at,
                                    with: e.display_to,
                                })
                                .collect()
                        })));
                    }
                    crate::photos::Done::HistoryBody(id, text) => {
                        out.event(AppEvent::HistoryText { id, text })
                    }
                    crate::photos::Done::OfflineIm(peer, r) => s.offline_done(peer, r, out),
                    crate::photos::Done::HistorySaved(Ok(())) => {
                        trace_line("conversation saved in the Conversation History folder")
                    }
                    crate::photos::Done::HistorySaved(Err(e)) => out.notice(
                        NoticeKind::Warning,
                        format!("conversation not saved in Exchange: {e}"),
                    ),
                    crate::photos::Done::MeetingFocus(Ok(focus)) => {
                        outputs.extend(s.engine.command(C::JoinConference { focus }, now()));
                    }
                    crate::photos::Done::MeetingFocus(Err(e)) => {
                        out.notice(NoticeKind::Warning, format!("meeting link not usable: {e}"))
                    }
                    crate::photos::Done::Contacts(Ok((list, ids))) => {
                        s.ucs_ids = ids;
                        s.exchange_lists += 1;
                        outputs.extend(s.engine.set_exchange_contacts(list, now()));
                    }
                    // Outside the company network Exchange is often not reachable, while the server
                    // hands the list over itself (ucsMode "migrated"): then there is nothing to tell.
                    crate::photos::Done::Contacts(Err(e))
                        if s.contact_list
                            .as_ref()
                            .is_some_and(|l| !l.contacts.is_empty()) =>
                    {
                        if verbose() {
                            eprintln!("contact list from the server; Exchange itself: {e}");
                        }
                    }
                    crate::photos::Done::Contacts(Err(e)) => out.notice(
                        NoticeKind::Warning,
                        format!("the contact list in Exchange: {e}"),
                    ),
                    crate::photos::Done::Expanded(email, found) => {
                        use commscraft_dlx::ExpandStatus as X;
                        let (members, partial) = match found {
                            Ok(x) => match x.status {
                                X::Success => (Ok(members_of(&x)), false),
                                X::MemberCountLimitExceeded => (Ok(members_of(&x)), true),
                                X::NotAuthorized => (Err("not authorized".to_string()), false),
                                X::NotFound => (Err("no such list".to_string()), false),
                                X::SimultaneousRequestLimitExceeded => {
                                    (Err("the server is busy".to_string()), false)
                                }
                                X::Invalid => {
                                    (Err("the server could not expand it".to_string()), false)
                                }
                            },
                            Err(e) => (Err(e), false),
                        };
                        // Like the contacts: their presence and photos.
                        if let Ok(list) = &members {
                            let uris: Vec<String> = list.iter().map(|c| c.uri.clone()).collect();
                            for u in &uris {
                                s.want_photo(u);
                            }
                            outputs.extend(s.engine.command(C::WatchPresence { uris }, now()));
                        }
                        out.event(AppEvent::DistributionMembers {
                            email,
                            members,
                            partial,
                        });
                    }
                }
            }
            // The appointments: once provisioning is known, then every 15 minutes (sooner after a
            // failure, see `calendar_retry`).
            if s.calendar_next.is_none_or(|t| Instant::now() >= t) {
                if let (Some(p), Some(c)) = (&s.photos, s.services.as_deref()) {
                    p.calendar(&c.calendar);
                    s.calendar_next = Some(Instant::now() + CALENDAR_EVERY);
                }
            }
            match s.conn.recv() {
                Ok(Some(m)) => {
                    trace("<<<", &m);
                    outputs.extend(s.engine.on_message(&m, now()))
                }
                Ok(None) => {}
                Err(e) => {
                    s.stop_media();
                    let why = e.to_string();
                    return Err(if s.signed_in {
                        Ended::Lost(why)
                    } else {
                        fail(why)
                    });
                }
            }
            if last_tick.elapsed() >= Duration::from_millis(250) {
                last_tick = Instant::now();
                outputs.extend(s.engine.on_tick(now()));
                s.offline_tick(now(), out);
            }
            // As the Windows client notices a network change at once: every few seconds, does the
            // way to the server still leave from the connection's own address? If not (a VPN went
            // away, another network), the connection is lost now – not only when the next
            // keep-alive fails minutes later – and the sign-in starts anew (other path).
            if s.signed_in && last_path_check.elapsed() >= PATH_CHECK {
                last_path_check = Instant::now();
                if let Some(why) = path_gone(&s.conn) {
                    s.stop_media();
                    return Err(Ended::Lost(why));
                }
            }
        }
    })();
    s.end_offline(result.is_ok(), &thumb_rx, out);
    *carry = std::mem::take(&mut s.offline_im);
    result
}

/// How often the way to the server is checked (design).
const PATH_CHECK: Duration = Duration::from_secs(5);

/// Why the connection has no path to the server any more, if so.
fn path_gone(conn: &commscraft_net::SipConnection) -> Option<String> {
    let (Ok(local), Ok(peer)) = (conn.local_addr(), conn.peer_addr()) else {
        return None;
    };
    match commscraft_net::route_source(peer) {
        None => Some("no route to the server any more (network changed)".into()),
        Some(ip) if ip != local.ip() => Some(format!(
            "the network changed: the server is reached from {ip} now, not from {}",
            local.ip()
        )),
        Some(_) => None,
    }
}

impl Session {
    /// Make-before-break (SR-84): fresh tokens from the refresh token, a new connection with
    /// them, the same endpoint registered there (the registrar moves the binding), then the
    /// engine works over it and the old connection closes. Nothing of the running session
    /// is lost; on any failure the old connection stays as it was.
    fn renew_connection(
        &mut self,
        r: &Renewal,
        oidc: &mut Option<crate::oidc_signin::OidcState>,
    ) -> Result<(), String> {
        crate::oidc_signin::refresh_only(&self.tls, &r.account, &r.retention, oidc)?;
        let o = oidc.as_ref().ok_or("no sign-in")?;
        let make = || o.headers(&r.url);
        let moved = commscraft_client::signin::new_connection(
            &self.tls,
            (&r.target.0, r.target.1),
            &r.path,
            &make,
            &r.template,
            &mut |dir, m| trace(dir, m),
        )?;
        self.engine.hand_over(
            moved.reg,
            &moved.registration,
            moved.via_host,
            moved.local_ip,
            now(),
        );
        // The old connection closes when it is dropped here; its binding has moved.
        self.conn = moved.conn;
        self.local_ip = moved.local_ip;
        o.publish(&r.account);
        Ok(())
    }
    /// A contact's name from the contact list, if it has one.
    /// Outside the own SIP domain and not in the contact list.
    fn is_stranger(&self, uri: &str) -> bool {
        let own = self
            .engine
            .aor()
            .rsplit('@')
            .next()
            .unwrap_or_default()
            .to_string();
        let known = self
            .contact_list
            .as_ref()
            .is_some_and(|l| l.contacts.iter().any(|c| c.uri.eq_ignore_ascii_case(uri)));
        !same_organisation(uri, &own) && !known
    }

    fn contact_name(&self, uri: &str) -> Option<String> {
        self.contact_list
            .as_ref()?
            .contacts
            .iter()
            .find(|c| c.uri == uri)
            .map(|c| c.name.clone())
            .filter(|n| !n.trim().is_empty())
    }

    /// The contact list is kept in Exchange (the server said so, or marks its copy migrated).
    fn in_exchange(&self) -> bool {
        self.engine.contacts_in_exchange()
            || self
                .contact_list
                .as_ref()
                .is_some_and(|l| l.ucs_mode.as_deref() == Some("migrated"))
    }

    fn want_photos(&self) {
        let (Some(p), Some(services)) = (&self.photos, self.services.as_deref()) else {
            return;
        };
        p.want(self.engine.aor(), Some(services));
        for u in &self.contact_uris {
            p.want(u, Some(services));
        }
    }

    /// One person's photo (a search hit, a conversation partner).
    fn want_photo(&self, uri: &str) {
        if let (Some(p), Some(services)) = (&self.photos, self.services.as_deref()) {
            p.want(uri, Some(services));
        }
    }

    /// Alert sounds: on, unless switched off or kept to a minimum while busy.
    fn alert_sounds(&self) -> bool {
        self.sounds && !(self.quiet_busy && self.profile.presence == Presence::Busy)
    }

    /// The address book search runs here, bounded by the HTTP timeouts (15 s); incoming SIP
    /// waits in the socket meanwhile.
    fn search(&mut self, text: &str, out: &Out) {
        // The offline address book first; the web search only when it finds nobody.
        if let Some(book) = &self.address_book {
            let list = address_book_contacts(&book.search(text, 25));
            trace_line(&format!(
                "search: {} hit(s) in the offline address book",
                list.len()
            ));
            if !list.is_empty() {
                for c in list.iter().take(20) {
                    self.want_photo(&c.uri);
                }
                out.event(AppEvent::SearchResults(list));
                return;
            }
        }
        let ua = format!("CommSCraft/{}", env!("CARGO_PKG_VERSION"));
        // NTLM and Kerberos both take the engine, in turn; Kerberos only for a sign-in that
        // uses it.
        let uses_kerberos = self.engine.uses_http_kerberos();
        let engine = std::cell::RefCell::new(&mut self.engine);
        let mut ntlm = |n: &[u8], c: &[u8], cert: Option<&[u8]>| {
            engine
                .try_borrow_mut()
                .map_err(|_| "credentials busy".to_string())?
                .http_ntlm(n, c, now(), cert)
        };
        let mut kerberos = |host: &str, cert: Option<&[u8]>| {
            engine.try_borrow_mut().ok()?.http_kerberos(host, cert)
        };
        let mut log = |l: &str| {
            if verbose() {
                eprintln!("{l}");
            }
        };
        match commscraft_client::directory::search(
            &self.tls,
            &self.trust,
            self.services.as_deref(),
            text,
            &ua,
            &mut ntlm,
            uses_kerberos
                .then_some(&mut kerberos as &mut commscraft_client::directory::HttpKerberos<'_>),
            &mut log,
        ) {
            Ok(found) => {
                let list = directory_contacts(&found);
                for c in list.iter().take(20) {
                    self.want_photo(&c.uri);
                }
                out.event(AppEvent::SearchResults(list));
            }
            Err(e) => {
                out.event(AppEvent::SearchResults(Vec::new()));
                out.notice(NoticeKind::Warning, format!("address book search: {e}"));
            }
        }
    }

    fn group_title(&self, session: u32) -> String {
        self.group_titles
            .get(&session)
            .cloned()
            .unwrap_or_else(|| "Gruppe".into())
    }
}

/// A decoded picture taken from the queue gives its place back (issue #253).
fn frame_taken(v: &video_call::FromVideo) {
    if matches!(
        v,
        video_call::FromVideo::Frame(..)
            | video_call::FromVideo::SelfFrame(..)
            | video_call::FromVideo::SlotFrame(..)
    ) {
        commscraft_client::backlog::FRAMES.leave();
    }
}

/// A whiteboard annotation as the interface draws it.
fn ui_shape(a: &commscraft_psom::client::Annotation) -> Option<commscraft_ui::content::Shape> {
    use commscraft_psom::annotation::{Shape, ShapeKind as K};
    use commscraft_ui::content::ShapeKind as U;
    let s = Shape::of(a)?;
    Some(commscraft_ui::content::Shape {
        id: s.id,
        z: s.z,
        kind: match s.kind {
            K::Pen => U::Pen,
            K::Highlighter => U::Highlighter,
            K::Line => U::Line,
            K::Text => U::Text,
            K::OtherDrawing(_) | K::Image => U::Other,
        },
        at: (s.x, s.y),
        points: s.points,
        color: s.color,
        width: s.thickness,
        text: s.text,
        size: s.font_size,
    })
}

/// What the interface drew, as a request to the meeting content: the annotation's properties
/// with a new LOCALID (a GUID, as the Windows client sends).
fn draw_request(
    content: i64,
    draw: commscraft_ui::content::Draw,
) -> Option<meeting_content::ToContent> {
    use commscraft_psom::annotation::{drawing_properties, text_properties, ShapeKind as K};
    use commscraft_ui::content::{Draw, ShapeKind as U};
    let local_id = || {
        let mut r = [0u8; 16];
        getrandom_fill(&mut r).then(|| commscraft_conf::guid(&r))
    };
    Some(match draw {
        Draw::Stroke {
            kind,
            points,
            color,
            width,
        } => {
            let k = match kind {
                U::Highlighter => K::Highlighter,
                U::Line => K::Line,
                _ => K::Pen,
            };
            let points = if k == K::Line {
                match (points.first(), points.last()) {
                    (Some(a), Some(b)) => vec![*a, *b],
                    _ => return None,
                }
            } else {
                points
            };
            meeting_content::ToContent::AddAnnotation {
                content,
                kind: 0,
                properties: drawing_properties(k, &points, color, width, &local_id()?)?,
            }
        }
        Draw::Text { at, text, color } => meeting_content::ToContent::AddAnnotation {
            content,
            kind: 1,
            properties: text_properties(at.0, at.1, &text, color, &local_id()?),
        },
        Draw::Erase(ids) => meeting_content::ToContent::RemoveAnnotations { content, ids },
        Draw::Clear => meeting_content::ToContent::ClearAnnotations { content },
    })
}

/// A new random ID for end-to-end meeting content (`None` if the OS gives no randomness).
fn random_id() -> Option<[u8; 16]> {
    // The ID of what is presented is all zeros: never taken for new content.
    commscraft_oidc::random::<16>()
        .ok()
        .filter(|id| *id != commscraft_meeting_content::PRESENTED)
}

/// Random bytes from the OS (false if it fails: then nothing is sent).
fn getrandom_fill(buf: &mut [u8]) -> bool {
    use commscraft_register::Random;
    match commscraft_net::OsRandom::new() {
        Ok(mut r) => {
            r.fill(buf);
            true
        }
        Err(_) => false,
    }
}

/// The interface's view of a meeting's end-to-end encryption.
fn e2ee_view(state: commscraft_session::E2eeState) -> commscraft_ui::model::MeetingE2ee {
    use commscraft_session::E2eeState as S;
    use commscraft_ui::model::{E2eeMemberView, MeetingE2ee as V};
    match state {
        S::Joining => V::Joining,
        S::Encrypted { members, .. } => V::Encrypted {
            members: members
                .into_iter()
                .map(|m| E2eeMemberView {
                    uri: m.sip_uri,
                    safety_number: m.safety_number,
                    key_changed: m.key_changed,
                })
                .collect(),
        },
        S::Full => V::Full,
        S::Failed => V::Failed,
    }
}

#[cfg(test)]
mod tests {
    /// The appointments are asked for again after 1, 2, 4, 8 and then every 15 minutes.
    #[test]
    fn calendar_retries_soon_after_a_failure() {
        let m = |f| super::calendar_retry(f).as_secs() / 60;
        assert_eq!((m(1), m(2), m(3), m(4), m(5), m(40)), (1, 2, 4, 8, 15, 15));
    }

    /// A home pool redirect is followed inside the SIP domain or to a trusted server, at
    /// most three times in a row.
    #[test]
    fn redirect_policy() {
        assert!(super::follow_redirect(true, false, 0));
        assert!(super::follow_redirect(false, true, 2));
        assert!(!super::follow_redirect(false, false, 0));
        assert!(!super::follow_redirect(true, true, super::MAX_REDIRECTS));
    }

    /// Reconnects at growing intervals; never after the credentials or the client were refused.
    #[test]
    fn reconnect_policy() {
        let d: Vec<u64> = (1..=6).map(super::reconnect_delay).collect();
        assert_eq!(d, vec![5, 15, 30, 60, 60, 60]);
        for stop in [
            "AuthenticationRejected",
            "VersionBlocked(311)",
            "Ntlm(BadMic)",
            "Auth(Version)",
        ] {
            assert!(super::final_failure(stop), "{stop}");
        }
        for retry in [
            "I/O: Connection reset by peer (os error 104)",
            "Timeout",
            "RegistrationLost",
            "Status(503)",
            "no server reachable (name resolution)",
        ] {
            assert!(!super::final_failure(retry), "{retry}");
        }
    }

    /// Only contacts of the own SIP domain may name the Exchange server.
    #[test]
    fn colleagues_are_the_own_domain() {
        assert!(super::same_organisation(
            "sip:anna@dataport.de",
            "dataport.de"
        ));
        assert!(super::same_organisation(
            "sip:b@sub.dataport.de",
            "dataport.de"
        ));
        assert!(!super::same_organisation(
            "sip:eve@evil.example",
            "dataport.de"
        ));
        assert!(!super::same_organisation(
            "sip:eve@notdataport.de",
            "dataport.de"
        ));
        assert!(!super::same_organisation("sip:@dataport.de", "dataport.de"));
        assert!(!super::same_organisation("dataport.de", "dataport.de"));
    }

    use super::*;

    /// Issues #313/#314: before the sign-in only the user's answer decides; signing out or a
    /// closed channel is a no, other commands do not answer.
    #[test]
    fn the_trust_question_waits_for_the_users_answer() {
        let (tx, rx) = mpsc::sync_channel(8);
        tx.send(ToWorker::ResetStatus).unwrap();
        tx.send(ToWorker::AnswerTrust(true)).unwrap();
        assert!(wait_for_trust(&rx));
        tx.send(ToWorker::AnswerTrust(false)).unwrap();
        assert!(!wait_for_trust(&rx));
        tx.send(ToWorker::SignOut).unwrap();
        assert!(!wait_for_trust(&rx));
        drop(tx);
        assert!(!wait_for_trust(&rx));
    }

    #[test]
    fn servers() {
        assert_eq!(
            parse_server("sip.beispiel.invalid:5061"),
            Some(("sip.beispiel.invalid".into(), 5061))
        );
        assert_eq!(
            parse_server("sip.beispiel.invalid"),
            Some(("sip.beispiel.invalid".into(), 5061))
        );
        assert_eq!(parse_server("sip.beispiel.invalid:0"), None);
        assert_eq!(parse_server("bad host:443"), None);
    }

    #[test]
    fn presence_classes() {
        assert_eq!(presence_of(3500, None), Presence::Available);
        assert_eq!(presence_of(6500, Some("on-the-phone")), Presence::InACall);
        assert_eq!(presence_of(6500, None), Presence::Busy);
        assert_eq!(presence_of(4500, None), Presence::Inactive);
        assert_eq!(presence_of(12500, None), Presence::BeRightBack);
        assert_eq!(presence_of(15500, None), Presence::Away);
        assert_eq!(presence_of(15500, Some("off-work")), Presence::OffWork);
        assert_eq!(presence_of(0, None), Presence::Unknown);
        // Issue #225: offline is chosen as "appear offline"; unknown is not published.
        assert_eq!(
            user_status(Presence::Offline),
            Some(pres::UserStatus::AppearOffline)
        );
        assert_eq!(user_status(Presence::Unknown), None);
        assert_eq!(presence_of(18000, None), Presence::Offline);
        // Each choosable state round-trips through what is published.
        for p in [
            Presence::Available,
            Presence::Busy,
            Presence::DoNotDisturb,
            Presence::BeRightBack,
            Presence::OffWork,
            Presence::Away,
        ] {
            let s = user_status(p).unwrap();
            assert_eq!(presence_of(s.availability(), s.activity()), p);
        }
    }

    #[test]
    fn contact_list_groups() {
        let l = pres::ContactList {
            groups: vec![
                pres::Group {
                    id: 1,
                    name: "~".into(),
                    external: String::new(),
                },
                pres::Group {
                    id: 2,
                    name: "Team".into(),
                    external: String::new(),
                },
            ],
            contacts: vec![
                pres::Contact {
                    uri: "sip:a@beispiel.invalid".into(),
                    name: "A".into(),
                    groups: vec![2],
                    subscribed: true,
                    extension: false,
                },
                pres::Contact {
                    uri: "sip:b@beispiel.invalid".into(),
                    name: String::new(),
                    groups: vec![1, 2],
                    subscribed: true,
                    extension: false,
                },
            ],
            ..Default::default()
        };
        let c = contacts_of(&l);
        assert_eq!(c[0].group, "Team");
        assert!(c[0].more_groups.is_empty());
        // In the default group and copied to "Team".
        assert_eq!(c[1].group, "");
        assert_eq!(c[1].more_groups, vec!["Team".to_string()]);
        assert_eq!(c[1].display_name(), "b@beispiel.invalid");
    }

    #[test]
    fn conference_peers() {
        assert!(is_conference_uri(
            "sip:a@beispiel.invalid;gruu;opaque=app:conf:chat:id:X"
        ));
        assert!(!is_conference_uri("sip:a@beispiel.invalid"));
    }

    #[test]
    fn favourites_and_distribution_groups_of_the_contact_list() {
        let g = |id, name: &str, ext: &str| pres::Group {
            id,
            name: name.into(),
            external: ext.into(),
        };
        let l = pres::ContactList {
            groups: vec![
                g(1, "~", ""),
                g(2, "Pinned Contacts", "<groupExtension groupType=\"pinnedGroup\"><email/></groupExtension>"),
                g(3, "Lab Team", "<groupExtension groupType=\"dg\"><email>team@beispiel.invalid</email></groupExtension>"),
                g(4, "Team", ""),
            ],
            contacts: vec![pres::Contact {
                uri: "sip:bob@beispiel.invalid".into(),
                name: "Bob".into(),
                groups: vec![2, 4],
                subscribed: true,
                extension: false,
            }],
            ..pres::ContactList::default()
        };
        let c = contacts_of(&l);
        assert!(c[0].pinned);
        assert_eq!(c[0].group, "Team");
        assert_eq!(
            distribution_groups_of(&l),
            vec![("Lab Team".to_string(), "team@beispiel.invalid".to_string())]
        );
    }

    #[test]
    fn interface_changes_become_engine_commands_with_group_ids() {
        let g = |id, name: &str, ext: &str| pres::Group {
            id,
            name: name.into(),
            external: ext.into(),
        };
        let l = pres::ContactList {
            groups: vec![
                g(1, "~", ""),
                g(
                    2,
                    "Pinned Contacts",
                    "<groupExtension groupType=\"pinnedGroup\"/>",
                ),
                g(3, "Team", ""),
                // A distribution group sharing a plain group's name.
                g(
                    4,
                    "Team",
                    "<groupExtension groupType=\"dg\"><email>team@beispiel.invalid</email></groupExtension>",
                ),
            ],
            contacts: vec![pres::Contact {
                uri: "sip:bob@beispiel.invalid".into(),
                name: "Bob".into(),
                groups: vec![1, 2],
                subscribed: true,
                extension: false,
            }],
            ..pres::ContactList::default()
        };
        let add = |group: Option<&str>| {
            contact_command(
                Some(&l),
                ContactChange::Add {
                    uri: "sip:eve@beispiel.invalid".into(),
                    name: String::new(),
                    group: group.map(String::from),
                },
            )
        };
        assert!(
            matches!(add(Some("Team")), Ok(C::EditContacts(pres::ContactEdit::Set { groups, .. })) if groups == vec![3])
        );
        // An unknown group, or none: the default group.
        assert!(
            matches!(add(None), Ok(C::EditContacts(pres::ContactEdit::Set { groups, .. })) if groups == vec![1])
        );
        assert!(
            matches!(add(Some("Pinned Contacts")), Ok(C::EditContacts(pres::ContactEdit::Set { groups, .. })) if groups == vec![1])
        );
        // Moving keeps the favourites and replaces the plain group.
        let moved = contact_command(
            Some(&l),
            ContactChange::Move {
                uri: "sip:bob@beispiel.invalid".into(),
                group: "Team".into(),
            },
        );
        assert!(
            matches!(moved, Ok(C::EditContacts(pres::ContactEdit::Set { groups, name, .. })) if groups == vec![2, 3] && name == "Bob")
        );
        // Copying keeps every group and adds the new one (once).
        let before = l
            .contacts
            .iter()
            .find(|c| c.uri == "sip:bob@beispiel.invalid")
            .unwrap()
            .groups
            .clone();
        let copy = |group: &str| {
            contact_command(
                Some(&l),
                ContactChange::Copy {
                    uri: "sip:bob@beispiel.invalid".into(),
                    group: group.into(),
                },
            )
        };
        let mut expected = before.clone();
        expected.push(3);
        assert!(
            matches!(copy("Team"), Ok(C::EditContacts(pres::ContactEdit::Set { groups, .. })) if groups == expected)
        );
        assert!(copy("Nicht da").is_err());
        assert!(contact_command(
            Some(&l),
            ContactChange::DeleteGroup {
                name: "Pinned Contacts".into()
            }
        )
        .is_err());
        // The distribution group is removed by its address only, the plain "Team" never; a
        // name or an unknown address does not match.
        assert!(matches!(
            contact_command(
                Some(&l),
                ContactChange::RemoveDistribution {
                    email: "TEAM@beispiel.invalid".into()
                }
            ),
            Ok(C::EditContacts(pres::ContactEdit::DeleteGroup { id: 4 }))
        ));
        assert!(matches!(
            contact_command(
                Some(&l),
                ContactChange::DeleteGroup {
                    name: "Team".into()
                }
            ),
            Ok(C::EditContacts(pres::ContactEdit::DeleteGroup { id: 3 }))
        ));
        for email in ["Team", "andere@beispiel.invalid"] {
            assert!(contact_command(
                Some(&l),
                ContactChange::RemoveDistribution {
                    email: email.into()
                }
            )
            .is_err());
        }
        assert!(matches!(
            contact_command(
                Some(&l),
                ContactChange::Relation {
                    uri: "sip:eve@beispiel.invalid".into(),
                    relation: Some(commscraft_ui::model::Relation::Blocked),
                }
            ),
            Ok(C::SetRelationship {
                relationship: Some(pres::Relationship::Blocked),
                ..
            })
        ));
        assert!(contact_command(
            None,
            ContactChange::Move {
                uri: "sip:bob@beispiel.invalid".into(),
                group: "Team".into()
            }
        )
        .is_err());
    }

    #[test]
    fn history_participants_are_people_once() {
        let mut t = commscraft_ews::history::Conversation::default();
        history_participant(&mut t, "sip:bob@beispiel.invalid", Some("Bob"));
        history_participant(&mut t, "sip:BOB@beispiel.invalid", None);
        // A conference focus or a parameterised address is no recipient.
        history_participant(
            &mut t,
            "sip:a@beispiel.invalid;gruu;opaque=app:conf:focus:id:X",
            None,
        );
        history_participant(&mut t, "tel:+49", None);
        assert_eq!(t.participants.len(), 1);
        assert_eq!(t.participants[0].name, "Bob");
    }

    #[test]
    fn messages_to_a_signed_out_colleague_wait_two_minutes_for_one_mail() {
        let me = "alice@beispiel.invalid";
        assert!(offline_im_peer(me, "sip:bob@Beispiel.invalid", 480));
        assert!(!offline_im_peer(me, "sip:bob@beispiel.invalid", 486));
        assert!(!offline_im_peer(me, "sip:bob@anders.invalid", 480));
        assert!(!offline_im_peer(me, "bob@beispiel.invalid", 480));
        assert!(!offline_im_peer(
            "ohne-domain",
            "sip:bob@beispiel.invalid",
            480
        ));
        assert!(!offline_im_peer(
            me,
            "sip:alice@beispiel.invalid;gruu;opaque=app:conf:focus:id:X",
            480
        ));
        let mut q = OfflineQueue::default();
        assert!(q.push("sip:Bob@beispiel.invalid", 1000, "eins".into()));
        assert!(q.push("sip:bob@beispiel.invalid", 1030, "zwei".into()));
        assert!(q.due(1119).is_empty());
        let due = q.due(1120);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].0, "sip:bob@beispiel.invalid");
        assert_eq!(due[0].1.len(), 2);
        assert!(q.due(5000).is_empty());
        // Bounded: messages per contact (then due at once) and contacts.
        for i in 0..commscraft_ews::offline_im::MAX_MESSAGES {
            assert!(q.push("sip:bob@beispiel.invalid", 2000, i.to_string()));
        }
        assert!(!q.push("sip:bob@beispiel.invalid", 2000, "zu viel".into()));
        assert_eq!(q.due(2000).len(), 1);
        for i in 0..OFFLINE_PEERS {
            assert!(q.push(&format!("sip:p{i}@beispiel.invalid"), 3000, "x".into()));
        }
        assert!(!q.push("sip:noch@beispiel.invalid", 3000, "x".into()));
        // Signing out: everything goes now.
        q.hurry();
        assert_eq!(q.due(3000).len(), OFFLINE_PEERS);
    }

    #[test]
    fn messages_for_a_signed_out_contact_are_never_dropped_without_a_word() {
        let mut o = OfflineIm::default();
        assert!(o
            .queue
            .push("sip:bob@beispiel.invalid", 10, "wartet".into()));
        o.pending.insert("sip:carl@beispiel.invalid".into());
        o.pending.insert("sip:bob@beispiel.invalid".into());
        o.keys.insert(ConvKey(1), "sip:bob@beispiel.invalid".into());
        // A lost connection keeps it all (the state is carried to the next session).
        let carried = std::mem::take(&mut o);
        assert_eq!(carried.queue.0.len(), 1);
        assert_eq!(carried.pending.len(), 2);
        // No new connection: every contact once, as not delivered; nothing stays behind.
        let mut carried = carried;
        assert_eq!(
            carried.give_up(),
            vec![
                "sip:bob@beispiel.invalid".to_string(),
                "sip:carl@beispiel.invalid".to_string()
            ]
        );
        assert!(
            carried.queue.0.is_empty() && carried.pending.is_empty() && carried.keys.is_empty()
        );
        assert!(carried.give_up().is_empty());
    }

    #[test]
    fn the_desktop_gates_match_what_it_wires() {
        let c = online_capabilities(false);
        assert!(c.chat.usable() && c.audio_call.usable() && c.meetings.usable());
        assert!(c.file_transfer.usable());
        assert!(!c.read_receipts.usable());
        assert!(c.video_call.usable());
        assert!(c.transfer.usable() && c.directory_search.usable());
        // Chat rooms only with a persistent chat pool from provisioning.
        assert!(!c.persistent_chat.usable());
        assert!(online_capabilities(true).persistent_chat.usable());
    }

    #[test]
    fn directory_entries_without_address_are_skipped() {
        let e = |uri: Option<&str>, name: &str| commscraft_dlx::Entry {
            display_name: Some(name.into()),
            sip_uri: uri.map(str::to_string),
            mail: None,
            title: Some("Einkauf".into()),
            department: None,
            company: None,
            phone: None,
            photo: None,
        };
        let c = directory_contacts(&[e(Some("sip:x@beispiel.invalid"), "X"), e(None, "Y")]);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].source, Source::Directory);
        assert_eq!(c[0].title, "Einkauf");
    }

    #[test]
    fn address_book_hits_become_contacts() {
        let e = |sip: Option<&str>, name: &str| commscraft_abs::book::Entry {
            display_name: Some(name.into()),
            sip: sip.map(str::to_string),
            mail: None,
            title: Some("Einkauf".into()),
            company: None,
            office: Some("Raum 3".into()),
            phones: vec!["+49 40 1".into()],
        };
        let c = address_book_contacts(&[
            e(Some("x@beispiel.invalid"), "X"),
            e(Some("sip:y@beispiel.invalid"), "Y"),
            e(None, "Z"),
        ]);
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].uri, "sip:x@beispiel.invalid");
        assert_eq!(c[1].uri, "sip:y@beispiel.invalid");
        assert_eq!(c[0].source, Source::AddressBook);
        assert_eq!(
            (c[0].department.as_str(), c[0].phone.as_str()),
            ("Raum 3", "+49 40 1")
        );
    }
}
