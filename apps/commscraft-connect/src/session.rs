//! The session adapter: one worker thread owns the SIP connection, the session engine and the
//! media threads of calls. The interface sends it [`ToWorker`] commands and receives typed
//! [`AppEvent`]s; nothing in the egui frame waits for the network.
//!
//! Security by design: TLS is always verified (system trust store); discovery uses only targets
//! in the user's SIP domain, domains the user trusts for this account in `~/.config/CommSCraft-Connect/trusted-domains.d/`,
//! or an Autodiscover target the user trusts in the dialog (remembered there);
//! the password goes into the registrar's wiped container at once; both queues are bounded.
//! Calls go only to SIP addresses chosen in the interface (no telephony).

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

/// `host:port` (port 5061 when missing), host checked as a DNS name.
pub fn parse_server(v: &str) -> Option<(String, u16)> {
    let v = v.trim();
    let (host, port) = match v.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().ok()?),
        None => (v, 5061),
    };
    let host = commscraft_url::dns_host(host)?;
    (port != 0).then_some((host, port))
}

/// The capabilities once signed in: what the desktop interface offers through the session;
/// persistent chat only when provisioning named a chat pool.
pub fn online_capabilities(rooms: bool) -> Capabilities {
    let none = Gate::Unavailable(Reason::NotImplemented);
    Capabilities {
        chat: Gate::Available,
        group_chat: Gate::Available,
        presence: Gate::Available,
        directory_search: Gate::Available,
        audio_call: Gate::Available,
        hold: Gate::Available,
        transfer: Gate::Available,
        video_call: Gate::Available,
        meetings: Gate::Available,
        file_transfer: Gate::Available,
        rich_text: none.clone(),
        meeting_content: Gate::Available,
        persistent_chat: if rooms {
            Gate::Available
        } else {
            Gate::Unavailable(Reason::ServerDisabled)
        },
        history_search: none.clone(),
        read_receipts: none,
        // Set from the policy once it is known (`Session::capabilities`).
        offline_im: Gate::Unavailable(Reason::ServerDisabled),
    }
}

/// The interface presence for an availability number and activity token. Within the away
/// class, 12000–14999 is *be right back* (the server's own value 12500 for it, [MS-PRES]
/// §3.7.5.5 table, p. 114 of v20180427) and the token `off-work` is *off work*.
pub fn presence_of(availability: u32, activity: Option<&str>) -> Presence {
    use pres::Availability as A;
    let in_call = activity.is_some_and(|a| a == "on-the-phone" || a == "in-a-conference");
    let class = A::from_number(availability);
    match class {
        A::Away if activity == Some("off-work") => Presence::OffWork,
        A::Away if (12000..15000).contains(&availability) => Presence::BeRightBack,
        A::Online => Presence::Available,
        A::Idle => Presence::Inactive,
        A::Busy | A::BusyIdle if in_call => Presence::InACall,
        A::Busy | A::BusyIdle => Presence::Busy,
        A::DoNotDisturb => Presence::DoNotDisturb,
        A::Away => Presence::Away,
        A::Offline => Presence::Offline,
        A::Unknown => Presence::Unknown,
    }
}

fn user_status(p: Presence) -> Option<pres::UserStatus> {
    Some(match p {
        Presence::Available => pres::UserStatus::Online,
        Presence::Busy | Presence::InACall => pres::UserStatus::Busy,
        Presence::DoNotDisturb => pres::UserStatus::DoNotDisturb,
        Presence::BeRightBack => pres::UserStatus::BeRightBack,
        Presence::OffWork => pres::UserStatus::OffWork,
        Presence::Away | Presence::Inactive => pres::UserStatus::Away,
        // Issue #225: appear offline.
        Presence::Offline => pres::UserStatus::AppearOffline,
        Presence::Unknown => return None,
    })
}

/// The contact list as interface contacts (group name from the first group).
pub fn contacts_of(l: &pres::ContactList) -> Vec<Contact> {
    let pinned: BTreeSet<u32> = l
        .groups
        .iter()
        .filter(|g| pres::group_extension(&g.external) == pres::GroupExtension::Pinned)
        .map(|g| g.id)
        .collect();
    let groups: BTreeMap<u32, &str> = l
        .groups
        .iter()
        .filter(|g| pres::group_extension(&g.external) == pres::GroupExtension::Plain)
        .map(|g| (g.id, g.name.as_str()))
        .collect();
    l.contacts
        .iter()
        .map(|c| {
            let mut k = Contact::new(&c.uri, &c.name, Source::ContactList);
            k.pinned = c.groups.iter().any(|g| pinned.contains(g));
            // "~" is the default group ("other contacts", shown without a name).
            let names: Vec<String> = c
                .groups
                .iter()
                .filter_map(|g| groups.get(g))
                .map(|n| {
                    if *n == "~" {
                        String::new()
                    } else {
                        n.to_string()
                    }
                })
                .collect();
            k.group = names.first().cloned().unwrap_or_default();
            k.more_groups = names.into_iter().skip(1).take(64).collect();
            k
        })
        .collect()
}

/// The distribution groups of the contact list: name and mail address (interop, see
/// `presence::group_extension`).
pub fn distribution_groups_of(l: &pres::ContactList) -> Vec<(String, String)> {
    l.groups
        .iter()
        .filter_map(|g| match pres::group_extension(&g.external) {
            pres::GroupExtension::Distribution { email } => Some((g.name.clone(), email)),
            _ => None,
        })
        .collect()
}

/// Members of a distribution group as interface contacts (those with a SIP address).
pub fn members_of(x: &commscraft_dlx::Expansion) -> Vec<Contact> {
    x.users
        .iter()
        .filter_map(|m| {
            let uri = m.sip_uri.as_deref()?;
            Some(Contact::new(
                uri,
                m.display_name.as_deref().unwrap_or(""),
                Source::Directory,
            ))
        })
        .collect()
}

fn meeting_of(m: &commscraft_conf::schedule::Meeting) -> Option<Meeting> {
    Some(Meeting {
        subject: m.subject.clone().unwrap_or_default(),
        focus: m.focus.clone()?,
        conference_id: m.conference_id.clone(),
        expires: m
            .expiry
            .as_deref()
            .and_then(commscraft_xml::parse_xs_datetime),
        demo: false,
        join_url: m.join_url.clone(),
    })
}

/// Function 49: a participant of a conversation for its history entry – a SIP address without
/// parameters (not a conference focus) becomes a recipient once.
fn history_participant(
    t: &mut commscraft_ews::history::Conversation,
    uri: &str,
    name: Option<&str>,
) {
    let Some(address) = uri.strip_prefix("sip:").filter(|a| !a.contains(';')) else {
        return;
    };
    t.add_participant(commscraft_ews::history::Participant {
        name: name
            .filter(|n| !n.is_empty())
            .unwrap_or(address)
            .to_string(),
        address: address.to_string(),
    });
}

/// Meetings whose details are asked for after a listing (design; the listing itself names at
/// most `MAX_MEETINGS`).
const MEETING_DETAILS: usize = commscraft_conf::schedule::MAX_MEETINGS;

/// A meeting's details for the list (the focus may be missing in a getConference answer).
fn meeting_of_details(m: &commscraft_conf::schedule::Meeting) -> Option<Meeting> {
    Some(Meeting {
        subject: m.subject.clone().unwrap_or_default(),
        focus: m.focus.clone().unwrap_or_default(),
        conference_id: m.conference_id.clone(),
        expires: m
            .expiry
            .as_deref()
            .and_then(commscraft_xml::parse_xs_datetime),
        demo: false,
        join_url: m.join_url.clone(),
    })
}

/// The admission policy for the interface's choice ([MS-CONFPRO] admission-policy, PV-09).
fn admission_of(a: commscraft_ui::model::MeetingAccess) -> commscraft_conf::schedule::Admission {
    use commscraft_conf::schedule::Admission as A;
    use commscraft_ui::model::MeetingAccess as M;
    match a {
        M::Invited => A::ClosedAuthenticated,
        M::Organisation => A::OpenAuthenticated,
        M::Anyone => A::Anonymous,
    }
}

/// People of the organisation become presenters on joining (as the ad-hoc conferences do).
fn meeting_extras() -> commscraft_conf::schedule::Extras {
    commscraft_conf::schedule::Extras {
        autopromote: Some(commscraft_conf::AUTOPROMOTE_COMPANY),
        ..Default::default()
    }
}

/// Is this the IM MCU of a conference (a group conversation) rather than a person?
fn is_conference_uri(uri: &str) -> bool {
    uri.contains("opaque=app:conf")
}

/// Offline IM goes only to a contact of the user's own SIP domain who is signed out (480,
/// [RFC 3261] §21.4.18: temporarily unavailable). Other domains are left out on purpose – there
/// the mail would be a plain one (documented) and leave the organisation.
fn offline_im_peer(own_aor: &str, peer: &str, status: u16) -> bool {
    let domain = |a: &str| a.rsplit_once('@').map(|(_, d)| d.to_ascii_lowercase());
    status == 480
        && peer.starts_with("sip:")
        && !is_conference_uri(peer)
        && domain(own_aor).is_some()
        && domain(own_aor) == domain(peer)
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

/// A contact list change asked for by the interface.
#[derive(Debug)]
pub enum ContactChange {
    Add {
        uri: String,
        name: String,
        group: Option<String>,
    },
    Remove {
        uri: String,
    },
    Move {
        uri: String,
        group: String,
    },
    /// Into a further group, keeping the others ([MS-SIP] §2.2.4.2: a contact's groups are a
    /// list).
    Copy {
        uri: String,
        group: String,
    },
    AddGroup {
        name: String,
    },
    RenameGroup {
        name: String,
        to: String,
    },
    DeleteGroup {
        name: String,
    },
    RemoveDistribution {
        email: String,
    },
    Relation {
        uri: String,
        relation: Option<commscraft_ui::model::Relation>,
    },
    Acknowledge {
        uri: String,
    },
}

/// The engine's change for an interface change, with the group IDs of the last contact list.
pub fn contact_command(l: Option<&pres::ContactList>, c: ContactChange) -> Result<C, String> {
    use commscraft_ui::model::Relation as R;
    let plain = |name: &str| {
        l.and_then(|l| {
            l.groups
                .iter()
                .find(|g| {
                    g.name == name
                        && pres::group_extension(&g.external) == pres::GroupExtension::Plain
                })
                .map(|g| g.id)
        })
    };
    let default_group = || {
        l.and_then(|l| l.groups.iter().find(|g| g.name == "~").or(l.groups.first()))
            .map_or(1, |g| g.id)
    };
    Ok(match c {
        ContactChange::Add { uri, name, group } => C::EditContacts(pres::ContactEdit::Set {
            uri,
            name,
            groups: vec![group
                .as_deref()
                .and_then(plain)
                .unwrap_or_else(default_group)],
            subscribed: true,
        }),
        ContactChange::Remove { uri } => C::EditContacts(pres::ContactEdit::Delete { uri }),
        ContactChange::Move { uri, group } => {
            let l = l.ok_or("the contact list is not loaded yet")?;
            let c = l
                .contacts
                .iter()
                .find(|c| c.uri == uri)
                .ok_or("not in the contact list")?;
            let target = plain(&group).ok_or("no such group")?;
            // The favourites (and other special groups) stay; the plain groups are replaced.
            let mut groups: Vec<u32> = c
                .groups
                .iter()
                .copied()
                .filter(|g| {
                    l.groups.iter().any(|x| {
                        x.id == *g
                            && pres::group_extension(&x.external) != pres::GroupExtension::Plain
                    })
                })
                .collect();
            groups.push(target);
            C::EditContacts(pres::ContactEdit::Set {
                uri,
                name: c.name.clone(),
                groups,
                subscribed: c.subscribed,
            })
        }
        ContactChange::Copy { uri, group } => {
            let l = l.ok_or("the contact list is not loaded yet")?;
            let c = l
                .contacts
                .iter()
                .find(|c| c.uri == uri)
                .ok_or("not in the contact list")?;
            let target = plain(&group).ok_or("no such group")?;
            let mut groups = c.groups.clone();
            if !groups.contains(&target) {
                groups.push(target);
            }
            C::EditContacts(pres::ContactEdit::Set {
                uri,
                name: c.name.clone(),
                groups,
                subscribed: c.subscribed,
            })
        }
        ContactChange::AddGroup { name } => C::EditContacts(pres::ContactEdit::AddGroup { name }),
        ContactChange::RenameGroup { name, to } => {
            C::EditContacts(pres::ContactEdit::RenameGroup {
                id: plain(&name).ok_or("no such group")?,
                name: to,
            })
        }
        ContactChange::DeleteGroup { name } => C::EditContacts(pres::ContactEdit::DeleteGroup {
            id: plain(&name).ok_or("no such group")?,
        }),
        // Only the group that is this distribution group: matched by its address, so a plain
        // group of the same name is never touched.
        ContactChange::RemoveDistribution { email } => {
            let id = l
                .and_then(|l| {
                    l.groups
                        .iter()
                        .find(|g| {
                            matches!(pres::group_extension(&g.external),
                                pres::GroupExtension::Distribution { email: e }
                                if e.eq_ignore_ascii_case(&email))
                        })
                        .map(|g| g.id)
                })
                .ok_or("no such distribution group")?;
            C::EditContacts(pres::ContactEdit::DeleteGroup { id })
        }
        ContactChange::Relation { uri, relation } => C::SetRelationship {
            uri,
            relationship: relation.map(|r| match r {
                R::External => pres::Relationship::External,
                R::Colleagues => pres::Relationship::Colleagues,
                R::Workgroup => pres::Relationship::Workgroup,
                R::Family => pres::Relationship::Family,
                R::Blocked => pres::Relationship::Blocked,
            }),
        },
        ContactChange::Acknowledge { uri } => C::AcknowledgeSubscriber { uri },
    })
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

/// The slide number of a slide location (`<PptLocation><SlideNumber>…`, [MS-PSOM] §3.1.4.1.11,
/// p. 41) as "slide N", else the text cut short.
pub fn slide_of(location: &str) -> String {
    let number = location
        .split_once("SlideNumber>")
        .and_then(|(_, rest)| rest.split_once('<'))
        .map(|(n, _)| n.trim())
        .filter(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
    match number {
        Some(n) => format!("slide {n}"),
        None => location.chars().take(60).collect(),
    }
}

/// An appointment for the interface (subject and location only where the event is not private).
pub fn appointment_of(e: &commscraft_ews::calendar::CalendarEvent) -> Appointment {
    use commscraft_ews::calendar::FreeBusy as F;
    Appointment {
        start: e.start,
        end: e.end,
        busy: match e.busy {
            F::Free | F::NoData => Busy::Free,
            F::Tentative => Busy::Tentative,
            F::Busy => Busy::Busy,
            F::Oof => Busy::OutOfOffice,
        },
        subject: e.subject.clone().unwrap_or_default(),
        location: e.location.clone().unwrap_or_default(),
    }
}

/// One line of the trace (`COMMSCRAFT_VERBOSE`).
/// The running call's figures for the interface (MCE-03).
fn quality_of(
    l: &commscraft_client::quality::Live,
    meeting: bool,
) -> commscraft_ui::model::CallQuality {
    use commscraft_client::quality::{Hint as H, Level as L};
    use commscraft_ui::model::{QualityHint as QH, QualityLevel as QL};
    commscraft_ui::model::CallQuality {
        loss_in_ppm: l.loss_in_ppm,
        loss_out_ppm: l.loss_out_ppm,
        jitter_in_ms: l.jitter_in_ms,
        jitter_out_ms: l.jitter_out_ms,
        rtt_ms: l.rtt_ms,
        codec: l.codec.to_string(),
        sample_rate: l.sample_rate,
        received: l.received,
        concealed: l.concealed,
        recovered: l.recovered,
        relayed: l.relayed,
        tcp: l.tcp,
        encrypted: l.encrypted,
        cipher: l.cipher.map(str::to_string),
        key_exchange: l.key_exchange.map(str::to_string),
        keying: match (meeting, l.dtls_srtp) {
            (true, _) => commscraft_ui::model::Keying::ThroughServer,
            (false, true) => commscraft_ui::model::Keying::BetweenDevices,
            (false, false) => commscraft_ui::model::Keying::Signalled,
        },
        level: match l.level {
            L::Good => QL::Good,
            L::Fair => QL::Fair,
            L::Poor => QL::Poor,
        },
        hints: l
            .hints
            .iter()
            .map(|h| match h {
                H::Loss => QH::Loss,
                H::Jitter => QH::Jitter,
                H::Delay => QH::Delay,
                H::NoAudio => QH::NoAudio,
                H::TcpRelay => QH::TcpRelay,
                H::Unencrypted => QH::Unencrypted,
            })
            .collect(),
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

/// A room of the chat server as an interface event.
pub fn room_event(r: &commscraft_xccos::Room, joined: bool) -> AppEvent {
    AppEvent::Room {
        uri: r.uri.clone(),
        name: r.name.clone(),
        topic: if r.topic.is_empty() {
            r.description.clone()
        } else {
            r.topic.clone()
        },
        participants: r.participants.clone(),
        joined,
    }
}

/// A room message for the interface; the time is the server's (xs:dateTime), else now.
pub fn room_post(m: &commscraft_xccos::ChatMessage) -> RoomPost {
    RoomPost {
        author: m.author.clone(),
        name: m.author_name.clone(),
        text: m.text.clone(),
        at: commscraft_xml::parse_xs_datetime(&m.time).unwrap_or_else(now),
        chat_id: m.chat_id,
        ours: m.ours,
    }
}

/// Directory entries with a SIP address as interface contacts.
pub fn directory_contacts(found: &[commscraft_dlx::Entry]) -> Vec<Contact> {
    found
        .iter()
        .filter_map(|e| {
            let uri = e.sip_uri.as_deref()?;
            let mut c = Contact::new(
                uri,
                e.display_name.as_deref().unwrap_or(""),
                Source::Directory,
            );
            c.title = e.title.clone().unwrap_or_default();
            c.department = e.department.clone().unwrap_or_default();
            c.company = e.company.clone().unwrap_or_default();
            c.phone = e.phone.clone().unwrap_or_default();
            Some(c)
        })
        .collect()
}

/// Offline address book hits as contacts (only those with a SIP address).
pub fn address_book_contacts(found: &[commscraft_abs::book::Entry]) -> Vec<Contact> {
    found
        .iter()
        .filter_map(|e| {
            let sip = e.sip.as_deref()?;
            let uri = if sip.starts_with("sip:") {
                sip.to_string()
            } else {
                format!("sip:{sip}")
            };
            let mut c = Contact::new(
                &uri,
                e.display_name.as_deref().unwrap_or(""),
                Source::AddressBook,
            );
            c.title = e.title.clone().unwrap_or_default();
            c.company = e.company.clone().unwrap_or_default();
            c.department = e.office.clone().unwrap_or_default();
            c.phone = e.phones.first().cloned().unwrap_or_default();
            Some(c)
        })
        .collect()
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
    fn policy(&self) -> commscraft_sdp::Encryption {
        calls::policy(self.services.as_ref().and_then(|s| s.av_encryption))
    }

    fn spawn_media(&mut self, peer: Option<&str>, offer_call: Option<u32>) -> u32 {
        self.spawn_media_with_video(peer, offer_call).0
    }

    /// SR-102: at a CommSCraft Core with end-to-end meetings, the stored member (or a new
    /// one) goes to the engine, which asks for a credential if needed.
    fn e2ee_setup(&mut self, t: u64, out: &Out, more: &mut Vec<Output>) {
        if self.e2ee_announced.is_empty() {
            return;
        }
        let aor = self.engine.aor().to_string();
        let member = commscraft_client::e2ee_member::dir()
            .ok_or_else(|| "no data directory".to_string())
            .and_then(|d| {
                commscraft_client::e2ee_member::load_or_create(
                    &commscraft_client::e2ee_member::path_in(&d, &aor),
                )
            });
        match member {
            Ok(m) => more.extend(self.engine.command(
                C::E2eeSetup {
                    member: commscraft_session::Secret(m.encode()),
                    announced: self.e2ee_announced.clone(),
                },
                t,
            )),
            Err(e) => out.notice(
                NoticeKind::Info,
                format!("end-to-end encryption is not available ({e})"),
            ),
        }
    }

    /// The meeting of call `call`, if it is a meeting's audio call.
    fn meeting_of_call(&self, call: u32) -> Option<u32> {
        self.conf_call
            .iter()
            .find(|(_, c)| **c == call)
            .map(|(conv, _)| *conv)
    }

    /// What the user set on the call `id` of a meeting, changed by `f`.
    fn meeting_choice(&mut self, id: u32, f: impl FnOnce(&mut MeetingChoice)) {
        if let Some(conversation) = self.meeting_of_call(id) {
            f(self.meeting_choice.entry(conversation).or_default());
        }
    }

    /// The meeting's new call `call` takes what the user set on its call before (joined
    /// again): muted and held apply to its media at once, so that nothing is sent before the
    /// call is answered; the rest follows then ([`Self::meeting_call_answered`]).
    fn carry_over(&mut self, conversation: u32, call: u32) {
        let Some(choice) = self.meeting_choice.get(&conversation).copied() else {
            return;
        };
        if choice.muted {
            self.to_media(call, calls::ToMedia::Mute(true));
        }
        if choice.held {
            self.to_media(
                call,
                calls::ToMedia::Hold {
                    hold: true,
                    music: None,
                },
            );
        }
    }

    /// A meeting's call was answered: the volumes the user set and a running recording apply
    /// to its media; a call joined again is muted and held as the old one was (the MCU and
    /// the window are told as when the user does it).
    fn meeting_call_answered(&mut self, call: u32, out: &Out) -> Vec<Output> {
        let Some(conversation) = self.meeting_of_call(call) else {
            return Vec::new();
        };
        for (uri, ssrc) in self.audio_ssrcs.get(&conversation).into_iter().flatten() {
            if let Some(&percent) = self.volumes.get(&(conversation, uri.clone())) {
                self.to_media(
                    call,
                    calls::ToMedia::SourceVolume {
                        ssrc: *ssrc,
                        percent,
                    },
                );
            }
        }
        let mut o = Vec::new();
        if self.recorded.contains(&conversation) {
            self.to_media(call, calls::ToMedia::Record(true));
        }
        let choice = self
            .meeting_choice
            .get(&conversation)
            .copied()
            .unwrap_or_default();
        if choice.muted {
            o.extend(self.command(
                ToWorker::Mute {
                    id: call,
                    muted: true,
                },
                out,
            ));
        }
        if choice.held {
            o.extend(self.command(
                ToWorker::Hold {
                    id: call,
                    hold: true,
                },
                out,
            ));
        }
        o
    }

    /// The audio stream of a meeting: SFrame only when the meeting is end to end (SR-104),
    /// with the keys known so far.
    fn spawn_meeting_media(
        &mut self,
        session: u32,
    ) -> (u32, Option<commscraft_call_media::BwmConfig>) {
        let e2ee = self.engine.conference_e2ee(session);
        let (id, bwm) = self.spawn_media_options(None, None, calls::CallOptions { e2ee });
        if e2ee {
            if let Some(h) = self.media.get(&id) {
                for k in self.e2ee_keys.get(&session).into_iter().flatten() {
                    let _ =
                        h.tx.send(calls::ToMedia::E2eeKey(Box::new(k.to_epoch_key())));
                }
            }
        }
        (id, bwm)
    }

    /// The audio stream of a call, and the bandwidth settings for its video stream.
    fn spawn_media_with_video(
        &mut self,
        peer: Option<&str>,
        offer_call: Option<u32>,
    ) -> (u32, Option<commscraft_call_media::BwmConfig>) {
        self.spawn_media_options(peer, offer_call, calls::CallOptions::default())
    }

    fn spawn_media_options(
        &mut self,
        peer: Option<&str>,
        offer_call: Option<u32>,
        options: calls::CallOptions,
    ) -> (u32, Option<commscraft_call_media::BwmConfig>) {
        let id = self.next_media;
        self.next_media = self.next_media.wrapping_add(1).max(1);
        // No peer and no call: a meeting's audio (to its A/V conferencing server).
        let relay = self.relay(peer.is_none() && offer_call.is_none());
        let enabled = self
            .services
            .as_ref()
            .and_then(|s| s.enable_bw_policy_check)
            == Some(true);
        let bwm = match offer_call {
            Some(call) => calls::bandwidth_config(
                enabled,
                self.engine.own_aor(),
                self.engine.call_peer(call),
                self.engine.incoming_offer(call),
            ),
            None => calls::bandwidth_config(enabled, self.engine.own_aor(), peer, None),
        };
        let video_bwm = calls::video_bandwidth_config(
            bwm.as_ref(),
            offer_call.and_then(|c| self.engine.incoming_offer(c).map(|(_, o)| o)),
        );
        let h = calls::spawn_with(
            id,
            self.local_ip,
            relay,
            bwm,
            self.audio_config(),
            self.media_tx.clone(),
            options,
        );
        self.media.insert(id, h);
        (id, video_bwm)
    }

    fn next_id(&mut self) -> u32 {
        let id = self.next_media;
        self.next_media = self.next_media.wrapping_add(1).max(1);
        id
    }

    /// A video stream (function 28; without a camera for a shared screen).
    /// The media relay; for a meeting's media asked for IPv4 only (the A/V conferencing server
    /// refuses IPv6 relayed candidates; lab 2026-12-03).
    fn relay(&self, meeting: bool) -> Option<commscraft_call_media::Relay> {
        let mut r = self.engine.media_relay().and_then(calls::relay_from)?;
        r.ipv4_only = meeting;
        Some(r)
    }

    fn spawn_video(
        &mut self,
        bwm: Option<commscraft_call_media::BwmConfig>,
        camera: bool,
        meeting: bool,
    ) -> u32 {
        let vid = self.next_id();
        let relay = self.relay(meeting);
        let h = video_call::spawn(
            vid,
            self.local_ip,
            relay,
            bwm,
            if camera {
                self.v.camera.clone()
            } else {
                String::new()
            },
            self.v.video_tx.clone(),
        );
        self.v.handles.insert(vid, h);
        vid
    }

    /// The keys of the meeting `conversation` known so far to the video stream `vid`.
    fn send_known_keys(&self, vid: u32, conversation: u32) {
        if let Some(h) = self.v.handles.get(&vid) {
            for k in self.e2ee_keys.get(&conversation).into_iter().flatten() {
                let _ =
                    h.tx.send(video_call::ToVideo::E2eeKey(Box::new(k.to_epoch_key())));
            }
        }
    }

    /// An end-to-end meeting's screen stream `vid`: the keys known so far now, those of later
    /// epochs as they come (SR-104).
    fn screen_keys(&mut self, vid: u32, conversation: u32) {
        self.v.e2ee_screens.insert(vid, conversation);
        self.send_known_keys(vid, conversation);
    }

    /// The camera video of a meeting: SFrame with the keys known so far when the meeting is
    /// end to end (SR-104), never plaintext then.
    fn spawn_meeting_video(
        &mut self,
        session: u32,
        bwm: Option<commscraft_call_media::BwmConfig>,
    ) -> u32 {
        let camera = self.v.camera.clone();
        self.spawn_meeting_stream(session, bwm, camera, video_call::E2ee::Camera)
    }

    /// A video stream of a meeting: its camera, or (no camera) viewing its shared screen. In
    /// an end-to-end meeting with the key context `context` and the keys known so far.
    fn spawn_meeting_stream(
        &mut self,
        session: u32,
        bwm: Option<commscraft_call_media::BwmConfig>,
        camera: String,
        context: video_call::E2ee,
    ) -> u32 {
        let e2ee = self.engine.conference_e2ee(session);
        let vid = self.next_id();
        let relay = self.relay(true);
        let h = video_call::spawn_with(
            vid,
            self.local_ip,
            relay,
            bwm,
            camera,
            video_call::E2ee::when(e2ee, context),
            self.v.video_tx.clone(),
        );
        self.v.handles.insert(vid, h);
        match (e2ee, context) {
            (true, video_call::E2ee::Screen) => self.screen_keys(vid, session),
            (true, _) => self.send_known_keys(vid, session),
            _ => {}
        }
        vid
    }

    fn to_video(&self, call: u32, m: video_call::ToVideo) {
        if let Some(h) = self
            .v
            .of_call
            .get(&call)
            .and_then(|vid| self.v.handles.get(vid))
        {
            let _ = h.tx.send(m);
        }
    }

    /// Ends the video and the RDP viewer of a call.
    fn stop_video(&mut self, call: u32) {
        if let Some(h) = self
            .v
            .of_call
            .remove(&call)
            .and_then(|v| self.v.handles.remove(&v))
        {
            let _ = h.tx.send(video_call::ToVideo::Stop);
        }
        if let Some(h) = self.v.rdp.remove(&call) {
            let _ = h.tx.send(rdp_call::ToRdp::Stop);
        }
        if let Some(id) = self
            .v
            .rdp_share_call
            .iter()
            .find(|(_, c)| **c == call)
            .map(|(id, _)| *id)
        {
            self.v.rdp_share_call.remove(&id);
            self.v.share_control.remove(&call);
            if let Some(h) = self.v.rdp_shares.remove(&id) {
                let _ = h.tx.send(rdp_share_call::ToShare::Stop);
            }
        }
        self.v.screen_offers.remove(&call);
        self.v.viewing.remove(&call);
        self.v.hybrid_calls.remove(&call);
    }

    /// A video call goes out (or is answered) once its audio and its video stream are ready.
    fn start_video_calls(&mut self, out: &Out) -> Vec<Output> {
        let t = now();
        let policy = self.policy();
        let both: Vec<(u32, u32)> = self
            .v
            .for_audio
            .iter()
            .filter(|(a, v)| {
                self.v.ready_audio.contains_key(a) && self.v.ready_video.contains_key(v)
            })
            .map(|(a, v)| (*a, *v))
            .collect();
        let mut o = Vec::new();
        for (aid, vid) in both {
            self.v.for_audio.remove(&aid);
            let (Some(local), Some(video)) = (
                self.v.ready_audio.remove(&aid),
                self.v.ready_video.remove(&vid),
            ) else {
                continue;
            };
            if let Some(to) = self.pending_out.remove(&aid) {
                let call = self.engine.next_call_id();
                self.media_of_call.insert(call, aid);
                self.v.of_call.insert(call, vid);
                self.outgoing.insert(call);
                out.event(AppEvent::CallStarted {
                    id: call,
                    peer: to.clone(),
                    incoming: false,
                    at: t,
                });
                out.event(AppEvent::CallKind {
                    id: call,
                    kind: CallKind::Video,
                });
                out.event(AppEvent::CallVideo {
                    id: call,
                    state: VideoState::Starting,
                });
                o.extend(self.engine.command(
                    C::VideoCall {
                        to,
                        local,
                        video,
                        policy,
                    },
                    t,
                ));
            } else if let Some(conversation) = self.pending_conf.remove(&aid) {
                // The meeting with video (function 28): audio and video to the A/V MCU; its
                // video comes back as the call's video.
                let call = self.engine.next_call_id();
                self.media_of_call.insert(call, aid);
                self.v.of_call.insert(call, vid);
                self.v.conf_video.insert(conversation, (vid, None));
                self.watch_meeting_video(conversation);
                self.outgoing.insert(call);
                // The meeting's call carries its audio too: recording and volumes apply.
                self.conf_call.insert(conversation, call);
                self.carry_over(conversation, call);
                out.event(AppEvent::CallStarted {
                    id: call,
                    peer: String::new(),
                    incoming: false,
                    at: t,
                });
                out.event(AppEvent::ConferenceCall {
                    id: call,
                    session: conversation,
                });
                out.event(AppEvent::CallKind {
                    id: call,
                    kind: CallKind::Video,
                });
                out.event(AppEvent::CallVideo {
                    id: call,
                    state: VideoState::Starting,
                });
                self.v.slots_sent.remove(&conversation);
                self.fill_video_slots(conversation, out);
                o.extend(self.engine.command(
                    C::JoinConferenceVideo {
                        conversation,
                        local,
                        video,
                        policy,
                        language: None,
                    },
                    t,
                ));
            } else if let Some(call) = self.pending_in.remove(&aid) {
                self.media_of_call.insert(call, aid);
                self.v.of_call.insert(call, vid);
                out.event(AppEvent::CallKind {
                    id: call,
                    kind: CallKind::Video,
                });
                out.event(AppEvent::CallVideo {
                    id: call,
                    state: VideoState::Starting,
                });
                o.extend(self.engine.command(
                    C::AcceptVideoCall {
                        call,
                        local,
                        video,
                        policy,
                    },
                    t,
                ));
            } else if let Some(h) = self.v.handles.remove(&vid) {
                let _ = h.tx.send(video_call::ToVideo::Stop);
            }
        }
        o
    }

    fn call_of_video(&self, vid: u32) -> Option<u32> {
        self.v
            .of_call
            .iter()
            .find(|(_, v)| **v == vid)
            .map(|(c, _)| *c)
    }

    fn video_event(&mut self, e: video_call::FromVideo, out: &Out) -> Vec<Output> {
        use video_call::FromVideo as V;
        let t = now();
        match e {
            V::Ready(vid, local) if self.v.conf_screen_pending.contains_key(&vid) => {
                let Some(conversation) = self.v.conf_screen_pending.remove(&vid) else {
                    return Vec::new();
                };
                self.v.conf_screen_video.insert(conversation, vid);
                let policy = self.policy();
                self.engine.command(
                    C::ViewConferenceScreen {
                        conversation,
                        video: local,
                        policy,
                    },
                    t,
                )
            }
            V::Ready(vid, local) if self.v.pending_accept.contains_key(&vid) => {
                let Some(call) = self.v.pending_accept.remove(&vid) else {
                    return Vec::new();
                };
                self.v.of_call.insert(call, vid);
                out.event(AppEvent::CallKind {
                    id: call,
                    kind: CallKind::Video,
                });
                self.engine
                    .command(C::AcceptCallVideo { call, video: local }, t)
            }
            V::Ready(vid, local) if self.v.pending_add.contains_key(&vid) => {
                let Some(call) = self.v.pending_add.remove(&vid) else {
                    return Vec::new();
                };
                self.v.of_call.insert(call, vid);
                out.event(AppEvent::CallKind {
                    id: call,
                    kind: CallKind::Video,
                });
                self.engine.command(
                    C::AddCallVideo {
                        call,
                        video: Some(local),
                    },
                    t,
                )
            }
            V::Ready(vid, local) if self.v.hybrid_video.contains_key(&vid) => {
                let Some(id) = self.v.hybrid_video.remove(&vid) else {
                    return Vec::new();
                };
                if let Some(r) = self.v.hybrid_ready.get_mut(&id) {
                    r.video = Some(local);
                }
                self.start_hybrid(id, out)
            }
            V::Ready(vid, local) if self.v.pending_share.contains_key(&vid) => {
                let Some((to, conference)) = self.v.pending_share.remove(&vid) else {
                    return Vec::new();
                };
                // In a meeting: to its application sharing MCU (function 43, CS-01 … CS-03).
                if let Some(conversation) = conference {
                    let policy = self.policy();
                    let o = self.engine.command(
                        C::ShareConferenceScreen {
                            conversation,
                            video: local,
                            policy,
                        },
                        t,
                    );
                    // Refused at once (lobby, already presenting): the stream ends.
                    if o.iter()
                        .any(|x| matches!(x, Output::Event(E::ConferenceShare { .. })))
                    {
                        self.v.conf_share_video.insert(conversation, vid);
                    } else if let Some(h) = self.v.handles.remove(&vid) {
                        let _ = h.tx.send(video_call::ToVideo::Stop);
                        self.v.e2ee_screens.remove(&vid);
                    }
                    return o;
                }
                let call = self.engine.next_call_id();
                self.v.of_call.insert(call, vid);
                self.v.own_shares.insert(call);
                self.outgoing.insert(call);
                out.event(AppEvent::CallStarted {
                    id: call,
                    peer: to.clone(),
                    incoming: false,
                    at: t,
                });
                out.event(AppEvent::CallKind {
                    id: call,
                    kind: CallKind::Sharing,
                });
                let policy = self.policy();
                self.engine.command(
                    C::ShareScreen {
                        to,
                        video: local,
                        policy,
                    },
                    t,
                )
            }
            V::Ready(vid, local) => match self.v.pending_screen.remove(&vid) {
                Some(call) => {
                    self.v.of_call.insert(call, vid);
                    let policy = self.policy();
                    self.engine.command(
                        C::AcceptScreenShare {
                            call,
                            video: local,
                            policy,
                        },
                        t,
                    )
                }
                None => {
                    self.v.ready_video.insert(vid, local);
                    self.start_video_calls(out)
                }
            },
            V::Selected(vid, local) => match self.call_of_video(vid) {
                Some(call) => self
                    .engine
                    .command(C::SetCallVideo { call, video: local }, t),
                None => Vec::new(),
            },
            V::Notice(_, n) => {
                out.notice(NoticeKind::Info, format!("video: {n}"));
                Vec::new()
            }
            // Our own camera picture for the self view.
            V::SelfFrame(id, width, height, rgba) => {
                if let Some(call) = self.call_of_video(id) {
                    out.event(AppEvent::VideoFrame {
                        call: call | commscraft_ui::model::SELF_VIEW,
                        width,
                        height,
                        rgba,
                    });
                }
                Vec::new()
            }
            // A further slot's picture (forwarding unit): into the participant's gallery tile.
            V::SlotFrame(id, slot, width, height, rgba) => {
                if let Some(call) = self.call_of_video(id) {
                    out.event(AppEvent::VideoFrame {
                        call: call | commscraft_ui::model::slot_view(slot),
                        width,
                        height,
                        rgba,
                    });
                }
                Vec::new()
            }
            // A received picture (embedded in the conversation window): video or shared window.
            V::Frame(id, width, height, rgba) => {
                let call = self
                    .call_of_video(id)
                    .or_else(|| self.v.rdp_call_of.get(&id).copied());
                if let Some(call) = call {
                    out.event(AppEvent::VideoFrame {
                        call,
                        width,
                        height,
                        rgba,
                    });
                }
                Vec::new()
            }
            // Only meetings switch sources.
            // No picture from the watched source: the next sender, if there is one.
            V::Stalled(vid) => {
                let watched = self
                    .v
                    .conf_video
                    .iter()
                    .find(|(_, (v, _))| *v == vid)
                    .map(|(c, (_, cur))| (*c, *cur));
                if let Some((conversation, current)) = watched {
                    let next = self.v.video_candidates.get(&conversation).and_then(|l| {
                        let at = l.iter().position(|m| Some(*m) == current)?;
                        l.get((at + 1) % l.len())
                            .copied()
                            .filter(|m| Some(*m) != current)
                    });
                    if let Some(msi) = next {
                        self.v.conf_video.insert(conversation, (vid, Some(msi)));
                        if let Some(h) = self.v.handles.get(&vid) {
                            let _ = h.tx.send(video_call::ToVideo::Source(msi));
                        }
                        self.fill_video_slots(conversation, out);
                    }
                }
                Vec::new()
            }
            V::PictureUpdate(vid) => match self.call_of_video(vid) {
                Some(call) => self.engine.command(C::RequestPictureUpdate { call }, t),
                None => Vec::new(),
            },
            V::Failed(vid, why) => {
                self.v.handles.remove(&vid);
                self.v.ready_video.remove(&vid);
                // The video of a share with RDP beside it failed before its call.
                if let Some(id) = self.v.hybrid_video.remove(&vid) {
                    self.v.hybrid_ready.remove(&id);
                    self.v.rdp_share_to.remove(&id);
                    if let Some(h) = self.v.rdp_shares.remove(&id) {
                        let _ = h.tx.send(rdp_share_call::ToShare::Stop);
                    }
                    out.notice(NoticeKind::Warning, format!("screen not shared: {why}"));
                    return Vec::new();
                }
                // No video stream for the other side's added video: audio only.
                if let Some(call) = self.v.pending_accept.remove(&vid) {
                    out.event(AppEvent::CallVideo {
                        id: call,
                        state: VideoState::Failed(why),
                    });
                    return self.engine.command(C::DeclineCallVideo { call }, t);
                }
                if let Some(call) = self.v.pending_add.remove(&vid) {
                    out.event(AppEvent::CallVideo {
                        id: call,
                        state: VideoState::Failed(why),
                    });
                    return Vec::new();
                }
                if let Some(call) = self.v.pending_screen.remove(&vid) {
                    out.event(AppEvent::CallVideo {
                        id: call,
                        state: VideoState::Failed(why),
                    });
                    return self.engine.command(C::Hangup { call }, t);
                }
                if let Some(call) = self.call_of_video(vid) {
                    self.v.of_call.remove(&call);
                    out.event(AppEvent::CallVideo {
                        id: call,
                        state: VideoState::Failed(why),
                    });
                }
                Vec::new()
            }
        }
    }

    /// A file transfer thread's news: its data stream for the INVITE or the 200 OK, the final
    /// offer, control messages to send, progress and the end.
    fn file_event(&mut self, e: file_call::FromFile, out: &Out) -> Vec<Output> {
        use file_call::FromFile as F;
        let t = now();
        match e {
            F::Ready(id, local) => {
                let policy = self.policy();
                if let Some((to, file)) = self.files.pending_send.remove(&id) {
                    let call = self.engine.next_call_id();
                    self.files.call_of.insert(id, call);
                    self.files.of_call.insert(call, id);
                    self.engine.command(
                        C::SendFile {
                            to,
                            local,
                            file,
                            policy,
                        },
                        t,
                    )
                } else if let Some(&call) = self.files.call_of.get(&id) {
                    self.engine.command(
                        C::AnswerFile {
                            call,
                            local,
                            policy,
                        },
                        t,
                    )
                } else {
                    Vec::new()
                }
            }
            F::Selected(id, local) => match self.files.call_of.get(&id) {
                Some(&call) => self.engine.command(C::UpdateCall { call, local }, t),
                None => Vec::new(),
            },
            F::Control(id, message) => match self.files.call_of.get(&id) {
                Some(&call) => self.engine.command(C::SendFileControl { call, message }, t),
                None => Vec::new(),
            },
            F::Progress(id, done, _) => {
                out.event(AppEvent::FileProgress { id, done });
                Vec::new()
            }
            F::Saved(id, path) => {
                out.event(AppEvent::FileState {
                    id,
                    state: commscraft_ui::model::FileState::Saved(path.display().to_string()),
                });
                Vec::new()
            }
            F::Notice(_, n) => {
                out.notice(NoticeKind::Info, n);
                Vec::new()
            }
            F::Ended(id, why) => {
                use commscraft_ui::model::FileState as S;
                let state = match why.as_str() {
                    "sent" => S::Sent,
                    "received" => S::Saved(String::new()),
                    "cancelled" | "stopped" | "the receiver declined" | "the sender stopped" => {
                        S::Cancelled
                    }
                    _ => S::Failed(why),
                };
                out.event(AppEvent::FileState { id, state });
                self.files.handles.remove(&id);
                self.files.pending_send.remove(&id);
                match self.files.call_of.remove(&id) {
                    Some(call) => {
                        self.files.of_call.remove(&call);
                        // The sender ends the call (observed); an ended call is ignored.
                        self.engine.command(C::Hangup { call }, t)
                    }
                    None => Vec::new(),
                }
            }
        }
    }

    /// Our screen shared over RDP (function 43, side B): the call goes out once the data stream
    /// is ready; the viewer's requests and control go to the sharing bar.
    fn share_event(&mut self, e: rdp_share_call::FromShare, out: &Out) -> Vec<Output> {
        use rdp_share_call::FromShare as S;
        let t = now();
        match e {
            S::Ready(id, local) if self.v.hybrid_ready.contains_key(&id) => {
                if let Some(r) = self.v.hybrid_ready.get_mut(&id) {
                    r.data = Some(local);
                }
                self.start_hybrid(id, out)
            }
            S::Ready(id, local) if self.v.rdp_share_conf.contains_key(&id) => {
                let Some(conversation) = self.v.rdp_share_conf.remove(&id) else {
                    return Vec::new();
                };
                let policy = self.policy();
                let o = self.engine.command(
                    C::ShareConferenceRdp {
                        conversation,
                        local,
                        policy,
                    },
                    t,
                );
                // Refused at once (the meeting takes no RDP, lobby, …): the capture stops.
                if o.iter()
                    .any(|x| matches!(x, Output::Event(E::ConferenceShare { .. })))
                {
                    self.v.conf_rdp_share.insert(conversation, id);
                } else if let Some(h) = self.v.rdp_shares.remove(&id) {
                    let _ = h.tx.send(rdp_share_call::ToShare::Stop);
                }
                o
            }
            S::Ready(id, local) => {
                let Some(to) = self.v.rdp_share_to.remove(&id) else {
                    return Vec::new();
                };
                let call = self.engine.next_call_id();
                let policy = self.policy();
                let outputs = self.engine.command(
                    C::ShareRdp {
                        to: to.clone(),
                        local,
                        policy,
                    },
                    t,
                );
                if !outputs.iter().any(|o| matches!(o, Output::Send(_))) {
                    if let Some(h) = self.v.rdp_shares.remove(&id) {
                        let _ = h.tx.send(rdp_share_call::ToShare::Stop);
                    }
                    out.notice(NoticeKind::Warning, "the screen cannot be shared now");
                    return outputs;
                }
                self.v.rdp_share_call.insert(id, call);
                self.v.share_control.insert(call, ShareControl::default());
                self.outgoing.insert(call);
                out.event(AppEvent::CallStarted {
                    id: call,
                    peer: to,
                    incoming: false,
                    at: t,
                });
                out.event(AppEvent::CallKind {
                    id: call,
                    kind: CallKind::Sharing,
                });
                out.event(AppEvent::ShareControl {
                    call,
                    state: Some(ShareControl::default()),
                });
                outputs
            }
            S::Selected(id, local) => match self.v.rdp_share_call.get(&id) {
                Some(&call) => self.engine.command(C::UpdateCall { call, local }, t),
                None => Vec::new(),
            },
            S::Notice(_, n) => {
                out.notice(NoticeKind::Info, n);
                Vec::new()
            }
            S::ControlRequest(id) => {
                let Some(&call) = self.v.rdp_share_call.get(&id) else {
                    return Vec::new();
                };
                let sc = self.v.share_control.entry(call).or_default();
                if sc.automatic {
                    // "Give control automatically": granted without asking.
                    if let Some(h) = self.v.rdp_shares.get(&id) {
                        let _ = h.tx.send(rdp_share_call::ToShare::AnswerControl(true));
                    }
                } else {
                    sc.requested = true;
                    out.event(AppEvent::ShareControl {
                        call,
                        state: Some(*sc),
                    });
                }
                Vec::new()
            }
            S::Control(id, on) => {
                if let Some(&call) = self.v.rdp_share_call.get(&id) {
                    let sc = self.v.share_control.entry(call).or_default();
                    sc.granted = on;
                    sc.requested = false;
                    out.event(AppEvent::ShareControl {
                        call,
                        state: Some(*sc),
                    });
                }
                Vec::new()
            }
            S::Ended(id, why) => {
                self.v.rdp_shares.remove(&id);
                // Before its call: the video beside it stops too.
                if let Some(r) = self.v.hybrid_ready.remove(&id) {
                    self.v.hybrid_video.remove(&r.video_id);
                    if let Some(h) = self.v.handles.remove(&r.video_id) {
                        let _ = h.tx.send(video_call::ToVideo::Stop);
                    }
                }
                self.v.conf_rdp_share.retain(|_, s| *s != id);
                let pending = self.v.rdp_share_to.remove(&id).is_some()
                    | self.v.rdp_share_conf.remove(&id).is_some();
                match self.v.rdp_share_call.remove(&id) {
                    Some(call) => {
                        self.v.share_control.remove(&call);
                        out.event(AppEvent::ShareControl { call, state: None });
                        out.notice(NoticeKind::Info, format!("screen sharing {why}"));
                        self.engine.command(C::Hangup { call }, t)
                    }
                    // Before the call went out: it could not start.
                    None if pending => {
                        out.notice(NoticeKind::Warning, format!("screen not shared: {why}"));
                        Vec::new()
                    }
                    // Stopped with its call (hung up or ended by the viewer).
                    None => Vec::new(),
                }
            }
        }
    }

    /// A share as video with RDP beside it: the call goes out once both descriptions are ready.
    fn start_hybrid(&mut self, id: u32, out: &Out) -> Vec<Output> {
        let t = now();
        let ready = self
            .v
            .hybrid_ready
            .get(&id)
            .is_some_and(|r| r.video.is_some() && r.data.is_some());
        if !ready {
            return Vec::new();
        }
        let Some(r) = self.v.hybrid_ready.remove(&id) else {
            return Vec::new();
        };
        let (Some(video), Some(local), Some(to)) =
            (r.video, r.data, self.v.rdp_share_to.remove(&id))
        else {
            return Vec::new();
        };
        let call = self.engine.next_call_id();
        let policy = self.policy();
        let outputs = self.engine.command(
            C::ShareHybrid {
                to: to.clone(),
                local,
                video,
                policy,
            },
            t,
        );
        if !outputs.iter().any(|o| matches!(o, Output::Send(_))) {
            if let Some(h) = self.v.rdp_shares.remove(&id) {
                let _ = h.tx.send(rdp_share_call::ToShare::Stop);
            }
            if let Some(h) = self.v.handles.remove(&r.video_id) {
                let _ = h.tx.send(video_call::ToVideo::Stop);
            }
            out.notice(NoticeKind::Warning, "the screen cannot be shared now");
            return outputs;
        }
        self.v.rdp_share_call.insert(id, call);
        self.v.of_call.insert(call, r.video_id);
        self.v.own_shares.insert(call);
        self.v.hybrid_calls.insert(call);
        self.v.share_control.insert(call, ShareControl::default());
        self.outgoing.insert(call);
        out.event(AppEvent::CallStarted {
            id: call,
            peer: to,
            incoming: false,
            at: t,
        });
        out.event(AppEvent::CallKind {
            id: call,
            kind: CallKind::Sharing,
        });
        out.event(AppEvent::ShareControl {
            call,
            state: Some(ShareControl::default()),
        });
        outputs
    }

    /// The RDP share of a call, if our screen is shared over RDP in it.
    fn share_of_call(&self, call: u32) -> Option<&rdp_share_call::ShareHandle> {
        self.v
            .rdp_share_call
            .iter()
            .find(|(_, c)| **c == call)
            .and_then(|(id, _)| self.v.rdp_shares.get(id))
    }

    fn rdp_event(&mut self, e: rdp_call::FromRdp, out: &Out) -> Vec<Output> {
        use rdp_call::FromRdp as R;
        let t = now();
        match e {
            R::Ready(rid, local) if self.v.conf_rdp_pending.contains_key(&rid) => {
                let Some(conversation) = self.v.conf_rdp_pending.remove(&rid) else {
                    return Vec::new();
                };
                let policy = self.policy();
                self.engine.command(
                    C::ViewConferenceRdp {
                        conversation,
                        local,
                        policy,
                    },
                    t,
                )
            }
            R::Ready(rid, local) => match self.v.pending_rdp.remove(&rid) {
                Some(call) => {
                    self.v.rdp_call_of.insert(rid, call);
                    let policy = self.policy();
                    self.engine.command(
                        C::AcceptRdpShare {
                            call,
                            local,
                            policy,
                        },
                        t,
                    )
                }
                None => Vec::new(),
            },
            R::Selected(rid, local) => match self.v.rdp_call_of.get(&rid) {
                Some(&call) => self.engine.command(C::UpdateCall { call, local }, t),
                None => Vec::new(),
            },
            R::Notice(rid, n) => {
                if let Some(&call) = self.v.rdp_call_of.get(&rid) {
                    if n.starts_with("viewing") {
                        out.event(AppEvent::CallVideo {
                            id: call,
                            state: VideoState::Window,
                        });
                        // A screen shared 1:1 over RDP: control can be asked for.
                        if self.v.rdp.contains_key(&call) {
                            out.event(AppEvent::RemoteControl {
                                call,
                                state: Some(commscraft_ui::model::RemoteControl::Offered),
                            });
                        }
                    }
                }
                out.notice(NoticeKind::Info, n);
                Vec::new()
            }
            R::Control(rid, on) => {
                if let Some(&call) = self.v.rdp_call_of.get(&rid) {
                    use commscraft_ui::model::RemoteControl as Rc;
                    out.event(AppEvent::RemoteControl {
                        call,
                        state: Some(if on { Rc::Granted } else { Rc::Offered }),
                    });
                }
                Vec::new()
            }
            R::ControlRefused(rid, reason) => {
                if let Some(&call) = self.v.rdp_call_of.get(&rid) {
                    trace_line(&format!("control refused: reason {reason:#010x}"));
                    out.event(AppEvent::RemoteControl {
                        call,
                        state: Some(commscraft_ui::model::RemoteControl::Offered),
                    });
                    out.notice(
                        NoticeKind::Info,
                        "control of the shared screen was declined – the presenter can still give you control from their sharing toolbar",
                    );
                }
                Vec::new()
            }
            R::Ended(rid, why) => {
                let call = self
                    .v
                    .pending_rdp
                    .remove(&rid)
                    .or_else(|| self.v.rdp_call_of.remove(&rid));
                match call {
                    Some(call) if self.v.rdp.remove(&call).is_some() => {
                        out.event(AppEvent::CallVideo {
                            id: call,
                            state: VideoState::Failed(why),
                        });
                        // Viewing was all the call was for.
                        self.engine.command(C::Hangup { call }, t)
                    }
                    _ => Vec::new(),
                }
            }
        }
    }

    fn to_media(&self, call: u32, m: calls::ToMedia) {
        if let Some(h) = self
            .media_of_call
            .get(&call)
            .and_then(|id| self.media.get(id))
        {
            let _ = h.tx.send(m);
        }
    }

    fn stop_media(&mut self) {
        for (_, h) in std::mem::take(&mut self.media) {
            let _ = h.tx.send(calls::ToMedia::Stop);
        }
        for (_, h) in std::mem::take(&mut self.v.handles) {
            let _ = h.tx.send(video_call::ToVideo::Stop);
        }
        for (_, h) in std::mem::take(&mut self.v.rdp) {
            let _ = h.tx.send(rdp_call::ToRdp::Stop);
        }
        for (_, h) in std::mem::take(&mut self.v.rdp_shares) {
            let _ = h.tx.send(rdp_share_call::ToShare::Stop);
        }
        self.v.rdp_share_to.clear();
        self.v.rdp_share_conf.clear();
        self.v.conf_rdp_share.clear();
        self.v.rdp_share_call.clear();
        self.v.share_control.clear();
        for (_, (h, _)) in std::mem::take(&mut self.content) {
            let _ = h.tx.send(meeting_content::ToContent::Stop);
        }
    }

    /// Asks the photo thread for the photos of the user and the contacts, once provisioning
    /// (the photo policy, the address book service) is known; the thread fetches each once.
    /// The speaker and microphone for calls; running calls switch at once (MCE-05).
    fn set_call_devices(&mut self, audio_device: String, mic_device: String) {
        if audio_device == self.audio_device && mic_device == self.mic_device {
            return;
        }
        self.audio_device = audio_device;
        self.mic_device = mic_device;
        let cfg = self.audio_config();
        for h in self.media.values() {
            let _ = h.tx.send(calls::ToMedia::Devices {
                speaker: cfg.device.clone(),
                microphone: cfg.capture_device.clone(),
            });
        }
    }

    /// The audio device for calls: the user's choice if the adapter accepts it, else the
    /// default.
    fn audio_config(&self) -> commscraft_audio_alsa::Config {
        let chosen = commscraft_audio_alsa::Config {
            device: if self.audio_device.is_empty() {
                "default".into()
            } else {
                self.audio_device.clone()
            },
            capture_device: self.mic_device.clone(),
            ..Default::default()
        };
        if chosen.validate().is_ok() {
            chosen
        } else {
            commscraft_audio_alsa::Config::default()
        }
    }

    /// Asks the A/V MCU for a sender's video in this meeting (CA-13): the one watched stays
    /// while it sends, else the first candidate.
    fn watch_meeting_video(&mut self, conversation: u32) {
        let Some((vid, current)) = self.v.conf_video.get(&conversation).copied() else {
            return;
        };
        let candidates = self
            .v
            .video_candidates
            .get(&conversation)
            .cloned()
            .unwrap_or_default();
        if current.is_some_and(|c| candidates.contains(&c)) {
            return;
        }
        if let Some(&msi) = candidates.first() {
            self.v.conf_video.insert(conversation, (vid, Some(msi)));
            if let Some(h) = self.v.handles.get(&vid) {
                let _ = h.tx.send(video_call::ToVideo::Source(msi));
            }
        }
    }

    /// A forwarding unit's further slots (SR-95): the candidates other than the main video, in
    /// order, at most three; the video thread asks for them only on the unit's terms, and the
    /// gallery shows each in the participant's tile.
    fn fill_video_slots(&mut self, conversation: u32, out: &Out) {
        let Some((vid, current)) = self.v.conf_video.get(&conversation).copied() else {
            return;
        };
        let candidates = self
            .v
            .video_candidates
            .get(&conversation)
            .cloned()
            .unwrap_or_default();
        let slots: Vec<u32> = candidates
            .into_iter()
            .filter(|m| Some(*m) != current)
            .take(3)
            .collect();
        if self.v.slots_sent.get(&conversation) == Some(&slots) {
            return;
        }
        if let Some(h) = self.v.handles.get(&vid) {
            let _ = h.tx.send(video_call::ToVideo::Slots(slots.clone()));
        }
        if let Some(call) = self.conf_call.get(&conversation).copied() {
            let uris = self.v.video_uris.get(&conversation);
            let named: Vec<(u8, String)> = slots
                .iter()
                .enumerate()
                .filter_map(|(k, m)| {
                    uris.and_then(|u| u.get(m))
                        .map(|u| ((k + 1) as u8, u.clone()))
                })
                .collect();
            out.event(AppEvent::VideoSlots { call, slots: named });
        }
        self.v.slots_sent.insert(conversation, slots);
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

    fn stop_content(&mut self, conversation: u32) {
        self.content_ready.remove(&conversation);
        self.pending_content.remove(&conversation);
        if let Some((h, _)) = self.content.remove(&conversation) {
            let _ = h.tx.send(meeting_content::ToContent::Stop);
        }
    }

    /// The view's changes of an end-to-end meeting's content.
    fn e2ee_changes(
        &self,
        session: u32,
        changes: Vec<commscraft_ui::content::ContentChange>,
        out: &Out,
    ) {
        for change in changes {
            out.event(AppEvent::Content { session, change });
        }
    }

    /// A user's action on an end-to-end meeting's content: its messages to the group, its
    /// changes to the view; refused (beyond a bound, no such content) with a notice.
    fn e2ee_done(
        &mut self,
        session: u32,
        done: Option<(Vec<Vec<u8>>, Vec<commscraft_ui::content::ContentChange>)>,
        t: u64,
        out: &Out,
    ) -> Vec<Output> {
        let Some((sent, changes)) = done else {
            out.notice(NoticeKind::Warning, "the meeting content did not take this");
            return Vec::new();
        };
        self.e2ee_changes(session, changes, out);
        let mut outputs = Vec::new();
        for data in sent {
            outputs.extend(self.engine.command(
                C::E2eeSend {
                    conversation: session,
                    data,
                    to: Vec::new(),
                },
                t,
            ));
        }
        outputs
    }

    /// What the meeting content reports, as changes for the interface.
    fn content_event(&mut self, c: meeting_content::FromContent, out: &Out) {
        use commscraft_psom::client::Event as P;
        use commscraft_ui::content::{ContentChange as Ch, ContentKind};
        let (session, e) = match c {
            meeting_content::FromContent::Line(..) => return,
            meeting_content::FromContent::Ended(session, reason) => {
                self.content.remove(&session);
                out.event(AppEvent::ContentEnded { session, reason });
                return;
            }
            meeting_content::FromContent::Event(session, e) => (session, *e),
        };
        let Some((_, users)) = self.content.get_mut(&session) else {
            return;
        };
        let change = match e {
            P::Connected => Ch::Connected,
            P::UsersAdded(list) => {
                for (id, uri, name) in list {
                    if users.len() < 2000 {
                        users.insert(id, if name.is_empty() { uri } else { name });
                    }
                }
                return;
            }
            P::UsersRemoved(ids) => {
                for id in ids {
                    users.remove(&id);
                }
                return;
            }
            P::ContentAdded { content, kind } => Ch::Added {
                id: content,
                kind: ContentKind::of(&kind),
            },
            P::ContentRemoved(id) => Ch::Removed(id),
            P::Title { content, title } => Ch::Title { id: content, title },
            P::ActiveContent(id) => Ch::Presented(id),
            P::ActivePresenter(0) => Ch::Presenter(String::new()),
            P::ActivePresenter(u) => {
                Ch::Presenter(users.get(&u).cloned().unwrap_or_else(|| u.to_string()))
            }
            P::FileInfo {
                content,
                name,
                size,
            } => Ch::File {
                id: content,
                name,
                size,
            },
            P::PollQuestion {
                content,
                question,
                choices,
            } => Ch::PollQuestion {
                id: content,
                question,
                choices,
            },
            P::PollResults { content, results } => Ch::PollResults {
                id: content,
                results,
            },
            P::PollOpen { content, open } => Ch::PollOpen { id: content, open },
            P::PollLocalVote { content, choice } => Ch::Voted {
                id: content,
                choice,
            },
            P::Annotations { content, count } => Ch::Annotations { id: content, count },
            P::AnnotationsAdded {
                content,
                added: list,
            }
            | P::AnnotationsUpdated {
                content,
                updated: list,
            } => Ch::Shapes {
                id: content,
                shapes: list.iter().filter_map(ui_shape).collect(),
            },
            P::AnnotationsRemoved { content, ids, all } => Ch::ShapesRemoved {
                id: content,
                ids,
                all,
            },
            P::ContentCreated { .. } => return,
            P::CreationFailed { why, .. } => {
                out.notice(NoticeKind::Warning, format!("content not created: {why}"));
                return;
            }
            P::AnnotationRefused { what, .. } => {
                out.notice(
                    NoticeKind::Warning,
                    format!("the whiteboard did not take the drawing ({what})"),
                );
                return;
            }
            P::Slides { content, count } => Ch::Slides {
                id: content,
                count: usize::try_from(count).unwrap_or(0),
            },
            P::SlideLocation { content, location } => Ch::SlideAt {
                id: content,
                at: slide_of(&location),
            },
            // Ready: content waiting for the connection is created now.
            P::Ready => {
                self.content_ready.insert(session);
                if let (Some(list), Some((h, _))) = (
                    self.pending_content.remove(&session),
                    self.content.get(&session),
                ) {
                    for c in list {
                        let _ = h.tx.send(meeting_content::ToContent::Create(c));
                    }
                }
                return;
            }
            P::Owner { .. }
            | P::Presented { .. }
            | P::UrlBase(_)
            | P::PollResultsVisible { .. }
            | P::NotesTitles { .. }
            | P::Closed(_) => return,
        };
        out.event(AppEvent::Content { session, change });
    }

    /// Offline IM is offered: the server's policy asks for it (`EvaluateOfflineIM`, observed),
    /// automatic archiving is not turned off (documented condition) and Exchange is in reach.
    fn offline_im_allowed(&self) -> bool {
        let c = self.services.as_deref();
        c.and_then(|c| c.evaluate_offline_im) == Some(true)
            && c.and_then(|c| c.im_auto_archiving) != Some(false)
            && self.photos.is_some()
    }

    /// The capabilities once signed in, with offline IM as the policy says.
    fn capabilities(&self) -> Capabilities {
        let mut c = online_capabilities(self.engine.has_persistent_chat());
        c.offline_im = if self.offline_im_allowed() {
            Gate::Available
        } else {
            Gate::Unavailable(Reason::ServerDisabled)
        };
        c
    }

    /// A conversation this side opened with one contact of the user's own SIP domain was
    /// refused with 480 (the contact is signed out): its messages wait for the
    /// missed-conversation mail. Contacts of other domains are left out on purpose – there the
    /// mail would be a plain one (documented) and leave the organisation.
    fn queue_for_mail(&mut self, conversation: u32, status: u16) -> Option<ConvKey> {
        let peer = self.started_with.remove(&conversation)?;
        if !self.offline_im_allowed() || !offline_im_peer(self.engine.aor(), &peer, status) {
            return None;
        }
        let key = self.opened.get(&conversation).copied().or_else(|| {
            self.keys
                .iter()
                .find(|(_, v)| **v == conversation)
                .map(|(k, _)| *k)
        })?;
        self.opened.remove(&conversation);
        self.keys.remove(&key);
        let lines = self
            .transcripts
            .remove(&conversation)
            .map(|t| t.lines)
            .unwrap_or_default();
        for l in lines {
            self.offline_im.queue.push(&peer, l.time, l.text);
        }
        self.offline_im.keys.insert(key, peer);
        Some(key)
    }

    /// The result of a missed-conversation mail.
    fn offline_done(&mut self, peer: String, r: Result<(), String>, out: &Out) {
        self.offline_im.pending.remove(&peer);
        match r {
            Ok(()) => {
                trace_line("messages for a signed-out contact sent as a missed-conversation mail");
                out.event(AppEvent::OfflineSent { peer, ok: true })
            }
            Err(e) => {
                out.notice(
                    NoticeKind::Warning,
                    format!("messages for a signed-out contact not sent: {e}"),
                );
                out.event(AppEvent::OfflineSent { peer, ok: false })
            }
        }
    }

    /// The session ends: on signing out everything waiting goes now; then mails already handed
    /// to the Exchange thread are waited for (bounded), so their result is still shown. What
    /// stays unconfirmed is shown as not delivered. After a lost connection the messages not
    /// yet handed keep waiting for the next connection.
    fn end_offline(&mut self, signed_out: bool, done: &Receiver<crate::photos::Done>, out: &Out) {
        if signed_out {
            self.offline_im.queue.hurry();
            self.offline_tick(now(), out);
        }
        let until = Instant::now() + OFFLINE_WAIT;
        while !self.offline_im.pending.is_empty() {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            match done.recv_timeout(left) {
                Ok(crate::photos::Done::OfflineIm(peer, r)) => self.offline_done(peer, r, out),
                Ok(_) => {}
                Err(_) => break,
            }
        }
        let unconfirmed: Vec<String> = std::mem::take(&mut self.offline_im.pending)
            .into_iter()
            .collect();
        if !unconfirmed.is_empty() {
            out.notice(
                NoticeKind::Warning,
                "messages for a signed-out contact: the mail was not confirmed before the connection ended",
            );
        }
        for peer in unconfirmed {
            out.event(AppEvent::OfflineSent { peer, ok: false });
        }
    }

    /// Sends the missed-conversation mails that are due.
    fn offline_tick(&mut self, now: u64, out: &Out) {
        use commscraft_ews::offline_im::Missed;
        // Not yet signed in again after a reconnection: the messages keep waiting.
        if self.photos.is_none() {
            return;
        }
        for (peer, messages) in self.offline_im.queue.due(now) {
            let from_name = if self.profile.name.is_empty() {
                self.profile.uri.trim_start_matches("sip:").to_string()
            } else {
                self.profile.name.clone()
            };
            let mail = Missed {
                from_uri: self.profile.uri.clone(),
                from_name,
                to_uri: peer.clone(),
                to_name: self.contact_name(&peer).unwrap_or_default(),
                to_address: String::new(),
                messages,
            };
            let handed = self.photos.as_ref().is_some_and(|p| p.offline_im(mail));
            if handed {
                self.offline_im.pending.insert(peer);
            } else {
                out.event(AppEvent::OfflineSent { peer, ok: false });
                out.notice(
                    NoticeKind::Warning,
                    "messages for a signed-out contact not sent: Exchange is not reachable",
                );
            }
        }
    }

    fn session_of(&self, key: ConvKey, session: Option<u32>) -> Option<u32> {
        session.or_else(|| self.keys.get(&key).copied())
    }

    /// Shows the next trust question for an Exchange address from a colleague's contact card,
    /// else the next question about a UCWA password grant, unless one is on screen (one at a
    /// time; issues #313, #350).
    fn ask_trust(&mut self, out: &Out) {
        if self.trust_asking.is_some() || self.grant_asking.is_some() {
            return;
        }
        let user_domain = self
            .engine
            .aor()
            .rsplit('@')
            .next()
            .unwrap_or_default()
            .to_string();
        if !self.trust_queue.is_empty() {
            let (domain, host, provisioned) = self.trust_queue.remove(0);
            self.trust_asking = Some(domain.clone());
            out.event(AppEvent::TrustQuestion(
                commscraft_ui::model::TrustQuestion {
                    host,
                    domain,
                    user_domain,
                    named_by: String::new(),
                    from_presence: !provisioned,
                    from_provisioning: provisioned,
                    password_grant: false,
                },
            ));
        } else if let Some((host, _)) = self.grant_waiting.first() {
            let host = host.clone();
            self.grant_asking = Some(host.clone());
            out.event(AppEvent::TrustQuestion(
                commscraft_ui::model::TrustQuestion {
                    domain: host.clone(),
                    host,
                    user_domain,
                    named_by: String::new(),
                    from_presence: false,
                    from_provisioning: false,
                    password_grant: true,
                },
            ));
        }
    }

    /// The web services the own sign-in server named in its provisioning (address book files,
    /// its search and the distribution lists: [MS-SIPREGE] §2.2.2.5) on a host outside the SIP
    /// domain that the user did not agree to yet: the user is asked once per run and host, with
    /// exactly that host; until then the service stays off (the trust rule of issue #349).
    fn ask_provisioned_hosts(
        &mut self,
        c: &commscraft_provisioning::ServerConfiguration,
        out: &Out,
    ) {
        let urls = [
            &c.abs_internal,
            &c.abs_external,
            &c.dlx_internal,
            &c.dlx_external,
            &c.abwq_internal,
            &c.abwq_external,
        ];
        for s in urls.into_iter().flatten() {
            if s.in_user_domain || self.trust.trusts(&s.host) {
                continue;
            }
            let Some(host) = commscraft_url::dns_host(&s.host) else {
                continue;
            };
            if self.trust_provisioned.contains(&host) || self.trust_provisioned.len() >= 4 {
                continue;
            }
            self.trust_provisioned.push(host.clone());
            self.trust_queue.push((host.clone(), host, true));
        }
        self.ask_trust(out);
    }

    /// The password grant's body from the sign-in's credentials.
    fn grant_body(&self) -> Result<zeroize::Zeroizing<String>, String> {
        self.engine
            .with_credentials(commscraft_client::ucwa::password_grant_body)
            .flatten()
            .ok_or_else(|| "no password for a password sign-in".to_string())
    }

    /// The user's answer about the password grant for `host`: the waiting grants get the body
    /// or a refusal; a yes is remembered for the account, a no holds for this run.
    fn answer_grant(&mut self, host: &str, yes: bool) {
        if yes {
            self.grant_consent.remember(host);
        } else if !self.grant_declined.iter().any(|h| h == host) {
            self.grant_declined.push(host.to_string());
        }
        let (now_answered, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.grant_waiting)
            .into_iter()
            .partition(|(h, _)| h == host);
        self.grant_waiting = rest;
        for (_, reply) in now_answered {
            let _ = reply.send(if yes {
                self.grant_body()
            } else {
                Err(DECLINED_GRANT.into())
            });
        }
    }

    fn command(&mut self, c: ToWorker, out: &Out) -> Vec<Output> {
        let t = now();
        match c {
            ToWorker::ResetStatus => self.engine.command(C::ResetStatus, t),
            ToWorker::SetDelegate { uri, add } if uri.starts_with("sip:") => {
                self.engine.command(C::SetDelegate { uri, add }, t)
            }
            ToWorker::SetDelegate { .. } => Vec::new(),
            ToWorker::CallOnBehalf { peer, boss } => {
                let id = self.spawn_media(Some(&peer), None);
                self.pending_on_behalf.insert(id, (peer, boss));
                Vec::new()
            }
            ToWorker::SetForwarding(f) => {
                // RE-50/RE-51: only SIP addresses (contacts), no phone numbers; the rest of
                // the server's rules (team, delegates) is kept.
                let sip = |t: Option<String>| t.filter(|t| t.starts_with("sip:"));
                let mut next = self.routing.clone();
                next.forward_to = sip(f.forward_to);
                next.immediate = f.immediate && next.forward_to.is_some();
                next.ring_seconds = f.ring_seconds.map(|s| s.clamp(5, 1200));
                next.simultaneous_ring = sip(f.simultaneous_ring);
                next.work_hours = f.work_hours;
                next.e911_active = false;
                // RE-71: the team call group from the contacts; the delegates ringing uses the
                // delegate list the server keeps (PR-21).
                next.team = f
                    .team
                    .into_iter()
                    .filter(|m| m.starts_with("sip:"))
                    .take(commscraft_presence::MAX_ROUTING_TARGETS)
                    .collect();
                next.team_ring = f.team_ring && !next.team.is_empty();
                next.delegates = self
                    .delegate_list
                    .iter()
                    .take(commscraft_presence::MAX_ROUTING_TARGETS)
                    .cloned()
                    .collect();
                next.delegate_ring =
                    f.delegate_ring && !next.team_ring && !next.delegates.is_empty();
                next.skip_primary = f.skip_primary && next.delegate_ring;
                next.user_seconds = f.user_seconds.map(|s| s.min(1200));
                match next.preamble() {
                    Ok(_) => self.engine.command(C::SetForwarding(next), t),
                    Err(e) => {
                        out.notice(
                            NoticeKind::Warning,
                            format!("call forwarding not changed: {e:?}"),
                        );
                        Vec::new()
                    }
                }
            }
            ToWorker::AnswerTrust(yes) => {
                if let Some(host) = self.grant_asking.take() {
                    self.answer_grant(&host, yes);
                    self.ask_trust(out);
                    return Vec::new();
                }
                let Some(domain) = self.trust_asking.take() else {
                    return Vec::new();
                };
                let waiting: Vec<String> = self
                    .trust_pending
                    .iter()
                    .filter(|(d, _)| *d == domain)
                    .map(|(_, u)| u.clone())
                    .collect();
                self.trust_pending.retain(|(d, _)| *d != domain);
                if yes {
                    self.trust.remember(&domain);
                    if let Some(photos) = &self.photos {
                        photos.trust_domain(&domain);
                        // A provisioned address book service: its files are fetched now (the
                        // search and the distribution lists use it from the next request on).
                        if self.trust_provisioned.contains(&domain) {
                            if let Some(c) = self.services.as_deref() {
                                photos.address_book(c);
                            }
                        }
                        for url in waiting {
                            if self.ews_hints.len() < 8 && !self.ews_hints.contains(&url) {
                                photos.ews_hint(&url);
                                self.ews_hints.push(url);
                            }
                        }
                        if !self.calendar_ok {
                            self.calendar_next = None;
                        }
                    }
                }
                self.ask_trust(out);
                Vec::new()
            }
            ToWorker::ScheduleMeeting {
                subject,
                minutes,
                access,
                join,
            } => {
                self.join_scheduled = join;
                self.engine.command(
                    C::ScheduleMeeting {
                        subject,
                        minutes,
                        admission: admission_of(access),
                        extras: meeting_extras(),
                    },
                    t,
                )
            }
            ToWorker::ChangeMeeting {
                conference_id,
                subject,
                minutes,
                access,
            } => self.engine.command(
                C::ChangeMeeting {
                    conference_id,
                    subject,
                    minutes,
                    admission: admission_of(access),
                    extras: meeting_extras(),
                },
                t,
            ),
            ToWorker::CancelMeeting { conference_id } => self.engine.command(
                C::CancelMeeting {
                    conference_id,
                    static_meeting: false,
                },
                t,
            ),
            ToWorker::JoinMeetingLink(link) => {
                match &self.photos {
                    Some(p) => p.meeting_link(&link),
                    None => out.notice(NoticeKind::Warning, "not signed in"),
                }
                Vec::new()
            }
            ToWorker::ParticipantVolume {
                session,
                user,
                percent,
            } => {
                let key = user.to_ascii_lowercase();
                let percent = percent.min(200);
                self.volumes.insert((session, key.clone()), percent);
                let ssrc = self
                    .audio_ssrcs
                    .get(&session)
                    .and_then(|m| m.get(&key))
                    .copied();
                if let (Some(ssrc), Some(call)) = (ssrc, self.conf_call.get(&session).copied()) {
                    self.to_media(call, calls::ToMedia::SourceVolume { ssrc, percent });
                }
                Vec::new()
            }
            ToWorker::ConferenceCommand {
                session,
                command: commscraft_ui::model::ConfCommand::Record(recording),
            } => self.engine.command(
                C::ConferenceRecording {
                    conversation: session,
                    recording,
                },
                t,
            ),
            ToWorker::ConferenceCommand { session, command } => {
                use commscraft_session::ConferenceAction as A;
                use commscraft_ui::model::ConfCommand as K;
                let action = match command {
                    K::Admit(users) => A::Lobby { users, admit: true },
                    K::Deny(user) => A::Lobby {
                        users: vec![user],
                        admit: false,
                    },
                    K::Role { user, presenter } => A::Role { user, presenter },
                    K::Remove(user) => A::Remove { user },
                    K::MuteUser { user, mute } => A::MuteUser { user, mute },
                    K::MuteAudience(m) => A::MuteAudience(m),
                    K::Lock(l) => A::Lock(l),
                    K::Options {
                        access,
                        presenters,
                        phone_bypass,
                    } => A::Options(commscraft_conf::MeetingOptions {
                        admission: admission_of(access),
                        autopromote: match presenters {
                            commscraft_ui::model::Presenters::Nobody => 0,
                            commscraft_ui::model::Presenters::Organisation => {
                                commscraft_conf::AUTOPROMOTE_COMPANY
                            }
                            commscraft_ui::model::Presenters::Everyone => {
                                commscraft_conf::AUTOPROMOTE_EVERYONE
                                    | commscraft_conf::AUTOPROMOTE_COMPANY
                            }
                        },
                        pstn_lobby_bypass: phone_bypass,
                    }),
                    K::Announcements(on) => A::Announcements(on),
                    K::End => A::End,
                    K::Record(_) => return Vec::new(),
                };
                self.engine.command(
                    C::ConferenceControl {
                        conversation: session,
                        action,
                    },
                    t,
                )
            }
            ToWorker::AudioDevices {
                audio_device,
                mic_device,
            } => {
                self.set_call_devices(audio_device, mic_device);
                Vec::new()
            }
            ToWorker::MachineActivity(a) => {
                trace_line(&format!("machine state: {a:?}"));
                self.engine.command(C::SetMachineActivity(a), t)
            }
            ToWorker::SetNote(n) => self.engine.command(C::SetNote(Some(n)), t),
            ToWorker::SetPresence(p) => match user_status(p) {
                Some(st) => self.engine.command(C::SetStatus(st), t),
                None => Vec::new(),
            },
            // As the Windows client: the conversation is only set up with its first message, which
            // the invitation carries (the other side sees it at once).
            ToWorker::StartConversation { key, peer } => {
                self.unstarted.insert(key, peer);
                Vec::new()
            }
            // Offline IM: the contact is signed out – the message joins the waiting ones.
            ToWorker::SendText {
                key,
                session: None,
                text,
            } if self.offline_im.keys.contains_key(&key) => {
                if let Some(peer) = self.offline_im.keys.get(&key).cloned() {
                    self.offline_im.queue.push(&peer, t, text);
                    out.event(AppEvent::OfflineQueued { key });
                }
                Vec::new()
            }
            ToWorker::SendText { key, session, text }
                if session.is_none()
                    && !self.keys.contains_key(&key)
                    && self.unstarted.contains_key(&key) =>
            {
                let Some(peer) = self.unstarted.remove(&key) else {
                    return Vec::new();
                };
                let id = self.engine.next_conversation_id();
                self.opened.insert(id, key);
                self.keys.insert(key, id);
                if !is_conference_uri(&peer) {
                    self.started_with.insert(id, peer.clone());
                }
                let me = if self.profile.name.is_empty() {
                    self.profile.uri.trim_start_matches("sip:").to_string()
                } else {
                    self.profile.name.clone()
                };
                self.transcripts
                    .entry(id)
                    .or_default()
                    .add_line(commscraft_ews::history::Line {
                        time: t,
                        sender: me,
                        text: text.clone(),
                    });
                let mut o = self.engine.command(
                    C::StartConversation {
                        to: peer,
                        first: Some(text),
                    },
                    t,
                );
                // The first message (sent once the session is up) already with high priority.
                if self.urgent_keys.contains(&key) {
                    o.extend(self.engine.command(
                        C::SetUrgent {
                            conversation: id,
                            urgent: true,
                        },
                        t,
                    ));
                }
                o
            }
            ToWorker::SetUrgent {
                key,
                session,
                urgent,
            } => {
                if urgent {
                    self.urgent_keys.insert(key);
                } else {
                    self.urgent_keys.remove(&key);
                }
                match self.session_of(key, session) {
                    Some(conversation) => self.engine.command(
                        C::SetUrgent {
                            conversation,
                            urgent,
                        },
                        t,
                    ),
                    None => Vec::new(),
                }
            }
            ToWorker::SendText { key, session, text } => match self.session_of(key, session) {
                Some(conversation) => {
                    let me = if self.profile.name.is_empty() {
                        self.profile.uri.trim_start_matches("sip:").to_string()
                    } else {
                        self.profile.name.clone()
                    };
                    self.transcripts.entry(conversation).or_default().add_line(
                        commscraft_ews::history::Line {
                            time: t,
                            sender: me,
                            text: text.clone(),
                        },
                    );
                    self.engine.command(C::SendText { conversation, text }, t)
                }
                None => {
                    out.notice(
                        NoticeKind::Error,
                        "message not sent: the conversation is not open",
                    );
                    Vec::new()
                }
            },
            ToWorker::Typing {
                key,
                session,
                typing,
            } => match self.session_of(key, session) {
                Some(conversation) => self.engine.command(
                    C::Typing {
                        conversation,
                        typing,
                    },
                    t,
                ),
                None => Vec::new(),
            },
            // Closing a conversation with a signed-out contact: its waiting messages still go.
            ToWorker::EndConversation { key, .. } if self.offline_im.keys.contains_key(&key) => {
                self.offline_im.keys.remove(&key);
                Vec::new()
            }
            ToWorker::EndConversation { key, session } => match self.session_of(key, session) {
                Some(conversation) => self.engine.command(C::EndConversation { conversation }, t),
                None => Vec::new(),
            },
            ToWorker::StartGroup { invite } => {
                let id = self.engine.next_conversation_id();
                self.groups.insert(id);
                self.engine.command(C::StartGroup { invite }, t)
            }
            ToWorker::InviteToGroup { session, peer } => self.engine.command(
                C::InviteToGroup {
                    conversation: session,
                    to: peer,
                },
                t,
            ),
            ToWorker::JoinConference { focus } => {
                let id = self.engine.next_conversation_id();
                self.groups.insert(id);
                self.engine.command(C::JoinConference { focus }, t)
            }
            ToWorker::RefreshMeetings => {
                self.calendar_next = None;
                let mut o = self.engine.command(
                    C::ListMeetings {
                        static_meetings: false,
                    },
                    t,
                );
                o.extend(self.engine.command(
                    C::ListMeetings {
                        static_meetings: true,
                    },
                    t,
                ));
                o
            }
            ToWorker::CreateStaticMeeting => self.engine.command(C::ScheduleStaticMeeting, t),
            ToWorker::ShareConferenceRdp { conversation, .. }
                if self.engine.conference_e2ee(conversation) =>
            {
                // SR-104: RDP is not SFrame; it would reach the server in clear. The screen
                // alone is shared end to end as video.
                out.notice(
                    NoticeKind::Info,
                    "This meeting is end-to-end encrypted: share without giving control",
                );
                Vec::new()
            }
            ToWorker::ShareConferenceRdp {
                conversation,
                capture,
            } => {
                // In a meeting the MCU stands for the attendees: RDP alone, as the Windows
                // client shares to it (observed in the lab).
                let Some(mcu) = self.engine.conference_sharing_uri(conversation) else {
                    out.notice(
                        NoticeKind::Warning,
                        "this meeting has no application sharing",
                    );
                    return Vec::new();
                };
                let id = self.next_id();
                let h = rdp_share_call::spawn(
                    id,
                    self.local_ip,
                    self.engine.own_aor().to_string(),
                    mcu,
                    capture.0,
                    None,
                    self.v.share_tx.clone(),
                );
                self.v.rdp_shares.insert(id, h);
                self.v.rdp_share_conf.insert(id, conversation);
                Vec::new()
            }
            ToWorker::ShareRdp { to, capture } => {
                // As the Windows client shares a desktop: the screen as video, an RDP session
                // beside it for the request for control, RDP alone once the viewer has control.
                let (for_rdp, for_video, switch) = capture.0.split();
                let id = self.next_id();
                let h = rdp_share_call::spawn(
                    id,
                    self.local_ip,
                    self.engine.own_aor().to_string(),
                    to.clone(),
                    for_rdp,
                    Some(switch),
                    self.v.share_tx.clone(),
                );
                self.v.rdp_shares.insert(id, h);
                self.v.rdp_share_to.insert(id, to);
                let vid = self.next_id();
                let relay = self.engine.media_relay().and_then(calls::relay_from);
                let vh = video_call::spawn_sharing(
                    vid,
                    self.local_ip,
                    relay,
                    None,
                    for_video,
                    video_call::E2ee::Off,
                    self.v.video_tx.clone(),
                );
                self.v.handles.insert(vid, vh);
                self.v.hybrid_video.insert(vid, id);
                self.v.hybrid_ready.insert(
                    id,
                    HybridReady {
                        video_id: vid,
                        ..Default::default()
                    },
                );
                Vec::new()
            }
            ToWorker::AnswerControl { call, yes } => {
                if let Some(h) = self.share_of_call(call) {
                    let _ = h.tx.send(rdp_share_call::ToShare::AnswerControl(yes));
                }
                if let Some(sc) = self.v.share_control.get_mut(&call) {
                    sc.requested = false;
                    out.event(AppEvent::ShareControl {
                        call,
                        state: Some(*sc),
                    });
                }
                Vec::new()
            }
            ToWorker::GiveControl { call, on } => {
                if let Some(h) = self.share_of_call(call) {
                    let _ = h.tx.send(rdp_share_call::ToShare::GiveControl(on));
                }
                Vec::new()
            }
            ToWorker::AutoControl { call, on } => {
                if let Some(sc) = self.v.share_control.get_mut(&call) {
                    sc.automatic = on;
                    let asked = sc.requested && on;
                    if asked {
                        sc.requested = false;
                    }
                    out.event(AppEvent::ShareControl {
                        call,
                        state: Some(*sc),
                    });
                    if asked {
                        if let Some(h) = self.share_of_call(call) {
                            let _ = h.tx.send(rdp_share_call::ToShare::AnswerControl(true));
                        }
                    }
                }
                Vec::new()
            }
            ToWorker::RemoteControl { call, on } => {
                if let Some(h) = self.v.rdp.get(&call) {
                    let _ = h.tx.send(rdp_call::ToRdp::Control(on));
                    out.event(AppEvent::RemoteControl {
                        call,
                        state: Some(if on {
                            commscraft_ui::model::RemoteControl::Asked
                        } else {
                            commscraft_ui::model::RemoteControl::Offered
                        }),
                    });
                }
                Vec::new()
            }
            ToWorker::RemoteInput { call, input } => {
                if let Some(h) = self.v.rdp.get(&call) {
                    let _ = h.tx.send(rdp_call::ToRdp::Input(input));
                }
                Vec::new()
            }
            ToWorker::AcceptE2eeKey { session, uri } => self.engine.command(
                C::E2eeAcceptKey {
                    conversation: session,
                    sip_uri: uri,
                },
                now(),
            ),
            ToWorker::ViewMeetingScreen { session }
                if self.engine.conference_e2ee(session)
                    && !self.v.screen_source.contains_key(&session) =>
            {
                // SR-104: a window shared over RDP is not end to end; only shared screens are.
                out.notice(
                    NoticeKind::Info,
                    "This meeting is end-to-end encrypted: only screens shared as video can be viewed",
                );
                Vec::new()
            }
            ToWorker::ViewMeetingScreen { session } => {
                if self.v.sharing.contains(&session) && !self.v.screen_source.contains_key(&session)
                {
                    // A window shared over RDP, through the application sharing MCU.
                    let rid = self.next_id();
                    let h = rdp_call::spawn(
                        rid,
                        self.local_ip,
                        self.engine.own_aor().to_string(),
                        self.v.rdp_tx.clone(),
                        self.v.video_tx.clone(),
                    );
                    self.v.conf_rdp.insert(session, (rid, h));
                    self.v.conf_rdp_pending.insert(rid, session);
                } else if self.v.screen_source.contains_key(&session) {
                    // A screen shared as video: a receive-only video stream; SFrame with the
                    // meeting's screen keys when it is end to end (SR-104).
                    let vid = self.spawn_meeting_stream(
                        session,
                        None,
                        String::new(),
                        video_call::E2ee::Screen,
                    );
                    self.v.conf_screen_pending.insert(vid, session);
                } else {
                    out.notice(NoticeKind::Info, "nobody shares in this meeting right now");
                }
                Vec::new()
            }
            ToWorker::JoinMeetingVideo { session } => {
                let (aid, bwm) = self.spawn_meeting_media(session);
                self.pending_conf.insert(aid, session);
                let vid = self.spawn_meeting_video(session, bwm);
                self.v.for_audio.insert(aid, vid);
                Vec::new()
            }
            ToWorker::JoinMeetingAudio { session } => {
                let (id, _) = self.spawn_meeting_media(session);
                self.pending_conf.insert(id, session);
                Vec::new()
            }
            ToWorker::CallUser { peer } => {
                let id = self.spawn_media(Some(&peer), None);
                self.pending_out.insert(id, peer);
                Vec::new()
            }
            ToWorker::AnswerCall { id: call } => {
                self.cues.stop_ring(call);
                // SD-51: the media is ready (or being prepared) since the call rang.
                if let Some((_, local)) = self.early_ready.remove(&call) {
                    let policy = self.policy();
                    return self.engine.command(
                        C::AcceptCall {
                            call,
                            local,
                            policy,
                        },
                        t,
                    );
                }
                if let Some((&m, _)) = self.early_in.iter().find(|(_, &c)| c == call) {
                    self.early_in.remove(&m);
                    self.pending_in.insert(m, call);
                    return Vec::new();
                }
                let id = self.spawn_media(None, Some(call));
                self.pending_in.insert(id, call);
                Vec::new()
            }
            ToWorker::VideoCall { peer } => {
                let (aid, bwm) = self.spawn_media_with_video(Some(&peer), None);
                self.pending_out.insert(aid, peer);
                let vid = self.spawn_video(bwm, true, false);
                self.v.for_audio.insert(aid, vid);
                Vec::new()
            }
            ToWorker::AnswerVideo { id: call } => {
                self.cues.stop_ring(call);
                let video = self.engine.incoming_video(call);
                let (aid, bwm) = self.spawn_media_with_video(None, Some(call));
                self.pending_in.insert(aid, call);
                if video {
                    let vid = self.spawn_video(bwm, true, false);
                    self.v.for_audio.insert(aid, vid);
                } else {
                    out.notice(
                        NoticeKind::Info,
                        "the call offers no video – answered with audio",
                    );
                }
                Vec::new()
            }
            ToWorker::ShareScreen {
                to,
                conference,
                capture,
            } => {
                let vid = self.next_id();
                // Sharing in a meeting goes to its conferencing server: IPv4 relay only.
                let relay = self.relay(conference.is_some());
                // SR-104: in an end-to-end meeting the screen is SFrame with its keys.
                let e2ee = conference.is_some_and(|c| self.engine.conference_e2ee(c));
                let h = video_call::spawn_sharing(
                    vid,
                    self.local_ip,
                    relay,
                    None,
                    capture.0,
                    video_call::E2ee::when(e2ee, video_call::E2ee::Screen),
                    self.v.video_tx.clone(),
                );
                self.v.handles.insert(vid, h);
                if let Some(c) = conference.filter(|_| e2ee) {
                    self.screen_keys(vid, c);
                }
                self.v.pending_share.insert(vid, (to, conference));
                Vec::new()
            }
            ToWorker::SendFile { to, path } => {
                let meta = std::fs::metadata(&path);
                let mut random = [0u8; 16];
                match meta {
                    Ok(m) if m.is_file() && getrandom_fill(&mut random) => {
                        let file = commscraft_session::ft::FileInfo {
                            id: commscraft_session::ft::file_id(random),
                            name: path
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_else(|| "file".into()),
                            size: m.len(),
                        };
                        let id = self.next_id();
                        out.event(AppEvent::FileOffered {
                            id,
                            peer: to.clone(),
                            name: file.name.clone(),
                            size: file.size,
                            incoming: false,
                            at: now(),
                        });
                        let h = file_call::spawn(
                            id,
                            self.local_ip,
                            self.engine.own_aor().to_string(),
                            file.clone(),
                            file_call::Role::Send(path),
                            self.files.tx.clone(),
                        );
                        self.files.handles.insert(id, h);
                        self.files.pending_send.insert(id, (to, file));
                    }
                    _ => out.notice(NoticeKind::Warning, "the file cannot be read"),
                }
                Vec::new()
            }
            ToWorker::FileDecision { id, accept } => {
                if let Some(h) = self.files.handles.get(&id) {
                    let _ = h.tx.send(if accept {
                        file_call::ToFile::Accept
                    } else {
                        file_call::ToFile::Cancel
                    });
                }
                Vec::new()
            }
            ToWorker::ViewScreen { id: call } => {
                self.cues.stop_ring(call);
                match self.v.screen_offers.remove(&call) {
                    // Only RDP offered: a shared window.
                    Some(true) => {
                        let rid = self.next_id();
                        let h = rdp_call::spawn(
                            rid,
                            self.local_ip,
                            self.engine.own_aor().to_string(),
                            self.v.rdp_tx.clone(),
                            self.v.video_tx.clone(),
                        );
                        self.v.rdp.insert(call, h);
                        self.v.pending_rdp.insert(rid, call);
                    }
                    Some(false) => {
                        let vid = self.spawn_video(None, false, false);
                        self.v.pending_screen.insert(vid, call);
                    }
                    None => return Vec::new(),
                }
                self.v.viewing.insert(call);
                out.event(AppEvent::CallVideo {
                    id: call,
                    state: VideoState::Starting,
                });
                Vec::new()
            }
            ToWorker::HangUp { id } => {
                self.cues.stop_ring(id);
                self.engine.command(C::Hangup { call: id }, t)
            }
            ToWorker::Hold { id, hold } => {
                let music = self.cues.hold_music(false);
                let with_music = music.is_some();
                self.meeting_choice(id, |c| c.held = hold);
                self.to_media(id, calls::ToMedia::Hold { hold, music });
                self.to_video(id, video_call::ToVideo::Hold(hold));
                out.event(AppEvent::CallHeld { id, held: hold });
                self.engine.command(
                    C::Hold {
                        call: id,
                        hold,
                        music: with_music,
                    },
                    t,
                )
            }
            ToWorker::CallVideo { id, on: true } => {
                self.meeting_choice(id, |c| c.video_off = false);
                if self.v.of_call.contains_key(&id) {
                    // The stream is still there (video stopped before): send and receive again.
                    out.event(AppEvent::CallKind {
                        id,
                        kind: CallKind::Video,
                    });
                    out.event(AppEvent::CallVideo {
                        id,
                        state: VideoState::Window,
                    });
                    self.to_video(id, video_call::ToVideo::Hold(false));
                    self.engine.command(
                        C::AddCallVideo {
                            call: id,
                            video: None,
                        },
                        t,
                    )
                } else if self.v.pending_add.values().any(|c| *c == id) {
                    Vec::new()
                } else {
                    // Video added to a meeting's audio goes to the conferencing server too, as
                    // SFrame in an end-to-end meeting (SR-104).
                    let meeting = self
                        .conf_call
                        .iter()
                        .find(|(_, c)| **c == id)
                        .map(|(s, _)| *s);
                    let vid = match meeting {
                        Some(session) => self.spawn_meeting_video(session, None),
                        None => self.spawn_video(None, true, false),
                    };
                    self.v.pending_add.insert(vid, id);
                    out.event(AppEvent::CallVideo {
                        id,
                        state: VideoState::Starting,
                    });
                    Vec::new()
                }
            }
            ToWorker::CallVideo { id, on: false } => {
                // Audio only: the video line inactive, the camera off; the stream stays for a
                // later "add video" with the same line.
                self.meeting_choice(id, |c| c.video_off = true);
                self.to_video(id, video_call::ToVideo::Hold(true));
                out.event(AppEvent::CallKind {
                    id,
                    kind: CallKind::Audio,
                });
                out.event(AppEvent::CallVideo {
                    id,
                    state: VideoState::None,
                });
                self.engine.command(C::StopCallVideo { call: id }, t)
            }
            ToWorker::Mute { id, muted } => {
                self.meeting_choice(id, |c| c.muted = muted);
                self.to_media(id, calls::ToMedia::Mute(muted));
                out.event(AppEvent::CallMuted { id, muted });
                // In a meeting the A/V MCU is told too, so the roster shows us muted as in the
                // Windows client (modifyEndpointMedia, [MS-CONFAV]; CA-20).
                match self.conf_call.iter().find(|(_, c)| **c == id) {
                    Some((&conversation, _)) => self.engine.command(
                        C::ConferenceMute {
                            conversation,
                            mute: muted,
                        },
                        t,
                    ),
                    None => Vec::new(),
                }
            }
            ToWorker::LoadHistory => {
                match &self.photos {
                    Some(p) => p.history_list(),
                    None => out.event(AppEvent::History(Err("not signed in".into()))),
                }
                Vec::new()
            }
            ToWorker::OpenHistory { id } => {
                match (self.history_ids.get(&id), &self.photos) {
                    (Some(item), Some(p)) => p.history_body(item.clone()),
                    _ => out.event(AppEvent::HistoryText {
                        id,
                        text: Err("unknown entry".into()),
                    }),
                }
                Vec::new()
            }
            ToWorker::RateCall { id, stars } => self.engine.command(
                C::RateCall {
                    call: id,
                    stars,
                    feedback: None,
                },
                t,
            ),
            ToWorker::TransferToCall { id, target } => self.engine.command(
                C::Transfer {
                    call: id,
                    to: commscraft_session::TransferTarget::Call(target),
                },
                t,
            ),
            ToWorker::Transfer { id, peer } => self.engine.command(
                C::Transfer {
                    call: id,
                    to: commscraft_session::TransferTarget::Address(peer),
                },
                t,
            ),
            ToWorker::Search { text } => {
                self.search(&text, out);
                Vec::new()
            }
            ToWorker::JoinContent { session } if self.e2ee_content.contains_key(&session) => {
                let changes = self
                    .e2ee_content
                    .get_mut(&session)
                    .map(|c| c.replay())
                    .unwrap_or_default();
                out.event(AppEvent::ContentConnecting { session });
                self.e2ee_changes(session, changes, out);
                Vec::new()
            }
            ToWorker::JoinContent { session } => self.engine.command(
                C::ConferenceControl {
                    conversation: session,
                    action: commscraft_session::ConferenceAction::JoinContent,
                },
                t,
            ),
            ToWorker::LeaveContent { session } => {
                self.stop_content(session);
                out.event(AppEvent::ContentEnded {
                    session,
                    reason: "closed".into(),
                });
                Vec::new()
            }
            ToWorker::CreateContent { session, content }
                if self.e2ee_content.contains_key(&session) =>
            {
                let id = random_id();
                let done = match (self.e2ee_content.get_mut(&session), id) {
                    (Some(c), Some(id)) => c.create(content, id).ok(),
                    _ => None,
                };
                self.e2ee_done(session, done, t, out)
            }
            ToWorker::Draw {
                session,
                content,
                draw,
            } if self.e2ee_content.contains_key(&session) => {
                let id = random_id();
                let done = match (self.e2ee_content.get_mut(&session), id) {
                    (Some(c), Some(id)) => c.draw(content, draw, id).ok(),
                    _ => None,
                };
                self.e2ee_done(session, done, t, out)
            }
            ToWorker::EditNote {
                session,
                content,
                version,
                text,
            } => {
                // Only an end-to-end meeting has shared notes of its own. Refused: the view
                // keeps the user's text.
                let Some(c) = self.e2ee_content.get_mut(&session) else {
                    return Vec::new();
                };
                let done = c.edit_note(content, version, &text, &mut random_id).ok();
                if done.is_none() {
                    self.e2ee_changes(
                        session,
                        vec![commscraft_ui::content::ContentChange::NoteRefused { id: content }],
                        out,
                    );
                }
                self.e2ee_done(session, done, t, out)
            }
            ToWorker::Present {
                session,
                title,
                slides,
                pictures,
                notes,
            } => {
                let Some(c) = self.e2ee_content.get_mut(&session) else {
                    return Vec::new();
                };
                let done =
                    random_id().and_then(|id| c.present(id, &title, slides, pictures, notes).ok());
                let Some((sent, changes, whole)) = done else {
                    out.notice(
                        NoticeKind::Warning,
                        "the presentation does not fit beside the meeting's other content",
                    );
                    return Vec::new();
                };
                if !whole {
                    out.notice(
                        NoticeKind::Warning,
                        "the meeting's content refused a part of the presentation",
                    );
                }
                self.e2ee_done(session, Some((sent, changes)), t, out)
            }
            ToWorker::PresentSlide {
                session,
                content,
                at,
            } => {
                let done = self
                    .e2ee_content
                    .get_mut(&session)
                    .and_then(|c| c.show_slide(content, at).ok());
                self.e2ee_done(session, done, t, out)
            }
            ToWorker::Vote {
                session,
                content,
                choice,
            } if self.e2ee_content.contains_key(&session) => {
                let done = self
                    .e2ee_content
                    .get_mut(&session)
                    .and_then(|c| c.vote(content, choice).ok());
                self.e2ee_done(session, done, t, out)
            }
            ToWorker::CreateContent { session, content } => {
                use commscraft_psom::ocp::NewContent as N;
                use commscraft_ui::content::NewContent as U;
                let new = match content {
                    U::Whiteboard { title } => N::Whiteboard { title },
                    U::Poll { question, choices } => N::Poll {
                        title: question.chars().take(60).collect(),
                        question,
                        choices,
                    },
                    // A Skype for Business meeting keeps its notes in OneNote, not here.
                    U::Notes { .. } => {
                        out.event(AppEvent::Notice(
                            commscraft_ui::model::NoticeKind::Warning,
                            "shared notes are only available in end-to-end meetings".into(),
                            t,
                        ));
                        return Vec::new();
                    }
                };
                match self.content.get(&session) {
                    Some((h, _)) if self.content_ready.contains(&session) => {
                        let _ = h.tx.send(meeting_content::ToContent::Create(new));
                        Vec::new()
                    }
                    joined => {
                        let joined = joined.is_some();
                        let list = self.pending_content.entry(session).or_default();
                        if list.len() < 4 {
                            list.push(new);
                        }
                        if joined {
                            Vec::new()
                        } else {
                            self.engine.command(
                                C::ConferenceControl {
                                    conversation: session,
                                    action: commscraft_session::ConferenceAction::JoinContent,
                                },
                                t,
                            )
                        }
                    }
                }
            }
            ToWorker::Draw {
                session,
                content,
                draw,
            } => {
                if let (Some((h, _)), Some(msg)) =
                    (self.content.get(&session), draw_request(content, draw))
                {
                    let _ = h.tx.send(msg);
                }
                Vec::new()
            }
            ToWorker::Vote {
                session,
                content,
                choice,
            } => {
                if let Some((h, _)) = self.content.get(&session) {
                    let _ =
                        h.tx.send(meeting_content::ToContent::Vote { content, choice });
                }
                Vec::new()
            }
            ToWorker::Settings {
                camera,
                sounds,
                quiet_busy,
                save_history,
                audio_device,
                mic_device,
                ring_device,
                message_style,
                location,
                block_strangers,
                show_my_picture,
            } => {
                self.save_history = save_history;
                self.block_strangers = block_strangers;
                self.cues.set_device(ring_device);
                self.set_call_devices(audio_device, mic_device);
                self.v.camera = if camera.is_empty() {
                    crate::desktop::default_camera()
                } else {
                    camera
                };
                self.sounds = sounds;
                self.quiet_busy = quiet_busy;
                if !sounds {
                    self.cues.stop_all();
                }
                let mut o = self
                    .engine
                    .command(C::SetMessageStyle(message_style), now());
                o.extend(self.engine.command(C::SetUserLocation(location), now()));
                o.extend(self.engine.command(C::ShowPicture(show_my_picture), now()));
                o
            }
            ToWorker::SetLocation(l) => self.engine.command(C::SetUserLocation(l), now()),
            ToWorker::Dtmf { id, digits } => {
                for d in digits
                    .chars()
                    .filter(|c| commscraft_rtp::dtmf_event(*c).is_some())
                {
                    self.to_media(id, calls::ToMedia::Dtmf(d));
                }
                Vec::new()
            }
            ToWorker::Contacts(c) => match contact_command(self.contact_list.as_ref(), c) {
                // The list is in Exchange: the change goes there (the relationships stay SIP).
                Ok(C::EditContacts(edit)) if self.in_exchange() => {
                    match (&self.photos, self.engine.contact_list()) {
                        (Some(p), Some(l)) => {
                            p.contacts(Some((edit, l.clone(), self.ucs_ids.clone())))
                        }
                        _ => out.notice(
                            NoticeKind::Warning,
                            "the contact list in Exchange is not reachable",
                        ),
                    }
                    Vec::new()
                }
                Ok(cmd) => self.engine.command(cmd, t),
                Err(e) => {
                    out.notice(NoticeKind::Warning, format!("contact list: {e}"));
                    Vec::new()
                }
            },
            ToWorker::ExpandGroup { email } => {
                if let Some(p) = &self.photos {
                    p.expand(&email, self.services.as_deref());
                }
                Vec::new()
            }
            ToWorker::LoadRooms => {
                self.rooms_quiet = false;
                self.room_history.clear();
                self.engine.command(C::ChatRooms, t)
            }
            ToWorker::SendToRoom { room, text } => {
                self.engine.command(C::SendToRoom { room, text }, t)
            }
            ToWorker::SignOut => {
                // Messages for signed-out contacts go now rather than being lost.
                self.offline_im.queue.hurry();
                self.offline_tick(t, out);
                self.signing_out = Some(Instant::now());
                self.stop_media();
                let mut o = self.engine.command(C::LeaveRooms, t);
                o.extend(self.engine.command(C::SignOut, t));
                o
            }
        }
    }

    /// Once per sign-in, where provisioning names a persistent chat pool: the rooms are listed
    /// and joined without being asked for, quietly (a server without persistent chat is not
    /// asked at all).
    fn rooms_at_sign_in(&mut self) -> Vec<Output> {
        if self.rooms_loaded || !self.engine.has_persistent_chat() {
            return Vec::new();
        }
        self.rooms_loaded = true;
        self.rooms_quiet = true;
        self.room_history.clear();
        self.engine.command(C::ChatRooms, now())
    }

    /// Persistent chat events: the room list is joined at once, each joined room's history is
    /// asked for once.
    fn rooms_event(&mut self, x: commscraft_xccos::Event, out: &Out) -> Vec<Output> {
        use commscraft_xccos::Event as X;
        let t = now();
        match x {
            X::ChannelServer(_) => Vec::new(),
            X::ServerInfo { name, .. } => {
                let shown = if name.trim().is_empty() {
                    "persistent chat".to_string()
                } else {
                    name
                };
                if !self.rooms_quiet {
                    out.notice(NoticeKind::Info, format!("connected to {shown}"));
                }
                Vec::new()
            }
            X::Rooms(rooms) => {
                if rooms.is_empty() && !self.rooms_quiet {
                    out.notice(NoticeKind::Info, "you are a member of no chat room");
                }
                let uris: Vec<String> = rooms.iter().map(|r| r.uri.clone()).collect();
                for r in rooms {
                    out.event(room_event(&r, false));
                }
                if uris.is_empty() {
                    Vec::new()
                } else {
                    self.engine.command(C::JoinRooms { rooms: uris }, t)
                }
            }
            X::Joined(rooms) => {
                let mut o = Vec::new();
                for r in rooms {
                    out.event(room_event(&r, true));
                    if self.room_history.len() < 200 && self.room_history.insert(r.uri.clone()) {
                        o.extend(self.engine.command(C::RoomHistory { room: r.uri }, t));
                    }
                }
                o
            }
            X::History(rooms) => {
                for r in rooms {
                    let posts = r.messages.iter().map(room_post).collect();
                    out.event(AppEvent::RoomPosts {
                        room: r.uri,
                        posts,
                        history: true,
                    });
                }
                Vec::new()
            }
            X::Message(m) => {
                out.event(AppEvent::RoomPosts {
                    room: m.room.clone(),
                    posts: vec![room_post(&m)],
                    history: false,
                });
                Vec::new()
            }
            X::Failed { command, code } => {
                out.notice(
                    NoticeKind::Warning,
                    format!("chat room command {command} failed ({code})"),
                );
                Vec::new()
            }
        }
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

    fn media_event(&mut self, m: calls::FromMedia, out: &Out) -> Vec<Output> {
        let t = now();
        let policy = self.policy();
        match m {
            calls::FromMedia::Ready(id, local) if self.v.for_audio.contains_key(&id) => {
                self.v.ready_audio.insert(id, local);
                self.start_video_calls(out)
            }
            calls::FromMedia::Ready(id, local) => {
                if let Some(to) = self.pending_out.remove(&id) {
                    let call = self.engine.next_call_id();
                    self.media_of_call.insert(call, id);
                    self.outgoing.insert(call);
                    out.event(AppEvent::CallStarted {
                        id: call,
                        peer: to.clone(),
                        incoming: false,
                        at: t,
                    });
                    self.engine.command(C::Call { to, local, policy }, t)
                } else if let Some((to, boss)) = self.pending_on_behalf.remove(&id) {
                    // AE-38: as the boss's delegate (P-Session-On-Behalf-Of: the engine).
                    let call = self.engine.next_call_id();
                    self.media_of_call.insert(call, id);
                    self.outgoing.insert(call);
                    out.event(AppEvent::CallStarted {
                        id: call,
                        peer: to.clone(),
                        incoming: false,
                        at: t,
                    });
                    out.event(AppEvent::CallFor {
                        id: call,
                        meant_for: None,
                        acting_for: Some(boss.clone()),
                    });
                    self.engine.command(
                        C::CallOnBehalf {
                            to,
                            boss,
                            local,
                            policy,
                        },
                        t,
                    )
                } else if let Some((old, to)) = self.pending_transfer.remove(&id) {
                    // The call the transfer asked for (Referred-By, Replaces: the engine).
                    let call = self.engine.next_call_id();
                    self.media_of_call.insert(call, id);
                    self.outgoing.insert(call);
                    out.event(AppEvent::CallStarted {
                        id: call,
                        peer: to,
                        incoming: false,
                        at: t,
                    });
                    self.engine.command(
                        C::FollowTransfer {
                            call: old,
                            local,
                            policy,
                        },
                        t,
                    )
                } else if let Some(conversation) = self.pending_conf.remove(&id) {
                    // The meeting audio: an ordinary call to the A/V MCU (CA-02).
                    let call = self.engine.next_call_id();
                    self.media_of_call.insert(call, id);
                    self.outgoing.insert(call);
                    self.conf_call.insert(conversation, call);
                    self.carry_over(conversation, call);
                    out.event(AppEvent::CallStarted {
                        id: call,
                        peer: String::new(),
                        incoming: false,
                        at: t,
                    });
                    out.event(AppEvent::ConferenceCall {
                        id: call,
                        session: conversation,
                    });
                    self.engine.command(
                        C::JoinConferenceAudio {
                            conversation,
                            local,
                            policy,
                            language: None,
                        },
                        t,
                    )
                } else if let Some(call) = self.pending_in.remove(&id) {
                    self.media_of_call.insert(call, id);
                    self.engine.command(
                        C::AcceptCall {
                            call,
                            local,
                            policy,
                        },
                        t,
                    )
                } else if let Some(call) = self.early_in.remove(&id) {
                    self.media_of_call.insert(call, id);
                    self.early_ready.insert(call, (id, local.clone()));
                    self.engine.command(
                        C::EarlyAnswer {
                            call,
                            local,
                            policy,
                        },
                        t,
                    )
                } else {
                    Vec::new()
                }
            }
            calls::FromMedia::Selected(id, local) => {
                match self.media_of_call.iter().find(|(_, m)| **m == id) {
                    Some((&call, _)) => self.engine.command(C::UpdateCall { call, local }, t),
                    None => Vec::new(),
                }
            }
            calls::FromMedia::Notice(_, what) => {
                out.notice(NoticeKind::Warning, what);
                Vec::new()
            }
            calls::FromMedia::Recorded(_, path) => {
                out.notice(
                    NoticeKind::Info,
                    format!("recording saved: {}", path.display()),
                );
                Vec::new()
            }
            calls::FromMedia::Failed(id, why) => {
                out.notice(NoticeKind::Error, format!("call media failed: {why}"));
                if let Some(h) = self.media.remove(&id) {
                    let _ = h.tx.send(calls::ToMedia::Stop);
                }
                match self.media_of_call.iter().find(|(_, m)| **m == id) {
                    Some((&call, _)) => self.engine.command(C::Hangup { call }, t),
                    None => {
                        // A transfer we could not follow: the REFER gets its failure.
                        if let Some((old, _)) = self.pending_transfer.remove(&id) {
                            return self.engine.command(C::DeclineTransfer { call: old }, t);
                        }
                        self.pending_out.remove(&id);
                        self.pending_on_behalf.remove(&id);
                        self.pending_in.remove(&id);
                        self.early_in.remove(&id);
                        self.pending_conf.remove(&id);
                        self.v.ready_audio.remove(&id);
                        if let Some(h) = self
                            .v
                            .for_audio
                            .remove(&id)
                            .and_then(|vid| self.v.handles.remove(&vid))
                        {
                            let _ = h.tx.send(video_call::ToVideo::Stop);
                        }
                        Vec::new()
                    }
                }
            }
            calls::FromMedia::OwnCaption(id, text) => {
                if let Some(call) = self
                    .media_of_call
                    .iter()
                    .find(|(_, m)| **m == id)
                    .map(|(c, _)| *c)
                {
                    out.event(AppEvent::OwnCaption { id: call, text });
                }
                Vec::new()
            }
            calls::FromMedia::Caption(id, c) => {
                if let Some(call) = self
                    .media_of_call
                    .iter()
                    .find(|(_, m)| **m == id)
                    .map(|(c, _)| *c)
                {
                    out.event(match c {
                        Ok(text) => AppEvent::Caption { id: call, text },
                        Err(reason) => AppEvent::CaptionsUnavailable { id: call, reason },
                    });
                }
                Vec::new()
            }
            calls::FromMedia::Live(id, q, held) => {
                let before = self.live_received.get(&id).copied().filter(|_| !held);
                let l = commscraft_client::quality::live(&q, before);
                self.live_received.insert(id, l.received);
                if let Some(call) = self
                    .media_of_call
                    .iter()
                    .find(|(_, m)| **m == id)
                    .map(|(c, _)| *c)
                {
                    let meeting = self.conf_call.values().any(|c| *c == call);
                    out.event(AppEvent::CallQuality {
                        id: call,
                        quality: quality_of(&l, meeting),
                    });
                }
                Vec::new()
            }
            calls::FromMedia::Quality(id, q) => {
                self.live_received.remove(&id);
                // QE-01: the quality report after every call with media, as the Windows client
                // sends it (the server's monitoring uses it).
                match self.ended_media.remove(&id) {
                    Some(call) => self.engine.command(
                        C::ReportQuality {
                            call,
                            audio: Box::new(calls::audio_line(&q)),
                        },
                        t,
                    ),
                    None => Vec::new(),
                }
            }
            calls::FromMedia::PeerBye(_) | calls::FromMedia::Dtmf(..) => Vec::new(),
        }
    }

    fn group_title(&self, session: u32) -> String {
        self.group_titles
            .get(&session)
            .cloned()
            .unwrap_or_else(|| "Gruppe".into())
    }

    /// Engine outputs: SIP to the server, events to the interface. `Some` ends the session.
    fn handle_outputs(
        &mut self,
        outputs: Vec<Output>,
        out: &Out,
    ) -> Result<Option<Result<(), Ended>>, Ended> {
        let mut more = Vec::new();
        for o in outputs {
            match o {
                Output::Send(m) => {
                    trace(">>>", &m);
                    if let Err(e) = self.conn.send(&m) {
                        return Err(Ended::Lost(e.to_string()));
                    }
                }
                Output::SendRaw(b) => {
                    if let Err(e) = self.conn.send_raw(b) {
                        return Err(Ended::Lost(e.to_string()));
                    }
                }
                Output::Event(e) => {
                    if let Some(done) = self.event(e, out, &mut more) {
                        return Ok(Some(done));
                    }
                }
            }
        }
        // The presence of people a call started with, unless they are contacts with a name: it
        // brings their name from the contact card (I-19; the subscription skips addresses
        // already watched).
        let peers: Vec<String> = out
            .peers
            .lock()
            .map(|mut p| std::mem::take(&mut *p))
            .unwrap_or_default()
            .into_iter()
            .filter(|u| self.contact_name(u).is_none())
            .collect();
        if !peers.is_empty() {
            more.extend(self.engine.command(C::WatchPresence { uris: peers }, now()));
        }
        // I-17: while a call runs the own state says "on the phone", in a meeting's audio "in a
        // conference" – published as this endpoint's phoneState, removed when the last call ends.
        let phone = if self
            .conf_call
            .values()
            .any(|c| self.media_of_call.contains_key(c))
        {
            Some(pres::PhoneActivity::InAConference)
        } else if !self.media_of_call.is_empty() {
            Some(pres::PhoneActivity::OnThePhone)
        } else {
            None
        };
        if phone != self.phone_state && self.signed_in {
            self.phone_state = phone;
            more.extend(self.engine.command(C::PhoneState(phone), now()));
        }
        if more.is_empty() {
            Ok(None)
        } else {
            self.handle_outputs(more, out)
        }
    }

    fn event(&mut self, e: E, out: &Out, more: &mut Vec<Output>) -> Option<Result<(), Ended>> {
        let t = now();
        match e {
            E::Registered(_) => {
                if !self.signed_in {
                    self.signed_in = true;
                    self.e2ee_setup(t, out, more);
                    let aor = self.engine.aor().to_string();
                    let name = aor
                        .trim_start_matches("sip:")
                        .split('@')
                        .next()
                        .unwrap_or("")
                        .to_string();
                    let organisation = aor
                        .rsplit_once('@')
                        .map(|(_, d)| d.to_string())
                        .unwrap_or_default();
                    self.profile = Profile {
                        uri: aor,
                        name,
                        presence: Presence::Available,
                        organisation,
                        note: String::new(),
                    };
                    out.event(AppEvent::SignedIn(self.profile.clone()));
                    // A new registration (also after a lost connection): its rooms anew.
                    self.rooms_loaded = false;
                    more.extend(self.rooms_at_sign_in());
                    // The own presence as the server works it out (machine state, calendar, other
                    // endpoints): the own address joins the batch subscription.
                    more.extend(self.engine.command(
                        C::WatchPresence {
                            uris: vec![self.profile.uri.clone()],
                        },
                        now(),
                    ));
                    self.photos = Some(crate::photos::Photos::start(
                        self.tls.clone(),
                        self.trust.clone(),
                        self.engine.aor().to_string(),
                        self.photo_ntlm.clone(),
                        self.photo_done.clone(),
                    ));
                    self.want_photos();
                    out.event(AppEvent::Capabilities(self.capabilities()));
                    out.event(AppEvent::Connection(Connection::Connected));
                }
            }
            E::SignedOut => return Some(Ok(())),
            E::RegistrationEnded(why) => return Some(Err(Ended::Lost(why))),
            E::Redirected {
                host,
                port,
                in_user_domain,
            } => {
                return Some(Err(Ended::Redirected {
                    host,
                    port,
                    in_user_domain,
                }))
            }
            E::CertificateNeeded { sts_uri } => {
                // Function 6: get the user certificate once, then start the sign-in again.
                if self.certificate_tried {
                    return Some(Err(Ended::Failed(
                        "the server still asks for a certificate".into(),
                    )));
                }
                // Getting a certificate needs the password: without one (a sign-in with the
                // stored certificate, which is missing or expired now) the user is asked for it.
                if !self.password_given {
                    return Some(Err(Ended::Failed(
                        "password needed: the stored certificate is missing or has expired".into(),
                    )));
                }
                self.certificate_tried = true;
                out.notice(NoticeKind::Info, "getting a user certificate for TLS-DSK …");
                let Some(dir) = commscraft_client::tlsdsk::identity_dir(self.engine.aor()) else {
                    return Some(Err(Ended::Failed("no place for the certificate".into())));
                };
                let aor = self.engine.aor().to_string();
                let epid = self.engine.epid().to_string();
                let ua = format!("CommSCraft/{}", env!("CARGO_PKG_VERSION"));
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
                match commscraft_client::tlsdsk::provision_certificate(
                    &self.tls,
                    &self.trust,
                    &sts_uri,
                    &aor,
                    &epid,
                    &dir,
                    &ua,
                    &mut ntlm,
                    uses_kerberos.then_some(
                        &mut kerberos as &mut commscraft_client::directory::HttpKerberos<'_>,
                    ),
                    &mut log,
                ) {
                    Ok(days) => {
                        out.notice(
                            NoticeKind::Info,
                            format!("user certificate received (valid for {days} more days)"),
                        );
                        more.extend(self.engine.start(now()));
                    }
                    Err(e) => return Some(Err(Ended::Failed(format!("TLS-DSK: {e}")))),
                }
            }
            E::Provisioned(c) => {
                // Issue #212: the server cannot switch media encryption off.
                if calls::plaintext_refused(c.av_encryption) {
                    out.notice(
                        NoticeKind::Warning,
                        String::from(
                            "the server provisions calls without encryption; they stay encrypted and may fail",
                        ),
                    );
                }
                // The offline address book: the cached copy at once, then brought up to date
                // in the background (as the Windows client uses its local copy at once).
                if self.address_book.is_none() {
                    if let Some(today) = commscraft_client::address_book::abs_today(now()) {
                        self.address_book = commscraft_client::address_book::cached(
                            self.engine.aor(),
                            &self.trust,
                            &c,
                            today,
                        )
                        .map(Box::new);
                    }
                    if let Some(p) = &self.photos {
                        p.address_book(&c);
                    }
                }
                self.ask_provisioned_hosts(&c, out);
                self.services = Some(c);
                self.want_photos();
                if self.signed_in {
                    out.event(AppEvent::Capabilities(self.capabilities()));
                }
                more.extend(self.rooms_at_sign_in());
            }
            E::ChatRooms(x) => more.extend(self.rooms_event(x, out)),
            E::RoomNotSent { room, status } => out.event(AppEvent::RoomNotSent { room, status }),
            E::ContactList(l) => {
                trace_line(&format!(
                    "contact list: {} contacts, groups {:?}",
                    l.contacts.len(),
                    l.groups.iter().map(|g| g.name.as_str()).collect::<Vec<_>>()
                ));
                // Diagnosis (I-15): which contacts are expected, to compare with the presence
                // lines; whether the list names them only by the address.
                if verbose() {
                    for c in &l.contacts {
                        let named = !c.name.trim().is_empty()
                            && c.name != c.uri
                            && c.name != c.uri.trim_start_matches("sip:");
                        eprintln!(
                            "contact: {} name {}",
                            c.uri,
                            if named { "yes" } else { "address only" }
                        );
                    }
                }
                // A list the server marks as migrated to Exchange is its copy ([MS-OXWSCOS],
                // interop: the server still sends it); changes and their identifiers come from
                // Exchange, so the list is read there – and kept in Exchange's numbering.
                if self.exchange_lists > 0 {
                    self.exchange_lists -= 1;
                } else if l.ucs_mode.as_deref() == Some("migrated") {
                    if let Some(p) = &self.photos {
                        p.contacts(None);
                    }
                }
                let list = contacts_of(&l);
                out.event(AppEvent::DistributionGroups(distribution_groups_of(&l)));
                out.event(AppEvent::GroupOrder(
                    l.groups
                        .iter()
                        .filter_map(|g| match pres::group_extension(&g.external) {
                            pres::GroupExtension::Plain if g.name != "~" => Some(g.name.clone()),
                            pres::GroupExtension::Distribution { email } => {
                                Some(format!("dg:{email}"))
                            }
                            _ => None,
                        })
                        .collect(),
                ));
                out.event(AppEvent::Groups(
                    l.groups
                        .iter()
                        .filter(|g| {
                            g.name != "~"
                                && pres::group_extension(&g.external) == pres::GroupExtension::Plain
                        })
                        .map(|g| g.name.clone())
                        .collect(),
                ));
                self.contact_list = Some(l.clone());
                self.contact_uris = list.iter().map(|c| c.uri.clone()).take(2000).collect();
                out.event(AppEvent::Contacts(list));
                self.want_photos();
            }
            // Function 11: the list lives in Exchange – read it there (EX-04/EX-05).
            E::ContactsInExchange => match &self.photos {
                Some(p) => p.contacts(None),
                None => out.notice(
                    NoticeKind::Info,
                    "the contact list is kept in Exchange, which is not reachable",
                ),
            },
            E::Presence(p) => {
                // Diagnosis of "presence unknown" (I-15): what the server computed for this
                // contact – availability, activity, whether a name came (no note
                // text, no name text).
                if verbose() {
                    eprintln!(
                        "presence: {}: availability {} activity {} name {}",
                        p.uri,
                        p.availability.map_or("none".into(), |a| a.to_string()),
                        p.activity.as_deref().unwrap_or("none"),
                        if p.display_name.is_some() {
                            "yes"
                        } else {
                            "no"
                        },
                    );
                }
                if let Some(n) = &p.photo_note {
                    if std::env::var_os("COMMSCRAFT_VERBOSE").is_some() {
                        eprintln!("presence: {}: contactCard photo: {n}", p.uri);
                    }
                }
                // An Exchange photo source published in a contactCard (PR-36, KB4484501): the
                // photo thread may use its EWS endpoint when Autodiscover finds none.
                if let (Some(ph), Some(photos)) = (&p.exchange_photo, &self.photos) {
                    let own = self
                        .engine
                        .aor()
                        .rsplit('@')
                        .next()
                        .unwrap_or_default()
                        .to_string();
                    let host = commscraft_url::parse_https(&ph.ews_url).map(|u| u.host);
                    // Only a contact of the user's own SIP domain may name the Exchange server
                    // (its presence comes from the own pool); external contacts' addresses are
                    // never used – the sign-in would go to them.
                    let colleague = same_organisation(&p.uri, &own);
                    match host {
                        Some(h) if colleague => {
                            if commscraft_url::in_domain(&h, &own) || self.trust.trusts(&h) {
                                if self.ews_hints.len() < 8 && !self.ews_hints.contains(&ph.ews_url)
                                {
                                    self.ews_hints.push(ph.ews_url.clone());
                                    photos.ews_hint(&ph.ews_url);
                                    // Exchange may be reachable through this endpoint: the
                                    // appointments not loaded yet are asked for at once.
                                    if !self.calendar_ok {
                                        self.calendar_next = None;
                                    }
                                }
                            } else {
                                // Outside the SIP domain and not agreed to yet: the user is
                                // asked once, as the Windows client asks (issue #313); the
                                // endpoint waits for the answer.
                                let domain = h.clone();
                                if self.trust_pending.len() < 8
                                    && !self.trust_pending.iter().any(|(_, u)| u == &ph.ews_url)
                                {
                                    self.trust_pending
                                        .push((domain.clone(), ph.ews_url.clone()));
                                }
                                if !self.trust_asked.contains(&domain) && self.trust_asked.len() < 8
                                {
                                    self.trust_asked.push(domain.clone());
                                    self.trust_queue.push((domain, h.clone(), false));
                                    self.ask_trust(out);
                                }
                            }
                        }
                        Some(h) if verbose() => {
                            eprintln!(
                                "ignoring the Exchange server {h} named by the external contact {}",
                                p.uri
                            );
                        }
                        _ => {}
                    }
                }
                out.event(AppEvent::LastActive {
                    uri: p.uri.clone(),
                    at: p.last_active,
                });
                out.event(AppEvent::Location {
                    uri: p.uri.clone(),
                    location: p.location.clone().unwrap_or_default(),
                });
                if p.device.is_some() || p.video.is_some() {
                    out.event(AppEvent::DeviceInfo {
                        uri: p.uri.clone(),
                        mobile: p.device.as_deref().map(|d| d == "mobile"),
                        video: p.video,
                    });
                }
                // Our own name as the server publishes it in our contact card (I-18): until it
                // comes, the address's user part stands in.
                if p.uri == self.engine.aor() {
                    if let Some(n) = p
                        .display_name
                        .as_deref()
                        .map(str::trim)
                        .filter(|n| !n.is_empty() && *n != self.profile.name)
                    {
                        self.profile.name = n.to_string();
                        out.event(AppEvent::OwnName(self.profile.name.clone()));
                    }
                }
                out.event(AppEvent::OutOfOffice {
                    uri: p.uri.clone(),
                    oof: p.note_is_oof && p.note.as_deref().is_some_and(|n| !n.trim().is_empty()),
                });
                out.event(AppEvent::Presence {
                    presence: p
                        .availability
                        .map(|a| presence_of(a, p.activity.as_deref())),
                    note: p.note.clone().unwrap_or_default(),
                    name: p.display_name.clone(),
                    uri: p.uri,
                })
            }
            E::PresenceUnavailable { uri, state } => {
                // Diagnosis of "presence unknown" (I-15): the server ended or refused the
                // subscription of this contact.
                if verbose() {
                    eprintln!("presence: {uri}: subscription {state} – shown as unknown");
                }
                out.event(AppEvent::Presence {
                    uri,
                    presence: Some(Presence::Unknown),
                    note: String::new(),
                    name: None,
                })
            }
            E::OwnStatus(s) => out.event(AppEvent::OwnPresence(presence_of(
                s.availability(),
                s.activity(),
            ))),
            E::OwnStatusFailed(code) => {
                out.notice(NoticeKind::Error, format!("status not changed ({code})"))
            }
            E::ConversationStarted {
                conversation,
                peer,
                incoming,
            } => {
                // The options: a stranger – outside the own domain and not a contact – is not
                // taken; the conversation ends before it is shown.
                if incoming
                    && self.block_strangers
                    && !self.groups.contains(&conversation)
                    && !is_conference_uri(&peer)
                    && self.is_stranger(&peer)
                {
                    trace_line("a conversation from a stranger was declined (options)");
                    more.extend(
                        self.engine
                            .command(C::EndConversation { conversation }, now()),
                    );
                    return None;
                }
                let name = self.contact_name(&peer);
                history_participant(
                    self.transcripts.entry(conversation).or_default(),
                    &peer,
                    name.as_deref(),
                );
                if self.groups.contains(&conversation) || is_conference_uri(&peer) {
                    self.groups.insert(conversation);
                    out.event(AppEvent::GroupStarted {
                        session: conversation,
                        title: self.group_title(conversation),
                    });
                } else {
                    self.want_photo(&peer);
                    out.event(AppEvent::ConversationStarted {
                        session: conversation,
                        peer,
                        incoming,
                    });
                }
            }
            E::ConversationFailed {
                conversation,
                status,
            } => {
                if let Some(key) = self.queue_for_mail(conversation, status) {
                    out.event(AppEvent::OfflineQueued { key });
                    return None;
                }
                match self.opened.remove(&conversation) {
                    Some(key) => out.event(AppEvent::OpeningFailed { key, status }),
                    None => out.event(AppEvent::ConversationFailed {
                        session: conversation,
                        status,
                    }),
                }
            }
            E::Text {
                conversation,
                sender,
                text,
                spans,
                urgent,
            } => {
                if self.alert_sounds() {
                    self.cues.notify(now_ms());
                }
                let who = sender.clone().unwrap_or_default();
                let name = self.contact_name(&who);
                let entry = self.transcripts.entry(conversation).or_default();
                if !who.is_empty() {
                    history_participant(entry, &who, name.as_deref());
                }
                entry.add_line(commscraft_ews::history::Line {
                    time: t,
                    sender: name.unwrap_or_else(|| who.trim_start_matches("sip:").to_string()),
                    text: text.clone(),
                });
                out.event(AppEvent::Text {
                    session: conversation,
                    sender,
                    text,
                    runs: spans
                        .into_iter()
                        .map(|s| commscraft_ui::model::TextRun {
                            text: s.text,
                            bold: s.bold,
                            italic: s.italic,
                            underline: s.underline,
                            strike: s.strike,
                            color: s.color,
                        })
                        .collect(),
                    at: t,
                    urgent,
                })
            }
            E::Typing {
                conversation,
                typing,
            } => {
                trace_line(&format!("typing in conversation {conversation}: {typing}"));
                out.event(AppEvent::Typing {
                    session: conversation,
                    typing,
                })
            }
            E::Delivered { conversation } => out.event(AppEvent::Delivered {
                session: conversation,
            }),
            E::NotDelivered {
                conversation,
                status,
            } => out.event(AppEvent::NotDelivered {
                session: conversation,
                status,
            }),
            E::NotDeliveredTo {
                conversation,
                recipient,
                status,
            } => out.event(AppEvent::NotDeliveredTo {
                session: conversation,
                recipient,
                status,
            }),
            // An end-to-end meeting's content goes only through its group, never in clear.
            E::MeetingContent { conversation, .. }
                if self.e2ee_content.contains_key(&conversation) => {}
            E::MeetingContent {
                conversation,
                connection,
            } => {
                self.stop_content(conversation);
                out.event(AppEvent::ContentConnecting {
                    session: conversation,
                });
                let h = meeting_content::spawn(
                    conversation,
                    connection,
                    self.tls.clone(),
                    self.content_tx.clone(),
                );
                self.content.insert(conversation, (h, BTreeMap::new()));
            }
            E::ConversationEnded { conversation } => {
                self.e2ee_content.remove(&conversation);
                self.started_with.remove(&conversation);
                self.meeting_choice.remove(&conversation);
                self.recorded.remove(&conversation);
                // Function 49: the finished conversation into the Conversation History folder,
                // as the server's policy says, else as the user chose.
                if let Some(tr) = self.transcripts.remove(&conversation) {
                    let wanted = self
                        .services
                        .as_deref()
                        .and_then(|c| c.im_auto_archiving)
                        .unwrap_or(self.save_history);
                    if let (true, Some(p)) = (wanted && !tr.lines.is_empty(), &self.photos) {
                        p.save_history(tr);
                    }
                }
                self.stop_content(conversation);
                self.opened.remove(&conversation);
                self.keys.retain(|_, v| *v != conversation);
                out.event(AppEvent::ConversationEnded {
                    session: conversation,
                })
            }
            E::ConferenceRecording {
                conversation,
                recording,
            } => match self.conf_call.get(&conversation).copied() {
                Some(call) => {
                    if recording {
                        self.recorded.insert(conversation);
                    } else {
                        self.recorded.remove(&conversation);
                    }
                    self.to_media(call, calls::ToMedia::Record(recording))
                }
                None if recording => {
                    out.notice(NoticeKind::Warning, "join the meeting's audio to record it")
                }
                None => {}
            },
            E::Participants {
                conversation,
                participants,
            } => {
                let own = self.engine.aor().to_string();
                // A forwarding unit names each participant's audio: volumes follow its SSRC.
                let known: BTreeMap<String, u32> = participants
                    .iter()
                    .filter_map(|p| p.audio_ssrc().map(|s| (p.uri.to_ascii_lowercase(), s)))
                    .collect();
                let before = self.audio_ssrcs.insert(conversation, known.clone());
                if let Some(call) = self.conf_call.get(&conversation).copied() {
                    for (uri, ssrc) in &known {
                        let changed = before.as_ref().is_none_or(|b| b.get(uri) != Some(ssrc));
                        if let (true, Some(&percent)) =
                            (changed, self.volumes.get(&(conversation, uri.clone())))
                        {
                            self.to_media(
                                call,
                                calls::ToMedia::SourceVolume {
                                    ssrc: *ssrc,
                                    percent,
                                },
                            );
                        }
                    }
                }
                // Our display name as the conference knows it.
                if let Some(n) = participants
                    .iter()
                    .find(|p| p.uri == own)
                    .and_then(|p| p.name.clone())
                    .filter(|n| !n.trim().is_empty() && *n != self.profile.name)
                {
                    self.profile.name = n;
                    out.event(AppEvent::OwnName(self.profile.name.clone()));
                }
                let others: Vec<String> = participants
                    .iter()
                    .filter(|p| p.uri != own && p.in_chat())
                    .map(|p| {
                        p.name
                            .clone()
                            .unwrap_or_else(|| p.uri.trim_start_matches("sip:").to_string())
                    })
                    .take(3)
                    .collect();
                if !others.is_empty() {
                    self.group_titles.insert(conversation, others.join(", "));
                }
                self.groups.insert(conversation);
                out.event(AppEvent::GroupStarted {
                    session: conversation,
                    title: self.group_title(conversation),
                });
                if let Some(focus) = self.engine.conference_focus(conversation) {
                    out.event(AppEvent::ConferenceFocus {
                        session: conversation,
                        focus,
                    });
                }
                // CA-13: the others that send video are the candidates for the meeting video.
                let me = self.engine.own_aor().to_ascii_lowercase();
                let candidates: Vec<u32> = participants
                    .iter()
                    .filter(|p| p.uri.to_ascii_lowercase() != me)
                    .filter_map(|p| p.video_source())
                    .take(64)
                    .collect();
                self.v.video_candidates.insert(conversation, candidates);
                let uris: BTreeMap<u32, String> = participants
                    .iter()
                    .filter(|p| p.uri.to_ascii_lowercase() != me)
                    .filter_map(|p| p.video_source().map(|m| (m, p.uri.clone())))
                    .take(64)
                    .collect();
                self.v.video_uris.insert(conversation, uris);
                self.watch_meeting_video(conversation);
                self.fill_video_slots(conversation, out);
                // Function 43: who shares, and whether as video (its source) or a window.
                let sharer = participants
                    .iter()
                    .find(|p| p.endpoints.iter().any(|e| e.sharing == Some(true)));
                match sharer.and_then(|p| p.endpoints.iter().find_map(|e| e.screen_source)) {
                    Some(msi) => {
                        if self.v.screen_source.insert(conversation, msi) != Some(msi) {
                            // CA-13: the screen being viewed follows the new source.
                            if let Some(h) = self
                                .v
                                .conf_viewing
                                .get(&conversation)
                                .and_then(|vid| self.v.handles.get(vid))
                            {
                                let _ = h.tx.send(video_call::ToVideo::Source(msi));
                            }
                        }
                    }
                    None => {
                        self.v.screen_source.remove(&conversation);
                    }
                }
                let sharer_name = sharer.map(|p| p.name.clone().unwrap_or_else(|| p.uri.clone()));
                if sharer_name.is_some() {
                    self.v.sharing.insert(conversation);
                } else {
                    self.v.sharing.remove(&conversation);
                }
                out.event(AppEvent::ConferenceSharing {
                    session: conversation,
                    sharer: sharer_name,
                });
                out.event(AppEvent::Participants {
                    session: conversation,
                    participants: participants
                        .iter()
                        .map(|p| Participant {
                            uri: p.uri.clone(),
                            name: p.name.clone().unwrap_or_default(),
                            presenter: p.roles.iter().any(|r| r == "presenter"),
                            waiting: p.waiting(),
                            muted: p.audio_muted(),
                            in_chat: p.in_chat(),
                            video: p.video_source().is_some(),
                            sharing: p.endpoints.iter().any(|e| e.sharing == Some(true)),
                            recording: p.endpoints.iter().any(|e| e.recording),
                            volume: p.audio_ssrc().map(|_| {
                                self.volumes
                                    .get(&(conversation, p.uri.to_ascii_lowercase()))
                                    .copied()
                                    .unwrap_or(100)
                            }),
                        })
                        .collect(),
                });
            }
            // As the Windows client (interop, observed in the lab): an invitation to a chat without
            // audio is joined at once and its conversation appears; one with audio is asked.
            E::ConferenceInvitation { from, invitation } if invitation.im && !invitation.audio => {
                if self.alert_sounds() {
                    self.cues.notify(now_ms());
                }
                trace_line(&format!("chat invitation from {from} joined"));
                let id = self.engine.next_conversation_id();
                self.groups.insert(id);
                more.extend(self.engine.command(
                    C::JoinConference {
                        focus: invitation.focus,
                    },
                    now(),
                ));
            }
            E::ConferenceInvitation { from, invitation } => {
                if self.alert_sounds() {
                    self.cues.notify(now_ms());
                }
                out.notice(
                    NoticeKind::Info,
                    format!(
                        "{} invites you to a meeting (Meetings)",
                        from.trim_start_matches("sip:")
                    ),
                );
                out.event(AppEvent::Invitation(commscraft_ui::model::Invitation {
                    from,
                    focus: invitation.focus,
                    subject: invitation.subject.unwrap_or_default(),
                }))
            }
            E::MeetingSettings {
                conversation,
                settings,
            } => {
                use commscraft_conf::schedule::Admission as Ad;
                use commscraft_ui::model::{MeetingAccess as M, Presenters as P};
                let autopromote = settings.autopromote.unwrap_or(0);
                out.event(AppEvent::MeetingSettings {
                    session: conversation,
                    view: commscraft_ui::model::MeetingView {
                        locked: settings.locked.unwrap_or(false),
                        access: match settings.admission {
                            Some(Ad::ClosedAuthenticated) => M::Invited,
                            Some(Ad::Anonymous) => M::Anyone,
                            _ => M::Organisation,
                        },
                        presenters: if autopromote & commscraft_conf::AUTOPROMOTE_EVERYONE != 0 {
                            P::Everyone
                        } else if autopromote & commscraft_conf::AUTOPROMOTE_COMPANY != 0 {
                            P::Organisation
                        } else {
                            P::Nobody
                        },
                        phone_bypass: settings.pstn_lobby_bypass.unwrap_or(false),
                        announcements: settings.announcements.unwrap_or(false),
                    },
                })
            }
            E::ConferenceLobby { waiting: true, .. } => out.notice(
                NoticeKind::Info,
                "waiting in the lobby until a presenter admits you",
            ),
            E::Meetings(list) => {
                trace_line(&format!("meetings: {}", list.len()));
                // The list names IDs only; the details bring subject, expiry and link.
                for m in list.iter().take(MEETING_DETAILS) {
                    more.extend(self.engine.command(
                        C::ShowMeeting {
                            conference_id: m.conference_id.clone(),
                        },
                        now(),
                    ));
                }
                out.event(AppEvent::Meetings(
                    list.iter().filter_map(meeting_of).collect(),
                ))
            }
            // A new or changed meeting: join it if asked (meet now); the list is read again.
            E::MeetingScheduled(m) => {
                if let (true, Some(focus)) = (std::mem::take(&mut self.join_scheduled), &m.focus) {
                    more.extend(self.engine.command(
                        C::JoinConference {
                            focus: focus.clone(),
                        },
                        now(),
                    ));
                }
                more.extend(self.engine.command(
                    C::ListMeetings {
                        static_meetings: m.static_meeting,
                    },
                    now(),
                ));
            }
            // The own static meeting; its details bring the link.
            E::StaticMeeting(m) => {
                if let Some(m) = &m {
                    more.extend(self.engine.command(
                        C::ShowMeeting {
                            conference_id: m.conference_id.clone(),
                        },
                        now(),
                    ));
                }
                out.event(AppEvent::StaticMeeting(m.as_deref().and_then(meeting_of)))
            }
            // Only the dial-in numbers were read from it (no telephony).
            E::ConferencingCapabilities(_) => {}
            E::MeetingDetails(m) => {
                trace_line(&format!(
                    "meeting details: {} subject {} expiry {} link {}",
                    m.conference_id,
                    m.subject.is_some(),
                    m.expiry.is_some(),
                    m.join_url.is_some()
                ));
                if let Some(m) = meeting_of_details(&m) {
                    out.event(AppEvent::MeetingDetails(m));
                }
            }
            E::MeetingCancelled { conference_id } => {
                out.event(AppEvent::MeetingCancelled(conference_id))
            }
            // The viewing call of a meeting's shared screen or window (function 43).
            E::ConferenceScreen { conversation, call } => {
                out.event(AppEvent::CallStarted {
                    id: call,
                    peer: String::new(),
                    incoming: false,
                    at: t,
                });
                out.event(AppEvent::ConferenceCall {
                    id: call,
                    session: conversation,
                });
                out.event(AppEvent::CallVideo {
                    id: call,
                    state: VideoState::Starting,
                });
                self.outgoing.insert(call);
                self.v.viewing.insert(call);
                if let Some((rid, h)) = self.v.conf_rdp.remove(&conversation) {
                    self.v.rdp.insert(call, h);
                    self.v.rdp_call_of.insert(rid, call);
                } else if let Some(vid) = self.v.conf_screen_video.remove(&conversation) {
                    self.v.of_call.insert(call, vid);
                    self.v.conf_viewing.insert(conversation, vid);
                    // CA-13: ask the MCU for the sharer's stream.
                    if let (Some(msi), Some(h)) = (
                        self.v.screen_source.get(&conversation),
                        self.v.handles.get(&vid),
                    ) {
                        let _ = h.tx.send(video_call::ToVideo::Source(*msi));
                    }
                }
            }
            // Our screen in a meeting: a call of its own (its own small window with "stop
            // presenting"), not on the meeting's stage.
            E::ConferenceShare { conversation, call } => {
                if let Some(id) = self.v.conf_rdp_share.remove(&conversation) {
                    // Over RDP: the sharing bar offers control as in a 1:1 share.
                    self.v.rdp_share_call.insert(id, call);
                    self.v.share_control.insert(call, ShareControl::default());
                    self.outgoing.insert(call);
                    out.event(AppEvent::CallStarted {
                        id: call,
                        peer: String::new(),
                        incoming: false,
                        at: t,
                    });
                    out.event(AppEvent::CallKind {
                        id: call,
                        kind: CallKind::Sharing,
                    });
                    out.event(AppEvent::ShareControl {
                        call,
                        state: Some(ShareControl::default()),
                    });
                } else if let Some(vid) = self.v.conf_share_video.remove(&conversation) {
                    self.v.of_call.insert(call, vid);
                    self.v.own_shares.insert(call);
                    self.outgoing.insert(call);
                    out.event(AppEvent::CallStarted {
                        id: call,
                        peer: String::new(),
                        incoming: false,
                        at: t,
                    });
                    out.event(AppEvent::CallKind {
                        id: call,
                        kind: CallKind::Sharing,
                    });
                }
            }
            E::ConferenceAudio { conversation, call } => {
                trace_line(&format!(
                    "meeting audio: conversation {conversation} call {call} media {}",
                    self.media_of_call.contains_key(&call)
                ));
            }
            E::IncomingCall { call, from } => {
                if self.sounds {
                    self.cues.start_ring(call);
                }
                out.event(AppEvent::CallStarted {
                    id: call,
                    peer: from,
                    incoming: true,
                    at: t,
                });
                // RE-72 / AE-38: meant for someone else, or a delegate calling for someone.
                if let Some(c) = self.engine.caller(call) {
                    if c.acting_for.is_some() || c.on_behalf_of.is_some() {
                        out.event(AppEvent::CallFor {
                            id: call,
                            meant_for: c.on_behalf_of.clone(),
                            acting_for: c.acting_for.clone(),
                        });
                    }
                }
                if self.engine.incoming_video(call) {
                    out.event(AppEvent::CallOffersVideo { id: call });
                } else {
                    // SD-51: prepare the media now and answer early, so the connectivity checks
                    // run while it rings.
                    let id = self.spawn_media(None, Some(call));
                    self.early_in.insert(id, call);
                }
            }
            E::CallVideo { call, video } => {
                self.to_video(
                    call,
                    video_call::ToVideo::Start {
                        video,
                        controlling: self.outgoing.contains(&call),
                    },
                );
                if self.v.own_shares.remove(&call) {
                    // Our share was answered: connected; the window shows no video of theirs.
                    out.event(AppEvent::CallConnected { id: call, at: t });
                } else if self.v.of_call.contains_key(&call) {
                    if self.v.viewing.remove(&call) {
                        out.event(AppEvent::CallConnected { id: call, at: t });
                    }
                    out.event(AppEvent::CallVideo {
                        id: call,
                        state: VideoState::Window,
                    });
                }
            }
            // PL-50: a freeze comes only from an MCU – ignored in 1:1 calls.
            // The other side adds video (as the Windows client's camera button): taken with a
            // video stream of ours (receiving only without a camera).
            E::CallVideoOffered { call } => {
                if self.v.of_call.contains_key(&call) {
                    more.extend(self.engine.command(C::DeclineCallVideo { call }, t));
                } else {
                    let vid = self.spawn_video(None, true, false);
                    self.v.pending_accept.insert(vid, call);
                    out.event(AppEvent::CallVideo {
                        id: call,
                        state: VideoState::Starting,
                    });
                }
            }
            E::CallVideoControl { call, control } => {
                // PL-50: a freeze comes only from an MCU – followed in meetings only.
                let in_meeting = self
                    .v
                    .of_call
                    .get(&call)
                    .is_some_and(|v| self.v.conf_video.values().any(|(w, _)| w == v));
                if in_meeting || control != commscraft_session::media_control::VideoControl::Freeze
                {
                    self.to_video(call, video_call::ToVideo::Control(control));
                }
            }
            E::ScreenRdp {
                call,
                rdp,
                controlling,
            } => {
                if let Some(h) = self.v.rdp.get(&call) {
                    let _ = h.tx.send(rdp_call::ToRdp::Start { rdp, controlling });
                    if self.v.viewing.remove(&call) {
                        out.event(AppEvent::CallConnected { id: call, at: t });
                    }
                } else if let Some(h) = self.share_of_call(call) {
                    // Our screen over RDP was answered: the viewer's session starts (beside the
                    // video, the video's answer connected the call).
                    let _ = h.tx.send(rdp_share_call::ToShare::Start { rdp });
                    if !self.v.hybrid_calls.contains(&call) {
                        out.event(AppEvent::CallConnected { id: call, at: t });
                    }
                }
            }
            E::ScreenToRdp { call } => {
                // The viewer has control and switched the call to RDP: the video ends, the
                // picture goes over RDP.
                self.v.hybrid_calls.remove(&call);
                if let Some(h) = self
                    .v
                    .of_call
                    .remove(&call)
                    .and_then(|v| self.v.handles.remove(&v))
                {
                    let _ = h.tx.send(video_call::ToVideo::Stop);
                }
                if let Some(h) = self.share_of_call(call) {
                    let _ = h.tx.send(rdp_share_call::ToShare::Resume);
                }
            }
            E::ScreenRdpRefused { call } => {
                // The viewer watches the video only: no control, no sharing bar.
                self.v.hybrid_calls.remove(&call);
                if let Some(id) = self
                    .v
                    .rdp_share_call
                    .iter()
                    .find(|(_, c)| **c == call)
                    .map(|(id, _)| *id)
                {
                    self.v.rdp_share_call.remove(&id);
                    if let Some(h) = self.v.rdp_shares.remove(&id) {
                        let _ = h.tx.send(rdp_share_call::ToShare::Stop);
                    }
                }
                self.v.share_control.remove(&call);
                out.event(AppEvent::ShareControl { call, state: None });
                out.notice(
                    NoticeKind::Info,
                    "the viewer can only watch: it cannot ask for control",
                );
            }
            E::CallRinging { call } => out.event(AppEvent::CallRinging { id: call }),
            E::CallAnswered {
                call,
                media,
                continues_early,
            } => {
                self.cues.stop_ring(call);
                out.event(AppEvent::CallConnected { id: call, at: t });
                let m = if continues_early {
                    calls::ToMedia::Confirm(media)
                } else {
                    calls::ToMedia::Start {
                        media,
                        controlling: self.outgoing.contains(&call),
                        early: false,
                    }
                };
                self.to_media(call, m);
                more.extend(self.meeting_call_answered(call, out));
            }
            E::CallEarlyMedia { call, media } => self.to_media(
                call,
                calls::ToMedia::Start {
                    media,
                    controlling: true,
                    early: true,
                },
            ),
            E::CallEarlyAnswered { call, media } => self.to_media(
                call,
                calls::ToMedia::Start {
                    media,
                    controlling: false,
                    early: true,
                },
            ),
            E::CallEarlyMediaEnded { call } => self.to_media(call, calls::ToMedia::EndEarly),
            E::CallUpdated { call, media } => self.to_media(call, calls::ToMedia::Update(media)),
            E::ConferenceMediaLost { conversation, call } => {
                self.media_lost.insert(call, conversation);
            }
            E::CallEnded { call, status } => {
                // The meeting's media server was lost (the engine reported it, at most once a
                // minute): its audio is joined again, and its video if the camera was on (the
                // client never turns it on by itself). Otherwise the user's choices for the
                // meeting's call end with it.
                let rejoin = match self.media_lost.remove(&call) {
                    Some(conv) => {
                        let off = self.meeting_choice.get(&conv).is_some_and(|c| c.video_off);
                        Some((conv, self.v.of_call.contains_key(&call) && !off))
                    }
                    None => {
                        if let Some(conv) = self.meeting_of_call(call) {
                            self.meeting_choice.remove(&conv);
                        }
                        None
                    }
                };
                if let Some(h) = self
                    .files
                    .of_call
                    .get(&call)
                    .and_then(|i| self.files.handles.get(i))
                {
                    let _ = h.tx.send(file_call::ToFile::Stop);
                }
                self.v.own_shares.remove(&call);
                self.early_ready.remove(&call);
                let unused: Vec<u32> = self
                    .early_in
                    .iter()
                    .filter(|(_, &c)| c == call)
                    .map(|(&m, _)| m)
                    .collect();
                for m in unused {
                    self.early_in.remove(&m);
                    if let Some(h) = self.media.remove(&m) {
                        let _ = h.tx.send(calls::ToMedia::Stop);
                    }
                }
                out.event(AppEvent::QualityRating(self.engine.quality_service()));
                if let Some(vid) = self.v.of_call.get(&call).copied() {
                    self.v.conf_video.retain(|_, (v, _)| *v != vid);
                }
                self.cues.stop_ring(call);
                self.stop_video(call);
                if let Some(id) = self.media_of_call.remove(&call) {
                    if let Some(h) = self.media.remove(&id) {
                        let _ = h.tx.send(calls::ToMedia::Stop);
                        // The stopped media sends its figures once: the quality report then.
                        if self.ended_media.len() >= 16 {
                            self.ended_media.pop_first();
                        }
                        self.ended_media.insert(id, call);
                    }
                }
                self.outgoing.remove(&call);
                out.event(AppEvent::CallEnded {
                    id: call,
                    status,
                    at: t,
                });
                if let Some((conversation, video)) = rejoin {
                    self.conf_call.remove(&conversation);
                    out.notice(
                        NoticeKind::Info,
                        "the meeting's media server was lost – joining the meeting again",
                    );
                    let (aid, bwm) = self.spawn_meeting_media(conversation);
                    self.pending_conf.insert(aid, conversation);
                    if video {
                        let vid = self.spawn_meeting_video(conversation, bwm);
                        self.v.for_audio.insert(aid, vid);
                    }
                }
            }
            E::TransferResult { call, status } => {
                if (200..300).contains(&status) {
                    out.notice(NoticeKind::Info, "the call was transferred");
                } else {
                    out.notice(
                        NoticeKind::Error,
                        format!("transfer of the call failed ({status}); the call stays"),
                    );
                }
                let _ = call;
            }
            // Issue #67: a transfer to a person of the own SIP domain is followed as in the
            // Windows client; a phone number or another domain is declined (no telephony, and
            // nobody unexpected is called).
            E::TransferRequested { call, to }
                if commscraft_client::transfer::auto_follow(&to, self.engine.aor()) =>
            {
                let id = self.spawn_media(Some(&to), None);
                self.pending_transfer.insert(id, (call, to));
            }
            E::TransferRequested { call, to } => {
                out.notice(
                    NoticeKind::Info,
                    format!("the other side wanted to transfer the call to {to}; declined (only people of your own domain are connected)"),
                );
                more.extend(self.engine.command(C::DeclineTransfer { call }, t));
            }
            E::IncomingScreenShare { call, from, rdp } => {
                if self.sounds {
                    self.cues.start_ring(call);
                }
                self.v.screen_offers.insert(call, rdp);
                out.event(AppEvent::CallStarted {
                    id: call,
                    peer: from,
                    incoming: true,
                    at: t,
                });
                out.event(AppEvent::CallKind {
                    id: call,
                    kind: CallKind::Screen,
                });
            }
            E::Relationships(list) => {
                use commscraft_ui::model::Relation as R;
                let list = list
                    .into_iter()
                    .map(|(r, users)| {
                        let r = match r {
                            pres::Relationship::External => R::External,
                            pres::Relationship::Colleagues => R::Colleagues,
                            pres::Relationship::Workgroup => R::Workgroup,
                            pres::Relationship::Family => R::Family,
                            pres::Relationship::Blocked => R::Blocked,
                        };
                        (r, users)
                    })
                    .collect();
                out.event(AppEvent::Relationships(list));
            }
            E::Delegators(list) => out.event(AppEvent::Delegators(list)),
            E::Delegates(list) => {
                self.delegate_list = list.clone();
                out.event(AppEvent::Delegates(list));
            }
            E::Forwarding(f) => {
                out.event(AppEvent::Forwarding(commscraft_ui::model::CallForwarding {
                    forward_to: f.forward_to.clone(),
                    immediate: f.immediate,
                    ring_seconds: f.ring_seconds,
                    simultaneous_ring: f.simultaneous_ring.clone(),
                    work_hours: f.work_hours,
                    team: f.team.clone(),
                    team_ring: f.team_ring,
                    delegate_ring: f.delegate_ring,
                    skip_primary: f.skip_primary,
                    user_seconds: f.user_seconds,
                }));
                self.routing = f;
            }
            E::NewSubscriber { uri, name } => {
                // Their presence and contact card, as for a contact: the view shows the status,
                // and the name from the card (the subscription skips addresses already watched).
                more.extend(self.engine.command(
                    C::WatchPresence {
                        uris: vec![uri.clone()],
                    },
                    now(),
                ));
                out.event(AppEvent::NewSubscriber(commscraft_ui::model::Subscriber {
                    uri,
                    name,
                    presence: commscraft_ui::model::Presence::Unknown,
                }))
            }
            E::Diagnostic {
                method,
                status,
                diagnostic,
            } => {
                let why = commscraft_ocer::explain(diagnostic.id)
                    .map(str::to_string)
                    .or(diagnostic.reason)
                    .unwrap_or_default();
                out.notice(NoticeKind::Warning, format!("{method} {status}: {why}"));
            }
            E::IncomingFile {
                call,
                from,
                file,
                request,
            } => {
                // The data stream is answered at once (as the Windows client does); the user
                // decides in the conversation.
                let id = self.next_id();
                let dir =
                    file_call::download_folder().unwrap_or_else(|| std::path::PathBuf::from("."));
                out.event(AppEvent::FileOffered {
                    id,
                    peer: from,
                    name: file_call::safe_name(&file.name),
                    size: file.size,
                    incoming: true,
                    at: t,
                });
                let h = file_call::spawn(
                    id,
                    self.local_ip,
                    self.engine.own_aor().to_string(),
                    file,
                    file_call::Role::Receive(dir, request),
                    self.files.tx.clone(),
                );
                self.files.handles.insert(id, h);
                self.files.call_of.insert(id, call);
                self.files.of_call.insert(call, id);
            }
            E::FileData {
                call,
                data,
                controlling,
            } => {
                if let Some(h) = self
                    .files
                    .of_call
                    .get(&call)
                    .and_then(|i| self.files.handles.get(i))
                {
                    let _ = h.tx.send(file_call::ToFile::Start { data, controlling });
                }
            }
            E::FileControl { call, message } => {
                if let Some(h) = self
                    .files
                    .of_call
                    .get(&call)
                    .and_then(|i| self.files.handles.get(i))
                {
                    let _ = h.tx.send(file_call::ToFile::Control(message));
                }
            }
            E::Notice(n) => out.notice(NoticeKind::Info, n),
            E::E2eeMemberChanged(m) => {
                let aor = self.engine.aor().to_string();
                let saved = commscraft_e2ee::store::Member::decode(&m.0)
                    .map_err(|e| e.to_string())
                    .and_then(|member| {
                        let dir = commscraft_client::e2ee_member::dir()
                            .ok_or_else(|| "no data directory".to_string())?;
                        commscraft_client::e2ee_member::save(
                            &commscraft_client::e2ee_member::path_in(&dir, &aor),
                            &member,
                        )
                    });
                if let Err(e) = saved {
                    out.notice(
                        NoticeKind::Info,
                        format!("end-to-end encryption: the key could not be stored ({e})"),
                    );
                }
            }
            E::E2eeKeys { conversation, keys } => {
                // Screen streams that ended take no more keys.
                let handles = &self.v.handles;
                self.v.e2ee_screens.retain(|v, _| handles.contains_key(v));
                let kept = self.e2ee_keys.entry(conversation).or_default();
                for k in keys {
                    if let Some(media) = self
                        .conf_call
                        .get(&conversation)
                        .and_then(|c| self.media_of_call.get(c))
                        .and_then(|m| self.media.get(m))
                    {
                        let _ = media
                            .tx
                            .send(calls::ToMedia::E2eeKey(Box::new(k.to_epoch_key())));
                    }
                    // SR-104: the meeting's video, running or still being set up.
                    let call = self.conf_call.get(&conversation).copied();
                    let mut videos: Vec<u32> = self
                        .v
                        .conf_video
                        .get(&conversation)
                        .map(|(vid, _)| *vid)
                        .into_iter()
                        .chain(call.and_then(|c| self.v.of_call.get(&c).copied()))
                        .chain(
                            self.v
                                .pending_add
                                .iter()
                                .filter(|(_, c)| Some(**c) == call)
                                .map(|(v, _)| *v),
                        )
                        .chain(
                            self.v
                                .for_audio
                                .iter()
                                .filter(|(a, _)| self.pending_conf.get(a) == Some(&conversation))
                                .map(|(_, v)| *v),
                        )
                        // Its shared screens, ours and those we view.
                        .chain(
                            self.v
                                .e2ee_screens
                                .iter()
                                .filter(|(_, c)| **c == conversation)
                                .map(|(v, _)| *v),
                        )
                        .collect();
                    videos.sort_unstable();
                    videos.dedup();
                    for vid in videos {
                        if let Some(h) = self.v.handles.get(&vid) {
                            let _ =
                                h.tx.send(video_call::ToVideo::E2eeKey(Box::new(k.to_epoch_key())));
                        }
                    }
                    if kept.len() >= 2 {
                        kept.remove(0);
                    }
                    kept.push(k);
                }
            }
            E::E2eeContent {
                conversation,
                from,
                data,
            } => {
                let changes = self
                    .e2ee_content
                    .get_mut(&conversation)
                    .and_then(|c| c.receive(&from, &data).ok());
                if let Some(changes) = changes {
                    self.e2ee_changes(conversation, changes, out);
                }
            }
            E::E2eeJoined {
                conversation,
                members,
            } => {
                // The content so far to the members this member added (one sender: the
                // committer that added them).
                let parts = self
                    .e2ee_content
                    .get(&conversation)
                    .map(|c| c.snapshot())
                    .unwrap_or_default();
                for data in parts {
                    more.extend(self.engine.command(
                        C::E2eeSend {
                            conversation,
                            data,
                            to: members.clone(),
                        },
                        now(),
                    ));
                }
            }
            E::E2ee {
                conversation,
                state,
            } => {
                if matches!(
                    state,
                    commscraft_session::E2eeState::Full | commscraft_session::E2eeState::Failed
                ) {
                    self.e2ee_keys.remove(&conversation);
                    if self.e2ee_content.remove(&conversation).is_some() {
                        out.event(AppEvent::ContentEnded {
                            session: conversation,
                            reason: "end-to-end encryption ended".into(),
                        });
                    }
                }
                if matches!(state, commscraft_session::E2eeState::Encrypted { .. })
                    && !self.e2ee_content.contains_key(&conversation)
                {
                    // No content server in an end-to-end meeting: a content connection of
                    // the meeting is closed, the group carries the content.
                    self.stop_content(conversation);
                    let (c, changes) = crate::e2ee_content::E2eeContent::new(self.engine.aor());
                    self.e2ee_content.insert(conversation, c);
                    out.event(AppEvent::ContentConnecting {
                        session: conversation,
                    });
                    self.e2ee_changes(conversation, changes, out);
                }
                if let commscraft_session::E2eeState::Encrypted {
                    welcomer: Some(w), ..
                } = &state
                {
                    if let Some(c) = self.e2ee_content.get_mut(&conversation) {
                        c.welcomed_by(w);
                    }
                }
                out.event(AppEvent::MeetingE2ee {
                    session: conversation,
                    state: e2ee_view(state),
                });
            }
            // Not shown by the desktop interface yet.
            _ => {}
        }
        None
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
