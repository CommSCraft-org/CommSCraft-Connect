//! The session engine (L4): one signed-in account. It owns the registration, the long-lived
//! subscriptions (contact list, presence of the contacts), the own endpoint publication, the
//! client transactions and the IM conversations, and turns everything into events for a UI.
//!
//! Sans-I/O: the caller feeds received messages, the clock and user commands, and sends what the
//! engine returns ([`Output`]). Nothing here touches sockets, files or the UI.
//!
//! Evidence: MS-OCSPROT §2.5.3 bootstrap (OCS-UC03), MS-PRES (PR-11 … PR-17, PR-31, PR-33),
//! MS-SIP (SIP-04, SIP-07), MS-SIPAE (AE-29, AE-32), MS-CONMGMT (CON-30 … CON-35), RFC 3261
//! (§8.2.6, §12, §13, §17), RFC 3265 (subscriptions, §3.1.4.2 refresh, §3.3.4 unsubscribe),
//! RFC 3428, `docs/protocol/evidence/` files 01, 02, 03, 05, 07, 21.
//!
//! Security by design (`docs/security.md`):
//! - every request of the network must carry a valid server signature (AE-32) and is otherwise
//!   dropped without an answer; every answer to our requests must verify as well;
//! - all our requests and answers are signed with the security association (AE-29);
//! - every request is either matched to one of our dialogs or answered with a final status;
//!   nothing grows without bound: transactions time out (32 s), the number of conversations and
//!   subscriptions is limited;
//! - content from the network reaches the UI only through the checked parsers of `presence` and
//!   `im` (plain text, control characters removed).
//!
//! Where things are: this file holds the engine's state and its three entry points
//! (`command`, `on_tick`, `on_message`); `api` the commands, events and outputs;
//! `registration`, `subscriptions`, `conversations` and `responses` the core of a session;
//! the other modules one feature each (`call`, `transfer`, `file`, `group`, `rooms`,
//! `schedule`, `contacts`, `privacy`, `qoe`, `e2ee`, `media_control`).

#![warn(missing_docs)]

use std::collections::{BTreeMap, HashMap, HashSet};

use commscraft_avedgea as avedgea;
use commscraft_conf as conf;
/// The file transfer messages (for the adapter).
pub use commscraft_ft as ft;
use commscraft_im as im;
use commscraft_presence as pres;
use commscraft_provisioning as prov;
use commscraft_register::keepalive::KeepAlive;
use commscraft_register::{Deregistration, Event as RegEvent, Random, Registrar, Registration};
use commscraft_sdp as sdp;
use commscraft_sip_msg::dialog::{response_to, Dialog};
use commscraft_sip_msg::{Header, Message, StartLine};

mod api;
mod call;
mod contacts;
mod conversations;
mod e2ee;
mod file;
mod group;
pub mod media_control;
mod privacy;
mod qoe;
mod registration;
mod responses;
mod rooms;
mod schedule;
mod subscriptions;
mod transfer;

pub use api::*;
pub use call::{CallId, Caller};
pub use e2ee::{E2eeKey, E2eeMember, E2eeState, Secret};
pub use transfer::TransferTarget;

/// RFC 3261 timer F (64 × T1).
pub const TRANSACTION_TIMEOUT: u64 = 32;
/// Upper bound of simultaneous conversations (design).
pub const MAX_CONVERSATIONS: usize = 64;
/// Addresses watched besides the contact list (design: ten full batches).
pub const MAX_WATCHED: usize = 1000;
/// Upper bound of presence subscriptions (batches and single ones; design).
pub const MAX_SUBSCRIPTIONS: usize = 128;
/// Retry delay after a subscription ended or failed (design).
pub const RESUBSCRIBE_DELAY: u64 = 60;

/// Local parameters of the endpoint (filled by the adapter after the connection is up).
#[derive(Debug, Clone)]
pub struct Config {
    /// Our address of record.
    pub aor: String,
    /// The endpoint ID.
    pub epid: String,
    /// `host:port` of the local end of the SIP connection (Via sent-by).
    pub via_host: String,
    /// The local IP address.
    pub local_ip: std::net::IpAddr,
    /// The User-Agent header.
    pub user_agent: String,
    /// The computer's name (registration and quality reports).
    pub machine_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SubKind {
    ContactList,
    /// Our own category instances (vnd-microsoft-roaming-self, PR-13): the routing rules.
    SelfRoaming,
    /// Batch subscription to the presence of `uris` at `target` (own AOR or a pool GRUU), or a
    /// single one (`single`: Request-URI = To = the contact).
    Presence {
        target: String,
        uris: Vec<String>,
        single: bool,
    },
}

#[derive(Debug, Clone)]
struct Subscription {
    kind: SubKind,
    dialog: Option<Dialog>,
    refresh_at: Option<u64>,
    /// Retry at this time (after failure or termination).
    retry_at: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Purpose {
    Subscribe(usize),
    Refresh(usize),
    PublishEndpoint,
    PublishPhoneState(Option<pres::PhoneActivity>),
    Provisioning,
    PublishStatus(pres::UserStatus),
    PublishCalendar(Box<pres::calendar::Calendar>),
    /// The personal note; `true`: a text was published (not a removal).
    PublishNote(bool),
    PublishPicture,
    ResetStatus,
    PublishRouting(Box<pres::Forwarding>),
    SetDelegate {
        uri: String,
        add: bool,
    },
    ContactEdit,
    SetMembers,
    /// ER-04: a reportError SERVICE.
    ReportError,
    /// The network members the container manifest requires (RG-45).
    ManifestMembers,
    PublishBlock,
    AcknowledgeSubscriber,
    Invite(ConversationId),
    Message(ConversationId),
    CreateConference(ConversationId),
    JoinFocus(ConversationId),
    Roster(ConversationId),
    /// A C3P command to a meeting's focus.
    C3p(ConversationId),
    /// The credential request of end-to-end meetings (SERVICE to our own AOR).
    E2eeCredential,
    /// A delivery-service message to a meeting's focus.
    E2eeDs(ConversationId),
    /// An INFO with the meeting's content, and how often it was sent again: refused, it is
    /// sent again a little later or lost; the group stays.
    E2eeContent(ConversationId, u8),
    /// CI-30: our invitation INVITE to an invitee.
    ConfInvitation,
    /// The INVITE to the persistent chat pool or channel server.
    RoomsInvite,
    /// An XCCOS INFO in the persistent chat dialog.
    RoomsInfo,
    /// A message to this room.
    RoomsSend(String),
    MediaRelay(u32),
    CallInvite(CallId),
    CallReinvite(CallId),
    Refer(CallId),
    Schedule(schedule::ScheduleOp),
    Quality,
    Ignore,
}

#[derive(Debug, Clone)]
struct Pending {
    purpose: Purpose,
    request: Message,
    deadline: u64,
}

#[derive(Debug, Clone)]
struct Conversation {
    peer: String,
    dialog: Option<Dialog>,
    /// Texts the user wrote before the session was accepted.
    queue: Vec<String>,
    /// Group conversation state (conference); `None` for 1:1.
    group: Option<Box<group::Group>>,
    /// RFC 4028 session timer of `dialog` if we are the refresher.
    timer: Option<group::SessionTimer>,
    /// The peer's session accepts `text/rtf` (formatted messages with their colour).
    rtf: bool,
    /// The peer's session accepts `text/html` (formatted messages).
    html: bool,
    /// Our messages go with high priority (`Priority: urgent`).
    urgent: bool,
}

/// Seconds between two [`Event::ConferenceMediaLost`] of one meeting at least.
pub const MEDIA_LOST_GAP: u64 = 60;

/// The engine of one account.
pub struct Engine<R: Random> {
    cfg: Config,
    /// The look of our messages (`SetMessageStyle`).
    message_style: im::html::Style,
    /// The user's location (`SetUserLocation`).
    user_location: String,
    reg: Registrar<R>,
    gruu: String,
    registered: bool,
    signing_out: bool,
    keepalive: Option<KeepAlive>,
    pending: HashMap<(String, u32), Pending>,
    subs: Vec<Subscription>,
    convs: HashMap<ConversationId, Conversation>,
    /// Meetings whose media server was lost → when last (seconds), for [`MEDIA_LOST_GAP`].
    media_lost: HashMap<ConversationId, u64>,
    next_conv: ConversationId,
    endpoint_versions: [u32; 2],
    status_versions: [u32; 2],
    /// Versions of the routing publications per container (PR-05).
    routing_versions: [u32; 5],
    /// Our delegate list (PR-21), from the self subscription.
    delegates: Option<pres::Delegates>,
    /// PR-53: the people whose calls the user manages (from the subscriber list).
    delegators: Option<Vec<(String, String)>>,
    /// 409 retries per kind of operation since its last success (issues #67, #70: bounded and
    /// kept apart – endpoint, status, routing, delegates).
    conflict_retries: [u8; 8],
    /// Versions of the `phoneState` instance in containers 2 and 3, and what was published.
    phone_versions: [u32; 2],
    phone_state: Option<pres::PhoneActivity>,
    /// Versions of the personal note in [`pres::NOTE_CONTAINERS`] (PR-05).
    note_versions: [u32; 3],
    /// The own picture card from the self subscription.
    picture_card: Option<pres::SelfPictureCard>,
    /// The user's choice to show the own picture, to publish once the card is known.
    picture_wanted: Option<bool>,
    /// The first self document arrived (whether a picture card exists is known).
    self_seen: bool,
    /// The note last asked for (published again after a version conflict).
    last_note: Option<String>,
    /// This endpoint's activity as last published in its machine state.
    machine: pres::MachineActivity,
    /// Function 16: what the server has of the calendar publications, and their versions.
    calendar: pres::calendar::Calendar,
    calendar_versions: [u32; pres::calendar::SLOTS],
    /// Function 43: the calls that share our own screen (a subset of `screen_calls`).
    share_calls: std::collections::BTreeSet<CallId>,
    /// Function 43: calls that bring a shared screen to view, and those of them over RDP.
    screen_calls: std::collections::BTreeSet<CallId>,
    /// Calls whose re-INVITE adds video: its answer's video line is taken.
    video_added: std::collections::BTreeSet<CallId>,
    /// The peer's re-INVITEs adding video, waiting for our video stream.
    video_offers: std::collections::BTreeMap<CallId, Message>,
    /// Incoming calls answered early in a reliable 183 (SD-51), until accepted or ended.
    early_answers: std::collections::BTreeMap<CallId, call::EarlyAnswer>,
    rdp_calls: std::collections::BTreeSet<CallId>,
    /// Function 43: our shares offered as video and RDP (in `screen_calls` and `share_calls`
    /// until the switch to RDP), with their re-INVITE in flight.
    hybrid_calls: std::collections::BTreeMap<CallId, call::Hybrid>,
    /// File transfer calls (sent or received) and their file.
    file_calls: std::collections::BTreeMap<CallId, file::FileCall>,
    /// The routing rules the user published last.
    routing_rules: pres::Forwarding,
    /// The rules above were published by this session (only then they are restored).
    routing_known: bool,
    /// meetingPolicy AllowRecording ([MS-SIPREGE] §2.2.2.5.2, pp. 29–32), when provisioned.
    recording_policy: Option<bool>,
    /// Focus factory URI from provisioning (PV-01).
    focus_factory: Option<String>,
    /// The persistent chat pool from provisioning (function 20), when enabled.
    persistent_chat_pool: Option<String>,
    rooms: Option<Box<rooms::Rooms>>,
    /// End-to-end meetings: the member, once the app handed it over.
    e2ee: Option<Box<e2ee::E2ee>>,
    /// The MLS groups of end-to-end conferences.
    e2ee_confs:
        std::collections::BTreeMap<ConversationId, Box<dyn commscraft_e2ee::engine::Conference>>,
    /// Content the focus refused for now (503), to send again: (when, conversation, tries,
    /// the delivery-service message).
    e2ee_retry: Vec<(u64, ConversationId, u8, Vec<u8>)>,
    /// The ID of the next message this client sends in parts.
    e2ee_part_id: u64,
    /// QoE URI from provisioning (qosUri, QE-01) and the dialog data of recent calls.
    qos_uri: Option<String>,
    quality_calls: Vec<(CallId, qoe::Kept)>,
    c3p_request: u32,
    /// MRAS URI from provisioning (AV-01) and the current credentials with their refresh time.
    mras_uri: Option<String>,
    /// Location profile for dial strings (RE-40, PS-01).
    media_relay: Option<avedgea::Credentials>,
    media_relay_refresh_at: Option<u64>,
    calls: HashMap<CallId, call::Call>,
    /// Accepted transfers whose call the transferor already ended.
    left_transfers: HashMap<CallId, (transfer::Incoming, u64)>,
    contact_list: Option<pres::ContactList>,
    /// Addresses watched besides the contact list (`WatchPresence`).
    watched: Vec<String>,
    /// PR-51: the client can reach Exchange (`ms-ucs`), and the server moved the contact list
    /// there.
    ucs: bool,
    contacts_in_exchange: bool,
    containers: Option<BTreeMap<u32, pres::Container>>,
    /// Subscribers the user was already told about in this session.
    told_subscribers: HashSet<String>,
    /// A membership change is under way until the changed containers arrive, at most until then.
    privacy_edit_until: Option<u64>,
    /// Whether the relationships were reported once (the first containers, even if empty).
    relationships_told: bool,
    /// RG-45: the server's container manifest, and how often its members were tried to set up.
    container_manifest: Option<prov::ContainerManifest>,
    manifest_tries: u8,
    /// ER-04: diagnostics of progress responses per open INVITE (bounded), and whether the
    /// server still takes error reports in this session (ER-05).
    progress_diagnostics: HashMap<(String, u32), Vec<String>>,
    report_errors: bool,
    /// Version of the blocking routing instance, once published.
    block_version: Option<u32>,
    /// A contact list change is under way until the changed list arrives, at most until then.
    contact_edit_until: Option<u64>,
    next_call: CallId,
}

impl<R: Random> std::fmt::Debug for Engine<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("aor", &self.cfg.aor)
            .field("registered", &self.registered)
            .field("subscriptions", &self.subs.len())
            .field("conversations", &self.convs.len())
            .finish_non_exhaustive()
    }
}

fn header_token(m: &Message, name: &'static str) -> Option<String> {
    m.single(name)
        .ok()
        .flatten()
        .and_then(|v| v.split(';').next())
        .map(|v| v.trim().to_ascii_lowercase())
}

fn expires_of(m: &Message) -> Option<u64> {
    m.expires()
        .ok()
        .flatten()
        .and_then(|v| v.trim().parse().ok())
}

impl<R: Random> Engine<R> {
    /// The user's own address (AOR, `sip:user@domain`).
    pub fn aor(&self) -> &str {
        &self.cfg.aor
    }

    /// The ID the next `StartConversation` or `StartGroup` will get (to map an interface's own
    /// conversation to the session's before it is answered).
    pub fn next_conversation_id(&self) -> ConversationId {
        self.next_conv
    }

    /// Whether provisioning named a persistent chat pool (function 20).
    pub fn has_persistent_chat(&self) -> bool {
        self.persistent_chat_pool.is_some()
    }

    /// The endpoint ID (EPID).
    pub fn epid(&self) -> &str {
        &self.cfg.epid
    }

    /// An engine for this endpoint and registrar.
    pub fn new(cfg: Config, reg: Registrar<R>) -> Self {
        let gruu = cfg.aor.clone();
        Self {
            cfg,
            message_style: im::html::Style::default(),
            user_location: String::new(),
            reg,
            gruu,
            registered: false,
            signing_out: false,
            keepalive: None,
            pending: HashMap::new(),
            subs: Vec::new(),
            convs: HashMap::new(),
            media_lost: HashMap::new(),
            next_conv: 1,
            endpoint_versions: [0, 0],
            status_versions: [0, 0],
            routing_versions: [0; 5],
            delegates: None,
            delegators: None,
            conflict_retries: [0; 8],
            phone_versions: [0, 0],
            phone_state: None,
            note_versions: [0; 3],
            picture_card: None,
            picture_wanted: None,
            self_seen: false,
            last_note: None,
            machine: pres::MachineActivity::Active,
            calendar: pres::calendar::Calendar::default(),
            calendar_versions: [0; pres::calendar::SLOTS],
            screen_calls: std::collections::BTreeSet::new(),
            video_added: std::collections::BTreeSet::new(),
            video_offers: std::collections::BTreeMap::new(),
            share_calls: std::collections::BTreeSet::new(),
            early_answers: std::collections::BTreeMap::new(),
            rdp_calls: std::collections::BTreeSet::new(),
            hybrid_calls: std::collections::BTreeMap::new(),
            file_calls: std::collections::BTreeMap::new(),
            routing_rules: pres::Forwarding::default(),
            routing_known: false,
            recording_policy: None,
            focus_factory: None,
            persistent_chat_pool: None,
            rooms: None,
            e2ee: None,
            e2ee_confs: std::collections::BTreeMap::new(),
            e2ee_retry: Vec::new(),
            e2ee_part_id: 0,
            qos_uri: None,
            quality_calls: Vec::new(),
            c3p_request: 0,
            mras_uri: None,
            media_relay: None,
            media_relay_refresh_at: None,
            calls: HashMap::new(),
            left_transfers: HashMap::new(),
            contact_list: None,
            watched: Vec::new(),
            ucs: false,
            contacts_in_exchange: false,
            containers: None,
            container_manifest: None,
            manifest_tries: 0,
            progress_diagnostics: HashMap::new(),
            report_errors: true,
            told_subscribers: HashSet::new(),
            privacy_edit_until: None,
            relationships_told: false,
            block_version: None,
            contact_edit_until: None,
            next_call: 1,
        }
    }

    /// Whether no request of ours waits for its answer: the moment to move to another
    /// connection (`hand_over`).
    pub fn is_quiet(&self) -> bool {
        self.pending.is_empty()
    }

    /// Make-before-break (SR-84): `reg` registered this endpoint (same instance, so the same
    /// binding and GRUU at the registrar) over a new connection whose local address is
    /// `via_host`/`local_ip`; from now on the engine works over that one. Dialogs, conversations
    /// and subscriptions stay: they are addressed through the GRUU. Call it only when
    /// [`Self::is_quiet`], since answers to earlier requests would come on the old connection.
    pub fn hand_over(
        &mut self,
        reg: Registrar<R>,
        registration: &Registration,
        via_host: String,
        local_ip: std::net::IpAddr,
        now: u64,
    ) {
        self.reg = reg;
        self.cfg.via_host = via_host;
        self.cfg.local_ip = local_ip;
        if let Some(g) = &registration.gruu {
            self.gruu = g.clone();
        }
        self.keepalive = registration
            .keepalive_timeout
            .map(|t| KeepAlive::new(t, now));
    }

    /// Starts the sign-in.
    pub fn start(&mut self, now: u64) -> Vec<Output> {
        vec![Output::Send(self.reg.start(now))]
    }

    /// The focus (conference URI) of a group conversation, once known.
    pub fn conference_focus(&self, conversation: ConversationId) -> Option<String> {
        self.convs
            .get(&conversation)
            .and_then(|c| c.group.as_ref())
            .and_then(|g| g.focus.clone())
    }

    /// The application sharing MCU of a group conversation ([MS-CONFAS] v20240423 §1.3), once
    /// the roster named it.
    pub fn conference_sharing_uri(&self, conversation: ConversationId) -> Option<String> {
        self.convs
            .get(&conversation)
            .and_then(|c| c.group.as_ref())
            .and_then(|g| g.roster.as_uri.clone())
    }

    /// Whether the conference's application sharing MCU takes a single window only
    /// (`singleApplication`, [MS-CONFAS] v20250520 §3.3.5.7.3, p. 26): the desktop is never
    /// shared there, so the desktop's dialog is to offer windows only.
    pub fn conference_window_only(&self, conversation: ConversationId) -> bool {
        self.convs
            .get(&conversation)
            .and_then(|c| c.group.as_ref())
            .is_some_and(|g| g.roster.sharing.window_only())
    }

    /// Whether we are registered.
    pub fn is_registered(&self) -> bool {
        self.registered
    }

    fn hex(&mut self, n: usize) -> String {
        let mut b = vec![0u8; n];
        self.reg.fill_random(&mut b);
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn via(&mut self) -> String {
        let branch = self.hex(8);
        let t = self.reg.transport().via();
        format!("SIP/2.0/{t} {};branch=z9hG4bK{branch}", self.cfg.via_host)
    }

    /// A new out-of-dialog request of this endpoint (RE-03, RE-09).
    fn request(&mut self, method: &str, uri: &str, to: &str) -> Message {
        let mut m = Message::request(method, uri);
        let via = self.via();
        m.push_header("Via", &via);
        m.push_header("Max-Forwards", "70");
        let tag = self.hex(5);
        m.push_header(
            "From",
            &format!("<{}>;tag={tag};epid={}", self.cfg.aor, self.cfg.epid),
        );
        m.push_header("To", &format!("<{to}>"));
        let call_id = self.hex(16);
        m.push_header("Call-ID", &call_id);
        m.push_header("CSeq", &format!("1 {method}"));
        m.push_header("Contact", &format!("<{}>", self.gruu));
        m.push_header("User-Agent", &self.cfg.user_agent);
        m
    }

    /// Via, Max-Forwards, Contact and User-Agent for an in-dialog request.
    fn complete(&mut self, m: &mut Message) {
        let via = self.via();
        m.headers.insert(
            0,
            Header {
                name: "Via".into(),
                value: via,
            },
        );
        m.push_header("Max-Forwards", "70");
        m.push_header("Contact", &format!("<{}>", self.gruu));
        m.push_header("User-Agent", &self.cfg.user_agent);
    }

    /// Signs and sends a request and remembers it as a client transaction.
    fn send_request(&mut self, m: Message, purpose: Purpose, now: u64, out: &mut Vec<Output>) {
        self.send_request_until(m, purpose, now, now + TRANSACTION_TIMEOUT, out);
    }

    /// [`Self::send_request`] with its own deadline for the answer.
    fn send_request_until(
        &mut self,
        mut m: Message,
        purpose: Purpose,
        now: u64,
        deadline: u64,
        out: &mut Vec<Output>,
    ) {
        if self.reg.sign_request(&mut m).is_err() {
            out.push(Output::Event(Event::Notice(
                "could not sign a request".into(),
            )));
            return;
        }
        if let (Ok(Some(call_id)), Ok(Some(cseq))) = (m.call_id(), m.cseq()) {
            if purpose != Purpose::Ignore || !m.method().is_some_and(|x| x == "ACK") {
                self.pending.insert(
                    (call_id.to_string(), cseq.number),
                    Pending {
                        purpose,
                        request: m.clone(),
                        deadline,
                    },
                );
            }
        }
        if let Some(k) = &mut self.keepalive {
            k.on_data_sent(now);
        }
        out.push(Output::Send(m));
    }

    /// Signs and sends an answer or an ACK (no transaction to track).
    fn send_plain(&mut self, mut m: Message, now: u64, out: &mut Vec<Output>) {
        if self.reg.sign_request(&mut m).is_ok() {
            if let Some(k) = &mut self.keepalive {
                k.on_data_sent(now);
            }
            out.push(Output::Send(m));
        }
    }

    // ----- input ---------------------------------------------------------------------------

    /// A user command.
    pub fn command(&mut self, cmd: Command, now: u64) -> Vec<Output> {
        let mut out = Vec::new();
        // The activity is kept before the sign-in: the first endpoint publication carries it.
        if let (false, Command::SetMachineActivity(a)) = (self.registered, &cmd) {
            self.machine = *a;
            return out;
        }
        // The picture choice is kept too and published once the own picture card is known.
        if let (false, Command::ShowPicture(b)) = (self.registered, &cmd) {
            self.picture_wanted = Some(*b);
            return out;
        }
        if let (false, Command::SetUserLocation(l)) = (self.registered, &cmd) {
            self.user_location = pres::location_text(l);
            return out;
        }
        // The own message style is a local setting: kept before the sign-in too.
        if let (false, Command::SetMessageStyle(style)) = (self.registered, &cmd) {
            self.message_style = *style;
            return out;
        }
        if !self.registered {
            out.push(Output::Event(Event::Notice("not signed in".into())));
            return out;
        }
        match cmd {
            Command::SetStatus(s) => self.publish_status(s, now, &mut out),
            Command::ResetStatus => self.reset_status(now, &mut out),
            Command::SetNote(n) => self.publish_note(n.as_deref(), now, &mut out),
            Command::ShowPicture(b) => {
                self.picture_wanted = Some(b);
                self.apply_picture(now, &mut out);
            }
            Command::SetUserLocation(l) => {
                let l = pres::location_text(&l);
                if l != self.user_location {
                    self.user_location = l;
                    self.publish_endpoint(now, &mut out);
                }
            }
            Command::SetMachineActivity(a) => {
                if a != self.machine {
                    self.machine = a;
                    self.publish_endpoint(now, &mut out);
                }
            }
            Command::PublishCalendar(c) => self.publish_calendar(*c, now, &mut out),
            Command::SetForwarding(f) => self.publish_routing(f, now, &mut out),
            Command::StartConversation { to, first } => {
                self.start_conversation(&to, first, now, &mut out)
            }
            Command::SendText { conversation, text } => {
                self.send_text(conversation, text, now, &mut out)
            }
            Command::SetMessageStyle(style) => self.message_style = style,
            Command::SetUrgent {
                conversation,
                urgent,
            } => {
                if let Some(c) = self.convs.get_mut(&conversation) {
                    c.urgent = urgent;
                }
            }
            Command::Typing {
                conversation,
                typing,
            } => self.in_dialog(conversation, |d| im::typing(d, typing), now, &mut out),
            Command::EndConversation { conversation } => {
                if self
                    .convs
                    .get(&conversation)
                    .is_some_and(|c| c.group.is_some())
                {
                    self.leave_group(conversation, now, &mut out, true);
                } else {
                    self.in_dialog(conversation, |d| d.request("BYE"), now, &mut out);
                    self.convs.remove(&conversation);
                    out.push(Output::Event(Event::ConversationEnded { conversation }));
                }
            }
            Command::StartGroup { invite } => self.start_group(&invite, now, &mut out),
            Command::ChatRooms => self.rooms_connect(now, &mut out),
            Command::JoinRooms { rooms } => {
                let guids: Vec<String> = rooms
                    .iter()
                    .filter_map(|r| commscraft_xccos::room_guid(r).map(str::to_string))
                    .collect();
                if guids.len() == rooms.len() && !guids.is_empty() {
                    self.rooms_command(
                        &commscraft_xccos::Command::BatchJoin { rooms: guids },
                        now,
                        &mut out,
                    );
                } else {
                    out.push(Output::Event(Event::Notice("not a chat room URI".into())));
                }
            }
            Command::RoomHistory { room } => self.rooms_command(
                &commscraft_xccos::Command::History { room, last: 50 },
                now,
                &mut out,
            ),
            Command::SendToRoom { room, text } => self.rooms_send(&room, &text, now, &mut out),
            Command::LeaveRooms => self.rooms_leave(now, &mut out),
            Command::InviteToGroup { conversation, to } => {
                self.invite_participant(conversation, &to, now, &mut out)
            }
            Command::JoinConference { focus } => self.join_conference(&focus, now, &mut out),
            Command::E2eeSetup { member, announced } => {
                self.e2ee_setup(&member, announced, now, &mut out)
            }
            Command::E2eeAcceptKey {
                conversation,
                sip_uri,
            } => self.e2ee_accept_key(conversation, &sip_uri, &mut out),
            Command::E2eeSend {
                conversation,
                data,
                to,
            } => self.e2ee_send(conversation, &data, to, now, &mut out),
            Command::ScheduleMeeting {
                subject,
                minutes,
                admission,
                extras,
            } => self.schedule_meeting(
                schedule::Planned {
                    subject,
                    minutes,
                    admission,
                    extras,
                },
                now,
                &mut out,
            ),
            Command::ScheduleStaticMeeting => self.schedule_static_meeting(now, &mut out),
            Command::ConferencingCapabilities => self.conferencing_capabilities(now, &mut out),
            Command::ListMeetings { static_meetings } => {
                self.list_meetings(static_meetings, now, &mut out)
            }
            Command::ShowMeeting { conference_id } => {
                self.show_meeting(&conference_id, now, &mut out)
            }
            Command::ChangeMeeting {
                conference_id,
                subject,
                minutes,
                admission,
                extras,
            } => self.change_meeting(
                &conference_id,
                schedule::Planned {
                    subject,
                    minutes,
                    admission,
                    extras,
                },
                now,
                &mut out,
            ),
            Command::CancelMeeting {
                conference_id,
                static_meeting,
            } => self.cancel_meeting(&conference_id, static_meeting, now, &mut out),
            Command::JoinConferenceAudio {
                conversation,
                local,
                policy,
                language,
            } => self.join_conference_audio(
                conversation,
                *local,
                policy,
                group::ConfMedia {
                    language: language.as_deref(),
                    video: None,
                },
                now,
                &mut out,
            ),
            Command::JoinConferenceVideo {
                conversation,
                local,
                video,
                policy,
                language,
            } => self.join_conference_audio(
                conversation,
                *local,
                policy,
                group::ConfMedia {
                    language: language.as_deref(),
                    video: Some(&video),
                },
                now,
                &mut out,
            ),
            Command::ConferenceControl {
                conversation,
                action,
            } => self.conference_control(conversation, action, now, &mut out),
            Command::ConferenceMute { conversation, mute } => {
                self.conference_mute(conversation, mute, now, &mut out)
            }
            Command::ConferenceRecording {
                conversation,
                recording,
            } => self.conference_recording(conversation, recording, now, &mut out),
            Command::ViewConferenceScreen {
                conversation,
                video,
                policy,
            } => self.view_conference_screen(conversation, *video, policy, now, &mut out),
            Command::ShareConferenceScreen {
                conversation,
                video,
                policy,
                window,
            } => self.share_conference_screen(conversation, *video, policy, window, now, &mut out),
            Command::ShareConferenceRdp {
                conversation,
                local,
                policy,
                window,
            } => self.share_conference_rdp(conversation, *local, policy, window, now, &mut out),
            Command::ViewConferenceRdp {
                conversation,
                local,
                policy,
            } => self.view_conference_rdp(conversation, *local, policy, now, &mut out),
            Command::SendFile {
                to,
                local,
                file,
                policy,
            } => {
                let _ = self.send_file(&to, *local, file, policy, now, &mut out);
            }
            Command::AnswerFile {
                call,
                local,
                policy,
            } => self.answer_file(call, *local, policy, now, &mut out),
            Command::SendFileControl { call, message } => {
                self.send_file_control(call, &message, now, &mut out)
            }
            Command::AcceptRdpShare {
                call,
                local,
                policy,
            } => self.accept_rdp(call, *local, policy, now, &mut out),
            Command::AcceptScreenShare {
                call,
                video,
                policy,
            } => self.accept_screen(call, *video, policy, now, &mut out),
            Command::ShareScreen { to, video, policy } => {
                let _ = self.share_screen(&to, *video, policy, now, &mut out);
            }
            Command::ShareRdp { to, local, policy } => {
                let _ = self.share_rdp(&to, *local, policy, now, &mut out);
            }
            Command::ShareHybrid {
                to,
                local,
                video,
                policy,
            } => {
                let _ = self.share_hybrid(&to, *local, *video, policy, now, &mut out);
            }
            Command::Call { to, local, policy } => {
                self.start_call(&to, *local, policy, now, &mut out)
            }
            Command::CallOnBehalf {
                to,
                boss,
                local,
                policy,
            } => match pres::checked_sip_uri(&boss) {
                Ok(boss) => {
                    let headers = vec![("P-Session-On-Behalf-Of".to_string(), format!("<{boss}>"))];
                    self.start_call_with(
                        &to,
                        *local,
                        policy,
                        call::Extras {
                            headers: &headers,
                            video: None,
                            screen: false,
                            rdp: false,
                            share: false,
                            file: None,
                        },
                        now,
                        &mut out,
                    );
                }
                Err(_) => out.push(Output::Event(Event::Notice(
                    "not a usable SIP address".into(),
                ))),
            },
            Command::SetDelegate { uri, add } => self.set_delegate(&uri, add, now, &mut out),
            Command::EditContacts(edit) => self.edit_contacts(edit, now, &mut out),
            Command::PhoneState(a) => {
                if a != self.phone_state {
                    self.phone_state = a;
                    self.publish_phone_state(a, now, &mut out);
                }
            }
            Command::WatchPresence { uris } => {
                // New addresses get a batch subscription of their own; the existing
                // subscriptions stay (no teardown, so no late answers to ended dialogs).
                let subscribed = self.subscribed_presence_uris();
                let mut new = Vec::new();
                for u in uris {
                    let Ok(u) = pres::checked_sip_uri(&u) else {
                        continue;
                    };
                    let known = self.watched.iter().any(|w| w.eq_ignore_ascii_case(&u))
                        || subscribed.iter().any(|w| w.eq_ignore_ascii_case(&u));
                    if self.watched.len() < MAX_WATCHED && !known {
                        self.watched.push(u.clone());
                        new.push(u);
                    }
                }
                self.add_presence_subscriptions(new, now, &mut out);
            }
            Command::AcknowledgeSubscriber { uri } => {
                self.acknowledge_subscriber(&uri, now, &mut out)
            }
            Command::SetRelationship { uri, relationship } => {
                self.set_relationship(&uri, relationship, now, &mut out)
            }
            Command::VideoCall {
                to,
                local,
                video,
                policy,
            } => {
                self.start_call_with(
                    &to,
                    *local,
                    policy,
                    call::Extras {
                        video: Some(&video),
                        ..call::Extras::default()
                    },
                    now,
                    &mut out,
                );
            }
            Command::AcceptVideoCall {
                call,
                local,
                video,
                policy,
            } => self.accept_call_with_video(call, *local, Some(*video), policy, now, &mut out),
            Command::AddCallVideo { call, video } => {
                self.add_call_video(call, video.map(|v| *v), now, &mut out)
            }
            Command::StopCallVideo { call } => self.stop_call_video(call, now, &mut out),
            Command::AcceptCallVideo { call, video } => {
                self.accept_call_video(call, *video, now, &mut out)
            }
            Command::DeclineCallVideo { call } => self.decline_call_video(call, now, &mut out),
            Command::SetCallVideo { call, video } => {
                self.set_call_video(call, *video, now, &mut out)
            }
            Command::RequestPictureUpdate { call } => {
                self.request_picture_update(call, now, &mut out)
            }
            Command::AcceptCall {
                call,
                local,
                policy,
            } => self.accept_call(call, *local, policy, now, &mut out),
            Command::EarlyAnswer {
                call,
                local,
                policy,
            } => self.early_answer(call, *local, policy, now, &mut out),
            Command::UpdateCall { call, local } => self.update_call(call, *local, now, &mut out),
            Command::Hangup { call } => self.hangup(call, now, &mut out),
            Command::ReportQuality { call, audio } => {
                self.report_quality(call, *audio, now, &mut out)
            }
            Command::RateCall {
                call,
                stars,
                feedback,
            } => self.rate_call(call, stars, feedback.as_deref(), now, &mut out),
            Command::Transfer { call, to } => self.transfer(call, to, now, &mut out),
            Command::DeclineTransfer { call } => self.decline_transfer(call, now, &mut out),
            Command::FollowTransfer {
                call,
                local,
                policy,
            } => self.follow_transfer(call, *local, policy, now, &mut out),
            Command::Hold { call, hold, music } => self.hold_call(call, hold, music, now, &mut out),
            Command::SignOut => {
                self.signing_out = true;
                self.end_all_calls(now, &mut out);
                for i in (0..self.subs.len()).rev() {
                    self.unsubscribe(i, now, &mut out);
                }
                self.subs.clear();
                let ids: Vec<ConversationId> = self.convs.keys().copied().collect();
                for id in ids {
                    if self.convs.get(&id).is_some_and(|c| c.group.is_some()) {
                        self.leave_group(id, now, &mut out, true);
                    } else {
                        self.in_dialog(id, |d| d.request("BYE"), now, &mut out);
                        out.push(Output::Event(Event::ConversationEnded { conversation: id }));
                    }
                }
                self.convs.clear();
                match self.reg.unregister(now) {
                    Ok(m) => out.push(Output::Send(m)),
                    Err(_) => out.push(Output::Event(Event::SignedOut)),
                }
            }
        }
        out
    }

    /// The clock: registration refresh, keep-alive, subscription refresh and retries,
    /// transaction timeouts.
    pub fn on_tick(&mut self, now: u64) -> Vec<Output> {
        let mut out = Vec::new();
        let events = self.reg.on_tick(now);
        self.on_registrar_events(events, now, &mut out);
        self.contact_edit_tick(now, &mut out);
        self.privacy_tick(now, &mut out);
        self.rooms_tick(now, &mut out);
        if let Some(k) = &mut self.keepalive {
            if let Some(bytes) = k.on_tick(now) {
                out.push(Output::SendRaw(bytes));
            }
        }
        if !self.registered {
            return out;
        }
        for i in 0..self.subs.len() {
            let Some(s) = self.subs.get(i) else { continue };
            if s.refresh_at.is_some_and(|t| now >= t) {
                self.refresh(i, now, &mut out);
            } else if s.retry_at.is_some_and(|t| now >= t) {
                self.subscribe(i, now, &mut out);
            }
        }
        self.group_tick(now, &mut out);
        self.call_tick(now, &mut out);
        self.e2ee_tick(now, &mut out);
        if self.media_relay_refresh_at.is_some_and(|t| now >= t) {
            self.media_relay_refresh_at = None;
            self.fetch_media_relay(now, &mut out);
        }
        let expired: Vec<(String, u32)> = self
            .pending
            .iter()
            .filter(|(_, p)| now >= p.deadline)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            if let Some(p) = self.pending.remove(&k) {
                self.on_failure(p, 408, now, &mut out);
            }
        }
        out
    }

    /// A message from the connection.
    pub fn on_message(&mut self, msg: &Message, now: u64) -> Vec<Output> {
        let mut out = Vec::new();
        let events = self.reg.on_message(msg, now);
        if !events.is_empty() {
            self.on_registrar_events(events, now, &mut out);
            return out;
        }
        if !self.registered {
            return out;
        }
        // AE-32: everything else must be signed by the server; unsigned messages are dropped.
        if !self.reg.verify_message(msg) {
            return out;
        }
        if msg.is_response() {
            self.on_response(msg, now, &mut out);
        } else {
            self.on_request(msg, now, &mut out);
        }
        out
    }

    /// For tests and diagnostics: the request line of a sent message.
    pub fn request_uri(m: &Message) -> Option<&str> {
        match &m.start {
            StartLine::Request { uri, .. } => Some(uri),
            StartLine::Response { .. } => None,
        }
    }

    /// The current media relay credentials (for the TURN client of a call).
    pub fn media_relay(&self) -> Option<&avedgea::Credentials> {
        self.media_relay.as_ref()
    }

    /// The user's SIP domain (host part of the AOR).
    pub fn user_domain(&self) -> String {
        self.cfg
            .aor
            .rsplit_once('@')
            .map(|(_, d)| d.to_ascii_lowercase())
            .unwrap_or_default()
    }

    /// The sign-in's user name and password handed to `f` (a form for a web service, the UCWA
    /// password grant); `None` without a password.
    pub fn with_credentials<T>(&self, f: impl FnOnce(&str, &str) -> T) -> Option<T> {
        self.reg.with_credentials(f)
    }

    /// A Kerberos token for HTTP Negotiate to `host` (`None` without Kerberos).
    pub fn http_kerberos(
        &mut self,
        host: &str,
        server_certificate: Option<&[u8]>,
    ) -> Option<Result<Vec<u8>, String>> {
        self.reg.http_kerberos(host, server_certificate)
    }

    /// Whether the web services are tried with Kerberos first.
    pub fn uses_http_kerberos(&self) -> bool {
        self.reg.uses_http_kerberos()
    }

    /// The AUTHENTICATE_MESSAGE for NTLM over HTTP (web services); the password stays in the
    /// registrar.
    pub fn http_ntlm(
        &mut self,
        negotiate: &[u8],
        challenge: &[u8],
        now: u64,
        server_certificate: Option<&[u8]>,
    ) -> Result<Vec<u8>, String> {
        self.reg
            .http_ntlm(negotiate, challenge, now, server_certificate)
            .map_err(|e| format!("{e:?}"))
    }
}

#[cfg(test)]
mod tests;
