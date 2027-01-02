//! The interface's state and the typed events that change it.
//!
//! Adapters (the demo fixtures, the session worker) never touch widgets: they produce
//! [`AppEvent`]s, and [`AppState::apply`] is the only place that changes the state. Everything
//! from the network was already parsed and bounded by the protocol crates; the state bounds it
//! again (lengths, counts) and strips control and invisible characters before it is shown.

use std::collections::{BTreeMap, VecDeque};

/// Messages kept per conversation (older ones are dropped, oldest first).
pub const MAX_MESSAGES: usize = 500;
/// Conversations kept (ended ones are dropped first).
pub const MAX_CONVERSATIONS: usize = 200;
/// Characters of one message shown; the rest is cut and marked.
pub const MAX_TEXT: usize = 8 * 1024;
/// Characters of a name, title or address shown.
pub const MAX_LABEL: usize = 256;
/// Contacts kept.
pub const MAX_CONTACTS: usize = 10_000;
/// The most people whose calls the user manages that are kept.
const MAX_DELEGATORS: usize = 100;
/// Caption lines kept per call, and the longest line (characters).
pub const CAPTION_LINES: usize = 3;
const MAX_CAPTION: usize = 400;
/// Calls kept in the history.
pub const MAX_CALL_HISTORY: usize = 200;
/// Notices kept for the status bar.
pub const MAX_NOTICES: usize = 50;

/// Removes control characters (except line breaks in messages), bidirectional overrides and
/// other invisible format characters, and cuts the text at `max` characters.
pub fn clean(text: &str, max: usize, keep_newlines: bool) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    for c in text.chars() {
        let invisible = matches!(c,
            '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}');
        if invisible || (c.is_control() && !(keep_newlines && c == '\n')) {
            if c == '\t' {
                out.push(' ');
                count += 1;
            }
            continue;
        }
        if count >= max {
            out.push('…');
            break;
        }
        out.push(c);
        count += 1;
    }
    out
}

/// A room URI as the chat server writes it: `ma-chan://<domain>/<id>`.
fn room_uri_ok(uri: &str) -> Option<()> {
    let rest = uri.strip_prefix("ma-chan://")?;
    let (domain, id) = rest.split_once('/')?;
    let ok = !domain.is_empty()
        && !id.is_empty()
        && uri.len() <= MAX_LABEL
        && !uri.chars().any(|c| c.is_control() || c.is_whitespace());
    ok.then_some(())
}

pub(crate) fn label(text: &str) -> String {
    clean(text, MAX_LABEL, false)
}

/// The rail's views (no alarm or situation view: out of scope).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum View {
    /// Conversations.
    #[default]
    Chats,
    /// Contacts.
    Contacts,
    /// Calls.
    Calls,
    /// Meetings.
    Meetings,
    /// Persistent chat rooms (the modern layout's rail, where the server offers them).
    Rooms,
    /// Options.
    Settings,
}

/// The connection as the adapter reports it. `Demo` means no server at all.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Connection {
    /// Signed out.
    #[default]
    SignedOut,
    /// The offline demo.
    Demo,
    /// Connecting.
    Connecting,
    /// Connected.
    Connected,
    /// Signed in, but something does not work (a service, the keep-alive, …).
    Degraded(String),
    /// Lost (the reason).
    Disconnected(String),
    /// The connection was lost; signing in again by itself (the reason, the attempt, the
    /// seconds until it).
    Reconnecting {
        /// Why it was lost.
        why: String,
        /// The attempt.
        attempt: u32,
        /// Seconds until the next attempt.
        in_secs: u64,
    },
    /// Sign-in failed (the reason).
    Failed(String),
}

impl Connection {
    /// Whether the session works.
    pub fn is_online(&self) -> bool {
        matches!(self, Connection::Connected | Connection::Degraded(_))
    }
}

/// Whether a function can be used, for this user and server, right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Gate {
    /// Supported by the current code and enabled.
    Available,
    /// Only a design preview with demo data; it never has a real effect.
    Preview,
    /// Disabled, with the reason shown to the user.
    Unavailable(Reason),
}

impl Gate {
    /// Whether the function can be used.
    pub fn usable(&self) -> bool {
        matches!(self, Gate::Available | Gate::Preview)
    }
}

/// Why a function is unavailable (translated in [`crate::text`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// Not signed in.
    NotConnected,
    /// Not built yet.
    NotImplemented,
    /// Not publicly specified (no open specification describes it).
    NotSpecified,
    /// The protocol core has it, the desktop interface does not offer it yet (the command-line
    /// tool does).
    CliOnly,
    /// Switched off on the server.
    ServerDisabled,
    /// No device for it.
    NoDevice,
    /// Only in the demo.
    DemoOnly,
}

/// The capability matrix: one gate per function the interface shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capabilities {
    /// Instant messages.
    pub chat: Gate,
    /// Group conversations.
    pub group_chat: Gate,
    /// Presence.
    pub presence: Gate,
    /// Directory search.
    pub directory_search: Gate,
    /// Audio calls.
    pub audio_call: Gate,
    /// Hold.
    pub hold: Gate,
    /// Transfer.
    pub transfer: Gate,
    /// Video calls.
    pub video_call: Gate,
    /// Meetings.
    pub meetings: Gate,
    /// File transfer.
    pub file_transfer: Gate,
    /// Formatted messages.
    pub rich_text: Gate,
    /// Persistent chat rooms.
    pub persistent_chat: Gate,
    /// The content of a meeting (whiteboards, slides, polls; function 44).
    pub meeting_content: Gate,
    /// Searching the history.
    pub history_search: Gate,
    /// Delivery notices.
    pub read_receipts: Gate,
    /// Messages to a signed-out contact go as a missed-conversation mail through Exchange.
    pub offline_im: Gate,
}

impl Capabilities {
    /// Nothing works without a connection; what is not built is unavailable either way.
    pub fn offline() -> Self {
        let off = Gate::Unavailable(Reason::NotConnected);
        Self {
            chat: off.clone(),
            group_chat: off.clone(),
            presence: off.clone(),
            directory_search: off.clone(),
            audio_call: off.clone(),
            hold: off.clone(),
            transfer: off.clone(),
            video_call: off.clone(),
            meetings: off.clone(),
            persistent_chat: off.clone(),
            meeting_content: off,
            ..Self::never()
        }
    }

    /// The demo: the functions the code has are previews, the rest stays unavailable.
    pub fn demo() -> Self {
        Self {
            chat: Gate::Preview,
            group_chat: Gate::Preview,
            presence: Gate::Preview,
            directory_search: Gate::Preview,
            audio_call: Gate::Preview,
            hold: Gate::Preview,
            transfer: Gate::Unavailable(Reason::DemoOnly),
            video_call: Gate::Preview,
            meetings: Gate::Preview,
            persistent_chat: Gate::Preview,
            meeting_content: Gate::Preview,
            ..Self::never()
        }
    }

    /// Functions the project does not have (file transfer, rich text, history search, read
    /// receipts).
    fn never() -> Self {
        let none = Gate::Unavailable(Reason::NotImplemented);
        Self {
            chat: none.clone(),
            group_chat: none.clone(),
            presence: none.clone(),
            directory_search: none.clone(),
            audio_call: none.clone(),
            hold: none.clone(),
            transfer: none.clone(),
            video_call: none.clone(),
            meetings: none.clone(),
            // No open specification describes file transfer.
            file_transfer: Gate::Unavailable(Reason::NotSpecified),
            rich_text: none.clone(),
            persistent_chat: none.clone(),
            meeting_content: none.clone(),
            history_search: none.clone(),
            read_receipts: none.clone(),
            offline_im: none,
        }
    }
}

/// Presence as shown: a word and a colour, never the colour alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, PartialOrd, Ord)]
pub enum Presence {
    /// Available.
    Available,
    /// Busy.
    Busy,
    /// In a call.
    InACall,
    /// Do not disturb.
    DoNotDisturb,
    /// Be right back.
    BeRightBack,
    /// Available but idle at keyboard and mouse (the availability class 4500–5999).
    Inactive,
    /// Away.
    Away,
    /// Away with the activity "off work".
    OffWork,
    /// Offline.
    Offline,
    /// Unknown.
    #[default]
    Unknown,
}

/// Where a contact entry comes from (shown with search results).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The contact list.
    ContactList,
    /// The address book.
    AddressBook,
    /// The directory.
    Directory,
    /// The demo.
    Demo,
}

/// A contact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact {
    /// The address.
    pub uri: String,
    /// The name.
    pub name: String,
    /// The title.
    pub title: String,
    /// The department.
    pub department: String,
    /// The company.
    pub company: String,
    /// The phone number.
    pub phone: String,
    /// The presence.
    pub presence: Presence,
    /// The note.
    pub note: String,
    /// The first group.
    pub group: String,
    /// Further groups of the contact list it is in as well ("copy contact to").
    pub more_groups: Vec<String>,
    /// Where it comes from.
    pub source: Source,
    /// In the server's favourites group.
    pub pinned: bool,
}

impl Contact {
    /// A contact with only an address and a name.
    pub fn new(uri: &str, name: &str, source: Source) -> Self {
        Self {
            uri: label(uri),
            name: label(name),
            title: String::new(),
            department: String::new(),
            company: String::new(),
            phone: String::new(),
            presence: Presence::Unknown,
            note: String::new(),
            group: String::new(),
            more_groups: Vec::new(),
            source,
            pinned: false,
        }
    }

    /// The name, or the address without `sip:` when there is none – never "sip:" (I-19: a
    /// contact list may carry the address as the name).
    pub fn display_name(&self) -> &str {
        if self.name.trim().is_empty() {
            self.uri.strip_prefix("sip:").unwrap_or(&self.uri)
        } else {
            self.name.strip_prefix("sip:").unwrap_or(&self.name)
        }
    }

    fn cleaned(mut self) -> Self {
        self.uri = label(&self.uri);
        self.name = label(&self.name);
        self.title = label(&self.title);
        self.department = label(&self.department);
        self.company = label(&self.company);
        self.phone = label(&self.phone);
        self.note = clean(&self.note, 1024, false);
        self.group = label(&self.group);
        self
    }
}

/// The technical delivery state of an own message. Delivered is never "read".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// Handed to the session, no answer yet.
    Sending,
    /// The server or peer accepted it (a 200 to the MESSAGE).
    Delivered,
    /// Refused with this status.
    Failed(u16),
    /// The contact is signed out: it waits to go as a missed-conversation mail.
    Queued,
    /// Sent as a missed-conversation mail through Exchange.
    Emailed,
    /// The missed-conversation mail could not be sent.
    EmailFailed,
    /// In a group: these recipients did not get it (IMDN).
    PartlyFailed(Vec<(String, u16)>),
    /// Demo data or no answer expected.
    Unknown,
}

/// Most runs of one message kept (design; the session bounds them too).
const MAX_RUNS: usize = 512;

/// One run of a formatted message (bold, italic, underline, strike-through, colour).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TextRun {
    /// The text.
    pub text: String,
    /// Bold.
    pub bold: bool,
    /// Italic.
    pub italic: bool,
    /// Underlined.
    pub underline: bool,
    /// Struck through.
    pub strike: bool,
    /// The colour; `None`: the default.
    pub color: Option<[u8; 3]>,
}

/// A message of a conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// `None`: our own message.
    pub sender: Option<String>,
    /// The text.
    pub text: String,
    /// A formatted message: its runs (their text is `text`); empty for plain text.
    pub runs: Vec<TextRun>,
    /// Unix seconds.
    pub at: u64,
    /// Whether it was delivered.
    pub delivery: Delivery,
    /// Sent with high priority (the Windows client's red "!").
    pub important: bool,
}

/// The sender of a line the client writes itself (a call connected or ended), as the Windows
/// client shows them in the conversation; its text is `connected` or `ended <seconds>`.
pub const SYSTEM_SENDER: &str = "\u{1}system";

/// A conversation's key in the interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConvKey(pub u64);

/// The state of a conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConvState {
    /// Opening (INVITE sent); messages wait in the session.
    Opening,
    /// Open.
    Open,
    /// Ended.
    Ended,
    /// Failed (SIP status).
    Failed(u16),
}

/// A participant of a group conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Participant {
    /// The address.
    pub uri: String,
    /// The name.
    pub name: String,
    /// A presenter.
    pub presenter: bool,
    /// Waits in the meeting's lobby.
    pub waiting: bool,
    /// The audio in the meeting: `Some(muted)`.
    pub muted: Option<bool>,
    /// Takes part in the IM, sends video, shares (the roster's endpoints).
    pub in_chat: bool,
    /// Sends video.
    pub video: bool,
    /// Shares a screen.
    pub sharing: bool,
    /// Records the meeting ([MS-CONFBAS] client-recording).
    pub recording: bool,
    /// The participant's audio comes forwarded (a CommSCraft Core's forwarding unit): the
    /// listener's own volume for it in percent (0–200, 100 as sent); `None` when mixed.
    pub volume: Option<u16>,
}

/// Who becomes a presenter on joining a meeting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Presenters {
    /// Nobody.
    Nobody,
    /// People of the organisation.
    #[default]
    Organisation,
    /// Everyone.
    Everyone,
}

/// The end-to-end encryption of a meeting at a CommSCraft Core (SR-103).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeetingE2ee {
    /// Being set up: nothing is sent until the keys are there.
    Joining,
    /// Every audio frame is encrypted for these members.
    Encrypted {
        /// The members.
        members: Vec<E2eeMemberView>,
    },
    /// More than the 32 members end-to-end meetings take.
    Full,
    /// Not usable for this meeting.
    Failed,
}

/// A member of an end-to-end encrypted meeting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct E2eeMemberView {
    /// The member's address.
    pub uri: String,
    /// The safety number with this member (empty for us).
    pub safety_number: String,
    /// Its key changed since it was seen before.
    pub key_changed: bool,
}

/// A meeting's options as its focus reports them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MeetingView {
    /// The meeting is locked.
    pub locked: bool,
    /// Who gets in directly.
    pub access: MeetingAccess,
    /// Who becomes a presenter on joining.
    pub presenters: Presenters,
    /// pstn-lobby-bypass as the focus reports it (kept to send it back unchanged).
    pub phone_bypass: bool,
    /// Entry and exit announcements.
    pub announcements: bool,
}

/// A presenter's command in a meeting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfCommand {
    /// Admit these users from the lobby (empty: everyone waiting).
    Admit(Vec<String>),
    /// Turn a user in the lobby away.
    Deny(String),
    /// Make a participant presenter (`true`) or attendee.
    Role {
        /// The participant.
        user: String,
        /// Presenter (`true`) or attendee.
        presenter: bool,
    },
    /// Remove a participant.
    Remove(String),
    /// Mute or unmute a participant's audio.
    MuteUser {
        /// The participant.
        user: String,
        /// Mute (`true`) or unmute.
        mute: bool,
    },
    /// Mute (`true`) or unmute all attendees.
    MuteAudience(bool),
    /// Lock (`true`) or unlock the meeting.
    Lock(bool),
    /// Who skips the lobby, who becomes a presenter; `phone_bypass` is the server's value, sent
    /// back unchanged (the request carries it; no telephony is offered).
    Options {
        /// Who gets in directly.
        access: MeetingAccess,
        /// Who becomes a presenter on joining.
        presenters: Presenters,
        /// Phone callers bypass the lobby.
        phone_bypass: bool,
    },
    /// Announce people entering and leaving (the meeting's audio).
    Announcements(bool),
    /// End the meeting for everyone.
    End,
    /// Start or stop recording the meeting (its audio, kept on this computer).
    Record(bool),
}

/// How far a file transfer is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileState {
    /// Offered to us: waiting for the user's decision.
    Offered,
    /// Offered by us, or accepted: waiting for the other side and the connection.
    Waiting,
    /// Running.
    Running,
    /// Received, under this path.
    Saved(String),
    /// Sent.
    Sent,
    /// Declined or stopped (by either side).
    Cancelled,
    /// Failed (the reason).
    Failed(String),
}

/// A file sent or received in a 1:1 conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileTransfer {
    /// The transfer's call ID.
    pub id: u32,
    /// The other side.
    pub peer: String,
    /// The file name.
    pub name: String,
    /// Size in bytes.
    pub size: u64,
    /// Bytes done.
    pub done: u64,
    /// The other side started it.
    pub incoming: bool,
    /// The state.
    pub state: FileState,
    /// Unix seconds of the offer.
    pub at: u64,
}

impl FileTransfer {
    /// Whether it is over.
    pub fn finished(&self) -> bool {
        matches!(
            self.state,
            FileState::Saved(_) | FileState::Sent | FileState::Cancelled | FileState::Failed(_)
        )
    }
}

/// File transfers kept for the conversations (the oldest finished ones go first).
pub const MAX_FILES: usize = 32;
/// Earlier, not ended sessions kept per conversation (the oldest is forgotten first).
pub const MAX_FORMER_SESSIONS: usize = 4;

/// A conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conversation {
    /// Its key.
    pub key: ConvKey,
    /// Our messages go with high priority (the composer's "!", sticky as in the Windows client).
    pub urgent: bool,
    /// The session's conversation ID once it is known.
    pub session: Option<u32>,
    /// Earlier sessions with the same person that did not end (the other side vanished without
    /// ending them): their messages still land here, our messages go through `session`.
    pub former: Vec<u32>,
    /// The title.
    pub title: String,
    /// One peer, or `None` for a group.
    pub peer: Option<String>,
    /// The participants.
    pub participants: Vec<Participant>,
    /// Who shares in this meeting right now.
    pub sharer: Option<String>,
    /// The meeting's options, once its focus reported them.
    pub meeting: Option<MeetingView>,
    /// The meeting's application sharing takes a single window only, never the desktop
    /// (`singleApplication`, [MS-CONFAS] v20250520 §3.3.5.7.3, p. 26).
    pub share_window_only: bool,
    /// The conference URI of the meeting's focus, once known.
    pub focus: Option<String>,
    /// The messages, oldest first.
    pub messages: VecDeque<Message>,
    /// Messages not read yet.
    pub unread: usize,
    /// The other side is typing.
    pub typing: bool,
    /// The state.
    pub state: ConvState,
    /// Unix seconds of the last message.
    pub last_activity: u64,
    /// Set by the demo for illustrative content (shown with a demo mark).
    pub demo: bool,
    /// A persistent chat room instead of a conversation of the session.
    pub room: Option<RoomInfo>,
    /// The content of the meeting this conversation belongs to, once asked for.
    pub content: Option<crate::content::MeetingContent>,
    /// The contact is signed out: messages go as a missed-conversation mail.
    pub offline: bool,
    /// A meeting's end-to-end encryption, at a CommSCraft Core that offers it.
    pub e2ee: Option<MeetingE2ee>,
}

/// A persistent chat room (function 20): a room of the chat server, not an ad-hoc group.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RoomInfo {
    /// `ma-chan://…`
    pub uri: String,
    /// The topic.
    pub topic: String,
    /// The highest message number seen (a message comes again with the history).
    pub last_chat_id: u64,
}

/// One message of a room from the chat server.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RoomPost {
    /// The author's address.
    pub author: String,
    /// The author's name.
    pub name: String,
    /// The text.
    pub text: String,
    /// Unix seconds.
    pub at: u64,
    /// The server's message number (0: none).
    pub chat_id: u64,
    /// Our own message coming back from the server.
    pub ours: bool,
}

impl Conversation {
    /// What a pin of this conversation is kept as (MCE-06): the room's address, the meeting's
    /// focus or the peer's address, in lower case; a group without either has none.
    pub fn pin_id(&self) -> Option<String> {
        self.room
            .as_ref()
            .map(|r| r.uri.clone())
            .or_else(|| self.focus.clone())
            .or_else(|| self.peer.clone())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase())
    }

    /// An ad-hoc group conversation (a room is not one).
    pub fn is_group(&self) -> bool {
        self.peer.is_none() && self.room.is_none()
    }

    /// A persistent chat room.
    pub fn is_room(&self) -> bool {
        self.room.is_some()
    }

    /// The last message written by a person (not a line of the client's own).
    pub fn last_text(&self) -> Option<&Message> {
        self.messages
            .iter()
            .rev()
            .find(|m| m.sender.as_deref() != Some(SYSTEM_SENDER))
    }

    fn push(&mut self, m: Message) {
        self.last_activity = self.last_activity.max(m.at);
        self.messages.push_back(m);
        while self.messages.len() > MAX_MESSAGES {
            self.messages.pop_front();
        }
    }
}

/// The state of a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallState {
    /// INVITE sent, no answer yet.
    Dialing,
    /// The peer's phone rings (180).
    Ringing,
    /// Someone calls us.
    Incoming,
    /// Media negotiated (`CallAnswered`): since this time.
    Connected {
        /// Since this time (Unix seconds).
        since: u64,
    },
    /// Ended.
    Ended {
        /// The SIP status code.
        status: u16,
    },
}

/// What a call carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CallKind {
    /// Audio only.
    #[default]
    Audio,
    /// Audio and video (function 28).
    Video,
    /// Someone shares a screen or window with us (function 43, receive only).
    Screen,
    /// We share our screen or a window (function 43, send only).
    Sharing,
}

impl CallKind {
    /// A screen sharing call (either way): no microphone, no call controls.
    pub fn is_screen(self) -> bool {
        matches!(self, CallKind::Screen | CallKind::Sharing)
    }
}

/// The received picture of a call: shown in the sandboxed video window, never in this process.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum VideoState {
    /// No video.
    #[default]
    None,
    /// Negotiating or connecting the video stream.
    Starting,
    /// The video window shows the picture.
    Window,
    /// The video ended or could not start (the reason); the call goes on.
    Failed(String),
}

/// A call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    /// The call's ID.
    pub id: u32,
    /// The other side.
    pub peer: String,
    /// The other side started it.
    pub incoming: bool,
    /// What it carries.
    pub kind: CallKind,
    /// An incoming call offers video (it can be answered with video).
    pub offers_video: bool,
    /// The received video.
    pub video: VideoState,
    /// The state.
    pub state: CallState,
    /// Muted.
    pub muted: bool,
    /// Held.
    pub held: bool,
    /// Unix seconds of the start.
    pub started: u64,
    /// The conference this call belongs to.
    pub conference: Option<ConvKey>,
    /// Made up by the demo.
    pub demo: bool,
    /// Whom an incoming call was meant for when it reached us through team or delegate ringing
    /// or a forwarding (RE-72).
    pub meant_for: Option<String>,
    /// The caller is a delegate calling on behalf of this person (AE-38).
    pub acting_for: Option<String>,
}

/// How a running call's network is doing (MCE-03, measured locally from RTP/RTCP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum QualityLevel {
    /// Good.
    #[default]
    Good,
    /// Fair.
    Fair,
    /// Poor.
    Poor,
}

/// What the user should know about the call's network or path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QualityHint {
    /// Packets get lost.
    Loss,
    /// Packets arrive unevenly.
    Jitter,
    /// The round trip is long.
    Delay,
    /// Nothing arrives.
    NoAudio,
    /// TCP through the relay.
    TcpRelay,
    /// Not encrypted.
    Unencrypted,
}

/// How a call's media keys were agreed, so the user can tell hop-by-hop protection from keys
/// between the devices (BSI Mindeststandard Videokonferenzdienste VK.2.5.01 b; footnote 23:
/// keys known to a server are not end to end).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Keying {
    /// Not known.
    #[default]
    Unknown,
    /// A meeting: the conference server decrypts and re-encrypts the media (hop by hop).
    ThroughServer,
    /// SDES: the key travels in the SIP signalling, over TLS from server to server.
    Signalled,
    /// DTLS-SRTP: the key is agreed between the two devices (SR-85).
    BetweenDevices,
}

/// The latest figures of a running call (loss in ppm, times in ms).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CallQuality {
    /// Loss of what we receive (ppm).
    pub loss_in_ppm: Option<u32>,
    /// Loss of what we send, as the other side reports it (ppm).
    pub loss_out_ppm: Option<u32>,
    /// Jitter of what we receive.
    pub jitter_in_ms: Option<u32>,
    /// Jitter of what we send, as the other side reports it.
    pub jitter_out_ms: Option<u32>,
    /// Round trip.
    pub rtt_ms: Option<u32>,
    /// The codec.
    pub codec: String,
    /// Its sample rate.
    pub sample_rate: u32,
    /// RTP packets received.
    pub received: u64,
    /// Frames concealed.
    pub concealed: u64,
    /// Frames recovered from redundancy.
    pub recovered: u64,
    /// The media go through a relay.
    pub relayed: bool,
    /// The path runs over TCP.
    pub tcp: bool,
    /// The media are encrypted.
    pub encrypted: bool,
    /// The SRTP transform, e.g. `AES-256-GCM` (SR-96).
    pub cipher: Option<String>,
    /// The DTLS key exchange group, e.g. `SecP384r1MLKEM1024` (SR-97); none with SDES.
    pub key_exchange: Option<String>,
    /// How the keys were agreed.
    pub keying: Keying,
    /// How good the call is.
    pub level: QualityLevel,
    /// What the user should know.
    pub hints: Vec<QualityHint>,
}

/// The direction of a call record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallDirection {
    /// Incoming.
    Incoming,
    /// Outgoing.
    Outgoing,
    /// Missed.
    Missed,
}

/// A call in the history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallRecord {
    /// The other side.
    pub peer: String,
    /// The direction.
    pub direction: CallDirection,
    /// Unix seconds.
    pub at: u64,
    /// Duration in seconds.
    pub seconds: u64,
    /// The final status.
    pub status: u16,
}

/// A meeting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meeting {
    /// The subject.
    pub subject: String,
    /// The focus URI.
    pub focus: String,
    /// The meeting's ID.
    pub conference_id: String,
    /// When it expires (Unix seconds).
    pub expires: Option<u64>,
    /// Made up by the demo.
    pub demo: bool,
    /// The https join link, when the server names it.
    pub join_url: Option<String>,
}

/// Added to a call's ID for its self view (our own camera picture) in [`AppState::video`].
pub const SELF_VIEW: u32 = 0x8000_0000;
/// The bits of a call's ID that name one of its views ([`SELF_VIEW`], [`slot_view`]).
pub const VIEW_MASK: u32 = 0xF000_0000;

/// Added to a call's ID for the picture of a further slot (1–3) of a forwarding unit in
/// [`AppState::video`].
pub const fn slot_view(slot: u8) -> u32 {
    ((slot as u32) & 0x3) << 28
}

/// Control of a screen shared with us over RDP ([MS-RDPEMC] §2.2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteControl {
    /// Viewing; control can be asked for.
    Offered,
    /// Asked for; the sharer decides.
    Asked,
    /// Mouse and keyboard go to the sharer.
    Granted,
}

/// Control of our own screen shared over RDP (function 43, side B; [MS-RDPEMC] §2.2.4): what
/// the sharing bar shows, as the Windows client's ("Give Control", "Take Back Control", "Give
/// Control Automatically").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ShareControl {
    /// The viewer asks for control; the user answers in a window of its own.
    pub requested: bool,
    /// The viewer has mouse and keyboard.
    pub granted: bool,
    /// Requests are granted without asking.
    pub automatic: bool,
}

/// A mouse button on the shared screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteButton {
    /// Left.
    Left,
    /// Right.
    Right,
    /// Middle.
    Middle,
}

/// Input for a shared screen; positions as fractions of the picture in units of 1/65 535
/// (0 left or top, 65 535 right or bottom).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteInput {
    /// The pointer moved.
    Move {
        /// Column (1/65 535).
        x: u16,
        /// Row (1/65 535).
        y: u16,
    },
    /// A mouse button.
    Button {
        /// Column (1/65 535).
        x: u16,
        /// Row (1/65 535).
        y: u16,
        /// The button.
        button: RemoteButton,
        /// Pressed (`true`) or released.
        down: bool,
    },
    /// Positive away from the user, 120 per notch.
    Wheel {
        /// Column (1/65 535).
        x: u16,
        /// Row (1/65 535).
        y: u16,
        /// The rotation.
        delta: i16,
    },
    /// A key by its scan code (set 1); `extended` for the E0 keys.
    Key {
        /// The scan code.
        scancode: u8,
        /// An E0 key.
        extended: bool,
        /// Pressed (`true`) or released.
        down: bool,
    },
    /// A typed character (UTF-16 code unit).
    Unicode {
        /// The code unit.
        unit: u16,
        /// Pressed (`true`) or released.
        down: bool,
    },
}

/// The latest received picture of a call (RGBA), shown in its conversation window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VideoFrame {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// RGBA, row by row.
    pub rgba: std::sync::Arc<Vec<u8>>,
    /// Counts the pictures (a new one replaces the texture).
    pub seq: u64,
}

/// Where a call's transcript stands (owner decisions of 2026-12-01: consent of all).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TranscriptStatus {
    /// Asked in the chat; these have not agreed yet (names).
    Asking(Vec<String>),
    /// Writing.
    Recording,
    /// Paused until these agree (they joined later).
    Paused(Vec<String>),
    /// Declined (by whom).
    Declined(String),
    /// Stopped by someone: what was written is discarded.
    Stopped(String),
    /// Ended and saved in this file.
    Saved(String),
    /// Failed (the reason).
    Failed(String),
}

/// What a local model is for (the setup assistant's rows).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelFunction {
    /// Captions.
    Captions,
    /// Translation German to English.
    TranslationDeEn,
    /// Translation English to German.
    TranslationEnDe,
}

/// Cisco's OpenH264, which the AppImage downloads for sending H.264.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenH264Status {
    /// Not downloaded.
    Missing,
    /// Being downloaded.
    Downloading {
        /// Bytes done.
        done: u64,
        /// Bytes in all.
        total: u64,
    },
    /// Downloaded and checked: used from the next start.
    Installed,
    /// In use.
    Active,
    /// Failed (the reason).
    Failed(String),
}

/// Where a local model stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelStatus {
    /// Not installed.
    Missing,
    /// Installed at an older revision: this release offers an update.
    Outdated,
    /// Installed and current.
    Current,
    /// Being downloaded: the file and the bytes of the whole model.
    Downloading {
        /// The file being downloaded.
        file: String,
        /// Bytes done.
        done: u64,
        /// Bytes in all.
        total: u64,
    },
    /// Failed (the reason).
    Failed(String),
}

/// A local model of this release (from its manifest).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelInfo {
    /// The model's name.
    pub name: String,
    /// What it is for.
    pub function: ModelFunction,
    /// Download size in bytes.
    pub size: u64,
    /// Its licence.
    pub licence: String,
    /// Where it comes from.
    pub source: String,
    /// Its state.
    pub status: ModelStatus,
}

/// A message found by the local search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageHit {
    /// The conversation.
    pub conversation: ConvKey,
    /// The conversation's title.
    pub title: String,
    /// `None`: our own message.
    pub sender: Option<String>,
    /// Unix seconds.
    pub at: u64,
    /// Up to about 40 characters on each side of the match, "…" where cut.
    pub excerpt: String,
}

/// The text around the first match of `needle` (lower case), or `None` without a match.
fn excerpt(text: &str, needle: &str) -> Option<String> {
    const SIDE: usize = 40;
    let chars: Vec<char> = text.chars().collect();
    let lower: Vec<char> = chars
        .iter()
        .map(|c| c.to_lowercase().next().unwrap_or(*c))
        .collect();
    let n: Vec<char> = needle.chars().collect();
    let at = lower.windows(n.len()).position(|w| w == n.as_slice())?;
    let from = at.saturating_sub(SIDE);
    let to = (at + n.len() + SIDE).min(chars.len());
    let mut out = String::new();
    if from > 0 {
        out.push('…');
    }
    out.extend(chars.get(from..to).unwrap_or_default().iter().map(|c| {
        if c.is_control() {
            ' '
        } else {
            *c
        }
    }));
    if to < chars.len() {
        out.push('…');
    }
    Some(out)
}

/// An entry of the Conversation History folder in Exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    /// The item ID.
    pub id: String,
    /// The subject.
    pub subject: String,
    /// When (Unix seconds), if known.
    pub at: Option<u64>,
    /// The other side.
    pub with: String,
}

/// Who may join a meeting without waiting in the lobby.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MeetingAccess {
    /// Only the people invited.
    Invited,
    /// Everyone from the organisation (and federated users).
    #[default]
    Organisation,
    /// Also anonymous people with the link.
    Anyone,
}

/// A server outside the user's SIP domain, named over verified HTTPS by `named_by`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustQuestion {
    /// The server.
    pub host: String,
    /// The domain that would be trusted from now on.
    pub domain: String,
    /// The user's SIP domain.
    pub user_domain: String,
    /// Who named it.
    pub named_by: String,
    /// Named in a contact's presence (an Exchange address), not by an HTTPS answer.
    pub from_presence: bool,
    /// Named by the own sign-in server in its in-band provisioning (a web service such as the
    /// address book, its search and the distribution lists).
    pub from_provisioning: bool,
    /// Not a server question: whether the account's password may go to the token service
    /// `host` (UCWA password grant, for photos; issue #350).
    pub password_grant: bool,
}

/// An invitation to a group conversation or meeting; joining is the user's decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invitation {
    /// Who invites.
    pub from: String,
    /// The focus URI.
    pub focus: String,
    /// The subject.
    pub subject: String,
}

/// How important a notice is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeKind {
    /// Information.
    Info,
    /// A warning.
    Warning,
    /// An error.
    Error,
}

/// A notice for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// How important.
    pub kind: NoticeKind,
    /// The text.
    pub text: String,
    /// Unix seconds.
    pub at: u64,
}

/// Our own identity once signed in.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Profile {
    /// The address.
    pub uri: String,
    /// The name.
    pub name: String,
    /// The presence.
    pub presence: Presence,
    /// The organisation.
    pub organisation: String,
    /// The own personal note as the server shows it.
    pub note: String,
}

/// Typed changes from an adapter. Session IDs are the engine's conversation and call IDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppEvent {
    /// The connection changed.
    Connection(Connection),
    /// What can be used changed.
    Capabilities(Capabilities),
    /// Signed in.
    SignedIn(Profile),
    /// Our own display name as the server knows it (contact card, conference roster).
    OwnName(String),
    /// The own presence changed.
    OwnPresence(Presence),
    /// The contact list (replaces the list's members, keeps other sources).
    Contacts(Vec<Contact>),
    /// A contact's presence.
    Presence {
        /// The address.
        uri: String,
        /// `None`: the notification carried no state (only a note or a name): keep the state.
        presence: Option<Presence>,
        /// The note.
        note: String,
        /// The display name the contact publishes (fills an empty name of the contact list).
        name: Option<String>,
    },
    /// Results of a directory or address book search (shown separately, not kept as contacts).
    SearchResults(Vec<Contact>),
    /// The location a contact set (empty: none).
    /// When a contact became unavailable (`lastActive`, Unix seconds; I-16).
    LastActive {
        /// The address.
        uri: String,
        /// Unix seconds.
        at: Option<u64>,
    },
    /// The location a contact set (empty: none).
    Location {
        /// The address.
        uri: String,
        /// The location.
        location: String,
    },
    /// What the presence document said about the contact's device: reached on a mobile device,
    /// able to take video (`None`: the document said nothing about it).
    DeviceInfo {
        /// The address.
        uri: String,
        /// Signed in on a mobile device, if known.
        mobile: Option<bool>,
        /// Can take video, if known.
        video: Option<bool>,
    },
    /// We opened a conversation; the session names it later.
    ConversationOpening {
        /// The conversation.
        key: ConvKey,
        /// The other side.
        peer: String,
    },
    /// A conversation started.
    ConversationStarted {
        /// The session's number.
        session: u32,
        /// The other side.
        peer: String,
        /// The other side started it.
        incoming: bool,
    },
    /// A group conversation with this session ID (ours or one we joined).
    GroupStarted {
        /// The session's number.
        session: u32,
        /// The title.
        title: String,
    },
    /// A conversation could not be started.
    ConversationFailed {
        /// The session's number.
        session: u32,
        /// The SIP status code.
        status: u16,
    },
    /// The contact is signed out: the conversation's messages wait for the
    /// missed-conversation mail, and further ones join them.
    OfflineQueued {
        /// The conversation.
        key: ConvKey,
    },
    /// The missed-conversation mail to this contact was sent (or not).
    OfflineSent {
        /// The other side.
        peer: String,
        /// Sent (`true`) or failed.
        ok: bool,
    },
    /// An opening conversation failed before the session named it.
    OpeningFailed {
        /// The conversation.
        key: ConvKey,
        /// The SIP status code.
        status: u16,
    },
    /// The participants changed.
    Participants {
        /// The session's number.
        session: u32,
        /// The participants.
        participants: Vec<Participant>,
    },
    /// A message.
    Text {
        /// The session's number.
        session: u32,
        /// The sender (group conversations).
        sender: Option<String>,
        /// The text.
        text: String,
        /// A formatted message's runs; empty for plain text.
        runs: Vec<TextRun>,
        /// Unix seconds.
        at: u64,
        /// Sent with high priority.
        urgent: bool,
    },
    /// Our own message, shown at once with `Sending`.
    OwnText {
        /// The conversation.
        key: ConvKey,
        /// The text.
        text: String,
        /// Unix seconds.
        at: u64,
    },
    /// A message was delivered.
    Delivered {
        /// The session's number.
        session: u32,
    },
    /// A message was not delivered.
    NotDelivered {
        /// The session's number.
        session: u32,
        /// The SIP status code.
        status: u16,
    },
    /// A message did not reach a participant.
    NotDeliveredTo {
        /// The session's number.
        session: u32,
        /// The participant.
        recipient: String,
        /// The SIP status code.
        status: u16,
    },
    /// The other side types or stopped.
    Typing {
        /// The session's number.
        session: u32,
        /// The other side is typing.
        typing: bool,
    },
    /// A conversation ended.
    ConversationEnded {
        /// The session's number.
        session: u32,
    },
    /// A call started.
    CallStarted {
        /// The call.
        id: u32,
        /// The other side.
        peer: String,
        /// The other side started it.
        incoming: bool,
        /// Unix seconds.
        at: u64,
    },
    /// A file offered to us or by us.
    FileOffered {
        /// The transfer's call ID.
        id: u32,
        /// The other side.
        peer: String,
        /// The file name.
        name: String,
        /// Size in bytes.
        size: u64,
        /// The other side started it.
        incoming: bool,
        /// Unix seconds.
        at: u64,
    },
    /// Progress of a transfer.
    FileProgress {
        /// The transfer's call ID.
        id: u32,
        /// Bytes done.
        done: u64,
    },
    /// A transfer changed state.
    FileState {
        /// The transfer's call ID.
        id: u32,
        /// The state.
        state: FileState,
    },
    /// Show the conversation of this session (chosen in a desktop notification).
    OpenSession {
        /// The session's number.
        session: u32,
    },
    /// The callee rings.
    CallRinging {
        /// The call.
        id: u32,
    },
    /// A call connected.
    CallConnected {
        /// The call.
        id: u32,
        /// Unix seconds.
        at: u64,
    },
    /// A call held or resumed.
    CallHeld {
        /// The call.
        id: u32,
        /// Held.
        held: bool,
    },
    /// A call muted or unmuted.
    CallMuted {
        /// The call.
        id: u32,
        /// Muted.
        muted: bool,
    },
    /// The local models of this release and where they stand (setup assistant).
    Models(Vec<ModelInfo>),
    /// A model's status changed (download progress, done, failed).
    ModelStatus {
        /// The name.
        name: String,
        /// Its state.
        status: ModelStatus,
    },
    /// The model downloads ended (done, failed or cancelled).
    ModelsDone,
    /// Where Cisco's OpenH264 stands (AppImage only).
    OpenH264(OpenH264Status),
    /// What we said, transcribed for a transcript (not shown).
    OwnCaption {
        /// The call.
        id: u32,
        /// The text.
        text: String,
    },
    /// A call's transcript changed.
    Transcript {
        /// The call.
        id: u32,
        /// The SIP status code.
        status: TranscriptStatus,
    },
    /// A caption of what the other side said (MCE-04, computed on this device).
    Caption {
        /// The call.
        id: u32,
        /// The text.
        text: String,
    },
    /// Captions cannot be made (the model is missing); the reason, once.
    CaptionsUnavailable {
        /// The call.
        id: u32,
        /// Why.
        reason: String,
    },
    /// The running call's latest figures (every few seconds).
    CallQuality {
        /// The call.
        id: u32,
        /// The figures.
        quality: CallQuality,
    },
    /// A call ended.
    CallEnded {
        /// The call.
        id: u32,
        /// The SIP status code.
        status: u16,
        /// Unix seconds.
        at: u64,
    },
    /// What the call carries (set after `CallStarted`).
    CallKind {
        /// The call.
        id: u32,
        /// What it carries.
        kind: CallKind,
    },
    /// The incoming call offers video.
    CallOffersVideo {
        /// The call.
        id: u32,
    },
    /// The video changed.
    CallVideo {
        /// The call.
        id: u32,
        /// The state.
        state: VideoState,
    },
    /// The own meetings.
    Meetings(Vec<Meeting>),
    /// The own static meeting, or none scheduled yet.
    StaticMeeting(Option<Meeting>),
    /// This call is the audio of the meeting of a group conversation (session ID).
    /// Someone shares in the meeting of a group conversation (their name), or nobody does.
    ConferenceSharing {
        /// The session's number.
        session: u32,
        /// Who shares, if anyone.
        sharer: Option<String>,
    },
    /// Calls can be rated (the server has a quality service).
    QualityRating(bool),
    /// The focus (conference URI) of a group conversation.
    ConferenceFocus {
        /// The session's number.
        session: u32,
        /// The focus URI.
        focus: String,
    },
    /// The microphone's level during its test, 0–100; `None`: the test is over.
    MicLevel(Option<u8>),
    /// The options of the meeting of a group conversation.
    MeetingSettings {
        /// The session's number.
        session: u32,
        /// The options.
        view: MeetingView,
    },
    /// Whether the meeting's application sharing takes a single window only (CS-11).
    SharingLimits {
        /// The session's number.
        session: u32,
        /// A window only, never the desktop.
        window_only: bool,
    },
    /// Control of the screen shared in a call (`None`: no RDP screen any more).
    RemoteControl {
        /// The call.
        call: u32,
        /// The state (`None`: over).
        state: Option<RemoteControl>,
    },
    /// Control of our own screen shared over RDP in a call (`None`: not shared over RDP).
    ShareControl {
        /// The call.
        call: u32,
        /// The state (`None`: over).
        state: Option<ShareControl>,
    },
    /// A received picture of a call (RGBA).
    VideoFrame {
        /// The call.
        call: u32,
        /// Width in pixels.
        width: u32,
        /// Height in pixels.
        height: u32,
        /// RGBA, row by row.
        rgba: Vec<u8>,
    },
    /// A meeting call at a forwarding unit: whose video each further slot shows (slot, URI).
    VideoSlots {
        /// The call.
        call: u32,
        /// Source names per further slot.
        slots: Vec<(u8, String)>,
    },
    /// The entries of the Conversation History folder, or why they are not there.
    History(Result<Vec<HistoryEntry>, String>),
    /// One history entry's text.
    HistoryText {
        /// The item ID.
        id: String,
        /// The text, or why it could not be read.
        text: Result<String, String>,
    },
    /// A meeting's audio call got this ID.
    ConferenceCall {
        /// The call.
        id: u32,
        /// The session's number.
        session: u32,
    },
    /// A meeting's end-to-end encryption changed.
    MeetingE2ee {
        /// The session's number.
        session: u32,
        /// The state.
        state: MeetingE2ee,
    },
    /// One meeting's details (subject, expiry, link) into its entry of the list.
    MeetingDetails(Meeting),
    /// A meeting was cancelled (its ID).
    MeetingCancelled(String),
    /// An invitation to a meeting.
    Invitation(Invitation),
    /// Discovery named a server outside the SIP domain: may the password go there?
    TrustQuestion(TrustQuestion),
    /// A persistent chat room: listed (not joined yet) or joined, with its participants.
    Room {
        /// The address.
        uri: String,
        /// The room's name.
        name: String,
        /// The topic.
        topic: String,
        /// The participants' addresses.
        participants: Vec<String>,
        /// We joined it.
        joined: bool,
    },
    /// Messages of a room; `history` ones are not counted as unread.
    RoomPosts {
        /// The room's URI.
        room: String,
        /// The messages.
        posts: Vec<RoomPost>,
        /// From the history.
        history: bool,
    },
    /// A message to a room was not accepted.
    RoomNotSent {
        /// The room's URI.
        room: String,
        /// The status (0: not sent).
        status: u16,
    },
    /// The distribution groups of the contact list: name and mail address.
    DistributionGroups(Vec<(String, String)>),
    /// The plain groups of the contact list.
    Groups(Vec<String>),
    /// The order of the contact list's groups on the server (I-26): plain groups by name,
    /// distribution groups as `dg:` and their mail address.
    GroupOrder(Vec<String>),
    /// Whether a contact's note is an out-of-office note (I-26: marked in the list).
    OutOfOffice {
        /// The address.
        uri: String,
        /// An automatic reply is on.
        oof: bool,
    },
    /// Someone added the user to their contact list.
    NewSubscriber(Subscriber),
    /// The people whose calls the user manages, as (address, name); the whole list.
    Delegators(Vec<(String, String)>),
    /// The call forwarding in effect on the server (also when another client set it).
    Forwarding(CallForwarding),
    /// The user's delegates (the whole list).
    Delegates(Vec<String>),
    /// For whom an incoming call is (see [`Call::meant_for`], [`Call::acting_for`]).
    CallFor {
        /// The call.
        id: u32,
        /// Whom it was meant for.
        meant_for: Option<String>,
        /// Whom the caller acts for.
        acting_for: Option<String>,
    },
    /// The users with a set privacy relationship (addresses as `user@domain`).
    Relationships(Vec<(Relation, Vec<String>)>),
    /// The members of a distribution group, or why there are none.
    DistributionMembers {
        /// The group's address.
        email: String,
        /// The members, or why they could not be read.
        members: Result<Vec<Contact>, String>,
        /// Only part of them.
        partial: bool,
    },
    /// The user's appointments and automatic reply from Exchange.
    Calendar {
        /// The appointments (`None`: unknown).
        appointments: Option<Vec<Appointment>>,
        /// The automatic reply, if on.
        out_of_office: Option<String>,
    },
    /// Whether the calendar named the own working hours.
    WorkingHoursKnown(bool),
    /// The appointments could not be loaded (Exchange not reached); they are asked for again.
    CalendarUnavailable,
    /// A contact's photo (side × side RGBA).
    ContactPhoto {
        /// The address.
        uri: String,
        /// Side length in pixels.
        side: usize,
        /// RGBA, row by row.
        rgba: Vec<u8>,
    },
    /// Connecting to the content of the meeting of this conversation.
    ContentConnecting {
        /// The session's number.
        session: u32,
    },
    /// A change of the meeting content.
    Content {
        /// The session's number.
        session: u32,
        /// The change.
        change: crate::content::ContentChange,
    },
    /// The meeting content ended.
    ContentEnded {
        /// The session's number.
        session: u32,
        /// The reason.
        reason: String,
    },
    /// A notice (kind, text, Unix seconds).
    Notice(NoticeKind, String, u64),
}

/// A contact's photo as a square RGBA thumbnail.
#[derive(Clone, PartialEq, Eq)]
pub struct Photo {
    /// Side length in pixels.
    pub side: usize,
    /// RGBA, row by row.
    pub rgba: std::sync::Arc<Vec<u8>>,
}

impl std::fmt::Debug for Photo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Photo({0}x{0})", self.side)
    }
}

/// How an appointment shows the user's time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Busy {
    /// Free.
    Free,
    /// Tentative.
    Tentative,
    /// Busy.
    Busy,
    /// Out of office.
    OutOfOffice,
}

/// An appointment of the user's calendar (subject and location absent for a private one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Appointment {
    /// Start (Unix seconds).
    pub start: u64,
    /// End (Unix seconds).
    pub end: u64,
    /// How it shows the time.
    pub busy: Busy,
    /// The subject.
    pub subject: String,
    /// The location.
    pub location: String,
}

/// Appointments kept at most.
pub const MAX_APPOINTMENTS: usize = 200;

/// A distribution group the user added to the contact list; its members come from the address
/// book when it is opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistGroup {
    /// The name.
    pub name: String,
    /// The group's address.
    pub email: String,
    /// The members.
    pub members: Option<Vec<Contact>>,
    /// Why the members could not be listed.
    pub error: Option<String>,
    /// The server lists only part of the members.
    pub partial: bool,
}

/// A privacy relationship (who sees how much of the user's presence; blocked: nothing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relation {
    /// External contacts.
    External,
    /// Colleagues.
    Colleagues,
    /// Workgroup.
    Workgroup,
    /// Friends and family.
    Family,
    /// Blocked.
    Blocked,
}

/// Set relationships kept at most.
pub const MAX_RELATIONS: usize = 2000;

/// The key of an address in [`AppState::relations`]: `user@domain` in lower case, without the
/// `sip:` scheme or parameters (as the containers name their members, [MS-PRES] §4.9).
pub fn relation_key(uri: &str) -> String {
    let base = uri.split(';').next().unwrap_or("");
    let base = base
        .strip_prefix("sip:")
        .or_else(|| base.strip_prefix("SIP:"))
        .unwrap_or(base);
    label(base).to_ascii_lowercase()
}

/// Someone who added the user to their contact list. The name is the one the server reports
/// for the request; for someone outside the own domain it is chosen by the other side
/// (inference), so the view always shows the address too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscriber {
    /// The address.
    pub uri: String,
    /// The name.
    pub name: String,
    /// Watched like a contact's while the request is listed (as the Windows client shows it).
    pub presence: Presence,
}

/// Members of a distribution group kept at most.
pub const MAX_DG_MEMBERS: usize = 1000;

/// Most people invited into one group conversation – the engine's bound
/// (`session::group::MAX_INVITEES`); more would be cut off without a word.
pub const MAX_GROUP_INVITE: usize = 32;

/// Most members of the team call group shown or edited (the engine's routing list bound).
pub const MAX_ROUTING_LIST: usize = 16;

/// Photos kept at most.
pub const MAX_PHOTOS: usize = 2000;

/// Call forwarding as the server keeps it ([MS-SIPRE] §3.9.5.1; RE-50, RE-51). The targets are
/// Skype for Business contacts (SIP addresses), never phone numbers: telephony is no goal.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallForwarding {
    /// Forward to this contact; `immediate`: at once, otherwise when unanswered after
    /// `ring_seconds` (the server's default is 20).
    pub forward_to: Option<String>,
    /// See `forward_to`.
    pub immediate: bool,
    /// See `forward_to`.
    pub ring_seconds: Option<u32>,
    /// This contact rings at the same time.
    pub simultaneous_ring: Option<String>,
    /// The rules apply only within the working hours of the own Exchange calendar.
    pub work_hours: bool,
    /// The team call group (contacts) and whether it rings after `user_seconds` (RE-71).
    pub team: Vec<String>,
    /// See `team`.
    pub team_ring: bool,
    /// The delegates ring after `user_seconds`; `skip_primary`: only the delegates ring.
    pub delegate_ring: bool,
    /// See `delegate_ring`.
    pub skip_primary: bool,
    /// See `team`.
    pub user_seconds: Option<u32>,
}

/// Everything the interface shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppState {
    /// The connection.
    pub connection: Connection,
    /// What can be used.
    pub capabilities: Capabilities,
    /// The user.
    pub me: Profile,
    /// The contact list, by address.
    pub contacts: BTreeMap<String, Contact>,
    /// The search results.
    pub search_results: Vec<Contact>,
    /// When people became unavailable, by address in lower case (I-16; bounded).
    pub last_active: BTreeMap<String, u64>,
    /// Display names learnt from the presence of people outside the contact list (callers,
    /// meeting participants), by address in lower case (bounded; I-19).
    pub known_names: BTreeMap<String, String>,
    /// The conversations.
    pub conversations: Vec<Conversation>,
    /// The calls.
    pub calls: Vec<Call>,
    /// Files sent and received (newest last).
    pub files: VecDeque<FileTransfer>,
    /// The running calls' latest figures by call ID (MCE-03).
    pub call_quality: BTreeMap<u32, CallQuality>,
    /// The local models of this release (setup assistant).
    pub models: Vec<ModelInfo>,
    /// Cisco's OpenH264 in the AppImage (`None` elsewhere: packages bring their own encoder).
    pub openh264: Option<OpenH264Status>,
    /// The calls' transcripts.
    pub transcripts: BTreeMap<u32, TranscriptStatus>,
    /// The latest captions per call (a few lines), or why there are none (MCE-04).
    pub captions: BTreeMap<u32, Result<VecDeque<String>, String>>,
    /// The call history, newest last.
    pub call_history: VecDeque<CallRecord>,
    /// The meetings.
    pub meetings: Vec<Meeting>,
    /// The own static meeting ("my meeting room", [MS-CONFPRO] static conferences): one per
    /// user, the same link every time; `None` while none is known.
    pub static_meeting: Option<Meeting>,
    /// Whether Exchange names the own working hours (`None`: calendar not read yet). Without
    /// them the server cannot apply "only during working hours" ([MS-SIPRE] §3.9.5.2.2 step 7).
    pub working_hours_known: Option<bool>,
    /// Pending meeting invitations.
    pub invitations: Vec<Invitation>,
    /// Notices, newest last.
    pub notices: VecDeque<Notice>,
    /// A trust question waiting for the user's answer.
    pub trust_question: Option<TrustQuestion>,
    /// Contact photos by address.
    pub photos: BTreeMap<String, Photo>,
    /// The distribution groups of the contact list.
    pub distribution: Vec<DistGroup>,
    /// The locations contacts set, by lower-case address.
    pub locations: BTreeMap<String, String>,
    /// Contacts reached on a mobile device, and contacts able to take video (lower-case
    /// addresses); shown after the status as in the Windows client (I-26).
    pub mobile: std::collections::BTreeSet<String>,
    /// Contacts that can take video.
    pub video_capable: std::collections::BTreeSet<String>,
    /// The order of the groups on the server (`GroupOrder`).
    pub group_order: Vec<String>,
    /// Contacts (lowercase address) whose note is an out-of-office note.
    pub oof_notes: std::collections::BTreeSet<String>,
    /// The plain groups of the contact list (names; the default group is not among them).
    pub groups: Vec<String>,
    /// People who added the user and were not acknowledged yet.
    pub subscribers: Vec<Subscriber>,
    /// The people whose calls the user manages (the user is their delegate), with their
    /// presence; shown as a group of its own like in the Windows client (I-26).
    pub delegators: Vec<Contact>,
    /// The call forwarding as the server keeps it (`None`: not known yet).
    pub forwarding: Option<CallForwarding>,
    /// The user's delegates as the server keeps them (PR-21).
    pub delegates: Vec<String>,
    /// The set privacy relationships by address (`user@domain`, lower case; bounded).
    pub relations: BTreeMap<String, Relation>,
    /// The user's appointments from Exchange (`None`: not loaded or switched off by the server).
    pub appointments: Option<Vec<Appointment>>,
    /// The user's automatic reply while it is on.
    pub out_of_office: Option<String>,
    /// Exchange was not reached for the appointments (cleared when they arrive).
    pub calendar_unavailable: bool,
    next_key: u64,
    /// Calls can be rated (quality service of the server).
    pub quality_rating: bool,
    /// The ended call offered for rating: call ID and peer.
    pub rate_call: Option<(u32, String)>,
    /// The Conversation History folder, once asked for.
    /// The microphone's level while it is tested (0–100).
    pub mic_level: Option<u8>,
    /// From the history.
    pub history: Option<Result<Vec<HistoryEntry>, String>>,
    /// The history entry being read: its ID and, once there, its text.
    pub history_open: Option<(String, Option<Result<String, String>>)>,
    /// The latest received picture per call.
    pub video: BTreeMap<u32, VideoFrame>,
    /// Per meeting call: whose video each further slot shows (forwarding unit).
    pub video_slots: BTreeMap<u32, Vec<(u8, String)>>,
    /// Control of a screen shared with us over RDP, per call ([MS-RDPEMC]).
    pub remote_control: BTreeMap<u32, RemoteControl>,
    /// Control of our own screen shared over RDP, per call.
    pub share_control: BTreeMap<u32, ShareControl>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            connection: Connection::SignedOut,
            capabilities: Capabilities::offline(),
            me: Profile::default(),
            contacts: BTreeMap::new(),
            search_results: Vec::new(),
            last_active: BTreeMap::new(),
            known_names: BTreeMap::new(),
            conversations: Vec::new(),
            files: VecDeque::new(),
            calls: Vec::new(),
            call_quality: BTreeMap::new(),
            captions: BTreeMap::new(),
            models: Vec::new(),
            openh264: None,
            transcripts: BTreeMap::new(),
            call_history: VecDeque::new(),
            meetings: Vec::new(),
            static_meeting: None,
            working_hours_known: None,
            invitations: Vec::new(),
            notices: VecDeque::new(),
            trust_question: None,
            photos: BTreeMap::new(),
            distribution: Vec::new(),
            locations: BTreeMap::new(),
            mobile: Default::default(),
            video_capable: Default::default(),
            group_order: Vec::new(),
            oof_notes: Default::default(),
            groups: Vec::new(),
            subscribers: Vec::new(),
            delegators: Vec::new(),
            forwarding: None,
            delegates: Vec::new(),
            relations: BTreeMap::new(),
            quality_rating: false,
            mic_level: None,
            history: None,
            video: BTreeMap::new(),
            video_slots: BTreeMap::new(),
            remote_control: BTreeMap::new(),
            share_control: BTreeMap::new(),
            history_open: None,
            rate_call: None,
            appointments: None,
            out_of_office: None,
            calendar_unavailable: false,
            next_key: 1,
        }
    }
}

impl AppState {
    /// A new local conversation key.
    pub fn new_key(&mut self) -> ConvKey {
        let k = ConvKey(self.next_key);
        self.next_key = self.next_key.wrapping_add(1).max(1);
        k
    }

    /// Messages of this session's conversations that contain `needle` (MCE-06, local search):
    /// newest first, at most `max`, each with a short excerpt around the match. Only what is
    /// already here is searched – nothing is fetched for it. `needle` is compared without case.
    pub fn search_messages(&self, needle: &str, max: usize) -> Vec<MessageHit> {
        let needle = needle.trim().to_lowercase();
        if needle.chars().count() < 2 {
            return Vec::new();
        }
        let mut hits: Vec<MessageHit> = Vec::new();
        for c in &self.conversations {
            for m in c
                .messages
                .iter()
                .filter(|m| m.sender.as_deref() != Some(SYSTEM_SENDER) && !m.text.is_empty())
            {
                if let Some(excerpt) = excerpt(&m.text, &needle) {
                    hits.push(MessageHit {
                        conversation: c.key,
                        title: c.title.clone(),
                        sender: m.sender.clone(),
                        at: m.at,
                        excerpt,
                    });
                }
            }
        }
        hits.sort_by_key(|h| std::cmp::Reverse(h.at));
        hits.truncate(max);
        hits
    }

    /// The conversation of a key.
    pub fn conversation(&self, key: ConvKey) -> Option<&Conversation> {
        self.conversations.iter().find(|c| c.key == key)
    }

    /// The conversation of a key, to change.
    pub fn conversation_mut(&mut self, key: ConvKey) -> Option<&mut Conversation> {
        self.conversations.iter_mut().find(|c| c.key == key)
    }

    fn by_session(&mut self, session: u32) -> Option<&mut Conversation> {
        self.conversations
            .iter_mut()
            .find(|c| c.session == Some(session) || c.former.contains(&session))
    }

    /// The conversation of a session (also a former one).
    pub fn key_of_session(&self, session: u32) -> Option<ConvKey> {
        self.conversations
            .iter()
            .find(|c| c.session == Some(session) || c.former.contains(&session))
            .map(|c| c.key)
    }

    /// The name of an address: from the contacts, else the address without `sip:`.
    pub fn name_of(&self, uri: &str) -> String {
        if uri == self.me.uri && !self.me.name.is_empty() {
            return self.me.name.clone();
        }
        let bare = uri.strip_prefix("sip:").unwrap_or(uri);
        // The people whose calls the user manages are named by their subscription (PR-53).
        let delegator = || {
            self.delegators
                .iter()
                .find(|d| d.uri.eq_ignore_ascii_case(uri))
                .map(|d| d.display_name().to_string())
                .filter(|n| n != bare)
        };
        match self.contacts.get(uri).map(Contact::display_name) {
            Some(n) if n != bare && n != uri => n.to_string(),
            _ if delegator().is_some() => delegator().unwrap_or_default(),
            _ => self
                .known_names
                .get(&uri.to_ascii_lowercase())
                .cloned()
                .unwrap_or_else(|| bare.to_string()),
        }
    }

    /// A person's name as known from the contacts, search results or distribution groups;
    /// empty if only the address is known (a new contact then takes the server's name).
    pub fn known_name(&self, uri: &str) -> String {
        let bare = uri.strip_prefix("sip:").unwrap_or(uri);
        self.contacts
            .get(uri)
            .into_iter()
            .chain(self.search_results.iter().filter(|c| c.uri == uri))
            .chain(
                self.distribution
                    .iter()
                    .flat_map(|g| g.members.iter().flatten())
                    .filter(|c| c.uri == uri),
            )
            .map(|c| c.name.trim().to_string())
            .find(|n| !n.is_empty() && n != bare)
            .unwrap_or_default()
    }

    /// The open conversation with one peer, if any.
    /// The location a contact set, if any.
    pub fn location_of(&self, uri: &str) -> Option<&str> {
        self.locations
            .get(&uri.to_ascii_lowercase())
            .map(String::as_str)
    }

    /// The open conversation with `peer`.
    pub fn conversation_with(&self, peer: &str) -> Option<ConvKey> {
        self.conversations
            .iter()
            .find(|c| {
                c.peer.as_deref() == Some(peer)
                    && matches!(c.state, ConvState::Open | ConvState::Opening)
            })
            .map(|c| c.key)
    }

    /// The call that has not ended.
    pub fn active_call(&self) -> Option<&Call> {
        self.calls
            .iter()
            .find(|c| !matches!(c.state, CallState::Ended { .. }))
    }

    /// Whether a conversation may leave the list: it has ended, no call runs in it and it is
    /// no chat room – so no live session or call loses its window.
    pub fn deletable(&self, key: ConvKey) -> bool {
        let Some(c) = self.conversation(key) else {
            return false;
        };
        matches!(c.state, ConvState::Ended | ConvState::Failed(_))
            && c.room.is_none()
            && !self.calls.iter().any(|call| {
                !matches!(call.state, CallState::Ended { .. })
                    && self.conversation_of_call(call) == Some(key)
            })
    }

    /// Takes a conversation off the list (only from this client; see `deletable`).
    pub fn delete_conversation(&mut self, key: ConvKey) -> bool {
        if !self.deletable(key) {
            return false;
        }
        self.conversations.retain(|c| c.key != key);
        true
    }

    /// Unread messages of all conversations.
    pub fn unread_total(&self) -> usize {
        self.conversations.iter().map(|c| c.unread).sum()
    }

    /// Adds a conversation (dropping the oldest ended one when full) and returns its key.
    fn new_conversation(
        &mut self,
        key: Option<ConvKey>,
        peer: Option<String>,
        title: String,
        session: Option<u32>,
    ) -> ConvKey {
        if self.conversations.len() >= MAX_CONVERSATIONS {
            let drop = self
                .conversations
                .iter()
                .enumerate()
                .filter(|(_, c)| matches!(c.state, ConvState::Ended | ConvState::Failed(_)))
                .min_by_key(|(_, c)| c.last_activity)
                .or_else(|| {
                    self.conversations
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, c)| c.last_activity)
                })
                .map(|(i, _)| i);
            if let Some(i) = drop {
                self.conversations.remove(i);
            }
        }
        let key = key.unwrap_or_else(|| self.new_key());
        self.conversations.push(Conversation {
            key,
            urgent: false,
            session,
            former: Vec::new(),
            title,
            peer,
            participants: Vec::new(),
            sharer: None,
            meeting: None,
            share_window_only: false,
            focus: None,
            messages: VecDeque::new(),
            unread: 0,
            typing: false,
            state: if session.is_some() {
                ConvState::Open
            } else {
                ConvState::Opening
            },
            last_activity: 0,
            demo: false,
            room: None,
            content: None,
            offline: false,
            e2ee: None,
        });
        key
    }

    /// The conversation of a room.
    pub fn room_key(&self, uri: &str) -> Option<ConvKey> {
        self.conversations
            .iter()
            .find(|c| c.room.as_ref().is_some_and(|r| r.uri == uri))
            .map(|c| c.key)
    }

    fn room_mut(&mut self, uri: &str) -> Option<&mut Conversation> {
        self.conversations
            .iter_mut()
            .find(|c| c.room.as_ref().is_some_and(|r| r.uri == uri))
    }

    fn notice(&mut self, kind: NoticeKind, text: &str, at: u64) {
        self.notices.push_back(Notice {
            kind,
            text: clean(text, 512, false),
            at,
        });
        while self.notices.len() > MAX_NOTICES {
            self.notices.pop_front();
        }
    }

    /// The conversation a call belongs to: its meeting, or the conversation with its peer.
    pub fn conversation_of_call(&self, call: &Call) -> Option<ConvKey> {
        call.conference.or_else(|| {
            (!call.peer.is_empty())
                .then(|| self.conversation_with(&call.peer))
                .flatten()
        })
    }

    /// A line of the client's own in the conversation of a call.
    fn system_line(&mut self, call: &Call, text: String, at: u64) {
        let Some(key) = self.conversation_of_call(call) else {
            return;
        };
        if let Some(c) = self.conversation_mut(key) {
            c.messages.push_back(Message {
                sender: Some(SYSTEM_SENDER.into()),
                text,
                runs: Vec::new(),
                at,
                delivery: Delivery::Unknown,
                important: false,
            });
            while c.messages.len() > MAX_MESSAGES {
                c.messages.pop_front();
            }
        }
    }

    fn end_call(&mut self, id: u32, status: u16, at: u64) {
        self.call_quality.remove(&id);
        self.captions.remove(&id);
        self.video.remove(&id);
        self.video.remove(&(id | SELF_VIEW));
        for k in 1..=3 {
            self.video.remove(&(id | slot_view(k)));
        }
        self.video_slots.remove(&id);
        self.remote_control.remove(&id);
        self.share_control.remove(&id);
        if let Some(call) = self
            .calls
            .iter()
            .find(|c| c.id == id && c.conference.is_none())
            .cloned()
        {
            if let CallState::Connected { since } = call.state {
                self.system_line(&call, format!("ended {}", at.saturating_sub(since)), at);
            }
        }
        let Some(c) = self.calls.iter_mut().find(|c| c.id == id) else {
            return;
        };
        let (direction, seconds) = match c.state {
            CallState::Connected { since } => (
                if c.incoming {
                    CallDirection::Incoming
                } else {
                    CallDirection::Outgoing
                },
                at.saturating_sub(since),
            ),
            _ if c.incoming => (CallDirection::Missed, 0),
            _ => (CallDirection::Outgoing, 0),
        };
        c.state = CallState::Ended { status };
        let record = CallRecord {
            peer: c.peer.clone(),
            direction,
            at: c.started,
            seconds,
            status,
        };
        self.calls.retain(|c| c.id != id);
        self.call_history.push_front(record);
        self.call_history.truncate(MAX_CALL_HISTORY);
    }

    /// Applies one event. Unknown session IDs are ignored (a late event after the end).
    pub fn apply(&mut self, e: AppEvent) {
        match e {
            AppEvent::Connection(c) => {
                if !c.is_online() && c != Connection::Demo {
                    // Without a connection nothing is open any more.
                    for conv in &mut self.conversations {
                        if matches!(conv.state, ConvState::Open | ConvState::Opening) {
                            conv.state = ConvState::Ended;
                        }
                        conv.former.clear();
                        conv.typing = false;
                    }
                    let ids: Vec<u32> = self.calls.iter().map(|c| c.id).collect();
                    for id in ids {
                        self.end_call(id, 0, 0);
                    }
                    for contact in self.contacts.values_mut() {
                        contact.presence = Presence::Unknown;
                    }
                }
                self.connection = c;
            }
            AppEvent::Capabilities(c) => self.capabilities = c,
            AppEvent::SignedIn(p) => {
                self.me = Profile {
                    uri: label(&p.uri),
                    name: label(&p.name),
                    presence: p.presence,
                    organisation: label(&p.organisation),
                    note: clean(&p.note, 1024, false),
                }
            }
            AppEvent::OwnPresence(p) => self.me.presence = p,
            AppEvent::OwnName(n) => {
                let n = label(&n);
                if !n.trim().is_empty() {
                    self.me.name = n;
                }
            }
            AppEvent::Contacts(list) => {
                let mut presence: BTreeMap<String, (Presence, String)> = BTreeMap::new();
                for (uri, c) in &self.contacts {
                    presence.insert(uri.clone(), (c.presence, c.note.clone()));
                }
                self.contacts.retain(|_, c| c.source != Source::ContactList);
                for c in list.into_iter().take(MAX_CONTACTS) {
                    let mut c = c.cleaned();
                    // A list entry named only by its address (Exchange's contact list stores
                    // "sip:…" as the name) keeps the name the presence brought (I-19).
                    let bare = c.uri.strip_prefix("sip:").unwrap_or(&c.uri).to_string();
                    if c.name.trim().is_empty() || c.name == bare || c.name == c.uri {
                        if let Some(n) = self.known_names.get(&c.uri.to_ascii_lowercase()) {
                            c.name.clone_from(n);
                        }
                    }
                    if c.presence == Presence::Unknown {
                        if let Some((p, n)) = presence.get(&c.uri) {
                            c.presence = *p;
                            c.note.clone_from(n);
                        }
                    }
                    self.contacts.insert(c.uri.clone(), c);
                }
            }
            AppEvent::Presence {
                uri,
                presence,
                note,
                name,
            } => {
                // Members of an opened distribution group show their presence too. SIP URIs
                // compare without regard to case (the directory may spell them otherwise than
                // the presence document).
                for g in &mut self.distribution {
                    for m in g.members.iter_mut().flatten() {
                        if m.uri.eq_ignore_ascii_case(&uri) {
                            if let Some(p) = presence {
                                m.presence = p;
                            }
                            m.note = clean(&note, 1024, false);
                        }
                    }
                }
                for s in &mut self.subscribers {
                    if s.uri.eq_ignore_ascii_case(&uri) {
                        s.presence = presence.unwrap_or(Presence::Offline);
                    }
                }
                for d in &mut self.delegators {
                    if d.uri.eq_ignore_ascii_case(&uri) {
                        if let Some(p) = presence {
                            d.presence = p;
                        } else if d.presence == Presence::Unknown {
                            d.presence = Presence::Offline;
                        }
                        d.note = clean(&note, 1024, false);
                    }
                }
                let key = if self.contacts.contains_key(&uri) {
                    Some(uri.clone())
                } else {
                    self.contacts
                        .keys()
                        .find(|k| k.eq_ignore_ascii_case(&uri))
                        .cloned()
                };
                let bare = uri.strip_prefix("sip:").unwrap_or(&uri).to_string();
                // A name in the contact card titles conversations still named by the address
                // – with or without "sip:" – also for people outside the contact list (I-19).
                if let Some(n) = name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
                    let n = label(n);
                    if n != bare && n != uri {
                        if self.known_names.len() < MAX_CONTACTS
                            || self.known_names.contains_key(&uri.to_ascii_lowercase())
                        {
                            self.known_names.insert(uri.to_ascii_lowercase(), n.clone());
                        }
                        for conv in &mut self.conversations {
                            if conv
                                .peer
                                .as_deref()
                                .is_some_and(|p| p.eq_ignore_ascii_case(&uri))
                                && (conv.title == bare || conv.title == uri)
                            {
                                conv.title.clone_from(&n);
                            }
                        }
                    }
                }
                if let Some(c) = key.and_then(|k| self.contacts.get_mut(&k)) {
                    if let Some(p) = presence {
                        c.presence = p;
                    } else if c.presence == Presence::Unknown {
                        // A presence document without a state: the person publishes none (never
                        // signed in, or not now) – the Windows client shows "Offline" (I-26).
                        c.presence = Presence::Offline;
                    }
                    c.note = clean(&note, 1024, false);
                    if let Some(n) = name.filter(|n| !n.trim().is_empty()) {
                        // A contact listed under its address takes the name too.
                        if c.name.trim().is_empty() || c.name == bare || c.name == uri {
                            c.name = label(&n);
                            // Conversations titled with the bare address take the name.
                            let bare = uri.strip_prefix("sip:").unwrap_or(&uri).to_string();
                            for conv in &mut self.conversations {
                                if conv.peer.as_deref() == Some(uri.as_str()) && conv.title == bare
                                {
                                    conv.title = label(&n);
                                }
                            }
                        }
                    }
                }
                if uri.eq_ignore_ascii_case(&self.me.uri) {
                    if let Some(p) = presence {
                        self.me.presence = p;
                    }
                    self.me.note = clean(&note, 1024, false);
                }
            }
            AppEvent::LastActive { uri, at } => {
                let key = uri.to_ascii_lowercase();
                match at {
                    Some(t)
                        if self.last_active.len() < MAX_CONTACTS
                            || self.last_active.contains_key(&key) =>
                    {
                        self.last_active.insert(key, t);
                    }
                    Some(_) => {}
                    None => {
                        self.last_active.remove(&key);
                    }
                }
            }
            AppEvent::Location { uri, location } => {
                let key = uri.to_ascii_lowercase();
                let location = clean(&location, 256, false);
                if location.is_empty() {
                    self.locations.remove(&key);
                } else if self.locations.len() < 10_000 || self.locations.contains_key(&key) {
                    self.locations.insert(key, location);
                }
            }
            AppEvent::DeviceInfo { uri, mobile, video } => {
                let key = uri.to_ascii_lowercase();
                for (set, v) in [(&mut self.mobile, mobile), (&mut self.video_capable, video)] {
                    match v {
                        Some(true) if set.len() < MAX_CONTACTS || set.contains(&key) => {
                            set.insert(key.clone());
                        }
                        Some(_) => {
                            set.remove(&key);
                        }
                        None => {}
                    }
                }
            }
            AppEvent::SearchResults(r) => {
                self.search_results = r.into_iter().take(200).map(Contact::cleaned).collect();
            }
            AppEvent::ConversationOpening { key, peer } => {
                if self.conversation(key).is_some() {
                    return;
                }
                let title = self.name_of(&peer);
                self.new_conversation(Some(key), Some(label(&peer)), title, None);
            }
            AppEvent::ConversationStarted {
                session,
                peer,
                incoming,
            } => {
                let peer = label(&peer);
                if self.by_session(session).is_some() {
                    return;
                }
                // Our own opening conversation with this peer gets the session ID.
                if !incoming {
                    if let Some(c) = self.conversations.iter_mut().find(|c| {
                        c.session.is_none()
                            && c.state == ConvState::Opening
                            && c.peer.as_deref() == Some(peer.as_str())
                    }) {
                        c.session = Some(session);
                        c.state = ConvState::Open;
                        return;
                    }
                }
                // As in the Windows client: someone writing to us lands in the window we already
                // have with them (not yet started, or ended) instead of a second one. One that is
                // still open takes the new session too (the other side's old session vanished
                // without ending, e.g. its client crashed); the old one stays known until it ends.
                if incoming {
                    let mine = |c: &Conversation| {
                        c.peer.as_deref() == Some(peer.as_str()) && c.room.is_none()
                    };
                    let at = self
                        .conversations
                        .iter()
                        .position(|c| mine(c) && c.state != ConvState::Open)
                        .or_else(|| self.conversations.iter().position(&mine));
                    if let Some(c) = at.and_then(|i| self.conversations.get_mut(i)) {
                        if c.state == ConvState::Open {
                            if let Some(old) = c.session {
                                if c.former.len() >= MAX_FORMER_SESSIONS {
                                    c.former.remove(0);
                                }
                                c.former.push(old);
                            }
                        }
                        c.session = Some(session);
                        c.state = ConvState::Open;
                        c.offline = false;
                        return;
                    }
                }
                let title = self.name_of(&peer);
                self.new_conversation(None, Some(peer), title, Some(session));
            }
            AppEvent::FileOffered {
                id,
                peer,
                name,
                size,
                incoming,
                at,
            } => {
                let peer = label(&peer);
                if self.files.len() >= MAX_FILES {
                    let old = self
                        .files
                        .iter()
                        .position(FileTransfer::finished)
                        .unwrap_or(0);
                    self.files.remove(old);
                }
                // As in the Windows client the offer shows in the conversation with the sender:
                // one is opened for it when there is none.
                let known = self
                    .conversations
                    .iter()
                    .any(|c| c.peer.as_deref() == Some(peer.as_str()) && c.room.is_none());
                if !known {
                    let title = self.name_of(&peer);
                    let key = self.new_conversation(None, Some(peer.clone()), title, None);
                    if let Some(c) = self.conversation_mut(key) {
                        c.state = ConvState::Ended;
                    }
                }
                if incoming {
                    if let Some(c) = self
                        .conversations
                        .iter_mut()
                        .find(|c| c.peer.as_deref() == Some(peer.as_str()) && c.room.is_none())
                    {
                        c.unread += 1;
                        c.last_activity = at;
                    }
                }
                self.files.push_back(FileTransfer {
                    id,
                    peer,
                    name,
                    size,
                    done: 0,
                    incoming,
                    state: if incoming {
                        FileState::Offered
                    } else {
                        FileState::Waiting
                    },
                    at,
                });
            }
            AppEvent::FileProgress { id, done } => {
                if let Some(f) = self.files.iter_mut().find(|f| f.id == id) {
                    f.done = done.min(f.size);
                    if !f.finished() && done > 0 {
                        f.state = FileState::Running;
                    }
                }
            }
            AppEvent::FileState { id, state } => {
                if let Some(f) = self.files.iter_mut().find(|f| f.id == id) {
                    // A finished transfer keeps its result.
                    if !f.finished() {
                        f.state = state;
                    }
                }
            }
            AppEvent::GroupStarted { session, title } => {
                if let Some(c) = self.by_session(session) {
                    c.peer = None;
                    if !title.is_empty() {
                        c.title = label(&title);
                    }
                    return;
                }
                self.new_conversation(None, None, label(&title), Some(session));
            }
            AppEvent::ConversationFailed { session, status } => {
                if let Some(c) = self.by_session(session) {
                    c.state = ConvState::Failed(status);
                    c.typing = false;
                    for m in c.messages.iter_mut() {
                        if m.delivery == Delivery::Sending {
                            m.delivery = Delivery::Failed(status);
                        }
                    }
                }
            }
            AppEvent::OfflineQueued { key } => {
                if let Some(c) = self.conversation_mut(key) {
                    c.offline = true;
                    c.state = ConvState::Ended;
                    c.session = None;
                    c.typing = false;
                    for m in c.messages.iter_mut() {
                        if m.delivery == Delivery::Sending {
                            m.delivery = Delivery::Queued;
                        }
                    }
                }
            }
            AppEvent::OfflineSent { peer, ok } => {
                for c in self.conversations.iter_mut().filter(|c| {
                    c.peer
                        .as_deref()
                        .is_some_and(|p| p.eq_ignore_ascii_case(&peer))
                }) {
                    for m in c.messages.iter_mut() {
                        if m.delivery == Delivery::Queued {
                            m.delivery = if ok {
                                Delivery::Emailed
                            } else {
                                Delivery::EmailFailed
                            };
                        }
                    }
                }
            }
            AppEvent::OpeningFailed { key, status } => {
                if let Some(c) = self.conversation_mut(key) {
                    c.state = ConvState::Failed(status);
                    for m in c.messages.iter_mut() {
                        if m.delivery == Delivery::Sending {
                            m.delivery = Delivery::Failed(status);
                        }
                    }
                }
            }
            AppEvent::Participants {
                session,
                participants,
            } => {
                if let Some(c) = self.by_session(session) {
                    c.participants = participants
                        .into_iter()
                        .take(1000)
                        .map(|p| Participant {
                            uri: label(&p.uri),
                            name: label(&p.name),
                            presenter: p.presenter,
                            waiting: p.waiting,
                            muted: p.muted,
                            in_chat: p.in_chat,
                            video: p.video,
                            sharing: p.sharing,
                            recording: p.recording,
                            volume: p.volume.map(|v| v.min(200)),
                        })
                        .collect();
                }
            }
            AppEvent::Text {
                session,
                sender,
                text,
                runs,
                at,
                urgent,
            } => {
                if let Some(c) = self.by_session(session) {
                    c.typing = false;
                    c.unread = c.unread.saturating_add(1);
                    c.push(Message {
                        sender: Some(label(
                            sender
                                .as_deref()
                                .unwrap_or_else(|| c.peer.as_deref().unwrap_or_default()),
                        )),
                        text: clean(&text, MAX_TEXT, true),
                        runs: runs
                            .into_iter()
                            .take(MAX_RUNS)
                            .map(|r| TextRun {
                                text: clean(&r.text, MAX_TEXT, true),
                                ..r
                            })
                            .collect(),
                        at,
                        delivery: Delivery::Unknown,
                        important: urgent,
                    });
                }
            }
            AppEvent::OwnText { key, text, at } => {
                if let Some(c) = self.conversation_mut(key) {
                    let important = c.urgent;
                    c.push(Message {
                        sender: None,
                        text: clean(&text, MAX_TEXT, true),
                        runs: Vec::new(),
                        at,
                        delivery: Delivery::Sending,
                        important,
                    });
                }
            }
            AppEvent::Delivered { session } => {
                // The session answers the MESSAGEs in order: the oldest one still sending.
                if let Some(m) = self.by_session(session).and_then(|c| {
                    c.messages
                        .iter_mut()
                        .find(|m| m.sender.is_none() && m.delivery == Delivery::Sending)
                }) {
                    m.delivery = Delivery::Delivered;
                }
            }
            AppEvent::NotDelivered { session, status } => {
                if let Some(m) = self.by_session(session).and_then(|c| {
                    c.messages
                        .iter_mut()
                        .find(|m| m.sender.is_none() && m.delivery == Delivery::Sending)
                }) {
                    m.delivery = Delivery::Failed(status);
                }
            }
            AppEvent::NotDeliveredTo {
                session,
                recipient,
                status,
            } => {
                // IMDN refers to the last own message (CI-05).
                if let Some(m) = self
                    .by_session(session)
                    .and_then(|c| c.messages.iter_mut().rev().find(|m| m.sender.is_none()))
                {
                    let entry = (label(&recipient), status);
                    match &mut m.delivery {
                        Delivery::PartlyFailed(list) => {
                            if list.len() < 100 {
                                list.push(entry)
                            }
                        }
                        d => *d = Delivery::PartlyFailed(vec![entry]),
                    }
                }
            }
            AppEvent::Typing { session, typing } => {
                if let Some(c) = self.by_session(session) {
                    c.typing = typing;
                }
            }
            AppEvent::ConversationEnded { session } => {
                if let Some(c) = self.by_session(session) {
                    // An earlier session ending leaves the current one open.
                    if c.former.contains(&session) {
                        c.former.retain(|s| *s != session);
                    } else {
                        c.state = ConvState::Ended;
                        c.typing = false;
                    }
                }
            }
            // Handled by the interface (it opens the window).
            AppEvent::OpenSession { .. } => {}
            AppEvent::CallStarted {
                id,
                peer,
                incoming,
                at,
            } => {
                if self.calls.iter().any(|c| c.id == id) {
                    return;
                }
                self.calls.push(Call {
                    id,
                    peer: label(&peer),
                    incoming,
                    state: if incoming {
                        CallState::Incoming
                    } else {
                        CallState::Dialing
                    },
                    kind: CallKind::Audio,
                    offers_video: false,
                    video: VideoState::None,
                    muted: false,
                    held: false,
                    started: at,
                    conference: None,
                    demo: false,
                    meant_for: None,
                    acting_for: None,
                });
            }
            AppEvent::CallKind { id, kind } => {
                if let Some(c) = self.calls.iter_mut().find(|c| c.id == id) {
                    c.kind = kind;
                }
            }
            AppEvent::CallOffersVideo { id } => {
                if let Some(c) = self.calls.iter_mut().find(|c| c.id == id) {
                    c.offers_video = c.incoming;
                }
            }
            AppEvent::CallVideo { id, state } => {
                if let Some(c) = self.calls.iter_mut().find(|c| c.id == id) {
                    c.video = match state {
                        VideoState::Failed(why) => VideoState::Failed(label(&why)),
                        s => s,
                    };
                }
            }
            AppEvent::CallRinging { id } => {
                if let Some(c) = self.calls.iter_mut().find(|c| c.id == id) {
                    if c.state == CallState::Dialing {
                        c.state = CallState::Ringing;
                    }
                }
            }
            AppEvent::CallConnected { id, at } => {
                let mut newly = None;
                if let Some(c) = self.calls.iter_mut().find(|c| c.id == id) {
                    if !matches!(c.state, CallState::Connected { .. }) {
                        c.state = CallState::Connected { since: at };
                        newly = Some(c.clone());
                    }
                }
                if let Some(call) = newly.filter(|c| c.conference.is_none()) {
                    self.system_line(&call, "connected".into(), at);
                }
            }
            AppEvent::CallHeld { id, held } => {
                if let Some(c) = self.calls.iter_mut().find(|c| c.id == id) {
                    c.held = held;
                }
            }
            AppEvent::Models(list) => {
                self.models = list.into_iter().take(16).collect();
            }
            AppEvent::OpenH264(status) => {
                self.openh264 = Some(match status {
                    OpenH264Status::Failed(e) => OpenH264Status::Failed(clean(&e, 300, false)),
                    OpenH264Status::Downloading { done, total } => OpenH264Status::Downloading {
                        done: done.min(total),
                        total,
                    },
                    s => s,
                });
            }
            AppEvent::ModelsDone | AppEvent::OwnCaption { .. } => {}
            AppEvent::Transcript { id, status } => {
                let clip = |v: Vec<String>| -> Vec<String> {
                    v.into_iter()
                        .take(50)
                        .map(|s| clean(&s, 120, false))
                        .collect()
                };
                let status = match status {
                    TranscriptStatus::Asking(v) => TranscriptStatus::Asking(clip(v)),
                    TranscriptStatus::Paused(v) => TranscriptStatus::Paused(clip(v)),
                    TranscriptStatus::Declined(s) => {
                        TranscriptStatus::Declined(clean(&s, 120, false))
                    }
                    TranscriptStatus::Stopped(s) => {
                        TranscriptStatus::Stopped(clean(&s, 120, false))
                    }
                    TranscriptStatus::Saved(s) => TranscriptStatus::Saved(clean(&s, 500, false)),
                    TranscriptStatus::Failed(s) => TranscriptStatus::Failed(clean(&s, 300, false)),
                    TranscriptStatus::Recording => TranscriptStatus::Recording,
                };
                self.transcripts.insert(id, status);
            }
            AppEvent::ModelStatus { name, status } => {
                if let Some(m) = self.models.iter_mut().find(|m| m.name == name) {
                    m.status = match status {
                        ModelStatus::Failed(e) => ModelStatus::Failed(clean(&e, 300, false)),
                        ModelStatus::Downloading { file, done, total } => {
                            ModelStatus::Downloading {
                                file: clean(&file, 120, false),
                                done: done.min(total),
                                total,
                            }
                        }
                        s => s,
                    };
                }
            }
            AppEvent::Caption { id, text } => {
                if self.calls.iter().any(|c| c.id == id) {
                    let line = clean(&text, MAX_CAPTION, false);
                    let lines = self
                        .captions
                        .entry(id)
                        .or_insert_with(|| Ok(VecDeque::new()));
                    if lines.is_err() {
                        *lines = Ok(VecDeque::new());
                    }
                    if let Ok(l) = lines {
                        l.push_back(line);
                        while l.len() > CAPTION_LINES {
                            l.pop_front();
                        }
                    }
                }
            }
            AppEvent::CaptionsUnavailable { id, reason } => {
                if self.calls.iter().any(|c| c.id == id) {
                    self.captions.insert(id, Err(clean(&reason, 300, false)));
                }
            }
            AppEvent::CallQuality { id, quality } => {
                if self.calls.iter().any(|c| c.id == id) {
                    let codec = label(&quality.codec);
                    self.call_quality.insert(
                        id,
                        CallQuality {
                            codec,
                            cipher: quality.cipher.as_deref().map(label),
                            key_exchange: quality.key_exchange.as_deref().map(label),
                            hints: quality.hints.into_iter().take(8).collect(),
                            ..quality
                        },
                    );
                }
            }
            AppEvent::CallMuted { id, muted } => {
                if let Some(c) = self.calls.iter_mut().find(|c| c.id == id) {
                    c.muted = muted;
                }
            }
            AppEvent::CallEnded { id, status, at } => self.end_call(id, status, at),
            AppEvent::Meetings(m) => {
                self.meetings = m
                    .into_iter()
                    .take(500)
                    .map(|m| Meeting {
                        subject: label(&m.subject),
                        focus: label(&m.focus),
                        conference_id: label(&m.conference_id),
                        join_url: m
                            .join_url
                            .filter(|u| u.starts_with("https://") && u.len() <= 2048)
                            .map(|u| label(&u)),
                        ..m
                    })
                    .collect();
            }
            AppEvent::StaticMeeting(m) => {
                self.static_meeting = m.map(|m| Meeting {
                    subject: label(&m.subject),
                    focus: label(&m.focus),
                    conference_id: label(&m.conference_id),
                    join_url: m
                        .join_url
                        .filter(|u| u.starts_with("https://") && u.len() <= 2048)
                        .map(|u| label(&u)),
                    ..m
                });
            }
            AppEvent::MeetingDetails(m) => {
                if let Some(e) = self
                    .meetings
                    .iter_mut()
                    .chain(self.static_meeting.as_mut())
                    .find(|e| e.conference_id == m.conference_id)
                {
                    if !m.subject.trim().is_empty() {
                        e.subject = label(&m.subject);
                    }
                    e.expires = m.expires.or(e.expires);
                    if let Some(u) = m
                        .join_url
                        .filter(|u| u.starts_with("https://") && u.len() <= 2048)
                    {
                        e.join_url = Some(label(&u));
                    }
                }
            }
            AppEvent::MeetingCancelled(id) => self.meetings.retain(|m| m.conference_id != id),
            AppEvent::QualityRating(on) => self.quality_rating = on,
            AppEvent::MicLevel(l) => self.mic_level = l.map(|l| l.min(100)),
            AppEvent::ConferenceFocus { session, focus } => {
                if let Some(c) = self.by_session(session) {
                    c.focus = Some(label(&focus));
                }
            }
            AppEvent::MeetingSettings { session, view } => {
                if let Some(c) = self.by_session(session) {
                    c.meeting = Some(view);
                }
            }
            AppEvent::SharingLimits {
                session,
                window_only,
            } => {
                if let Some(c) = self.by_session(session) {
                    c.share_window_only = window_only;
                }
            }
            AppEvent::RemoteControl { call, state } => match state {
                Some(st) if self.calls.iter().any(|c| c.id == call) => {
                    self.remote_control.insert(call, st);
                }
                _ => {
                    self.remote_control.remove(&call);
                }
            },
            AppEvent::ShareControl { call, state } => match state {
                Some(st) if self.calls.iter().any(|c| c.id == call) => {
                    self.share_control.insert(call, st);
                }
                _ => {
                    self.share_control.remove(&call);
                }
            },
            AppEvent::VideoFrame {
                call,
                width,
                height,
                rgba,
            } => {
                let fits = width > 0
                    && height > 0
                    && width <= 2048
                    && height <= 2048
                    && rgba.len() == width as usize * height as usize * 4;
                if fits && self.calls.iter().any(|c| c.id == call & !VIEW_MASK) {
                    let seq = self.video.get(&call).map_or(1, |f| f.seq.wrapping_add(1));
                    self.video.insert(
                        call,
                        VideoFrame {
                            width,
                            height,
                            rgba: std::sync::Arc::new(rgba),
                            seq,
                        },
                    );
                }
            }
            AppEvent::VideoSlots { call, slots } => {
                if self.calls.iter().any(|c| c.id == call) {
                    let slots: Vec<(u8, String)> = slots
                        .into_iter()
                        .filter(|(k, _)| (1..=3).contains(k))
                        .take(3)
                        .map(|(k, u)| (k, label(&u)))
                        .collect();
                    // A slot that shows someone else now: its old picture goes.
                    let old = self
                        .video_slots
                        .insert(call, slots.clone())
                        .unwrap_or_default();
                    for (k, u) in old {
                        if !slots.contains(&(k, u)) {
                            self.video.remove(&(call | slot_view(k)));
                        }
                    }
                }
            }
            AppEvent::History(r) => {
                self.history = Some(r.map(|l| {
                    l.into_iter()
                        .take(200)
                        .map(|e| HistoryEntry {
                            id: label(&e.id),
                            subject: label(&e.subject),
                            with: label(&e.with),
                            ..e
                        })
                        .collect()
                }));
            }
            AppEvent::HistoryText { id, text } => {
                if self.history_open.as_ref().is_some_and(|(o, _)| *o == id) {
                    self.history_open = Some((
                        id,
                        Some(text.map(|t| {
                            t.chars()
                                .filter(|c| *c == '\n' || !c.is_control())
                                .take(256 * 1024)
                                .collect()
                        })),
                    ));
                }
            }
            AppEvent::ConferenceSharing { session, sharer } => {
                if let Some(c) = self.by_session(session) {
                    c.sharer = sharer.map(|s| label(&s));
                }
            }
            AppEvent::MeetingE2ee { session, state } => {
                if let Some(c) = self.by_session(session) {
                    c.e2ee = Some(match state {
                        MeetingE2ee::Encrypted { members } => MeetingE2ee::Encrypted {
                            members: members
                                .into_iter()
                                .take(64)
                                .map(|m| E2eeMemberView {
                                    uri: label(&m.uri),
                                    safety_number: label(&m.safety_number),
                                    key_changed: m.key_changed,
                                })
                                .collect(),
                        },
                        other => other,
                    });
                }
            }
            AppEvent::ConferenceCall { id, session } => {
                let key = self.by_session(session).map(|c| c.key);
                if let Some(c) = self.calls.iter_mut().find(|c| c.id == id) {
                    c.conference = key;
                }
            }
            AppEvent::Invitation(i) => {
                // The same conference again (the inviting client may send it twice): once.
                let focus = label(&i.focus);
                if self.invitations.len() < 20 && !self.invitations.iter().any(|v| v.focus == focus)
                {
                    self.invitations.push(Invitation {
                        from: label(&i.from),
                        focus: label(&i.focus),
                        subject: label(&i.subject),
                    });
                }
            }
            AppEvent::Notice(kind, text, at) => self.notice(kind, &text, at),
            AppEvent::Room {
                uri,
                name,
                topic,
                participants,
                joined,
            } => {
                if room_uri_ok(&uri).is_none() {
                    return;
                }
                let uri = label(&uri);
                let title = if name.trim().is_empty() {
                    uri.clone()
                } else {
                    label(&name)
                };
                let key = match self.room_key(&uri) {
                    Some(k) => k,
                    None => {
                        let k = self.new_conversation(None, None, title.clone(), None);
                        if let Some(c) = self.conversation_mut(k) {
                            c.room = Some(RoomInfo {
                                uri: uri.clone(),
                                ..RoomInfo::default()
                            });
                        }
                        k
                    }
                };
                let names: Vec<Participant> = participants
                    .iter()
                    .take(1000)
                    .map(|p| Participant {
                        uri: label(p),
                        name: self.name_of(p),
                        presenter: false,
                        waiting: false,
                        muted: None,
                        in_chat: true,
                        video: false,
                        sharing: false,
                        recording: false,
                        volume: None,
                    })
                    .collect();
                if let Some(c) = self.conversation_mut(key) {
                    c.title = title;
                    if let Some(r) = c.room.as_mut() {
                        if !topic.is_empty() || joined {
                            r.topic = label(&topic);
                        }
                    }
                    if joined {
                        c.state = ConvState::Open;
                        c.participants = names;
                    }
                }
            }
            AppEvent::RoomPosts {
                room,
                posts,
                history,
            } => {
                let me = self.me.uri.clone();
                let names: Vec<String> = posts.iter().map(|p| self.name_of(&p.author)).collect();
                let Some(c) = self.room_mut(&room) else {
                    return;
                };
                for (p, known) in posts.into_iter().zip(names) {
                    let last = c.room.as_ref().map_or(0, |r| r.last_chat_id);
                    if p.chat_id != 0 && p.chat_id <= last {
                        continue;
                    }
                    if let Some(r) = c.room.as_mut() {
                        r.last_chat_id = r.last_chat_id.max(p.chat_id);
                    }
                    let own = p.ours || (!me.is_empty() && p.author == me);
                    // Our message coming back: the server took it.
                    if p.ours {
                        if let Some(m) = c
                            .messages
                            .iter_mut()
                            .find(|m| m.sender.is_none() && m.delivery == Delivery::Sending)
                        {
                            m.delivery = Delivery::Delivered;
                            continue;
                        }
                    }
                    let sender = if own {
                        None
                    } else if p.name.trim().is_empty() {
                        Some(label(&p.author))
                    } else {
                        // The room's display name, unless the contact list knows better.
                        Some(label(if known != p.author { &known } else { &p.name }))
                    };
                    if !own && !history {
                        c.unread = c.unread.saturating_add(1);
                    }
                    c.push(Message {
                        sender,
                        text: clean(&p.text, MAX_TEXT, true),
                        runs: Vec::new(),
                        at: p.at,
                        delivery: if own {
                            Delivery::Delivered
                        } else {
                            Delivery::Unknown
                        },
                        important: false,
                    });
                }
            }
            AppEvent::DistributionGroups(list) => {
                let old = std::mem::take(&mut self.distribution);
                self.distribution = list
                    .into_iter()
                    .take(200)
                    .map(|(name, email)| {
                        let email = label(&email);
                        let kept = old.iter().find(|g| g.email == email);
                        DistGroup {
                            name: label(&name),
                            members: kept.and_then(|g| g.members.clone()),
                            error: None,
                            partial: kept.is_some_and(|g| g.partial),
                            email,
                        }
                    })
                    .collect();
                // Alphabetically like the contacts (issue #252), regardless of case and accents.
                self.distribution.sort_by(|a, b| {
                    crate::format::sort_key(&a.name).cmp(&crate::format::sort_key(&b.name))
                });
            }
            AppEvent::Groups(list) => {
                self.groups = list.iter().take(200).map(|g| label(g)).collect();
            }
            AppEvent::GroupOrder(list) => {
                self.group_order = list.iter().take(400).map(|g| label(g)).collect();
            }
            AppEvent::OutOfOffice { uri, oof } => {
                let key = uri.to_ascii_lowercase();
                if !oof {
                    self.oof_notes.remove(&key);
                } else if self.oof_notes.len() < MAX_CONTACTS {
                    self.oof_notes.insert(key);
                }
            }
            AppEvent::Relationships(list) => {
                self.relations.clear();
                for (r, users) in list {
                    for u in users.iter().take(MAX_RELATIONS) {
                        if self.relations.len() >= MAX_RELATIONS {
                            break;
                        }
                        self.relations.insert(relation_key(u), r);
                    }
                }
            }
            AppEvent::Forwarding(f) => {
                self.forwarding = Some(CallForwarding {
                    forward_to: f.forward_to.map(|t| label(&t)),
                    simultaneous_ring: f.simultaneous_ring.map(|t| label(&t)),
                    ring_seconds: f.ring_seconds.map(|s| s.min(1200)),
                    user_seconds: f.user_seconds.map(|s| s.min(1200)),
                    team: f
                        .team
                        .iter()
                        .take(MAX_ROUTING_LIST)
                        .map(|t| label(t))
                        .collect(),
                    ..f
                });
            }
            AppEvent::Delegates(list) => {
                self.delegates = list
                    .iter()
                    .take(MAX_ROUTING_LIST * 2)
                    .map(|d| label(d))
                    .collect();
            }
            AppEvent::CallFor {
                id,
                meant_for,
                acting_for,
            } => {
                if let Some(c) = self.calls.iter_mut().find(|c| c.id == id) {
                    c.meant_for = meant_for.map(|m| label(&m));
                    c.acting_for = acting_for.map(|a| label(&a));
                }
            }
            AppEvent::Delegators(list) => {
                let old = std::mem::take(&mut self.delegators);
                for (uri, name) in list.into_iter().take(MAX_DELEGATORS) {
                    let uri = label(&uri);
                    let mut c = old
                        .iter()
                        .find(|o| o.uri.eq_ignore_ascii_case(&uri))
                        .cloned()
                        .unwrap_or_else(|| Contact::new(&uri, &name, Source::Directory));
                    if !name.trim().is_empty() {
                        c.name = label(&name);
                    }
                    if !self
                        .delegators
                        .iter()
                        .any(|d| d.uri.eq_ignore_ascii_case(&uri))
                    {
                        self.delegators.push(c);
                    }
                }
            }
            AppEvent::NewSubscriber(s) => {
                let uri = label(&s.uri);
                if self.subscribers.len() < 200 && !self.subscribers.iter().any(|x| x.uri == uri) {
                    self.subscribers.push(Subscriber {
                        uri,
                        name: label(&s.name),
                        presence: s.presence,
                    });
                }
            }
            AppEvent::DistributionMembers {
                email,
                members,
                partial,
            } => {
                if let Some(g) = self.distribution.iter_mut().find(|g| g.email == email) {
                    match members {
                        Ok(list) => {
                            g.members = Some(
                                list.into_iter()
                                    .take(MAX_DG_MEMBERS)
                                    .map(Contact::cleaned)
                                    .collect(),
                            );
                            g.error = None;
                            g.partial = partial;
                        }
                        Err(e) => g.error = Some(label(&e)),
                    }
                }
            }
            AppEvent::WorkingHoursKnown(k) => self.working_hours_known = Some(k),
            AppEvent::Calendar {
                appointments,
                out_of_office,
            } => {
                self.appointments = appointments.map(|list| {
                    let mut list: Vec<Appointment> = list
                        .into_iter()
                        .filter(|a| a.end >= a.start)
                        .take(MAX_APPOINTMENTS)
                        .map(|a| Appointment {
                            subject: label(&a.subject),
                            location: label(&a.location),
                            ..a
                        })
                        .collect();
                    list.sort_by_key(|a| a.start);
                    list
                });
                // Some(""): the replies are on, without a text.
                self.out_of_office = out_of_office.map(|t| clean(&t, 500, false));
                self.calendar_unavailable = false;
            }
            AppEvent::CalendarUnavailable => self.calendar_unavailable = true,
            AppEvent::ContactPhoto { uri, side, rgba } => {
                let ok = (16..=256).contains(&side) && rgba.len() == side * side * 4;
                if ok && (self.photos.len() < MAX_PHOTOS || self.photos.contains_key(&uri)) {
                    self.photos.insert(
                        label(&uri),
                        Photo {
                            side,
                            rgba: std::sync::Arc::new(rgba),
                        },
                    );
                }
            }
            AppEvent::ContentConnecting { session } => {
                if let Some(c) = self.by_session(session) {
                    c.content = Some(crate::content::MeetingContent::default());
                }
            }
            AppEvent::Content { session, change } => {
                if let Some(m) = self.by_session(session).and_then(|c| c.content.as_mut()) {
                    m.apply(change);
                }
            }
            AppEvent::ContentEnded { session, reason } => {
                if let Some(m) = self.by_session(session).and_then(|c| c.content.as_mut()) {
                    m.state = crate::content::ContentState::Ended(label(&reason));
                }
            }
            AppEvent::RoomNotSent { room, status } => {
                if let Some(m) = self.room_mut(&room).and_then(|c| {
                    c.messages
                        .iter_mut()
                        .find(|m| m.sender.is_none() && m.delivery == Delivery::Sending)
                }) {
                    m.delivery = Delivery::Failed(status);
                }
            }
            AppEvent::TrustQuestion(q) => {
                self.trust_question = Some(TrustQuestion {
                    host: label(&q.host),
                    domain: label(&q.domain),
                    user_domain: label(&q.user_domain),
                    named_by: label(&q.named_by),
                    from_presence: q.from_presence,
                    from_provisioning: q.from_provisioning,
                    password_grant: q.password_grant,
                })
            }
        }
    }
}
