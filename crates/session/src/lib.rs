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

/// RFC 3261 timer F (64 × T1).
pub const TRANSACTION_TIMEOUT: u64 = 32;
/// Upper bound of simultaneous conversations (design).
pub const MAX_CONVERSATIONS: usize = 64;
/// Open INVITEs whose progress diagnostics are kept for an error report (ER-04; design).
const MAX_PROGRESS_CALLS: usize = 16;
/// Addresses watched besides the contact list (design: ten full batches).
pub const MAX_WATCHED: usize = 1000;
/// Upper bound of presence subscriptions (batches and single ones; design).
pub const MAX_SUBSCRIPTIONS: usize = 128;
/// Retry delay after a subscription ended or failed (design).
pub const RESUBSCRIBE_DELAY: u64 = 60;

/// Local parameters of the endpoint (filled by the adapter after the connection is up).
#[derive(Debug, Clone)]
pub struct Config {
    pub aor: String,
    pub epid: String,
    /// `host:port` of the local end of the SIP connection (Via sent-by).
    pub via_host: String,
    pub local_ip: std::net::IpAddr,
    pub user_agent: String,
    pub machine_name: String,
}

/// The top Via branch of a message.
fn top_branch(m: &Message) -> Option<&str> {
    m.header_values("Via")
        .next()
        .and_then(|v| v.split(',').next())
        .and_then(|v| v.split(';').find_map(|p| p.trim().strip_prefix("branch=")))
}

/// RFC 3261 §17.1.3 (and the From tag, as the registrar checks it): `resp` answers `req`.
fn same_transaction(req: &Message, resp: &Message, cseq_method: &str) -> bool {
    let method = req
        .method()
        .is_some_and(|m| m.eq_ignore_ascii_case(cseq_method));
    let branch = top_branch(req).is_some() && top_branch(req) == top_branch(resp);
    let tag = |m: &Message| {
        m.from()
            .ok()
            .flatten()
            .and_then(|f| f.param("tag").map(str::to_string))
    };
    method && branch && tag(req) == tag(resp)
}

/// The retry counter of an operation that 409 conflicts can hit (issue #70).
fn conflict_slot(p: &Purpose) -> Option<usize> {
    match p {
        Purpose::PublishEndpoint => Some(0),
        Purpose::PublishStatus(_) => Some(1),
        Purpose::PublishRouting(_) => Some(2),
        Purpose::SetDelegate { .. } => Some(3),
        Purpose::PublishBlock => Some(4),
        Purpose::PublishCalendar(_) => Some(5),
        Purpose::PublishNote(_) => Some(6),
        Purpose::PublishPhoneState(_) => Some(7),
        Purpose::ResetStatus => Some(1),
        _ => None,
    }
}

/// Most 409 retries in a row before a publication is given up (issue #67, design).
const MAX_CONFLICT_RETRIES: u8 = 3;

pub type ConversationId = u32;

/// Presenter commands (CB-35, CA-20, CA-22).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConferenceAction {
    /// Admit (`true`) or turn away users waiting in the lobby; empty = everyone waiting.
    Lobby {
        users: Vec<String>,
        admit: bool,
    },
    /// Make a participant presenter (`true`) or attendee.
    Role {
        user: String,
        presenter: bool,
    },
    Lock(bool),
    /// Admission policy, automatic promotion and lobby bypass for phone callers (CB-42).
    Options(conf::MeetingOptions),
    Remove {
        user: String,
    },
    /// End the meeting for everyone (deleteConference to the focus, [MS-CONFBAS] §3.9).
    End,
    /// Mute or unmute another participant's audio.
    MuteUser {
        user: String,
        mute: bool,
    },
    /// Mute or unmute the audience (attendees) in the A/V MCU.
    MuteAudience(bool),
    /// Entry and exit announcements of the A/V MCU on or off (CA-21).
    Announcements(bool),
    /// Join the web conferencing MCU (whiteboard, slides, polls; function 44): addUser
    /// dial-in, answered by [`Event::MeetingContent`].
    JoinContent,
}

/// What the user asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// End-to-end encrypted meetings at a CommSCraft Core (SR-103): the stored member
    /// (`commscraft_e2ee::store::Member`, encoded) and the Core key fingerprints announced in
    /// `/.well-known/commscraft`. A credential is requested if none is valid for a day.
    E2eeSetup {
        member: Secret,
        announced: Vec<[u8; 48]>,
    },
    /// The user compared the safety number with this member and accepts its new key.
    E2eeAcceptKey {
        conversation: ConversationId,
        sip_uri: String,
    },
    /// The meeting's content (`commscraft_meeting_content`, encoded) to the members named in
    /// `to` (all when empty), as an MLS application message of the end-to-end group.
    E2eeSend {
        conversation: ConversationId,
        data: Vec<u8>,
        to: Vec<String>,
    },
    SetStatus(pres::UserStatus),
    /// Back to the state the server works out from machine and calendar (removes the manual
    /// state).
    ResetStatus,
    /// Publishes the personal note; `None` or an empty text removes it.
    SetNote(Option<String>),
    /// How active this endpoint is (keyboard and mouse): its machine state is published again.
    SetMachineActivity(pres::MachineActivity),
    /// Function 16: publish the calendar and out-of-office state read from Exchange; only what
    /// changed since the last publication is sent (MS-PRES §3.8.5.3).
    PublishCalendar(Box<pres::calendar::Calendar>),
    /// Call forwarding and simultaneous ring: publishes the routing preamble (RE-50).
    SetForwarding(pres::Forwarding),
    StartConversation {
        to: String,
        /// The first message: carried in the INVITE and sent as MESSAGE once the session is up.
        first: Option<String>,
    },
    SendText {
        conversation: ConversationId,
        text: String,
    },
    /// High priority for the messages of a conversation from now on (`Priority: urgent`), as the
    /// Windows client's sticky "high priority" button.
    SetUrgent {
        conversation: ConversationId,
        urgent: bool,
    },
    /// The look of our messages (bold, italic, underline, colour): sent as `text/html` to peers
    /// whose session accepts it, plain otherwise (`im::html`).
    SetMessageStyle(im::html::Style),
    /// The user's location ("set your location"), published in the machineState
    /// (`endpointLocation`); empty clears it. Kept before the sign-in too.
    SetUserLocation(String),
    /// Whether others see the own picture (the picture card's `displayADPhoto`).
    ShowPicture(bool),
    Typing {
        conversation: ConversationId,
        typing: bool,
    },
    EndConversation {
        conversation: ConversationId,
    },
    /// Group IM: create an ad-hoc conference and invite these participants (dial-out).
    StartGroup {
        invite: Vec<String>,
    },
    /// Persistent chat (function 20): connect to the chat rooms of the pool from provisioning
    /// and list ours, answered by [`Event::ChatRooms`].
    ChatRooms,
    /// Join chat rooms by their URI (`ma-chan://…`).
    JoinRooms {
        rooms: Vec<String>,
    },
    /// The most recent messages of a room.
    RoomHistory {
        room: String,
    },
    /// A message to a room.
    SendToRoom {
        room: String,
        text: String,
    },
    /// Leave the chat rooms.
    LeaveRooms,
    /// Invite one more participant into a group conversation.
    InviteToGroup {
        conversation: ConversationId,
        to: String,
    },
    /// Join a conference by its focus URI (after an invitation, or from a meeting link).
    JoinConference {
        focus: String,
    },
    /// Schedule a meeting at the focus factory (function 40, PV-09): lifetime in minutes.
    ScheduleMeeting {
        subject: String,
        minutes: u64,
        admission: conf::schedule::Admission,
        /// Presenters, invitees, automatic promotion, lobby bypass, locked (PV-15).
        extras: conf::schedule::Extras,
    },
    /// The organizer's static meeting with the administrator's defaults (PV-16).
    ScheduleStaticMeeting,
    /// Dial-in numbers and scheduling defaults of the conferencing service
    /// (getConferencingCapabilities).
    ConferencingCapabilities,
    /// The organizer's meetings (getConferences), or the static meeting (PV-16).
    ListMeetings {
        static_meetings: bool,
    },
    /// One meeting's details (getConference).
    ShowMeeting {
        conference_id: String,
    },
    /// Change a meeting's subject, lifetime and admission policy (getConference, then
    /// modifyConference with the current version).
    ChangeMeeting {
        conference_id: String,
        subject: String,
        minutes: u64,
        admission: conf::schedule::Admission,
        extras: conf::schedule::Extras,
    },
    /// Cancel a meeting (deleteConference).
    CancelMeeting {
        conference_id: String,
        /// The static meeting (deleteConference static="true", PV-16).
        static_meeting: bool,
    },
    /// Join the conference's audio: INVITE to the A/V MCU (CA-02, no addUser needed).
    JoinConferenceAudio {
        conversation: ConversationId,
        local: Box<sdp::Local>,
        policy: sdp::Encryption,
        /// Language of the entry and exit announcements (Accept-Language, CA-24).
        language: Option<String>,
    },
    /// Join the conference's audio and video (function 28): audio and video offer to the A/V
    /// MCU; the video comes back as `CallVideo` of the conference audio call.
    JoinConferenceVideo {
        conversation: ConversationId,
        local: Box<sdp::Local>,
        video: Box<sdp::video::VideoLocal>,
        policy: sdp::Encryption,
        language: Option<String>,
    },
    /// A presenter command in a conference (CB-33, CB-35, CA-20, CA-22).
    ConferenceControl {
        conversation: ConversationId,
        action: ConferenceAction,
    },
    /// Mute or unmute ourselves in the A/V MCU (modifyEndpointMedia, CA-20).
    ConferenceMute {
        conversation: ConversationId,
        mute: bool,
    },
    /// Record a meeting (start or stop): the focus is told with modifyEndpoint/client-recording
    /// ([MS-CONFBAS] §4.4.9), after the client checked the policy (meetingPolicy AllowRecording,
    /// the conference's recording-allowed); followed by `ConferenceRecording`, on which the
    /// adapter records the meeting's audio locally.
    ConferenceRecording {
        conversation: ConversationId,
        recording: bool,
    },
    /// Audio call (OCS-UC12): `local` from the media adapter (candidates, key).
    Call {
        to: String,
        local: Box<sdp::Local>,
        policy: sdp::Encryption,
    },
    /// A call with audio and video (function 28).
    VideoCall {
        to: String,
        local: Box<sdp::Local>,
        video: Box<sdp::video::VideoLocal>,
        policy: sdp::Encryption,
    },
    /// Accept an incoming call with video (if it offers video).
    AcceptVideoCall {
        call: CallId,
        local: Box<sdp::Local>,
        video: Box<sdp::video::VideoLocal>,
        policy: sdp::Encryption,
    },
    /// Ask the peer for a full picture through SIP INFO (function 31, PL-50): the fallback when
    /// RTCP feedback (PLI) is not negotiated.
    RequestPictureUpdate {
        call: CallId,
    },
    /// Video added to an active audio call (re-INVITE with the video line, RFC 3264 §8.2;
    /// [MS-SDPEXT] the video line as in a video call's offer).
    AddCallVideo {
        call: CallId,
        /// Our video stream; `None` to send and receive again on the call's stopped video line.
        video: Option<Box<sdp::video::VideoLocal>>,
    },
    /// Video of a call ended, the call going on with audio only: the video line stays with
    /// port and key but `inactive` (an m-line is never removed, RFC 3264 §8.4, §8.2 hold-like).
    StopCallVideo {
        call: CallId,
    },
    /// The peer's added video (`Event::CallVideoOffered`) taken with our video stream.
    AcceptCallVideo {
        call: CallId,
        video: Box<sdp::video::VideoLocal>,
    },
    /// The peer's added video refused: the call goes on with audio only.
    DeclineCallVideo {
        call: CallId,
    },
    /// A newer description of our video stream (final offer after ICE).
    SetCallVideo {
        call: CallId,
        video: Box<sdp::video::VideoLocal>,
    },
    /// A call as delegate on behalf of `boss` (p-session-on-behalf-of, AE-38).
    CallOnBehalf {
        to: String,
        boss: String,
        local: Box<sdp::Local>,
        policy: sdp::Encryption,
    },
    /// Add or remove a delegate of ours (setDelegates, PR-21).
    /// Changes the contact list (SIP-08): one change at a time.
    EditContacts(pres::ContactEdit),
    /// Also watch the presence of these addresses (members of a distribution group the user
    /// opened): they join the batch subscriptions of the contact list, at most
    /// [`MAX_WATCHED`] of them.
    /// The own `phoneState` while in a call or a meeting's audio (`None`: none any more).
    PhoneState(Option<pres::PhoneActivity>),
    WatchPresence {
        uris: Vec<String>,
    },
    /// Tells the server the user has seen this new subscriber (PR-19).
    AcknowledgeSubscriber {
        uri: String,
    },
    /// Sets a user's privacy relationship (`None`: none, the default of the server applies).
    SetRelationship {
        uri: String,
        relationship: Option<pres::Relationship>,
    },
    SetDelegate {
        uri: String,
        add: bool,
    },
    AcceptCall {
        call: CallId,
        local: Box<sdp::Local>,
        policy: sdp::Encryption,
    },
    /// While an incoming call rings: answer its offer early in a reliable 183 (MS-SDPEXT
    /// §3.1.5.13, SD-51), so the connectivity checks run before the user picks up. Followed by
    /// `CallEarlyAnswered`; `AcceptCall` later sends the same answer in the 200. Ignored when the
    /// caller does not support 100rel or the offer carries video.
    EarlyAnswer {
        call: CallId,
        local: Box<sdp::Local>,
        policy: sdp::Encryption,
    },
    /// Function 43: view what is shared in a conference (its application sharing MCU).
    ViewConferenceScreen {
        conversation: ConversationId,
        video: Box<sdp::video::VideoLocal>,
        policy: sdp::Encryption,
    },
    /// Function 43: share our screen in a conference – an INVITE to its application sharing
    /// MCU in the sharer role with the screen video line (MS-CONFAS CS-01 … CS-03).
    ShareConferenceScreen {
        conversation: ConversationId,
        video: Box<sdp::video::VideoLocal>,
        policy: sdp::Encryption,
    },
    /// Function 43: share our screen in a conference over RDP, so attendees may ask for control –
    /// an INVITE to its application sharing MCU with our RDP sharer offer (MS-CONFAS CS-01, CS-02;
    /// our data stream's parameters).
    ShareConferenceRdp {
        conversation: ConversationId,
        local: Box<sdp::Local>,
        policy: sdp::Encryption,
    },
    /// Function 43: view a window shared in a conference over RDP (its application sharing MCU;
    /// our data stream's parameters).
    ViewConferenceRdp {
        conversation: ConversationId,
        local: Box<sdp::Local>,
        policy: sdp::Encryption,
    },
    /// Function 43: view a shared window over RDP (our data stream's parameters).
    AcceptRdpShare {
        call: CallId,
        local: Box<sdp::Local>,
        policy: sdp::Encryption,
    },
    /// Send a file: an INVITE offering `file` with our data stream (`local`); the call gets the
    /// next call ID (`next_call_id`).
    SendFile {
        to: String,
        local: Box<sdp::Local>,
        file: ft::FileInfo,
        policy: sdp::Encryption,
    },
    /// An offered file: answer the data stream (the 200 OK; the user decides afterwards with
    /// [`Command::SendFileControl`]).
    AnswerFile {
        call: CallId,
        local: Box<sdp::Local>,
        policy: sdp::Encryption,
    },
    /// A file transfer control message as INFO in the call's dialog.
    SendFileControl {
        call: CallId,
        message: ft::Message,
    },
    /// Function 43: share the own screen with someone (video-based screen sharing, send only):
    /// `video` from the media adapter. The call gets the next call ID (`next_call_id`).
    ShareScreen {
        to: String,
        video: Box<sdp::video::VideoLocal>,
        policy: sdp::Encryption,
    },
    /// Function 43: share the own screen or a window over RDP, so the viewer may get control:
    /// `local` is the data stream's description (`CallMedia::prepare_data`). The call gets the
    /// next call ID; the viewer's answer comes as [`Event::ScreenRdp`].
    ShareRdp {
        to: String,
        local: Box<sdp::Local>,
        policy: sdp::Encryption,
    },
    /// Function 43: share the own screen so the viewer may ask for control, as the Windows client
    /// shares a desktop: the screen as video (`video`) and an RDP session (`local`, the data
    /// stream's description) in one call. The call gets the next call ID; the answer comes as
    /// [`Event::CallVideo`] and – when the viewer takes RDP too – [`Event::ScreenRdp`]; once the
    /// viewer has control it switches the call to RDP ([`Event::ScreenToRdp`]).
    ShareHybrid {
        to: String,
        local: Box<sdp::Local>,
        video: Box<sdp::video::VideoLocal>,
        policy: sdp::Encryption,
    },
    /// Function 43: view a shared screen (video-based screen sharing, receive only).
    AcceptScreenShare {
        call: CallId,
        video: Box<sdp::video::VideoLocal>,
        policy: sdp::Encryption,
    },
    /// Final offer with the selected candidates, or hold/resume (re-INVITE).
    UpdateCall {
        call: CallId,
        local: Box<sdp::Local>,
    },
    Hangup {
        call: CallId,
    },
    /// Send the quality report of an ended call with the measured network figures (function
    /// 45, QE-01/QE-02).
    ReportQuality {
        call: CallId,
        audio: Box<commscraft_qoe::AudioLine>,
    },
    /// Rate a call 1–5 with an optional text (QE-03).
    RateCall {
        call: CallId,
        stars: u8,
        feedback: Option<String>,
    },
    /// Transfer the call (REFER): to an address, or to another call's party (attended).
    Transfer {
        call: CallId,
        to: TransferTarget,
    },
    /// Do not follow the REFER of `call`'s peer (issue #67).
    DeclineTransfer {
        call: CallId,
    },
    /// Place the call a REFER of `call`'s peer asked for (after `Event::TransferRequested`).
    FollowTransfer {
        call: CallId,
        local: Box<sdp::Local>,
        policy: sdp::Encryption,
    },
    /// Put the call on hold (`true`) or resume it (MS-SDPEXT §3.1.5.23); `music`: we stream
    /// music on hold while holding (SD-07: sendonly with `a=feature:MoH` instead of inactive).
    Hold {
        call: CallId,
        hold: bool,
        music: bool,
    },
    SignOut,
}

/// What the UI is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The member (encoded) changed: a new credential, a new pin. Store it (0600).
    E2eeMemberChanged(Secret),
    /// A conference's end-to-end encryption changed.
    E2ee {
        conversation: ConversationId,
        state: E2eeState,
    },
    /// SFrame keys of new epochs of a conference, for its media path (oldest first).
    E2eeKeys {
        conversation: ConversationId,
        keys: Vec<E2eeKey>,
    },
    /// The meeting's content from a member of the end-to-end group, `from` as MLS
    /// authenticated it.
    E2eeContent {
        conversation: ConversationId,
        from: String,
        data: Vec<u8>,
        /// `from` is the member whose commit added this one: only its snapshot counts.
        welcomer: bool,
    },
    /// This member added these members to the end-to-end group: they get the content so far.
    E2eeJoined {
        conversation: ConversationId,
        members: Vec<String>,
    },
    Registered(Registration),
    SignedOut,
    /// The registration ended without the user asking (deregistered by the server, lost, failed).
    RegistrationEnded(String),
    /// The registrar sent the user to the home pool (O-RG-1: a signed 301 after the
    /// authentication handshake, RFC 3261 §21.3.2: "SHOULD retry the request at the new
    /// address(es)"): sign in again there. Nothing of this session stays.
    Redirected {
        host: String,
        port: u16,
        /// The host lies in the user's SIP domain (else it must be trusted to be used).
        in_user_domain: bool,
    },
    /// TLS-DSK needs a user certificate from the certificate provisioning service at `sts_uri`;
    /// get it and call [`Engine::start`] again.
    CertificateNeeded {
        sts_uri: String,
    },
    /// In-band provisioning arrived (RG-41): checked ServerConfiguration (web service URLs …).
    Provisioned(Box<prov::ServerConfiguration>),
    /// Media relay credentials are available (kept in the engine, see
    /// [`Engine::media_relay`]); number of relays and lifetime in minutes (AV-04).
    MediaRelayReady {
        relays: usize,
        minutes: u32,
    },
    ContactList(pres::ContactList),
    /// PR-51: the server moved the contact list to Exchange (488 with ms-diagnostics 2165, or
    /// the subscription ended with 2186); the client reads it from Exchange from now on.
    ContactsInExchange,
    Presence(pres::ContactPresence),
    PresenceUnavailable {
        uri: String,
        state: String,
    },
    OwnStatus(pres::UserStatus),
    /// The routing preamble was published (forwarding is in effect on the server).
    Forwarding(pres::Forwarding),
    /// Our delegates as the server keeps them (PR-21).
    Delegates(Vec<String>),
    /// The people whose calls the user manages, as (address, name): subscribers whose
    /// subscription said the user is their delegate (PR-53). Sent whenever the list changes.
    Delegators(Vec<(String, String)>),
    /// The own picture card (whether others see the picture), from the self subscription.
    OwnPictureCard(pres::SelfPictureCard),
    /// The users with a set privacy relationship, per relationship, whenever the user's
    /// containers change ([MS-PRES] §2.2.2.5.1, containers 100–400 and 32000).
    Relationships(Vec<(pres::Relationship, Vec<String>)>),
    /// Someone added the user to their contact list and was not acknowledged yet (PR-19).
    NewSubscriber {
        uri: String,
        name: String,
    },
    OwnStatusFailed(u16),
    ConversationStarted {
        conversation: ConversationId,
        peer: String,
        incoming: bool,
    },
    ConversationFailed {
        conversation: ConversationId,
        status: u16,
    },
    Text {
        conversation: ConversationId,
        /// In group conversations: the sender (`Ms-Sender`, CI-06), checked SIP URI.
        sender: Option<String>,
        text: String,
        /// A formatted message: its text runs (`text` is their plain text); empty for plain.
        spans: Vec<im::html::Span>,
        /// Sent with high priority (`Priority: urgent`).
        urgent: bool,
    },
    /// We wait in the lobby of a conference (`true`) or were admitted (`false`) (CB-23).
    ConferenceLobby {
        conversation: ConversationId,
        waiting: bool,
    },
    /// A meeting was scheduled (function 40); join it with its focus URI.
    MeetingScheduled(Box<conf::schedule::Meeting>),
    /// The organizer's meetings.
    Meetings(Vec<conf::schedule::Meeting>),
    /// The organizer's static meeting (`None`: none scheduled yet; PV-16).
    StaticMeeting(Option<Box<conf::schedule::Meeting>>),
    /// Dial-in numbers and scheduling defaults of the conferencing service.
    ConferencingCapabilities(Box<conf::schedule::Capabilities>),
    /// One meeting's details (join URL, version, expiry).
    MeetingDetails(Box<conf::schedule::Meeting>),
    MeetingCancelled {
        conference_id: String,
    },
    /// The meeting's media server was lost (a BYE with `Reason: SIP;cause=503`, RFC 3326 §2,
    /// as a CommSCraft Core sends it for a lost media node) while the meeting stays joined: its
    /// audio call `call` ends next ([`Event::CallEnded`]); join the audio (and video) again.
    /// At most once per [`MEDIA_LOST_GAP`] per meeting, so a server that keeps failing ends it.
    ConferenceMediaLost {
        conversation: ConversationId,
        call: CallId,
    },
    /// The conference's audio call (an ordinary call to the A/V MCU) got this call ID.
    ConferenceAudio {
        conversation: ConversationId,
        call: CallId,
    },
    /// The lock state or meeting options of a conference changed (CB-43).
    MeetingSettings {
        conversation: ConversationId,
        settings: conf::Settings,
    },
    /// The roster of a group conversation changed (CB-24).
    Participants {
        conversation: ConversationId,
        participants: Vec<conf::Participant>,
    },
    /// Our recording of a meeting started or stopped (`Command::ConferenceRecording`).
    ConferenceRecording {
        conversation: ConversationId,
        recording: bool,
    },
    /// An invitation to a conference arrived; joining is the user's decision.
    ConferenceInvitation {
        from: String,
        invitation: conf::Invitation,
    },
    /// The IM MCU could not deliver a message to this participant (IMDN, CI-05).
    NotDeliveredTo {
        conversation: ConversationId,
        recipient: String,
        status: u16,
    },
    Typing {
        conversation: ConversationId,
        typing: bool,
    },
    Delivered {
        conversation: ConversationId,
    },
    NotDelivered {
        conversation: ConversationId,
        status: u16,
    },
    ConversationEnded {
        conversation: ConversationId,
    },
    CallRinging {
        call: CallId,
    },
    IncomingCall {
        call: CallId,
        from: String,
    },
    /// What the persistent chat server tells (function 20).
    ChatRooms(commscraft_xccos::Event),
    /// A message to a room was not sent or not taken (status 0: not sent at all).
    RoomNotSent {
        room: String,
        status: u16,
    },
    /// The web conferencing MCU accepted us: how to open its PSOM connection (function 44).
    MeetingContent {
        conversation: ConversationId,
        connection: conf::DataConnection,
    },
    /// The viewing call of a conference's shared screen got this call ID (function 43).
    ConferenceScreen {
        conversation: ConversationId,
        call: CallId,
    },
    /// Our screen shared in a conference: the call to its application sharing MCU.
    ConferenceShare {
        conversation: ConversationId,
        call: CallId,
    },
    /// Someone shares their screen with us (function 43): view it with
    /// [`Command::AcceptScreenShare`] or decline with `Hangup`.
    IncomingScreenShare {
        call: CallId,
        from: String,
        /// Only RDP is offered (window sharing): view it with [`Command::AcceptRdpShare`].
        rdp: bool,
    },
    /// Someone offers a file: answer the data stream with [`Command::AnswerFile`].
    IncomingFile {
        call: CallId,
        from: String,
        file: ft::FileInfo,
        /// The ID of the sender's `publishFile` request (the acceptance answers it).
        request: u32,
    },
    /// A file transfer's data stream is answered (again, after the final offer): start it with
    /// this, as the ICE controlling side when we send.
    FileData {
        call: CallId,
        data: Box<sdp::screen::NegotiatedRdp>,
        controlling: bool,
    },
    /// A control message of the peer in a file transfer call.
    FileControl {
        call: CallId,
        message: ft::Message,
    },
    /// An RDP sharing call is answered (function 43): start the data stream with this, as the
    /// ICE controlling side when we made the call (a meeting's application sharing MCU).
    ScreenRdp {
        call: CallId,
        rdp: Box<sdp::screen::NegotiatedRdp>,
        controlling: bool,
    },
    /// Our video-based share became RDP (function 43): the viewer got control and re-invited
    /// with RDP alone – stop the screen video, show the screen over RDP.
    ScreenToRdp {
        call: CallId,
    },
    /// The viewer of our share took the video but not RDP: it cannot ask for control.
    ScreenRdpRefused {
        call: CallId,
    },
    /// The call is established; the adapter starts ICE and media with these parameters.
    CallAnswered {
        call: CallId,
        media: Box<sdp::Negotiated>,
        /// The answer comes from the fork whose early media is running: the media continues
        /// and takes over the differences of this answer (MS-SDPEXT §3.1.5.12.3). Otherwise the
        /// media starts (again) with this answer.
        continues_early: bool,
    },
    /// An SDP answer in a provisional response (early media, MS-SDPEXT §3.1.5.12): ICE may start,
    /// incoming media may be played, only DTMF may be sent (after the first received packet),
    /// speech only after `CallAnswered`.
    CallEarlyMedia {
        call: CallId,
        media: Box<sdp::Negotiated>,
    },
    /// Our early answer to an incoming call went out (`EarlyAnswer`): the connectivity checks may
    /// start, as the controlled agent; no speech until `CallAnswered` (with `continues_early`).
    CallEarlyAnswered {
        call: CallId,
        media: Box<sdp::Negotiated>,
    },
    /// The early media's fork ended (199, MS-SDPEXT §3.1.5.13): stop it, keep waiting.
    CallEarlyMediaEnded {
        call: CallId,
    },
    /// The peer of `call` transfers us to `to` (REFER): prepare media and send `FollowTransfer`.
    TransferRequested {
        call: CallId,
        to: String,
    },
    /// Our transfer of `call` ended: 2xx = done (our call ends), otherwise failed (it stays).
    TransferResult {
        call: CallId,
        status: u16,
    },
    /// The video stream of a call is negotiated (function 28): the adapter starts the video
    /// media with these parameters; after a re-INVITE it comes again with the new ones.
    CallVideo {
        call: CallId,
        video: Box<sdp::video::NegotiatedVideo>,
    },
    /// The peer controls our video encoder through SIP INFO (function 31, PL-50): a full
    /// picture now, or – from an MCU – stop sending video until the next fast update.
    /// The peer adds video to the call: answer with `AcceptCallVideo` or `DeclineCallVideo`.
    CallVideoOffered {
        call: CallId,
    },
    CallVideoControl {
        call: CallId,
        control: media_control::VideoControl,
    },
    /// New media parameters after a re-INVITE (final offer, hold).
    CallUpdated {
        call: CallId,
        media: Box<sdp::Negotiated>,
    },
    /// The call ended or failed (status code; 0 = normal hang-up).
    CallEnded {
        call: CallId,
        status: u16,
    },
    /// Function 46 (ER-01, ER-02, ER-07): the server's diagnostics for a failed request of ours
    /// (`method`, final `status`) or in a BYE/CANCEL it sent (`status` 0).
    Diagnostic {
        method: String,
        status: u16,
        diagnostic: commscraft_ocer::Diagnostic,
    },
    /// Something the user should know but that is not an error of theirs.
    Notice(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    Send(Message),
    /// Keep-alive bytes (CRLFCRLF, CON-35).
    SendRaw(&'static [u8]),
    Event(Event),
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

/// The engine of one account.
/// Seconds between two [`Event::ConferenceMediaLost`] of one meeting at least.
pub const MEDIA_LOST_GAP: u64 = 60;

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

    // ----- registration -------------------------------------------------------------------

    fn on_registrar_events(&mut self, events: Vec<RegEvent>, now: u64, out: &mut Vec<Output>) {
        for e in events {
            match e {
                RegEvent::Send(m) => {
                    if let Some(k) = &mut self.keepalive {
                        k.on_data_sent(now);
                    }
                    out.push(Output::Send(m));
                }
                RegEvent::Registered(r) => {
                    let first = !self.registered;
                    self.registered = true;
                    if let Some(g) = &r.gruu {
                        self.gruu = g.clone();
                    }
                    if self.keepalive.is_none() {
                        if let Some(t) = r.keepalive_timeout {
                            self.keepalive = Some(KeepAlive::new(t, now));
                        }
                    }
                    out.push(Output::Event(Event::Registered(r)));
                    if first {
                        self.bootstrap(now, out);
                    }
                }
                RegEvent::Unregistered => {
                    self.registered = false;
                    out.push(Output::Event(Event::SignedOut));
                }
                RegEvent::Deregistered(d) => self.ended(
                    &format!("deregistered by the server: {d:?}"),
                    out,
                    matches!(d, Deregistration::Unregistered),
                ),
                RegEvent::Redirected(t) => {
                    self.clear(out);
                    out.push(Output::Event(Event::Redirected {
                        host: t.host,
                        port: t.port,
                        in_user_domain: t.in_user_domain,
                    }));
                }
                RegEvent::SurvivableMode => out.push(Output::Event(Event::Notice(
                    "the server works in survivable mode".into(),
                ))),
                RegEvent::CertificateNeeded { sts_uri } => {
                    out.push(Output::Event(Event::CertificateNeeded { sts_uri }))
                }
                RegEvent::Authentication { scheme, fallback } => {
                    let text = match fallback {
                        Some(why) => format!("{why} – signing in with {}", scheme.name()),
                        None => format!("signing in with {}", scheme.name()),
                    };
                    out.push(Output::Event(Event::Notice(text)));
                }
                RegEvent::Failed(f) => self.ended(&format!("{f:?}"), out, false),
            }
        }
    }

    fn ended(&mut self, why: &str, out: &mut Vec<Output>, _by_policy: bool) {
        self.clear(out);
        out.push(Output::Event(Event::RegistrationEnded(why.to_string())));
    }

    /// The registration is gone: pending requests, subscriptions and conversations end.
    fn clear(&mut self, out: &mut Vec<Output>) {
        self.registered = false;
        self.pending.clear();
        self.subs.clear();
        for id in self.convs.keys().copied().collect::<Vec<_>>() {
            out.push(Output::Event(Event::ConversationEnded { conversation: id }));
        }
        self.convs.clear();
    }

    /// OCS-UC03: after the first registration publish the endpoint and subscribe to the contact
    /// list (the presence subscriptions follow when the list is known).
    fn bootstrap(&mut self, now: u64, out: &mut Vec<Output>) {
        // Endpoint-bound calendar publications ended with the last registration; the static
        // working hours stay (PR-02).
        let keep = self.calendar.working_hours.take();
        let mailbox = std::mem::take(&mut self.calendar.mailbox);
        self.calendar = pres::calendar::Calendar {
            mailbox,
            working_hours: keep,
            ..Default::default()
        };
        for (slot, v) in self.calendar_versions.iter_mut().enumerate() {
            if !pres::calendar::slot_present(&self.calendar, slot) {
                *v = 0;
            }
        }
        self.fetch_provisioning(now, out);
        self.publish_endpoint(now, out);
        self.subs.push(Subscription {
            kind: SubKind::ContactList,
            dialog: None,
            refresh_at: None,
            retry_at: None,
        });
        self.subscribe(0, now, out);
        // PR-13 / O-RE-3: our routing rules as the server keeps them.
        self.subs.push(Subscription {
            kind: SubKind::SelfRoaming,
            dialog: None,
            refresh_at: None,
            retry_at: None,
        });
        self.subscribe(1, now, out);
    }

    /// In-band provisioning (RG-40 … RG-43), piggybacked answer (Expires: 0).
    fn fetch_provisioning(&mut self, now: u64, out: &mut Vec<Output>) {
        let via = self.via();
        let tag = self.hex(5);
        let call_id = self.hex(16);
        let m = prov::subscribe(&prov::Request {
            aor: &self.cfg.aor,
            gruu: &self.gruu,
            epid: &self.cfg.epid,
            from_tag: &tag,
            call_id: &call_id,
            cseq: 1,
            via: &via,
            user_agent: &self.cfg.user_agent,
            subnet: None,
        });
        self.send_request(m, Purpose::Provisioning, now, out);
    }

    /// SERVICE to the Media Relay Authentication Service (MS-AVEDGEA §3.1.5, AV-01 … AV-03).
    fn fetch_media_relay(&mut self, now: u64, out: &mut Vec<Output>) {
        let Some(mras) = self.mras_uri.clone() else {
            return;
        };
        let mut id = [0u8; 4];
        self.reg.fill_random(&mut id);
        let request_id = u32::from_be_bytes(id) & 0x7fff_ffff;
        let Ok(body) = avedgea::request(request_id, &self.cfg.aor, &mras) else {
            return;
        };
        let mut m = self.request("SERVICE", &mras, &mras);
        m.push_header("Content-Type", avedgea::CONTENT_TYPE);
        m.body = body.into_bytes();
        self.send_request(m, Purpose::MediaRelay(request_id), now, out);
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

    /// I-17: the own phone state for calls and meetings ([MS-PRES] §2.2.2.7.1).
    fn publish_phone_state(
        &mut self,
        activity: Option<pres::PhoneActivity>,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let endpoint = self.reg.instance().to_string();
        let Ok(body) =
            pres::publish_phone_state_body(&self.cfg.aor, &endpoint, activity, self.phone_versions)
        else {
            return;
        };
        let aor = self.cfg.aor.clone();
        let mut m = self.request("SERVICE", &aor, &aor);
        m.push_header("Content-Type", "application/msrtc-category-publish+xml");
        m.body = body.into_bytes();
        self.send_request(m, Purpose::PublishPhoneState(activity), now, out);
    }

    fn publish_endpoint(&mut self, now: u64, out: &mut Vec<Output>) {
        let endpoint = self.reg.instance().to_string();
        let Ok(body) = pres::publish_endpoint_body(
            &self.cfg.aor,
            &endpoint,
            &self.cfg.machine_name,
            self.machine.availability(),
            &self.user_location,
            self.endpoint_versions,
        ) else {
            return;
        };
        let aor = self.cfg.aor.clone();
        let mut m = self.request("SERVICE", &aor, &aor);
        m.push_header("Content-Type", "application/msrtc-category-publish+xml");
        m.body = body.into_bytes();
        self.send_request(m, Purpose::PublishEndpoint, now, out);
    }

    /// PR-13 / O-RE-3: the routing category as the self subscription reports it – its versions
    /// for the next publication (PR-05) and the user's rules (set here or by another client).
    /// Rules with e911active are those of another client's emergency call and are not taken as
    /// the user's.
    fn on_self_routing(&mut self, r: pres::SelfRouting, out: &mut Vec<Output>) {
        if r.block_version.is_some() {
            self.block_version = r.block_version;
        }
        for (slot, v) in self.routing_versions.iter_mut().zip(r.versions) {
            if let Some(v) = v {
                *slot = v;
            }
        }
        // The first self document holds the whole state (inference from the subscription's
        // full state): without a routing category the user has no rules – reported once, so
        // that a client can offer the settings.
        if r.rules.is_none() && !self.routing_known {
            self.routing_known = true;
            out.push(Output::Event(
                Event::Forwarding(pres::Forwarding::default()),
            ));
        }
        if let Some(f) = r.rules.filter(|f| !f.e911_active) {
            if !self.routing_known || self.routing_rules != f {
                self.routing_rules = f.clone();
                self.routing_known = true;
                out.push(Output::Event(Event::Forwarding(f)));
            }
        }
    }

    /// PR-21: our delegate list changed (self document or setDelegates answer).
    fn on_delegates(&mut self, d: pres::Delegates, now: u64, out: &mut Vec<Output>) {
        if self.delegates.as_ref() != Some(&d) {
            out.push(Output::Event(Event::Delegates(d.uris.clone())));
            let before: Vec<String> = self
                .delegates
                .as_ref()
                .map(|o| o.uris.clone())
                .unwrap_or_default();
            self.delegates = Some(d.clone());
            // PR-53: a new delegate is told through a subscription to it whose context carries
            // `delegation` ([MS-PRES] 20250520 §2.2.2.4.1, p. 42) – at every sign-in, so that a
            // delegation set up elsewhere reaches the delegate too.
            let mut changed: Vec<String> = d
                .uris
                .iter()
                .filter(|u| !before.iter().any(|b| b.eq_ignore_ascii_case(u)))
                .cloned()
                .collect();
            let removed: Vec<String> = before
                .iter()
                .filter(|b| !d.uris.iter().any(|u| u.eq_ignore_ascii_case(b)))
                .cloned()
                .collect();
            for r in removed {
                // A subscription of its own (the delegate is no contact) ends: its subscriber
                // entry goes, which the Windows client reports as "removed as a delegate"
                // (observed in the lab). In a shared subscription the delegate is subscribed
                // again without `delegation`: the server keeps the latest context ([MS-PRES]
                // 20250520 §3.6.5.1, pp. 107–108).
                let own = self.subs.iter().position(|s| {
                    matches!(&s.kind, SubKind::Presence { uris, .. }
                        if !uris.is_empty() && uris.iter().all(|x| x.eq_ignore_ascii_case(&r)))
                });
                match own {
                    Some(i) => {
                        self.watched.retain(|w| !w.eq_ignore_ascii_case(&r));
                        self.remove_subscription(i, now, out);
                    }
                    None => changed.push(r),
                }
            }
            self.subscribe_with_context(changed, now, out);
        }
    }

    /// Ends a subscription and takes it out; transactions of later subscriptions follow their
    /// shifted index, those of this one are dropped.
    fn remove_subscription(&mut self, index: usize, now: u64, out: &mut Vec<Output>) {
        if index >= self.subs.len() {
            return;
        }
        self.unsubscribe(index, now, out);
        self.subs.remove(index);
        self.pending.retain(
            |_, p| !matches!(p.purpose, Purpose::Subscribe(i) | Purpose::Refresh(i) if i == index),
        );
        for p in self.pending.values_mut() {
            match &mut p.purpose {
                Purpose::Subscribe(i) | Purpose::Refresh(i) if *i > index => *i -= 1,
                _ => {}
            }
        }
    }

    /// The addresses our delegations name (PR-53), for the subscription bodies.
    fn delegate_uris(&self) -> Vec<String> {
        self.delegates
            .as_ref()
            .map(|d| d.uris.clone())
            .unwrap_or_default()
    }

    /// Subscribes to these addresses now, with the context: one already in a subscription is
    /// subscribed again in its dialog (the context goes with every SUBSCRIBE), any other joins
    /// the watched addresses.
    fn subscribe_with_context(&mut self, uris: Vec<String>, now: u64, out: &mut Vec<Output>) {
        let mut new = Vec::new();
        let mut again = Vec::new();
        for u in uris {
            let Ok(u) = pres::checked_sip_uri(&u) else {
                continue;
            };
            let found = self.subs.iter().position(|s| {
                matches!(&s.kind, SubKind::Presence { uris, .. } if uris.iter().any(|x| x.eq_ignore_ascii_case(&u)))
            });
            match found {
                Some(i) if !again.contains(&i) => again.push(i),
                Some(_) => {}
                None if self.watched.len() < MAX_WATCHED
                    && !self.watched.iter().any(|w| w.eq_ignore_ascii_case(&u)) =>
                {
                    self.watched.push(u.clone());
                    new.push(u);
                }
                None => {}
            }
        }
        for i in again {
            let has_dialog = self.subs.get(i).is_some_and(|s| s.dialog.is_some());
            if has_dialog {
                self.refresh(i, now, out);
            }
            // Without a dialog the subscription is being set up or retried, with the context.
        }
        self.add_presence_subscriptions(new, now, out);
    }

    /// PR-53: the subscribers that made the user their delegate; reported when the list changes,
    /// and their presence is watched like a contact's.
    fn on_delegators(&mut self, list: &[pres::Subscriber], now: u64, out: &mut Vec<Output>) {
        let mut bosses: Vec<(String, String)> = list
            .iter()
            .filter(|s| s.delegator)
            .map(|s| (s.uri.clone(), s.name.clone()))
            .collect();
        bosses.sort();
        bosses.dedup();
        if self.delegators.as_ref() == Some(&bosses) {
            return;
        }
        let subscribed = self.subscribed_presence_uris();
        let new: Vec<String> = bosses
            .iter()
            .map(|(u, _)| u.clone())
            .filter(|u| {
                !subscribed.iter().any(|w| w.eq_ignore_ascii_case(u))
                    && !self.watched.iter().any(|w| w.eq_ignore_ascii_case(u))
            })
            .collect();
        out.push(Output::Event(Event::Delegators(bosses.clone())));
        self.delegators = Some(bosses);
        let mut add = Vec::new();
        for u in new {
            if self.watched.len() < MAX_WATCHED {
                self.watched.push(u.clone());
                add.push(u);
            }
        }
        self.add_presence_subscriptions(add, now, out);
    }

    /// `SetDelegate` (PR-21): setDelegates at the list's current version; without a known list
    /// version the server corrects it with a 409 (retried once).
    fn set_delegate(&mut self, uri: &str, add: bool, now: u64, out: &mut Vec<Output>) {
        let version = self.delegates.as_ref().map(|d| d.version).unwrap_or(0);
        let body = match pres::set_delegate_body(version, uri, add) {
            Ok(b) => b,
            Err(_) => {
                out.push(Output::Event(Event::Notice(
                    "not a usable SIP address".into(),
                )));
                return;
            }
        };
        let aor = self.cfg.aor.clone();
        let mut m = self.request("SERVICE", &aor, &aor);
        m.push_header("Content-Type", pres::SET_DELEGATE_TYPE);
        m.body = body.into_bytes();
        self.send_request(
            m,
            Purpose::SetDelegate {
                uri: uri.to_string(),
                add,
            },
            now,
            out,
        );
    }

    /// RE-50: the routing preamble into the routing category (private, [MS-PRES] §2.2.2.7.7).
    fn publish_routing(&mut self, rules: pres::Forwarding, now: u64, out: &mut Vec<Output>) {
        let body = pres::publish_routing_body(&self.cfg.aor, &rules, self.routing_versions);
        let body = match body {
            Ok(b) => b,
            Err(e) => {
                out.push(Output::Event(Event::Notice(format!(
                    "forwarding not usable ({e:?})"
                ))));
                return;
            }
        };
        let aor = self.cfg.aor.clone();
        let mut m = self.request("SERVICE", &aor, &aor);
        m.push_header("Content-Type", "application/msrtc-category-publish+xml");
        m.body = body.into_bytes();
        self.send_request(m, Purpose::PublishRouting(Box::new(rules)), now, out);
    }

    /// Function 16: the changed calendar publications (`presence::calendar`).
    fn publish_calendar(&mut self, cal: pres::calendar::Calendar, now: u64, out: &mut Vec<Output>) {
        let slots = pres::calendar::slots(&cal, &self.calendar);
        if slots.is_empty() {
            return;
        }
        let endpoint = self.reg.instance().to_string();
        let body = match pres::calendar::publish_body(
            &self.cfg.aor,
            &endpoint,
            &cal,
            &self.calendar,
            &slots,
            &self.calendar_versions,
        ) {
            Ok(b) => b,
            Err(e) => {
                out.push(Output::Event(Event::Notice(format!(
                    "calendar state not published ({e:?})"
                ))));
                return;
            }
        };
        let aor = self.cfg.aor.clone();
        let mut m = self.request("SERVICE", &aor, &aor);
        m.push_header("Content-Type", "application/msrtc-category-publish+xml");
        m.body = body.into_bytes();
        self.send_request(m, Purpose::PublishCalendar(Box::new(cal)), now, out);
    }

    fn publish_status(&mut self, status: pres::UserStatus, now: u64, out: &mut Vec<Output>) {
        let endpoint = self.reg.instance().to_string();
        let Ok(body) =
            pres::publish_state_body(&self.cfg.aor, status, self.status_versions, Some(&endpoint))
        else {
            return;
        };
        let aor = self.cfg.aor.clone();
        let mut m = self.request("SERVICE", &aor, &aor);
        m.push_header("Content-Type", "application/msrtc-category-publish+xml");
        m.body = body.into_bytes();
        self.send_request(m, Purpose::PublishStatus(status), now, out);
    }

    fn reset_status(&mut self, now: u64, out: &mut Vec<Output>) {
        let endpoint = self.reg.instance().to_string();
        let Ok(body) = pres::clear_state_body(&self.cfg.aor, self.status_versions, Some(&endpoint))
        else {
            return;
        };
        let aor = self.cfg.aor.clone();
        let mut m = self.request("SERVICE", &aor, &aor);
        m.push_header("Content-Type", "application/msrtc-category-publish+xml");
        m.body = body.into_bytes();
        self.send_request(m, Purpose::ResetStatus, now, out);
    }

    /// Publishes the picture choice when it differs from the picture card (no card: shown). Waits
    /// for the first self document, which says whether a card exists and at which versions.
    fn apply_picture(&mut self, now: u64, out: &mut Vec<Output>) {
        let Some(want) = self.picture_wanted else {
            return;
        };
        if !self.registered || !self.self_seen {
            return;
        }
        let shown = self
            .picture_card
            .as_ref()
            .is_none_or(|c| c.shown != Some(false));
        if shown == want {
            return;
        }
        let versions = self
            .picture_card
            .as_ref()
            .map(|c| c.versions.clone())
            .unwrap_or_default();
        let Ok(body) = pres::publish_picture_body(&self.cfg.aor, want, &versions) else {
            return;
        };
        // Published once per choice; the self document then reports the new card.
        self.picture_wanted = None;
        let aor = self.cfg.aor.clone();
        let mut m = self.request("SERVICE", &aor, &aor);
        m.push_header("Content-Type", "application/msrtc-category-publish+xml");
        m.body = body.into_bytes();
        self.send_request(m, Purpose::PublishPicture, now, out);
    }

    fn publish_note(&mut self, note: Option<&str>, now: u64, out: &mut Vec<Output>) {
        let Ok(body) = pres::publish_note_body(&self.cfg.aor, note, self.note_versions) else {
            return;
        };
        let present = note.is_some_and(|n| !pres::printable(n).trim().is_empty());
        self.last_note = note.map(str::to_string);
        let aor = self.cfg.aor.clone();
        let mut m = self.request("SERVICE", &aor, &aor);
        m.push_header("Content-Type", "application/msrtc-category-publish+xml");
        m.body = body.into_bytes();
        self.send_request(m, Purpose::PublishNote(present), now, out);
    }

    // ----- subscriptions -------------------------------------------------------------------

    fn subscribe(&mut self, index: usize, now: u64, out: &mut Vec<Output>) {
        let Some(sub) = self.subs.get(index).cloned() else {
            return;
        };
        let aor = self.cfg.aor.clone();
        let m = match &sub.kind {
            SubKind::ContactList => {
                let mut m = self.request("SUBSCRIBE", &aor, &aor);
                pres::contacts_headers(&mut m, false);
                if self.ucs {
                    pres::ucs_headers(&mut m);
                }
                m
            }
            SubKind::SelfRoaming => {
                let mut m = self.request("SUBSCRIBE", &aor, &aor);
                pres::self_subscribe(&mut m);
                m
            }
            SubKind::Presence {
                target,
                uris,
                single,
            } => {
                let to = if *single { target.clone() } else { aor.clone() };
                let mut m = self.request("SUBSCRIBE", target, &to);
                if *single {
                    pres::single_headers(&mut m, false);
                } else {
                    pres::batch_headers(&mut m, false);
                }
                let mut id = [0u8; 4];
                self.reg.fill_random(&mut id);
                let delegates = self.delegate_uris();
                match pres::batch_body(
                    &aor,
                    uris,
                    u32::from_be_bytes(id) & 0x7fff_ffff,
                    true,
                    &delegates,
                ) {
                    Ok(b) => m.body = b.into_bytes(),
                    Err(_) => return,
                }
                m
            }
        };
        if let Some(s) = self.subs.get_mut(index) {
            s.retry_at = None;
        }
        self.send_request(m, Purpose::Subscribe(index), now, out);
    }

    fn refresh(&mut self, index: usize, now: u64, out: &mut Vec<Output>) {
        let Some(sub) = self.subs.get_mut(index) else {
            return;
        };
        let Some(mut d) = sub.dialog.take() else {
            return;
        };
        let mut m = d.request("SUBSCRIBE");
        let kind = sub.kind.clone();
        sub.dialog = Some(d);
        sub.refresh_at = None;
        self.complete(&mut m);
        match &kind {
            SubKind::ContactList => {
                m.push_header("Event", "vnd-microsoft-roaming-contacts");
                m.push_header("Accept", "application/vnd-microsoft-roaming-contacts+xml");
                if self.ucs {
                    pres::ucs_headers(&mut m);
                }
            }
            SubKind::SelfRoaming => pres::self_subscribe(&mut m),
            SubKind::Presence { uris, single, .. } => {
                m.push_header("Event", "presence");
                m.push_header("Accept", "application/msrtc-event-categories+xml, application/rlmi+xml, multipart/related");
                if !*single {
                    m.push_header("Require", "adhoclist, categoryList");
                    m.push_header("Supported", "eventlist");
                }
                m.push_header("Content-Type", "application/msrtc-adrl-categorylist+xml");
                let mut id = [0u8; 4];
                self.reg.fill_random(&mut id);
                let delegates = self.delegate_uris();
                if let Ok(b) = pres::batch_body(
                    &self.cfg.aor,
                    uris,
                    u32::from_be_bytes(id) & 0x7fff_ffff,
                    true,
                    &delegates,
                ) {
                    m.body = b.into_bytes();
                }
            }
        }
        self.send_request(m, Purpose::Refresh(index), now, out);
    }

    fn schedule_retry(&mut self, index: usize, now: u64) {
        if let Some(s) = self.subs.get_mut(index) {
            s.dialog = None;
            s.refresh_at = None;
            s.retry_at = Some(now + RESUBSCRIBE_DELAY);
        }
    }

    /// A 2xx to a SUBSCRIBE: dialog, refresh time, piggybacked document (SIP-04).
    fn on_subscribed(
        &mut self,
        index: usize,
        req: &Message,
        resp: &Message,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let expires = expires_of(resp).unwrap_or(0);
        if let Some(s) = self.subs.get_mut(index) {
            if s.dialog.is_none() {
                s.dialog = Dialog::from_response(req, resp).ok();
            }
            s.refresh_at = (expires > 0).then(|| now + (expires * 4 / 5).max(1));
        }
        if !resp.body.is_empty() {
            self.on_document(index, resp, now, out);
        }
        if expires == 0 {
            self.schedule_retry(index, now);
        }
    }

    fn on_document(&mut self, index: usize, m: &Message, now: u64, out: &mut Vec<Output>) {
        let Some(kind) = self.subs.get(index).map(|s| s.kind.clone()) else {
            return;
        };
        match kind {
            SubKind::ContactList => {
                if let Ok(body) = std::str::from_utf8(&m.body) {
                    self.on_contact_document(index, body, now, out);
                }
            }
            SubKind::SelfRoaming => {
                let Ok(body) = std::str::from_utf8(&m.body) else {
                    return;
                };
                match pres::parse_self_routing(body) {
                    Ok(r) => self.on_self_routing(r, out),
                    Err(e) => out.push(Output::Event(Event::Notice(format!(
                        "unusable self document ({e:?})"
                    )))),
                }
                if let Ok(Some(d)) = pres::parse_delegates(body) {
                    self.on_delegates(d, now, out);
                }
                if let Ok(Some(card)) = pres::parse_self_picture_card(body) {
                    if self.picture_card.as_ref() != Some(&card) {
                        out.push(Output::Event(Event::OwnPictureCard(card.clone())));
                        self.picture_card = Some(card);
                    }
                }
                self.self_seen = true;
                self.apply_picture(now, out);
                if let Ok(Some(c)) = pres::parse_containers(body) {
                    let before = self.relationships();
                    self.on_containers(c);
                    let after = self.relationships();
                    if after != before || !self.relationships_told {
                        self.relationships_told = true;
                        out.push(Output::Event(Event::Relationships(after)));
                    }
                } else if self.containers.is_none() {
                    // The first self document without containers: the user has none yet.
                    self.containers = Some(BTreeMap::new());
                }
                self.apply_manifest(now, out);
                if let Ok(Some(l)) = pres::parse_subscribers(body) {
                    self.on_delegators(&l, now, out);
                    self.on_subscribers(l, now, out);
                }
            }
            SubKind::Presence { .. } => match pres::parse_batch(m) {
                Ok((states, contacts)) => {
                    for c in contacts {
                        out.push(Output::Event(Event::Presence(c)));
                    }
                    self.on_resource_states(states, now, out);
                }
                Err(e) => out.push(Output::Event(Event::Notice(format!(
                    "unusable presence document ({e:?})"
                )))),
            },
        }
    }

    fn resubscribe_now(&mut self, index: usize, now: u64, out: &mut Vec<Output>) {
        if let Some(s) = self.subs.get_mut(index) {
            s.dialog = None;
            s.refresh_at = None;
        }
        self.subscribe(index, now, out);
    }

    /// The contact list changed: one batch subscription per 100 contacts to the own AOR.
    /// The addresses of the current presence subscriptions.
    fn subscribed_presence_uris(&self) -> Vec<String> {
        self.subs
            .iter()
            .filter_map(|s| match &s.kind {
                SubKind::Presence { uris, .. } => Some(uris.iter().cloned()),
                _ => None,
            })
            .flatten()
            .collect()
    }

    /// Batch subscriptions for further addresses, next to the existing ones.
    fn add_presence_subscriptions(&mut self, uris: Vec<String>, now: u64, out: &mut Vec<Output>) {
        let aor = self.cfg.aor.clone();
        for chunk in uris.chunks(pres::MAX_BATCH) {
            if self.subs.len() >= MAX_SUBSCRIPTIONS {
                break;
            }
            self.subs.push(Subscription {
                kind: SubKind::Presence {
                    target: aor.clone(),
                    uris: chunk.to_vec(),
                    single: false,
                },
                dialog: None,
                refresh_at: None,
                retry_at: None,
            });
            let i = self.subs.len() - 1;
            self.subscribe(i, now, out);
        }
    }

    fn replace_presence_subscriptions(
        &mut self,
        uris: Vec<String>,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        // The same addresses as subscribed already (the contact list came again, e.g. from
        // Exchange and from the server): nothing to change – a teardown would only bring late
        // answers to ended dialogs (481).
        {
            let mut want: Vec<String> = uris.iter().map(|u| u.to_ascii_lowercase()).collect();
            for w in &self.watched {
                want.push(w.to_ascii_lowercase());
            }
            want.sort();
            want.dedup();
            let mut have: Vec<String> = self
                .subscribed_presence_uris()
                .iter()
                .map(|u| u.to_ascii_lowercase())
                .collect();
            have.sort();
            have.dedup();
            if !have.is_empty() && want == have {
                return;
            }
        }
        // Existing presence subscriptions are ended (RFC 3265 §3.3.4) and replaced. They come
        // after the contact list and the self subscription; transactions of removed or shifted
        // indices are dropped.
        let old: Vec<usize> = (0..self.subs.len())
            .filter(|i| {
                matches!(
                    self.subs.get(*i).map(|s| &s.kind),
                    Some(SubKind::Presence { .. })
                )
            })
            .collect();
        for i in old.iter().rev() {
            self.unsubscribe(*i, now, out);
            self.subs.remove(*i);
        }
        if let Some(first) = old.first().copied() {
            self.pending.retain(|_, p| {
                !matches!(p.purpose, Purpose::Subscribe(i) | Purpose::Refresh(i) if i >= first)
            });
        }
        // The watched addresses go with the contact list's.
        let mut uris = uris;
        for w in &self.watched {
            if !uris.contains(w) {
                uris.push(w.clone());
            }
        }
        let aor = self.cfg.aor.clone();
        for chunk in uris.chunks(pres::MAX_BATCH) {
            if self.subs.len() >= MAX_SUBSCRIPTIONS {
                break;
            }
            self.subs.push(Subscription {
                kind: SubKind::Presence {
                    target: aor.clone(),
                    uris: chunk.to_vec(),
                    single: false,
                },
                dialog: None,
                refresh_at: None,
                retry_at: None,
            });
            let i = self.subs.len() - 1;
            self.subscribe(i, now, out);
        }
    }

    /// RLMI states: follow `resubscribe` to the pool or with single subscriptions
    /// (§3.4.5.1.3.1); report everything else.
    fn on_resource_states(
        &mut self,
        states: Vec<pres::ResourceState>,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let mut pools: Vec<(String, Vec<String>)> = Vec::new();
        for st in states {
            if st.state == "active" || st.state == "pending" {
                continue;
            }
            let Ok(uri) = pres::checked_sip_uri(&st.uri) else {
                continue;
            };
            if st.state == "resubscribe" {
                match st.pool_fqdn {
                    Some(pool) => match pools.iter_mut().find(|(p, _)| *p == pool) {
                        Some((_, v)) => v.push(uri),
                        None => pools.push((pool, vec![uri])),
                    },
                    None => self.add_presence_sub(uri.clone(), vec![uri], true, now, out),
                }
            } else {
                out.push(Output::Event(Event::PresenceUnavailable {
                    uri,
                    state: st.state,
                }));
            }
        }
        for (pool, uris) in pools {
            for chunk in uris.chunks(pres::MAX_BATCH) {
                self.add_presence_sub(pool.clone(), chunk.to_vec(), false, now, out);
            }
        }
    }

    fn add_presence_sub(
        &mut self,
        target: String,
        uris: Vec<String>,
        single: bool,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let exists = self.subs.iter().any(|s| matches!(&s.kind, SubKind::Presence { target: t, uris: u, .. } if *t == target && *u == uris));
        if exists || self.subs.len() >= MAX_SUBSCRIPTIONS {
            return;
        }
        self.subs.push(Subscription {
            kind: SubKind::Presence {
                target,
                uris,
                single,
            },
            dialog: None,
            refresh_at: None,
            retry_at: None,
        });
        let i = self.subs.len() - 1;
        self.subscribe(i, now, out);
    }

    fn unsubscribe(&mut self, index: usize, now: u64, out: &mut Vec<Output>) {
        let Some(sub) = self.subs.get_mut(index) else {
            return;
        };
        let Some(mut d) = sub.dialog.take() else {
            return;
        };
        let event = match sub.kind {
            SubKind::ContactList => "vnd-microsoft-roaming-contacts",
            SubKind::SelfRoaming => pres::ROAMING_SELF_EVENT,
            SubKind::Presence { .. } => "presence",
        };
        let mut m = d.request("SUBSCRIBE");
        self.complete(&mut m);
        m.push_header("Event", event);
        m.push_header("Expires", "0");
        self.send_request(m, Purpose::Ignore, now, out);
    }

    /// A NOTIFY in one of our subscription dialogs (RFC 3265 §3.2.4; SIP-02).
    fn on_notify(&mut self, index: usize, req: &Message, now: u64, out: &mut Vec<Output>) {
        let ok = response_to(req, 200, "OK");
        self.send_plain(ok, now, out);
        if !req.body.is_empty() {
            self.on_document(index, req, now, out);
        }
        let state = header_token(req, "subscription-state").unwrap_or_default();
        if state == "terminated" && !self.contacts_moved_by(index, req, out) {
            self.schedule_retry(index, now);
        }
    }

    /// PR-51 (§4.14.2, p. 198): a contact list (BE)NOTIFY that ends the subscription with 2186 –
    /// the list moved to Exchange. Returns whether it did.
    fn contacts_moved_by(&mut self, index: usize, req: &Message, out: &mut Vec<Output>) -> bool {
        let contacts = matches!(
            self.subs.get(index).map(|s| &s.kind),
            Some(SubKind::ContactList)
        );
        let terminated = header_token(req, "subscription-state").as_deref() == Some("terminated");
        let moved = contacts
            && terminated
            && self.ucs
            && commscraft_ocer::Diagnostic::from_message(req).is_some_and(|d| d.id == 2186);
        if moved {
            self.on_contacts_moved(index, out);
        }
        moved
    }

    // ----- conversations -------------------------------------------------------------------

    fn start_conversation(
        &mut self,
        to: &str,
        first: Option<String>,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let Ok(peer) = pres::checked_sip_uri(to) else {
            out.push(Output::Event(Event::Notice(
                "not a usable SIP address".into(),
            )));
            return;
        };
        if self.convs.len() >= MAX_CONVERSATIONS {
            out.push(Output::Event(Event::Notice(
                "too many open conversations".into(),
            )));
            return;
        }
        let id = self.next_conv;
        self.next_conv = self.next_conv.wrapping_add(1).max(1);
        let mut m = self.request("INVITE", &peer, &peer);
        if let Some(text) = &first {
            im::first_message_header(&mut m, text);
        }
        im::invite_body(&mut m, self.cfg.local_ip, false);
        self.convs.insert(
            id,
            Conversation {
                peer,
                dialog: None,
                queue: first.into_iter().collect(),
                group: None,
                timer: None,
                html: false,
                rtf: false,
                urgent: false,
            },
        );
        self.send_request(m, Purpose::Invite(id), now, out);
        if let Some(p) = self
            .pending
            .values_mut()
            .find(|p| p.purpose == Purpose::Invite(id))
        {
            // An INVITE may ring longer than a transaction (RFC 3261 §13.3.1.1, timer C ≥ 3 min).
            p.deadline = now + 180;
        }
    }

    fn send_text(&mut self, id: ConversationId, text: String, now: u64, out: &mut Vec<Output>) {
        let Some(c) = self.convs.get_mut(&id) else {
            return;
        };
        let Some(mut d) = c.dialog.take() else {
            c.queue.push(text);
            return;
        };
        let urgent = c.urgent;
        // A colour reaches the Windows client only in Rich Text Format; bold, italic and
        // underline in either form.
        let msg = if c.rtf && !self.message_style.is_plain() {
            im::message_rtf(
                &mut d,
                &im::html::to_rtf(&im::printable(&text), &self.message_style),
            )
        } else if c.html && !self.message_style.is_plain() {
            im::message_html(
                &mut d,
                &im::html::to_html(&im::printable(&text), &self.message_style),
            )
        } else {
            im::message(&mut d, &text)
        };
        c.dialog = Some(d);
        match msg {
            Ok(mut m) => {
                if urgent {
                    im::mark_urgent(&mut m);
                }
                self.complete(&mut m);
                self.send_request(m, Purpose::Message(id), now, out);
            }
            Err(e) => out.push(Output::Event(Event::Notice(format!(
                "message not sent ({e:?})"
            )))),
        }
    }

    fn in_dialog(
        &mut self,
        id: ConversationId,
        f: impl FnOnce(&mut Dialog) -> Message,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let Some(c) = self.convs.get_mut(&id) else {
            return;
        };
        let Some(mut d) = c.dialog.take() else { return };
        let mut m = f(&mut d);
        c.dialog = Some(d);
        self.complete(&mut m);
        self.send_request(m, Purpose::Ignore, now, out);
    }

    /// An INVITE of a peer (out of dialog): accept IM sessions, refuse everything else.
    fn on_invite(&mut self, req: &Message, now: u64, out: &mut Vec<Output>) {
        if self.invite_is_blocked(req) {
            // The same answer as the server's block flag ([MS-SIPRE] §3.9.5.2, step 1).
            let r = response_to(req, 480, "Temporarily Unavailable");
            self.send_plain(r, now, out);
            return;
        }
        if header_token(req, "Content-Type").as_deref() == Some(conf::INVITATION_TYPE) {
            self.on_invitation(req, now, out);
            return;
        }
        if let Some((offer, file, request)) = file::incoming(req) {
            self.on_incoming_file(req, offer, file, request, now, out);
            return;
        }
        if let Some((offer, _)) = call::screen_sdp_part(req) {
            let _ = self.on_incoming_call(req, offer, call::Incoming::Screen, now, out);
            return;
        }
        if let Some(offer) = call::audio_sdp(req) {
            let _ = self.on_incoming_call(req, offer, call::Incoming::Audio, now, out);
            return;
        }
        if let Some((offer, _)) = call::rdp_sdp_part(req) {
            let _ = self.on_incoming_call(req, offer, call::Incoming::Rdp, now, out);
            return;
        }
        let is_sdp = header_token(req, "Content-Type").as_deref() == Some("application/sdp");
        if !is_sdp || im::check_sdp(&req.body).is_err() {
            // Audio/video and other sessions come with M3; 488 = not acceptable here.
            let r = response_to(req, 488, "Not Acceptable Here");
            self.send_plain(r, now, out);
            return;
        }
        if self.convs.len() >= MAX_CONVERSATIONS {
            let r = response_to(req, 486, "Busy Here");
            self.send_plain(r, now, out);
            return;
        }
        let tag = self.hex(5);
        let Ok(dialog) = Dialog::from_request(req, &tag) else {
            let r = response_to(req, 400, "Bad Request");
            self.send_plain(r, now, out);
            return;
        };
        let group = Self::dialed_out_group(req);
        let peer = match &group {
            Some(g) => g.focus.clone().unwrap_or_default(),
            None => dialog.remote_uri.clone(),
        };
        let mut ok = response_to(req, 200, "OK");
        for h in ok.headers.iter_mut().filter(|h| h.name == "To") {
            h.value = format!("{};tag={tag}", h.value);
        }
        for rr in req.header_values("Record-Route") {
            ok.push_header("Record-Route", rr);
        }
        ok.push_header("Contact", &format!("<{}>", self.gruu));
        // CI-03: ms-sender, so that the IM MCU tells us the sender of every message.
        ok.push_header("Supported", "ms-sender");
        // RFC 4028 §9: confirm the session timer of the offer.
        let timer = group::our_session_timer(req, false, now);
        if let Some(se) = req.single("Session-Expires").ok().flatten() {
            let refresher = if timer.is_some() { "uas" } else { "uac" };
            if let Some(n) = se.split(';').next().map(str::trim) {
                if n.parse::<u64>().is_ok() {
                    ok.push_header("Session-Expires", &format!("{n};refresher={refresher}"));
                    ok.push_header("Require", "timer");
                }
            }
        }
        ok.push_header("Content-Type", "application/sdp");
        ok.body = im::sdp(self.cfg.local_ip, group.is_some()).into_bytes();
        self.send_plain(ok, now, out);
        let id = self.next_conv;
        self.next_conv = self.next_conv.wrapping_add(1).max(1);
        self.convs.insert(
            id,
            Conversation {
                peer: peer.clone(),
                dialog: Some(dialog),
                queue: Vec::new(),
                group: group.map(Box::new),
                timer,
                html: im::accepts_html(&req.body),
                rtf: im::accepts_rtf(&req.body),
                urgent: false,
            },
        );
        out.push(Output::Event(Event::ConversationStarted {
            conversation: id,
            peer,
            incoming: true,
        }));
        // CI-13: the IM MCU dialled out to us; join the focus of the same conference too, for
        // the roster (participants, the A/V MCU for conference audio). Only if the announced
        // focus belongs to the calling MCU's conference.
        let focus = self
            .convs
            .get(&id)
            .and_then(|c| c.group.as_ref())
            .and_then(|g| g.focus.clone());
        let mcu = self
            .convs
            .get(&id)
            .and_then(|c| c.dialog.as_ref())
            .map(|d| d.remote_uri.clone());
        if let (Some(focus), Some(mcu)) = (focus, mcu) {
            if conf::same_conference(&focus, &mcu) {
                self.join_focus(id, now, out);
            }
        }
    }

    fn on_conversation_request(
        &mut self,
        id: ConversationId,
        req: &Message,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        if req.method().is_some_and(|m| m.eq_ignore_ascii_case("ACK")) {
            return;
        }
        if req
            .method()
            .is_some_and(|m| m.eq_ignore_ascii_case("UPDATE"))
        {
            // Session refresh by the peer (RFC 4028).
            let mut r = response_to(req, 200, "OK");
            r.push_header("Supported", "timer");
            self.send_plain(r, now, out);
            return;
        }
        let is_group = self.convs.get(&id).is_some_and(|c| c.group.is_some());
        let (incoming, answer) = im::handle_request(req);
        self.send_plain(answer, now, out);
        match incoming {
            im::Incoming::Text(text) => {
                let sender = if is_group {
                    req.single("Ms-Sender")
                        .ok()
                        .flatten()
                        .and_then(conf::ms_sender)
                        .map(|(_, uri)| uri)
                } else {
                    None
                };
                out.push(Output::Event(Event::Text {
                    conversation: id,
                    sender,
                    text,
                    spans: Vec::new(),
                    urgent: im::is_urgent(req),
                }))
            }
            im::Incoming::Formatted(spans) => {
                let sender = if is_group {
                    req.single("Ms-Sender")
                        .ok()
                        .flatten()
                        .and_then(conf::ms_sender)
                        .map(|(_, uri)| uri)
                } else {
                    None
                };
                out.push(Output::Event(Event::Text {
                    conversation: id,
                    sender,
                    text: im::printable(&im::html::plain(&spans)),
                    spans,
                    urgent: im::is_urgent(req),
                }))
            }
            im::Incoming::Typing(typing) => out.push(Output::Event(Event::Typing {
                conversation: id,
                typing,
            })),
            im::Incoming::Bye => {
                if is_group {
                    // The IM MCU ended the session (ejection or end, CI-09): leave the conference.
                    if let Some(c) = self.convs.get_mut(&id) {
                        c.dialog = None;
                    }
                    self.leave_group(id, now, out, true);
                } else {
                    self.convs.remove(&id);
                    out.push(Output::Event(Event::ConversationEnded { conversation: id }));
                }
            }
            im::Incoming::Refused(_) => {}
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
            } => self.share_conference_screen(conversation, *video, policy, now, &mut out),
            Command::ShareConferenceRdp {
                conversation,
                local,
                policy,
            } => self.share_conference_rdp(conversation, *local, policy, now, &mut out),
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

    fn on_response(&mut self, resp: &Message, now: u64, out: &mut Vec<Output>) {
        let (Ok(Some(call_id)), Ok(Some(cseq))) = (resp.call_id(), resp.cseq()) else {
            return;
        };
        let key = (call_id.to_string(), cseq.number);
        let Some(code) = resp.status_code() else {
            return;
        };
        // Issue #70 / RFC 3261 §17.1.3: a response belongs to a client transaction only with the
        // same top Via branch, CSeq method and From tag as the request.
        if !self
            .pending
            .get(&key)
            .is_some_and(|p| same_transaction(&p.request, resp, cseq.method))
        {
            return;
        }
        if code < 200 {
            if let Some((purpose, request)) = self
                .pending
                .get(&key)
                .map(|p| (p.purpose.clone(), p.request.clone()))
            {
                // ER-04: progress reports (e.g. 101) of an INVITE, kept for a report.
                if request.method() == Some("INVITE") {
                    if let Some(v) = resp.header_values("ms-diagnostics").next() {
                        if self.progress_diagnostics.contains_key(&key)
                            || self.progress_diagnostics.len() < MAX_PROGRESS_CALLS
                        {
                            let list = self.progress_diagnostics.entry(key.clone()).or_default();
                            if list.len() < commscraft_ocer::MAX_PROGRESS {
                                list.push(v.chars().take(commscraft_ocer::MAX_HEADER).collect());
                            }
                        }
                    }
                }
                self.on_call_provisional(&purpose, &request, resp, now, out);
            }
            return;
        }
        let progress = self.progress_diagnostics.remove(&key).unwrap_or_default();
        let Some(p) = self.pending.remove(&key) else {
            return;
        };
        if (200..300).contains(&code) {
            self.on_success(p, resp, now, out);
        } else {
            if p.request.method() == Some("INVITE") {
                let ack = im::ack_for_failure(&p.request, resp);
                self.send_plain(ack, now, out);
            }
            if p.purpose == Purpose::ReportError {
                // ER-05: whether the server takes further reports.
                let diag = commscraft_ocer::Diagnostic::from_message(resp);
                let retry = resp.single("Retry-After").ok().flatten().is_some();
                self.report_errors = commscraft_ocer::keep_reporting(code, retry, diag.as_ref());
                return;
            }
            // Failures the session handles itself are not reported to the user: ending a
            // subscription (`Ignore`) and a subscription the server no longer knows (481, it
            // subscribes again at once).
            let handled = p.purpose == Purpose::Ignore
                || (code == 481
                    && matches!(p.purpose, Purpose::Subscribe(_) | Purpose::Refresh(_)));
            // A 409 the session retries with the server's current version (PR-05) is handled
            // too: only a conflict it gives up on reaches the user.
            if code == 409 {
                if let Some(retry) = self.on_conflict(&p, resp) {
                    match retry {
                        Purpose::PublishEndpoint => self.publish_endpoint(now, out),
                        Purpose::PublishPhoneState(a) => {
                            // Only if it is still what should be published.
                            if a == self.phone_state {
                                self.publish_phone_state(a, now, out)
                            }
                        }
                        Purpose::PublishStatus(s) => self.publish_status(s, now, out),
                        Purpose::PublishCalendar(c) => self.publish_calendar(*c, now, out),
                        Purpose::PublishRouting(f) => self.publish_routing(*f, now, out),
                        Purpose::SetDelegate { uri, add } => self.set_delegate(&uri, add, now, out),
                        Purpose::PublishBlock => self.publish_block(now, out),
                        Purpose::ResetStatus => self.reset_status(now, out),
                        Purpose::PublishNote(_) => {
                            let note = self.last_note.clone();
                            self.publish_note(note.as_deref(), now, out)
                        }
                        _ => {}
                    }
                    return;
                }
            }
            if !handled {
                self.on_diagnostics(&p.request, resp, code, progress, now, out);
            }
            // PV-11: an error response of the focus factory may carry the C3P answer with the
            // reason (example §4.3: 404 with conferenceDoesNotExist).
            if let Purpose::Schedule(op) = &p.purpose {
                if !resp.body.is_empty() {
                    self.on_schedule_answer(op.clone(), &resp.body, now, out);
                    return;
                }
            }
            // PR-51 (§4.14.3.1, pp. 199–200): 488 with 2165 – the list is in Exchange.
            if let Purpose::Subscribe(i) | Purpose::Refresh(i) = p.purpose {
                let contacts = matches!(
                    self.subs.get(i).map(|s| &s.kind),
                    Some(SubKind::ContactList)
                );
                let in_exchange = code == 488
                    && commscraft_ocer::Diagnostic::from_message(resp)
                        .is_some_and(|d| d.id == 2165);
                if contacts && in_exchange && self.ucs {
                    self.on_contacts_moved(i, out);
                    return;
                }
            }
            if let Purpose::E2eeContent(id, tries) = p.purpose {
                let retry = e2ee::retry_after(resp);
                self.e2ee_content_refused(id, tries, &p.request.body, code, retry, now, out);
                return;
            }
            self.on_failure(p, code, now, out);
        }
    }

    /// Function 46: the diagnostics of a failed request are shown (ER-01, ER-07); a failed
    /// INVITE that the server explains is reported to it with its progress reports (ER-04),
    /// unless the peer simply did not take the call or the server takes no reports any more
    /// (ER-05).
    fn on_diagnostics(
        &mut self,
        request: &Message,
        resp: &Message,
        code: u16,
        progress: Vec<String>,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let method = request.method().unwrap_or("").to_string();
        let raw = resp.header_values("ms-diagnostics").next().map(|v| {
            v.chars()
                .take(commscraft_ocer::MAX_HEADER)
                .collect::<String>()
        });
        if let Some(d) = commscraft_ocer::Diagnostic::from_message(resp) {
            out.push(Output::Event(Event::Diagnostic {
                method: method.clone(),
                status: code,
                diagnostic: d,
            }));
        }
        // Only what the server explains: an INVITE without diagnostics, or one the peer simply
        // did not take (offline, busy, cancelled, declined), is not reported (design).
        if method != "INVITE"
            || raw.is_none()
            || matches!(code, 480 | 486 | 487 | 600 | 603)
            || !self.report_errors
        {
            return;
        }
        let tag = |v: Option<&str>| {
            v.and_then(|v| {
                v.split(';')
                    .find_map(|p| p.trim().strip_prefix("tag="))
                    .map(str::to_string)
            })
        };
        let uri = |v: Option<&str>| {
            v.and_then(|v| commscraft_sip_msg::parse_name_addr(v).ok())
                .map(|n| n.uri)
        };
        let report = commscraft_ocer::Report {
            from_uri: None,
            to_uri: uri(request.single("To").ok().flatten()),
            call_id: request.call_id().ok().flatten().unwrap_or("").to_string(),
            from_tag: tag(request.single("From").ok().flatten()),
            to_tag: tag(resp.single("To").ok().flatten()),
            request_type: method,
            content_type: request
                .single("Content-Type")
                .ok()
                .flatten()
                .map(str::to_string),
            response_code: code,
            diag_header: raw,
            progress,
        };
        let Ok(body) = commscraft_ocer::report_error_body(&report) else {
            return;
        };
        let aor = self.cfg.aor.clone();
        let mut m = self.request("SERVICE", &aor, &aor);
        m.push_header("Content-Type", commscraft_ocer::REPORT_ERROR_TYPE);
        m.body = body.into_bytes();
        self.send_request(m, Purpose::ReportError, now, out);
    }

    /// PR-05: a 409 with `curVersion` – remember the versions and retry once.
    fn on_conflict(&mut self, p: &Pending, resp: &Message) -> Option<Purpose> {
        // Issue #67: a server that keeps reporting new versions gets at most this many retries
        // until a publication succeeds.
        let slot = conflict_slot(&p.purpose)?;
        let used = self.conflict_retries.get_mut(slot)?;
        if *used >= MAX_CONFLICT_RETRIES {
            return None;
        }
        *used += 1;
        let body = std::str::from_utf8(&resp.body).ok()?;
        let conflicts = pres::parse_fault(body).ok()?;
        let target = match p.purpose {
            Purpose::PublishEndpoint => &mut self.endpoint_versions,
            Purpose::PublishPhoneState(_) => &mut self.phone_versions,
            Purpose::PublishStatus(_) | Purpose::ResetStatus => &mut self.status_versions[..],
            Purpose::PublishNote(_) => &mut self.note_versions[..],
            Purpose::PublishRouting(_) => &mut self.routing_versions[..],
            Purpose::PublishCalendar(ref c) => {
                // The fault's index counts the publications of this request (slots in order).
                let slots = pres::calendar::slots(c, &self.calendar);
                let mut changed = false;
                for f in conflicts {
                    let slot = slots.get((f.index as usize).saturating_sub(1));
                    if let Some(v) = slot.and_then(|s| self.calendar_versions.get_mut(*s)) {
                        if *v != f.cur_version {
                            *v = f.cur_version;
                            changed = true;
                        }
                    }
                }
                return changed.then(|| p.purpose.clone());
            }
            Purpose::PublishBlock => {
                let cur = conflicts.first()?.cur_version;
                if self.block_version == Some(cur) {
                    return None;
                }
                self.block_version = Some(cur);
                return Some(p.purpose.clone());
            }
            Purpose::SetDelegate { .. } => {
                // PR-21 / §2.2.2.10.4: one list version.
                let cur = conflicts.first()?.cur_version;
                let d = self.delegates.get_or_insert_with(pres::Delegates::default);
                if d.version == cur {
                    return None;
                }
                d.version = cur;
                return Some(p.purpose.clone());
            }
            _ => return None,
        };
        let mut changed = false;
        for c in conflicts {
            if let Some(v) = target.get_mut((c.index as usize).saturating_sub(1)) {
                if *v != c.cur_version {
                    *v = c.cur_version;
                    changed = true;
                }
            }
        }
        changed.then(|| p.purpose.clone())
    }

    fn on_success(&mut self, p: Pending, resp: &Message, now: u64, out: &mut Vec<Output>) {
        if let Some(used) = conflict_slot(&p.purpose).and_then(|i| self.conflict_retries.get_mut(i))
        {
            *used = 0;
        }
        match p.purpose {
            Purpose::Subscribe(i) | Purpose::Refresh(i) => {
                self.on_subscribed(i, &p.request, resp, now, out)
            }
            Purpose::PublishEndpoint => {
                self.endpoint_versions = self.endpoint_versions.map(|v| v + 1)
            }
            Purpose::PublishPhoneState(_) => {
                self.phone_versions = self.phone_versions.map(|v| v + 1)
            }
            Purpose::Provisioning => match prov::from_message(resp) {
                Ok(Some(p)) => {
                    self.container_manifest = p.container_manifest().cloned();
                    self.apply_manifest(now, out);
                    if let Some(g) = p.group("meetingPolicy") {
                        // A policy group comes as one instance of properties (RG-43).
                        let allow = g.get("AllowRecording").or_else(|| {
                            g.instances.first().and_then(|i| {
                                i.iter()
                                    .find(|(n, _)| n.eq_ignore_ascii_case("AllowRecording"))
                                    .map(|(_, v)| v.as_str())
                            })
                        });
                        self.recording_policy = allow.map(|v| v.eq_ignore_ascii_case("true"));
                    }
                    // Function 20: the persistent chat pool, when enabled ([MS-SIPREGE]
                    // §2.2.2.5.11, p. 71).
                    if let Some(g) = p.group("persistentChatConfiguration") {
                        let enabled = g
                            .get("EnablePersistentChat")
                            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
                        self.persistent_chat_pool = g
                            .get("DefaultPersistentChatPoolUri")
                            .filter(|_| enabled)
                            .and_then(|u| pres::checked_sip_uri(u.trim()).ok());
                    }
                    if let Some(g) = p.group("ServerConfiguration") {
                        let mut c = prov::ServerConfiguration::from_group(g, &self.user_domain());
                        if let Some(e) = p.group("endpointConfiguration") {
                            c.apply_endpoint_configuration(e);
                        }
                        self.focus_factory = c
                            .focus_factory_uri
                            .as_deref()
                            .and_then(|u| pres::checked_sip_uri(u).ok());
                        self.qos_uri = c
                            .qos_uri
                            .as_deref()
                            .and_then(|u| pres::checked_sip_uri(u).ok());
                        self.mras_uri = c
                            .mras_uri
                            .as_deref()
                            .and_then(|u| pres::checked_sip_uri(u).ok());
                        out.push(Output::Event(Event::Provisioned(Box::new(c))));
                        // AV-09: fetch relay credentials during bootstrap.
                        self.fetch_media_relay(now, out);
                    }
                }
                Ok(None) => out.push(Output::Event(Event::Notice(
                    "provisioning without document".into(),
                ))),
                Err(e) => out.push(Output::Event(Event::Notice(format!(
                    "unusable provisioning ({e:?})"
                )))),
            },
            Purpose::PublishCalendar(c) => {
                // A published instance has the next version; a deleted one starts again at 0.
                for slot in pres::calendar::slots(&c, &self.calendar) {
                    if let Some(v) = self.calendar_versions.get_mut(slot) {
                        *v = if pres::calendar::slot_present(&c, slot) {
                            *v + 1
                        } else {
                            0
                        };
                    }
                }
                self.calendar = *c;
            }
            Purpose::PublishStatus(s) => {
                self.status_versions = self.status_versions.map(|v| v + 1);
                out.push(Output::Event(Event::OwnStatus(s)));
            }
            // A removed publication starts again at version 0 (as for the calendar slots).
            // The aggregate then follows this endpoint's machine state, published as active
            // (3500; §3.8.5.1.2.2, inference while no calendar state is busier).
            Purpose::ResetStatus => {
                self.status_versions = [0; 2];
                out.push(Output::Event(Event::OwnStatus(pres::UserStatus::Online)));
            }
            // The self subscription reports the new card and its versions.
            Purpose::PublishPicture => {}
            Purpose::PublishNote(present) => {
                self.note_versions = if present {
                    self.note_versions.map(|v| v + 1)
                } else {
                    [0; 3]
                };
            }
            Purpose::ContactEdit => self.on_contact_edit_answered(resp, now, out),
            Purpose::SetMembers
            | Purpose::ManifestMembers
            | Purpose::ReportError
            | Purpose::AcknowledgeSubscriber => {}
            Purpose::PublishBlock => self.block_version = Some(self.block_version.unwrap_or(0) + 1),
            Purpose::SetDelegate { .. } => {
                // §2.2.2.10.3: the 200 carries the complete delegate list.
                if let Some(d) = std::str::from_utf8(&resp.body)
                    .ok()
                    .and_then(|b| pres::parse_delegates(b).ok().flatten())
                {
                    self.on_delegates(d, now, out);
                }
            }
            Purpose::PublishRouting(f) => {
                self.routing_versions = self.routing_versions.map(|v| v + 1);
                self.routing_rules = (*f).clone();
                self.routing_known = true;
                out.push(Output::Event(Event::Forwarding(*f)));
            }
            Purpose::Invite(id) => {
                let Some(c) = self.convs.get_mut(&id) else {
                    return;
                };
                let (Ok(d), Ok(())) = (
                    Dialog::from_response(&p.request, resp),
                    im::check_sdp(&resp.body),
                ) else {
                    out.push(Output::Event(Event::ConversationFailed {
                        conversation: id,
                        status: 488,
                    }));
                    return;
                };
                let peer = c.peer.clone();
                let queue = std::mem::take(&mut c.queue);
                c.dialog = Some(d.clone());
                c.html = im::accepts_html(&resp.body);
                c.rtf = im::accepts_rtf(&resp.body);
                c.timer = group::our_session_timer(resp, true, now);
                let is_group = c.group.is_some();
                let invite_cseq = p.request.cseq().ok().flatten().map_or(1, |x| x.number);
                let mut ack = im::ack_for_2xx(&d, invite_cseq);
                self.complete(&mut ack);
                self.send_plain(ack, now, out);
                out.push(Output::Event(Event::ConversationStarted {
                    conversation: id,
                    peer,
                    incoming: false,
                }));
                for text in queue {
                    self.send_text(id, text, now, out);
                }
                if is_group {
                    self.on_chat_joined(id, now, out);
                }
            }
            Purpose::Message(id) => {
                if resp.status_code() == Some(202) {
                    self.on_message_accepted(id, resp, now);
                } else {
                    out.push(Output::Event(Event::Delivered { conversation: id }))
                }
            }
            Purpose::CreateConference(id) => self.on_conference_created(id, resp, now, out),
            Purpose::Schedule(op) => self.on_schedule_answer(op, &resp.body, now, out),
            Purpose::Quality => {}
            Purpose::CallInvite(id) => self.on_call_answered(id, &p.request, resp, now, out),
            Purpose::CallReinvite(id) => {
                self.on_call_reinvite_answered(id, &p.request, resp, now, out)
            }
            Purpose::Refer(id) => {
                let code = resp.status_code().unwrap_or(500);
                self.on_refer_answered(id, code, now, out)
            }
            Purpose::MediaRelay(request_id) => {
                let parsed = std::str::from_utf8(&resp.body)
                    .map_err(|_| avedgea::Error::BadValue("UTF-8"))
                    .and_then(|b| avedgea::parse_response(b, request_id));
                match parsed {
                    Ok(c) => {
                        // Refresh at 90 % of the lifetime (design; AV-06 token lifetime).
                        self.media_relay_refresh_at =
                            Some(now + u64::from(c.duration_minutes) * 60 * 9 / 10);
                        out.push(Output::Event(Event::MediaRelayReady {
                            relays: c.relays.len(),
                            minutes: c.duration_minutes,
                        }));
                        self.media_relay = Some(c);
                    }
                    Err(e) => {
                        self.media_relay_refresh_at = Some(now + 300);
                        out.push(Output::Event(Event::Notice(format!(
                            "unusable media relay answer ({e:?})"
                        ))));
                    }
                }
            }
            Purpose::JoinFocus(id) => self.on_focus_joined(id, &p.request, resp, now, out),
            Purpose::E2eeCredential => self.on_e2ee_credential(resp, now, out),
            Purpose::E2eeDs(_) | Purpose::E2eeContent(..) => {}
            Purpose::Roster(id) => self.on_roster_subscribed(id, &p.request, resp, now, out),
            Purpose::C3p(id) => {
                if resp.status_code() == Some(200) && !resp.body.is_empty() {
                    self.on_c3p_answer(id, &resp.body, out);
                }
            }
            Purpose::RoomsInvite => {
                if resp.status_code().is_some_and(|c| (200..300).contains(&c)) {
                    let req = p.request.clone();
                    self.on_rooms_answer(&req, resp, now, out);
                }
            }
            Purpose::RoomsInfo | Purpose::RoomsSend(_) => {}
            Purpose::ConfInvitation => {
                if resp.status_code().is_some_and(|c| (200..300).contains(&c)) {
                    let req = p.request.clone();
                    self.on_invitation_accepted(&req, resp, now, out);
                }
            }
            Purpose::Ignore => {}
        }
    }

    fn on_failure(&mut self, p: Pending, code: u16, now: u64, out: &mut Vec<Output>) {
        match p.purpose {
            Purpose::Subscribe(i) | Purpose::Refresh(i) => {
                // 481: the dialog is gone – subscribe again at once; otherwise retry later.
                if code == 481 {
                    self.resubscribe_now(i, now, out);
                } else {
                    self.schedule_retry(i, now);
                }
            }
            Purpose::PublishStatus(_) | Purpose::ResetStatus => {
                out.push(Output::Event(Event::OwnStatusFailed(code)))
            }
            Purpose::PublishNote(_) => out.push(Output::Event(Event::Notice(format!(
                "note not published ({code})"
            )))),
            Purpose::PublishPicture => out.push(Output::Event(Event::Notice(format!(
                "picture setting not published ({code})"
            )))),
            Purpose::PublishCalendar(_) => out.push(Output::Event(Event::Notice(format!(
                "calendar state not published ({code})"
            )))),
            Purpose::PublishRouting(_) => out.push(Output::Event(Event::Notice(format!(
                "forwarding not set ({code})"
            )))),
            Purpose::ContactEdit => self.on_contact_edit_failed(code, now, out),
            Purpose::SetMembers => self.on_set_members_failed(code, now, out),
            Purpose::ManifestMembers => self.on_manifest_members_failed(code, now, out),
            Purpose::AcknowledgeSubscriber => out.push(Output::Event(Event::Notice(format!(
                "subscriber not acknowledged ({code})"
            )))),
            Purpose::PublishBlock => out.push(Output::Event(Event::Notice(format!(
                "calls of blocked users are refused only here, not at the server ({code})"
            )))),
            Purpose::SetDelegate { .. } => out.push(Output::Event(Event::Notice(format!(
                "delegate not changed ({code})"
            )))),
            Purpose::PublishEndpoint => out.push(Output::Event(Event::Notice(format!(
                "endpoint publication failed ({code})"
            )))),
            Purpose::PublishPhoneState(_) => out.push(Output::Event(Event::Notice(format!(
                "the own phone state was not published ({code})"
            )))),
            Purpose::MediaRelay(_) => {
                // Retry later; calls then work only without the relay.
                self.media_relay_refresh_at = Some(now + 300);
                out.push(Output::Event(Event::Notice(format!(
                    "media relay credentials not available ({code})"
                ))));
            }
            Purpose::Provisioning => out.push(Output::Event(Event::Notice(format!(
                "provisioning failed ({code})"
            )))),
            Purpose::Invite(id) => {
                if self.convs.get(&id).is_some_and(|c| c.group.is_some()) {
                    out.push(Output::Event(Event::Notice(format!(
                        "the IM conference refused us ({code})"
                    ))));
                    self.leave_group(id, now, out, true);
                } else {
                    self.convs.remove(&id);
                    out.push(Output::Event(Event::ConversationFailed {
                        conversation: id,
                        status: code,
                    }));
                }
            }
            // CI-13: the IM session the MCU dialled out to us goes on without the roster.
            Purpose::JoinFocus(id)
                if self
                    .convs
                    .get(&id)
                    .and_then(|c| c.group.as_ref())
                    .is_some_and(|g| g.dialed_out) =>
            {
                out.push(Output::Event(Event::Notice(format!(
                    "conference state not available ({code}); the chat goes on"
                ))));
            }
            Purpose::CreateConference(id) | Purpose::JoinFocus(id) => {
                self.convs.remove(&id);
                out.push(Output::Event(Event::ConversationFailed {
                    conversation: id,
                    status: code,
                }));
            }
            Purpose::Roster(id) => {
                // Without roster no chat URI: give up unless the chat session is already up.
                let joined = self.convs.get(&id).is_some_and(|c| c.dialog.is_some());
                if !joined {
                    out.push(Output::Event(Event::Notice(format!(
                        "conference state not available ({code})"
                    ))));
                    self.leave_group(id, now, out, true);
                }
            }
            Purpose::CallInvite(id) => {
                self.transferred_call_result(id, code, now, out);
                self.on_call_failed(id, code, out)
            }
            Purpose::Refer(id) => self.on_refer_answered(id, code, now, out),
            Purpose::CallReinvite(id) => {
                if let Some(h) = self.hybrid_calls.get_mut(&id) {
                    h.busy = false;
                }
                out.push(Output::Event(Event::Notice(format!(
                    "call {id}: update refused ({code})"
                ))))
            }
            Purpose::C3p(id) => out.push(Output::Event(Event::Notice(format!(
                "[{id}] conference command failed ({code})"
            )))),
            Purpose::E2eeCredential => self.on_e2ee_credential_failed(code, out),
            // No answer: lost, the group stays.
            Purpose::E2eeContent(id, tries) => {
                self.e2ee_content_refused(id, tries, &p.request.body, code, None, now, out)
            }
            Purpose::E2eeDs(id) => {
                if self.e2ee_confs.remove(&id).is_some() {
                    out.push(Output::Event(Event::E2ee {
                        conversation: id,
                        state: E2eeState::Failed,
                    }));
                }
            }
            Purpose::Schedule(_) => out.push(Output::Event(Event::Notice(format!(
                "meeting request failed ({code})"
            )))),
            Purpose::Quality => out.push(Output::Event(Event::Notice(format!(
                "quality report not accepted ({code})"
            )))),
            Purpose::Message(id) => out.push(Output::Event(Event::NotDelivered {
                conversation: id,
                status: code,
            })),
            Purpose::RoomsInvite => self.rooms_failed(code, out),
            Purpose::RoomsSend(room) => out.push(Output::Event(Event::RoomNotSent {
                room: room.clone(),
                status: code,
            })),
            Purpose::RoomsInfo => out.push(Output::Event(Event::Notice(format!(
                "the chat room server did not take the request ({code})"
            )))),
            // The invitation is the only way we invite (CI-30): its failure is the invitee's.
            Purpose::ConfInvitation => {
                let invitee = match &p.request.start {
                    commscraft_sip_msg::StartLine::Request { uri, .. } => uri.clone(),
                    _ => String::new(),
                };
                out.push(Output::Event(Event::Notice(format!(
                    "invitation of {invitee} failed ({code})"
                ))));
            }
            // An optional report that timed out is not repeated.
            Purpose::ReportError => {}
            Purpose::Ignore => {}
        }
    }

    fn on_request(&mut self, req: &Message, now: u64, out: &mut Vec<Output>) {
        let method = req.method().unwrap_or("").to_ascii_uppercase();
        // ER-01: the server may say in a BYE or CANCEL why it ends a session (§2.2.1.1).
        if method == "BYE" || method == "CANCEL" {
            if let Some(d) = commscraft_ocer::Diagnostic::from_message(req) {
                out.push(Output::Event(Event::Diagnostic {
                    method: method.clone(),
                    status: 0,
                    diagnostic: d,
                }));
            }
        }
        // SIP-05: a BENOTIFY is never answered (we do not offer it, but a server may send it).
        if method == "BENOTIFY" {
            if let Some(i) = self
                .subs
                .iter()
                .position(|s| s.dialog.as_ref().is_some_and(|d| d.is_peer_request(req)))
            {
                if !req.body.is_empty() {
                    self.on_document(i, req, now, out);
                }
                self.contacts_moved_by(i, req, out);
            } else if let Some(id) = self.roster_of(req) {
                self.on_roster_document(id, req, now, out);
            } else if let Some(id) = self.chat_of(req) {
                self.on_imdn(id, req, out);
            }
            return;
        }
        // SD-51 / RFC 3262 §4, RFC 3261 §8.2.2.3: we send no reliable provisional responses, so
        // an INVITE that requires them is refused with 420 (MS clients never require 100rel).
        if method == "INVITE"
            && req
                .header_values("Require")
                .flat_map(|v| v.split(','))
                .any(|t| t.trim().eq_ignore_ascii_case("100rel"))
        {
            let mut r = response_to(req, 420, "Bad Extension");
            r.push_header("Unsupported", "100rel");
            self.send_plain(r, now, out);
            return;
        }
        if let Some(id) = self.roster_of(req) {
            if method == "NOTIFY" {
                let ok = response_to(req, 200, "OK");
                self.send_plain(ok, now, out);
                self.on_roster_document(id, req, now, out);
                if header_token(req, "subscription-state").as_deref() == Some("terminated") {
                    self.leave_group(id, now, out, true);
                }
            } else {
                let r = response_to(req, 405, "Method Not Allowed");
                self.send_plain(r, now, out);
            }
            return;
        }
        if let Some(id) = self.focus_of(req) {
            self.on_focus_request(id, req, now, out);
            return;
        }
        if self.rooms_of(req) {
            self.on_rooms_request(req, now, out);
            return;
        }
        if let Some(i) = self
            .subs
            .iter()
            .position(|s| s.dialog.as_ref().is_some_and(|d| d.is_peer_request(req)))
        {
            if method == "NOTIFY" {
                self.on_notify(i, req, now, out);
            } else {
                let r = response_to(req, 405, "Method Not Allowed");
                self.send_plain(r, now, out);
            }
            return;
        }
        if method == "PRACK" {
            if let Some(id) = self.early_answered_call_of(req) {
                self.on_prack(id, req, now, out);
                return;
            }
        }
        if let Some(id) = self.call_of(req) {
            self.on_call_request(id, req, now, out);
            return;
        }
        let conv = self
            .convs
            .iter()
            .find(|(_, c)| c.dialog.as_ref().is_some_and(|d| d.is_peer_request(req)))
            .map(|(id, _)| *id);
        if let Some(id) = conv {
            self.on_conversation_request(id, req, now, out);
            return;
        }
        let has_to_tag = req
            .to()
            .ok()
            .flatten()
            .is_some_and(|t| t.param("tag").is_some());
        match (method.as_str(), has_to_tag) {
            ("INVITE", false) => self.on_invite(req, now, out),
            ("ACK", _) => {}
            ("CANCEL", false) => self.on_cancel(req, now, out),
            ("OPTIONS", false) => {
                let mut r = response_to(req, 200, "OK");
                r.push_header("Accept", "application/sdp");
                self.send_plain(r, now, out);
            }
            (_, true) => {
                // A request in a dialog we do not know (RFC 3261 §12.2.2).
                let r = response_to(req, 481, "Call/Transaction Does Not Exist");
                self.send_plain(r, now, out);
            }
            _ => {
                let r = response_to(req, 501, "Not Implemented");
                self.send_plain(r, now, out);
            }
        }
    }

    fn roster_of(&self, req: &Message) -> Option<ConversationId> {
        self.convs
            .iter()
            .find(|(_, c)| {
                c.group
                    .as_ref()
                    .and_then(|g| g.roster_dialog.as_ref())
                    .is_some_and(|d| d.is_peer_request(req))
            })
            .map(|(id, _)| *id)
    }

    fn focus_of(&self, req: &Message) -> Option<ConversationId> {
        self.convs
            .iter()
            .find(|(_, c)| {
                c.group
                    .as_ref()
                    .and_then(|g| g.focus_dialog.as_ref())
                    .is_some_and(|d| d.is_peer_request(req))
            })
            .map(|(id, _)| *id)
    }

    /// The group conversation whose IM MCU dialog `req` belongs to; an IMDN BENOTIFY may come
    /// outside the dialog, then the sender (the MCU conference URI) decides (inference, CI-05).
    fn chat_of(&self, req: &Message) -> Option<ConversationId> {
        let from = req
            .from()
            .ok()
            .flatten()
            .map(|f| f.uri.to_ascii_lowercase());
        self.convs
            .iter()
            .find(|(_, c)| {
                c.group.is_some()
                    && c.dialog.as_ref().is_some_and(|d| {
                        d.is_peer_request(req)
                            || from
                                .as_deref()
                                .is_some_and(|f| f == d.remote_uri.to_ascii_lowercase())
                    })
            })
            .map(|(id, _)| *id)
    }

    /// For tests and diagnostics: the request line of a sent message.
    pub fn request_uri(m: &Message) -> Option<&str> {
        match &m.start {
            StartLine::Request { uri, .. } => Some(uri),
            StartLine::Response { .. } => None,
        }
    }
}

mod call;
mod contacts;
mod e2ee;
pub use e2ee::{E2eeKey, E2eeMember, E2eeState, Secret};
mod file;
mod group;
pub mod media_control;
mod privacy;
mod qoe;
mod rooms;
mod schedule;
mod transfer;

pub use call::{CallId, Caller};
pub use transfer::TransferTarget;

#[cfg(test)]
mod tests;
