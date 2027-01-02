//! The engine's interface: the commands it takes, the events and messages it gives back.

use super::*;

/// A conversation's number in the engine.
pub type ConversationId = u32;

/// Presenter commands (CB-35, CA-20, CA-22).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConferenceAction {
    /// Admit (`true`) or turn away users waiting in the lobby; empty = everyone waiting.
    Lobby {
        /// The users (empty: everyone waiting).
        users: Vec<String>,
        /// Admit (`true`) or turn away.
        admit: bool,
    },
    /// Make a participant presenter (`true`) or attendee.
    Role {
        /// The participant.
        user: String,
        /// Presenter (`true`) or attendee.
        presenter: bool,
    },
    /// Lock (`true`) or unlock the meeting.
    Lock(bool),
    /// Admission policy, automatic promotion and lobby bypass for phone callers (CB-42).
    Options(conf::MeetingOptions),
    /// Remove a participant.
    Remove {
        /// The participant.
        user: String,
    },
    /// End the meeting for everyone (deleteConference to the focus, [MS-CONFBAS] §3.9).
    End,
    /// Mute or unmute another participant's audio.
    MuteUser {
        /// The participant.
        user: String,
        /// Mute (`true`) or unmute.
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
        /// The stored member, encoded.
        member: Secret,
        /// The announced Core key fingerprints.
        announced: Vec<[u8; 48]>,
    },
    /// The user compared the safety number with this member and accepts its new key.
    E2eeAcceptKey {
        /// The conversation.
        conversation: ConversationId,
        /// The member's SIP URI.
        sip_uri: String,
    },
    /// The meeting's content (`commscraft_meeting_content`, encoded) to the members named in
    /// `to` (all when empty), as an MLS application message of the end-to-end group.
    E2eeSend {
        /// The conversation.
        conversation: ConversationId,
        /// The data.
        data: Vec<u8>,
        /// The recipients (empty: all).
        to: Vec<String>,
    },
    /// Publish the own status.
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
    /// Start an IM conversation.
    StartConversation {
        /// Whom to write to.
        to: String,
        /// The first message: carried in the INVITE and sent as MESSAGE once the session is up.
        first: Option<String>,
    },
    /// Send a message.
    SendText {
        /// The conversation.
        conversation: ConversationId,
        /// The text.
        text: String,
    },
    /// High priority for the messages of a conversation from now on (`Priority: urgent`), as the
    /// Windows client's sticky "high priority" button.
    SetUrgent {
        /// The conversation.
        conversation: ConversationId,
        /// High priority (`true`) or not.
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
    /// We are typing or stopped.
    Typing {
        /// The conversation.
        conversation: ConversationId,
        /// Typing (`true`) or stopped.
        typing: bool,
    },
    /// End a conversation.
    EndConversation {
        /// The conversation.
        conversation: ConversationId,
    },
    /// Group IM: create an ad-hoc conference and invite these participants (dial-out).
    StartGroup {
        /// Whom to invite.
        invite: Vec<String>,
    },
    /// Persistent chat (function 20): connect to the chat rooms of the pool from provisioning
    /// and list ours, answered by [`Event::ChatRooms`].
    ChatRooms,
    /// Join chat rooms by their URI (`ma-chan://…`).
    JoinRooms {
        /// The rooms' URIs.
        rooms: Vec<String>,
    },
    /// The most recent messages of a room.
    RoomHistory {
        /// The room's URI.
        room: String,
    },
    /// A message to a room.
    SendToRoom {
        /// The room's URI.
        room: String,
        /// The text.
        text: String,
    },
    /// Leave the chat rooms.
    LeaveRooms,
    /// Invite one more participant into a group conversation.
    InviteToGroup {
        /// The conversation.
        conversation: ConversationId,
        /// Whom to invite.
        to: String,
    },
    /// Join a conference by its focus URI (after an invitation, or from a meeting link).
    JoinConference {
        /// The focus URI.
        focus: String,
    },
    /// Schedule a meeting at the focus factory (function 40, PV-09): lifetime in minutes.
    ScheduleMeeting {
        /// The subject.
        subject: String,
        /// Lifetime in minutes.
        minutes: u64,
        /// Who gets in directly.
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
        /// The static meeting instead of the list.
        static_meetings: bool,
    },
    /// One meeting's details (getConference).
    ShowMeeting {
        /// The meeting's ID.
        conference_id: String,
    },
    /// Change a meeting's subject, lifetime and admission policy (getConference, then
    /// modifyConference with the current version).
    ChangeMeeting {
        /// The meeting's ID.
        conference_id: String,
        /// The subject.
        subject: String,
        /// Lifetime in minutes.
        minutes: u64,
        /// Who gets in directly.
        admission: conf::schedule::Admission,
        /// The further options.
        extras: conf::schedule::Extras,
    },
    /// Cancel a meeting (deleteConference).
    CancelMeeting {
        /// The meeting's ID.
        conference_id: String,
        /// The static meeting (deleteConference static="true", PV-16).
        static_meeting: bool,
    },
    /// Join the conference's audio: INVITE to the A/V MCU (CA-02, no addUser needed).
    JoinConferenceAudio {
        /// The conversation.
        conversation: ConversationId,
        /// Our audio stream (from the media adapter).
        local: Box<sdp::Local>,
        /// The encryption policy.
        policy: sdp::Encryption,
        /// Language of the entry and exit announcements (Accept-Language, CA-24).
        language: Option<String>,
    },
    /// Join the conference's audio and video (function 28): audio and video offer to the A/V
    /// MCU; the video comes back as `CallVideo` of the conference audio call.
    JoinConferenceVideo {
        /// The conversation.
        conversation: ConversationId,
        /// Our audio stream (from the media adapter).
        local: Box<sdp::Local>,
        /// Our video stream.
        video: Box<sdp::video::VideoLocal>,
        /// The encryption policy.
        policy: sdp::Encryption,
        /// See above.
        language: Option<String>,
    },
    /// A presenter command in a conference (CB-33, CB-35, CA-20, CA-22).
    ConferenceControl {
        /// The conversation.
        conversation: ConversationId,
        /// The command.
        action: ConferenceAction,
    },
    /// Mute or unmute ourselves in the A/V MCU (modifyEndpointMedia, CA-20).
    ConferenceMute {
        /// The conversation.
        conversation: ConversationId,
        /// Mute (`true`) or unmute.
        mute: bool,
    },
    /// Record a meeting (start or stop): the focus is told with modifyEndpoint/client-recording
    /// ([MS-CONFBAS] §4.4.9), after the client checked the policy (meetingPolicy AllowRecording,
    /// the conference's recording-allowed); followed by `ConferenceRecording`, on which the
    /// adapter records the meeting's audio locally.
    ConferenceRecording {
        /// The conversation.
        conversation: ConversationId,
        /// Recording (`true`) or not.
        recording: bool,
    },
    /// Audio call (OCS-UC12): `local` from the media adapter (candidates, key).
    Call {
        /// Whom to call.
        to: String,
        /// Our audio stream (from the media adapter).
        local: Box<sdp::Local>,
        /// The encryption policy.
        policy: sdp::Encryption,
    },
    /// A call with audio and video (function 28).
    VideoCall {
        /// Whom to call.
        to: String,
        /// Our audio stream (from the media adapter).
        local: Box<sdp::Local>,
        /// Our video stream.
        video: Box<sdp::video::VideoLocal>,
        /// The encryption policy.
        policy: sdp::Encryption,
    },
    /// Accept an incoming call with video (if it offers video).
    AcceptVideoCall {
        /// The call.
        call: CallId,
        /// Our audio stream (from the media adapter).
        local: Box<sdp::Local>,
        /// Our video stream.
        video: Box<sdp::video::VideoLocal>,
        /// The encryption policy.
        policy: sdp::Encryption,
    },
    /// Ask the peer for a full picture through SIP INFO (function 31, PL-50): the fallback when
    /// RTCP feedback (PLI) is not negotiated.
    RequestPictureUpdate {
        /// The call.
        call: CallId,
    },
    /// Video added to an active audio call (re-INVITE with the video line, RFC 3264 §8.2;
    /// [MS-SDPEXT] the video line as in a video call's offer).
    AddCallVideo {
        /// The call.
        call: CallId,
        /// Our video stream; `None` to send and receive again on the call's stopped video line.
        video: Option<Box<sdp::video::VideoLocal>>,
    },
    /// Video of a call ended, the call going on with audio only: the video line stays with
    /// port and key but `inactive` (an m-line is never removed, RFC 3264 §8.4, §8.2 hold-like).
    StopCallVideo {
        /// The call.
        call: CallId,
    },
    /// The peer's added video (`Event::CallVideoOffered`) taken with our video stream.
    AcceptCallVideo {
        /// The call.
        call: CallId,
        /// Our video stream.
        video: Box<sdp::video::VideoLocal>,
    },
    /// The peer's added video refused: the call goes on with audio only.
    DeclineCallVideo {
        /// The call.
        call: CallId,
    },
    /// A newer description of our video stream (final offer after ICE).
    SetCallVideo {
        /// The call.
        call: CallId,
        /// Our video stream.
        video: Box<sdp::video::VideoLocal>,
    },
    /// A call as delegate on behalf of `boss` (p-session-on-behalf-of, AE-38).
    CallOnBehalf {
        /// Whom to call.
        to: String,
        /// Whom we call for.
        boss: String,
        /// Our audio stream (from the media adapter).
        local: Box<sdp::Local>,
        /// The encryption policy.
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
    /// Subscribe to these users' presence.
    WatchPresence {
        /// The users' URIs.
        uris: Vec<String>,
    },
    /// Tells the server the user has seen this new subscriber (PR-19).
    AcknowledgeSubscriber {
        /// The user's URI.
        uri: String,
    },
    /// Sets a user's privacy relationship (`None`: none, the default of the server applies).
    SetRelationship {
        /// The user's URI.
        uri: String,
        /// The relationship (`None`: none).
        relationship: Option<pres::Relationship>,
    },
    /// Add or remove a delegate.
    SetDelegate {
        /// The delegate's URI.
        uri: String,
        /// Add (`true`) or remove.
        add: bool,
    },
    /// Accept an incoming call.
    AcceptCall {
        /// The call.
        call: CallId,
        /// Our audio stream (from the media adapter).
        local: Box<sdp::Local>,
        /// The encryption policy.
        policy: sdp::Encryption,
    },
    /// While an incoming call rings: answer its offer early in a reliable 183 (MS-SDPEXT
    /// §3.1.5.13, SD-51), so the connectivity checks run before the user picks up. Followed by
    /// `CallEarlyAnswered`; `AcceptCall` later sends the same answer in the 200. Ignored when the
    /// caller does not support 100rel or the offer carries video.
    EarlyAnswer {
        /// The call.
        call: CallId,
        /// Our audio stream (from the media adapter).
        local: Box<sdp::Local>,
        /// The encryption policy.
        policy: sdp::Encryption,
    },
    /// Function 43: view what is shared in a conference (its application sharing MCU).
    ViewConferenceScreen {
        /// The conversation.
        conversation: ConversationId,
        /// Our video stream.
        video: Box<sdp::video::VideoLocal>,
        /// The encryption policy.
        policy: sdp::Encryption,
    },
    /// Function 43: share our screen in a conference – an INVITE to its application sharing
    /// MCU in the sharer role with the screen video line (MS-CONFAS CS-01 … CS-03).
    ShareConferenceScreen {
        /// The conversation.
        conversation: ConversationId,
        /// Our video stream.
        video: Box<sdp::video::VideoLocal>,
        /// The encryption policy.
        policy: sdp::Encryption,
        /// The share is a single window (the desktop's dialog offered windows only): what a
        /// meeting that takes a single application requires (MS-CONFAS CS-11).
        window: bool,
    },
    /// Function 43: share our screen in a conference over RDP, so attendees may ask for control –
    /// an INVITE to its application sharing MCU with our RDP sharer offer (MS-CONFAS CS-01, CS-02;
    /// our data stream's parameters).
    ShareConferenceRdp {
        /// The conversation.
        conversation: ConversationId,
        /// Our data stream (from the media adapter).
        local: Box<sdp::Local>,
        /// The encryption policy.
        policy: sdp::Encryption,
        /// The share is a single window (see [`Command::ShareConferenceScreen`]).
        window: bool,
    },
    /// Function 43: view a window shared in a conference over RDP (its application sharing MCU;
    /// our data stream's parameters).
    ViewConferenceRdp {
        /// The conversation.
        conversation: ConversationId,
        /// Our data stream (from the media adapter).
        local: Box<sdp::Local>,
        /// The encryption policy.
        policy: sdp::Encryption,
    },
    /// Function 43: view a shared window over RDP (our data stream's parameters).
    AcceptRdpShare {
        /// The call.
        call: CallId,
        /// Our data stream (from the media adapter).
        local: Box<sdp::Local>,
        /// The encryption policy.
        policy: sdp::Encryption,
    },
    /// Send a file: an INVITE offering `file` with our data stream (`local`); the call gets the
    /// next call ID (`next_call_id`).
    SendFile {
        /// Whom to send it to.
        to: String,
        /// Our data stream (from the media adapter).
        local: Box<sdp::Local>,
        /// The file.
        file: ft::FileInfo,
        /// The encryption policy.
        policy: sdp::Encryption,
    },
    /// An offered file: answer the data stream (the 200 OK; the user decides afterwards with
    /// [`Command::SendFileControl`]).
    AnswerFile {
        /// The call.
        call: CallId,
        /// Our data stream (from the media adapter).
        local: Box<sdp::Local>,
        /// The encryption policy.
        policy: sdp::Encryption,
    },
    /// A file transfer control message as INFO in the call's dialog.
    SendFileControl {
        /// The call.
        call: CallId,
        /// The control message.
        message: ft::Message,
    },
    /// Function 43: share the own screen with someone (video-based screen sharing, send only):
    /// `video` from the media adapter. The call gets the next call ID (`next_call_id`).
    ShareScreen {
        /// Whom to share with.
        to: String,
        /// Our video stream.
        video: Box<sdp::video::VideoLocal>,
        /// The encryption policy.
        policy: sdp::Encryption,
    },
    /// Function 43: share the own screen or a window over RDP, so the viewer may get control:
    /// `local` is the data stream's description (`CallMedia::prepare_data`). The call gets the
    /// next call ID; the viewer's answer comes as [`Event::ScreenRdp`].
    ShareRdp {
        /// Whom to share with.
        to: String,
        /// Our data stream (from the media adapter).
        local: Box<sdp::Local>,
        /// The encryption policy.
        policy: sdp::Encryption,
    },
    /// Function 43: share the own screen so the viewer may ask for control, as the Windows client
    /// shares a desktop: the screen as video (`video`) and an RDP session (`local`, the data
    /// stream's description) in one call. The call gets the next call ID; the answer comes as
    /// [`Event::CallVideo`] and – when the viewer takes RDP too – [`Event::ScreenRdp`]; once the
    /// viewer has control it switches the call to RDP ([`Event::ScreenToRdp`]).
    ShareHybrid {
        /// Whom to share with.
        to: String,
        /// Our data stream (from the media adapter).
        local: Box<sdp::Local>,
        /// Our video stream.
        video: Box<sdp::video::VideoLocal>,
        /// The encryption policy.
        policy: sdp::Encryption,
    },
    /// Function 43: view a shared screen (video-based screen sharing, receive only).
    AcceptScreenShare {
        /// The call.
        call: CallId,
        /// Our video stream.
        video: Box<sdp::video::VideoLocal>,
        /// The encryption policy.
        policy: sdp::Encryption,
    },
    /// Final offer with the selected candidates, or hold/resume (re-INVITE).
    UpdateCall {
        /// The call.
        call: CallId,
        /// Our audio stream (from the media adapter).
        local: Box<sdp::Local>,
    },
    /// End, decline or cancel a call.
    Hangup {
        /// The call.
        call: CallId,
    },
    /// Send the quality report of an ended call with the measured network figures (function
    /// 45, QE-01/QE-02).
    ReportQuality {
        /// The call.
        call: CallId,
        /// The audio line's figures.
        audio: Box<commscraft_qoe::AudioLine>,
    },
    /// Rate a call 1–5 with an optional text (QE-03).
    RateCall {
        /// The call.
        call: CallId,
        /// Stars (1–5).
        stars: u8,
        /// The text, if any.
        feedback: Option<String>,
    },
    /// Transfer the call (REFER): to an address, or to another call's party (attended).
    Transfer {
        /// The call.
        call: CallId,
        /// Where to.
        to: TransferTarget,
    },
    /// Do not follow the REFER of `call`'s peer (issue #67).
    DeclineTransfer {
        /// The call.
        call: CallId,
    },
    /// Place the call a REFER of `call`'s peer asked for (after `Event::TransferRequested`).
    FollowTransfer {
        /// The call.
        call: CallId,
        /// Our audio stream (from the media adapter).
        local: Box<sdp::Local>,
        /// The encryption policy.
        policy: sdp::Encryption,
    },
    /// Put the call on hold (`true`) or resume it (MS-SDPEXT §3.1.5.23); `music`: we stream
    /// music on hold while holding (SD-07: sendonly with `a=feature:MoH` instead of inactive).
    Hold {
        /// The call.
        call: CallId,
        /// Hold (`true`) or resume.
        hold: bool,
        /// With music on hold.
        music: bool,
    },
    /// Sign out.
    SignOut,
}

/// What the UI is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The member (encoded) changed: a new credential, a new pin. Store it (0600).
    E2eeMemberChanged(Secret),
    /// A conference's end-to-end encryption changed.
    E2ee {
        /// The conversation.
        conversation: ConversationId,
        /// The new state.
        state: E2eeState,
    },
    /// SFrame keys of new epochs of a conference, for its media path (oldest first).
    E2eeKeys {
        /// The conversation.
        conversation: ConversationId,
        /// The keys, oldest first.
        keys: Vec<E2eeKey>,
    },
    /// The meeting's content from a member of the end-to-end group, `from` as MLS
    /// authenticated it.
    E2eeContent {
        /// The conversation.
        conversation: ConversationId,
        /// The sender.
        from: String,
        /// The data.
        data: Vec<u8>,
    },
    /// This member added these members to the end-to-end group: they get the content so far.
    E2eeJoined {
        /// The conversation.
        conversation: ConversationId,
        /// The added members.
        members: Vec<String>,
    },
    /// Signed in: the registration.
    Registered(Registration),
    /// Signed out.
    SignedOut,
    /// The registration ended without the user asking (deregistered by the server, lost, failed).
    RegistrationEnded(String),
    /// The registrar sent the user to the home pool (O-RG-1: a signed 301 after the
    /// authentication handshake, RFC 3261 §21.3.2: "SHOULD retry the request at the new
    /// address(es)"): sign in again there. Nothing of this session stays.
    Redirected {
        /// The host to sign in at.
        host: String,
        /// Its port.
        port: u16,
        /// The host lies in the user's SIP domain (else it must be trusted to be used).
        in_user_domain: bool,
    },
    /// TLS-DSK needs a user certificate from the certificate provisioning service at `sts_uri`;
    /// get it and call [`Engine::start`] again.
    CertificateNeeded {
        /// The certificate service's URI.
        sts_uri: String,
    },
    /// In-band provisioning arrived (RG-41): checked ServerConfiguration (web service URLs …).
    Provisioned(Box<prov::ServerConfiguration>),
    /// Media relay credentials are available (kept in the engine, see
    /// [`Engine::media_relay`]); number of relays and lifetime in minutes (AV-04).
    MediaRelayReady {
        /// Number of relays.
        relays: usize,
        /// Lifetime in minutes.
        minutes: u32,
    },
    /// The contact list.
    ContactList(pres::ContactList),
    /// PR-51: the server moved the contact list to Exchange (488 with ms-diagnostics 2165, or
    /// the subscription ended with 2186); the client reads it from Exchange from now on.
    ContactsInExchange,
    /// A contact's presence.
    Presence(pres::ContactPresence),
    /// A contact's presence cannot be watched.
    PresenceUnavailable {
        /// The user's URI.
        uri: String,
        /// The subscription state.
        state: String,
    },
    /// Our status as published.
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
        /// The user's URI.
        uri: String,
        /// Their name.
        name: String,
    },
    /// Publishing our status failed (SIP status).
    OwnStatusFailed(u16),
    /// A conversation started.
    ConversationStarted {
        /// The conversation.
        conversation: ConversationId,
        /// The peer.
        peer: String,
        /// Whether the peer started it.
        incoming: bool,
    },
    /// A conversation could not be started.
    ConversationFailed {
        /// The conversation.
        conversation: ConversationId,
        /// The SIP status code.
        status: u16,
    },
    /// A message.
    Text {
        /// The conversation.
        conversation: ConversationId,
        /// In group conversations: the sender (`Ms-Sender`, CI-06), checked SIP URI.
        sender: Option<String>,
        /// The text.
        text: String,
        /// A formatted message: its text runs (`text` is their plain text); empty for plain.
        spans: Vec<im::html::Span>,
        /// Sent with high priority (`Priority: urgent`).
        urgent: bool,
    },
    /// We wait in the lobby of a conference (`true`) or were admitted (`false`) (CB-23).
    ConferenceLobby {
        /// The conversation.
        conversation: ConversationId,
        /// Waiting (`true`) or admitted.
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
    /// A meeting was cancelled.
    MeetingCancelled {
        /// The meeting's ID.
        conference_id: String,
    },
    /// The meeting's media server was lost (a BYE with `Reason: SIP;cause=503`, RFC 3326 §2,
    /// as a CommSCraft Core sends it for a lost media node) while the meeting stays joined: its
    /// audio call `call` ends next ([`Event::CallEnded`]); join the audio (and video) again.
    /// At most once per [`MEDIA_LOST_GAP`] per meeting, so a server that keeps failing ends it.
    ConferenceMediaLost {
        /// The conversation.
        conversation: ConversationId,
        /// The call.
        call: CallId,
    },
    /// The conference's audio call (an ordinary call to the A/V MCU) got this call ID.
    ConferenceAudio {
        /// The conversation.
        conversation: ConversationId,
        /// The call.
        call: CallId,
    },
    /// The lock state or meeting options of a conference changed (CB-43).
    MeetingSettings {
        /// The conversation.
        conversation: ConversationId,
        /// The settings.
        settings: conf::Settings,
    },
    /// What the conference's application sharing MCU allows changed (CS-11, [MS-CONFAS]
    /// §3.3.5.4, §3.3.5.7.3): sharing as video, over RDP, and whether a window only.
    SharingLimits {
        /// The conversation.
        conversation: ConversationId,
        /// The capabilities.
        caps: conf::SharingCaps,
    },
    /// The roster of a group conversation changed (CB-24).
    Participants {
        /// The conversation.
        conversation: ConversationId,
        /// The participants.
        participants: Vec<conf::Participant>,
    },
    /// Our recording of a meeting started or stopped (`Command::ConferenceRecording`).
    ConferenceRecording {
        /// The conversation.
        conversation: ConversationId,
        /// Recording (`true`) or not.
        recording: bool,
    },
    /// An invitation to a conference arrived; joining is the user's decision.
    ConferenceInvitation {
        /// Who invited us.
        from: String,
        /// The invitation.
        invitation: conf::Invitation,
    },
    /// The IM MCU could not deliver a message to this participant (IMDN, CI-05).
    NotDeliveredTo {
        /// The conversation.
        conversation: ConversationId,
        /// The participant.
        recipient: String,
        /// The SIP status code.
        status: u16,
    },
    /// The peer types or stopped.
    Typing {
        /// The conversation.
        conversation: ConversationId,
        /// Typing (`true`) or stopped.
        typing: bool,
    },
    /// A message was delivered.
    Delivered {
        /// The conversation.
        conversation: ConversationId,
    },
    /// A message was not delivered.
    NotDelivered {
        /// The conversation.
        conversation: ConversationId,
        /// The SIP status code.
        status: u16,
    },
    /// A conversation ended.
    ConversationEnded {
        /// The conversation.
        conversation: ConversationId,
    },
    /// The callee's phone rings.
    CallRinging {
        /// The call.
        call: CallId,
    },
    /// A call comes in.
    IncomingCall {
        /// The call.
        call: CallId,
        /// The caller.
        from: String,
    },
    /// What the persistent chat server tells (function 20).
    ChatRooms(commscraft_xccos::Event),
    /// A message to a room was not sent or not taken (status 0: not sent at all).
    RoomNotSent {
        /// The room's URI.
        room: String,
        /// The status (0: not sent).
        status: u16,
    },
    /// The web conferencing MCU accepted us: how to open its PSOM connection (function 44).
    MeetingContent {
        /// The conversation.
        conversation: ConversationId,
        /// How to connect.
        connection: conf::DataConnection,
    },
    /// The viewing call of a conference's shared screen got this call ID (function 43).
    ConferenceScreen {
        /// The conversation.
        conversation: ConversationId,
        /// The call.
        call: CallId,
    },
    /// Our screen shared in a conference: the call to its application sharing MCU.
    ConferenceShare {
        /// The conversation.
        conversation: ConversationId,
        /// The call.
        call: CallId,
    },
    /// Someone shares their screen with us (function 43): view it with
    /// [`Command::AcceptScreenShare`] or decline with `Hangup`.
    IncomingScreenShare {
        /// The call.
        call: CallId,
        /// The sharer.
        from: String,
        /// Only RDP is offered (window sharing): view it with [`Command::AcceptRdpShare`].
        rdp: bool,
    },
    /// Someone offers a file: answer the data stream with [`Command::AnswerFile`].
    IncomingFile {
        /// The call.
        call: CallId,
        /// The sender.
        from: String,
        /// The file.
        file: ft::FileInfo,
        /// The ID of the sender's `publishFile` request (the acceptance answers it).
        request: u32,
    },
    /// A file transfer's data stream is answered (again, after the final offer): start it with
    /// this, as the ICE controlling side when we send.
    FileData {
        /// The call.
        call: CallId,
        /// The negotiated data stream.
        data: Box<sdp::screen::NegotiatedRdp>,
        /// Whether we are the controlling ICE agent.
        controlling: bool,
    },
    /// A control message of the peer in a file transfer call.
    FileControl {
        /// The call.
        call: CallId,
        /// The control message.
        message: ft::Message,
    },
    /// An RDP sharing call is answered (function 43): start the data stream with this, as the
    /// ICE controlling side when we made the call (a meeting's application sharing MCU).
    ScreenRdp {
        /// The call.
        call: CallId,
        /// The negotiated RDP stream.
        rdp: Box<sdp::screen::NegotiatedRdp>,
        /// Whether we are the controlling ICE agent.
        controlling: bool,
    },
    /// Our video-based share became RDP (function 43): the viewer got control and re-invited
    /// with RDP alone – stop the screen video, show the screen over RDP.
    ScreenToRdp {
        /// The call.
        call: CallId,
    },
    /// The viewer of our share took the video but not RDP: it cannot ask for control.
    ScreenRdpRefused {
        /// The call.
        call: CallId,
    },
    /// The call is established; the adapter starts ICE and media with these parameters.
    CallAnswered {
        /// The call.
        call: CallId,
        /// The negotiated audio stream.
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
        /// The call.
        call: CallId,
        /// The negotiated audio stream.
        media: Box<sdp::Negotiated>,
    },
    /// Our early answer to an incoming call went out (`EarlyAnswer`): the connectivity checks may
    /// start, as the controlled agent; no speech until `CallAnswered` (with `continues_early`).
    CallEarlyAnswered {
        /// The call.
        call: CallId,
        /// The negotiated audio stream.
        media: Box<sdp::Negotiated>,
    },
    /// The early media's fork ended (199, MS-SDPEXT §3.1.5.13): stop it, keep waiting.
    CallEarlyMediaEnded {
        /// The call.
        call: CallId,
    },
    /// The peer of `call` transfers us to `to` (REFER): prepare media and send `FollowTransfer`.
    TransferRequested {
        /// The call.
        call: CallId,
        /// The transfer target.
        to: String,
    },
    /// Our transfer of `call` ended: 2xx = done (our call ends), otherwise failed (it stays).
    TransferResult {
        /// The call.
        call: CallId,
        /// The SIP status code.
        status: u16,
    },
    /// The video stream of a call is negotiated (function 28): the adapter starts the video
    /// media with these parameters; after a re-INVITE it comes again with the new ones.
    CallVideo {
        /// The call.
        call: CallId,
        /// The negotiated video stream.
        video: Box<sdp::video::NegotiatedVideo>,
    },
    /// The peer controls our video encoder through SIP INFO (function 31, PL-50): a full
    /// picture now, or – from an MCU – stop sending video until the next fast update.
    /// The peer adds video to the call: answer with `AcceptCallVideo` or `DeclineCallVideo`.
    CallVideoOffered {
        /// The call.
        call: CallId,
    },
    /// Picture control from the peer (media control).
    CallVideoControl {
        /// The call.
        call: CallId,
        /// The command.
        control: media_control::VideoControl,
    },
    /// New media parameters after a re-INVITE (final offer, hold).
    CallUpdated {
        /// The call.
        call: CallId,
        /// The negotiated audio stream.
        media: Box<sdp::Negotiated>,
    },
    /// The call ended or failed (status code; 0 = normal hang-up).
    CallEnded {
        /// The call.
        call: CallId,
        /// The status code (0: normal hang-up).
        status: u16,
    },
    /// Function 46 (ER-01, ER-02, ER-07): the server's diagnostics for a failed request of ours
    /// (`method`, final `status`) or in a BYE/CANCEL it sent (`status` 0).
    Diagnostic {
        /// The SIP method.
        method: String,
        /// The final status (0: in a BYE or CANCEL).
        status: u16,
        /// The server's diagnostics.
        diagnostic: commscraft_ocer::Diagnostic,
    },
    /// Something the user should know but that is not an error of theirs.
    Notice(String),
}

/// What the engine gives back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// A SIP message to send.
    Send(Message),
    /// Keep-alive bytes (CRLFCRLF, CON-35).
    SendRaw(&'static [u8]),
    /// An event for the user interface.
    Event(Event),
}
