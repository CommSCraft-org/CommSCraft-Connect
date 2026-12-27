//! The engine's interface: the commands it takes, the events and messages it gives back.

use super::*;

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
