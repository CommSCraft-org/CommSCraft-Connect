//! The interface shell: the panels, the keyboard shortcuts and the intents for the adapter.

use crate::model::{AppState, CallState, Connection, ConvKey, Presence, View};
use crate::text::{Lang, Texts};
use crate::theme::{self, Palette};
use crate::views;
use egui::{Context, Key, KeyboardShortcut, Modifiers, Ui};
use std::collections::{BTreeMap, BTreeSet};

/// At most this many conversations are reopened after signing in.
pub const MAX_REOPEN: usize = 20;

/// What the user asks of the adapter. The interface changes its own state (selection, filters,
/// drafts) itself; everything that needs the session goes out as an intent.
/// A whiteboard tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoardTool {
    /// Pen.
    Pen,
    /// Highlighter.
    Highlighter,
    /// Straight line.
    Line,
    /// Text.
    Text,
    /// Eraser.
    Eraser,
}

/// What an entry of the share picker is (Windows, SR-112).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShareKind {
    /// The whole desktop, every monitor as one picture.
    Desktop,
    /// One monitor of this size in pixels.
    Monitor {
        /// Width.
        width: u32,
        /// Height.
        height: u32,
        /// The main monitor.
        primary: bool,
    },
    /// One window.
    Window,
}

/// One entry of the share picker, as the adapter lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareChoice {
    /// What it is.
    pub kind: ShareKind,
    /// The monitor's name or the window's title (shown as text, never as markup).
    pub name: String,
    /// The window's program (empty otherwise).
    pub program: String,
}

/// The share picker waiting for the user: the conversation, the entries, the picked one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ShareAsk {
    pub(crate) key: ConvKey,
    pub(crate) choices: Vec<ShareChoice>,
    /// `None` until the user picks one ("share a window" without a window to offer).
    pub(crate) picked: Option<usize>,
}

/// What the user asks of the adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiIntent {
    /// Start the offline demo.
    StartDemo,
    /// Sign in.
    SignIn(SignIn),
    /// Sign out.
    SignOut,
    /// Set the own presence.
    SetPresence(Presence),
    /// The user's location ("set your location"); empty clears it.
    SetLocation(String),
    /// "Show others my location" on or off.
    ShowLocation(bool),
    /// Open the folder of the meeting recordings (the desktop's file manager).
    OpenRecordings,
    /// Ask the desktop's file chooser for a background picture for the camera.
    ChooseBackground,
    /// Ask everyone for a transcript of this call (on), or end it (off).
    Transcript {
        /// The call.
        call: u32,
        /// On (`true`) or off.
        on: bool,
    },
    /// Download, check and install these local models (setup assistant; the user confirmed).
    InstallModels(Vec<String>),
    /// Download Cisco's OpenH264 (AppImage).
    InstallOpenH264,
    /// Stop the running model downloads (the partial files stay for later).
    CancelModels,
    /// Delete a local model (its name).
    RemoveModel(String),
    /// The setup assistant was closed: this manifest's offer is done.
    SetupSeen,
    /// High priority for the messages of a conversation from now on (`Priority: urgent`).
    SetUrgent {
        /// The conversation.
        key: ConvKey,
        /// High priority (`true`) or not.
        urgent: bool,
    },
    /// Send a file to the conversation's peer (the desktop's dialog picks it).
    SendFile {
        /// The conversation.
        key: ConvKey,
    },
    /// Take an offered file (`true`), or decline it / stop a transfer (`false`).
    FileDecision {
        /// The transfer.
        id: u32,
        /// Accept (`true`) or decline.
        accept: bool,
    },
    /// Open the folder of the received files.
    OpenDownloads,
    /// Share the own screen (`windows`: or a window) with the conversation's peer (function 43);
    /// `control`: over RDP, so the peer may get control of mouse and keyboard.
    ShareScreen {
        /// The conversation.
        key: ConvKey,
        /// A window (`true`) or the whole screen.
        windows: bool,
        /// The viewer may ask for control.
        control: bool,
    },
    /// The user picked what to share (Windows, SR-112) in the conversation `key` and confirmed
    /// it; only then is it captured.
    ShareDesktopConfirmed {
        /// The conversation.
        key: ConvKey,
        /// The index of the picked entry in the list the adapter gave
        /// ([`CommsUi::confirm_desktop_share`]).
        choice: usize,
    },
    /// The user's answer to the viewer's request for control of our screen.
    AnswerControl {
        /// The call.
        call: u32,
        /// Grant (`true`) or refuse.
        yes: bool,
    },
    /// Give the viewer control of our screen without a request, or take it back.
    GiveControl {
        /// The call.
        call: u32,
        /// On (`true`) or off.
        on: bool,
    },
    /// Grant the viewer's requests for control without asking (or ask again).
    AutoControl {
        /// The call.
        call: u32,
        /// On (`true`) or off.
        on: bool,
    },
    /// Back to the automatic state (the manual one removed).
    ResetStatus,
    /// Set the call forwarding (targets are contacts' SIP addresses).
    SetForwarding(crate::model::CallForwarding),
    /// Add or remove a delegate (PR-21).
    SetDelegate {
        /// The user's address.
        uri: String,
        /// Add (`true`) or remove.
        add: bool,
    },
    /// Call `peer` as the delegate of `boss` (AE-38).
    CallOnBehalf {
        /// The address.
        peer: String,
        /// Whom we call for.
        boss: String,
    },
    /// Publish the personal note (empty: remove it).
    SetNote(String),
    /// Open a conversation with one peer under this local key.
    StartConversation {
        /// The conversation.
        key: ConvKey,
        /// The address.
        peer: String,
    },
    /// Send a message.
    SendMessage {
        /// The conversation.
        key: ConvKey,
        /// The text.
        text: String,
    },
    /// We are typing or stopped.
    Typing {
        /// The conversation.
        key: ConvKey,
        /// Typing (`true`) or stopped.
        typing: bool,
    },
    /// End a conversation.
    EndConversation {
        /// The conversation.
        key: ConvKey,
    },
    /// Start a group conversation.
    StartGroup {
        /// Whom to invite.
        invite: Vec<String>,
    },
    /// Invite into a group conversation.
    InviteToGroup {
        /// The conversation.
        key: ConvKey,
        /// Whom to invite.
        peer: String,
    },
    /// Call someone.
    CallUser {
        /// Whom to call.
        peer: String,
    },
    /// Blind transfer of a call to an address (REFER).
    Transfer {
        /// The call.
        id: u32,
        /// Where to.
        peer: String,
    },
    /// Answer a call.
    AnswerCall {
        /// The call.
        id: u32,
    },
    /// A call with audio and video (function 28).
    VideoCall {
        /// Whom to call.
        peer: String,
    },
    /// Answer an incoming call with video.
    AnswerVideo {
        /// The call.
        id: u32,
    },
    /// View the screen or window someone shares (function 43).
    ViewScreen {
        /// The call.
        id: u32,
    },
    /// Hang up.
    HangUp {
        /// The call.
        id: u32,
    },
    /// Hold or resume a call.
    Hold {
        /// The call.
        id: u32,
        /// Hold (`true`) or resume.
        hold: bool,
    },
    /// Mute or unmute a call.
    Mute {
        /// The call.
        id: u32,
        /// Muted (`true`) or not.
        muted: bool,
    },
    /// Video into an active audio call, or the call back to audio only.
    CallVideo {
        /// The call.
        id: u32,
        /// On (`true`) or off.
        on: bool,
    },
    /// Search the address book.
    SearchDirectory {
        /// The text.
        text: String,
    },
    /// Join a meeting.
    JoinMeeting {
        /// The focus URI.
        focus: String,
    },
    /// Schedule a meeting (lifetime in minutes); `join`: join it at once (meet now).
    ScheduleMeeting {
        /// The subject.
        subject: String,
        /// Lifetime in minutes.
        minutes: u64,
        /// Who gets in directly.
        access: crate::model::MeetingAccess,
        /// Join it at once.
        join: bool,
    },
    /// Change a meeting.
    ChangeMeeting {
        /// The meeting's ID.
        conference_id: String,
        /// The subject.
        subject: String,
        /// Lifetime in minutes.
        minutes: u64,
        /// Who gets in directly.
        access: crate::model::MeetingAccess,
    },
    /// Cancel a meeting.
    CancelMeeting {
        /// The meeting's ID.
        conference_id: String,
    },
    /// Join a meeting by its https link (the join manager names the focus).
    JoinMeetingLink {
        /// The meeting link.
        link: String,
    },
    /// Read the Conversation History folder in Exchange.
    LoadHistory,
    /// Read one entry of it.
    OpenHistory {
        /// The history item's ID.
        id: String,
    },
    /// Rate an ended call (1–5 stars).
    RateCall {
        /// The call.
        id: u32,
        /// Stars (1–5).
        stars: u8,
    },
    /// Transfer a call to the party of another call (attended transfer).
    TransferToCall {
        /// The call.
        id: u32,
        /// The other call.
        target: u32,
    },
    /// Join the audio of the meeting of this group conversation.
    JoinMeetingAudio {
        /// The conversation.
        key: ConvKey,
    },
    /// Join the meeting with audio and video.
    JoinMeetingVideo {
        /// The conversation.
        key: ConvKey,
    },
    /// View what is shared in the meeting.
    ViewMeetingScreen {
        /// The conversation.
        key: ConvKey,
    },
    /// The user compared the safety number with this member and accepts its new key.
    AcceptE2eeKey {
        /// The conversation.
        key: ConvKey,
        /// The user's address.
        uri: String,
    },
    /// A presenter's command in the meeting of this conversation.
    ConferenceCommand {
        /// The conversation.
        key: ConvKey,
        /// The command.
        command: crate::model::ConfCommand,
    },
    /// The listener's own volume for one participant of the meeting (0–200 percent).
    ParticipantVolume {
        /// The conversation.
        key: ConvKey,
        /// The participant.
        user: String,
        /// Volume (percent, 0–200).
        percent: u16,
    },
    /// Fetch the own meetings again.
    RefreshMeetings,
    /// Schedule the own static meeting ("my meeting room").
    CreateStaticMeeting,
    /// Ask for control of the screen shared in a call, or give it back.
    RemoteControl {
        /// The call.
        call: u32,
        /// On (`true`) or off.
        on: bool,
    },
    /// Mouse and keyboard for the screen shared in a call (while we have control).
    RemoteInput {
        /// The call.
        call: u32,
        /// Mouse and keyboard input.
        input: Vec<crate::model::RemoteInput>,
    },
    /// Accept an invitation.
    AcceptInvitation {
        /// The invitation's index.
        index: usize,
    },
    /// Decline an invitation.
    DeclineInvitation {
        /// The invitation's index.
        index: usize,
    },
    /// The local preferences changed (favourites, contrast, scale).
    PrefsChanged,
    /// The answer to a trust question (true: trust the domain and remember it).
    AnswerTrust(bool),
    /// Add a person to the contact list (into this group, else the default group).
    AddContact {
        /// The user's address.
        uri: String,
        /// The name.
        name: String,
        /// The group, if any.
        group: Option<String>,
    },
    /// Remove a contact.
    RemoveContact {
        /// The user's address.
        uri: String,
    },
    /// Put a contact into this group (instead of its present groups).
    /// Put the contact into this group as well.
    CopyContact {
        /// The user's address.
        uri: String,
        /// The group to copy to.
        group: String,
    },
    /// Move a contact to a group.
    MoveContact {
        /// The user's address.
        uri: String,
        /// The group to move to.
        group: String,
    },
    /// Add a group.
    AddGroup {
        /// The name.
        name: String,
    },
    /// Rename a group.
    RenameGroup {
        /// Its name.
        name: String,
        /// The new name.
        to: String,
    },
    /// Delete a group.
    DeleteGroup {
        /// The name.
        name: String,
    },
    /// Take a distribution group off the contact list, found by its e-mail address – never by
    /// its name, which a plain group may share.
    RemoveDistributionGroup {
        /// The distribution group's address.
        email: String,
    },
    /// Change a person's privacy relationship (`None`: back to the server's default).
    SetRelation {
        /// The user's address.
        uri: String,
        /// The relationship (`None`: none).
        relation: Option<crate::model::Relation>,
    },
    /// Done with a new subscriber (seen; added or not).
    AcknowledgeSubscriber {
        /// The user's address.
        uri: String,
    },
    /// List the members of a distribution group (address book).
    ExpandGroup {
        /// The distribution group's address.
        email: String,
    },
    /// Remove the password kept in the keyring for the last sign-in address.
    ForgetPassword,
    /// Tones in a call (DTMF).
    Dtmf {
        /// The call.
        id: u32,
        /// The digits.
        digits: String,
    },
    /// Close the application (signs out first).
    Quit,
    /// Minimize the main window.
    Minimize,
    /// Play a test tone on this speaker (empty: the system's default).
    TestSpeaker {
        /// The device.
        device: String,
    },
    /// Listen to this microphone for a few seconds and show its level (empty: the default).
    TestMicrophone {
        /// The device.
        device: String,
    },
    /// Write an e-mail to this address in the system's mail program.
    SendEmail {
        /// The address.
        address: String,
    },
    /// Bring the main window forward.
    FocusMain,
    /// The content of the meeting of this group conversation (function 44).
    JoinContent {
        /// The conversation.
        key: ConvKey,
    },
    /// Leave the meeting content.
    LeaveContent {
        /// The conversation.
        key: ConvKey,
    },
    /// A vote in a poll of the meeting content.
    Vote {
        /// The conversation.
        key: ConvKey,
        /// The content's ID.
        content: i64,
        /// The choice.
        choice: i64,
    },
    /// New meeting content (a whiteboard or a poll); joins the content first if needed.
    CreateContent {
        /// The conversation.
        key: ConvKey,
        /// What to create.
        content: crate::content::NewContent,
    },
    /// Drawing on a whiteboard of the meeting content.
    Draw {
        /// The conversation.
        key: ConvKey,
        /// The content's ID.
        content: i64,
        /// What is drawn.
        draw: crate::content::Draw,
    },
    /// An OpenDocument presentation to present in an end-to-end meeting (the application
    /// asks for the file).
    SharePresentation {
        /// The conversation.
        key: ConvKey,
    },
    /// The slide of a presentation shown to everybody.
    PresentSlide {
        /// The conversation.
        key: ConvKey,
        /// The content's ID.
        content: i64,
        /// The slide.
        at: usize,
    },
    /// The new text of shared notes, edited from the text at `version`.
    EditNote {
        /// The conversation.
        key: ConvKey,
        /// The content's ID.
        content: i64,
        /// The version the edit started from.
        version: u64,
        /// The text.
        text: String,
    },
    /// Persistent chat: connect to the chat server, list our rooms and join them.
    LoadRooms,
    /// A message to a persistent chat room.
    SendToRoom {
        /// The room's URI.
        room: String,
        /// The text.
        text: String,
    },
}

/// The sign-in form. The password leaves the form with the intent; the field is cleared.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SignIn {
    /// The sign-in address.
    pub address: String,
    /// The user name (NTLM; empty: from the address).
    pub user: String,
    /// The domain (NTLM).
    pub domain: String,
    /// The password.
    pub password: String,
    /// `host:port`; empty means Autodiscover and DNS.
    pub server: String,
    /// Try Kerberos first (the system's ticket cache, else the password), NTLM as fallback.
    pub kerberos: bool,
    /// Sign in with TLS-DSK (a user certificate, got once with the password).
    pub tls_dsk: bool,
    /// Keep the password in the system's keyring after a successful sign-in (with `browser`:
    /// the identity provider's refresh token and the device key).
    pub remember: bool,
    /// Sign in in the system browser at the identity provider the server names (OpenID Connect,
    /// SR-84): no password in this program.
    pub browser: bool,
    /// Ask the server for SIP compression ([MS-SIPCOMP]; for slow links).
    pub compression: bool,
}

impl std::fmt::Debug for SignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignIn")
            .field("address", &self.address)
            .field("user", &self.user)
            .field("domain", &self.domain)
            .field("password", &"<hidden>")
            .field("server", &self.server)
            .field("kerberos", &self.kerberos)
            .field("tls_dsk", &self.tls_dsk)
            .field("compression", &self.compression)
            .field("remember", &self.remember)
            .field("browser", &self.browser)
            .finish()
    }
}

/// The labels of the modern layout's rail: icons only (the default; the name is the tooltip and
/// what a screen reader says), icons with their names, or names only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RailLabels {
    /// Icons.
    #[default]
    Icons,
    /// Icons and names.
    IconsText,
    /// Names.
    Text,
}

impl RailLabels {
    /// The name in the preferences file.
    pub fn key(self) -> &'static str {
        match self {
            Self::Icons => "icons",
            Self::IconsText => "icons_text",
            Self::Text => "text",
        }
    }

    /// The labels of a preferences name.
    pub fn from_key(v: &str) -> Option<Self> {
        [Self::Icons, Self::IconsText, Self::Text]
            .into_iter()
            .find(|c| c.key() == v)
    }
}

/// The window size the modern layout asks for when it is switched on (rail, list, conversation
/// and the card beside it).
pub const MODERN_SIZE: egui::Vec2 = egui::vec2(1240.0, 800.0);
/// Seconds a size request after a layout switch is repeated at most, and between repeats.
const FIT_FOR: f64 = 3.0;
const FIT_AGAIN: f64 = 0.25;

/// The search in an open conversation (Ctrl+F): what is looked for and which hit is shown.
/// Only the messages already on this device are searched.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ChatFind {
    pub key: crate::model::ConvKey,
    pub query: String,
    /// The hit shown (index into the hits).
    pub current: usize,
    /// The field takes the focus when drawn next.
    pub focus: bool,
    /// The hit last scrolled to (scrolling happens once per change).
    pub scrolled: Option<(String, usize)>,
}

/// Bounds of the stored column widths (points).
pub const LIST_WIDTH: std::ops::RangeInclusive<f32> = 220.0..=520.0;
/// See [`LIST_WIDTH`].
pub const CONTEXT_WIDTH: std::ops::RangeInclusive<f32> = 220.0..=480.0;

/// Local preferences: favourites (addresses or group titles), contrast and scale. No chat
/// content is ever part of them.
#[derive(Debug, Clone, PartialEq)]
pub struct Prefs {
    /// Favourites (addresses or group titles).
    pub favorites: BTreeSet<String>,
    /// Collapsed sections of the contact list (group names, `dg:` distribution groups), kept
    /// across restarts (issue #243).
    pub collapsed: BTreeSet<String>,
    /// The user's order of the groups (dragged), see `order`.
    pub group_order: Vec<String>,
    /// The user's order of the contacts per group (addresses), see `order`.
    pub contact_order: BTreeMap<String, Vec<String>>,
    /// Reopen the conversations that were open when signing in again (as the Windows client's
    /// option); `reopen` holds their peers (addresses only, no content).
    pub reopen_conversations: bool,
    /// See `reopen_conversations`.
    pub reopen: Vec<String>,
    /// Conversations pinned to the top of the list (MCE-06, kept on this device only): the
    /// peer's address, the meeting's focus or the room's address.
    pub pinned_chats: BTreeSet<String>,
    /// Ask how to join a meeting's audio (the Join Meeting Audio dialog).
    pub meeting_audio_ask: bool,
    /// Without asking: join a meeting's audio with the computer's devices (else no audio).
    pub meeting_audio_join: bool,
    /// Emoticons shown as pictures in conversations (else as typed).
    pub show_emoticons: bool,
    /// "Do not disturb" while the own screen is shared; the state before comes back after.
    pub dnd_while_sharing: bool,
    /// Voice processing of the microphone (MCE-01, local): echo cancellation, noise
    /// suppression (0 off, 1 low, 2 moderate, 3 high) and automatic gain control.
    pub echo_cancellation: bool,
    /// See `echo_cancellation`.
    pub noise_suppression: u8,
    /// See `echo_cancellation`.
    pub auto_gain: bool,
    /// Push-to-talk (MCE-06): a call stays muted and speaks only while the key is held.
    pub push_to_talk: bool,
    /// The data saver for weak connections (MCE-03): smaller, slower video both ways.
    pub data_saver: bool,
    /// Camera improvements on the device (MCE-05): automatic framing, light correction.
    pub auto_framing: bool,
    /// See `auto_framing`.
    pub light_fix: bool,
    /// The desktop's global shortcuts (portal) for mute and push-to-talk, also outside the
    /// window (MCE-06; off until chosen: the desktop asks the user to confirm them).
    pub global_shortcuts: bool,
    /// The camera's background (#249, local): 0 as it is, 1 blurred, 2 replaced by
    /// `video_background` (a PNG or JPEG the user chose), 3 an avatar instead of the camera.
    pub video_effect: u8,
    /// See `video_effect`.
    pub video_background: String,
    /// The avatar's look: skin, hair colour, hair style, shirt, background (indices into
    /// [`crate::theme::avatar`]'s palettes).
    pub avatar: [u8; 5],
    /// The manifest version of local models the setup assistant last offered (0: never).
    pub models_seen: u32,
    /// Live captions of the other side in calls (MCE-04, computed on this device).
    pub captions: bool,
    /// Translate the captions: 0 no, 1 into English, 2 into German (local models).
    pub captions_translate: u8,
    /// Conversations from people outside the own domain who are not contacts are declined.
    pub block_strangers: bool,
    /// The own picture shown to others (contactCard displayADPhoto).
    pub show_my_picture: bool,
    /// Contacts tagged for status change alerts: a notice when they become available.
    pub status_alerts: BTreeSet<String>,
    /// High contrast.
    pub high_contrast: bool,
    /// Interface scale.
    pub scale: f32,
    /// The modern layout's context pane is open.
    pub context_open: bool,
    /// The modern layout (the owner's UI package v2: one window with rail, list, main and
    /// context panel) instead of the default window structure of the Windows client.
    pub modern_layout: bool,
    /// Light, dark or as the desktop.
    pub theme: crate::theme::Choice,
    /// How the modern layout's rail labels its views.
    pub rail_labels: RailLabels,
    /// The modern layout's list and context column widths (points) when the user changed them.
    pub list_width: Option<f32>,
    /// See `list_width`.
    pub context_width: Option<f32>,
    /// Denser rows in the conversation, call and meeting lists.
    pub dense_lists: bool,
    /// The interface language.
    pub lang: Lang,
    /// The main window stays on top.
    pub always_on_top: bool,
    /// Contact photos instead of initials.
    pub show_pictures: bool,
    /// Contacts in one line (name only) instead of two (name and status).
    pub compact_contacts: bool,
    /// Contacts sorted by availability.
    pub sort_by_availability: bool,
    /// Away, offline and unknown contacts in a group of their own.
    pub away_group: bool,
    /// Favourites in a group of their own.
    pub favorites_group: bool,
    /// A notification for new messages in conversations that are not open.
    pub message_alerts: bool,
    /// No notifications for messages while the own status is Do Not Disturb.
    pub quiet_when_dnd: bool,
    /// Text size in conversations.
    pub chat_text_size: f32,
    /// Check spelling as I type (where a dictionary for the language is installed).
    pub spell_check: bool,
    /// Closing the main window keeps CommSCraft running in the notification area (where the
    /// desktop has one).
    pub close_to_tray: bool,
    /// Sign in at the start when the keyring holds the password of the last address (as the
    /// Windows client does; can be switched off).
    pub auto_sign_in: bool,
    /// The main window's size when it was last changed (points), restored at the start.
    pub window_size: Option<[f32; 2]>,
    /// The main window was maximised when it was last changed (restored at the start).
    pub window_maximized: bool,
    /// The look of our messages (sent formatted where the other side accepts it).
    pub im_bold: bool,
    /// See `im_bold`.
    pub im_italic: bool,
    /// See `im_bold`.
    pub im_underline: bool,
    /// The colour of our messages; `None`: the default text colour.
    pub im_color: Option<[u8; 3]>,
    /// The user's location (published with the presence) and the last ones used.
    pub location: String,
    /// See `location`.
    pub recent_locations: Vec<String>,
    /// "Show others my location": off keeps the location here but publishes none.
    pub show_location: bool,
    /// Sounds on.
    pub sounds: bool,
    /// No sounds while the own status is Busy.
    pub quiet_sounds_busy: bool,
    /// The camera device; empty: the default.
    pub camera: String,
    /// Show the participant list when joining a meeting.
    pub meeting_participants: bool,
    /// The last sign-in address (no secret; offered in the sign-in form).
    pub last_address: String,
    /// The ALSA sound device for calls (empty: the system's default).
    pub audio_device: String,
    /// The microphone when it is another device (empty: the same as `audio_device`).
    pub mic_device: String,
    /// The device that rings and plays the alerts (empty: the system's default).
    pub ring_device: String,
    /// Start with the desktop session (an XDG autostart entry).
    pub autostart: bool,
    /// The open conversations as tabs of one window.
    pub tabbed_conversations: bool,
    /// Closing the tab window closes all tabs without asking.
    pub always_close_all_tabs: bool,
    /// Keep IM conversations in the Conversation History folder in Exchange.
    pub save_history: bool,
    /// Inactive after this many idle minutes (0: never).
    pub inactive_minutes: u32,
    /// Away after this many more minutes of being inactive (0: never).
    pub away_minutes: u32,
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            favorites: BTreeSet::new(),
            pinned_chats: BTreeSet::new(),
            collapsed: BTreeSet::new(),
            group_order: Vec::new(),
            contact_order: BTreeMap::new(),
            status_alerts: BTreeSet::new(),
            meeting_audio_ask: true,
            meeting_audio_join: true,
            show_emoticons: true,
            dnd_while_sharing: false,
            echo_cancellation: true,
            noise_suppression: 0,
            auto_gain: false,
            push_to_talk: false,
            data_saver: false,
            auto_framing: false,
            light_fix: false,
            global_shortcuts: false,
            video_effect: 0,
            video_background: String::new(),
            avatar: [2, 1, 0, 0, 0],
            models_seen: 0,
            captions: false,
            captions_translate: 0,
            block_strangers: false,
            show_my_picture: true,
            reopen_conversations: false,
            modern_layout: false,
            theme: crate::theme::Choice::Light,
            rail_labels: RailLabels::Icons,
            list_width: None,
            context_width: None,
            dense_lists: false,
            reopen: Vec::new(),
            high_contrast: false,
            scale: 1.0,
            context_open: true,
            lang: Lang::De,
            always_on_top: false,
            show_pictures: true,
            compact_contacts: false,
            sort_by_availability: false,
            away_group: false,
            favorites_group: true,
            message_alerts: true,
            quiet_when_dnd: true,
            chat_text_size: 14.0,
            spell_check: true,
            close_to_tray: true,
            auto_sign_in: true,
            window_size: None,
            window_maximized: false,
            im_bold: false,
            im_italic: false,
            im_underline: false,
            im_color: None,
            location: String::new(),
            recent_locations: Vec::new(),
            show_location: true,
            sounds: true,
            quiet_sounds_busy: false,
            camera: String::new(),
            meeting_participants: false,
            last_address: String::new(),
            save_history: true,
            tabbed_conversations: true,
            always_close_all_tabs: false,
            audio_device: String::new(),
            mic_device: String::new(),
            ring_device: String::new(),
            autostart: false,
            inactive_minutes: 5,
            away_minutes: 5,
        }
    }
}

/// The values of the schedule dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeetingDialog {
    /// `Some(conference ID)`: changing that meeting.
    pub change: Option<String>,
    /// The subject.
    pub subject: String,
    /// Lifetime in minutes.
    pub minutes: u64,
    /// Who gets in directly.
    pub access: crate::model::MeetingAccess,
}

/// The tabs of the main window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MainTab {
    /// Contacts.
    #[default]
    Contacts,
    /// Conversations.
    Conversations,
    /// Meetings.
    Meetings,
    /// Persistent chat rooms (only when the server offers them).
    Rooms,
}

/// How the contacts tab groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ContactsView {
    /// By group.
    #[default]
    Groups,
    /// By status.
    Status,
    /// By relationship.
    Relationships,
    /// New contacts (subscribers).
    New,
}

/// The filter of the conversations tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConvFilter {
    /// All.
    #[default]
    All,
    /// Missed.
    Missed,
    /// Calls.
    Calls,
}

/// The windows besides the main window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Win {
    /// A conversation.
    Conv(ConvKey),
    /// A call.
    Call(u32),
    /// The options.
    Options,
    /// About.
    About,
    /// A contact card.
    Card,
}

/// What the address dialog is for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AddressFor {
    /// A new conversation or group.
    #[default]
    NewChat,
    /// Invite into this group conversation.
    Invite(ConvKey),
    /// Transfer this call (blind transfer).
    Transfer(u32),
    /// Add a person to the contact list.
    AddContact,
    /// Call someone on behalf of the person in [`CommsUi`]'s `on_behalf_of` (AE-38).
    OnBehalf,
}

/// The address dialog: a new conversation or group, an invitation, a transfer target.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NewChat {
    /// The address typed.
    pub text: String,
    /// What it is for.
    pub purpose: AddressFor,
}

/// A sound device offered in the options: the ALSA name CommSCraft opens, the name the desktop
/// shows, and what it can do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioDevice {
    /// The ALSA name CommSCraft opens.
    pub name: String,
    /// The name the desktop shows.
    pub label: String,
    /// It plays sound.
    pub playback: bool,
    /// It records sound.
    pub capture: bool,
}

/// A global shortcut the desktop reports (portal `org.freedesktop.portal.GlobalShortcuts`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlobalKey {
    /// Mute or unmute.
    ToggleMute,
    /// Push-to-talk pressed.
    TalkDown,
    /// Push-to-talk released.
    TalkUp,
}

/// Shared notes on the stage: the text and the note's version it started from; `edited` once
/// the user typed (until then it follows the note).
#[derive(Debug, Clone)]
pub(crate) struct NoteDraft {
    pub base: u64,
    pub text: String,
    pub edited: bool,
    /// Applied: the note's version and refusals then; the draft goes once the note changes,
    /// and stays when the edit is refused.
    pub sent: Option<(u64, u64)>,
    /// A line too long, or too many lines, to apply.
    pub too_long: bool,
}

/// The whole interface: state from the adapter plus the interface's own state.
pub struct CommsUi {
    /// State from the adapter.
    pub state: AppState,
    /// The preferences.
    pub prefs: Prefs,
    /// The texts.
    pub t: &'static Texts,
    /// Local time offset to UTC in seconds.
    pub utc_offset: i64,
    /// Unix seconds of this frame.
    pub now: u64,
    /// The offline demo runs.
    pub demo: bool,
    /// The logo texture, once loaded.
    pub logo: Option<egui::TextureHandle>,
    pub(crate) view: View,
    pub(crate) selected_conv: Option<ConvKey>,
    pub(crate) selected_contact: Option<String>,
    pub(crate) selected_meeting: Option<usize>,
    pub(crate) search: String,
    /// The person whose earlier conversations the conversations tab is limited to ("Find
    /// previous conversations" in the contact menu); empty for all.
    pub(crate) previous_with: String,
    pub(crate) focus_search: bool,
    /// The view the modern layout's search was started from (typing shows the contacts view);
    /// Escape goes back to it, with the typing focus in the open conversation.
    pub(crate) search_return: Option<View>,
    pub(crate) drafts: BTreeMap<ConvKey, String>,
    pub(crate) focus_composer: bool,
    /// Keyboard navigation: lists as one Tab stop, F6 between the regions.
    pub(crate) nav: crate::nav::Nav,
    pub(crate) new_chat: Option<NewChat>,
    /// The person the address dialog calls for ([`AddressFor::OnBehalf`]).
    pub(crate) on_behalf_of: Option<String>,
    /// The command palette while open (MCE-06): the text typed and the chosen entry.
    pub(crate) command_palette: Option<(String, usize)>,
    pub(crate) sign_in: SignIn,
    pub(crate) typing_since: BTreeMap<ConvKey, u64>,
    pub(crate) last_search: String,
    /// The search text waiting to settle before it goes to the server, and since when (s).
    pub(crate) search_pending: (String, f64),
    pub(crate) intents: Vec<UiIntent>,
    pub(crate) window_width: f32,
    /// Counts resets of the column widths: the panels take a new id, so egui forgets the
    /// dragged width.
    pub(crate) columns_reset: u32,
    /// The search in an open conversation, if one is open.
    pub(crate) find: Option<ChatFind>,
    /// What the desktop reports as its theme (`None`: unknown), for "as the system".
    pub(crate) system_dark: Option<bool>,
    /// The desktop's colour scheme as the app read it (the portal's `color-scheme`): `Some`
    /// wins over what the window system says (winit reports nothing on Wayland).
    pub desktop_dark: Option<bool>,
    /// The layout drawn last frame, to notice a switch.
    layout_seen: Option<bool>,
    /// The window size the window structure had before the switch to the modern layout.
    windows_size: Option<egui::Vec2>,
    /// A size asked for after a switch of the layout, until the window has it: (size, input
    /// time of the last request, input time of the first).
    fit_pending: Option<(egui::Vec2, f64, f64)>,
    /// The next group conversation that appears is selected (the user just started or joined
    /// one).
    pub(crate) select_next_group: bool,
    pub(crate) tab: MainTab,
    pub(crate) contacts_view: ContactsView,
    pub(crate) conv_filter: ConvFilter,
    pub(crate) note: String,
    /// The note as last published (or received).
    pub(crate) published_note: String,
    /// The own note as the server last showed it (taken into the field when it changes).
    pub(crate) seen_note: String,
    /// The newest warning the user closed (its time).
    pub(crate) dismissed_alert: u64,
    /// The name dialog: a new group, or renaming one (its old name).
    pub(crate) group_dialog: Option<(Option<String>, String)>,
    /// The meeting link typed in the meetings tab.
    pub(crate) meeting_link: String,
    /// Conversations whose IM area is hidden below the stage.
    pub(crate) im_hidden: BTreeSet<ConvKey>,
    /// Calls whose stage the user hid (Present → Hide stage): only the IM is shown.
    pub(crate) stage_hidden: BTreeSet<ConvKey>,
    /// The participant the user pinned to a meeting's gallery (Pin to Gallery): first tile.
    pub(crate) gallery_pin: std::collections::BTreeMap<ConvKey, String>,
    /// Whiteboards the user opened per conversation.
    pub(crate) board_open: std::collections::BTreeMap<ConvKey, i64>,
    /// Presentations the user browses on their own: the slide they look at.
    pub(crate) slide_own: std::collections::BTreeMap<(ConvKey, i64), usize>,
    /// Shared notes on the stage: (conversation, content) → the text as shown or edited.
    pub(crate) note_drafts: std::collections::BTreeMap<(ConvKey, i64), NoteDraft>,
    /// Conversations whose presented whiteboard the user closed.
    pub(crate) board_closed: BTreeSet<ConvKey>,
    /// Conversations whose content pane is open ("Manage content").
    pub(crate) content_pane: BTreeSet<ConvKey>,
    /// Meetings whose content we joined by ourselves (once each).
    pub(crate) content_asked: BTreeSet<ConvKey>,
    /// Conversation windows grown to show a whiteboard.
    pub(crate) board_grown: BTreeSet<ConvKey>,
    /// "What would you like to start?" open for this conversation.
    pub(crate) start_picker: Option<ConvKey>,
    pub(crate) board_tool: BoardTool,
    pub(crate) board_color: [u8; 3],
    /// The stroke being drawn, in whiteboard units.
    pub(crate) board_draft: Vec<(f32, f32)>,
    /// Shapes erased during the current drag (each is asked for once).
    pub(crate) board_erased: BTreeSet<i64>,
    /// A text being typed: the whiteboard, where, what.
    pub(crate) board_typing: Option<(i64, (f32, f32), String)>,
    /// The new poll dialog: the conversation, the question and the choices.
    pub(crate) poll_dialog: Option<(ConvKey, String, Vec<String>)>,
    /// Calls whose IM pane got its first state (hidden unless there were messages).
    pub(crate) im_call_seen: BTreeSet<u32>,
    /// Conversation windows grown by the IM pane (they shrink again when it closes).
    pub(crate) im_widened: BTreeSet<ConvKey>,
    /// The tab window's close question is open.
    pub(crate) close_tabs_question: bool,
    /// The meeting options dialog: the meeting and the options being edited.
    pub(crate) meeting_options: Option<(ConvKey, crate::model::MeetingView)>,
    /// The meeting entry info dialog of this conversation.
    pub(crate) entry_info: Option<ConvKey>,
    /// The question before ending this meeting for everyone.
    pub(crate) end_meeting: Option<ConvKey>,
    /// The Join Meeting Audio dialog of this meeting conversation.
    pub(crate) meeting_audio: Option<ConvKey>,
    /// The next meeting that appears asks how to join its audio.
    ask_audio_next: bool,
    /// The own state before "Do not disturb while sharing" set it (restored afterwards).
    before_sharing: Option<crate::model::Presence>,
    /// The conversations to reopen were reopened (once per run).
    reopened: bool,
    /// The sound devices the desktop offers: (ALSA name, label).
    pub audio_devices: Vec<AudioDevice>,
    /// The push-to-talk key is held: in the window, through the desktop's global shortcut.
    ptt_window: bool,
    ptt_global: bool,
    /// The call push-to-talk last muted at its start (once per call).
    ptt_call: Option<u32>,
    /// The cameras for the options: (V4L2 device, the maker's name).
    pub cameras: Vec<(String, String)>,
    /// The camera's live picture on the options' video page (set by the adapter while the page
    /// is open).
    pub camera_preview: Option<egui::TextureHandle>,
    /// The schedule dialog: the meeting changed (its ID) or a new one, subject, minutes, access.
    pub(crate) meeting_dialog: Option<MeetingDialog>,
    /// Distribution groups whose members were asked for.
    pub(crate) expanded_groups: BTreeSet<String>,
    pub(crate) windows: Vec<Win>,
    pub(crate) focus_window: Option<Win>,
    /// A share waiting for the user's pick and confirmation in a window of its own (Windows,
    /// SR-112).
    pub(crate) share_confirm: Option<ShareAsk>,
    /// Wayland: after the main window came to the front with a notification's activation token,
    /// the conversation windows are left out until this time (egui seconds) and then made anew –
    /// a new window of the active program gets the focus, an existing one cannot be raised.
    pub raise_conversations_at: Option<f64>,
    pub(crate) options_page: usize,
    pub(crate) prefs_draft: Option<Prefs>,
    /// The call forwarding being edited in the options (OK sends it, Cancel drops it).
    pub(crate) forwarding_draft: Option<crate::model::CallForwarding>,
    /// The setup assistant is open, and the models chosen in it.
    pub(crate) setup_open: bool,
    pub(crate) setup_choice: BTreeSet<String>,
    pub(crate) card: Option<String>,
    /// Where the docked contact card was put last (moved along with the main window).
    pub(crate) card_dock: Option<egui::Pos2>,
    pub(crate) participants_open: BTreeSet<ConvKey>,
    /// Joining a meeting's audio or video waits until we are let in (the focus turns the
    /// media away from someone in the lobby): the intent and when it was asked for.
    pub(crate) media_after_lobby: Vec<(UiIntent, u64)>,
    /// Message notifications the user ignored: conversation and its message count then.
    pub(crate) toasts_seen: BTreeSet<(ConvKey, usize)>,
    /// The desktop shows the notifications (`notes`); the interface's own window stays closed.
    pub system_notifications: bool,
    /// The dictionary for spell checking in the composer, once the application loaded it.
    pub speller: Option<std::sync::Arc<dyn crate::spell::Speller>>,
    /// The suggestions of the open spelling menu: the word and its spellings.
    pub(crate) spell_menu: Option<(String, Vec<String>)>,
    /// Calls whose window was opened once (closing it does not open it again).
    pub(crate) call_windows_opened: BTreeSet<u32>,
    /// A screenshot of a window of its own, taken in that window's own frame (tests and
    /// documentation).
    pub screenshot: Option<(Win, egui::ScreenshotCallback)>,
    /// The keyring holds a password for this sign-in address (set by the application).
    pub stored_password_for: Option<String>,
    /// Textures of the contact photos, made when first shown.
    pub(crate) textures: std::cell::RefCell<BTreeMap<String, egui::TextureHandle>>,
    /// The coloured emoticon pictures by emoji (Noto Color Emoji, given by the app); without
    /// one the emoji character is shown.
    pub(crate) emoticon_images: BTreeMap<String, std::sync::Arc<egui::ColorImage>>,
    /// The received video per call: picture count and texture.
    pub(crate) video_textures: std::cell::RefCell<BTreeMap<u32, (u64, egui::TextureHandle)>>,
    /// Textures of slide pictures, by the picture (kept with it).
    pub(crate) slide_textures: std::cell::RefCell<crate::views::slides::Textures>,
    /// Decodes the pictures of slides (set by the application, which has the decoders).
    pub picture_decoder: Option<crate::slides::Decoder>,
    /// Keys and modifiers held down at the sharer of a screen we control.
    pub(crate) remote_held: crate::remote_input::Held,
}

impl CommsUi {
    /// The interface in `lang`, `utc_offset` seconds from UTC.
    pub fn new(lang: Lang, utc_offset: i64) -> Self {
        Self {
            state: AppState::default(),
            prefs: Prefs::default(),
            t: lang.texts(),
            utc_offset,
            now: 0,
            demo: false,
            logo: None,
            view: View::Contacts,
            selected_conv: None,
            selected_contact: None,
            selected_meeting: None,
            search: String::new(),
            previous_with: String::new(),
            focus_search: false,
            search_return: None,
            drafts: BTreeMap::new(),
            nav: crate::nav::Nav::default(),
            focus_composer: false,
            new_chat: None,
            on_behalf_of: None,
            command_palette: None,
            sign_in: SignIn::default(),
            typing_since: BTreeMap::new(),
            last_search: String::new(),
            search_pending: (String::new(), 0.0),
            intents: Vec::new(),
            window_width: 1440.0,
            columns_reset: 0,
            find: None,
            system_dark: None,
            desktop_dark: None,
            layout_seen: None,
            windows_size: None,
            fit_pending: None,
            select_next_group: false,
            tab: MainTab::Contacts,
            contacts_view: ContactsView::Groups,
            conv_filter: ConvFilter::All,
            note: String::new(),
            published_note: String::new(),
            seen_note: String::new(),
            dismissed_alert: 0,
            group_dialog: None,
            meeting_link: String::new(),
            im_hidden: BTreeSet::new(),
            stage_hidden: BTreeSet::new(),
            gallery_pin: std::collections::BTreeMap::new(),
            board_open: std::collections::BTreeMap::new(),
            slide_own: std::collections::BTreeMap::new(),
            note_drafts: std::collections::BTreeMap::new(),
            board_closed: BTreeSet::new(),
            content_pane: BTreeSet::new(),
            content_asked: BTreeSet::new(),
            board_grown: BTreeSet::new(),
            start_picker: None,
            board_tool: BoardTool::Pen,
            board_color: [0, 0, 0],
            board_draft: Vec::new(),
            board_erased: BTreeSet::new(),
            board_typing: None,
            poll_dialog: None,
            im_call_seen: BTreeSet::new(),
            im_widened: BTreeSet::new(),
            close_tabs_question: false,
            meeting_options: None,
            entry_info: None,
            end_meeting: None,
            meeting_audio: None,
            ask_audio_next: false,
            before_sharing: None,
            reopened: false,
            audio_devices: Vec::new(),
            ptt_window: false,
            ptt_global: false,
            ptt_call: None,
            cameras: Vec::new(),
            camera_preview: None,
            meeting_dialog: None,
            expanded_groups: BTreeSet::new(),
            windows: Vec::new(),
            focus_window: None,
            share_confirm: None,
            raise_conversations_at: None,
            options_page: 0,
            prefs_draft: None,
            forwarding_draft: None,
            setup_open: false,
            setup_choice: BTreeSet::new(),
            card: None,
            card_dock: None,
            participants_open: BTreeSet::new(),
            media_after_lobby: Vec::new(),
            toasts_seen: BTreeSet::new(),
            system_notifications: false,
            speller: None,
            spell_menu: None,
            call_windows_opened: BTreeSet::new(),
            screenshot: None,
            stored_password_for: None,
            textures: std::cell::RefCell::new(BTreeMap::new()),
            emoticon_images: BTreeMap::new(),
            video_textures: std::cell::RefCell::new(BTreeMap::new()),
            slide_textures: std::cell::RefCell::new(BTreeMap::new()),
            picture_decoder: None,
            remote_held: Default::default(),
        }
    }

    /// The palette in force.
    pub fn palette(&self) -> Palette {
        let dark = self.prefs.theme.is_dark(self.system_dark);
        theme::palette(dark, self.prefs.high_contrast)
    }

    /// Puts text into the global search (as typed by the user).
    /// Opens the setup assistant for the local models; the missing and outdated ones are
    /// preselected.
    pub fn open_setup(&mut self) {
        self.setup_open = true;
        self.setup_choice = self
            .state
            .models
            .iter()
            .filter(|m| {
                // Updates always; of the missing ones the captions (translation is a choice).
                m.status == crate::model::ModelStatus::Outdated
                    || (m.status == crate::model::ModelStatus::Missing
                        && m.function == crate::model::ModelFunction::Captions)
            })
            .map(|m| m.name.clone())
            .collect();
    }

    /// The setup assistant's Later (or Close) button.
    pub fn close_setup(&mut self) {
        if self.setup_open {
            self.setup_open = false;
            self.emit(UiIntent::SetupSeen);
        }
    }

    /// Whether the setup assistant is open.
    pub fn setup_open(&self) -> bool {
        self.setup_open
    }

    /// A background picture the file chooser returned: into the open options (applied with OK);
    /// `false` when the options are not open (the caller then sets the preferences itself).
    pub fn background_chosen(&mut self, path: &str) -> bool {
        match self.prefs_draft.as_mut() {
            Some(d) => {
                d.video_background = path.to_string();
                d.video_effect = 2;
                true
            }
            None => false,
        }
    }

    /// Sets the search text (at most 128 characters).
    pub fn set_search(&mut self, text: &str) {
        self.search = text.chars().take(128).collect();
    }

    /// What the main window shows.
    pub fn view(&self) -> View {
        self.view
    }

    /// Selects what the main window shows (the views of the command line map to its tabs).
    /// The contacts tab's sub-view (Groups, Status, Relationships, New), as its buttons choose.
    pub fn set_contacts_view(&mut self, v: ContactsView) {
        self.set_view(View::Contacts);
        self.contacts_view = v;
    }

    /// Selects what the main window shows.
    pub fn set_view(&mut self, v: View) {
        self.view = v;
        self.tab = match v {
            View::Chats => MainTab::Conversations,
            View::Contacts => MainTab::Contacts,
            // No telephony in this interface: calls are listed with the conversations.
            View::Calls => {
                self.conv_filter = ConvFilter::Calls;
                MainTab::Conversations
            }
            View::Meetings => MainTab::Meetings,
            View::Rooms => MainTab::Rooms,
            View::Settings => {
                self.open_options(0);
                self.tab
            }
        };
    }

    /// While the options' video page is shown: the camera to preview (the chosen one; empty for
    /// the default). `None` otherwise – the preview stops.
    /// The options as being edited (not yet confirmed), while the options are open.
    pub fn prefs_draft(&self) -> Option<&Prefs> {
        self.prefs_draft.as_ref()
    }

    /// The camera the options page wants a preview of, if it is open.
    pub fn camera_preview_wanted(&self) -> Option<String> {
        let open = self.windows.contains(&Win::Options) && self.options_page == 9;
        open.then(|| {
            self.prefs_draft
                .as_ref()
                .map_or_else(|| self.prefs.camera.clone(), |p| p.camera.clone())
        })
    }

    /// The selected conversation.
    pub fn selected_conversation(&self) -> Option<ConvKey> {
        self.selected_conv
    }

    /// The session of the conversation the user is looking at: the one shown in a window that
    /// has the focus and is not minimized (the tab in front in the tabbed window). `None` while
    /// no conversation window has the focus – a new message then gets a desktop notification,
    /// as also for every conversation not in front.
    pub fn seen_session(&self, ctx: &egui::Context) -> Option<u32> {
        let focused = |id: egui::ViewportId| {
            ctx.input_for(id, |i| {
                i.viewport().focused == Some(true) && i.viewport().minimized != Some(true)
            })
        };
        let session = |k: ConvKey| self.state.conversation(k).and_then(|c| c.session);
        let convs = || {
            self.windows.iter().filter_map(|w| match w {
                Win::Conv(k) => Some(*k),
                _ => None,
            })
        };
        if ctx.embed_viewports() {
            return focused(egui::ViewportId::ROOT)
                .then_some(self.selected_conv)
                .flatten()
                .and_then(session);
        }
        if self.prefs.tabbed_conversations {
            return focused(egui::ViewportId::from_hash_of("conversations"))
                .then_some(self.selected_conv)
                .flatten()
                .filter(|k| convs().any(|c| c == *k))
                .and_then(session);
        }
        convs()
            .find(|k| focused(egui::ViewportId::from_hash_of(("conv", k.0))))
            .and_then(session)
    }

    /// Opens (or brings forward) the window of a conversation.
    pub fn select_conversation(&mut self, key: ConvKey) {
        self.view = View::Chats;
        self.selected_conv = Some(key);
        self.focus_composer = true;
        if let Some(c) = self.state.conversation_mut(key) {
            c.unread = 0;
        }
        let open_participants = self.prefs.meeting_participants
            && self.state.conversation(key).is_some_and(|c| c.is_group());
        if open_participants {
            self.participants_open.insert(key);
        }
        self.open_window(Win::Conv(key));
    }

    /// A person's picture: the photo when there is one (and pictures are shown), else initials.
    pub(crate) fn avatar(
        &self,
        ui: &mut Ui,
        uri: Option<&str>,
        name: &str,
        diameter: f32,
        presence: Option<Presence>,
        pal: &Palette,
    ) {
        let oof = presence.is_some()
            && uri.is_some_and(|u| self.state.oof_notes.contains(&u.to_ascii_lowercase()));
        match uri.and_then(|u| self.photo_texture(ui.ctx(), u)) {
            Some(tex) => crate::widgets::avatar_photo(ui, &tex, diameter, presence, oof, pal),
            None => crate::widgets::avatar_marked(ui, name, diameter, presence, oof, pal),
        }
    }

    /// A person's photo as a texture, when there is one and pictures are shown.
    pub(crate) fn photo_texture(
        &self,
        ctx: &egui::Context,
        uri: &str,
    ) -> Option<egui::TextureHandle> {
        if !self.prefs.show_pictures {
            return None;
        }
        let p = self.state.photos.get(uri)?.clone();
        let tex = self
            .textures
            .borrow_mut()
            .entry(uri.to_string())
            .or_insert_with(|| {
                let img = egui::ColorImage::from_rgba_unmultiplied([p.side, p.side], &p.rgba);
                ctx.load_texture(format!("photo:{uri}"), img, egui::TextureOptions::LINEAR)
            })
            .clone();
        Some(tex)
    }

    /// Puts an address into the sign-in form (the last one used).
    pub fn set_sign_in_address(&mut self, address: &str) {
        self.sign_in.address = address.chars().take(256).collect();
    }

    /// Ticks "keep the password" (the keyring already holds it).
    pub fn set_sign_in_remember(&mut self, on: bool) {
        self.sign_in.remember = on;
    }

    /// Sign in in the browser (a stored identity provider sign-in).
    pub fn set_sign_in_browser(&mut self, on: bool) {
        self.sign_in.browser = on;
    }

    /// Whether the user chose to sign in in the browser.
    pub fn sign_in_browser(&self) -> bool {
        self.sign_in.browser
    }

    /// The viewport of a window of its own (screenshots).
    pub fn viewport_of(&self, w: Win) -> egui::ViewportId {
        views::conv_window::viewport_of(w)
    }

    /// The open windows besides the main window.
    /// The unsent text of a conversation.
    pub fn draft(&self, key: ConvKey) -> Option<&str> {
        self.drafts.get(&key).map(String::as_str)
    }

    /// The open windows besides the main window.
    pub fn windows(&self) -> &[Win] {
        &self.windows
    }

    /// Opens a window and gives it the focus.
    pub fn open_window(&mut self, w: Win) {
        if !self.windows.contains(&w) {
            self.windows.push(w);
        }
        self.focus_window = Some(w);
        // The modern layout has no other windows: a conversation, a call, the contact card and
        // the options show in its main panel (the about box stays a small window).
        if self.prefs.modern_layout {
            match w {
                Win::Conv(k) => {
                    self.view = View::Chats;
                    self.selected_conv = Some(k);
                    self.focus_composer = true;
                    if let Some(c) = self.state.conversation_mut(k) {
                        c.unread = 0;
                    }
                }
                Win::Call(id) => {
                    self.view = View::Chats;
                    if let Some(k) = self
                        .state
                        .calls
                        .iter()
                        .find(|c| c.id == id)
                        .and_then(|c| self.state.conversation_of_call(c))
                    {
                        self.selected_conv = Some(k);
                    }
                }
                Win::Card => self.view = View::Contacts,
                Win::Options => self.view = View::Settings,
                Win::About => {}
            }
        }
    }

    /// Closes a window.
    pub fn close_window(&mut self, w: Win) {
        self.windows.retain(|x| *x != w);
        if w == Win::Options {
            self.prefs_draft = None;
            self.forwarding_draft = None;
            if self.view == View::Settings {
                self.view = View::Chats;
            }
        }
        if w == Win::Card {
            self.card = None;
        }
        if let Win::Conv(k) = w {
            if self.selected_conv == Some(k) {
                self.selected_conv = None;
            }
        }
        // As in the Windows client: closing the window of a call ends it (a meeting's audio
        // and video too); an incoming call that still rings is left alone.
        let ending: Vec<u32> = self
            .state
            .calls
            .iter()
            .filter(|c| c.state != crate::model::CallState::Incoming)
            .filter(|c| match w {
                Win::Conv(k) => self.state.conversation_of_call(c) == Some(k),
                Win::Call(id) => c.id == id,
                _ => false,
            })
            .map(|c| c.id)
            .collect();
        for id in ending {
            self.intents.push(UiIntent::HangUp { id });
        }
    }

    /// Takes an ended conversation off the list and drops its window; nothing goes to the
    /// session (there is no live session or call left in it, see `State::deletable`).
    pub fn delete_conversation(&mut self, key: ConvKey) {
        if !self.state.delete_conversation(key) {
            return;
        }
        self.windows.retain(|w| *w != Win::Conv(key));
        if self.focus_window == Some(Win::Conv(key)) {
            self.focus_window = None;
        }
        if self.selected_conv == Some(key) {
            self.selected_conv = None;
        }
        self.participants_open.remove(&key);
    }

    /// Opens the options at `page`.
    pub fn open_options(&mut self, page: usize) {
        self.options_page = page.min(13);
        self.open_window(Win::Options);
    }

    /// Opens a contact's card.
    pub fn open_card(&mut self, uri: &str) {
        self.card = Some(uri.to_string());
        self.open_window(Win::Card);
    }

    /// Brings the main window forward (dialogs that live there, like the address dialog).
    pub fn focus_main(&mut self) {
        self.focus_window = None;
        self.intents.push(UiIntent::FocusMain);
    }

    /// A call (with video when asked); its window opens when the session reports it.
    pub fn call(&mut self, peer: &str, video: bool) {
        let peer = peer.to_string();
        self.emit(if video {
            UiIntent::VideoCall { peer }
        } else {
            UiIntent::CallUser { peer }
        });
    }

    /// Shows a contact in the contacts view.
    pub fn select_contact(&mut self, uri: &str) {
        self.view = View::Contacts;
        self.selected_contact = Some(uri.to_string());
    }

    /// The intents emitted outside a frame (by `chat_with` and the like).
    pub fn take_intents(&mut self) -> Vec<UiIntent> {
        std::mem::take(&mut self.intents)
    }

    /// The next group conversation that appears is the one the user asked for: select it.
    pub fn expect_group(&mut self) {
        self.select_next_group = true;
    }

    /// High priority on or off for a conversation's messages (the composer's "!").
    pub fn set_urgent(&mut self, key: ConvKey, urgent: bool) {
        if let Some(c) = self.state.conversation_mut(key) {
            c.urgent = urgent;
        }
    }

    /// Shows or hides the IM pane beside a call's stage (the stage's chat button).
    pub fn set_im_pane(&mut self, key: ConvKey, shown: bool) {
        if shown {
            self.im_hidden.remove(&key);
        } else {
            self.im_hidden.insert(key);
        }
    }

    /// The coloured emoticon pictures (emoji, RGBA picture), given once by the app.
    pub fn set_emoticon_images(&mut self, images: Vec<(String, egui::ColorImage)>) {
        self.emoticon_images = images
            .into_iter()
            .map(|(e, img)| (e, std::sync::Arc::new(img)))
            .collect();
    }

    /// The texture of an emoticon's picture, made when first shown.
    pub(crate) fn emoticon_texture(
        &self,
        ctx: &egui::Context,
        emoji: &str,
    ) -> Option<egui::TextureHandle> {
        let img = self.emoticon_images.get(emoji)?;
        let key = format!("emo:{emoji}");
        let mut cache = self.textures.borrow_mut();
        Some(
            cache
                .entry(key.clone())
                .or_insert_with(|| {
                    ctx.load_texture(key, (**img).clone(), egui::TextureOptions::LINEAR)
                })
                .clone(),
        )
    }

    /// Drops the textures of a window that is gone (they belong to its painter); they are
    /// loaded again in the next window.
    pub fn forget_textures(&mut self) {
        self.logo = None;
        self.textures.borrow_mut().clear();
        self.video_textures.borrow_mut().clear();
        self.slide_textures.borrow_mut().clear();
    }

    /// Applies an adapter event; a group the user just started or joined is selected.
    pub fn apply(&mut self, e: crate::model::AppEvent) {
        self.apply_event(e);
        self.release_media_after_lobby();
        self.join_meeting_content();
    }

    /// As the Windows client: in a meeting with audio, once we are let in, its content (the web
    /// conferencing server: whiteboards, slides, polls) is joined too, so what others present
    /// is shown.
    fn join_meeting_content(&mut self) {
        if !self.state.capabilities.meeting_content.usable() {
            return;
        }
        let me = self.state.me.uri.clone();
        let keys: Vec<ConvKey> = self
            .state
            .calls
            .iter()
            .filter(|c| matches!(c.state, crate::model::CallState::Connected { .. }))
            .filter_map(|c| self.state.conversation_of_call(c))
            .collect();
        for key in keys {
            let Some(c) = self.state.conversation(key) else {
                continue;
            };
            let admitted = c.participants.iter().any(|p| p.uri == me && !p.waiting);
            let open = c.is_group() && c.state == crate::model::ConvState::Open;
            if open && admitted && c.content.is_none() && self.content_asked.insert(key) {
                self.intents.push(UiIntent::JoinContent { key });
            }
        }
    }

    /// How long a meeting's media waits for a roster that names us (a focus that sends none).
    const MEDIA_WAIT_FOR_ROSTER: u64 = 10;

    /// Whether joining this meeting's media has to wait: we are in its lobby, or its roster does
    /// not name us yet (then at most [`Self::MEDIA_WAIT_FOR_ROSTER`] seconds).
    fn media_waits(&self, key: ConvKey, asked: u64) -> bool {
        let Some(c) = self.state.conversation(key) else {
            return false;
        };
        let me = self.state.me.uri.as_str();
        match c.participants.iter().find(|p| p.uri == me) {
            Some(p) => p.waiting,
            None => {
                matches!(
                    c.state,
                    crate::model::ConvState::Opening | crate::model::ConvState::Open
                ) && self.now < asked.saturating_add(Self::MEDIA_WAIT_FOR_ROSTER)
            }
        }
    }

    /// Sends the media joins that no longer wait; drops those of conversations that ended.
    fn release_media_after_lobby(&mut self) {
        if self.media_after_lobby.is_empty() {
            return;
        }
        let pending = std::mem::take(&mut self.media_after_lobby);
        for (intent, asked) in pending {
            let key = match &intent {
                UiIntent::JoinMeetingAudio { key } | UiIntent::JoinMeetingVideo { key } => *key,
                _ => continue,
            };
            let ended = self.state.conversation(key).is_none_or(|c| {
                matches!(
                    c.state,
                    crate::model::ConvState::Ended | crate::model::ConvState::Failed(_)
                )
            });
            if ended {
                continue;
            }
            if self.media_waits(key, asked) {
                self.media_after_lobby.push((intent, asked));
            } else {
                self.intents.push(intent);
            }
        }
    }

    fn apply_event(&mut self, e: crate::model::AppEvent) {
        if let crate::model::AppEvent::OpenSession { session } = e {
            if let Some(k) = self.state.key_of_session(session) {
                self.select_conversation(k);
            }
            return;
        }
        let new_group = match &e {
            crate::model::AppEvent::GroupStarted { session, .. } => {
                self.select_next_group && self.state.key_of_session(*session).is_none()
            }
            _ => false,
        };
        let session = match &e {
            crate::model::AppEvent::GroupStarted { session, .. } => Some(*session),
            _ => None,
        };
        // Status change alert: a tagged contact who becomes available.
        let alert = match &e {
            crate::model::AppEvent::Presence {
                uri,
                presence: Some(crate::model::Presence::Available),
                ..
            } if self.prefs.status_alerts.contains(uri) => self
                .state
                .contacts
                .get(uri)
                .filter(|c| c.presence != crate::model::Presence::Available)
                .map(|c| (c.uri.clone(), self.now)),
            _ => None,
        };
        // A file offered to us opens the conversation with the sender (as the Windows client).
        let file_offer = match &e {
            crate::model::AppEvent::FileOffered {
                peer,
                incoming: true,
                ..
            } => Some(crate::model::label(peer)),
            _ => None,
        };
        self.state.apply(e);
        if let Some(peer) = file_offer {
            let key = self
                .state
                .conversations
                .iter()
                .rev()
                .find(|c| c.peer.as_deref() == Some(peer.as_str()) && c.room.is_none())
                .map(|c| c.key);
            if let Some(k) = key {
                self.open_window(Win::Conv(k));
            }
        }
        if let Some((uri, at)) = alert {
            let text = self.t.now_available(&self.state.name_of(&uri));
            self.state.apply(crate::model::AppEvent::Notice(
                crate::model::NoticeKind::Info,
                text,
                at,
            ));
        }
        if new_group {
            self.select_next_group = false;
            if let Some(k) = session.and_then(|s| self.state.key_of_session(s)) {
                if std::mem::take(&mut self.ask_audio_next) {
                    if self.prefs.meeting_audio_ask {
                        self.meeting_audio = Some(k);
                    } else if self.prefs.meeting_audio_join {
                        // As the options say: the computer's audio without asking.
                        self.emit(UiIntent::JoinMeetingAudio { key: k });
                    }
                }
                self.select_conversation(k);
            }
        }
    }

    /// Asks the user in a window of its own what to share in the conversation `key` – the
    /// whole desktop, a monitor or a window from `choices` – before anything is shared (Windows,
    /// SR-112); `window` picks the first window at the start (the menu's "share a window"; none
    /// is picked when there is none), otherwise the first entry. While one question waits, another is not asked (it would
    /// replace the one the user is reading). Without choices nothing is asked. Returns whether
    /// the question is asked (the answer's index is into these `choices`).
    pub fn confirm_desktop_share(
        &mut self,
        key: ConvKey,
        choices: Vec<ShareChoice>,
        window: bool,
    ) -> bool {
        if self.share_confirm.is_some() || choices.is_empty() {
            return false;
        }
        let picked = if window {
            choices
                .iter()
                .position(|c| matches!(c.kind, ShareKind::Window))
        } else {
            Some(0)
        };
        self.share_confirm = Some(ShareAsk {
            key,
            choices,
            picked,
        });
        true
    }

    /// Whether the own screen can be shared in the conversation `key`: 1:1, or in a meeting
    /// through its application sharing MCU, while video calls are possible (signed in).
    pub(crate) fn can_share_screen(&self, key: ConvKey) -> bool {
        self.state
            .conversation(key)
            .is_some_and(|c| c.peer.is_some() || (c.is_group() && c.session.is_some()))
            && self.state.capabilities.video_call.usable()
    }

    /// The answer in the window that asks what to share: yes shares the picked entry, no (or
    /// closing the window) shares nothing.
    pub fn answer_share_confirm(&mut self, yes: bool) {
        let Some(ask) = self.share_confirm.take() else {
            return;
        };
        match (yes, ask.picked) {
            (true, Some(choice)) => self.emit(UiIntent::ShareDesktopConfirmed {
                key: ask.key,
                choice,
            }),
            // Nothing picked yet: the question stays.
            (true, None) => self.share_confirm = Some(ask),
            (false, _) => {}
        }
    }

    /// Queues an intent for the adapter (a meeting's media waits until the lobby lets us in).
    pub fn emit(&mut self, i: UiIntent) {
        // A meeting's media waits until we are let in from its lobby.
        if let UiIntent::JoinMeetingAudio { key } | UiIntent::JoinMeetingVideo { key } = &i {
            if self.media_waits(*key, self.now) {
                self.media_after_lobby.push((i, self.now));
                return;
            }
        }
        if matches!(
            i,
            UiIntent::StartGroup { .. }
                | UiIntent::JoinMeeting { .. }
                | UiIntent::AcceptInvitation { .. }
        ) {
            self.select_next_group = true;
        }
        // Joining a meeting asks how to join its audio, as the Windows client does; so does
        // accepting an invitation into one (the Windows client goes on to the stage with audio).
        if matches!(
            i,
            UiIntent::JoinMeeting { .. }
                | UiIntent::JoinMeetingLink { .. }
                | UiIntent::AcceptInvitation { .. }
        ) {
            self.ask_audio_next = true;
            self.select_next_group = true;
        }
        self.intents.push(i);
    }

    /// The key a conversation is remembered by as favourite.
    pub fn favorite_id(&self, key: ConvKey) -> Option<String> {
        let c = self.state.conversation(key)?;
        Some(match (&c.peer, &c.room) {
            (Some(p), _) => p.clone(),
            (None, Some(r)) => format!("room:{}", r.uri),
            (None, None) => format!("group:{}", c.title),
        })
    }

    /// Adds or removes a favourite.
    pub fn toggle_favorite(&mut self, id: String) {
        if !self.prefs.favorites.remove(&id) {
            self.prefs.favorites.insert(id);
        }
        self.emit(UiIntent::PrefsChanged);
    }

    /// Opens (or selects) the conversation with a peer.
    pub fn chat_with(&mut self, peer: &str) {
        let key = match self.state.conversation_with(peer) {
            Some(k) => k,
            None => {
                let key = self.state.new_key();
                self.state
                    .apply(crate::model::AppEvent::ConversationOpening {
                        key,
                        peer: peer.to_string(),
                    });
                self.emit(UiIntent::StartConversation {
                    key,
                    peer: peer.to_string(),
                });
                key
            }
        };
        self.select_conversation(key);
    }

    /// Signed in: reopen the conversations of last time, once; afterwards keep the list of the
    /// open 1:1 conversations up to date (only while signed in, so signing out keeps it).
    fn keep_reopen_list(&mut self) {
        if self.demo || !self.state.connection.is_online() || self.state.me.uri.is_empty() {
            return;
        }
        if !self.reopened {
            self.reopened = true;
            if self.prefs.reopen_conversations {
                for peer in self.prefs.reopen.clone().iter().take(MAX_REOPEN) {
                    self.chat_with(peer);
                }
            }
            return;
        }
        let open: Vec<String> = if self.prefs.reopen_conversations {
            self.windows
                .iter()
                .filter_map(|w| match w {
                    Win::Conv(k) => self.state.conversation(*k).and_then(|c| c.peer.clone()),
                    _ => None,
                })
                .take(MAX_REOPEN)
                .collect()
        } else {
            Vec::new()
        };
        if open != self.prefs.reopen {
            self.prefs.reopen = open;
            self.emit(UiIntent::PrefsChanged);
        }
    }

    /// A global shortcut of the desktop (portal), also while the window is not focused.
    pub fn global_key(&mut self, key: GlobalKey) {
        match key {
            GlobalKey::ToggleMute => self.toggle_mute(),
            GlobalKey::TalkDown => self.talk(self.ptt_window, true),
            GlobalKey::TalkUp => self.talk(self.ptt_window, false),
        }
    }

    /// Mutes or unmutes the running call.
    pub(crate) fn toggle_mute(&mut self) {
        if let Some((id, muted)) = self.connected_call() {
            self.emit(UiIntent::Mute { id, muted: !muted });
        }
    }

    /// The running, connected call: its id and whether it is muted.
    pub(crate) fn connected_call(&self) -> Option<(u32, bool)> {
        self.state
            .active_call()
            .filter(|c| matches!(c.state, CallState::Connected { .. }) && !c.held)
            .map(|c| (c.id, c.muted))
    }

    /// Push-to-talk: a key pressed (in the window or globally) unmutes the running call, both
    /// released mute it again.
    fn talk(&mut self, window: bool, global: bool) {
        let before = self.ptt_window || self.ptt_global;
        self.ptt_window = window;
        self.ptt_global = global;
        let held = window || global;
        if !self.prefs.push_to_talk || held == before {
            return;
        }
        if let Some((id, muted)) = self.connected_call() {
            if muted == held {
                self.emit(UiIntent::Mute { id, muted: !held });
            }
        }
    }

    /// With push-to-talk a call starts muted (once; the user may unmute it by hand).
    fn push_to_talk_tick(&mut self) {
        if !self.prefs.push_to_talk {
            self.ptt_window = false;
            self.ptt_global = false;
            return;
        }
        if let Some((id, muted)) = self.connected_call() {
            if self.ptt_call != Some(id) {
                self.ptt_call = Some(id);
                if !muted && !self.ptt_window && !self.ptt_global {
                    self.emit(UiIntent::Mute { id, muted: true });
                }
            }
        }
    }

    fn shortcuts(&mut self, ctx: &Context) {
        let ctrl = |k| KeyboardShortcut::new(Modifiers::COMMAND, k);
        // Ctrl+M mutes or unmutes the running call (MCE-06).
        if ctx.input_mut(|i| i.consume_shortcut(&ctrl(Key::M))) {
            self.toggle_mute();
        }
        // Push-to-talk with the space bar while no field or button has the keyboard focus.
        if self.prefs.push_to_talk {
            let free = ctx.memory(|m| m.focused().is_none());
            // A field taking the focus while the key is held counts as released.
            let down = free && ctx.input(|i| i.key_down(Key::Space));
            self.talk(down, self.ptt_global);
        }
        self.push_to_talk_tick();
        if ctx.input_mut(|i| i.consume_shortcut(&ctrl(Key::K))) {
            self.focus_search = true;
        }
        // The command palette (MCE-06): Ctrl+Shift+P, as in many desktop programs.
        let palette = KeyboardShortcut::new(Modifiers::COMMAND | Modifiers::SHIFT, Key::P);
        if ctx.input_mut(|i| i.consume_shortcut(&palette)) {
            self.command_palette = match self.command_palette {
                Some(_) => None,
                None => Some((String::new(), 0)),
            };
        }
        if self.state.capabilities.chat.usable()
            && ctx.input_mut(|i| i.consume_shortcut(&ctrl(Key::N)))
        {
            self.new_chat = Some(NewChat::default());
        }
        let digits = [
            (Key::Num1, View::Chats),
            (Key::Num2, View::Contacts),
            (Key::Num3, View::Calls),
            (Key::Num4, View::Meetings),
        ];
        for (k, v) in digits {
            if ctx.input_mut(|i| i.consume_shortcut(&ctrl(k))) {
                self.set_view(v);
            }
        }
        // Ctrl+5: the chat rooms, where the server offers persistent chat.
        if self.state.capabilities.persistent_chat.usable()
            && ctx.input_mut(|i| i.consume_shortcut(&ctrl(Key::Num5)))
        {
            self.set_view(View::Rooms);
        }
        if self.command_palette.is_none()
            && ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape))
        {
            if self.new_chat.is_some() {
                self.new_chat = None;
            } else if self.find.is_some() {
                // The search in the open conversation.
                self.find = None;
            } else if !self.search.is_empty() {
                self.search.clear();
                if let Some(v) = self.search_return.take() {
                    self.set_view(v);
                    self.focus_composer = v == View::Chats && self.selected_conv.is_some();
                }
            }
        }
    }

    /// Draws one frame and returns what the user asked for.
    /// As the Windows client's option: while the own screen is shared the state is "Do not
    /// disturb"; when sharing ends the state before comes back – unless the user changed it in
    /// the meantime.
    fn dnd_while_sharing(&mut self) {
        use crate::model::{CallKind, CallState, Presence};
        let sharing =
            self.state.calls.iter().any(|c| {
                c.kind == CallKind::Sharing && matches!(c.state, CallState::Connected { .. })
            });
        match (sharing && self.prefs.dnd_while_sharing, self.before_sharing) {
            (true, None) if self.state.me.presence != Presence::DoNotDisturb => {
                self.before_sharing = Some(self.state.me.presence);
                self.intents
                    .push(UiIntent::SetPresence(Presence::DoNotDisturb));
            }
            (false, Some(before)) => {
                self.before_sharing = None;
                if self.state.me.presence == Presence::DoNotDisturb {
                    self.intents.push(UiIntent::SetPresence(before));
                }
            }
            _ => {}
        }
    }

    /// After a switch of the layout: the modern layout needs a wide window, so a smaller one
    /// grows to [`MODERN_SIZE`] (never beyond the screen, never a maximized or full-screen
    /// window); back in the window structure the window gets the size it had before.
    fn fit_window(&mut self, ctx: &Context, modern: bool) {
        let (maximized, monitor) = ctx.input(|i| {
            let v = i.viewport();
            (
                v.maximized.unwrap_or(false) || v.fullscreen.unwrap_or(false),
                v.monitor_size,
            )
        });
        if maximized {
            return;
        }
        let current = ctx.content_rect().size();
        let want = if modern {
            self.windows_size = Some(current);
            let mut want = current.max(MODERN_SIZE);
            if let Some(m) = monitor {
                want = want.min(m * 0.95);
            }
            want
        } else {
            match self.windows_size.take() {
                Some(s) => s,
                None => return,
            }
        };
        if (want - current).length() >= 1.0 {
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(want));
            let now = ctx.input(|i| i.time);
            self.fit_pending = Some((want, now, now));
        }
    }

    /// On Wayland the compositor may answer a size request with the old size (GNOME does when
    /// the options window closes and the main window gets the focus back): the request is
    /// repeated while the main window has the focus, for at most [`FIT_FOR`] seconds.
    fn keep_fitting(&mut self, ctx: &Context) {
        let Some((want, last, first)) = self.fit_pending else {
            return;
        };
        let (now, focused) = ctx.input(|i| (i.time, i.viewport().focused.unwrap_or(true)));
        let current = ctx.content_rect().size();
        if (want - current).length() < 1.0 || now - first > FIT_FOR {
            self.fit_pending = None;
            return;
        }
        if focused && now - last >= FIT_AGAIN {
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(want));
            self.fit_pending = Some((want, now, first));
        }
        ctx.request_repaint_after(std::time::Duration::from_secs_f64(FIT_AGAIN));
    }

    /// Draws the interface; returns the intents of this frame.
    pub fn show(&mut self, ui: &mut Ui, now: u64) -> Vec<UiIntent> {
        let ctx = ui.ctx().clone();
        let ctx = &ctx;
        self.now = now;
        self.system_dark = self
            .desktop_dark
            .or_else(|| ctx.system_theme().map(|t| t == egui::Theme::Dark));
        let pal = self.palette();
        theme::apply(ctx, &pal);
        ctx.set_zoom_factor(self.prefs.scale.clamp(1.0, 2.0));
        self.window_width = ctx.content_rect().width();
        let modern = self.prefs.modern_layout;
        if self.layout_seen.is_some_and(|before| before != modern) {
            self.fit_window(ctx, modern);
        } else {
            self.keep_fitting(ctx);
        }
        self.layout_seen = Some(modern);
        self.shortcuts(ctx);
        self.nav.begin_pass(ctx);
        self.keep_reopen_list();
        self.dnd_while_sharing();
        let signed_out = matches!(
            self.state.connection,
            Connection::SignedOut | Connection::Connecting | Connection::Failed(_)
        ) && !self.demo;
        views::signin::trust_dialog(self, ctx, &pal);
        views::setup::window(self, ctx, &pal);
        if signed_out {
            self.windows.clear();
            views::shell::statusbar(self, ui, &pal);
            views::signin::show(self, ui, &pal);
        } else {
            self.follow_calls();
            if self.prefs.modern_layout {
                views::modern::show(self, ui, &pal);
            } else {
                views::main_window::show(self, ui, &pal);
            }
            views::chats::new_chat_dialog(self, ctx, &pal);
            views::palette::show(self, ctx, &pal);
            views::main_window::group_dialog(self, ctx);
            views::meetings::meeting_dialog(self, ctx);
            views::main_window::history_reader(self, ctx);
            views::conv_window::meeting_options_dialog(self, ctx);
            views::conv_window::entry_info_dialog(self, ctx);
            views::conv_window::end_meeting_dialog(self, ctx);
            views::conv_window::meeting_audio_dialog(self, ctx);
            views::conv_window::show_all(self, ctx, &pal);
        }
        self.nav.end_pass(ui.ctx());
        crate::widgets::focus_ring(ui);
        std::mem::take(&mut self.intents)
    }

    /// Every call that is not ringing in gets its window once; ended calls lose it.
    fn follow_calls(&mut self) {
        let ids: Vec<u32> = self
            .state
            .calls
            .iter()
            .filter(|c| c.state != crate::model::CallState::Incoming)
            .map(|c| c.id)
            .collect();
        // As in the Windows client: a call is shown in its conversation window (the stage above
        // the IM); a 1:1 call without one gets a conversation (set up with its first message).
        for id in ids {
            if !self.call_windows_opened.insert(id) {
                continue;
            }
            let Some(call) = self.state.calls.iter().find(|c| c.id == id).cloned() else {
                continue;
            };
            let key = self.state.conversation_of_call(&call).or_else(|| {
                (!call.peer.is_empty() && call.peer.starts_with("sip:")).then(|| {
                    let key = self.state.new_key();
                    self.state
                        .apply(crate::model::AppEvent::ConversationOpening {
                            key,
                            peer: call.peer.clone(),
                        });
                    self.emit(UiIntent::StartConversation {
                        key,
                        peer: call.peer.clone(),
                    });
                    key
                })
            });
            match key {
                Some(k) => self.open_window(Win::Conv(k)),
                None => self.open_window(Win::Call(id)),
            }
        }
        let live_video: BTreeSet<u32> = self.state.video.keys().copied().collect();
        self.video_textures
            .borrow_mut()
            .retain(|id, _| live_video.contains(id));
        let live: BTreeSet<u32> = self.state.calls.iter().map(|c| c.id).collect();
        self.windows
            .retain(|w| !matches!(w, Win::Call(id) if !live.contains(id)));
    }
}

#[cfg(test)]
mod share_confirm_tests {
    use super::*;

    fn choices() -> Vec<ShareChoice> {
        let c = |kind, name: &str| ShareChoice {
            kind,
            name: name.into(),
            program: String::new(),
        };
        vec![
            c(ShareKind::Desktop, ""),
            c(
                ShareKind::Monitor {
                    width: 1920,
                    height: 1080,
                    primary: true,
                },
                "DELL",
            ),
            c(ShareKind::Window, "Notes"),
        ]
    }

    /// SR-112: nothing is shared before a yes in the picker; no, or closing the window, asks
    /// for nothing, the picked entry is what is shared, and an answer counts once.
    #[test]
    fn the_desktop_is_shared_only_after_a_yes() {
        let mut app = CommsUi::new(Lang::En, 0);
        app.confirm_desktop_share(ConvKey(7), choices(), false);
        app.answer_share_confirm(false);
        assert!(app.share_confirm.is_none());
        assert!(app.take_intents().is_empty(), "no: nothing is shared");

        app.confirm_desktop_share(ConvKey(7), choices(), false);
        app.answer_share_confirm(true);
        let intents = app.take_intents();
        assert!(matches!(
            intents.as_slice(),
            [UiIntent::ShareDesktopConfirmed {
                key: ConvKey(7),
                choice: 0
            }]
        ));
        app.answer_share_confirm(true);
        assert!(app.take_intents().is_empty(), "an answer counts once");

        // A second request while one waits does not replace it, and says so (the adapter keeps
        // the sources of the question that is asked).
        assert!(app.confirm_desktop_share(ConvKey(7), choices(), false));
        assert!(!app.confirm_desktop_share(ConvKey(8), choices(), false));
        assert_eq!(app.share_confirm.as_ref().map(|a| a.key), Some(ConvKey(7)));
    }

    /// "Share a window" starts on the first window; a window picked is what is shared; an
    /// empty list asks nothing.
    #[test]
    fn the_picked_entry_is_shared() {
        let mut app = CommsUi::new(Lang::En, 0);
        assert!(!app.confirm_desktop_share(ConvKey(7), Vec::new(), false));
        assert!(app.share_confirm.is_none());
        app.confirm_desktop_share(ConvKey(7), choices(), true);
        assert_eq!(app.share_confirm.as_ref().map(|a| a.picked), Some(Some(2)));
        if let Some(a) = app.share_confirm.as_mut() {
            a.picked = Some(1);
        }
        app.answer_share_confirm(true);
        assert!(matches!(
            app.take_intents().as_slice(),
            [UiIntent::ShareDesktopConfirmed { choice: 1, .. }]
        ));

        // "Share a window" without a window picks nothing (not the whole desktop): a yes
        // shares nothing and the question stays until the user picks.
        let desktop_and_monitor: Vec<_> = choices().into_iter().take(2).collect();
        assert!(app.confirm_desktop_share(ConvKey(7), desktop_and_monitor, true));
        app.answer_share_confirm(true);
        assert!(app.take_intents().is_empty());
        assert_eq!(app.share_confirm.as_ref().map(|a| a.picked), Some(None));
        app.answer_share_confirm(false);
        assert!(app.share_confirm.is_none());
    }
}
