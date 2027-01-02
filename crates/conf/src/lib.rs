//! Conferences over the conferencing server (sans-I/O): C3P commands (MS-CONFPRO addConference,
//! MS-CONFBAS addUser join and dial-out, MS-CONFAV modifyEndpointMedia), the conference roster
//! (RFC 4575 with MS-CONFBAS/MS-CONFAV extensions: MCU URIs, lobby state, A/V media and filters),
//! the join manager's meeting document (ocsmeet), delivery notifications of the IM MCU
//! (MS-CONFIM IMDN) and invitations.
//!
//! Evidence: `docs/protocol/evidence/` files 18 (CB-10 … CB-37), 19 (PV-01 … PV-11) and 21
//! (CI-01 … CI-12). Sources: [MS-CONFPRO] 20250520 §2.2.2, §4.1 (pp. 19–26, 41–42);
//! [MS-CONFBAS] 20250520 §2.2.2–2.2.3 (pp. 24–49); [MS-CONFIM] 20250520 §2.2.2–2.2.4 (pp. 13–14),
//! §4.1–4.2 (pp. 28–58); [MS-CONFBAS] §2.2.6.3 (ocsmeet, pp. 55–56), §3.4 (lobby, pp. 92–97),
//! example §3.2.4 addUser with clientInfo/lobby-capable (pp. 63–64); [MS-CONFAV] 20250520
//! §2.2.2.1 (A/V endpoint media), §2.2.3.3 and example §4.3 (modifyEndpointMedia, pp. 24, 54–56).
//!
//! Security by design: every URI taken from the network is checked (`sip:` only, no characters
//! that could break a header or XML); values we put into XML are escaped; all documents are read
//! with the bounded XML reader (no DTD); the roster is bounded (participants, endpoints); display
//! text is stripped of control characters.

#![warn(missing_docs)]

use commscraft_presence::{checked_sip_uri, printable};
use commscraft_xml::{escape, Element, Limits};

/// The Content-Type of a C3P request and response.
pub const CONTENT_TYPE: &str = "application/cccp+xml";
/// The Content-Type of the roster (RFC 4575).
pub const ROSTER_TYPE: &str = "application/conference-info+xml";
/// The Content-Type of a delivery notification of the IM MCU.
pub const IMDN_TYPE: &str = "application/ms-imdn+xml";
/// The Content-Type of a conference invitation.
pub const INVITATION_TYPE: &str = "application/ms-conf-invite+xml";
/// Namespace of C3P.
pub const NS_CCCP: &str = "urn:ietf:params:xml:ns:cccp";
/// Namespace of the conference information (RFC 4575).
pub const NS_CI: &str = "urn:ietf:params:xml:ns:conference-info";
/// Namespace of the conference information extensions.
pub const NS_MSCI: &str = "http://schemas.microsoft.com/rtc/2005/08/confinfoextensions";
/// Namespace of the C3P extensions.
pub const NS_MSCP: &str = "http://schemas.microsoft.com/rtc/2005/08/cccpextensions";
/// Namespace of the delivery notification.
pub const NS_IMDN: &str = "http://schemas.microsoft.com/rtc/2005/08/imdn";
/// Namespace of the 2008 conference information extensions.
pub const NS_MSCI_2008: &str = "http://schemas.microsoft.com/rtc/2008/12/confinfoextensions";
/// Namespace of the separator element.
pub const NS_SEPARATOR: &str = "urn:ietf:params:xml:ns:conference-info-separator";
/// Namespace of the A/V conference information extensions.
pub const NS_MSAV: &str = "http://schemas.microsoft.com/rtc/2005/08/avconfinfoextensions";
/// Namespace of the join manager's meeting document.
pub const NS_OCSMEET: &str = "http://schemas.microsoft.com/rtc/2009/05/simplejoinconfdoc";
/// The join manager's meeting document for clients (CB-41).
pub const MEETING_ACCEPT: &str = "Application/vnd.microsoft.lync.meeting+xml;ver=15.0";
/// Bounds of the roster (design).
pub const MAX_PARTICIPANTS: usize = 250;
/// See [`MAX_PARTICIPANTS`]: endpoints of one participant.
pub const MAX_ENDPOINTS: usize = 16;
/// sendMessageTimer of the IM MCU flow (CI-05, §3.3.1.5.1, p. 22).
pub const IMDN_TIMEOUT: u64 = 10;

/// Why a document was refused or a request not built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The document is not well-formed XML within the bounds.
    Xml(commscraft_xml::Error),
    /// A URI is not an acceptable SIP URI.
    UnsafeUri,
    /// Not the expected document (which one).
    WrongDocument(&'static str),
    /// A value is not usable (which one).
    BadValue(&'static str),
}

fn limits() -> Limits {
    Limits {
        max_input: 512 * 1024,
        max_depth: 16,
        ..Limits::default()
    }
}

fn uri(raw: &str) -> Result<String, Error> {
    checked_sip_uri(raw).map_err(|_| Error::UnsafeUri)
}

/// A conference URI of the focus: `sip:…;gruu;opaque=app:conf:focus:id:…` (form of all examples,
/// PV-01/CB-10; the focus factory names it in the addConference response).
pub fn is_focus_uri(u: &str) -> bool {
    checked_sip_uri(u).is_ok() && u.to_ascii_lowercase().contains(";opaque=app:conf:focus:")
}

/// Whether `focus` is the focus of the conference that `mcu` (an MCU or focus URI) belongs to:
/// same organizer address and same conference ID in `opaque=app:conf:<type>:id:<ID>` (inference
/// from the URIs of one conference in the examples, e.g. [MS-CONFIM] §4.1.1–§4.1.2, pp. 28–51:
/// focus and MCU URIs differ only in the type). Used before following `Ms-Focus-Uri` of a dial-out INVITE (CI-13).
pub fn same_conference(focus: &str, mcu: &str) -> bool {
    fn key(u: &str) -> Option<(String, String)> {
        let l = u.to_ascii_lowercase();
        let (base, rest) = l.split_once(";opaque=app:conf:")?;
        let id = rest.split_once(":id:")?.1.split(';').next()?.trim();
        let base = base.split(';').next()?.trim();
        (!id.is_empty() && !base.is_empty()).then(|| (base.to_string(), id.to_string()))
    }
    is_focus_uri(focus)
        && checked_sip_uri(mcu).is_ok()
        && matches!((key(focus), key(mcu)), (Some(a), Some(b)) if a == b)
}

/// Upper-case hex of 16 random bytes: a conference ID of 32 characters (PV-04: 8–32
/// alphanumeric, unique per organizer). 128 random bits also make the conference URI unguessable
/// for the `openAuthenticated` admission policy (design).
pub fn conference_id(random: &[u8; 16]) -> String {
    random.iter().map(|b| format!("{b:02X}")).collect()
}

/// An endpoint GUID `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` (CB-11: "SHOULD use a GUID").
pub fn guid(random: &[u8; 16]) -> String {
    let h: String = random.iter().map(|b| format!("{b:02X}")).collect();
    format!(
        "{{{}-{}-{}-{}-{}}}",
        h.get(0..8).unwrap_or(""),
        h.get(8..12).unwrap_or(""),
        h.get(12..16).unwrap_or(""),
        h.get(16..20).unwrap_or(""),
        h.get(20..32).unwrap_or("")
    )
}

fn request(request_id: u32, from: &str, to: &str, command: &str) -> Result<String, Error> {
    let from = uri(from)?;
    let to = uri(to)?;
    Ok(format!(
        "<?xml version=\"1.0\"?><request xmlns=\"{NS_CCCP}\" xmlns:mscp=\"{NS_MSCP}\" C3PVersion=\"1\" to=\"{}\" from=\"{}\" requestId=\"{request_id}\">{command}</request>",
        escape(&to),
        escape(&from)
    ))
}

/// An MCU type a conference is created with (PV-12; [MS-CONFPRO] §2.2.1.5, p. 16: the
/// conference-view lists the MCU types allocated for the conference).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McuType {
    /// The IM MCU.
    Chat,
    /// The A/V MCU (conference audio).
    AudioVideo,
    /// The application sharing MCU (screen sharing, CB-01; [MS-CONFAS] §1.3, p. 8).
    ApplicationSharing,
    /// The web conferencing MCU (whiteboard, slides, polls; [MS-CONFPRO] 20250520 §4.1, p. 41,
    /// lists it as `data-conf`).
    DataConf,
}

impl McuType {
    /// The MCU type as written in the protocol.
    pub fn as_str(self) -> &'static str {
        match self {
            McuType::Chat => "chat",
            McuType::AudioVideo => "audio-video",
            McuType::ApplicationSharing => "applicationsharing",
            McuType::DataConf => "data-conf",
        }
    }
}

/// addConference to the focus factory for an ad-hoc conference (PV-02, PV-03, PV-06, PV-12;
/// [MS-CONFPRO] §4.1, p. 41): the given MCU types (each at most once, at least one), admission
/// policy `openAuthenticated` as in the example. Authenticated users of the organization are
/// promoted to presenters on joining (`autopromote` 0x8000, [MS-CONFPRO] 20250520 §2.2.1.2,
/// p. 15): without it the default is nobody, and an invited Windows client offers no screen or
/// window sharing in the conversation, since only presenters share (observed in the lab). The
/// example promotes everyone; we stay with the organization (design), the organizer can widen
/// it with the meeting options. The element follows two separators ([MS-CONFBAS] 20250520
/// §6.3.1, p. 202).
pub fn add_conference(
    request_id: u32,
    organizer: &str,
    focus_factory: &str,
    conference_id: &str,
    mcus: &[McuType],
) -> Result<String, Error> {
    if conference_id.is_empty()
        || conference_id.len() > 32
        || !conference_id.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return Err(Error::BadValue("conference-id"));
    }
    // "This value MUST be unique among all entity-view elements specified" (§2.2.1.5, p. 16).
    let unique = mcus
        .iter()
        .enumerate()
        .all(|(i, m)| !mcus.iter().take(i).any(|o| o == m));
    if mcus.is_empty() || !unique {
        return Err(Error::BadValue("mcu types"));
    }
    let views: String = mcus
        .iter()
        .map(|m| format!("<msci:entity-view entity=\"{}\"/>", m.as_str()))
        .collect();
    request(
        request_id,
        organizer,
        focus_factory,
        &format!(
            "<addConference><ci:conference-info xmlns:ci=\"{NS_CI}\" entity=\"\" xmlns:msci=\"{NS_MSCI}\"><ci:conference-description><msci:conference-id>{conference_id}</msci:conference-id><msci:admission-policy>openAuthenticated</msci:admission-policy><cis:separator xmlns:cis=\"{NS_SEPARATOR}\"/><cis:separator xmlns:cis=\"{NS_SEPARATOR}\"/><msci:autopromote>{AUTOPROMOTE_COMPANY}</msci:autopromote></ci:conference-description><msci:conference-view>{views}</msci:conference-view></ci:conference-info></addConference>"
        ),
    )
}

/// The role asked for when joining (CB-11). The focus decides and answers the granted role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// A presenter.
    Presenter,
    /// An attendee.
    Attendee,
}

impl Role {
    fn as_str(self) -> &'static str {
        match self {
            Role::Presenter => "presenter",
            Role::Attendee => "attendee",
        }
    }
}

/// addUser in the INVITE to the focus (CB-10, CB-11; [MS-CONFIM] §4.1.1 step 1, p. 28).
pub fn add_user_join(
    request_id: u32,
    user: &str,
    focus: &str,
    endpoint_guid: &str,
    role: Role,
) -> Result<String, Error> {
    let focus_c = uri(focus)?;
    let user_c = uri(user)?;
    request(
        request_id,
        user,
        focus,
        &format!(
            // CB-11/CB-23: we can wait in the lobby (clientInfo/lobby-capable as in the example).
            "<addUser><conferenceKeys confEntity=\"{}\"/><ci:user xmlns:ci=\"{NS_CI}\" entity=\"{}\"><ci:roles><ci:entry>{}</ci:entry></ci:roles><ci:endpoint entity=\"{}\" xmlns:msci=\"{NS_MSCI}\"><clientInfo xmlns=\"{NS_MSCI}\"><separator xmlns=\"{NS_SEPARATOR}\"/><lobby-capable xmlns=\"{NS_MSCI_2008}\">true</lobby-capable></clientInfo></ci:endpoint></ci:user></addUser>",
            escape(&focus_c),
            escape(&user_c),
            role.as_str(),
            escape(endpoint_guid)
        ),
    )
}

/// A language tag for announcements (CA-24: exactly one language, no parameters): RFC 5646
/// shape – a 2–8 letter primary subtag, then up to four 1–8 alphanumeric subtags, at most 35
/// characters (design bound).
pub fn valid_language_tag(tag: &str) -> bool {
    let mut parts = tag.split('-');
    let primary_ok = parts
        .next()
        .is_some_and(|p| (2..=8).contains(&p.len()) && p.chars().all(|c| c.is_ascii_alphabetic()));
    let rest: Vec<&str> = parts.collect();
    tag.len() <= 35
        && primary_ok
        && rest.len() <= 4
        && rest
            .iter()
            .all(|p| (1..=8).contains(&p.len()) && p.chars().all(|c| c.is_ascii_alphanumeric()))
}

/// modifyConferenceAnnouncements over INFO to the focus for the A/V MCU (CA-21; [MS-CONFAV]
/// §2.2.3.4, pp. 24–25; example §4.4, p. 59): entry and exit announcements on or off.
pub fn modify_conference_announcements(
    request_id: u32,
    from: &str,
    focus: &str,
    av_mcu: &str,
    enabled: bool,
) -> Result<String, Error> {
    let focus_c = uri(focus)?;
    let mcu = uri(av_mcu)?;
    request(
        request_id,
        from,
        focus,
        &format!(
            "<modifyConferenceAnnouncements mscp:mcuUri=\"{}\"><conferenceKeys confEntity=\"{}\"/><enabled>{enabled}</enabled></modifyConferenceAnnouncements>",
            escape(&mcu),
            escape(&focus_c)
        ),
    )
}

/// addUser dial-out over INFO to the focus: the IM MCU invites `invitee` (CB-37; [MS-CONFBAS]
/// §2.2.3.15, pp. 44–45; [MS-CONFIM] §4.1.2 step 1, p. 41).
pub fn add_user_dial_out(
    request_id: u32,
    from: &str,
    focus: &str,
    chat_mcu: &str,
    invitee: &str,
    endpoint_guid: &str,
) -> Result<String, Error> {
    let focus_c = uri(focus)?;
    let mcu = uri(chat_mcu)?;
    let invitee = uri(invitee)?;
    request(
        request_id,
        from,
        focus,
        &format!(
            "<addUser mscp:mcuUri=\"{}\"><conferenceKeys confEntity=\"{}\"/><ci:user xmlns:ci=\"{NS_CI}\" entity=\"{}\"><ci:roles><ci:entry>attendee</ci:entry></ci:roles><ci:endpoint entity=\"{}\" xmlns:msci=\"{NS_MSCI}\"><ci:joining-method>dialed-out</ci:joining-method><ci:media id=\"chat\"><ci:type>chat</ci:type><ci:status>sendrecv</ci:status></ci:media></ci:endpoint></ci:user></addUser>",
            escape(&mcu),
            escape(&focus_c),
            escape(&invitee),
            escape(endpoint_guid)
        ),
    )
}

/// modifyEndpointMedia (CA-20; [MS-CONFAV] §2.2.3.3, example §4.3): block or unblock the audio
/// a user's A/V endpoint sends to the MCU (mute). Sent over INFO to the focus. The filter
/// element is in the `confinfoextensions` namespace as the schema defines it (K-CA-3; the
/// example writes it unprefixed).
pub fn modify_endpoint_media(
    request_id: u32,
    from: &str,
    focus: &str,
    av_mcu: &str,
    target: &AudioKeys,
    block: bool,
) -> Result<String, Error> {
    let focus_c = uri(focus)?;
    let mcu = uri(av_mcu)?;
    let user = uri(&target.user)?;
    if !safe_token(&target.endpoint) || !safe_token(&target.media_id) {
        return Err(Error::BadValue("media keys"));
    }
    request(
        request_id,
        from,
        focus,
        &format!(
            "<modifyEndpointMedia mscp:mcuUri=\"{}\"><mediaKeys confEntity=\"{}\" userEntity=\"{}\" endpointEntity=\"{}\" mediaId=\"{}\"/><ci:media xmlns:ci=\"{NS_CI}\" id=\"{}\"><ci:type>audio</ci:type><msci:media-ingress-filter xmlns:msci=\"{NS_MSCI}\">{}</msci:media-ingress-filter></ci:media></modifyEndpointMedia>",
            escape(&mcu),
            escape(&focus_c),
            escape(&user),
            escape(&target.endpoint),
            escape(&target.media_id),
            escape(&target.media_id),
            if block { "block" } else { "unblock" }
        ),
    )
}

/// setLobbyAccess (CB-35; [MS-CONFBAS] §2.2.3.21, example §4.4.8): admit (`granted`) or turn
/// away (`denied`) users waiting in the lobby; one or more userEntity elements.
pub fn set_lobby_access(
    request_id: u32,
    from: &str,
    focus: &str,
    users: &[String],
    grant: bool,
) -> Result<String, Error> {
    let focus_c = uri(focus)?;
    if users.is_empty() || users.len() > MAX_PARTICIPANTS {
        return Err(Error::BadValue("users"));
    }
    let mut entities = String::new();
    for u in users {
        entities.push_str(&format!("<userEntity>{}</userEntity>", escape(&uri(u)?)));
    }
    request(
        request_id,
        from,
        focus,
        &format!(
            "<setLobbyAccess><conferenceKeys confEntity=\"{}\"/>{entities}<access>{}</access></setLobbyAccess>",
            escape(&focus_c),
            if grant { "granted" } else { "denied" }
        ),
    )
}

/// modifyUserRoles ([MS-CONFBAS] §2.2.3.7 with its example): exactly one role. `user-roles`
/// and its `entry` are in the conference-info namespace (RFC 4575 §5.6.2 `user-roles-type`;
/// interop, observed in the lab: the focus answers 400 to entries in the C3P namespace; secondary
/// confirmation SIPE `sipe-conf.c`, read only).
pub fn modify_user_roles(
    request_id: u32,
    from: &str,
    focus: &str,
    user: &str,
    role: Role,
) -> Result<String, Error> {
    let focus_c = uri(focus)?;
    let user = uri(user)?;
    request(
        request_id,
        from,
        focus,
        &format!(
            "<modifyUserRoles><userKeys confEntity=\"{}\" userEntity=\"{}\"/><user-roles xmlns=\"{NS_CI}\"><entry>{}</entry></user-roles></modifyUserRoles>",
            escape(&focus_c),
            escape(&user),
            role.as_str()
        ),
    )
}

/// modifyConferenceLock ([MS-CONFBAS] §2.2.3.9, first example): only the lock state.
pub fn modify_conference_lock(
    request_id: u32,
    from: &str,
    focus: &str,
    locked: bool,
) -> Result<String, Error> {
    let focus_c = uri(focus)?;
    request(
        request_id,
        from,
        focus,
        &format!(
            "<modifyConferenceLock><conferenceKeys confEntity=\"{}\"/><locked>{locked}</locked></modifyConferenceLock>",
            escape(&focus_c)
        ),
    )
}

/// Who is promoted to presenter on admission ([MS-CONFBAS] §2.2.2.3, p. 27; CB-42): bit 15,
/// authenticated users of the company.
pub const AUTOPROMOTE_COMPANY: u32 = 0x0000_8000;
/// Bit 31: everyone.
pub const AUTOPROMOTE_EVERYONE: u32 = 0x8000_0000;

/// The meeting options a presenter can change in a running meeting (CB-42).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeetingOptions {
    /// The admission policy.
    pub admission: schedule::Admission,
    /// Combination of [`AUTOPROMOTE_COMPANY`] and [`AUTOPROMOTE_EVERYONE`]; 0 = nobody.
    pub autopromote: u32,
    /// Callers over the phone network skip the lobby.
    pub pstn_lobby_bypass: bool,
}

/// modifyConferenceLock with the meeting options ([MS-CONFBAS] §2.2.3.9, second example, p. 42;
/// schema `modify-conference-lock-type`, §6.2; CB-42): admission policy, autopromote and
/// pstn-lobby-bypass only together, after the separator. The three elements are in the
/// confinfoextensions namespace as the schema's `msci:` references say; the prose example shows
/// them without prefix in the request namespace (K-CB-3).
pub fn modify_conference_options(
    request_id: u32,
    from: &str,
    focus: &str,
    locked: bool,
    options: &MeetingOptions,
) -> Result<String, Error> {
    if options.autopromote & !(AUTOPROMOTE_COMPANY | AUTOPROMOTE_EVERYONE) != 0 {
        return Err(Error::BadValue("autopromote"));
    }
    let focus_c = uri(focus)?;
    request(
        request_id,
        from,
        focus,
        &format!(
            "<modifyConferenceLock xmlns:msci=\"{NS_MSCI}\"><conferenceKeys confEntity=\"{}\"/><locked>{locked}</locked><separator xmlns=\"{NS_SEPARATOR}\"/><msci:admission-policy>{}</msci:admission-policy><msci:autopromote>{}</msci:autopromote><msci:pstn-lobby-bypass>{}</msci:pstn-lobby-bypass></modifyConferenceLock>",
            escape(&focus_c),
            options.admission.as_str(),
            options.autopromote,
            options.pstn_lobby_bypass
        ),
    )
}

/// The meeting settings the focus reports (CB-43; [MS-CONFBAS] §2.2.2.3, pp. 26–28, and the
/// focus entity-view, §2.2.4.4.1, p. 49). `None` = not (yet) reported.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
    /// Whether the meeting is locked.
    pub locked: Option<bool>,
    /// The admission policy.
    pub admission: Option<schedule::Admission>,
    /// The admission policy can be changed in the running meeting.
    pub lobby_capable: Option<bool>,
    /// Whether anonymous users may join.
    pub anonymous_allowed: Option<bool>,
    /// Who becomes presenter on admission (see [`MeetingOptions::autopromote`]).
    pub autopromote: Option<u32>,
    /// Which `autopromote` values may be set.
    pub autopromote_allowed: Option<u32>,
    /// Callers over the phone network skip the lobby.
    pub pstn_lobby_bypass: Option<bool>,
    /// Whether `pstn_lobby_bypass` may be set.
    pub pstn_lobby_bypass_allowed: Option<bool>,
    /// Entry and exit announcements of the A/V MCU and whether they can be changed (CA-21;
    /// [MS-CONFAV] §2.2.1.1.4, p. 16).
    pub announcements: Option<bool>,
    /// See `announcements`.
    pub announcements_modifiable: Option<bool>,
    /// Internal and external participants may record ([MS-CONFBAS] §2.2.2.3, p. 30: set by the
    /// administrator; the external flag only applies when recording is allowed).
    pub recording_allowed: Option<bool>,
    /// See `recording_allowed`.
    pub external_recording_allowed: Option<bool>,
}

impl Settings {
    /// The options as they are now, if all three are known.
    pub fn options(&self) -> Option<MeetingOptions> {
        Some(MeetingOptions {
            admission: self.admission?,
            autopromote: self.autopromote?,
            pstn_lobby_bypass: self.pstn_lobby_bypass?,
        })
    }

    fn apply_description(&mut self, d: &Element) {
        let flag = |name: &str| {
            d.child(name).and_then(|e| match e.text().trim() {
                "true" | "TRUE" | "1" => Some(true),
                "false" | "FALSE" | "0" => Some(false),
                _ => None,
            })
        };
        let number = |name: &str| {
            d.child(name)
                .and_then(|e| e.text().trim().parse::<u32>().ok())
        };
        if let Some(a) = d.child("admission-policy") {
            self.admission = schedule::Admission::parse(&a.text());
        }
        for (name, slot) in [
            ("lobby-capable", &mut self.lobby_capable),
            ("anonymous-type-allowed", &mut self.anonymous_allowed),
            ("pstn-lobby-bypass", &mut self.pstn_lobby_bypass),
            (
                "pstn-lobby-bypass-allowed",
                &mut self.pstn_lobby_bypass_allowed,
            ),
            ("recording-allowed", &mut self.recording_allowed),
            (
                "externaluser-recording-allowed",
                &mut self.external_recording_allowed,
            ),
        ] {
            if d.child(name).is_some() {
                *slot = flag(name);
            }
        }
        if d.child("autopromote").is_some() {
            self.autopromote = number("autopromote");
        }
        if d.child("autopromote-allowed").is_some() {
            self.autopromote_allowed = number("autopromote-allowed");
        }
    }
}

/// modifyEndpoint with `client-recording` ([MS-CONFBAS] v20250520 §2.2.3.23, p. 50; example
/// §4.4.9, pp. 156–160): tells the focus that our endpoint records the conference (`recording`)
/// or stopped (the element left out). The focus does not check the recording policy; the client
/// has to (§4.4.9, p. 160).
pub fn modify_endpoint_recording(
    request_id: u32,
    from: &str,
    focus: &str,
    user: &str,
    endpoint: &str,
    recording: bool,
) -> Result<String, Error> {
    let focus_c = uri(focus)?;
    let user = uri(user)?;
    if !safe_token(endpoint) {
        return Err(Error::BadValue("endpoint entity"));
    }
    request(
        request_id,
        from,
        focus,
        &format!(
            "<modifyEndpoint><endpointKeys confEntity=\"{}\" userEntity=\"{}\" endpointEntity=\"{}\"/><ci:endpoint xmlns:ci=\"{NS_CI}\" entity=\"{}\"><cis:separator xmlns:cis=\"{NS_SEPARATOR}\"></cis:separator><cis:separator xmlns:cis=\"{NS_SEPARATOR}\"></cis:separator>{}</ci:endpoint></modifyEndpoint>",
            escape(&focus_c),
            escape(&user),
            escape(endpoint),
            escape(endpoint),
            if recording {
                format!("<msci:client-recording xmlns:msci=\"{NS_MSCI}\"/>")
            } else {
                String::new()
            }
        ),
    )
}

/// deleteConference to the focus ([MS-CONFBAS] v20250520 §2.2.3.13 with its example, p. 44;
/// §3.9, p. 107): ends the conference, ejects all participants and deactivates its MCUs; it
/// does not change the provisioning state (the meeting can be joined again later).
pub fn end_conference(request_id: u32, from: &str, focus: &str) -> Result<String, Error> {
    let focus_c = uri(focus)?;
    request(
        request_id,
        from,
        focus,
        &format!(
            "<deleteConference><conferenceKeys confEntity=\"{}\"/></deleteConference>",
            escape(&focus_c)
        ),
    )
}

/// deleteUser ([MS-CONFBAS] §2.2.3.11 with its example): remove a participant.
pub fn delete_user(request_id: u32, from: &str, focus: &str, user: &str) -> Result<String, Error> {
    let focus_c = uri(focus)?;
    let user = uri(user)?;
    request(
        request_id,
        from,
        focus,
        &format!(
            "<deleteUser><userKeys confEntity=\"{}\" userEntity=\"{}\"/></deleteUser>",
            escape(&focus_c),
            escape(&user)
        ),
    )
}

/// modifyConference to the A/V MCU with audio mediaFiltersRules (CA-22; [MS-CONFAV]
/// §3.2.5.6.1, example §4.5): `true` mutes the audience – presenters stay unmuted and may unmute
/// themselves, attendees (role `default`) are blocked and may not; `false` restores the defaults
/// of §3.2.3.1.1.2.2 (everyone unblocked, may modify).
pub fn mute_audience(
    request_id: u32,
    from: &str,
    focus: &str,
    av_mcu: &str,
    mute: bool,
) -> Result<String, Error> {
    let focus_c = uri(focus)?;
    let mcu = uri(av_mcu)?;
    let (may, filter) = if mute {
        ("false", "block")
    } else {
        ("true", "unblock")
    };
    request(
        request_id,
        from,
        focus,
        &format!(
            "<modifyConference mscp:mcuUri=\"{mcu}\"><conference-info xmlns=\"{NS_CI}\" entity=\"{focus_e}\" state=\"partial\"><msci:conference-view xmlns:msci=\"{NS_MSCI}\" xmlns:msav=\"{NS_MSAV}\" xmlns:ci=\"{NS_CI}\" ci:state=\"partial\"><msci:entity-view ci:state=\"partial\" entity=\"{mcu}\"><msci:entity-state><msci:mediaFiltersRules><msci:mayModifyOwnFilters><msci:role>presenter</msci:role><msci:value>true</msci:value></msci:mayModifyOwnFilters><msci:mayModifyOwnFilters><msci:role>default</msci:role><msci:value>{may}</msci:value></msci:mayModifyOwnFilters><msci:initialFilters><msci:role>presenter</msci:role><msci:ingressFilter>unblock</msci:ingressFilter></msci:initialFilters><msci:initialFilters><msci:role>default</msci:role><msci:ingressFilter>{filter}</msci:ingressFilter></msci:initialFilters><msav:type>audio</msav:type></msci:mediaFiltersRules></msci:entity-state></msci:entity-view></msci:conference-view></conference-info></modifyConference>",
            mcu = escape(&mcu),
            focus_e = escape(&focus_c),
        ),
    )
}

/// Endpoint GUIDs and media IDs from the roster: short, printable, no XML specials.
fn safe_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "{}-_.".contains(c))
}

/// The keys of one user's audio in the A/V MCU (modifyEndpointMedia mediaKeys).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioKeys {
    /// The user's URI.
    pub user: String,
    /// The endpoint's entity.
    pub endpoint: String,
    /// The media's ID.
    pub media_id: String,
}

/// The conference URI from the join manager's meeting document (CB-40/CB-41; [MS-CONFBAS]
/// §2.2.6.3): `conf-uri` must be a focus URI; an empty one means the URL was not understood.
pub fn parse_meeting(xml: &str) -> Result<String, Error> {
    let root = commscraft_xml::parse(xml, &limits()).map_err(Error::Xml)?;
    if root.name != "conf-info" || root.namespace.as_deref() != Some(NS_OCSMEET) {
        return Err(Error::WrongDocument("ocsmeet conf-info"));
    }
    let u = root
        .child("conf-uri")
        .map(|c| c.text().trim().to_string())
        .unwrap_or_default();
    if is_focus_uri(&u) {
        uri(&u)
    } else {
        Err(Error::BadValue("conf-uri"))
    }
}

/// The result of a C3P request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    /// Done.
    Success,
    /// Accepted; the result follows.
    Pending,
    /// Refused or failed (see `reason`).
    Failure,
}

/// A C3P response (CB-30, PV-07).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// The ID of the request answered.
    pub request_id: u32,
    /// The result.
    pub code: Code,
    /// Name of the command element (addConference, addUser …).
    pub command: String,
    /// `reason` of the response or the command element (printable).
    pub reason: Option<String>,
    /// addConference: the conference URI (conference-info/@entity, K-PV-1).
    pub conference: Option<String>,
    /// addUser: the user and the granted role.
    pub user: Option<String>,
    /// See `user`.
    pub role: Option<String>,
    /// addUser dial-in: the connection-info key/value pairs (CB-36; [MS-CONFBAS] 20250520
    /// §2.2.3.18, pp. 47–49), at most 64, keys and values printable.
    pub connection_info: Vec<(String, String)>,
}

fn attr_local<'a>(e: &'a Element, local: &str) -> Option<&'a str> {
    e.attributes
        .iter()
        .find(|a| a.name == local || a.name.rsplit_once(':').is_some_and(|(_, l)| l == local))
        .map(|a| a.value.as_str())
}

/// Parses a C3P response.
pub fn parse_response(xml: &str) -> Result<Response, Error> {
    let root = commscraft_xml::parse(xml, &limits()).map_err(Error::Xml)?;
    if root.name != "response" || root.namespace.as_deref() != Some(NS_CCCP) {
        return Err(Error::WrongDocument("cccp response"));
    }
    let request_id = root
        .attr("requestId")
        .and_then(|v| v.trim().parse().ok())
        .ok_or(Error::BadValue("requestId"))?;
    let code = match root.attr("code") {
        Some("success") => Code::Success,
        Some("pending") => Code::Pending,
        Some("failure") => Code::Failure,
        _ => return Err(Error::BadValue("code")),
    };
    let cmd = root.elements().next();
    let reason = root
        .attr("reason")
        .or_else(|| cmd.and_then(|c| c.attr("reason")))
        .map(printable);
    let conference = cmd
        .and_then(|c| c.child("conference-info"))
        .and_then(|ci| ci.attr("entity"))
        .and_then(|e| uri(e).ok());
    let user_el = cmd.and_then(|c| c.child("user"));
    Ok(Response {
        request_id,
        code,
        command: cmd.map(|c| c.name.clone()).unwrap_or_default(),
        reason,
        conference,
        user: user_el
            .and_then(|u| u.attr("entity"))
            .and_then(|e| uri(e).ok()),
        role: user_el
            .and_then(|u| u.child("roles"))
            .and_then(|r| r.child("entry"))
            .map(|e| printable(&e.text())),
        connection_info: cmd
            .and_then(|c| c.child("connection-info"))
            .map(|ci| {
                ci.children_named("entry")
                    .filter_map(|e| {
                        let k = e.child("key")?.text();
                        let v = e.child("value")?.text();
                        Some((printable(k.trim()), printable(v.trim())))
                    })
                    .take(64)
                    .collect()
            })
            .unwrap_or_default(),
    })
}

/// How to reach the web conferencing MCU, from the connection-info of the addUser dial-in
/// response ([MS-CONFBAS] 20250520 §2.2.3.18, p. 48): only the `tls` mode, where
/// `pwrpc.pwsURI` names `fqdn:port` and `alternativeName` the certificate name to verify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataConnection {
    /// The `sAuthId` to authenticate with.
    pub auth_id: String,
    /// The host.
    pub host: String,
    /// The port.
    pub port: u16,
    /// The name the certificate must carry.
    pub certificate_name: String,
}

impl DataConnection {
    /// Reads the connection-info pairs; [`Error::BadValue`] names what is missing or not usable.
    pub fn from_info(info: &[(String, String)]) -> Result<Self, Error> {
        // The web conferencing keys are case-sensitive (p. 48).
        let get = |k: &str| {
            info.iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.as_str())
        };
        let auth_id = get("sAuthId").ok_or(Error::BadValue("sAuthId"))?;
        // "decimal digits and the letters A–F" (p. 48).
        if auth_id.is_empty()
            || auth_id.len() > 256
            || !auth_id
                .chars()
                .all(|c| c.is_ascii_digit() || ('A'..='F').contains(&c))
        {
            return Err(Error::BadValue("sAuthId"));
        }
        if get("pwrpc.modes") != Some("tls") {
            return Err(Error::BadValue("pwrpc.modes"));
        }
        let uri = get("pwrpc.pwsURI").ok_or(Error::BadValue("pwrpc.pwsURI"))?;
        // The document gives "[fqdn]:[port]" ([MS-PSOM] §3.2.3.1.1.1, p. 53); the server sends
        // it with an `https://` scheme in front (observed in the lab), which is taken off.
        let uri = uri
            .get(..8)
            .filter(|s| s.eq_ignore_ascii_case("https://"))
            .map_or(uri, |_| uri.get(8..).unwrap_or(""));
        let uri = uri.strip_suffix('/').unwrap_or(uri);
        let (host, port) = uri
            .rsplit_once(':')
            .ok_or(Error::BadValue("pwrpc.pwsURI"))?;
        let port: u16 = port.parse().map_err(|_| Error::BadValue("pwrpc.pwsURI"))?;
        let host_ok = |h: &str| {
            !h.is_empty()
                && h.len() <= 253
                && h.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        };
        if !host_ok(host) || port == 0 {
            return Err(Error::BadValue("pwrpc.pwsURI"));
        }
        let certificate_name = get("alternativeName").unwrap_or(host);
        if !host_ok(certificate_name) {
            return Err(Error::BadValue("alternativeName"));
        }
        Ok(Self {
            auth_id: auth_id.to_string(),
            host: host.to_string(),
            port,
            certificate_name: certificate_name.to_string(),
        })
    }
}

/// addUser dial-in over INFO to the focus: we join an MCU ourselves (CB-36; [MS-CONFBAS]
/// 20250520 §2.2.3.17, pp. 46–47: the user is the requester, joining-method `dialed-in`,
/// the endpoint a GUID). For the web conferencing MCU the response carries what the PSOM
/// connection needs; no INVITE follows, as the MCU is not reached over SIP (§3.11, p. 111).
/// The role asked for is the one we have in the conference ("presenter" or "attendee", p. 46).
pub fn add_user_dial_in(
    request_id: u32,
    from: &str,
    focus: &str,
    mcu: &str,
    endpoint_guid: &str,
    presenter: bool,
) -> Result<String, Error> {
    let focus_c = uri(focus)?;
    let mcu = uri(mcu)?;
    let user = uri(from)?;
    request(
        request_id,
        from,
        focus,
        &format!(
            "<addUser mscp:mcuUri=\"{}\"><conferenceKeys confEntity=\"{}\"/><ci:user xmlns:ci=\"{NS_CI}\" entity=\"{}\"><ci:roles><ci:entry>{}</ci:entry></ci:roles><ci:endpoint entity=\"{}\" xmlns:msci=\"{NS_MSCI}\"><ci:joining-method>dialed-in</ci:joining-method></ci:endpoint></ci:user></addUser>",
            escape(&mcu),
            escape(&focus_c),
            escape(&user),
            if presenter { "presenter" } else { "attendee" },
            escape(endpoint_guid)
        ),
    )
}

/// One endpoint of a participant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// The endpoint's entity.
    pub entity: String,
    /// Session type: focus, chat, audio-video …
    pub kind: String,
    /// connected, on-hold (lobby, CB-23), …
    pub status: String,
    /// The endpoint's SIP URI (GRUU), if named.
    pub uri: Option<String>,
    /// A/V endpoint: the audio media's ID and whether the MCU blocks it (CA-12, CA-20).
    pub audio: Option<(String, bool)>,
    /// The endpoint records the conference (`client-recording`, [MS-CONFBAS] §2.2.2.3, p. 30;
    /// example §4.4.9, pp. 156–160).
    pub recording: bool,
    /// A/V endpoint: the main video's media source ID (MSI) and whether the participant sends
    /// it (status sendrecv or sendonly) (CA-12; [MS-CONFAV] §2.2.2.1.2.3, example §4.1).
    pub video: Option<(u32, bool)>,
    /// Application sharing endpoint (function 43, CS-10): whether it shares (media type
    /// `applicationsharing` with status `sendonly`, the sharer) or views; without that media
    /// (video-based sharing only), the direction of the screen video.
    pub sharing: Option<bool>,
    /// The media source ID of the shared screen's video (media `video` labelled
    /// `applicationsharing-video` with status `sendonly`; observed in the lab): the source a
    /// viewer asks the MCU for (CA-13).
    pub screen_source: Option<u32>,
    /// A/V endpoint: the SSRC of its audio (`src-id`, [RFC 4575] §5.8.4: "the synchronization
    /// source (SSRC) identifier value generated by the endpoint for the stream it sends") – a
    /// CommSCraft Core's forwarding unit names it, so that a forwarded source has a name.
    ///
    /// [RFC 4575]: https://www.rfc-editor.org/rfc/rfc4575
    pub audio_ssrc: Option<u32>,
}

/// One participant of the conference roster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Participant {
    /// The participant's URI.
    pub uri: String,
    /// The display name.
    pub name: Option<String>,
    /// The roles.
    pub roles: Vec<String>,
    /// The endpoints.
    pub endpoints: Vec<Endpoint>,
}

impl Participant {
    /// True if the participant takes part in the IM conference (an endpoint with
    /// `session-type="chat"`, CB-24).
    pub fn in_chat(&self) -> bool {
        self.endpoints.iter().any(|e| e.kind == "chat")
    }

    /// The participant waits in the lobby (focus endpoint on-hold, CB-23).
    pub fn waiting(&self) -> bool {
        self.endpoints
            .iter()
            .any(|e| e.kind == "focus" && e.status == "on-hold")
    }

    /// The media source ID of the participant's main video, if it sends video (CA-12).
    pub fn video_source(&self) -> Option<u32> {
        self.endpoints
            .iter()
            .find_map(|e| e.video.filter(|(_, sends)| *sends).map(|(msi, _)| msi))
    }

    /// The SSRC of the participant's audio, as a forwarding unit names it in the roster.
    pub fn audio_ssrc(&self) -> Option<u32> {
        self.endpoints.iter().find_map(|e| e.audio_ssrc)
    }

    /// The participant's audio in the A/V MCU: `Some(muted)`.
    pub fn audio_muted(&self) -> Option<bool> {
        self.endpoints
            .iter()
            .find_map(|e| e.audio.as_ref().map(|(_, b)| *b))
    }
}

/// The conference state as far as group IM needs it (CB-22, CB-24).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Roster {
    /// The roster's version.
    pub version: u32,
    /// MCU conference URI with purpose `chat` (from `conf-uris`).
    pub chat_uri: Option<String>,
    /// MCU conference URI with purpose `audio-video` (CA-01).
    pub av_uri: Option<String>,
    /// MCU conference URI with purpose `applicationsharing` (CS-01).
    pub as_uri: Option<String>,
    /// MCU conference URI with purpose `data-conf`, the web conferencing MCU (CB-22).
    pub data_uri: Option<String>,
    /// The participants.
    pub participants: Vec<Participant>,
    /// Lock state and meeting options (CB-43).
    pub settings: Settings,
    /// What the application sharing MCU allows (CS-11).
    pub sharing: SharingCaps,
}

/// The capabilities of the application sharing MCU (CS-11, [MS-CONFAS] §3.3.5.4: its
/// entity-view's `entity-capabilities`). `None` = not reported (no limit known).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SharingCaps {
    /// `video-screen-sharing-enabled`: sharing a screen as video (CS-03).
    pub video: Option<bool>,
    /// `rdp-support-enabled`: sharing over RDP.
    pub rdp: Option<bool>,
    /// `supports-application-desktop-sharing`: `desktop`, `singleApplication` or `none`.
    pub desktop: Option<String>,
}

impl SharingCaps {
    /// Whether the MCU takes a screen shared as video.
    pub fn allows_video(&self) -> bool {
        self.video != Some(false) && !self.none()
    }

    /// Whether the MCU takes sharing over RDP.
    pub fn allows_rdp(&self) -> bool {
        self.rdp != Some(false) && !self.none()
    }

    /// The MCU takes a single application only (`singleApplication`): a window may be shared,
    /// never the desktop ([MS-CONFAS] v20250520 §3.3.5.7.3, p. 26: "clients MUST NOT initiate a
    /// sharing session to share the desktop").
    pub fn window_only(&self) -> bool {
        self.desktop.as_deref() == Some("singleApplication")
    }

    /// The MCU takes no sharing at all (`none`).
    fn none(&self) -> bool {
        self.desktop.as_deref() == Some("none")
    }
}

impl Roster {
    /// Applies a conference-info document (RFC 4575 §3.7: `full` replaces, `partial` merges,
    /// `deleted` removes; an older or equal version of a partial document is ignored). Returns
    /// true if something changed.
    pub fn apply(&mut self, xml: &str, focus: &str) -> Result<bool, Error> {
        let root = commscraft_xml::parse(xml, &limits()).map_err(Error::Xml)?;
        if root.name != "conference-info" || root.namespace.as_deref() != Some(NS_CI) {
            return Err(Error::WrongDocument("conference-info"));
        }
        if !root
            .attr("entity")
            .is_some_and(|e| e.eq_ignore_ascii_case(focus))
        {
            return Err(Error::WrongDocument("other conference"));
        }
        let version: u32 = root
            .attr("version")
            .and_then(|v| v.trim().parse().ok())
            .ok_or(Error::BadValue("version"))?;
        let full = root.attr("state") == Some("full");
        if !full && version <= self.version {
            return Ok(false);
        }
        if full {
            *self = Roster::default();
        }
        self.version = version;
        if let Some(d) = root.child("conference-description") {
            self.settings.apply_description(d);
        }
        if let Some(uris) = root
            .child("conference-description")
            .and_then(|d| d.child("conf-uris"))
        {
            for e in uris.children_named("entry") {
                let purpose = e.child("purpose").map(|p| p.text()).unwrap_or_default();
                let u = e.child("uri").and_then(|u| uri(u.text().trim()).ok());
                match purpose.trim() {
                    "chat" => self.chat_uri = u,
                    "audio-video" => self.av_uri = u,
                    "applicationsharing" => self.as_uri = u,
                    "data-conf" => self.data_uri = u,
                    _ => {}
                }
            }
        }
        let flag = |e: Option<&Element>| match e.map(|e| e.text()) {
            Some(t) if t.trim() == "true" => Some(true),
            Some(t) if t.trim() == "false" => Some(false),
            _ => None,
        };
        if let Some(view) = root.child("conference-view") {
            for v in view.children_named("entity-view") {
                let Some(entity) = v.attr("entity") else {
                    continue;
                };
                let state = v.child("entity-state");
                // §2.2.4.4.1: the focus entity-view carries the lock state.
                if entity.eq_ignore_ascii_case(focus) {
                    if let Some(l) = state.and_then(|s| s.child("locked")) {
                        self.settings.locked = flag(Some(l));
                    }
                }
                // CS-11: what the application sharing MCU allows.
                if self
                    .as_uri
                    .as_deref()
                    .is_some_and(|a| entity.eq_ignore_ascii_case(a))
                {
                    if let Some(c) = v
                        .child("entity-capabilities")
                        .and_then(|c| c.child("capabilities"))
                    {
                        self.sharing.video = flag(c.child("video-screen-sharing-enabled"));
                        self.sharing.rdp = flag(c.child("rdp-support-enabled"));
                        self.sharing.desktop = c
                            .child("supports-application-desktop-sharing")
                            .map(|d| d.text())
                            .filter(|d| {
                                matches!(d.trim(), "desktop" | "singleApplication" | "none")
                            })
                            .map(|d| d.trim().to_string());
                    }
                }
                // CA-21: the A/V MCU's entry-exit-announcements.
                if self
                    .av_uri
                    .as_deref()
                    .is_some_and(|av| entity.eq_ignore_ascii_case(av))
                {
                    if let Some(a) = state.and_then(|s| s.child("entry-exit-announcements")) {
                        self.settings.announcements = flag(a.child("enabled"));
                        if a.child("modifiable").is_some() {
                            self.settings.announcements_modifiable = flag(a.child("modifiable"));
                        }
                    }
                }
            }
        }
        if let Some(users) = root.child("users") {
            for u in users.children_named("user") {
                self.apply_user(u);
            }
        }
        Ok(true)
    }

    fn apply_user(&mut self, u: &Element) {
        let Some(entity) = u.attr("entity").and_then(|e| uri(e).ok()) else {
            return;
        };
        let pos = self
            .participants
            .iter()
            .position(|p| p.uri.eq_ignore_ascii_case(&entity));
        if u.attr("state") == Some("deleted") {
            if let Some(i) = pos {
                self.participants.remove(i);
            }
            return;
        }
        let i = match pos {
            Some(i) if u.attr("state") == Some("full") => {
                if let Some(p) = self.participants.get_mut(i) {
                    p.endpoints.clear();
                    p.roles.clear();
                }
                i
            }
            Some(i) => i,
            None if self.participants.len() < MAX_PARTICIPANTS => {
                self.participants.push(Participant {
                    uri: entity,
                    name: None,
                    roles: Vec::new(),
                    endpoints: Vec::new(),
                });
                self.participants.len() - 1
            }
            None => return,
        };
        let Some(p) = self.participants.get_mut(i) else {
            return;
        };
        if let Some(d) = u.child("display-text") {
            p.name = Some(printable(&d.text())).filter(|s| !s.is_empty());
        }
        if let Some(r) = u.child("roles") {
            p.roles = r
                .children_named("entry")
                .map(|e| printable(&e.text()))
                .take(4)
                .collect();
        }
        for ep in u.children_named("endpoint") {
            let Some(id) = ep.attr("entity").map(printable) else {
                continue;
            };
            let previous = p
                .endpoints
                .iter()
                .position(|e| e.entity == id)
                .map(|i| p.endpoints.remove(i));
            if ep.attr("state") == Some("deleted") {
                continue;
            }
            // A disconnected endpoint is no longer in the session (CB-24 status).
            let status = ep.child("status").map(|s| printable(s.text().trim()));
            if status.as_deref() == Some("disconnected") {
                continue;
            }
            // A partial endpoint element updates what it names.
            let mut e = previous.unwrap_or(Endpoint {
                entity: id,
                kind: String::new(),
                status: String::new(),
                uri: None,
                audio: None,
                recording: false,
                video: None,
                sharing: None,
                screen_source: None,
                audio_ssrc: None,
            });
            // This element names an `applicationsharing` media (its role wins over the video's).
            let mut as_media = false;
            // §4.4.9: the focus's notification after modifyEndpoint carries the endpoint with its
            // two separators and `client-recording` once per recording, none when it stopped.
            // An endpoint element without separators (another partial update) leaves it as it
            // was (inference: §4.4.9 shows only full endpoint elements).
            if ep.child("client-recording").is_some() {
                e.recording = true;
            } else if ep.child("separator").is_some() {
                e.recording = false;
            }
            if let Some(k) = attr_local(ep, "session-type") {
                e.kind = printable(k);
            }
            if let Some(s) = status {
                e.status = s;
            }
            if let Some(u) = attr_local(ep, "endpoint-uri").and_then(|u| uri(u).ok()) {
                e.uri = Some(u);
            }
            for m in ep.children_named("media") {
                let is_audio = m.child("type").is_some_and(|t| t.text().trim() == "audio");
                let Some(mid) = m.attr("id").filter(|i| safe_token(i)) else {
                    continue;
                };
                let is_main_video = m.child("type").is_some_and(|t| t.text().trim() == "video")
                    && m.child("label")
                        .is_none_or(|l| l.text().trim() == "main-video");
                if is_main_video {
                    let msi = m
                        .child("media-source-id")
                        .and_then(|v| v.text().trim().parse::<u32>().ok());
                    let sends = m
                        .child("status")
                        .is_some_and(|s| matches!(s.text().trim(), "sendrecv" | "sendonly"));
                    // MSI 0 and the special values of a VSR are no sources (RT-25).
                    if let Some(msi) = msi.filter(|m| *m != 0 && *m < 0xffff_fffe) {
                        e.video = Some((msi, sends));
                    }
                }
                let is_screen_video = m.child("type").is_some_and(|t| t.text().trim() == "video")
                    && m.child("label")
                        .is_some_and(|l| l.text().trim() == "applicationsharing-video");
                let screen_status = m
                    .child("status")
                    .filter(|_| is_screen_video)
                    .map(|s| s.text());
                let screen_status = screen_status.as_deref().map(str::trim);
                if screen_status == Some("sendonly") {
                    e.screen_source = m
                        .child("media-source-id")
                        .and_then(|v| v.text().trim().parse::<u32>().ok())
                        .filter(|m| *m != 0 && *m < 0xffff_fffe);
                }
                // CS-10, video only (inference from the lab): a sharer without RDP has no
                // `applicationsharing` media, only its screen video, so that line's direction
                // gives the role; an `applicationsharing` media of the endpoint still wins.
                if let Some(s) = screen_status.filter(|s| matches!(*s, "sendonly" | "recvonly")) {
                    if !as_media {
                        e.sharing = Some(s == "sendonly");
                    }
                }
                // CS-10 ([MS-CONFAS] §3.3.5.4, pp. 20–21): sendonly = sharer, recvonly = viewer.
                if m.child("type")
                    .is_some_and(|t| t.text().trim() == "applicationsharing")
                {
                    as_media = true;
                    e.sharing = m
                        .child("status")
                        .map(|s| s.text().trim() == "sendonly")
                        .or(e.sharing);
                }
                if is_audio {
                    let blocked = m
                        .child("media-ingress-filter")
                        .map(|f| f.text().trim() == "block")
                        .unwrap_or_else(|| e.audio.as_ref().is_some_and(|(_, b)| *b));
                    e.audio = Some((mid.to_string(), blocked));
                    // A decimal 32-bit SSRC (RFC 4575 §5.8.4; the schema says string, its
                    // examples are decimal); anything else is ignored, an absent one kept.
                    if let Some(v) = m.child("src-id") {
                        e.audio_ssrc = v.text().trim().parse::<u32>().ok();
                    }
                }
            }
            if p.endpoints.len() < MAX_ENDPOINTS {
                p.endpoints.push(e);
            }
        }
    }
}

impl Roster {
    /// Who shares a screen in the conference (CS-10): the participant with an application
    /// sharing endpoint in the sharer role.
    pub fn screen_sharer(&self) -> Option<&Participant> {
        self.participants
            .iter()
            .find(|p| p.endpoints.iter().any(|e| e.sharing == Some(true)))
    }

    /// Our own focus endpoint is in the lobby (`on-hold`, CB-23).
    pub fn in_lobby(&self, own: &str) -> bool {
        self.own(own).is_some_and(|p| {
            p.endpoints
                .iter()
                .any(|e| e.kind == "focus" && e.status == "on-hold")
        })
    }

    /// The keys of our audio in the A/V MCU; with several devices, the one with our GRUU.
    pub fn own_audio(&self, own: &str, gruu: &str) -> Option<AudioKeys> {
        let p = self.own(own)?;
        let av = |e: &&Endpoint| e.kind == "audio-video" && e.audio.is_some();
        let e = p
            .endpoints
            .iter()
            .filter(av)
            .find(|e| {
                e.uri
                    .as_deref()
                    .is_some_and(|u| u.eq_ignore_ascii_case(gruu))
            })
            .or_else(|| p.endpoints.iter().find(av))?;
        Some(AudioKeys {
            user: p.uri.clone(),
            endpoint: e.entity.clone(),
            media_id: e.audio.as_ref()?.0.clone(),
        })
    }

    /// Our endpoint in the focus session (for modifyEndpoint): the one with our GRUU, else the
    /// first focus endpoint of ours.
    pub fn own_focus_endpoint(&self, own: &str, gruu: &str) -> Option<(String, String)> {
        let p = self.own(own)?;
        let focus = |e: &&Endpoint| e.kind == "focus";
        let e = p
            .endpoints
            .iter()
            .filter(focus)
            .find(|e| {
                e.uri
                    .as_deref()
                    .is_some_and(|u| u.eq_ignore_ascii_case(gruu))
            })
            .or_else(|| p.endpoints.iter().find(focus))?;
        Some((p.uri.clone(), e.entity.clone()))
    }

    /// The keys of another participant's audio (to mute them, CA-20).
    pub fn audio_of(&self, user: &str) -> Option<AudioKeys> {
        let p = self.own(user)?;
        let e = p
            .endpoints
            .iter()
            .find(|e| e.kind == "audio-video" && e.audio.is_some())?;
        Some(AudioKeys {
            user: p.uri.clone(),
            endpoint: e.entity.clone(),
            media_id: e.audio.as_ref()?.0.clone(),
        })
    }

    /// Participants waiting in the lobby (focus endpoint on-hold, CB-23).
    pub fn lobby(&self) -> Vec<String> {
        self.participants
            .iter()
            .filter(|p| self.in_lobby(&p.uri))
            .map(|p| p.uri.clone())
            .collect()
    }

    /// Whether `user` holds the presenter role (CB-33: control commands are for presenters).
    pub fn is_presenter(&self, user: &str) -> bool {
        self.own(user)
            .is_some_and(|p| p.roles.iter().any(|r| r == "presenter"))
    }

    fn own(&self, own: &str) -> Option<&Participant> {
        self.participants
            .iter()
            .find(|p| p.uri.eq_ignore_ascii_case(own))
    }
}

/// Delivery notification of the IM MCU (CI-05, schema §6.2, p. 75; example §4.2.2, pp. 57–58):
/// the message ID and the recipients it could not be delivered to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Imdn {
    /// The message ID.
    pub message_id: u32,
    /// The recipients not reached, with their status codes.
    pub failures: Vec<(String, u16)>,
}

/// Parses a delivery notification of the IM MCU.
pub fn parse_imdn(xml: &str) -> Result<Imdn, Error> {
    let root = commscraft_xml::parse(xml, &limits()).map_err(Error::Xml)?;
    if root.name != "imdn" || root.namespace.as_deref() != Some(NS_IMDN) {
        return Err(Error::WrongDocument("imdn"));
    }
    let message_id = root
        .child("message-id")
        .and_then(|m| m.text().trim().parse().ok())
        .ok_or(Error::BadValue("message-id"))?;
    let mut failures = Vec::new();
    for r in root.children_named("recipient").take(MAX_PARTICIPANTS) {
        // The uri attribute is a name-addr in the example ("<sip:…>").
        let raw = r.attr("uri").unwrap_or("");
        let u = raw.trim().trim_start_matches('<').trim_end_matches('>');
        let u = u.split(';').next().unwrap_or("");
        let status = r
            .child("status")
            .and_then(|s| s.text().trim().parse::<u16>().ok())
            .unwrap_or(0);
        if let (Ok(u), true) = (uri(u), status >= 300) {
            failures.push((u, status));
        }
    }
    Ok(Imdn {
        message_id,
        failures,
    })
}

/// `Message-Id` header of a 202 (digits; missing or invalid ⇒ 0, CI-05).
pub fn message_id(value: Option<&str>) -> u32 {
    value.and_then(|v| v.trim().parse().ok()).unwrap_or(0)
}

/// The sender of a forwarded message (`Ms-Sender`, CI-06): display name and SIP address
/// (opaque/gruu parameters of the GRUU removed).
pub fn ms_sender(value: &str) -> Option<(Option<String>, String)> {
    let na = commscraft_sip_msg::parse_name_addr(value).ok()?;
    let bare = na.uri.split(';').next().unwrap_or("");
    let u = uri(bare).ok()?;
    let name = na.display.map(|d| printable(&d)).filter(|d| !d.is_empty());
    Some((name, u))
}

/// An invitation to a conference (INVITE with `application/ms-conf-invite+xml`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invitation {
    /// The conference URI (focus).
    pub focus: String,
    /// The subject.
    pub subject: Option<String>,
    /// The invitation offers IM (`<im available="true">`).
    pub im: bool,
    /// The conference has audio (`<audio available="true">`, [MS-SIPRE] §3.9.5.1, p. 58).
    pub audio: bool,
}

/// Reads an invitation document (CI-30, K-CI-3): the content type and the `audio` element with
/// `available="true"` are in [MS-SIPRE] §3.9.5.1 (p. 58); the document `Conferencing`
/// version 2.0 with `focus-uri`, `subject` and `im available` with `first-im` in the archived
/// Microsoft documentation of the UCC API ("Invite Users to a Conference", "Accept a Conference
/// Invitation", Office Communications Server 2007 SDK). Only a checked focus URI is accepted;
/// joining is always the user's decision.
pub fn parse_invitation(xml: &str) -> Result<Invitation, Error> {
    let root = commscraft_xml::parse(
        xml,
        &Limits {
            max_input: 8 * 1024,
            max_depth: 6,
            ..Limits::default()
        },
    )
    .map_err(Error::Xml)?;
    if root.name != "Conferencing" {
        return Err(Error::WrongDocument("Conferencing"));
    }
    let focus = root
        .child("focus-uri")
        .map(|f| f.text().trim().to_string())
        .ok_or(Error::BadValue("focus-uri"))?;
    if !is_focus_uri(&focus) {
        return Err(Error::UnsafeUri);
    }
    Ok(Invitation {
        focus,
        subject: root
            .child("subject")
            .map(|s| printable(&s.text()))
            .filter(|s| !s.is_empty()),
        im: root
            .child("im")
            .is_some_and(|i| i.attr("available") == Some("true")),
        audio: root
            .child("audio")
            .is_some_and(|a| a.attr("available") == Some("true")),
    })
}

/// An invitation document for another client (CI-30; same sources as [`parse_invitation`]):
/// the focus URI of the conference, its subject (empty if none), `audio available="true"` when
/// the conference has audio ([MS-SIPRE] §3.9.5.1) and IM as available without a first message.
pub fn invitation_body(focus: &str, subject: Option<&str>, audio: bool) -> Result<String, Error> {
    if !is_focus_uri(focus) {
        return Err(Error::UnsafeUri);
    }
    let subject = subject.map(printable).unwrap_or_default();
    Ok(format!(
        "<Conferencing version=\"2.0\"><focus-uri>{}</focus-uri><subject>{}</subject>{}<im available=\"true\"><first-im/></im></Conferencing>",
        escape(focus),
        escape(&subject),
        if audio { "<audio available=\"true\"/>" } else { "" }
    ))
}

pub mod schedule;

#[cfg(test)]
mod tests;
