//! In-band provisioning: the SUBSCRIBE for `vnd-microsoft-provisioning-v2` and the parsed
//! `provisionGroupList` with a validated view of the ServerConfiguration group.
//!
//! Evidence: `docs/protocol/evidence/04-siprege-registration-provisioning.md` (RG-40 … RG-44,
//! ServerConfiguration values, K-RG-4). Source: [MS-SIPREGE] 20250819 §2.2.2 (pp. 19–72), example
//! §4.2 (pp. 97–111).
//!
//! Security by design (`docs/security.md`):
//! - the body is parsed with the bounded `commscraft-xml` reader (no DTD, no entities);
//! - provisioning arrives over the signed SIP channel, but its values are still treated as hostile
//!   input: web service URLs must be `https://` with a plain host name, and a host outside the
//!   user's SIP domain is marked so that the caller asks the user before sending credentials
//!   there; SIP URIs must be `sip:` without characters that could break a header; numbers and
//!   enumerations are range-checked; invalid values are dropped, never guessed;
//! - the caller verifies the MS-SIPAE signature of the 200 OK or NOTIFY before calling
//!   [`from_message`].

#![warn(missing_docs)]

use commscraft_sip_msg::Message;

pub mod manifest;
use commscraft_xml::{Element, Limits};
pub use manifest::{ContainerManifest, MissingMember};

/// The Event of the provisioning SUBSCRIBE.
pub const EVENT: &str = "vnd-microsoft-provisioning-v2";
/// The Content-Type of its body and of the answer.
pub const CONTENT_TYPE: &str = "application/vnd-microsoft-roaming-provisioning-v2+xml";
const REQUEST_NS: &str = "http://schemas.microsoft.com/2006/09/sip/provisioninggrouplist";
const RESPONSE_NS: &str =
    "http://schemas.microsoft.com/2006/09/sip/provisiongrouplist-notification";

/// Groups requested by the client (RG-42; MS-SIPREGE §2.2.2.4 and example §4.2.1).
pub const GROUPS: &[&str] = &[
    "ServerConfiguration",
    "meetingPolicy",
    "ucPolicy",
    "userSetting",
    "endpointConfiguration",
    "locationPolicy",
    "mediaConfiguration",
    "presencePolicyV2",
    "publicationGrammar",
    "privacyPublicationGrammar",
    "persistentChatConfiguration",
    "publicProviders",
];

/// Why a provisioning answer was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The body is not well-formed XML within the bounds.
    Xml(commscraft_xml::Error),
    /// Root element or namespace is not the provisioning notification.
    WrongDocument,
    /// The message is not a provisioning response (Event or Content-Type missing or different).
    NotProvisioning,
    /// A group without a name, or a property without a name.
    MissingName,
    /// A value longer than the bound.
    InvalidValue,
}

impl From<commscraft_xml::Error> for Error {
    fn from(e: commscraft_xml::Error) -> Self {
        Error::Xml(e)
    }
}

/// Inputs of the provisioning SUBSCRIBE.
#[derive(Debug, Clone)]
pub struct Request<'a> {
    /// The user's SIP URI.
    pub aor: &'a str,
    /// Our GRUU (the Contact).
    pub gruu: &'a str,
    /// Our endpoint ID.
    pub epid: &'a str,
    /// The From tag.
    pub from_tag: &'a str,
    /// The Call-ID.
    pub call_id: &'a str,
    /// The CSeq number.
    pub cseq: u32,
    /// Top Via value incl. branch, chosen by the transaction layer.
    pub via: &'a str,
    /// The User-Agent header.
    pub user_agent: &'a str,
    /// The client's subnet, if known.
    pub subnet: Option<&'a str>,
}

/// Builds the SUBSCRIBE (RG-40, RG-42, RG-44; example §4.2.1, pp. 97–98). `Expires: 0`: no
/// subscription dialog, the answer comes piggybacked in the 200 OK or in one NOTIFY. The caller
/// signs it with the security association. `ms-benotify` is not offered (BENOTIFY not supported
/// yet).
pub fn subscribe(r: &Request<'_>) -> Message {
    let mut m = Message::request("SUBSCRIBE", r.aor);
    m.push_header("Via", r.via);
    m.push_header("Max-Forwards", "70");
    m.push_header(
        "From",
        &format!("<{}>;tag={};epid={}", r.aor, r.from_tag, r.epid),
    );
    m.push_header("To", &format!("<{}>", r.aor));
    m.push_header("Call-ID", r.call_id);
    m.push_header("CSeq", &format!("{} SUBSCRIBE", r.cseq));
    m.push_header("Contact", &format!("<{}>", r.gruu));
    m.push_header("User-Agent", r.user_agent);
    m.push_header("Event", EVENT);
    m.push_header("Accept", CONTENT_TYPE);
    m.push_header("Supported", "ms-piggyback-first-notify");
    m.push_header("Expires", "0");
    m.push_header("Content-Type", CONTENT_TYPE);
    let subnet = r
        .subnet
        .map(|s| format!(" subnet=\"{}\"", commscraft_xml::escape(s)))
        .unwrap_or_default();
    let mut body = format!("<provisioningGroupList xmlns=\"{REQUEST_NS}\"{subnet}>");
    for g in GROUPS {
        body.push_str(&format!("<provisioningGroup name=\"{g}\"/>"));
    }
    body.push_str("</provisioningGroupList>");
    m.body = body.into_bytes();
    m
}

/// One provisioning group: named properties and, for policies, instances of properties.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Group {
    /// The group's name.
    pub name: String,
    /// Its properties (name, value).
    pub properties: Vec<(String, String)>,
    /// Its instances, each a list of properties.
    pub instances: Vec<Vec<(String, String)>>,
    /// The container manifest of a publication grammar group (RG-45).
    pub manifest: Option<ContainerManifest>,
}

impl Group {
    /// Property by name, compared case-insensitively: the specification spells several names
    /// differently in schema, prose and example (K-RG-4).
    pub fn get(&self, name: &str) -> Option<&str> {
        self.properties
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// A provisioning answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Provisioning {
    /// The groups.
    pub groups: Vec<Group>,
}

impl Provisioning {
    /// A group by name, compared case-insensitively.
    pub fn group(&self, name: &str) -> Option<&Group> {
        self.groups
            .iter()
            .find(|g| g.name.eq_ignore_ascii_case(name))
    }

    /// The container manifest that applies (RG-45): that of `privacyPublicationGrammar` when
    /// presencePolicyV2 says the server is in privacy mode ([MS-SIPREGE] §2.2.2.5.9, p. 59:
    /// EnablePrivacyMode), otherwise that of `publicationGrammar`.
    pub fn container_manifest(&self) -> Option<&ContainerManifest> {
        let privacy = self
            .group("presencePolicyV2")
            .and_then(|g| g.get("EnablePrivacyMode"))
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let name = if privacy {
            "privacyPublicationGrammar"
        } else {
            "publicationGrammar"
        };
        self.group(name).and_then(|g| g.manifest.as_ref())
    }
}

const MAX_VALUE_LEN: usize = 64 * 1024;

fn props_of(list: &Element) -> Result<Vec<(String, String)>, Error> {
    let mut out = Vec::new();
    for p in list.children_named("property") {
        let name = p.attr("name").ok_or(Error::MissingName)?;
        let value = p.text();
        if value.len() > MAX_VALUE_LEN {
            return Err(Error::InvalidValue);
        }
        out.push((name.to_string(), value.trim().to_string()));
    }
    Ok(out)
}

/// Parses a `provisionGroupList` (RG-43). Three group shapes occur in §4.2.2: `propertyEntryList`
/// with `property name=…`, `instance` lists of properties (policies), and direct child elements
/// (ServerConfiguration, userSetting).
pub fn parse(body: &str) -> Result<Provisioning, Error> {
    let root = commscraft_xml::parse(body, &Limits::default())?;
    if root.name != "provisionGroupList" || root.namespace.as_deref() != Some(RESPONSE_NS) {
        return Err(Error::WrongDocument);
    }
    let mut groups = Vec::new();
    for g in root.children_named("provisionGroup") {
        let mut group = Group {
            name: g.attr("name").ok_or(Error::MissingName)?.to_string(),
            ..Group::default()
        };
        for child in g.elements() {
            match child.name.as_str() {
                "propertyEntryList" => group.properties.extend(props_of(child)?),
                "instance" => group.instances.push(props_of(child)?),
                "containerManifestList" => group.manifest = ContainerManifest::parse(child),
                _ => {
                    let value = child.text();
                    if value.len() > MAX_VALUE_LEN {
                        return Err(Error::InvalidValue);
                    }
                    group
                        .properties
                        .push((child.name.clone(), value.trim().to_string()));
                }
            }
        }
        groups.push(group);
    }
    Ok(Provisioning { groups })
}

/// Extracts the provisioning document from a verified 200 OK (piggyback, RG-41) or NOTIFY.
/// `Ok(None)` for a 200 OK without body (the data then follows in a NOTIFY).
pub fn from_message(msg: &Message) -> Result<Option<Provisioning>, Error> {
    if msg.body.is_empty() && msg.is_response() {
        return Ok(None);
    }
    let event_ok = msg.header_values("Event").any(|e| {
        e.split(';')
            .next()
            .is_some_and(|v| v.trim().eq_ignore_ascii_case(EVENT))
    });
    let type_ok = msg.single("Content-Type").ok().flatten().is_some_and(|t| {
        t.split(';')
            .next()
            .is_some_and(|v| v.trim().eq_ignore_ascii_case(CONTENT_TYPE))
    });
    if !event_ok || !type_ok {
        return Err(Error::NotProvisioning);
    }
    let body = std::str::from_utf8(&msg.body).map_err(|_| Error::InvalidValue)?;
    parse(body).map(Some)
}

/// A web service URL from provisioning, checked (security by design).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceUrl {
    /// The URL (`https`).
    pub url: String,
    /// Its host.
    pub host: String,
    /// True if the host is the user's SIP domain or a subdomain of it. Otherwise the caller must
    /// ask the user before sending credentials there (`docs/security.md`, Discovery).
    pub in_user_domain: bool,
}

/// Accepts only `https://host[:port]/path` with a DNS host name (inference/design: MS-SIPREGE
/// says these URLs SHOULD or MUST be HTTPS). The checks live in `commscraft-url`.
pub fn service_url(value: &str, user_domain: &str) -> Option<ServiceUrl> {
    let u = commscraft_url::parse_https(value)?;
    Some(ServiceUrl {
        in_user_domain: commscraft_url::in_domain(&u.host, user_domain),
        url: u.url,
        host: u.host,
    })
}

/// Accepts a SIP URI that is safe to put into a header (`sip:` scheme, no whitespace, quotes,
/// angle brackets or commas).
pub fn sip_uri(value: &str) -> Option<String> {
    let ok = value.len() <= 1024
        && value
            .get(..4)
            .is_some_and(|s| s.eq_ignore_ascii_case("sip:"))
        && value.len() > 4
        && !value
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || "\"<>,\\".contains(c));
    ok.then(|| value.to_string())
}

/// Encryption policy for computer-to-computer audio/video (MS-SIPREGE §2.2.2.5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AvEncryption {
    /// `SupportEncryption`.
    Support,
    /// `RequireEncryption`.
    Require,
    /// `DoNotSupportEncryption`.
    DoNotSupport,
}

/// A port range; only accepted with 1024 ≤ min ≤ max ≤ 65535 (inference: no privileged ports).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    /// The lowest port.
    pub min: u16,
    /// The highest port.
    pub max: u16,
}

/// The ServerConfiguration values the client uses, validated. Unknown or invalid values are left
/// out; `rejected` names what was dropped so it can be logged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerConfiguration {
    /// `absInternalServerUrl`.
    pub abs_internal: Option<ServiceUrl>,
    /// `absExternalServerUrl`.
    pub abs_external: Option<ServiceUrl>,
    /// `dlxInternalUrl`.
    pub dlx_internal: Option<ServiceUrl>,
    /// `dlxExternalUrl`.
    pub dlx_external: Option<ServiceUrl>,
    /// `dlxEnabled`.
    pub dlx_enabled: Option<bool>,
    /// `abwqInternalUrl`.
    pub abwq_internal: Option<ServiceUrl>,
    /// `abwqExternalUrl`.
    pub abwq_external: Option<ServiceUrl>,
    /// `mrasUri`: the media relay authentication service.
    pub mras_uri: Option<String>,
    /// `qosUri`: where quality reports go.
    pub qos_uri: Option<String>,
    /// `focusFactoryUri`: where meetings are created.
    pub focus_factory_uri: Option<String>,
    /// `ucPC2PCAVEncryption`.
    pub av_encryption: Option<AvEncryption>,
    /// `ucPortRangeEnabled`: the port ranges below apply.
    pub port_range_enabled: Option<bool>,
    /// The media port range.
    pub media_ports: Option<PortRange>,
    /// The audio port range.
    pub audio_ports: Option<PortRange>,
    /// The video port range.
    pub video_ports: Option<PortRange>,
    /// The application sharing port range.
    pub app_sharing_ports: Option<PortRange>,
    /// `enableBWPolicyCheck`: bandwidth policy checks are on.
    pub enable_bw_policy_check: Option<bool>,
    /// Which contact photos the client shows (endpointConfiguration `PhotoUsage`, RG-52).
    pub photo_usage: Option<PhotoUsage>,
    /// Largest photo the client may download, in KiB (endpointConfiguration `MaxPhotoSizeKB`).
    pub max_photo_kb: Option<u32>,
    /// How the address book may be used (endpointConfiguration `AbsUsage`, RG-53).
    pub abs_usage: Option<AbsUsage>,
    /// Calendar and out-of-office publication (function 16; endpointConfiguration, §2.2.2.5.6,
    /// pp. 50–52).
    pub calendar: CalendarPolicy,
    /// Conversation history (function 49): the server records it (`EnableServerConversationHistory`,
    /// p. 55), the client archives IM conversations (`EnableIMAutoArchiving`: `Some(true)` always,
    /// `Some(false)` never, `None` the user decides, p. 52), saving IMs is not allowed
    /// (`DisableSavingIM`, p. 51).
    pub server_conversation_history: Option<bool>,
    /// See `server_conversation_history`.
    pub im_auto_archiving: Option<bool>,
    /// See `server_conversation_history`.
    pub disable_saving_im: Option<bool>,
    /// Messages to a signed-out contact go as a missed-conversation mail through Exchange
    /// (`EvaluateOfflineIM` in endpointConfiguration: not in [MS-SIPREGE], observed in the
    /// lab; the feature itself is documented by Microsoft Learn, "Enable or Disable Offline
    /// Instant Messaging (IM) in Skype for Business Server").
    pub evaluate_offline_im: Option<bool>,
    /// The names of the values left out.
    pub rejected: Vec<String>,
}

/// The calendar settings of endpointConfiguration ([MS-SIPREGE] §2.2.2.5.6, pp. 50–52).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CalendarPolicy {
    /// `DisableCalendarPresence`: no free/busy data is loaded or published.
    pub disable_calendar: bool,
    /// `DisableFreeBusyInfo`: no free/busy information is published.
    pub disable_free_busy: bool,
    /// `DisablePresenceNote`: the out-of-office message is neither loaded nor published.
    pub disable_oof_note: bool,
    /// `DisableMeetingSubjectAndLocation`: meeting subject and location are not published.
    pub disable_meeting_details: bool,
    /// `CalendarStatePublicationInterval`: how often calendar data is published, in seconds.
    pub interval: Option<u32>,
}

/// `PhotoUsage` of endpointConfiguration ([MS-SIPREGE] 20250819 §2.2.2.5.6, p. 38).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhotoUsage {
    /// No photos.
    NoPhoto,
    /// Only the photos from the directory.
    PhotosFromAdOnly,
    /// All photos.
    AllPhotos,
}

/// `AbsUsage` of endpointConfiguration ([MS-SIPREGE] 20250819 §2.2.2.5.6, p. 51): whether the
/// user may use the address book web query ([MS-DLX]), the address book file ([MS-ABS]) or both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbsUsage {
    /// Both.
    WebSearchAndFileDownload,
    /// Only the web query.
    WebSearchOnly,
    /// Only the file.
    FileDownloadOnly,
}

impl AbsUsage {
    /// Whether the address book file may be downloaded and kept.
    pub fn file_allowed(self) -> bool {
        self != AbsUsage::WebSearchOnly
    }

    /// Whether the web query may be used.
    pub fn web_search_allowed(self) -> bool {
        self != AbsUsage::FileDownloadOnly
    }
}

impl ServerConfiguration {
    /// Applies the endpointConfiguration group: the photo policy (RG-52) and the address book
    /// policy (RG-53). An unknown `PhotoUsage` counts as no photos (fail closed); an unknown
    /// `AbsUsage` is rejected and counts as not sent (design: the server's example sends
    /// `WebSearchAndFileDownload`, §4.2.2).
    pub fn apply_endpoint_configuration(&mut self, g: &Group) {
        if let Some(v) = g.get("PhotoUsage") {
            self.photo_usage = Some(match v.trim() {
                x if x.eq_ignore_ascii_case("AllPhotos") => PhotoUsage::AllPhotos,
                x if x.eq_ignore_ascii_case("PhotosFromADOnly") => PhotoUsage::PhotosFromAdOnly,
                x => {
                    if !x.eq_ignore_ascii_case("NoPhoto") {
                        self.rejected.push("PhotoUsage".into());
                    }
                    PhotoUsage::NoPhoto
                }
            });
        }
        if let Some(v) = g.get("MaxPhotoSizeKB") {
            match v.trim().parse::<u32>() {
                Ok(kb) => self.max_photo_kb = Some(kb),
                Err(_) => self.rejected.push("MaxPhotoSizeKB".into()),
            }
        }
        let mut flag = |name: &str, slot: &mut Option<bool>| {
            if let Some(v) = g.get(name) {
                match boolean(v.trim()) {
                    Some(b) => *slot = Some(b),
                    None => self.rejected.push(name.into()),
                }
            }
        };
        let mut f = [None; 8];
        for (name, slot) in [
            "DisableCalendarPresence",
            "DisableFreeBusyInfo",
            "DisablePresenceNote",
            "DisableMeetingSubjectAndLocation",
            "EnableServerConversationHistory",
            "EnableIMAutoArchiving",
            "DisableSavingIM",
            "EvaluateOfflineIM",
        ]
        .iter()
        .zip(f.iter_mut())
        {
            flag(name, slot);
        }
        let [cal, fb, note, details, server_history, archiving, saving, offline_im] = f;
        self.evaluate_offline_im = offline_im.or(self.evaluate_offline_im);
        self.calendar.disable_calendar = cal.unwrap_or(self.calendar.disable_calendar);
        self.calendar.disable_free_busy = fb.unwrap_or(self.calendar.disable_free_busy);
        self.calendar.disable_oof_note = note.unwrap_or(self.calendar.disable_oof_note);
        self.calendar.disable_meeting_details =
            details.unwrap_or(self.calendar.disable_meeting_details);
        self.server_conversation_history = server_history.or(self.server_conversation_history);
        self.im_auto_archiving = archiving.or(self.im_auto_archiving);
        self.disable_saving_im = saving.or(self.disable_saving_im);
        if let Some(v) = g.get("CalendarStatePublicationInterval") {
            match v.trim().parse::<u32>() {
                Ok(n) if n > 0 => self.calendar.interval = Some(n),
                _ => self
                    .rejected
                    .push("CalendarStatePublicationInterval".into()),
            }
        }
        if let Some(v) = g.get("AbsUsage") {
            match v.trim() {
                x if x.eq_ignore_ascii_case("WebSearchAndFileDownload") => {
                    self.abs_usage = Some(AbsUsage::WebSearchAndFileDownload)
                }
                x if x.eq_ignore_ascii_case("WebSearchOnly") => {
                    self.abs_usage = Some(AbsUsage::WebSearchOnly)
                }
                x if x.eq_ignore_ascii_case("FileDownloadOnly") => {
                    self.abs_usage = Some(AbsUsage::FileDownloadOnly)
                }
                _ => self.rejected.push("AbsUsage".into()),
            }
        }
    }
}

fn boolean(v: &str) -> Option<bool> {
    match v.to_ascii_lowercase().as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

impl ServerConfiguration {
    /// The validated values of a group; what does not pass is left out and named in `rejected`.
    pub fn from_group(g: &Group, user_domain: &str) -> Self {
        let mut c = ServerConfiguration::default();
        let url = |name: &str, rejected: &mut Vec<String>| {
            let v = g.get(name)?;
            let u = service_url(v, user_domain);
            if u.is_none() {
                rejected.push(name.to_string());
            }
            u
        };
        let mut rejected = Vec::new();
        c.abs_internal = url("absInternalServerUrl", &mut rejected);
        c.abs_external = url("absExternalServerUrl", &mut rejected);
        c.dlx_internal = url("dlxInternalUrl", &mut rejected);
        c.dlx_external = url("dlxExternalUrl", &mut rejected);
        c.abwq_internal = url("abwqInternalUrl", &mut rejected);
        c.abwq_external = url("abwqExternalUrl", &mut rejected);
        let mut sip = |name: &str| {
            let v = g.get(name)?;
            let u = sip_uri(v);
            if u.is_none() {
                rejected.push(name.to_string());
            }
            u
        };
        c.mras_uri = sip("mrasUri");
        c.qos_uri = sip("qosUri");
        c.focus_factory_uri = sip("focusFactoryUri");
        let mut flag = |name: &str| {
            let v = g.get(name)?;
            let b = boolean(v);
            if b.is_none() {
                rejected.push(name.to_string());
            }
            b
        };
        c.dlx_enabled = flag("dlxEnabled");
        c.port_range_enabled = flag("ucPortRangeEnabled");
        c.enable_bw_policy_check = flag("enableBWPolicyCheck");
        c.av_encryption = match g.get("ucPC2PCAVEncryption") {
            None => None,
            Some(v) if v.eq_ignore_ascii_case("SupportEncryption") => Some(AvEncryption::Support),
            Some(v) if v.eq_ignore_ascii_case("RequireEncryption") => Some(AvEncryption::Require),
            Some(v) if v.eq_ignore_ascii_case("DoNotSupportEncryption") => {
                Some(AvEncryption::DoNotSupport)
            }
            Some(_) => {
                rejected.push("ucPC2PCAVEncryption".into());
                None
            }
        };
        let mut range = |kind: &str| {
            let (min, max) = (
                g.get(&format!("ucMin{kind}Port")),
                g.get(&format!("ucMax{kind}Port")),
            );
            let (min, max) = (min?, max?);
            let r = match (min.parse::<u16>(), max.parse::<u16>()) {
                (Ok(a), Ok(b)) if (1024..=b).contains(&a) => Some(PortRange { min: a, max: b }),
                _ => None,
            };
            if r.is_none() {
                rejected.push(format!("uc{kind}Ports"));
            }
            r
        };
        c.media_ports = range("Media");
        c.audio_ports = range("Audio");
        c.video_ports = range("Video");
        c.app_sharing_ports = range("AppSharing");
        c.rejected = rejected;
        c
    }
}

#[cfg(test)]
mod tests;
