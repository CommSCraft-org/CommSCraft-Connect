//! Enhanced presence and the contact list (M2): publishing the own state, polling the presence of
//! contacts in one batch, reading the roaming contact list.
//!
//! Evidence: `docs/protocol/evidence/07-pres-presence-contacts.md` (PR-01 … PR-36, PR-50,
//! K-PR-1) and `05-sip-base-extensions.md` (SIP-01, SIP-02, SIP-04, SIP-07).
//! Sources: [MS-PRES] 20250520 §2.2.2 (pp. 33–77), §3.4.5.1.2 (pp. 99–100), §3.8.5.1 (pp. 116–125),
//! examples §4.2 (pp. 135–138), §4.5 (pp. 175–180), §4.7 (pp. 183–184), §4.14 (pp. 197–200);
//! [MS-SIP] 20170601 §2.2.4.1 (pp. 17–18), §3.3 (pp. 30–35), example p. 49.
//!
//! Security by design (`docs/security.md`):
//! - every document is parsed with the bounded `commscraft-xml` reader; the multipart parser is
//!   bounded in parts and size and needs a well-formed boundary;
//! - URIs from the network are checked before they go into our own XML or headers, and all text
//!   we write into XML is escaped;
//! - the own state is published with `expireType="endpoint"` by default, so it disappears when this
//!   endpoint signs out and nothing on the account stays changed by accident;
//! - names, notes and activities are only data: [`printable`] removes control characters before
//!   anything reaches a terminal.

#![warn(missing_docs)]

use commscraft_sip_msg::Message;
use commscraft_xml::{escape, Element, Limits};

/// Namespace of the publication document.
pub const NS_PUBLISH: &str = "http://schemas.microsoft.com/2006/09/sip/rich-presence";
/// Namespace of the state category.
pub const NS_STATE: &str = "http://schemas.microsoft.com/2006/09/sip/state";
/// Namespace of the categories document.
pub const NS_CATEGORIES: &str = "http://schemas.microsoft.com/2006/09/sip/categories";
/// Namespace of the batch subscription.
pub const NS_BATCH: &str = "http://schemas.microsoft.com/2006/01/sip/batch-subscribe";
/// Namespace of the category list.
pub const NS_CATEGORY_LIST: &str = "http://schemas.microsoft.com/2006/09/sip/categorylist";
/// Namespace of the resource list meta-information (RFC 4662).
pub const NS_RLMI: &str = "urn:ietf:params:xml:ns:rlmi";
/// Contact list schema namespace ([MS-SIP] §9.1); the examples use no namespace.
pub const NS_CONTACTS: &str = "http://schemas.microsoft.com/sip/types";

/// Instance ID of the manual user state in the examples (§4.3.1.1, p. 143: 603979776 =
/// 0x24000000). Inference: the specification fixes no value; the example's one is used.
pub const USER_STATE_INSTANCE: u32 = 0x2400_0000;
/// Largest number of resources per batch (SIP-01: servers allow typically 100–250).
pub const MAX_BATCH: usize = 100;

/// Why a document was refused or a request not built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The document is not well-formed XML within the bounds.
    Xml(commscraft_xml::Error),
    /// The document is not what was expected (root, namespace, attribute).
    WrongDocument(&'static str),
    /// A multipart body that cannot be split safely.
    BadMultipart,
    /// A URI that is not safe to put into a request.
    UnsafeUri,
    /// More than [`MAX_BATCH`] resources in one batch.
    TooManyResources,
    /// A value outside its allowed range (e.g. a routing wait above 1200 s).
    OutOfRange,
}

impl From<commscraft_xml::Error> for Error {
    fn from(e: commscraft_xml::Error) -> Self {
        Error::Xml(e)
    }
}

/// Availability classes (PR-30; MS-PRES §2.2.2.7.1, p. 51).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Availability {
    /// 0 … 2999.
    Unknown,
    /// 3000 … 4499.
    Online,
    /// 4500 … 5999.
    Idle,
    /// 6000 … 7499.
    Busy,
    /// 7500 … 8999.
    BusyIdle,
    /// 9000 … 11999.
    DoNotDisturb,
    /// 12000 … 17999.
    Away,
    /// 18000 and above.
    Offline,
}

impl Availability {
    /// The class of an availability number.
    pub fn from_number(n: u32) -> Self {
        match n {
            0..=2999 => Self::Unknown,
            3000..=4499 => Self::Online,
            4500..=5999 => Self::Idle,
            6000..=7499 => Self::Busy,
            7500..=8999 => Self::BusyIdle,
            9000..=11999 => Self::DoNotDisturb,
            12000..=17999 => Self::Away,
            _ => Self::Offline,
        }
    }
}

/// A state the user sets manually. Numbers as in the specification examples (3500 online,
/// 6500 busy, 9500 do not disturb, 15500 away; §2.2.2.7.1, §4.5). *Be right back* is 12500: the
/// value the server itself gives the class 12000–14999 (§3.7.5.5, table, p. 114 of v20180427;
/// inference that a client publishes the same). *Off work* is away (15500, inference) with the
/// activity token `off-work` (documented: `activityTokenTypeEnum`, `stateType` with
/// `availability` and `activity`, §6, pp. 217–218 of v20180427).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserStatus {
    /// Available.
    Online,
    /// Busy.
    Busy,
    /// Do not disturb.
    DoNotDisturb,
    /// Be right back.
    BeRightBack,
    /// Away.
    Away,
    /// Off work.
    OffWork,
    /// Appear offline: a manual state in the offline class (≥ 18000, PR-30); the server's
    /// aggregation takes the greatest availability of the newest manual state ([MS-PRES]
    /// 20250520 §3.8.5.1.2.2, pp. 120–121), so the others see the user offline.
    AppearOffline,
}

impl UserStatus {
    /// The availability number published.
    pub fn availability(self) -> u32 {
        match self {
            Self::Online => 3500,
            Self::Busy => 6500,
            Self::DoNotDisturb => 9500,
            Self::BeRightBack => 12500,
            Self::Away | Self::OffWork => 15500,
            Self::AppearOffline => 18000,
        }
    }

    /// The activity token published with the state, if any.
    pub fn activity(self) -> Option<&'static str> {
        (self == Self::OffWork).then_some("off-work")
    }

    /// Reads a status name (`online`, `busy`, `dnd`, `away`, `brb`, `off-work`, …).
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "online" | "available" => Some(Self::Online),
            "busy" => Some(Self::Busy),
            "dnd" | "do-not-disturb" => Some(Self::DoNotDisturb),
            "away" => Some(Self::Away),
            "brb" | "be-right-back" => Some(Self::BeRightBack),
            "off-work" | "offwork" => Some(Self::OffWork),
            "offline" | "appear-offline" => Some(Self::AppearOffline),
            _ => None,
        }
    }
}

/// Removes control characters (terminal escape sequences, bidirectional overrides) from text that
/// came from the network, and bounds its length.
pub fn printable(s: &str) -> String {
    s.chars()
        .filter(|c| {
            !c.is_control()
                && !('\u{202a}'..='\u{202e}').contains(c)
                && !('\u{2066}'..='\u{2069}').contains(c)
        })
        .take(256)
        .collect()
}

/// A SIP URI that is safe inside our XML and headers: `sip:user@host`, no whitespace, quotes,
/// angle brackets or commas. A bare `user@host` (contact list examples, §4.14) gets `sip:`.
pub fn checked_sip_uri(raw: &str) -> Result<String, Error> {
    let t = raw.trim();
    let uri = if t.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("sip:")) {
        t.to_string()
    } else if t.contains(':') {
        return Err(Error::UnsafeUri);
    } else {
        format!("sip:{t}")
    };
    let rest = uri.get(4..).unwrap_or("");
    let ok = uri.len() <= 512
        && rest.contains('@')
        && !rest.starts_with('@')
        && !rest.ends_with('@')
        && rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "@._-+=;:%~*".contains(c));
    ok.then_some(uri).ok_or(Error::UnsafeUri)
}

/// Body of a SERVICE that publishes the manual user state into containers 2 and 3 (PR-11, PR-31;
/// §2.2.2.2.1, §3.8.5.1.1). `versions` are the current versions in container 2 and 3 (0 for a new
/// instance, PR-05). With `endpoint_id` the publication expires with this endpoint (PR-02).
pub fn publish_state_body(
    aor: &str,
    status: UserStatus,
    versions: [u32; 2],
    endpoint_id: Option<&str>,
) -> Result<String, Error> {
    let aor = checked_sip_uri(aor)?;
    let expire = match endpoint_id {
        Some(id) => {
            if !id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
                return Err(Error::UnsafeUri);
            }
            format!("expireType=\"endpoint\" endpointId=\"{id}\"")
        }
        None => "expireType=\"static\"".to_string(),
    };
    let mut b = format!(
        "<publish xmlns=\"{NS_PUBLISH}\"><publications uri=\"{}\">",
        escape(&aor)
    );
    for (container, version) in [2u32, 3].iter().zip(versions) {
        b.push_str(&format!(
            "<publication categoryName=\"state\" instance=\"{USER_STATE_INSTANCE}\" container=\"{container}\" version=\"{version}\" {expire}>\
             <state xmlns=\"{NS_STATE}\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" manual=\"true\" xsi:type=\"userState\">\
             <availability>{}</availability>{}</state></publication>",
            status.availability(),
            status
                .activity()
                .map(|a| format!("<activity token=\"{a}\"/>"))
                .unwrap_or_default()
        ));
    }
    b.push_str("</publications></publish>");
    Ok(b)
}

/// Body of a SERVICE that removes the manual user state from containers 2 and 3 (`expires="0"`
/// with the current versions, example §4.2.2, pp. 139–140 of v20180427): the aggregated state
/// is then worked out from the machine and calendar states again (§3.8.5.1.2.2).
pub fn clear_state_body(
    aor: &str,
    versions: [u32; 2],
    endpoint_id: Option<&str>,
) -> Result<String, Error> {
    let aor = checked_sip_uri(aor)?;
    let expire = match endpoint_id {
        Some(id) if id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') => {
            format!("expireType=\"endpoint\" endpointId=\"{id}\"")
        }
        Some(_) => return Err(Error::UnsafeUri),
        None => "expireType=\"static\"".to_string(),
    };
    let mut b = format!(
        "<publish xmlns=\"{NS_PUBLISH}\"><publications uri=\"{}\">",
        escape(&aor)
    );
    for (container, version) in [2u32, 3].iter().zip(versions) {
        b.push_str(&format!(
            "<publication categoryName=\"state\" instance=\"{USER_STATE_INSTANCE}\" container=\"{container}\" version=\"{version}\" {expire} expires=\"0\"/>"
        ));
    }
    b.push_str("</publications></publish>");
    Ok(b)
}

/// Longest personal note published (design; the text is also made printable).
pub const MAX_PERSONAL_NOTE: usize = 512;
/// Containers of the personal note, in the order of the publications ([MS-PRES] §4.2.1,
/// pp. 136–137 of v20180427: 300, 400, 200).
pub const NOTE_CONTAINERS: [u32; 3] = [300, 400, 200];

/// Body of a SERVICE that publishes the personal note (`note` category, instance 0, type
/// `personal`, static, containers 200, 300 and 400 – §2.2.2.2.1, example §4.2.1, pp. 136–137 of
/// v20180427) or, with `None` or an empty text, removes it (`expires="0"`, example §4.2.2,
/// pp. 139–140). `versions` follow [`NOTE_CONTAINERS`].
pub fn publish_note_body(
    aor: &str,
    note: Option<&str>,
    versions: [u32; 3],
) -> Result<String, Error> {
    let aor = checked_sip_uri(aor)?;
    let text: String = note
        .map(|n| {
            printable(n)
                .trim()
                .chars()
                .take(MAX_PERSONAL_NOTE)
                .collect()
        })
        .unwrap_or_default();
    let mut b = format!(
        "<publish xmlns=\"{NS_PUBLISH}\"><publications uri=\"{}\">",
        escape(&aor)
    );
    for (container, version) in NOTE_CONTAINERS.iter().zip(versions) {
        if text.is_empty() {
            b.push_str(&format!(
                "<publication categoryName=\"note\" instance=\"0\" container=\"{container}\" version=\"{version}\" expireType=\"static\" expires=\"0\"/>"
            ));
        } else {
            b.push_str(&format!(
                "<publication categoryName=\"note\" instance=\"0\" container=\"{container}\" version=\"{version}\" expireType=\"static\">\
                 <note xmlns=\"http://schemas.microsoft.com/2006/09/sip/note\"><body type=\"personal\" uri=\"\">{}</body></note></publication>",
                escape(&text)
            ));
        }
    }
    b.push_str("</publications></publish>");
    Ok(b)
}

/// Routing preamble namespace ([MS-SIPRE] §6 targetNamespace).
pub const NS_ROUTING: &str = "http://schemas.microsoft.com/02/2006/sip/routing";
/// Containers that get the general routing rules, instance 0 (the official Lync 2013 SDK
/// reference "routing category instance value element"; secondary, official).
pub const ROUTING_CONTAINERS: [u32; 5] = [0, 100, 200, 300, 400];

/// Call forwarding and simultaneous ring ([MS-SIPRE] §2.2.9, §3.9.5.1; RE-50, RE-51).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Forwarding {
    /// Forward to this address (`forwardto`, flag `enablecf`); without it, unanswered or
    /// immediately forwarded calls go to voice mail.
    pub forward_to: Option<String>,
    /// Forward at once without ringing (`forward_immediate`).
    pub immediate: bool,
    /// Ring this device too (`simultaneous_ring`).
    pub simultaneous_ring: Option<String>,
    /// Seconds the registered endpoints ring (`wait total`, 0 … 1200; the server's default is 20).
    pub ring_seconds: Option<u32>,
    /// An emergency call is in progress: all routing rules are suspended, calls go only to the
    /// registered endpoints (`e911active`, [MS-SIPRE] §3.9.5.1.2, p. 60; RE-51, RE-67).
    pub e911_active: bool,
    /// The rules apply only within the working hours of the own calendarData publication
    /// (`work_hours`, [MS-SIPRE] 20250520 §3.9.5.1.2, pp. 59–60; RE-51); not with `e911active`
    /// (its "Working hours only" column says No).
    pub work_hours: bool,
    /// Team members (`team` list) and whether they ring after `user_seconds` (`team_ring`,
    /// routing version 2; RE-71, §3.9.5.1.2–3.9.5.1.4, pp. 59–61; example §4.7.4, p. 86).
    pub team: Vec<String>,
    /// See `team`.
    pub team_ring: bool,
    /// Delegates (`delegates` list) and whether they ring (`delegate_ring`); `skip_primary`: only
    /// the delegates ring unless the caller is a delegate or in `breakthrough`.
    pub delegates: Vec<String>,
    /// See `delegates`.
    pub delegate_ring: bool,
    /// See `delegates`.
    pub skip_primary: bool,
    /// See `delegates`.
    pub breakthrough: Vec<String>,
    /// Version 2 waits: seconds the user rings before the team or delegates (`user`), seconds the
    /// team or delegates ring (`team2`); 0 … 1200 each, the example uses 10.
    pub user_seconds: Option<u32>,
    /// See `user_seconds`.
    pub team_seconds: Option<u32>,
}

/// Most entries per routing list (design).
pub const MAX_ROUTING_TARGETS: usize = 16;

fn target_list(name: &str, uris: &[String]) -> Result<String, Error> {
    if uris.len() > MAX_ROUTING_TARGETS {
        return Err(Error::OutOfRange);
    }
    if uris.is_empty() {
        return Ok(String::new());
    }
    let mut l = format!("<list name=\"{name}\">");
    for u in uris {
        let u = checked_sip_uri(u)?;
        l.push_str(&format!("<target uri=\"{}\"/>", escape(&u)));
    }
    l.push_str("</list>");
    Ok(l)
}

impl Forwarding {
    /// Uses a feature of routing version 2 (team, delegates, breakthrough).
    fn version2(&self) -> bool {
        self.team_ring
            || self.delegate_ring
            || !self.team.is_empty()
            || !self.delegates.is_empty()
            || !self.breakthrough.is_empty()
    }

    /// The `routing` preamble (`rtcdefault`, §3.9.5.1.1): version 1, or version 2 with team and
    /// delegate ringing (RE-71); checked targets. `team_ring` and `delegate_ring` together are
    /// refused ("SHOULD NOT be used in combination", p. 59); `skip_primary` needs `delegate_ring`
    /// (p. 59); a ringing list must not be empty.
    pub fn preamble(&self) -> Result<String, Error> {
        if (self.team_ring && self.delegate_ring)
            || (self.work_hours && self.e911_active)
            || (self.skip_primary && !self.delegate_ring)
            || (self.team_ring && self.team.is_empty())
            || (self.delegate_ring && self.delegates.is_empty())
        {
            return Err(Error::OutOfRange);
        }
        let mut flags = Vec::new();
        let mut lists = String::new();
        if self.work_hours {
            flags.push("work_hours");
        }
        if let Some(t) = &self.forward_to {
            let t = checked_sip_uri(t)?;
            lists.push_str(&format!(
                "<list name=\"forwardto\"><target uri=\"{}\"/></list>",
                escape(&t)
            ));
            flags.push("enablecf");
        }
        if self.immediate {
            flags.push("forward_immediate");
        }
        if let Some(t) = &self.simultaneous_ring {
            let t = checked_sip_uri(t)?;
            lists.push_str(&format!(
                "<list name=\"simultaneous_ring\"><target uri=\"{}\"/></list>",
                escape(&t)
            ));
            flags.push("simultaneous_ring");
        }
        if self.e911_active {
            flags.push("e911active");
        }
        let seconds = self.ring_seconds.unwrap_or(20);
        if seconds > 1200 {
            return Err(Error::OutOfRange);
        }
        if self.version2() {
            lists.push_str(&target_list("team", &self.team)?);
            lists.push_str(&target_list("delegates", &self.delegates)?);
            lists.push_str(&target_list("breakthrough", &self.breakthrough)?);
            if self.team_ring {
                flags.push("team_ring");
            }
            if self.delegate_ring {
                flags.push("delegate_ring");
            }
            if self.skip_primary {
                flags.push("skip_primary");
            }
            // §3.9.5.1.3: `total` without team/delegate ringing, `user` and `team2` with it.
            let waits = if self.team_ring || self.delegate_ring {
                let user = self.user_seconds.unwrap_or(10);
                let team = self.team_seconds.unwrap_or(10);
                if user > 1200 || team > 1200 {
                    return Err(Error::OutOfRange);
                }
                format!("<wait name=\"user\" seconds=\"{user}\"/><wait name=\"team2\" seconds=\"{team}\"/>")
            } else {
                format!("<wait name=\"total\" seconds=\"{seconds}\"/>")
            };
            return Ok(format!(
                "<routing xmlns=\"{NS_ROUTING}\" name=\"rtcdefault\" version=\"2\" minSupportedClientVersion=\"2.0.0.0\"><preamble>{lists}<flags name=\"clientflags\" value=\"{}\"/>{waits}</preamble></routing>",
                flags.join(" ")
            ));
        }
        Ok(format!(
            "<routing xmlns=\"{NS_ROUTING}\" name=\"rtcdefault\" version=\"1\"><preamble>{lists}<flags name=\"clientflags\" value=\"{}\"/><wait name=\"total\" seconds=\"{seconds}\"/></preamble></routing>",
            flags.join(" ")
        ))
    }
}

/// The self subscription ([MS-PRES] §2.2.2.3, pp. 35–38; PR-13).
pub const NS_ROAMING_SELF: &str = "http://schemas.microsoft.com/2006/09/sip/roaming-self";
/// The Content-Type of the self subscription's documents.
pub const ROAMING_SELF_TYPE: &str = "application/vnd-microsoft-roaming-self+xml";
/// The Event of the self subscription.
pub const ROAMING_SELF_EVENT: &str = "vnd-microsoft-roaming-self";
/// Namespace of the self subscription's extensions.
pub const NS_ROAMING_SELF_EX: &str = "http://schemas.microsoft.com/2007/09/sip/roaming-self-ex";
/// Delegate management ([MS-PRES] §2.2.2.10, pp. 81–84; PR-21).
pub const NS_DELEGATES: &str = "http://schemas.microsoft.com/2007/09/sip/delegates";
/// Namespace of the delegate management request.
pub const NS_DELEGATE_MANAGEMENT: &str =
    "http://schemas.microsoft.com/2007/09/sip/delegate-management";
/// The Content-Type of the delegate management request.
pub const SET_DELEGATE_TYPE: &str = "application/msrtc-setDelegate+xml";
/// Most delegates taken from one document (design).
pub const MAX_DELEGATES: usize = 32;

/// The delegate list as the server keeps it (§2.2.2.10.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Delegates {
    /// The list's version.
    pub version: u32,
    /// Checked SIP URIs of the delegates.
    pub uris: Vec<String>,
}

/// The delegate list in a roaming-self document or a bare `delegates` document; `None` if the
/// document has none. The example writes delegate URIs without `sip:` – they are completed
/// (K-PR-3); entries that are no safe SIP URI are skipped.
pub fn parse_delegates(xml: &str) -> Result<Option<Delegates>, Error> {
    let root = commscraft_xml::parse(xml, &Limits::default())?;
    let list = match (root.name.as_str(), root.namespace.as_deref()) {
        ("roamingData", Some(NS_ROAMING_SELF)) => root
            .elements()
            .find(|e| e.name == "delegates" && e.namespace.as_deref() == Some(NS_DELEGATES)),
        ("delegates", Some(NS_DELEGATES)) => Some(&root),
        _ => return Err(Error::WrongDocument("roamingData")),
    };
    let Some(list) = list else {
        return Ok(None);
    };
    let version = list
        .attr("version")
        .and_then(|v| v.trim().parse::<u32>().ok())
        .ok_or(Error::WrongDocument("delegates version"))?;
    let uris = list
        .children_named("delegate")
        .filter_map(|d| d.attr("uri"))
        .map(|u| {
            let u = u.trim();
            if u.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("sip:")) {
                u.to_string()
            } else {
                format!("sip:{u}")
            }
        })
        .filter_map(|u| checked_sip_uri(&u).ok())
        .take(MAX_DELEGATES)
        .collect();
    Ok(Some(Delegates { version, uris }))
}

/// setDelegates SERVICE body (PR-21; §2.2.2.10.2, p. 82): add or remove one delegate at the
/// list's current `version`; the delegate may neither publish nor redelegate for us (design:
/// least privilege).
pub fn set_delegate_body(version: u32, delegate: &str, add: bool) -> Result<String, Error> {
    let d = checked_sip_uri(delegate)?;
    let inner = if add {
        "<publishOperation authorization=\"deny\"/><redelegateOperation authorization=\"deny\"/>"
    } else {
        ""
    };
    Ok(format!(
        "<setDelegates xmlns=\"{NS_DELEGATE_MANAGEMENT}\" version=\"{version}\"><delegate uri=\"{}\" action=\"{}\">{inner}</delegate></setDelegates>",
        escape(&d),
        if add { "add" } else { "remove" }
    ))
}

/// Headers and body of the self SUBSCRIBE (PR-13, §2.2.2.3.1): only the own category instances
/// containers and subscribers are asked for (`roaming type="categories"`, `"containers"`,
/// `"subscribers"`).
pub fn self_subscribe(m: &mut Message) {
    m.push_header("Event", ROAMING_SELF_EVENT);
    m.push_header("Accept", ROAMING_SELF_TYPE);
    m.push_header("Supported", "ms-piggyback-first-notify");
    m.push_header("Content-Type", ROAMING_SELF_TYPE);
    // PR-21: also the delegate list (roamingEx type="delegates", §2.2.2.3.1).
    m.body = format!(
        "<roamingList xmlns=\"{NS_ROAMING_SELF}\"><roaming type=\"categories\"/><roaming type=\"containers\"/><roaming type=\"subscribers\"/><roamingEx xmlns=\"{NS_ROAMING_SELF_EX}\" type=\"delegates\"/></roamingList>"
    )
    .into_bytes();
}

/// What the self subscription says about our own routing category (PR-13, RE-50, RE-71).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelfRouting {
    /// The rules of the `rtcdefault` preamble; `None` if the document carries none.
    pub rules: Option<Forwarding>,
    /// Current versions of the routing instance per [`ROUTING_CONTAINERS`] entry (PR-05).
    pub versions: [Option<u32>; 5],
    /// Current version of the routing instance in the Blocked Contacts container.
    pub block_version: Option<u32>,
}

/// The contactCard instance a client publishes the picture choice in (`displayADPhoto`; observed
/// in the lab from the Windows client – [MS-PRES] §2.2.2.7.5 names the element, not the
/// instance: observed in the lab).
pub const PICTURE_CARD_INSTANCE: u32 = 6;

/// The containers the Windows client keeps the picture card in (observed in its self document:
/// 100, 200, 300, 400 and the user's own 32000; observed in the lab).
pub const PICTURE_CARD_CONTAINERS: [u32; 5] = [100, 200, 300, 400, 32000];

/// Publishes whether others see the user's picture: the picture card with `displayADPhoto`
/// ([MS-PRES] §2.2.2.7.5, pp. 63–66: true – the photo subelement or the directory's picture is
/// shown; false – none) in [`PICTURE_CARD_CONTAINERS`], at the versions known (0 otherwise).
pub fn publish_picture_body(
    aor: &str,
    shown: bool,
    versions: &std::collections::BTreeMap<u32, u32>,
) -> Result<String, Error> {
    let aor = checked_sip_uri(aor)?;
    let mut b = format!(
        "<publish xmlns=\"{NS_PUBLISH}\"><publications uri=\"{}\">",
        escape(&aor)
    );
    for container in PICTURE_CARD_CONTAINERS {
        let version = versions.get(&container).copied().unwrap_or(0);
        b.push_str(&format!(
            "<publication categoryName=\"contactCard\" instance=\"{PICTURE_CARD_INSTANCE}\" container=\"{container}\" version=\"{version}\" expireType=\"static\">\
             <contactCard xmlns=\"http://schemas.microsoft.com/2006/09/sip/contactcard\"><displayADPhoto>{shown}</displayADPhoto></contactCard></publication>"
        ));
    }
    b.push_str("</publications></publish>");
    Ok(b)
}

/// The user's own picture card as the self subscription reports it: its version per container
/// and whether the picture is shown (`displayADPhoto`, absent: shown).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelfPictureCard {
    /// The card's version per container.
    pub versions: std::collections::BTreeMap<u32, u32>,
    /// `displayADPhoto`.
    pub shown: Option<bool>,
}

/// The picture card of the self document ([`PICTURE_CARD_INSTANCE`]); `None` without one.
pub fn parse_self_picture_card(xml: &str) -> Result<Option<SelfPictureCard>, Error> {
    let root = commscraft_xml::parse(xml, &Limits::default())?;
    let cats = match (root.name.as_str(), root.namespace.as_deref()) {
        ("roamingData", Some(NS_ROAMING_SELF)) => root.child("categories"),
        ("categories", Some(NS_CATEGORIES)) => Some(&root),
        _ => return Err(Error::WrongDocument("roamingData")),
    };
    let Some(cats) = cats else {
        return Ok(None);
    };
    let instance = PICTURE_CARD_INSTANCE.to_string();
    let mut card = SelfPictureCard::default();
    let mut found = false;
    for c in cats.children_named("category") {
        if c.attr("name") != Some("contactCard") || c.attr("instance") != Some(instance.as_str()) {
            continue;
        }
        found = true;
        let container = c
            .attr("container")
            .and_then(|v| v.trim().parse::<u32>().ok());
        let version = c.attr("version").and_then(|v| v.trim().parse::<u32>().ok());
        if let (Some(container), Some(version)) = (container, version) {
            if card.versions.len() < 16 {
                card.versions.insert(container, version);
            }
        }
        if let Some(d) = c
            .child("contactCard")
            .and_then(|k| k.child("displayADPhoto"))
        {
            card.shown = Some(!d.text().trim().eq_ignore_ascii_case("false"));
        }
    }
    Ok(found.then_some(card))
}

/// The routing category instances in a roaming-self document (`roamingData/categories`, or a
/// bare `categories` document). Unknown flags, lists and waits are ignored (O-TU-1); a list
/// target that is no safe SIP URI makes the rules unknown rather than half-known.
pub fn parse_self_routing(xml: &str) -> Result<SelfRouting, Error> {
    let root = commscraft_xml::parse(xml, &Limits::default())?;
    let cats = match (root.name.as_str(), root.namespace.as_deref()) {
        ("roamingData", Some(NS_ROAMING_SELF)) => root.child("categories"),
        ("categories", Some(NS_CATEGORIES)) => Some(&root),
        _ => return Err(Error::WrongDocument("roamingData")),
    };
    let mut out = SelfRouting::default();
    let Some(cats) = cats else {
        return Ok(out);
    };
    for c in cats.children_named("category") {
        if c.attr("name") != Some("routing") || c.attr("instance") != Some("0") {
            continue;
        }
        let container = c
            .attr("container")
            .and_then(|v| v.trim().parse::<u32>().ok());
        let version = c.attr("version").and_then(|v| v.trim().parse::<u32>().ok());
        // The instance in the Blocked Contacts container only blocks; it is not the user's rules.
        if container == Some(BLOCKED_CONTAINER) {
            out.block_version = version;
            continue;
        }
        if let (Some(container), Some(version)) = (container, version) {
            if let Some(i) = ROUTING_CONTAINERS.iter().position(|x| *x == container) {
                if let Some(slot) = out.versions.get_mut(i) {
                    *slot = Some(version);
                }
            }
        }
        if out.rules.is_none() {
            out.rules = c.child("routing").and_then(Forwarding::from_routing);
        }
    }
    Ok(out)
}

impl Forwarding {
    /// The rules of a `routing` element (`rtcdefault`, version 1 or 2; §3.9.5.1.1–3.9.5.1.4).
    pub fn from_routing(r: &Element) -> Option<Forwarding> {
        if r.namespace.as_deref() != Some(NS_ROUTING) || r.attr("name") != Some("rtcdefault") {
            return None;
        }
        let p = r.child("preamble")?;
        let mut f = Forwarding::default();
        let flags: Vec<String> = p
            .children_named("flags")
            .filter(|e| e.attr("name") == Some("clientflags"))
            .flat_map(|e| {
                e.attr("value")
                    .unwrap_or("")
                    .split_whitespace()
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .collect();
        let has = |n: &str| flags.iter().any(|f| f == n);
        let list = |name: &str| -> Option<Vec<String>> {
            let mut v = Vec::new();
            for l in p
                .children_named("list")
                .filter(|l| l.attr("name") == Some(name))
            {
                for t in l.children_named("target") {
                    if v.len() >= MAX_ROUTING_TARGETS {
                        return None;
                    }
                    v.push(checked_sip_uri(t.attr("uri")?.trim()).ok()?);
                }
            }
            Some(v)
        };
        let forward = list("forwardto")?;
        let simring = list("simultaneous_ring")?;
        f.team = list("team")?;
        f.delegates = list("delegates")?;
        f.breakthrough = list("breakthrough")?;
        if has("enablecf") {
            f.forward_to = forward.into_iter().next();
        }
        if has("simultaneous_ring") {
            f.simultaneous_ring = simring.into_iter().next();
        }
        f.immediate = has("forward_immediate");
        f.e911_active = has("e911active");
        f.work_hours = has("work_hours");
        f.team_ring = has("team_ring");
        f.delegate_ring = has("delegate_ring");
        f.skip_primary = has("skip_primary");
        for w in p.children_named("wait") {
            let secs = w.attr("seconds").and_then(|s| s.trim().parse::<u32>().ok());
            match w.attr("name") {
                Some("total") => f.ring_seconds = secs,
                Some("user") => f.user_seconds = secs,
                Some("team2") => f.team_seconds = secs,
                _ => {}
            }
        }
        Some(f)
    }
}

/// SERVICE body publishing the routing preamble to [`ROUTING_CONTAINERS`], instance 0, static
/// ([MS-PRES] §2.2.2.7.7: a private category; `versions` per container as for other
/// publications, PR-05).
pub fn publish_routing_body(
    aor: &str,
    rules: &Forwarding,
    versions: [u32; 5],
) -> Result<String, Error> {
    routing_body(aor, rules, versions, "expireType=\"static\"")
}

fn routing_body(
    aor: &str,
    rules: &Forwarding,
    versions: [u32; 5],
    expiry: &str,
) -> Result<String, Error> {
    let aor = checked_sip_uri(aor)?;
    let preamble = rules.preamble()?;
    let mut b = format!(
        "<publish xmlns=\"{NS_PUBLISH}\"><publications uri=\"{}\">",
        escape(&aor)
    );
    for (container, version) in ROUTING_CONTAINERS.iter().zip(versions) {
        b.push_str(&format!(
            "<publication categoryName=\"routing\" instance=\"0\" container=\"{container}\" version=\"{version}\" {expiry}>{preamble}</publication>"
        ));
    }
    b.push_str("</publications></publish>");
    Ok(b)
}

/// Instance IDs of this endpoint's device and machineState publications. The specification fixes
/// no values (the examples show endpoint-specific 32-bit numbers, §4.3.2.1, pp. 151–152); they
/// are derived from the endpoint ID so they stay the same across sign-ins (inference).
pub fn endpoint_instances(endpoint_id: &str) -> (u32, u32) {
    // FNV-1a over the normalised endpoint ID; only stability matters, not secrecy.
    let mut h: u32 = 0x811c_9dc5;
    for b in endpoint_id
        .to_ascii_lowercase()
        .bytes()
        .filter(|b| *b != b'-')
    {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    // Keep the two top bits clear (MS-PRES uses them as flags in some instance IDs).
    let device = h & 0x3fff_ffff;
    (device, device ^ 0x0000_5a5a)
}

/// What a call makes of the own state ([MS-PRES] v20250520 §2.2.2.7.1, p. 51: the client
/// publishes a `phoneState` instance for the voice or video conversations the user is in).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhoneActivity {
    /// In a call: "on-the-phone".
    OnThePhone,
    /// In a meeting's audio: "in-a-conference".
    InAConference,
}

impl PhoneActivity {
    /// The activity token (§7.2 schema, `activityTokenEnum`).
    pub fn token(self) -> &'static str {
        match self {
            Self::OnThePhone => "on-the-phone",
            Self::InAConference => "in-a-conference",
        }
    }
}

/// The instance ID of this endpoint's `phoneState` publication: derived from the endpoint like
/// the device and machineState instances (the specification fixes no value; inference).
pub fn phone_state_instance(endpoint_id: &str) -> u32 {
    endpoint_instances(endpoint_id).0 ^ 0x0000_a5a5
}

/// Body of the SERVICE that publishes (`Some`) or removes (`None`) this endpoint's
/// `phoneState` in containers 2 and 3, where the server aggregates the state
/// ([MS-PRES] v20250520 §3.8.5.1.1, p. 117). Availability 6500 (busy) with the activity, valid
/// between 6500 and 8999 like the calendar's "in-a-meeting": the aggregation takes the highest
/// availability and the activity with the highest `minAvailability` (§3.8.5.1.2.2–3,
/// pp. 120–121); the values themselves are inference. `expireType="endpoint"`: the state ends
/// with this endpoint.
pub fn publish_phone_state_body(
    aor: &str,
    endpoint_id: &str,
    activity: Option<PhoneActivity>,
    versions: [u32; 2],
) -> Result<String, Error> {
    let aor = checked_sip_uri(aor)?;
    if endpoint_id.is_empty()
        || !endpoint_id
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == '-')
    {
        return Err(Error::UnsafeUri);
    }
    let instance = phone_state_instance(endpoint_id);
    let a = escape(&aor);
    let mut b = format!("<publish xmlns=\"{NS_PUBLISH}\"><publications uri=\"{a}\">");
    for (container, version) in [2, 3].into_iter().zip(versions) {
        match activity {
            Some(act) => b.push_str(&format!(
                "<publication categoryName=\"state\" instance=\"{instance}\" container=\"{container}\" version=\"{version}\" expireType=\"endpoint\" endpointId=\"{endpoint_id}\">\
<state xmlns=\"{NS_STATE}\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" manual=\"false\" xsi:type=\"phoneState\">\
<availability>6500</availability><activity token=\"{}\" minAvailability=\"6500\" maxAvailability=\"8999\"/></state></publication>",
                act.token()
            )),
            None => b.push_str(&format!(
                "<publication categoryName=\"state\" instance=\"{instance}\" container=\"{container}\" version=\"{version}\" expireType=\"endpoint\" endpointId=\"{endpoint_id}\" expires=\"0\"/>"
            )),
        }
    }
    b.push_str("</publications></publish>");
    Ok(b)
}

/// How active this endpoint is, as its `machineState` says: active 3500, idle 5000, away 15500
/// (the values of the specification's machineState examples: §2.2.2.7.1, p. 52; §4.3.1.1,
/// p. 145; §4.3.4, p. 163 of v20180427). The client watches keyboard and mouse to choose it
/// (§2.2.2.7.1, machineState).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MachineActivity {
    /// In use.
    #[default]
    Active,
    /// Idle.
    Idle,
    /// Away.
    Away,
}

impl MachineActivity {
    /// The availability number published.
    pub fn availability(self) -> u32 {
        match self {
            Self::Active => 3500,
            Self::Idle => 5000,
            Self::Away => 15500,
        }
    }
}

/// Body of the SERVICE that publishes this endpoint's `device` category (capabilities: text) and
/// its `machineState` into container 2 (PR-31, PR-33; §3.8.5.2.1, p. 126; §2.2.2.7.2, pp. 53–54),
/// both with `expireType="endpoint"`. `availability` is 3500 for an active endpoint (§4.3).
/// The longest location we publish or show (inference: the schema type is an unbounded
/// `xs:token`, [MS-PRES] 20180427 §2.2.2.7.1 schema `endpointLocationEnumEx`; a bound keeps a
/// hostile document small).
pub const MAX_LOCATION: usize = 256;

/// A location as published or shown: printable, whitespace collapsed (`xs:token`), at most
/// [`MAX_LOCATION`] characters; the schema's `none` means no location.
pub fn location_text(s: &str) -> String {
    let t: String = printable(s)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(MAX_LOCATION)
        .collect();
    if t.eq_ignore_ascii_case("none") {
        String::new()
    } else {
        t
    }
}

/// PR-31/PR-33: device and machineState. The machineState carries the user's location
/// (`endpointLocation`, "SHOULD be published by the SIP protocol client as part of its machine
/// state", [MS-PRES] 20180427 §2.2.2.7.1, p. 54).
pub fn publish_endpoint_body(
    aor: &str,
    endpoint_id: &str,
    machine_name: &str,
    availability: u32,
    location: &str,
    versions: [u32; 2],
) -> Result<String, Error> {
    let aor = checked_sip_uri(aor)?;
    if endpoint_id.is_empty()
        || !endpoint_id
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == '-')
    {
        return Err(Error::UnsafeUri);
    }
    let (device_instance, state_instance) = endpoint_instances(endpoint_id);
    let machine = escape(&printable(machine_name));
    let location = match location_text(location) {
        l if l.is_empty() => "<endpointLocation/>".to_string(),
        l => format!("<endpointLocation>{}</endpointLocation>", escape(&l)),
    };
    let a = escape(&aor);
    Ok(format!(
        "<publish xmlns=\"{NS_PUBLISH}\"><publications uri=\"{a}\">\
<publication categoryName=\"device\" instance=\"{device_instance}\" container=\"2\" version=\"{}\" expireType=\"endpoint\" endpointId=\"{endpoint_id}\">\
<device xmlns=\"http://schemas.microsoft.com/2006/09/sip/device\" endpointId=\"{endpoint_id}\">\
<capabilities preferred=\"false\" uri=\"{a}\"><text capture=\"true\" render=\"true\" publish=\"false\"/></capabilities>\
<machineName>{machine}</machineName></device></publication>\
<publication categoryName=\"state\" instance=\"{state_instance}\" container=\"2\" version=\"{}\" expireType=\"endpoint\" endpointId=\"{endpoint_id}\">\
<state xmlns=\"{NS_STATE}\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" manual=\"false\" xsi:type=\"machineState\">\
<availability>{availability}</availability>{location}</state></publication>\
</publications></publish>",
        versions[0], versions[1]
    ))
}

/// Kind of a roaming contacts document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContactDocument {
    /// `contactList`: the complete list.
    Full,
    /// `contactDelta` ([MS-SIP] §3.7.5.2): a change; the client fetches the full list again.
    Delta,
    /// Anything else.
    Other,
}

/// The kind of a roaming contacts document.
pub fn contact_document_kind(xml: &str) -> ContactDocument {
    match commscraft_xml::parse(xml, &Limits::default()) {
        Ok(r) if r.name == "contactList" => ContactDocument::Full,
        Ok(r) if r.name == "contactDelta" => ContactDocument::Delta,
        _ => ContactDocument::Other,
    }
}

/// One failed operation of a 409 `application/msrtc-fault+xml` (PR-05; example §4.2.1, p. 138).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionConflict {
    /// The operation's index.
    pub index: u32,
    /// The version it was sent with.
    pub version: u32,
    /// The current version.
    pub cur_version: u32,
}

/// Parses the fault of a 409. K-PR-1: the example's fault code reads `Protocol client.BadCall.
/// WrongDelta`, the text says `Client.BadCall.WrongDelta`; both are accepted.
pub fn parse_fault(body: &str) -> Result<Vec<VersionConflict>, Error> {
    let root = commscraft_xml::parse(body, &Limits::default())?;
    if root.name != "Fault" {
        return Err(Error::WrongDocument("Fault"));
    }
    let code = root
        .child("Faultcode")
        .map(|c| c.text())
        .unwrap_or_default();
    if !code.trim().ends_with("BadCall.WrongDelta") {
        return Err(Error::WrongDocument("Faultcode"));
    }
    let num = |e: &Element, a: &str| e.attr(a).and_then(|v| v.parse::<u32>().ok());
    let mut out = Vec::new();
    if let Some(details) = root.child("details") {
        for op in details.children_named("operation") {
            if let (Some(index), Some(version), Some(cur_version)) =
                (num(op, "index"), num(op, "version"), num(op, "curVersion"))
            {
                out.push(VersionConflict {
                    index,
                    version,
                    cur_version,
                });
            }
        }
    }
    Ok(out)
}

/// Categories asked for in the batch subscription (§4.5, p. 175).
pub const CATEGORIES: &[&str] = &["contactCard", "note", "services", "state"];

/// Body of a batch category SUBSCRIBE (PR-14; §2.2.2.4.1; example §4.5). With `context`, every
/// resource carries the contact-list context (PR-18); a resource in `delegates` additionally the
/// empty `delegation` element: "the primary way to notify a delegate about the permission setting"
/// (PR-53; [MS-PRES] 20250520 §2.2.2.4.1, p. 42).
pub fn batch_body(
    aor: &str,
    resources: &[String],
    action_id: u32,
    context: bool,
    delegates: &[String],
) -> Result<String, Error> {
    if resources.len() > MAX_BATCH {
        return Err(Error::TooManyResources);
    }
    let aor = checked_sip_uri(aor)?;
    let mut b = format!(
        "<batchSub xmlns=\"{NS_BATCH}\" uri=\"{}\" name=\"\"><action name=\"subscribe\" id=\"{action_id}\"><adhocList>",
        escape(&aor)
    );
    for r in resources {
        let uri = escape(&checked_sip_uri(r)?);
        if context {
            // PR-18: this subscription is for our contact list, so that the user is told once;
            // PR-53: and, for a delegate, that the delegation is set up.
            let delegation = if delegates.iter().any(|d| d.eq_ignore_ascii_case(r)) {
                "<delegation/>"
            } else {
                ""
            };
            b.push_str(&format!(
                "<resource uri=\"{uri}\"><context><subscriptionContext xmlns=\"{NS_SUBSCRIPTION_CONTEXT}\" majorVersion=\"1\" minorVersion=\"0\"><watcher><contactList/></watcher>{delegation}</subscriptionContext></context></resource>"
            ));
        } else {
            b.push_str(&format!("<resource uri=\"{uri}\"/>"));
        }
    }
    b.push_str(&format!(
        "</adhocList><categoryList xmlns=\"{NS_CATEGORY_LIST}\">"
    ));
    for c in CATEGORIES {
        b.push_str(&format!("<category name=\"{c}\"/>"));
    }
    b.push_str("</categoryList></action></batchSub>");
    Ok(b)
}

/// Adds the headers of a batch SUBSCRIBE. `polling` = `Expires: 0`: a one-time snapshot without a
/// dialog (PR-17; §3.4.5.1.2; example §4.7). BENOTIFY is not offered (not supported yet).
pub fn batch_headers(m: &mut Message, polling: bool) {
    m.push_header("Event", "presence");
    m.push_header(
        "Accept",
        "application/msrtc-event-categories+xml, application/rlmi+xml, multipart/related",
    );
    m.push_header("Supported", "ms-piggyback-first-notify");
    if polling {
        m.push_header("Expires", "0");
    }
    m.push_header("Require", "adhoclist, categoryList");
    m.push_header("Supported", "eventlist");
    m.push_header("Content-Type", "application/msrtc-adrl-categorylist+xml");
}

/// Headers of a single category SUBSCRIBE to one contact (Request-URI = To = contact; no
/// `Require`; §3.4.5.1.3.1, example §4.6, pp. 180–181). With `polling`, a one-time query.
pub fn single_headers(m: &mut Message, polling: bool) {
    m.push_header("Event", "presence");
    m.push_header(
        "Accept",
        "application/msrtc-event-categories+xml, application/rlmi+xml, multipart/related",
    );
    m.push_header("Supported", "ms-piggyback-first-notify");
    if polling {
        m.push_header("Expires", "0");
    }
    m.push_header("Content-Type", "application/msrtc-adrl-categorylist+xml");
}

/// Adds the headers of the contact list SUBSCRIBE (SIP-07; §4.14.3.2, p. 200). Without
/// [`ucs_headers`] the server proxies a contact list kept in Exchange (PR-51).
pub fn contacts_headers(m: &mut Message, polling: bool) {
    m.push_header("Event", "vnd-microsoft-roaming-contacts");
    m.push_header("Accept", "application/vnd-microsoft-roaming-contacts+xml");
    m.push_header("Supported", "ms-piggyback-first-notify");
    if polling {
        m.push_header("Expires", "0");
    }
}

/// PR-51: the client can connect to Exchange – `ms-ucs`, and `ms-ucs-ready`, which asks the
/// server to move the list there ([MS-PRES] §3.10.4, p. 134; example §4.14.1, p. 197).
pub fn ucs_headers(m: &mut Message) {
    m.push_header("Supported", "ms-ucs");
    m.push_header("Supported", "ms-ucs-ready");
}

/// One body part of a `multipart/related` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    /// The part's Content-Type.
    pub content_type: String,
    /// Its Content-ID.
    pub content_id: Option<String>,
    /// Its body.
    pub body: String,
}

const MAX_PARTS: usize = 1024;

/// The `boundary` parameter of a Content-Type header value.
pub fn boundary(content_type: &str) -> Option<String> {
    content_type.split(';').find_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case("boundary")
            .then(|| v.trim().trim_matches('"').to_string())
    })
}

/// Splits a `multipart/related` body (RFC 2046 §5.1; SIP-02). The boundary must be 1–70 safe
/// characters. A missing close delimiter is tolerated at the end of the body (the example on
/// p. 179 omits it; the body is framed by Content-Length anyway).
pub fn split_multipart(body: &str, boundary: &str) -> Result<Vec<Part>, Error> {
    if boundary.is_empty()
        || boundary.len() > 70
        || !boundary
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "'()+_,-./:=?".contains(c))
    {
        return Err(Error::BadMultipart);
    }
    let delimiter = format!("--{boundary}");
    let mut sections = body.split(delimiter.as_str());
    sections.next(); // preamble
    let mut parts = Vec::new();
    for section in sections {
        if section.starts_with("--") {
            break; // close delimiter
        }
        if parts.len() >= MAX_PARTS {
            return Err(Error::BadMultipart);
        }
        let section = section
            .strip_prefix("\r\n")
            .or_else(|| section.strip_prefix('\n'))
            .ok_or(Error::BadMultipart)?;
        let (head, content) = match section.find("\r\n\r\n") {
            Some(i) => (
                section.get(..i).unwrap_or(""),
                section.get(i + 4..).unwrap_or(""),
            ),
            None => match section.find("\n\n") {
                Some(i) => (
                    section.get(..i).unwrap_or(""),
                    section.get(i + 2..).unwrap_or(""),
                ),
                None => return Err(Error::BadMultipart),
            },
        };
        let mut content_type = String::new();
        let mut content_id = None;
        for line in head.lines() {
            let Some((k, v)) = line.split_once(':') else {
                return Err(Error::BadMultipart);
            };
            if k.trim().eq_ignore_ascii_case("content-type") {
                content_type = v.trim().to_string();
            } else if k.trim().eq_ignore_ascii_case("content-id") {
                content_id = Some(v.trim().trim_matches(['<', '>']).to_string());
            }
        }
        let content = content
            .strip_suffix("\r\n")
            .or_else(|| content.strip_suffix('\n'))
            .unwrap_or(content);
        parts.push(Part {
            content_type,
            content_id,
            body: content.trim_end().to_string(),
        });
    }
    Ok(parts)
}

/// What a client shows for one contact.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContactPresence {
    /// The contact's URI.
    pub uri: String,
    /// From the aggregateState of the state category (PR-30, PR-32).
    pub availability: Option<u32>,
    /// The activity token.
    pub activity: Option<String>,
    /// The display name.
    pub display_name: Option<String>,
    /// The note.
    pub note: Option<String>,
    /// The note is the out-of-office message (note type `OOF`, PR-37; function 16).
    pub note_is_oof: bool,
    /// Subject and location of the meeting the contact is in (aggregateState `meetingSubject`
    /// and `meetingLocation`, §3.8.5.1.2.5, p. 122).
    pub meeting: Option<String>,
    /// The location the contact set (aggregateState `endpointLocation`, taken from the
    /// aggregateMachineState below availability 12000, [MS-PRES] 20180427 §3.8.5.1.2.6, p. 124).
    pub location: Option<String>,
    /// Where Exchange keeps the contact's photo, from the contactCard `photo` of type
    /// `exchange` (PR-36), when its `uri` carries the EWS data as embedded XML.
    pub exchange_photo: Option<ExchangePhoto>,
    /// Diagnosis: what the contactCard says about photos (type, form of `uri`, host), short.
    pub photo_note: Option<String>,
    /// When the contact became unavailable (Unix seconds): the aggregateState's `lastActive`,
    /// "the time, in UTC, that the user became unavailable for communications" ([MS-PRES]
    /// v20250520 §2.2.2.7.1, p. 52); the Windows client shows "Offline 24 days" from it.
    pub last_active: Option<u64>,
    /// PR-54: the kind of device the contact is reached on (aggregateState `device`: computer,
    /// deskphone, mobile or web, [MS-PRES] 20250520 §2.2.2.7.1, p. 54), which the server takes
    /// from the aggregateMachineState below availability 12000 (§3.8.5.1.2.6, pp. 122–123);
    /// `Some("")` for an aggregateState without one, `None` without an aggregateState.
    pub device: Option<String>,
    /// Whether the contact can take video (the services category's `video` capability with
    /// `render` or `capture` not false, §2.2.2.7.3, pp. 55–57); `None` without a services
    /// category in the document.
    pub video: Option<bool>,
}

/// Unix seconds of an `xs:dateTime` in UTC as the presence documents carry it
/// ("2008-01-11T19:06:03", optionally with fractions and "Z"; examples §4, p. 165).
pub fn utc_seconds(s: &str) -> Option<u64> {
    let s = s.trim().trim_end_matches('Z');
    let (date, time) = s.split_once('T')?;
    let mut d = date.splitn(3, '-').map(|x| x.parse::<i64>().ok());
    let (y, m, day) = (d.next()??, d.next()??, d.next()??);
    let time = time.split('.').next()?;
    let mut t = time.splitn(3, ':').map(|x| x.parse::<i64>().ok());
    let (h, min, sec) = (t.next()??, t.next()??, t.next()??);
    if !(1970..=9999).contains(&y)
        || !(1..=12).contains(&m)
        || !(1..=31).contains(&day)
        || !(0..24).contains(&h)
        || !(0..60).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    // Days from the civil date (Howard Hinnant's algorithm).
    let yy = if m <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400 + h * 3600 + min * 60 + sec).ok()
}

/// The Exchange photo source published in a contactCard: [MS-PRES] 20250520 §2.2.2.7.5,
/// pp. 63–66 (`photo` type `exchange`, `uri`, `hash` = the e-mail server ChangeKey). The `uri`
/// may hold the EWS data as escaped XML instead of a URL (Microsoft Support, KB4484501,
/// 2020-09-01: "the EWS photo string set in the presence document as escaped XML"); the element
/// names `ewsUrl` and `primarySMTP` are confirmed by SIPE feature request #91 (secondary source,
/// commit 93e6033).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangePhoto {
    /// The EWS endpoint (`…/Exchange.asmx`), HTTPS only.
    pub ews_url: String,
    /// The mailbox address.
    pub mailbox: Option<String>,
    /// The photo's hash.
    pub hash: Option<String>,
}

/// Longest EWS URL and mailbox taken from a contactCard (design).
const MAX_EWS_URL: usize = 2048;

/// The embedded EWS data of a contactCard photo `uri` (see [`ExchangePhoto`]). The text may
/// still be entity-escaped once more; the URL is cut after `Exchange.asmx` so the photo path can
/// be added (inference: SIPE's example ends in `/Exchange.asmx/WSSecurity`, the SOAP endpoint).
pub fn embedded_exchange_photo(uri: &str, hash: Option<&str>) -> Option<ExchangePhoto> {
    if uri.len() > 8 * MAX_EWS_URL {
        return None;
    }
    let text = if uri.contains("&lt;") {
        uri.replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&")
    } else {
        uri.to_string()
    };
    let lower = text.to_ascii_lowercase();
    let inner = |tag: &str| -> Option<String> {
        let open = format!("<{tag}>");
        let start = lower.find(&open)? + open.len();
        let end = start + lower.get(start..)?.find(&format!("</{tag}>"))?;
        let v = text.get(start..end)?.trim();
        (!v.is_empty() && v.len() <= MAX_EWS_URL && !v.chars().any(char::is_control))
            .then(|| v.to_string())
    };
    let mut ews = inner("ewsurl")?;
    if !ews.get(..8)?.eq_ignore_ascii_case("https://") || ews.contains(['?', '#', ' ']) {
        return None;
    }
    if let Some(i) = ews.to_ascii_lowercase().find("/exchange.asmx") {
        ews.truncate(i + "/exchange.asmx".len());
    }
    let mailbox = inner("primarysmtp").filter(|m| {
        m.split_once('@')
            .is_some_and(|(l, d)| !l.is_empty() && d.contains('.') && !m.contains(' '))
    });
    Some(ExchangePhoto {
        ews_url: ews,
        mailbox,
        hash: hash.map(printable).filter(|h| !h.is_empty()),
    })
}

/// Diagnosis: the form of a contactCard photo `uri` without its content – embedded EWS data,
/// a URL (scheme and host only), something else, or nothing.
fn photo_uri_form(uri: &str) -> String {
    let u = uri.trim();
    if u.is_empty() {
        return "no uri".into();
    }
    if let Some(e) = embedded_exchange_photo(u, None) {
        return format!("embedded EWS at {}", url_host(&e.ews_url));
    }
    let l = u.to_ascii_lowercase();
    if l.contains("ewsurl") {
        return "embedded EWS data, not usable".into();
    }
    if l.starts_with("https://") || l.starts_with("http://") {
        let scheme = if l.starts_with("https") {
            "https"
        } else {
            "http"
        };
        return format!("{scheme} URL at {}", url_host(u));
    }
    format!("other ({} characters)", u.chars().count())
}

fn url_host(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    printable(rest.split(['/', '?', '#']).next().unwrap_or_default())
}

impl ContactPresence {
    /// The availability class.
    pub fn class(&self) -> Availability {
        self.availability
            .map_or(Availability::Unknown, Availability::from_number)
    }
}

fn xsi_type(e: &Element) -> Option<&str> {
    e.attributes
        .iter()
        .find(|a| a.name.ends_with(":type") && a.name != "xml:type")
        .map(|a| a.value.as_str())
}

/// Parses an `application/msrtc-event-categories+xml` document (PR-01; §2.2.2.1).
pub fn parse_categories(xml: &str) -> Result<ContactPresence, Error> {
    let root = commscraft_xml::parse(xml, &Limits::default())?;
    if root.name != "categories" || root.namespace.as_deref() != Some(NS_CATEGORIES) {
        return Err(Error::WrongDocument("categories"));
    }
    let uri = checked_sip_uri(
        root.attr("uri")
            .ok_or(Error::WrongDocument("categories uri"))?,
    )?;
    let mut p = ContactPresence {
        uri,
        ..ContactPresence::default()
    };
    for cat in root.children_named("category") {
        match cat.attr("name") {
            Some("state") => {
                for st in cat.children_named("state") {
                    // The aggregateState is what the server computed for this watcher (PR-31).
                    if xsi_type(st) == Some("aggregateState") {
                        p.last_active = st.attr("lastActive").and_then(utc_seconds);
                        p.device = Some(
                            st.child("device")
                                .map(|d| d.text().trim().to_ascii_lowercase())
                                .filter(|d| {
                                    matches!(
                                        d.as_str(),
                                        "computer" | "deskphone" | "mobile" | "web"
                                    )
                                })
                                .unwrap_or_default(),
                        );
                        p.availability = st
                            .child("availability")
                            .and_then(|a| a.text().trim().parse().ok());
                        p.activity = st
                            .child("activity")
                            .and_then(|a| {
                                a.attr("token")
                                    .map(str::to_string)
                                    .or_else(|| a.child("custom").map(|c| c.text()))
                            })
                            .map(|s| printable(&s));
                        let part = |n: &str| {
                            st.child(n)
                                .map(|e| printable(e.text().trim()))
                                .filter(|t| !t.is_empty())
                        };
                        p.location = st
                            .child("endpointLocation")
                            .map(|e| location_text(&e.text()))
                            .filter(|l| !l.is_empty());
                        p.meeting = match (part("meetingSubject"), part("meetingLocation")) {
                            (Some(s), Some(l)) => Some(format!("{s} ({l})")),
                            (s, l) => s.or(l),
                        };
                    }
                }
            }
            Some("contactCard") => {
                if let Some(card) = cat.child("contactCard") {
                    let shown = card
                        .child("displayADPhoto")
                        .is_none_or(|d| !d.text().trim().eq_ignore_ascii_case("false"));
                    let found = card
                        .children_named("photo")
                        .filter(|ph| ph.attr("type") == Some("exchange"))
                        .find_map(|ph| {
                            let uri = ph.child("uri")?.text();
                            let hash = ph.child("hash").map(|h| h.text());
                            embedded_exchange_photo(&uri, hash.as_deref())
                        });
                    let mut note: Vec<String> = card
                        .children_named("photo")
                        .take(8)
                        .map(|ph| {
                            let kind = printable(ph.attr("type").unwrap_or("?"));
                            let uri = ph.child("uri").map(|u| u.text()).unwrap_or_default();
                            let form = photo_uri_form(&uri);
                            format!("{kind}: {form}")
                        })
                        .collect();
                    if let Some(d) = card.child("displayADPhoto") {
                        note.push(format!(
                            "displayADPhoto {} (instance {})",
                            printable(d.text().trim()),
                            printable(cat.attr("instance").unwrap_or("?"))
                        ));
                    }
                    p.photo_note = Some(if note.is_empty() {
                        "no photo element".to_string()
                    } else {
                        note.join(", ")
                    });
                    if shown && found.is_some() {
                        p.exchange_photo = found;
                    }
                }
                if let Some(name) = cat
                    .child("contactCard")
                    .and_then(|c| c.child("identity"))
                    .and_then(|i| i.child("name"))
                    .and_then(|n| n.child("displayName"))
                {
                    p.display_name = Some(printable(name.text().trim()));
                }
            }
            Some("services") => {
                // A `video` element whose render and capture are not both false.
                let off = |e: &Element, a: &str| matches!(e.attr(a), Some("false" | "0"));
                let video = cat
                    .child("services")
                    .into_iter()
                    .flat_map(|s| s.children_named("service"))
                    .filter_map(|s| s.child("capabilities"))
                    .flat_map(|c| c.children_named("video"))
                    .any(|v| !(off(v, "render") && off(v, "capture")));
                p.video = Some(video);
            }
            Some("note") => {
                if let Some(body) = cat.child("note").and_then(|n| n.child("body")) {
                    let t = printable(body.text().trim());
                    if !t.is_empty() {
                        p.note_is_oof = body.attr("type") == Some("OOF");
                        p.note = Some(t);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(p)
}

/// State of one resource in the RLMI part (PR-15; RFC 4662).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceState {
    /// The resource's URI.
    pub uri: String,
    /// Its state (`active`, `pending`, `terminated`).
    pub state: String,
    /// The reason, if given.
    pub reason: Option<String>,
    /// For `resubscribe`: the GRUU of the pool that hosts the contact (§3.4.5.1.3.1, p. 102),
    /// checked; absent for contacts of other deployments (then a single SUBSCRIBE, §4.6).
    pub pool_fqdn: Option<String>,
}

/// Parses the `application/rlmi+xml` part.
pub fn parse_rlmi(xml: &str) -> Result<Vec<ResourceState>, Error> {
    let root = commscraft_xml::parse(xml, &Limits::default())?;
    if root.name != "list" || root.namespace.as_deref() != Some(NS_RLMI) {
        return Err(Error::WrongDocument("rlmi list"));
    }
    let mut out = Vec::new();
    for r in root.children_named("resource") {
        let Some(uri) = r.attr("uri") else { continue };
        for i in r.children_named("instance") {
            out.push(ResourceState {
                uri: printable(uri),
                state: printable(i.attr("state").unwrap_or("")),
                reason: i.attr("reason").map(printable),
                pool_fqdn: i.attr("poolFqdn").and_then(|p| checked_sip_uri(p).ok()),
            });
        }
    }
    Ok(out)
}

/// Presence of all contacts in a batch answer (200 OK with piggyback or NOTIFY; SIP-02, SIP-04).
pub fn parse_batch(msg: &Message) -> Result<(Vec<ResourceState>, Vec<ContactPresence>), Error> {
    let ct = msg.single("Content-Type").ok().flatten().unwrap_or("");
    let body = std::str::from_utf8(&msg.body).map_err(|_| Error::BadMultipart)?;
    let main = ct.split(';').next().unwrap_or("").trim();
    if main.eq_ignore_ascii_case("application/msrtc-event-categories+xml") {
        return Ok((Vec::new(), vec![parse_categories(body)?]));
    }
    if !main.eq_ignore_ascii_case("multipart/related") {
        return Err(Error::WrongDocument("batch content type"));
    }
    let b = boundary(ct).ok_or(Error::BadMultipart)?;
    let mut states = Vec::new();
    let mut contacts = Vec::new();
    for part in split_multipart(body, &b)? {
        let t = part
            .content_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        match t.as_str() {
            "application/rlmi+xml" => states.extend(parse_rlmi(&part.body)?),
            "application/msrtc-event-categories+xml" => {
                contacts.push(parse_categories(&part.body)?)
            }
            _ => {}
        }
    }
    Ok((states, contacts))
}

/// A contact list group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// The group's ID.
    pub id: u32,
    /// Its name.
    pub name: String,
    /// `externalURI`: "auxiliary resources for the group", e.g. an LDAP URI with its members
    /// ([MS-SIP] §2.2.4.1, p. 18); kept printable and bounded (256 characters).
    pub external: String,
}

/// What a group's `externalURI` says about it. [MS-SIP] §2.2.4.1 (p. 18) leaves its content
/// open ("auxiliary resources for the group"); the Skype for Business server writes a
/// `groupExtension` element there (interop, observed in the lab): `groupType="dg"` with the list's
/// mail address for a distribution group the user added, `groupType="pinnedGroup"` for the
/// favourites. The value is parsed with the bounded XML reader; a `groupExtension` of another
/// type is another special group, anything else a plain group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupExtension {
    /// A group of the user's own.
    Plain,
    /// A distribution group.
    Distribution {
        /// The list's mail address.
        email: String,
    },
    /// The favourites.
    Pinned,
    /// A `groupExtension` of another type: a special group, not one of its own to show.
    Other,
}

/// The kind of a contact list group from its `externalURI`.
pub fn group_extension(external: &str) -> GroupExtension {
    let t = external.trim();
    if !t.starts_with('<') {
        return GroupExtension::Plain;
    }
    let Ok(e) = commscraft_xml::parse(t, &Limits::default()) else {
        return GroupExtension::Plain;
    };
    if e.name != "groupExtension" {
        return GroupExtension::Plain;
    }
    match e.attr("groupType") {
        Some("dg") => {
            let email = e
                .children_named("email")
                .next()
                .map(|m| m.text().trim().to_string())
                .unwrap_or_default();
            let ok = email.len() <= 256
                && email
                    .split_once('@')
                    .is_some_and(|(l, d)| !l.is_empty() && !d.is_empty())
                && !email.chars().any(|c| c.is_whitespace() || c.is_control());
            if ok {
                GroupExtension::Distribution { email }
            } else {
                GroupExtension::Plain
            }
        }
        Some("pinnedGroup") => GroupExtension::Pinned,
        Some(_) => GroupExtension::Other,
        None => GroupExtension::Plain,
    }
}

/// A contact list entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact {
    /// The contact's URI.
    pub uri: String,
    /// The name.
    pub name: String,
    /// The group IDs.
    pub groups: Vec<u32>,
    /// Whether the presence is subscribed.
    pub subscribed: bool,
    /// The entry carries a `contactExtension` (e.g. a phone number, PR-52) this client does not
    /// keep: changing the entry would lose it.
    pub extension: bool,
}

/// The contact list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContactList {
    /// `deltaNum`.
    pub delta_num: Option<u64>,
    /// `ucsMode`.
    pub ucs_mode: Option<String>,
    /// The groups.
    pub groups: Vec<Group>,
    /// The contacts.
    pub contacts: Vec<Contact>,
    /// Entries that were skipped because their URI is not a safe SIP URI (printable form).
    pub skipped: Vec<String>,
}

/// Parses `application/vnd-microsoft-roaming-contacts+xml` (SIP-07; [MS-SIP] §2.2.4.1; MS-PRES
/// §4.14). Group 1 `~` is the default group. URIs are trimmed (the MS-SIP example has trailing
/// spaces, p. 49) and get `sip:` if they have no scheme.
pub fn parse_contact_list(xml: &str) -> Result<ContactList, Error> {
    let root = commscraft_xml::parse(xml, &Limits::default())?;
    if root.name != "contactList" || !matches!(root.namespace.as_deref(), None | Some(NS_CONTACTS))
    {
        return Err(Error::WrongDocument("contactList"));
    }
    let mut l = ContactList {
        delta_num: root.attr("deltaNum").and_then(|v| v.parse().ok()),
        ucs_mode: root.attr("ucsMode").map(printable),
        ..ContactList::default()
    };
    for g in root.children_named("group") {
        if let Some(id) = g.attr("id").and_then(|v| v.parse().ok()) {
            l.groups.push(Group {
                id,
                name: printable(g.attr("name").unwrap_or("").trim()),
                external: printable(g.attr("externalURI").unwrap_or("").trim())
                    .chars()
                    .take(256)
                    .collect(),
            });
        }
    }
    for c in root.children_named("contact") {
        let raw = c.attr("uri").unwrap_or("");
        match checked_sip_uri(raw) {
            Ok(uri) => l.contacts.push(Contact {
                uri,
                name: printable(c.attr("name").unwrap_or("").trim()),
                groups: c
                    .attr("groups")
                    .unwrap_or("")
                    .split_whitespace()
                    .filter_map(|g| g.parse().ok())
                    .collect(),
                // xs:boolean, default true ([MS-SIP] §9.1).
                subscribed: !matches!(c.attr("subscribed"), Some("false" | "0")),
                extension: c.children_named("contactExtension").next().is_some(),
            }),
            Err(_) => l.skipped.push(printable(raw)),
        }
    }
    Ok(l)
}

const NS_SUBSCRIPTION_CONTEXT: &str =
    "http://schemas.microsoft.com/2008/09/sip/SubscriptionContext";
const NS_SUBSCRIBERS: &str = "http://schemas.microsoft.com/2006/09/sip/presence-subscribers";
/// The Content-Type of the setSubscribers request.
pub const SET_SUBSCRIBER_TYPE: &str = "application/msrtc-presence-setsubscriber+xml";

/// Someone who subscribed to our presence (PR-19; [MS-PRES] §2.2.2.6.1, pp. 48–49).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscriber {
    /// The subscriber's URI.
    pub uri: String,
    /// As the subscriber sent it: not a proof of who it is, unlike the URI.
    pub name: String,
    /// We acknowledged the subscriber.
    pub acknowledged: bool,
    /// The subscriber made us its delegate: its subscription carried the `delegation` element,
    /// which the server copies into the entry's `context` (PR-53; [MS-PRES] 20250520
    /// §2.2.2.4.1, p. 42; §2.2.2.6.1, p. 49; §3.6.5.1, pp. 107–108). Such a subscriber is a person whose
    /// calls the user manages.
    pub delegator: bool,
}

/// The subscriber list in a self document, always complete (§1.3.1.4); `None` if it carries none.
/// Entries without a safe URI are left out.
pub fn parse_subscribers(xml: &str) -> Result<Option<Vec<Subscriber>>, Error> {
    let root = commscraft_xml::parse(xml, &Limits::default())?;
    let list = match (root.name.as_str(), root.namespace.as_deref()) {
        ("roamingData", Some(NS_ROAMING_SELF)) => root.child("subscribers"),
        ("subscribers", Some(NS_SUBSCRIBERS)) => Some(&root),
        _ => None,
    };
    let Some(list) = list else {
        return Ok(None);
    };
    Ok(Some(
        list.children_named("subscriber")
            .filter_map(|s| {
                Some(Subscriber {
                    uri: checked_sip_uri(s.attr("user")?).ok()?,
                    name: printable(s.attr("displayName").unwrap_or("").trim()),
                    acknowledged: matches!(s.attr("acknowledged"), Some("true" | "1")),
                    delegator: s
                        .child("context")
                        .and_then(|c| c.child("subscriptionContext"))
                        .filter(|c| c.namespace.as_deref() == Some(NS_SUBSCRIPTION_CONTEXT))
                        .is_some_and(|c| c.child("delegation").is_some()),
                })
            })
            .collect(),
    ))
}

/// setSubscribers SERVICE body: one subscriber is acknowledged (§2.2.2.6.2, pp. 49–50).
pub fn set_subscriber_body(uri: &str) -> Result<String, Error> {
    Ok(format!(
        "<setSubscribers xmlns=\"{NS_SUBSCRIBERS}\"><subscriber user=\"{}\" acknowledged=\"true\"/></setSubscribers>",
        escape(&member_value(uri)?)
    ))
}

/// Namespace of the container list in the self document ([MS-PRES] §2.2.2.5.1).
pub const NS_CONTAINERS: &str = "http://schemas.microsoft.com/2006/09/sip/containers";
const NS_CONTAINER_MANAGEMENT: &str =
    "http://schemas.microsoft.com/2006/09/sip/container-management";
/// The removing action: `remove` in the schema (§6.11) and the example (§4.9.2); the prose of
/// §2.2.2.5.2 says `delete`. The schema is authoritative.
const MEMBER_REMOVE: &str = "remove";
/// The Content-Type of the setContainerMembers request.
pub const SET_CONTAINER_MEMBERS_TYPE: &str = "application/msrtc-setcontainermembers+xml";
/// The Blocked Contacts container (OB-05, PR-60).
pub const BLOCKED_CONTAINER: u32 = 32000;

/// The privacy relationships: the containers of OB-05.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relationship {
    /// External contacts (container 100).
    External,
    /// Colleagues (200).
    Colleagues,
    /// Workgroup (300).
    Workgroup,
    /// Friends and family (400).
    Family,
    /// Blocked contacts ([`BLOCKED_CONTAINER`]).
    Blocked,
}

impl Relationship {
    /// All relationships.
    pub const ALL: [Relationship; 5] = [
        Relationship::External,
        Relationship::Colleagues,
        Relationship::Workgroup,
        Relationship::Family,
        Relationship::Blocked,
    ];

    /// The container's ID.
    pub fn container(self) -> u32 {
        match self {
            Relationship::External => 100,
            Relationship::Colleagues => 200,
            Relationship::Workgroup => 300,
            Relationship::Family => 400,
            Relationship::Blocked => BLOCKED_CONTAINER,
        }
    }

    /// Its name (`external`, `colleagues`, …).
    pub fn name(self) -> &'static str {
        match self {
            Relationship::External => "external",
            Relationship::Colleagues => "colleagues",
            Relationship::Workgroup => "workgroup",
            Relationship::Family => "family",
            Relationship::Blocked => "blocked",
        }
    }

    /// The relationship of a name.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.name() == s)
    }
}

/// One member of a container ([MS-PRES] §2.2.2.5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// The member type (`user`, `domain`, …).
    pub kind: String,
    /// Its value.
    pub value: Option<String>,
}

/// A container with its membership version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Container {
    /// The container's ID.
    pub id: u32,
    /// Its membership version.
    pub version: u32,
    /// Its members.
    pub members: Vec<Member>,
}

/// The containers in a self document; `None` if it carries none.
pub fn parse_containers(xml: &str) -> Result<Option<Vec<Container>>, Error> {
    let root = commscraft_xml::parse(xml, &Limits::default())?;
    let list = match (root.name.as_str(), root.namespace.as_deref()) {
        ("roamingData", Some(NS_ROAMING_SELF)) => root.child("containers"),
        ("containers", Some(NS_CONTAINERS)) => Some(&root),
        _ => None,
    };
    let Some(list) = list else {
        return Ok(None);
    };
    let num = |e: &Element, a: &str| e.attr(a).and_then(|v| v.trim().parse::<u32>().ok());
    let mut out = Vec::new();
    for c in list.children_named("container") {
        if let (Some(id), Some(version)) = (num(c, "id"), num(c, "version")) {
            out.push(Container {
                id,
                version,
                members: c
                    .children_named("member")
                    .map(|m| Member {
                        kind: printable(m.attr("type").unwrap_or("")),
                        value: m.attr("value").map(printable),
                    })
                    .collect(),
            });
        }
    }
    Ok(Some(out))
}

/// A user's address as a container member: `user@domain`, in lower case (examples [MS-PRES] §4.9).
pub fn member_value(uri: &str) -> Result<String, Error> {
    let uri = checked_sip_uri(uri)?;
    let base = uri.split(';').next().unwrap_or("");
    Ok(base.trim_start_matches("sip:").to_ascii_lowercase())
}

/// One user added to or removed from a container at its current version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberChange {
    /// The container's ID.
    pub container: u32,
    /// Its current version.
    pub version: u32,
    /// Add (`true`) or remove.
    pub add: bool,
    /// The user (the member's value).
    pub user: String,
}

/// setContainerMembers SERVICE body (PR-20; [MS-PRES] §2.2.2.5.2, pp. 46–47): several changes in
/// one request (§3.5.5.1). Container 0 cannot be changed.
pub fn set_container_members_body(changes: &[MemberChange]) -> Result<String, Error> {
    let mut b = format!("<setContainerMembers xmlns=\"{NS_CONTAINER_MANAGEMENT}\">");
    for c in changes {
        if c.container == 0 {
            return Err(Error::OutOfRange);
        }
        b.push_str(&format!(
            "<container id=\"{}\" version=\"{}\"><member action=\"{}\" type=\"user\" value=\"{}\"/></container>",
            c.container,
            c.version,
            if c.add { "add" } else { MEMBER_REMOVE },
            escape(&c.user)
        ));
    }
    b.push_str("</setContainerMembers>");
    Ok(b)
}

/// setContainerMembers SERVICE body adding members by network type (`sameEnterprise`,
/// `federated`, `publicCloud`; [MS-PRES] §2.2.2.5.2, pp. 46–47: a member of such a type has no
/// value), each to a container at its current version – the members a container manifest
/// requires ([MS-SIPREGE] §2.2.2.5.4, p. 44). Container 0 cannot be changed.
pub fn add_network_members_body(changes: &[(u32, u32, &str)]) -> Result<String, Error> {
    let mut b = format!("<setContainerMembers xmlns=\"{NS_CONTAINER_MANAGEMENT}\">");
    for (container, version, kind) in changes {
        if *container == 0 {
            return Err(Error::OutOfRange);
        }
        let kind = ["sameEnterprise", "federated", "publicCloud"]
            .into_iter()
            .find(|k| k.eq_ignore_ascii_case(kind))
            .ok_or(Error::OutOfRange)?;
        b.push_str(&format!(
            "<container id=\"{container}\" version=\"{version}\"><member action=\"add\" type=\"{kind}\"/></container>"
        ));
    }
    b.push_str("</setContainerMembers>");
    Ok(b)
}

/// SERVICE body publishing the blocking routing instance into the Blocked Contacts container
/// (Lync SDK "Blocked Contacts container"; [MS-SIPRE] §3.9.5.1 example, pp. 84–85): calls of its
/// members fail at the server.
pub fn publish_block_routing_body(aor: &str, version: u32) -> Result<String, Error> {
    let aor = checked_sip_uri(aor)?;
    Ok(format!(
        "<publish xmlns=\"{NS_PUBLISH}\"><publications uri=\"{}\"><publication categoryName=\"routing\" instance=\"0\" container=\"{BLOCKED_CONTAINER}\" version=\"{version}\" expireType=\"static\"><routing xmlns=\"{NS_ROUTING}\" name=\"rtcdefault\" version=\"1\"><preamble><flags name=\"clientflags\" value=\"block\"/></preamble></routing></publication></publications></publish>",
        escape(&aor)
    ))
}

/// `Content-Type` of a contact list change ([MS-SIP] §4.6, p. 60).
pub const CONTACT_EDIT_TYPE: &str = "application/SOAP+xml";
const NS_WINRTC: &str = "http://schemas.microsoft.com/winrtc/2002/11/sip";
/// Group and contact names: at most 256 bytes ([MS-SIP] §9.1, p. 81).
const MAX_CONTACT_NAME: usize = 256;
/// Group IDs are 1–63 (§3.7.4.4, p. 44).
const MAX_GROUP: u32 = 63;

/// One change of the contact list (SIP-08; [MS-SIP] §2.2.4.2, pp. 18–19).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContactEdit {
    /// Adds or replaces a contact.
    Set {
        /// The contact's URI.
        uri: String,
        /// The name.
        name: String,
        /// The group IDs.
        groups: Vec<u32>,
        /// Whether the presence is subscribed.
        subscribed: bool,
    },
    /// Deletes a contact.
    Delete {
        /// The contact's URI.
        uri: String,
    },
    /// Adds a group.
    AddGroup {
        /// Its name.
        name: String,
    },
    /// Renames a group.
    RenameGroup {
        /// The group's ID.
        id: u32,
        /// The new name.
        name: String,
    },
    /// The group must be empty (§3.7.4.4).
    DeleteGroup {
        /// The group's ID.
        id: u32,
    },
}

/// A user-given name: not over the limit, free of control characters.
fn checked_contact_name(name: &str) -> Result<String, Error> {
    if name.len() > MAX_CONTACT_NAME || name.chars().any(char::is_control) {
        return Err(Error::OutOfRange);
    }
    Ok(escape(name))
}

/// A group name must also say something.
fn checked_group_name(name: &str) -> Result<String, Error> {
    if name.trim().is_empty() {
        return Err(Error::OutOfRange);
    }
    checked_contact_name(name)
}

fn checked_group(id: u32) -> Result<u32, Error> {
    if (1..=MAX_GROUP).contains(&id) {
        Ok(id)
    } else {
        Err(Error::OutOfRange)
    }
}

/// The SOAP body of a contact list change at the list's current `delta` (SIP-08; examples
/// [MS-SIP] §4.6–§4.9, pp. 60–64; element order §9.2–§9.5).
pub fn contact_edit_body(edit: &ContactEdit, delta: u64) -> Result<String, Error> {
    let (name, inner) = match edit {
        ContactEdit::Set {
            uri,
            name,
            groups,
            subscribed,
        } => {
            let uri = escape(&checked_sip_uri(uri)?);
            let name = checked_contact_name(name)?;
            if groups.len() > MAX_GROUP as usize {
                return Err(Error::OutOfRange);
            }
            let groups = groups
                .iter()
                .map(|g| checked_group(*g).map(|g| g.to_string()))
                .collect::<Result<Vec<_>, _>>()?
                .join(" ");
            (
                "setContact",
                format!(
                    "<m:displayName>{name}</m:displayName><m:groups>{groups}</m:groups>\
                     <m:subscribed>{subscribed}</m:subscribed><m:URI>{uri}</m:URI><m:externalURI/>"
                ),
            )
        }
        ContactEdit::Delete { uri } => (
            "deleteContact",
            format!("<m:URI>{}</m:URI>", escape(&checked_sip_uri(uri)?)),
        ),
        ContactEdit::AddGroup { name } => (
            "addGroup",
            format!(
                "<m:name>{}</m:name><m:externalURI/>",
                checked_group_name(name)?
            ),
        ),
        ContactEdit::RenameGroup { id, name } => (
            "modifyGroup",
            format!(
                "<m:groupID>{}</m:groupID><m:name>{}</m:name><m:externalURI/>",
                checked_group(*id)?,
                checked_group_name(name)?
            ),
        ),
        // §3.7.4.4 calls group 1 the default group the user must not delete, but its own examples
        // add and delete a group with this ID (§4.8, §4.9): which group is protected is left to
        // the server.
        ContactEdit::DeleteGroup { id } => (
            "deleteGroup",
            format!("<m:groupID>{}</m:groupID>", checked_group(*id)?),
        ),
    };
    Ok(format!(
        "<SOAP-ENV:Envelope xmlns:SOAP-ENV=\"http://schemas.xmlsoap.org/soap/envelope/\">\
         <SOAP-ENV:Body><m:{name} xmlns:m=\"{NS_WINRTC}\">{inner}\
         <m:deltaNum>{delta}</m:deltaNum></m:{name}></SOAP-ENV:Body></SOAP-ENV:Envelope>"
    ))
}

pub mod calendar;

#[cfg(test)]
mod tests;
