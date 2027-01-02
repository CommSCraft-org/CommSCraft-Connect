//! SDP for audio calls (MS-SDPEXT): a bounded parser, the audio offer, the answer to a peer's
//! offer, SRTP keys (`a=crypto`) and ICE attributes.
//!
//! Evidence: `docs/protocol/evidence/14-sdpext-media-negotiation.md` (SD-01 … SD-05, SD-10,
//! SD-11, SD-13, SD-14, SD-21, SD-24, SD-25, SD-40 … SD-45). Sources: [MS-SDPEXT] 20250520
//! §3.1.5.1 (crypto, pp. 19–20), §3.1.5.3–3.1.5.5 (formats, PT order, DTMF, pp. 23–25), §3.1.5.8
//! (optional encryption, pp. 25–26), §3.1.5.15 (label, p. 30), §3.1.5.17 (rtcp, p. 31), §3.1.5.19
//! (o= line, p. 33), §3.1.5.21 (ICE-19 candidates, pp. 34–36), examples §4.1.3 (pp. 53–56) and
//! §4.3 (pp. 57–61); RFC 4566, RFC 3264 §6, RFC 4568 §6.1.
//!
//! Security by design: input bounded (16 KiB, 512 lines, 16 media sections, 64 candidates per
//! section); every value that later reaches a socket or a key is parsed into a typed value
//! (IP address, port, 30-byte key ‖ salt, 1-byte MKI) or refused; only AES_CM_128_HMAC_SHA1_80
//! and, at CommSCraft Core servers, AEAD_AES_256_GCM (RFC 7714 §14.1, 44-byte key ‖ salt, SR-96)
//! with inline keys; an answer without usable keys to an encrypted offer is refused; plaintext
//! media only with an explicit policy (`Encryption::Off`: provisioned `DoNotSupport` and the
//! user's explicit yes, issue #212) – never as a silent fallback.

#![warn(missing_docs)]

use std::net::IpAddr;

use commscraft_sipae::base64;

/// The largest SDP body taken.
pub const MAX_SDP: usize = 16 * 1024;
const MAX_LINES: usize = 512;
const MAX_MEDIA: usize = 16;
const MAX_CANDIDATES: usize = 64;
/// The SRTP suite AES_CM_128_HMAC_SHA1_80 (RFC 4568 §6.2.1).
pub const SUITE: &str = "AES_CM_128_HMAC_SHA1_80";
/// RTP payload type for telephone events in all examples (SD-25).
pub const DTMF_PT: u8 = 101;
/// Our dynamic payload type for redundant audio (`RED/8000`, SD-23; the number of the
/// [MS-SDPEXT] examples).
pub const RED_PT: u8 = 97;
/// Our dynamic payload type for Opus (RFC 7587 §7: `opus/48000/2`), offered before the SfB
/// codecs when the local side can code it ([`Local::opus`]).
pub const OPUS_PT: u8 = 111;
/// Telephone events at the Opus clock (RFC 4733 §2.1: the event clock follows the audio
/// codec), offered with Opus only.
pub const DTMF48_PT: u8 = 100;

/// Why a description was refused or no agreement found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Larger than [`MAX_SDP`] or beyond another bound.
    TooLarge,
    /// A line that does not follow the syntax (which one).
    Syntax(&'static str),
    /// No audio stream, or none with a codec we support.
    NoAudio,
    /// The peer requires encryption but sent no usable key, or answered our key with a bad one.
    Crypto(&'static str),
    /// The peer wants plaintext media and our policy does not allow it.
    Unencrypted,
}

// ----- parsing ----------------------------------------------------------------------------------

/// One `m=` section.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Media {
    /// The media type (`audio`, `video`, …).
    pub kind: String,
    /// The port.
    pub port: u16,
    /// The transport protocol (`RTP/AVP`, `RTP/SAVP`, …).
    pub proto: String,
    /// The payload types.
    pub formats: Vec<u8>,
    /// The media level `c=` address.
    pub connection: Option<IpAddr>,
    /// Attributes in order: (name, value) with the value trimmed.
    pub attributes: Vec<(String, String)>,
}

impl Media {
    /// The value of the first attribute of that name.
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// The values of all attributes of that name.
    pub fn attrs<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.attributes
            .iter()
            .filter(move |(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// A session description.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Session {
    /// The `o=` address.
    pub origin_address: Option<IpAddr>,
    /// The session level `c=` address.
    pub connection: Option<IpAddr>,
    /// The session level attributes (name, value).
    pub attributes: Vec<(String, String)>,
    /// The `m=` sections.
    pub media: Vec<Media>,
}

fn connection(v: &str) -> Result<IpAddr, Error> {
    // c=IN IP4 <addr> (RFC 4566 §5.7); no multicast TTL suffixes.
    let mut f = v.split_whitespace();
    match (f.next(), f.next(), f.next()) {
        (Some("IN"), Some("IP4" | "IP6"), Some(a)) => a.parse().map_err(|_| Error::Syntax("c=")),
        _ => Err(Error::Syntax("c=")),
    }
}

/// Parses an SDP body (RFC 4566) with the bounds above. Unknown lines are ignored.
pub fn parse(body: &[u8]) -> Result<Session, Error> {
    if body.len() > MAX_SDP {
        return Err(Error::TooLarge);
    }
    let text = std::str::from_utf8(body).map_err(|_| Error::Syntax("UTF-8"))?;
    let mut s = Session::default();
    let mut version = false;
    for (n, line) in text.lines().enumerate() {
        if n >= MAX_LINES {
            return Err(Error::TooLarge);
        }
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once('=').ok_or(Error::Syntax("line"))?;
        match k {
            "v" => version = v == "0",
            "o" => {
                // SD-02: sess-id and sess-version are ignored.
                let f: Vec<&str> = v.split_whitespace().collect();
                s.origin_address = f.get(5).and_then(|a| a.parse().ok());
            }
            "c" => {
                let c = connection(v)?;
                match s.media.last_mut() {
                    Some(m) => m.connection = Some(c),
                    None => s.connection = Some(c),
                }
            }
            "m" => {
                if s.media.len() >= MAX_MEDIA {
                    return Err(Error::TooLarge);
                }
                let mut f = v.split_whitespace();
                let kind = f.next().ok_or(Error::Syntax("m="))?.to_string();
                let port = f
                    .next()
                    .and_then(|p| p.split('/').next())
                    .and_then(|p| p.parse().ok())
                    .ok_or(Error::Syntax("m= port"))?;
                let proto = f.next().ok_or(Error::Syntax("m= proto"))?.to_string();
                let formats = f.filter_map(|x| x.parse().ok()).take(32).collect();
                s.media.push(Media {
                    kind,
                    port,
                    proto,
                    formats,
                    ..Media::default()
                });
            }
            "a" => {
                let (name, value) = v.split_once(':').unwrap_or((v, ""));
                let a = (name.to_string(), value.trim().to_string());
                match s.media.last_mut() {
                    Some(m) => m.attributes.push(a),
                    None => s.attributes.push(a),
                }
            }
            _ => {}
        }
    }
    if !version {
        return Err(Error::Syntax("v=0"));
    }
    Ok(s)
}

// ----- codecs -----------------------------------------------------------------------------------

/// The audio codecs CommSCraft implements (SD-21, SD-30), and Opus (RFC 6716, RTP payload
/// RFC 7587) between peers that both offer it – an SfB peer does not, and picks its codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    /// G.722.
    G722,
    /// G.711 µ-law.
    Pcmu,
    /// G.711 A-law.
    Pcma,
    /// Opus.
    Opus,
}

impl Codec {
    /// Payload type and rtpmap (RFC 3551 Table 4; G722 clock 8000 although 16 kHz; Opus our
    /// dynamic [`OPUS_PT`]).
    pub fn payload_type(self) -> u8 {
        match self {
            Codec::G722 => 9,
            Codec::Pcmu => 0,
            Codec::Pcma => 8,
            Codec::Opus => OPUS_PT,
        }
    }

    /// The RTP clock: 8000 for G.711 and G.722 (RFC 3551 §4.5.2), 48000 for Opus whatever the
    /// coded bandwidth (RFC 7587 §4.1).
    pub fn clock_rate(self) -> u32 {
        match self {
            Codec::Opus => 48_000,
            _ => 8_000,
        }
    }

    /// The name shown in quality figures.
    pub fn name(self) -> &'static str {
        match self {
            Codec::G722 => "G722",
            Codec::Pcmu => "PCMU",
            Codec::Pcma => "PCMA",
            Codec::Opus => "opus",
        }
    }

    fn rtpmap(self) -> &'static str {
        match self {
            Codec::G722 => "G722/8000",
            Codec::Pcmu => "PCMU/8000",
            Codec::Pcma => "PCMA/8000",
            // RFC 7587 §7: always two channels and 48000 in the rtpmap.
            Codec::Opus => "opus/48000/2",
        }
    }

    fn from_rtpmap(name: &str) -> Option<Self> {
        // Encoding names are case-insensitive (RFC 4566 §6), except "RED" (SD-23, not used here).
        match name.to_ascii_uppercase().as_str() {
            "G722/8000" | "G722/8000/1" => Some(Codec::G722),
            "PCMU/8000" | "PCMU/8000/1" => Some(Codec::Pcmu),
            "PCMA/8000" | "PCMA/8000/1" => Some(Codec::Pcma),
            "OPUS/48000/2" => Some(Codec::Opus),
            _ => None,
        }
    }
}

/// Our preference: wideband first (SD-30 orders the examples the same way).
pub const OUR_CODECS: [Codec; 3] = [Codec::G722, Codec::Pcmu, Codec::Pcma];

/// The codec of each payload type of a media section: rtpmap first, static types otherwise.
fn codec_of(m: &Media, pt: u8) -> Option<Codec> {
    let mapped = m.attrs("rtpmap").find_map(|v| {
        let (p, name) = v.split_once(' ')?;
        (p.trim().parse::<u8>().ok()? == pt).then(|| name.trim().to_string())
    });
    match mapped {
        Some(name) => Codec::from_rtpmap(&name),
        None => OUR_CODECS.into_iter().find(|c| c.payload_type() == pt),
    }
}

/// The telephone-event payload type at the clock of the chosen codec (RFC 4733 §2.1).
fn dtmf_pt(m: &Media, codec: Codec) -> Option<u8> {
    let want = format!("telephone-event/{}", codec.clock_rate());
    m.attrs("rtpmap").find_map(|v| {
        let (p, name) = v.split_once(' ')?;
        let pt: u8 = p.trim().parse().ok()?;
        (name.trim().eq_ignore_ascii_case(&want) && m.formats.contains(&pt)).then_some(pt)
    })
}

/// The redundant audio payload type ([MS-RTPRADEX] 20250520 §3.1, p. 9; SD-23: the encoding
/// name "RED" is case-sensitive, clock 8000).
fn red_pt(m: &Media) -> Option<u8> {
    m.attrs("rtpmap").find_map(|v| {
        let (p, name) = v.split_once(' ')?;
        let pt: u8 = p.trim().parse().ok()?;
        (matches!(name.trim(), "RED/8000" | "RED/8000/1") && m.formats.contains(&pt) && pt >= 96)
            .then_some(pt)
    })
}

// ----- keys (a=crypto, SD-10) -------------------------------------------------------------------

/// The SDES crypto suites we take (RFC 4568 §6.2; RFC 7714 §14.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suite {
    /// `AES_CM_128_HMAC_SHA1_80` (SD-10): 128-bit key, 112-bit salt, optional 1-byte MKI – the
    /// suite of every Skype for Business peer.
    AesCm128HmacSha1_80,
    /// `AEAD_AES_256_GCM` (RFC 7714 §14.1, Table 3): 256-bit key, 96-bit salt, no MKI (our
    /// AES-GCM transform has none). Offered only at a CommSCraft Core that announces it.
    AeadAes256Gcm,
}

impl Suite {
    /// The suite's name in `a=crypto`.
    pub fn name(self) -> &'static str {
        match self {
            Suite::AesCm128HmacSha1_80 => SUITE,
            Suite::AeadAes256Gcm => GCM_SUITE,
        }
    }

    /// Master key and salt lengths (RFC 3711 §8.2; RFC 7714 Table 3).
    pub fn lengths(self) -> (usize, usize) {
        match self {
            Suite::AesCm128HmacSha1_80 => (16, 14),
            Suite::AeadAes256Gcm => (32, 12),
        }
    }

    fn of(name: &str) -> Option<Self> {
        [Suite::AeadAes256Gcm, Suite::AesCm128HmacSha1_80]
            .into_iter()
            .find(|s| s.name() == name)
    }
}

/// `AEAD_AES_256_GCM` (RFC 7714 §14.1).
pub const GCM_SUITE: &str = "AEAD_AES_256_GCM";
/// The longest master key ‖ salt (AEAD_AES_256_GCM: 32 + 12 octets).
const MAX_MATERIAL: usize = 44;

/// An SRTP master key and salt of one suite, with the 1-byte MKI of AES_CM keys.
#[derive(Clone, PartialEq, Eq)]
pub struct Key {
    /// The `a=crypto` tag.
    pub tag: u32,
    /// The suite.
    pub suite: Suite,
    material: [u8; MAX_MATERIAL],
    /// The MKI, if the key has one.
    pub mki: Option<u8>,
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print key material.
        f.debug_struct("Key")
            .field("tag", &self.tag)
            .field("suite", &self.suite)
            .field("mki", &self.mki)
            .finish_non_exhaustive()
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.material.zeroize();
    }
}

impl Key {
    /// A fresh AES_CM key from 30 random bytes (MS-SRTP §5.1: random, send ≠ receive), MKI 1.
    pub fn new(tag: u32, random: [u8; 30]) -> Self {
        let mut material = [0u8; MAX_MATERIAL];
        material[..30].copy_from_slice(&random);
        Key {
            tag,
            suite: Suite::AesCm128HmacSha1_80,
            material,
            mki: Some(1),
        }
    }

    /// A fresh AEAD_AES_256_GCM key from 44 random bytes (32-octet key ‖ 12-octet salt,
    /// RFC 7714 Table 3), no MKI.
    pub fn new_gcm(tag: u32, random: [u8; 44]) -> Self {
        Key {
            tag,
            suite: Suite::AeadAes256Gcm,
            material: random,
            mki: None,
        }
    }

    /// The master key (16 or 32 octets).
    pub fn master_key(&self) -> &[u8] {
        let (k, _) = self.suite.lengths();
        self.material.get(..k).unwrap_or_default()
    }

    /// The master salt (14 or 12 octets).
    pub fn master_salt(&self) -> &[u8] {
        let (k, s) = self.suite.lengths();
        self.material.get(k..k + s).unwrap_or_default()
    }

    /// Both keys carry the same master key (MS-SRTP §5.1: send and receive keys differ).
    pub fn same_key(&self, other: &Key) -> bool {
        self.master_key() == other.master_key()
    }

    /// `a=crypto` value: `<tag> <suite> inline:<b64>|2^31[|<mki>:1]` (SD-10; RFC 7714 §14.1).
    pub fn attribute(&self) -> String {
        let (k, s) = self.suite.lengths();
        let b64 = base64::encode(self.material.get(..k + s).unwrap_or_default());
        let mki = self.mki.map(|m| format!("|{m}:1")).unwrap_or_default();
        format!("{} {} inline:{b64}|2^31{mki}", self.tag, self.suite.name())
    }

    /// Parses an `a=crypto` value; anything but our suites with an inline key of the suite's
    /// length is refused, and an MKI (1 byte) only with AES_CM (SD-10, RFC 4568 §6.1).
    pub fn parse(v: &str) -> Result<Self, Error> {
        let mut f = v.split(' ');
        let tag: u32 = f
            .next()
            .and_then(|t| t.parse().ok())
            .filter(|t| *t < 1_000_000_000)
            .ok_or(Error::Crypto("tag"))?;
        let suite = f.next().and_then(Suite::of).ok_or(Error::Crypto("suite"))?;
        let params = f.next().ok_or(Error::Crypto("key-params"))?;
        if f.next().is_some() {
            return Err(Error::Crypto("session parameters"));
        }
        let info = params
            .strip_prefix("inline:")
            .ok_or(Error::Crypto("key method"))?;
        let mut parts = info.split('|');
        let raw = zeroize::Zeroizing::new(
            base64::decode(parts.next().unwrap_or("")).map_err(|_| Error::Crypto("base64"))?,
        );
        let (k, s) = suite.lengths();
        if raw.len() != k + s {
            return Err(Error::Crypto("key length"));
        }
        let mut mki = None;
        for p in parts.take(2) {
            if let Some((value, len)) = p.split_once(':') {
                if len != "1" || suite != Suite::AesCm128HmacSha1_80 {
                    return Err(Error::Crypto("MKI length"));
                }
                mki = Some(value.parse::<u8>().map_err(|_| Error::Crypto("MKI"))?);
            }
            // A lifetime is ignored when receiving (SD-10).
        }
        let mut material = [0u8; MAX_MATERIAL];
        material
            .get_mut(..k + s)
            .ok_or(Error::Crypto("key length"))?
            .copy_from_slice(&raw);
        Ok(Key {
            tag,
            suite,
            material,
            mki,
        })
    }
}

// ----- ICE attributes (SD-41) -------------------------------------------------------------------

/// The transport of a candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// UDP.
    Udp,
    /// TCP, opening the connection.
    TcpActive,
    /// TCP, accepting the connection.
    TcpPassive,
}

/// A candidate's type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateType {
    /// A local interface address.
    Host,
    /// An address as a STUN or TURN server sees it.
    ServerReflexive,
    /// An address on a TURN server.
    Relay,
}

/// An `a=candidate` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// The foundation.
    pub foundation: String,
    /// The component (1 RTP, 2 RTCP).
    pub component: u8,
    /// The transport.
    pub transport: Transport,
    /// The priority.
    pub priority: u32,
    /// The address.
    pub address: IpAddr,
    /// The port.
    pub port: u16,
    /// The type.
    pub kind: CandidateType,
    /// The related address and port (`raddr`, `rport`).
    pub related: Option<(IpAddr, u16)>,
}

impl Candidate {
    /// `a=candidate` value in the ICE-19 form of MS-SDPEXT §3.1.5.21.
    pub fn attribute(&self) -> String {
        let t = match self.transport {
            Transport::Udp => "UDP",
            Transport::TcpActive => "TCP-ACT",
            Transport::TcpPassive => "TCP-PASS",
        };
        let k = match self.kind {
            CandidateType::Host => "host",
            CandidateType::ServerReflexive => "srflx",
            CandidateType::Relay => "relay",
        };
        let mut s = format!(
            "{} {} {t} {} {} {} typ {k}",
            self.foundation, self.component, self.priority, self.address, self.port
        );
        if let Some((a, p)) = self.related {
            s.push_str(&format!(" raddr {a} rport {p}"));
        }
        s
    }

    /// Reads the value of an `a=candidate` line.
    pub fn parse(v: &str) -> Result<Self, Error> {
        let f: Vec<&str> = v.split_whitespace().collect();
        let get = |i: usize| f.get(i).copied().ok_or(Error::Syntax("candidate"));
        let foundation = get(0)?;
        if foundation.len() > 32
            || !foundation
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/')
        {
            return Err(Error::Syntax("candidate foundation"));
        }
        let transport = match get(2)?.to_ascii_uppercase().as_str() {
            "UDP" => Transport::Udp,
            "TCP-ACT" => Transport::TcpActive,
            "TCP-PASS" => Transport::TcpPassive,
            _ => return Err(Error::Syntax("candidate transport")),
        };
        if get(6)? != "typ" {
            return Err(Error::Syntax("candidate typ"));
        }
        let kind = match get(7)? {
            "host" => CandidateType::Host,
            "srflx" | "prflx" => CandidateType::ServerReflexive,
            "relay" => CandidateType::Relay,
            _ => return Err(Error::Syntax("candidate type")),
        };
        let related = match (f.get(8), f.get(9), f.get(10), f.get(11)) {
            (Some(&"raddr"), Some(a), Some(&"rport"), Some(p)) => Some((
                a.parse().map_err(|_| Error::Syntax("raddr"))?,
                p.parse().map_err(|_| Error::Syntax("rport"))?,
            )),
            _ => None,
        };
        Ok(Candidate {
            foundation: foundation.to_string(),
            component: get(1)?
                .parse()
                .ok()
                .filter(|c| (1..=2).contains(c))
                .ok_or(Error::Syntax("component"))?,
            transport,
            priority: get(3)?.parse().map_err(|_| Error::Syntax("priority"))?,
            address: get(4)?.parse().map_err(|_| Error::Syntax("address"))?,
            port: get(5)?.parse().map_err(|_| Error::Syntax("port"))?,
            kind,
            related,
        })
    }
}

/// ICE credentials and candidates of one side.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ice {
    /// The user name fragment.
    pub ufrag: String,
    /// The password.
    pub pwd: String,
    /// The candidates.
    pub candidates: Vec<Candidate>,
    /// `a=ice-options:ice2` ([RFC 8839] §5.6; the option of RFC 8445 §10): the agent follows
    /// RFC 8445. Ours only at
    /// a CommSCraft Core; ICE after RFC 8445 is used when both descriptions carry it, else
    /// MS-ICE2 as before (a Skype for Business peer never sends the option).
    ///
    /// [RFC 8839]: https://www.rfc-editor.org/rfc/rfc8839
    pub ice2: bool,
    /// The peer is an ice-lite agent (`a=ice-lite` at session level, [RFC 8839] §5.3; RFC 8445
    /// §2.5): it answers checks but sends none, so a full agent facing it takes the controlling
    /// role (RFC 8445 §6.1.1). Only read; we are a full agent and never send it.
    pub lite: bool,
    /// IPv6 candidates go into `a=candidate` ([RFC 8839] §5.1) instead of `a=x-candidate-ipv6`:
    /// only in an answer to an offer that carries `ice2` as ours does – that peer follows RFC
    /// 8445, whose `a=candidate` takes IPv6 (set by the answer functions, never in an offer,
    /// which may reach a Skype for Business peer that wants IPv4 there, SD-42).
    pub ipv6_in_candidate: bool,
}

fn ice_of(s: &Session, m: &Media) -> Option<Ice> {
    let ok = |s: &str, min: usize| {
        (min..=256).contains(&s.len())
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')
    };
    let ufrag = m.attr("ice-ufrag").filter(|u| ok(u, 4))?.to_string();
    let pwd = m.attr("ice-pwd").filter(|p| ok(p, 22))?.to_string();
    // IPv6 candidates may also come as `a=x-candidate-ipv6`, whose address MUST be IPv6 (SD-42).
    let ipv6 = m
        .attrs("x-candidate-ipv6")
        .filter_map(|c| Candidate::parse(c).ok())
        .filter(|c| c.address.is_ipv6());
    let candidates = m
        .attrs("candidate")
        .filter_map(|c| Candidate::parse(c).ok())
        .chain(ipv6)
        .take(MAX_CANDIDATES)
        .collect();
    // RFC 8839 §5.6: `ice-options` at session or media level, a list of tokens.
    let ice2 = m
        .attrs("ice-options")
        .chain(
            s.attributes
                .iter()
                .filter(|(n, _)| n == "ice-options")
                .map(|(_, v)| v.as_str()),
        )
        .take(4)
        .any(|v| v.split_ascii_whitespace().take(16).any(|t| t == "ice2"));
    // RFC 8839 §5.3: `a=ice-lite` is a session-level flag.
    let lite = s.attributes.iter().any(|(n, _)| n == "ice-lite");
    Some(Ice {
        ufrag,
        pwd,
        candidates,
        ice2,
        lite,
        ipv6_in_candidate: false,
    })
}

/// Our description for an answer to `m` of the offer `s`: with ICE after RFC 8445 on both
/// sides (our `ice2` and the offer's), IPv6 candidates go into `a=candidate` ([RFC 8839] §5.1);
/// otherwise `local` is used as it is (`a=x-candidate-ipv6`, SD-42).
///
/// [RFC 8839]: https://www.rfc-editor.org/rfc/rfc8839
pub(crate) fn answer_local<'a>(
    s: &Session,
    m: &Media,
    local: &'a Local,
) -> std::borrow::Cow<'a, Local> {
    match &local.ice {
        Some(ours) if ours.ice2 && ice_of(s, m).is_some_and(|theirs| theirs.ice2) => {
            let mut l = local.clone();
            if let Some(ice) = l.ice.as_mut() {
                ice.ipv6_in_candidate = true;
            }
            std::borrow::Cow::Owned(l)
        }
        _ => std::borrow::Cow::Borrowed(local),
    }
}

// ----- DTLS-SRTP (a=fingerprint, a=setup; SR-85) -----------------------------------------------

/// The SHA-256 fingerprint of a DTLS certificate ([RFC 8122] §5: `a=fingerprint:sha-256 AB:…`).
/// SHA-256 only (RFC 8122 §5: SHA-1 must not be used for new uses; inference: one hash keeps
/// the check simple).
///
/// [RFC 8122]: https://www.rfc-editor.org/rfc/rfc8122
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fingerprint(pub [u8; 32]);

impl Fingerprint {
    /// The value of `a=fingerprint` (`sha-256 AB:CD:…`).
    pub fn attribute(&self) -> String {
        let hex: Vec<String> = self.0.iter().map(|b| format!("{b:02X}")).collect();
        format!("sha-256 {}", hex.join(":"))
    }

    /// `sha-256` (case-insensitive, RFC 8122 §5) and 32 colon-separated hex octets.
    pub fn parse(v: &str) -> Option<Self> {
        let (hash, value) = v.trim().split_once(' ')?;
        if !hash.eq_ignore_ascii_case("sha-256") {
            return None;
        }
        let mut out = [0u8; 32];
        let mut n = 0;
        for part in value.trim().split(':') {
            if part.len() != 2 || n >= 32 {
                return None;
            }
            *out.get_mut(n)? = u8::from_str_radix(part, 16).ok()?;
            n += 1;
        }
        (n == 32).then_some(Self(out))
    }
}

/// Who opens the DTLS association ([RFC 8842] §5.1, RFC 4145 §4).
///
/// [RFC 8842]: https://www.rfc-editor.org/rfc/rfc8842
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setup {
    /// Offer: either (RFC 8842 §5.1: the offerer MUST use `actpass`).
    ActPass,
    /// We send the ClientHello (the answerer's default, RFC 8842 §5.1).
    Active,
    /// We wait for it.
    Passive,
}

impl Setup {
    fn as_str(self) -> &'static str {
        match self {
            Setup::ActPass => "actpass",
            Setup::Active => "active",
            Setup::Passive => "passive",
        }
    }

    fn parse(v: &str) -> Option<Self> {
        match v.trim() {
            "actpass" => Some(Setup::ActPass),
            "active" => Some(Setup::Active),
            "passive" => Some(Setup::Passive),
            _ => None,
        }
    }
}

/// Our or the peer's DTLS parameters of a media description.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dtls {
    /// The certificate fingerprint.
    pub fingerprint: Fingerprint,
    /// The `a=setup` role.
    pub setup: Setup,
}

/// The DTLS parameters of a media description (media level first, then session level, RFC 8122
/// §5); several fingerprints or none usable: none.
fn dtls_of(s: &Session, m: &Media) -> Option<Dtls> {
    let fps: Vec<&str> = m
        .attrs("fingerprint")
        .chain(
            s.attributes
                .iter()
                .filter(|(n, _)| n == "fingerprint")
                .map(|(_, v)| v.as_str()),
        )
        .take(4)
        .collect();
    let fingerprint = fps.iter().find_map(|v| Fingerprint::parse(v))?;
    let setup = m
        .attr("setup")
        .or_else(|| {
            s.attributes
                .iter()
                .find(|(n, _)| n == "setup")
                .map(|(_, v)| v.as_str())
        })
        .and_then(Setup::parse)
        // RFC 8842 §5.1 (by RFC 4145 §4): no setup attribute means active.
        .unwrap_or(Setup::Active);
    Some(Dtls { fingerprint, setup })
}

// ----- offer / answer ---------------------------------------------------------------------------

/// Encryption policy (SD-11, SD-14; provisioned `ucPC2PCAVEncryption`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encryption {
    /// `Require`: offer RTP/SAVP; accept only encrypted answers.
    Required,
    /// `Support`: offer RTP/AVP with a key (optional SRTP, §3.1.5.8). CommSCraft still refuses a
    /// plaintext answer unless `allow_plaintext` – design decision (security by design).
    Optional {
        /// A plaintext answer is taken.
        allow_plaintext: bool,
    },
    /// `DoNotSupport`: no keys, plaintext RTP.
    Off,
}

/// What we put into an audio offer or answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Local {
    /// The address.
    pub address: IpAddr,
    /// The RTP port.
    pub rtp_port: u16,
    /// The RTCP port.
    pub rtcp_port: u16,
    /// Our SRTP key, if we encrypt.
    pub key: Option<Key>,
    /// Our ICE credentials and candidates.
    pub ice: Option<Ice>,
    /// The direction.
    pub direction: Direction,
    /// Final offer of the controlling agent: the chosen remote candidates per component
    /// (ice-19 §9.1.2.2, syntax §15.2: `a=remote-candidates`, SD-41).
    pub remote_candidates: Vec<(u8, std::net::SocketAddr)>,
    /// Offer SRTP and client SSRTP (`a=cryptoscale:<tag+1> client`, SD-12) – towards an MCU,
    /// which may then answer with server SSRTP. Offers only; never in an answer.
    pub ssrtp: bool,
    /// We stream music on hold: with `direction` sendonly the offer carries `a=feature:MoH`
    /// (SD-07, MS-SDPEXT §3.1.5.27.2). Offers only; never in an answer.
    pub music_on_hold: bool,
    /// We can code Opus: offers list it first, answers take it when the offer has it.
    pub opus: bool,
    /// DTLS-SRTP (SR-85): our certificate's fingerprint, offered beside the SDES key to a peer
    /// at a CommSCraft Core; an answer takes it when the offer has it and then carries no
    /// key. The setup role is set by offer (`actpass`) and answer (`active`/`passive`).
    pub dtls: Option<Dtls>,
    /// Towards a CommSCraft Core's selective forwarding unit: `a=x-commscraft-sfu` (our
    /// own capability, answered only by such a server), `a=cryptex` (RFC 9335 §4) and the
    /// client-to-mixer audio level extension (RFC 6464 §4) with this ID (1–14, RFC 8285
    /// §4.2). An answer takes it only when the offer has all three.
    pub sfu: Option<u8>,
    /// AEAD_AES_256_GCM (RFC 7714 §14.1): our second SDES key, offered before `key` and taken
    /// by an answer when the offer has a GCM key too (only at a CommSCraft Core that
    /// announces `media.srtp_gcm`; never towards Skype for Business).
    pub gcm: Option<Key>,
    /// End-to-end encryption with SFrame (draft-ietf-avtcore-rtp-sframe-03 §6): `a=sframe` in
    /// the media section, only over SRTP and only in a CommSCraft Core's end-to-end meeting.
    /// An answer takes it only when the offer has it.
    pub sframe: bool,
}

/// The SFrame attribute (draft-ietf-avtcore-rtp-sframe-03 §6, media level only).
pub const SFRAME_ATTRIBUTE: &str = "sframe";

/// Our capability attribute for a selective forwarding unit (a CommSCraft Core only; an SfB
/// peer never sees it, since it is offered only to such a server's A/V conferencing unit).
pub const SFU_ATTRIBUTE: &str = "x-commscraft-sfu";
/// The audio level extension's URI (RFC 6464 §4).
pub const AUDIO_LEVEL_URI: &str = "urn:ietf:params:rtp-hdrext:ssrc-audio-level";
/// The extension ID we offer for the audio level (any of 1–14; inference).
pub const AUDIO_LEVEL_ID: u8 = 1;

/// Video Frame Marking (RFC 9626 §3, short form §3.2 for non-scalable streams): beside SFrame
/// on video, the frame boundaries and key frames a forwarding unit without the keys needs
/// (SR-104).
pub const FRAME_MARKING_URI: &str = "urn:ietf:params:rtp-hdrext:framemarking";

/// Our extension ID of Video Frame Marking (one-byte form, RFC 8285 §4.2).
pub const FRAME_MARKING_ID: u8 = 2;

/// Video Frame Marking under Cryptex in a secure media section: the extension's ID (one-byte
/// form), or `None`.
pub(crate) fn frame_marking_of(s: &Session, m: &Media) -> Option<u8> {
    if !is_savp(&m.proto) {
        return None;
    }
    let cryptex = m.attr("cryptex").is_some() || s.attributes.iter().any(|(n, _)| n == "cryptex");
    if !cryptex {
        return None;
    }
    m.attrs("extmap").take(16).find_map(|v| {
        let mut f = v.split_ascii_whitespace();
        let id = f.next()?.split('/').next()?.parse::<u8>().ok()?;
        (f.next()? == FRAME_MARKING_URI && (1..=14).contains(&id)).then_some(id)
    })
}

/// The forwarding unit's terms in a media section: our attribute, Cryptex at media or
/// session level, and the audio level extension's ID (one-byte form). Only over SRTP.
fn sfu_of(s: &Session, m: &Media) -> Option<u8> {
    if !is_savp(&m.proto) || m.attr(SFU_ATTRIBUTE).is_none() {
        return None;
    }
    let cryptex = m.attr("cryptex").is_some() || s.attributes.iter().any(|(n, _)| n == "cryptex");
    if !cryptex {
        return None;
    }
    m.attrs("extmap").take(16).find_map(|v| {
        let mut f = v.split_ascii_whitespace();
        let id = f.next()?.split('/').next()?.parse::<u8>().ok()?;
        (f.next()? == AUDIO_LEVEL_URI && (1..=14).contains(&id)).then_some(id)
    })
}

/// The direction of a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Both ways.
    SendRecv,
    /// Only sending.
    SendOnly,
    /// Only receiving.
    RecvOnly,
    /// Neither way.
    Inactive,
}

impl Direction {
    /// Both at once: sending only where both send, receiving only where both receive (a line on
    /// hold and a line that only receives make an inactive one).
    pub fn intersect(self, other: Direction) -> Direction {
        let sends = |d| matches!(d, Direction::SendRecv | Direction::SendOnly);
        let receives = |d| matches!(d, Direction::SendRecv | Direction::RecvOnly);
        match (
            sends(self) && sends(other),
            receives(self) && receives(other),
        ) {
            (true, true) => Direction::SendRecv,
            (true, false) => Direction::SendOnly,
            (false, true) => Direction::RecvOnly,
            (false, false) => Direction::Inactive,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Direction::SendRecv => "sendrecv",
            Direction::SendOnly => "sendonly",
            Direction::RecvOnly => "recvonly",
            Direction::Inactive => "inactive",
        }
    }

    fn of(m: &Media) -> Self {
        m.attributes
            .iter()
            .find_map(|(n, _)| match n.as_str() {
                "sendonly" => Some(Direction::SendOnly),
                "recvonly" => Some(Direction::RecvOnly),
                "inactive" => Some(Direction::Inactive),
                "sendrecv" => Some(Direction::SendRecv),
                _ => None,
            })
            .unwrap_or(Direction::SendRecv)
    }
}

/// The session part of our SDP (v=, o=, s=, c=, t=).
fn header(local: &Local) -> String {
    let (fam, addr) = match local.address {
        IpAddr::V4(a) => ("IP4", a.to_string()),
        IpAddr::V6(a) => ("IP6", a.to_string()),
    };
    format!("v=0\r\no=- 0 0 IN {fam} {addr}\r\ns=session\r\nc=IN {fam} {addr}\r\nt=0 0\r\n")
}

/// ICE parameters, candidates and remote candidates of one media description.
fn transport_attributes(local: &Local, s: &mut String) {
    if let Some(ice) = &local.ice {
        s.push_str(&format!(
            "a=ice-ufrag:{}\r\na=ice-pwd:{}\r\n",
            ice.ufrag, ice.pwd
        ));
        if ice.ice2 {
            s.push_str("a=ice-options:ice2\r\n");
        }
        // An a=candidate address MUST be IPv4 for older peers; IPv6 candidates go into
        // `a=x-candidate-ipv6` when the peer's IPv6 support is unknown (SD-42, [MS-SDPEXT]
        // 20250520 §3.1.5.20.5, §3.1.5.21.1, pp. 34–35). Inference: we always use the extension, since a peer
        // that handles IPv6 candidates implements the section that defines it. Exception: an
        // answer to a peer that follows RFC 8445 (`answer_local`, RFC 8839 §5.1).
        for c in &ice.candidates {
            let name = if c.address.is_ipv6() && !ice.ipv6_in_candidate {
                "x-candidate-ipv6"
            } else {
                "candidate"
            };
            s.push_str(&format!("a={name}:{}\r\n", c.attribute()));
        }
    }
    if !local.remote_candidates.is_empty() {
        let list: Vec<String> = local
            .remote_candidates
            .iter()
            .take(2)
            .map(|(c, a)| format!("{c} {} {}", a.ip(), a.port()))
            .collect();
        s.push_str(&format!("a=remote-candidates:{}\r\n", list.join(" ")));
    }
}

fn write(
    local: &Local,
    proto: &str,
    codecs: &[(Codec, u8)],
    red: Option<u8>,
    dtmf: &[(u8, u32)],
) -> String {
    let mut s = header(local);
    s.push_str(&audio_section(local, proto, codecs, red, dtmf));
    s
}

/// The `m=audio` section.
fn audio_section(
    local: &Local,
    proto: &str,
    codecs: &[(Codec, u8)],
    red: Option<u8>,
    dtmf: &[(u8, u32)],
) -> String {
    let mut fmts: Vec<String> = codecs.iter().map(|(_, pt)| pt.to_string()).collect();
    if let Some(r) = red {
        fmts.push(r.to_string());
    }
    for (d, _) in dtmf {
        fmts.push(d.to_string());
    }
    let mut s = format!("m=audio {} {proto} {}\r\n", local.rtp_port, fmts.join(" "));
    transport_attributes(local, &mut s);
    s.push_str("a=label:main-audio\r\n");
    if let Some(id) = local.sfu {
        s.push_str(&format!(
            "a={SFU_ATTRIBUTE}\r\na=cryptex\r\na=extmap:{id} {AUDIO_LEVEL_URI} vad=on\r\n"
        ));
    }
    if local.sframe && (local.key.is_some() || local.dtls.is_some()) {
        s.push_str(&format!("a={SFRAME_ATTRIBUTE}\r\n"));
    }
    if let Some(d) = &local.dtls {
        s.push_str(&format!(
            "a=fingerprint:{}\r\na=setup:{}\r\n",
            d.fingerprint.attribute(),
            d.setup.as_str()
        ));
    }
    if let Some(k) = &local.gcm {
        s.push_str(&format!("a=crypto:{}\r\n", k.attribute()));
    }
    if let Some(k) = &local.key {
        s.push_str(&format!("a=crypto:{}\r\n", k.attribute()));
        if local.ssrtp {
            // [MS-SDPEXT] §3.1.5.2: same suite and key-params, flavor "client", a tag unique
            // across crypto and cryptoscale (ours + 1). We send SRTP either way.
            if let Some((tag, rest)) = k.attribute().split_once(' ') {
                let tag: u32 = tag.parse().unwrap_or(0);
                s.push_str(&format!(
                    "a=cryptoscale:{} client {rest}\r\n",
                    tag.saturating_add(1)
                ));
            }
        }
    }
    s.push_str(&format!("a=rtcp:{}\r\n", local.rtcp_port));
    s.push_str(&format!("a={}\r\n", local.direction.as_str()));
    for (c, pt) in codecs {
        s.push_str(&format!("a=rtpmap:{pt} {}\r\n", c.rtpmap()));
    }
    if let Some(r) = red {
        // SD-23: no fmtp in the offer.
        s.push_str(&format!("a=rtpmap:{r} RED/8000\r\n"));
    }
    for (d, clock) in dtmf {
        s.push_str(&format!(
            "a=rtpmap:{d} telephone-event/{clock}\r\na=fmtp:{d} 0-16\r\n"
        ));
    }
    s.push_str("a=ptime:20\r\n");
    s
}

/// Our audio offer (OCS call setup with SDP in the INVITE; SD-03, SD-10, SD-11, SD-25).
pub fn offer(local: &Local, policy: Encryption) -> String {
    let proto = match policy {
        Encryption::Required => "RTP/SAVP",
        _ => "RTP/AVP",
    };
    let mut l = local.clone();
    if policy == Encryption::Off {
        l.key = None;
        l.gcm = None;
        l.dtls = None;
    }
    // RFC 8842 §5.1: an offer says actpass.
    if let Some(d) = l.dtls.as_mut() {
        d.setup = Setup::ActPass;
    }
    if l.dtls.is_some() && l.key.is_none() {
        // DTLS goes with SRTP only.
        l.dtls = None;
    }
    // Opus first when we can code it; the SfB codecs follow unchanged, so an SfB peer (which
    // ignores what it does not know, RFC 3264 §6) answers as before.
    let codecs: Vec<(Codec, u8)> = l
        .opus
        .then_some(Codec::Opus)
        .into_iter()
        .chain(OUR_CODECS)
        .map(|c| (c, c.payload_type()))
        .collect();
    let mut dtmf = vec![(DTMF_PT, 8000)];
    if l.opus {
        dtmf.push((DTMF48_PT, 48_000));
    }
    let s = write(&l, proto, &codecs, Some(RED_PT), &dtmf);
    // SD-07: music on hold needs a=sendonly and a=feature:MoH, only on the audio line (this
    // description has only that one).
    if l.music_on_hold && l.direction == Direction::SendOnly {
        s.replacen("a=sendonly\r\n", "a=sendonly\r\na=feature:MoH\r\n", 1)
    } else {
        s
    }
}

/// The negotiated audio stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Negotiated {
    /// The codec.
    pub codec: Codec,
    /// Its payload type.
    pub payload_type: u8,
    /// The telephone event payload type, if both sides listed it.
    pub dtmf_payload_type: Option<u8>,
    /// Redundant audio ([MS-RTPRADEX]): the symmetric dynamic payload type, if both sides
    /// listed it.
    pub red_payload_type: Option<u8>,
    /// Where to send RTP and RTCP (the default candidate; ICE may replace it).
    pub remote_rtp: (IpAddr, u16),
    /// See `remote_rtp`.
    pub remote_rtcp: (IpAddr, u16),
    /// The peer's key (it encrypts with it, we decrypt with it); `None` = plaintext.
    pub remote_key: Option<Key>,
    /// The peer's ICE credentials and candidates.
    pub remote_ice: Option<Ice>,
    /// The direction the peer gave.
    pub direction: Direction,
    /// The peer streams music on hold (`a=sendonly` + `a=feature:MoH`, MS-SDPEXT §3.1.5.27).
    pub music_on_hold: bool,
    /// The peer (an MCU) sends SSRTP with `remote_key` (answer with server SSRTP, SD-12); we
    /// still send SRTP.
    pub ssrtp: bool,
    /// DTLS-SRTP was negotiated (SR-85): the peer's fingerprint and setup; `remote_key` is
    /// `None` and the SRTP keys come from the DTLS handshake – nothing is sent before them.
    pub dtls: Option<Dtls>,
    /// A selective forwarding unit with Cryptex and the audio level extension under this ID
    /// (see [`Local::sfu`]).
    pub sfu: Option<u8>,
    /// The peer's section carries `a=sframe` (over SRTP): media in both directions is SFrame.
    /// An offerer of SFrame whose answer lacks it MUST NOT send and MUST discard what it gets
    /// (draft-ietf-avtcore-rtp-sframe-03 §6).
    pub sframe: bool,
}

/// `a=sframe` in a secure media section (never at session level, §6).
pub(crate) fn sframe_of(m: &Media) -> bool {
    is_savp(&m.proto) && m.attr(SFRAME_ATTRIBUTE).is_some()
}

/// `a=cryptoscale:<tag> server <suite> <key-params>`: the server flavor's key (SD-12).
fn server_scale_keys(m: &Media) -> Vec<Key> {
    m.attrs("cryptoscale")
        .filter_map(|v| {
            let mut f = v.splitn(3, ' ');
            let (tag, flavor, rest) = (f.next()?, f.next()?, f.next()?);
            (flavor == "server").then(|| Key::parse(&format!("{tag} {rest}")).ok())?
        })
        .take(8)
        .collect()
}

/// MS-SDPEXT §3.1.5.27.2: `a=feature:MoH` on the audio line.
fn music_on_hold(m: &Media) -> bool {
    m.attrs("feature").any(|v| v.trim() == "MoH")
}

/// The ICE parameters of the audio stream of an offer (for the bandwidth check of the callee,
/// [MS-ICE2BWM] §3.1.4.2), through the bounded parser.
pub fn offer_ice(offer: &[u8]) -> Option<Ice> {
    let s = parse(offer).ok()?;
    ice_of(&s, audio(&s).ok()?)
}

fn audio(s: &Session) -> Result<&Media, Error> {
    s.media
        .iter()
        .find(|m| m.kind == "audio" && m.port != 0)
        .ok_or(Error::NoAudio)
}

/// A transport address.
pub type Endpoint = (IpAddr, u16);

fn endpoints(s: &Session, m: &Media) -> Result<(Endpoint, Endpoint), Error> {
    let addr = m
        .connection
        .or(s.connection)
        .ok_or(Error::Syntax("no c= line"))?;
    let rtcp_port = match m.attr("rtcp") {
        // SD-05: port only.
        Some(p) => p
            .split_whitespace()
            .next()
            .and_then(|p| p.parse().ok())
            .ok_or(Error::Syntax("a=rtcp"))?,
        None => m.port.checked_add(1).ok_or(Error::Syntax("port"))?,
    };
    Ok(((addr, m.port), (addr, rtcp_port)))
}

/// The AES_CM keys of a media section (the suite every peer has).
fn keys_of(m: &Media) -> Vec<Key> {
    all_keys_of(m)
        .into_iter()
        .filter(|k| k.suite == Suite::AesCm128HmacSha1_80)
        .collect()
}

/// Every key of a media section in our suites (at most 8).
fn all_keys_of(m: &Media) -> Vec<Key> {
    m.attrs("crypto")
        .filter_map(|v| Key::parse(v).ok())
        .take(8)
        .collect()
}

/// The key an answerer takes from an offer: AEAD_AES_256_GCM when it has one of its own
/// (`gcm`), else the first AES_CM key.
pub(crate) fn offered_key(m: &Media, gcm: bool) -> Option<Key> {
    let all = all_keys_of(m);
    let pick = |suite| all.iter().find(|k| k.suite == suite).cloned();
    gcm.then(|| pick(Suite::AeadAes256Gcm))
        .flatten()
        .or_else(|| pick(Suite::AesCm128HmacSha1_80))
}

/// Our key for the answerer's side: `gcm` for a GCM key of the offer, else the fresh AES_CM
/// key; its tag is the offer line's.
pub(crate) fn our_answer_key(offered: &Key, fresh: Key, gcm: Option<&Key>) -> Key {
    let mut mine = match (offered.suite, gcm) {
        (Suite::AeadAes256Gcm, Some(g)) => g.clone(),
        _ => fresh,
    };
    mine.tag = offered.tag;
    mine
}

/// SRTP media: RTP/SAVP, or TCP/RTP/SAVP once ICE selected a TCP pair – [MS-SDPEXT] §3.1.5.9
/// (p. 26) allows a connection-oriented transport only in a later offer/answer; the Windows
/// client answers the final offer of a TCP pair with it (observed in the lab).
fn is_savp(proto: &str) -> bool {
    proto.eq_ignore_ascii_case("RTP/SAVP") || proto.eq_ignore_ascii_case("TCP/RTP/SAVP")
}

/// Evaluates the peer's answer to our offer.
pub fn answer_to_offer(
    answer: &[u8],
    our_key: Option<&Key>,
    policy: Encryption,
) -> Result<Negotiated, Error> {
    answer_to_offer_keys(answer, our_key, None, policy)
}

/// As [`answer_to_offer`], with our offered GCM key beside the AES_CM one (`Local::gcm`): the
/// answer may take either, identified by its tag (RFC 4568 §6.1).
pub fn answer_to_offer_keys(
    answer: &[u8],
    our_key: Option<&Key>,
    our_gcm: Option<&Key>,
    policy: Encryption,
) -> Result<Negotiated, Error> {
    let s = parse(answer)?;
    let m = audio(&s)?;
    let secure = is_savp(&m.proto);
    let mut ssrtp = false;
    // SR-85: an answer with a fingerprint and without a key of ours takes DTLS-SRTP; the media
    // layer refuses it unless we offered DTLS (fail closed).
    let dtls = dtls_of(&s, m).filter(|_| secure);
    let answered_gcm = our_gcm.and_then(|o| {
        all_keys_of(m)
            .into_iter()
            .find(|k| k.tag == o.tag && k.suite == o.suite)
            .map(|k| (o, k))
    });
    let ours_answered = answered_gcm.is_some()
        || our_key.is_some_and(|o| keys_of(m).iter().any(|k| k.tag == o.tag));
    let remote_key = if let (true, Some((ours, k))) = (secure, answered_gcm) {
        if k.same_key(ours) {
            return Err(Error::Crypto("peer reused our key"));
        }
        Some(k)
    } else if dtls.is_some() && !ours_answered {
        if dtls.is_some_and(|d| d.setup == Setup::ActPass) {
            return Err(Error::Crypto("an answer may not say actpass"));
        }
        None
    } else if secure {
        let ours = our_key.ok_or(Error::Crypto("SAVP answer without our offer of a key"))?;
        // The answer echoes the tag of the accepted crypto line (§4.3.1.3); an MCU may instead
        // answer our cryptoscale offer (tag + 1) with server SSRTP (SD-12). SRTP wins if both.
        let k = match keys_of(m).into_iter().find(|k| k.tag == ours.tag) {
            Some(k) => k,
            None => {
                let k = server_scale_keys(m)
                    .into_iter()
                    .find(|k| k.tag == ours.tag.saturating_add(1))
                    .ok_or(Error::Crypto("no key with our tag"))?;
                ssrtp = true;
                k
            }
        };
        if k.same_key(ours) {
            // Send and receive keys must differ (MS-SRTP §5.1).
            return Err(Error::Crypto("peer reused our key"));
        }
        Some(k)
    } else {
        match policy {
            Encryption::Off
            | Encryption::Optional {
                allow_plaintext: true,
            } => None,
            _ => return Err(Error::Unencrypted),
        }
    };
    // The answer lists a subset of our formats (SD-03); the first one we know wins.
    let (codec, pt) = m
        .formats
        .iter()
        .find_map(|&pt| codec_of(m, pt).map(|c| (c, pt)))
        .ok_or(Error::NoAudio)?;
    let (rtp, rtcp) = endpoints(&s, m)?;
    Ok(Negotiated {
        codec,
        payload_type: pt,
        dtmf_payload_type: dtmf_pt(m, codec),
        // Symmetric (§3.1): only the number we offered; RED/8000 carries 8000-clock codecs
        // only (SD-23), so not with Opus.
        red_payload_type: red_pt(m)
            .filter(|&r| r == RED_PT)
            .filter(|_| codec.clock_rate() == 8000),
        remote_rtp: rtp,
        remote_rtcp: rtcp,
        remote_key,
        remote_ice: ice_of(&s, m),
        direction: Direction::of(m),
        music_on_hold: music_on_hold(m),
        ssrtp,
        dtls: dtls.filter(|_| !ours_answered),
        sfu: sfu_of(&s, m),
        sframe: sframe_of(m),
    })
}

/// Our answer to the peer's offer (incoming call). `fresh_key` is our own new key; its tag is
/// replaced by the tag of the accepted offer line. Returns the SDP and the negotiation. Media
/// lines other than the audio one (video, application sharing, …) are rejected with port 0 in
/// the offer's order ([RFC3264] §6); `video::answer_with_video` takes video too.
pub fn answer(
    offer: &[u8],
    local: &Local,
    fresh_key: Key,
    policy: Encryption,
) -> Result<(String, Negotiated), Error> {
    video::answer_with_video(offer, local, fresh_key, None, policy).map(|(s, n, _)| (s, n))
}

/// The audio part of an answer (with session header).
fn answer_audio(
    offer: &[u8],
    local: &Local,
    fresh_key: Key,
    policy: Encryption,
) -> Result<(String, Negotiated), Error> {
    let s = parse(offer)?;
    let m = audio(&s)?;
    let local = answer_local(&s, m, local);
    let local = local.as_ref();
    let required = is_savp(&m.proto);
    // A re-INVITE over a TCP pair carries TCP/RTP/SAVP (§3.1.5.9); the answer keeps it.
    let tcp = m.proto.to_ascii_uppercase().starts_with("TCP/");
    let offered = offered_key(m, local.gcm.is_some());
    // SR-85: an offer with a fingerprint and our own DTLS: answer with DTLS and no key; the
    // offerer's actpass makes us active (RFC 8842 §5.1).
    let their_dtls = dtls_of(&s, m).filter(|_| policy != Encryption::Off);
    if let (Some(theirs), Some(mine)) = (their_dtls, local.dtls) {
        let setup = match theirs.setup {
            Setup::ActPass | Setup::Passive => Setup::Active,
            Setup::Active => Setup::Passive,
        };
        return answer_audio_dtls(&s, m, local, Dtls { setup, ..mine }, theirs, tcp);
    }
    let (proto, ours, remote_key) = match (offered, policy) {
        (Some(k), Encryption::Required | Encryption::Optional { .. }) => {
            let mine = our_answer_key(&k, fresh_key, local.gcm.as_ref());
            if mine.same_key(&k) {
                return Err(Error::Crypto("key collision"));
            }
            (
                if tcp { "TCP/RTP/SAVP" } else { "RTP/SAVP" },
                Some(mine),
                Some(k),
            )
        }
        (Some(_), Encryption::Off) if !required => ("RTP/AVP", None, None),
        (None, _) if required => return Err(Error::Crypto("SAVP offer without usable key")),
        (
            None,
            Encryption::Off
            | Encryption::Optional {
                allow_plaintext: true,
            },
        ) => ("RTP/AVP", None, None),
        _ => return Err(Error::Unencrypted),
    };
    // Keep the offer's order and payload numbers (SD-03); Opus only if we can code it.
    let codecs: Vec<(Codec, u8)> = m
        .formats
        .iter()
        .filter_map(|&pt| codec_of(m, pt).map(|c| (c, pt)))
        .filter(|(c, _)| *c != Codec::Opus || local.opus)
        .collect();
    let (codec, pt) = *codecs.first().ok_or(Error::NoAudio)?;
    let dtmf = dtmf_pt(m, codec);
    // Answered with the offer's number: the binding is symmetric ([MS-RTPRADEX] §3.1); only
    // for 8000-clock codecs (SD-23).
    let red = red_pt(m).filter(|_| codec.clock_rate() == 8000);
    let (rtp, rtcp) = endpoints(&s, m)?;
    let mut l = local.clone();
    l.key = ours;
    // One key in an answer: the accepted suite's (RFC 4568 §7.1.2).
    l.gcm = None;
    l.dtls = None;
    // An answer names one encryption (§3.1.5.2.1): no cryptoscale offer of our own here.
    l.ssrtp = false;
    // Answer with the direction that matches the offer (RFC 3264 §6.1).
    let remote_direction = Direction::of(m);
    l.direction = match remote_direction {
        Direction::SendOnly => Direction::RecvOnly,
        Direction::RecvOnly => Direction::SendOnly,
        Direction::Inactive => Direction::Inactive,
        Direction::SendRecv => local.direction,
    };
    // The forwarding unit's terms only when offered and we encrypt (with the offer's ID).
    l.sfu = local.sfu.and(sfu_of(&s, m)).filter(|_| l.key.is_some());
    l.sframe = local.sframe && sframe_of(m) && l.key.is_some();
    let dtmf_list: Vec<(u8, u32)> = dtmf.map(|d| (d, codec.clock_rate())).into_iter().collect();
    let sdp = write(&l, proto, &codecs, red, &dtmf_list);
    Ok((
        sdp,
        Negotiated {
            codec,
            payload_type: pt,
            dtmf_payload_type: dtmf,
            red_payload_type: red,
            remote_rtp: rtp,
            remote_rtcp: rtcp,
            remote_key,
            remote_ice: ice_of(&s, m),
            direction: remote_direction,
            music_on_hold: music_on_hold(m),
            ssrtp: false,
            dtls: None,
            sfu: l.sfu,
            sframe: l.sframe,
        },
    ))
}

/// The audio answer with DTLS-SRTP (SR-85): our fingerprint and setup, no key, SRTP profile.
fn answer_audio_dtls(
    s: &Session,
    m: &Media,
    local: &Local,
    mine: Dtls,
    theirs: Dtls,
    tcp: bool,
) -> Result<(String, Negotiated), Error> {
    let codecs: Vec<(Codec, u8)> = m
        .formats
        .iter()
        .filter_map(|&pt| codec_of(m, pt).map(|c| (c, pt)))
        .filter(|(c, _)| *c != Codec::Opus || local.opus)
        .collect();
    let (codec, pt) = *codecs.first().ok_or(Error::NoAudio)?;
    let dtmf = dtmf_pt(m, codec);
    let red = red_pt(m).filter(|_| codec.clock_rate() == 8000);
    let (rtp, rtcp) = endpoints(s, m)?;
    let mut l = local.clone();
    l.key = None;
    l.gcm = None;
    l.ssrtp = false;
    l.dtls = Some(mine);
    let remote_direction = Direction::of(m);
    l.direction = match remote_direction {
        Direction::SendOnly => Direction::RecvOnly,
        Direction::RecvOnly => Direction::SendOnly,
        Direction::Inactive => Direction::Inactive,
        Direction::SendRecv => local.direction,
    };
    l.sfu = local.sfu.and(sfu_of(s, m));
    l.sframe = local.sframe && sframe_of(m);
    let dtmf_list: Vec<(u8, u32)> = dtmf.map(|d| (d, codec.clock_rate())).into_iter().collect();
    let proto = if tcp { "TCP/RTP/SAVP" } else { "RTP/SAVP" };
    let sdp = write(&l, proto, &codecs, red, &dtmf_list);
    Ok((
        sdp,
        Negotiated {
            codec,
            payload_type: pt,
            dtmf_payload_type: dtmf,
            red_payload_type: red,
            remote_rtp: rtp,
            remote_rtcp: rtcp,
            remote_key: None,
            remote_ice: ice_of(s, m),
            direction: remote_direction,
            music_on_hold: music_on_hold(m),
            ssrtp: false,
            dtls: Some(theirs),
            sfu: l.sfu,
            sframe: l.sframe,
        },
    ))
}

pub mod file;
pub mod screen;
pub mod video;

#[cfg(test)]
mod tests;
