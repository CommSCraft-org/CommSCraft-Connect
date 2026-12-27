//! TURN client after RFC 8656 (sans-I/O) for the relay of a CommSCraft Core, with the same
//! calls and [`Event`]s as the MS-TURN [`Client`](crate::Client), so a media stream can use either.
//! UDP or a TLS stream to the server ([`Client::set_stream`], §3.1: TLS-over-TCP for networks that
//! block UDP, with [`frame_len`] to cut the stream); relayed UDP either way.
//!
//! Evidence: [RFC 8656] §7 (Allocate: REQUESTED-TRANSPORT, XOR-RELAYED-ADDRESS, XOR-MAPPED-ADDRESS,
//! LIFETIME), §7.3 / §8 (Refresh, LIFETIME 0 deletes), §9 (permissions per IP address, 300 s),
//! §10 (CreatePermission), §11 (Send and Data indications), §12 (channels 0x4000–0x4FFF,
//! ChannelBind, ChannelData; bindings 600 s; §12.5: over a stream ChannelData is padded to a
//! multiple of four), §18 (attributes); [RFC 8489] §6.2.1
//! (retransmissions: RTO 500 ms doubled, Rc 7; §6.2.2: none over a stream, a transaction ends
//! after Ti = 39.5 s), §6.3 (the message length is a multiple of four), §9.2 (long-term credentials, nonce cookie,
//! PASSWORD-ALGORITHMS, 438 Stale Nonce), §14.6 (MESSAGE-INTEGRITY-SHA256).
//!
//! Security by design:
//! - SHA-256 only: the server's 401 must offer PASSWORD-ALGORITHMS with SHA-256 and its nonce must
//!   carry the "obMatJos2" cookie with the Password algorithms feature (RFC 8489 §9.2.1, bid-down
//!   prevention); MD5 keys and SHA-1 MESSAGE-INTEGRITY are never used;
//! - every response must verify with MESSAGE-INTEGRITY-SHA256 (only the first 401 and 438 come
//!   unauthenticated, at most three challenges);
//! - data is taken only from peers we installed a permission for, and only from the server's
//!   address (the caller passes only what came from it);
//! - at most 40 permissions, 8 outstanding requests, bounded retransmissions; the password is
//!   zeroized on drop;
//! - [`frame_len`] takes only the two message forms of the stream (STUN and ChannelData) and
//!   rejects anything else, so a broken or hostile stream ends the connection.
//!
//! [RFC 8656]: https://www.rfc-editor.org/rfc/rfc8656
//! [RFC 8489]: https://www.rfc-editor.org/rfc/rfc8489

use std::collections::HashMap;
use std::net::SocketAddr;

use commscraft_stun::{self as stun, Integrity, Message};
use zeroize::Zeroizing;

use crate::{Credentials, Event, Random, Wire};

/// Allocate request.
pub const ALLOCATE: u16 = 0x0003;
/// Allocate success response.
pub const ALLOCATE_RESPONSE: u16 = 0x0103;
/// Allocate error response.
pub const ALLOCATE_ERROR: u16 = 0x0113;
/// Refresh request.
pub const REFRESH: u16 = 0x0004;
/// Refresh success response.
pub const REFRESH_RESPONSE: u16 = 0x0104;
/// Refresh error response.
pub const REFRESH_ERROR: u16 = 0x0114;
/// Send indication.
pub const SEND_INDICATION: u16 = 0x0016;
/// Data indication.
pub const DATA_INDICATION: u16 = 0x0017;
/// CreatePermission request.
pub const CREATE_PERMISSION: u16 = 0x0008;
/// CreatePermission success response.
pub const CREATE_PERMISSION_RESPONSE: u16 = 0x0108;
/// CreatePermission error response.
pub const CREATE_PERMISSION_ERROR: u16 = 0x0118;
/// ChannelBind request.
pub const CHANNEL_BIND: u16 = 0x0009;
/// ChannelBind success response.
pub const CHANNEL_BIND_RESPONSE: u16 = 0x0109;
/// ChannelBind error response.
pub const CHANNEL_BIND_ERROR: u16 = 0x0119;
/// UDP in REQUESTED-TRANSPORT (RFC 8656 §18.7: protocol number in the first octet).
pub const TRANSPORT_UDP: u8 = 17;
/// The first channel number (RFC 8656 §12).
pub const FIRST_CHANNEL: u16 = 0x4000;
/// The nonce cookie of RFC 8489 §9.2.
pub const NONCE_COOKIE: &[u8] = b"obMatJos2";
/// "Password algorithms" in the 24-bit feature set (RFC 8489 §18.1, bit 0; position per errata
/// 8434: bit 0 is the least significant bit – inference, our server encodes it the same way).
pub const FEATURE_PASSWORD_ALGORITHMS: u32 = 0x00_0001;

const RTO_MS: u64 = 500;
/// Transmissions of one request at most (RFC 8489 §6.2.1: Rc = 7).
const MAX_TRANSMISSIONS: u32 = 7;
/// Over a stream a transaction is given up after Ti = 39.5 s (RFC 8489 §6.2.2).
const STREAM_TIMEOUT_MS: u64 = 39_500;
const MAX_CHALLENGES: u32 = 3;
const MAX_PERMISSIONS: usize = 40;
const MAX_PENDING: usize = 8;
/// Permissions live 300 s (§9); refreshed after 240 s.
const PERMISSION_REFRESH_MS: u64 = 240_000;
/// Channel bindings live 600 s (§12); refreshed after 480 s.
const CHANNEL_REFRESH_MS: u64 = 480_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Allocate,
    Refresh,
    Close,
    Permission(SocketAddr),
    Channel(SocketAddr),
}

#[derive(Debug)]
struct Pending {
    kind: Kind,
    message: Message,
    wire: Vec<u8>,
    next: u64,
    rto: u64,
    sent: u32,
}

/// One allocation on one TURN server (RFC 8656).
pub struct Client {
    creds: Credentials,
    random: Random,
    realm: Option<Vec<u8>>,
    nonce: Option<Vec<u8>>,
    /// The server's PASSWORD-ALGORITHMS value, echoed in every authenticated request.
    algorithms: Option<Vec<u8>>,
    key: Option<Zeroizing<[u8; 32]>>,
    challenges: u32,
    pending: HashMap<[u8; 16], Pending>,
    relayed: Option<SocketAddr>,
    family: Option<u8>,
    refresh_at: Option<u64>,
    /// Peer IP permissions: address → the peer it was made for (refreshed with that full
    /// address – the server checks it like any peer, port 0 is refused) and when installed.
    permissions: HashMap<std::net::IpAddr, (SocketAddr, Option<u64>)>,
    /// The channel to the active destination: peer, number, bound at.
    channel: Option<(SocketAddr, u16, Option<u64>)>,
    closed: bool,
    /// The latest time the caller passed in (ms), for requests made from `send`.
    clock: u64,
    /// A TLS stream to the server: no retransmissions, padded ChannelData.
    stream: bool,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("rfc8656::Client")
            .field("relayed", &self.relayed)
            .field("channel", &self.channel.map(|c| c.0))
            .finish_non_exhaustive()
    }
}

/// True for a ChannelData message (RFC 8656 §12.4: the first two bits are 01).
pub fn is_channel_data(p: &[u8]) -> bool {
    p.first().is_some_and(|b| b & 0xC0 == 0x40)
}

/// The 24-bit security features of a nonce with the RFC 8489 cookie, if it has one.
pub fn nonce_features(nonce: &[u8]) -> Option<u32> {
    let rest = nonce.strip_prefix(NONCE_COOKIE)?;
    let b64 = rest.get(..4)?;
    let mut v = 0u32;
    for &c in b64 {
        let d = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        v = (v << 6) | u32::from(d);
    }
    Some(v)
}

impl Client {
    /// A client for one allocation.
    pub fn new(creds: Credentials, random: Random) -> Self {
        Client {
            creds,
            random,
            realm: None,
            nonce: None,
            algorithms: None,
            key: None,
            challenges: 0,
            pending: HashMap::new(),
            relayed: None,
            family: None,
            refresh_at: None,
            permissions: HashMap::new(),
            channel: None,
            closed: false,
            clock: 0,
            stream: false,
        }
    }

    /// The connection to the server is a stream (TLS-over-TCP, §3.1): requests are sent once
    /// and time out after 39.5 s (RFC 8489 §6.2.2), ChannelData is padded (§12.5). Call before
    /// [`start`](Self::start).
    pub fn set_stream(&mut self) {
        self.stream = true;
    }

    /// True when the connection to the server is a stream.
    pub fn is_stream(&self) -> bool {
        self.stream
    }

    fn channel_data(&self, number: u16, data: &[u8]) -> Option<Wire> {
        if self.stream {
            channel_data_padded(number, data)
        } else {
            channel_data(number, data)
        }
    }

    /// The relayed address, once allocated.
    pub fn relayed(&self) -> Option<SocketAddr> {
        self.relayed
    }

    /// RFC 8656 names no bandwidth of an allocation.
    pub fn bandwidth(&self) -> Option<u32> {
        None
    }

    /// Asks for one address family (1 IPv4, 2 IPv6; RFC 8656 §18.10); default: the server's
    /// default, IPv4 (§7.1).
    pub fn set_family(&mut self, family: Option<u8>) {
        self.family = family.filter(|f| *f == 1 || *f == 2);
    }

    fn base(&mut self, kind: u16) -> Message {
        let mut id = [0u8; 12];
        (self.random)(&mut id);
        Message::new(kind, Message::rfc5389_transaction(id))
    }

    /// Adds the credentials and MESSAGE-INTEGRITY-SHA256 and FINGERPRINT.
    fn seal(&self, mut m: Message) -> Option<Wire> {
        if let (Some(realm), Some(nonce), Some(alg), Some(key)) =
            (&self.realm, &self.nonce, &self.algorithms, &self.key)
        {
            m.push(stun::USERNAME, self.creds.username.clone());
            m.push(stun::REALM, realm.clone());
            m.push(stun::NONCE, nonce.clone());
            m.push(stun::PASSWORD_ALGORITHMS, alg.clone());
            m.push(stun::PASSWORD_ALGORITHM, vec![0, 2, 0, 0]);
            let p = stun::with_integrity(m.encode().ok()?, Integrity::Sha256(&key[..])).ok()?;
            stun::with_fingerprint(p).ok()
        } else {
            stun::with_fingerprint(m.encode().ok()?).ok()
        }
    }

    fn request(&mut self, kind: Kind, m: Message, now: u64) -> Option<Wire> {
        if self.pending.len() >= MAX_PENDING {
            return None;
        }
        let wire = self.seal(m.clone())?;
        self.pending.insert(
            m.transaction,
            Pending {
                kind,
                message: m,
                wire: wire.clone(),
                next: now
                    + if self.stream {
                        STREAM_TIMEOUT_MS
                    } else {
                        RTO_MS
                    },
                rto: RTO_MS,
                sent: 1,
            },
        );
        Some(wire)
    }

    fn allocate_message(&mut self) -> Message {
        let mut m = self.base(ALLOCATE);
        m.push(stun::REQUESTED_TRANSPORT, vec![TRANSPORT_UDP, 0, 0, 0]);
        if let Some(f) = self.family {
            m.push(stun::REQUESTED_ADDRESS_FAMILY, vec![f, 0, 0, 0]);
        }
        m
    }

    /// The first Allocate, unauthenticated (RFC 8489 §9.2.3.1). `now` in milliseconds.
    pub fn start(&mut self, now: u64) -> Option<Wire> {
        self.clock = self.clock.max(now);
        let m = self.allocate_message();
        self.request(Kind::Allocate, m, now)
    }

    fn create_permission(&mut self, peer: SocketAddr, now: u64) -> Option<Wire> {
        let mut m = self.base(CREATE_PERMISSION);
        m.push(
            stun::XOR_PEER_ADDRESS,
            stun::encode_xor_address(peer, &m.transaction),
        );
        self.request(Kind::Permission(peer), m, now)
    }

    /// Data to a peer as a Send indication (§11.1), after a permission for its address (§10);
    /// the CreatePermission goes first when there is none yet.
    /// The time is the latest one passed to the other calls.
    pub fn send(&mut self, peer: SocketAddr, data: &[u8]) -> Vec<Wire> {
        let now = self.clock;
        let mut out = Vec::new();
        if self.relayed.is_none() || self.closed {
            return out;
        }
        if !self.permissions.contains_key(&peer.ip()) {
            if self.permissions.len() >= MAX_PERMISSIONS {
                return out;
            }
            self.permissions.insert(peer.ip(), (peer, None));
            if let Some(w) = self.create_permission(peer, now) {
                out.push(w);
            }
        }
        if let Some((p, number, Some(_))) = self.channel {
            if p == peer {
                if let Some(w) = self.channel_data(number, data) {
                    out.push(w);
                }
                return out;
            }
        }
        let mut m = self.base(SEND_INDICATION);
        m.push(
            stun::XOR_PEER_ADDRESS,
            stun::encode_xor_address(peer, &m.transaction),
        );
        m.push(stun::DATA, data.to_vec());
        // Indications carry no integrity (RFC 8489 §9.2); FINGERPRINT for demultiplexing.
        if let Some(w) = m.encode().ok().and_then(|p| stun::with_fingerprint(p).ok()) {
            out.push(w);
        }
        out
    }

    /// Data to the active destination over its channel (§12.4), once bound.
    pub fn send_raw(&self, data: &[u8]) -> Option<Wire> {
        match self.channel {
            Some((_, number, Some(_))) => self.channel_data(number, data),
            _ => None,
        }
    }

    /// The active destination (the selected peer): a channel binding (§12.1), which also
    /// installs the permission.
    pub fn set_active(&mut self, peer: SocketAddr, now: u64) -> Option<Wire> {
        self.clock = self.clock.max(now);
        self.relayed?;
        let number = match self.channel {
            Some((p, n, _)) if p == peer => n,
            Some((_, n, _)) => n.checked_add(1).filter(|n| *n <= 0x4FFF)?,
            None => FIRST_CHANNEL,
        };
        self.channel = Some((peer, number, None));
        self.bind(peer, number, now)
    }

    fn bind(&mut self, peer: SocketAddr, number: u16, now: u64) -> Option<Wire> {
        let mut m = self.base(CHANNEL_BIND);
        m.push(stun::CHANNEL_NUMBER, {
            let mut v = number.to_be_bytes().to_vec();
            v.extend_from_slice(&[0, 0]);
            v
        });
        m.push(
            stun::XOR_PEER_ADDRESS,
            stun::encode_xor_address(peer, &m.transaction),
        );
        self.request(Kind::Channel(peer), m, now)
    }

    /// Deletes the allocation: Refresh with LIFETIME 0 (§7.3).
    pub fn close(&mut self, now: u64) -> Option<Wire> {
        self.clock = self.clock.max(now);
        self.relayed?;
        self.refresh_at = None;
        self.closed = true;
        let mut m = self.base(REFRESH);
        m.push(stun::LIFETIME, 0u32.to_be_bytes().to_vec());
        self.request(Kind::Close, m, now)
    }

    /// Retransmissions and refreshes of the allocation, permissions and channel.
    pub fn on_tick(&mut self, now: u64) -> (Vec<Wire>, Vec<Event>) {
        self.clock = self.clock.max(now);
        let mut wires = Vec::new();
        let mut events = Vec::new();
        let mut expired = Vec::new();
        let stream = self.stream;
        for (t, p) in self.pending.iter_mut() {
            if now >= p.next {
                if stream || p.sent >= MAX_TRANSMISSIONS {
                    expired.push((*t, p.kind));
                } else {
                    p.sent += 1;
                    p.rto = p.rto.saturating_mul(2);
                    p.next = now + p.rto;
                    wires.push(p.wire.clone());
                }
            }
        }
        for (t, kind) in expired {
            self.pending.remove(&t);
            match kind {
                Kind::Allocate | Kind::Refresh => events.push(Event::Failed(0)),
                Kind::Channel(_) => events.push(Event::ActiveDestinationFailed(0)),
                Kind::Permission(p) => {
                    self.permissions.remove(&p.ip());
                }
                Kind::Close => {}
            }
        }
        if self.closed || self.relayed.is_none() {
            return (wires, events);
        }
        if self.refresh_at.is_some_and(|t| now >= t) {
            self.refresh_at = None;
            let m = self.base(REFRESH);
            wires.extend(self.request(Kind::Refresh, m, now));
        }
        let due: Vec<SocketAddr> = self
            .permissions
            .values()
            .filter(|(_, at)| at.is_some_and(|a| now >= a + PERMISSION_REFRESH_MS))
            .map(|(peer, _)| *peer)
            .collect();
        for peer in due {
            self.permissions.insert(peer.ip(), (peer, None));
            wires.extend(self.create_permission(peer, now));
        }
        if let Some((peer, number, Some(at))) = self.channel {
            if now >= at + CHANNEL_REFRESH_MS {
                // Stays usable while the refresh runs (the binding lasts 600 s).
                self.channel = Some((peer, number, Some(now)));
                wires.extend(self.bind(peer, number, now));
            }
        }
        (wires, events)
    }

    /// One datagram from the server.
    pub fn on_packet(&mut self, p: &[u8], now: u64) -> (Vec<Wire>, Vec<Event>) {
        self.clock = self.clock.max(now);
        let mut wires = Vec::new();
        let mut events = Vec::new();
        if is_channel_data(p) {
            if let Some(e) = self.on_channel_data(p) {
                events.push(e);
            }
            return (wires, events);
        }
        let Ok(m) = Message::decode(p) else {
            events.push(Event::Malformed);
            return (wires, events);
        };
        if m.format() != stun::Format::Rfc5389 {
            events.push(Event::Malformed);
            return (wires, events);
        }
        if m.kind == DATA_INDICATION {
            if let Some(e) = self.on_data_indication(&m) {
                events.push(e);
            }
            return (wires, events);
        }
        let Some(pending) = self.pending.remove(&m.transaction) else {
            return (wires, events);
        };
        let error = m.kind & 0x0110 == 0x0110;
        let success = !error && m.kind & 0x0110 == 0x0100;
        if !(error || success) {
            self.pending.insert(m.transaction, pending);
            return (wires, events);
        }
        let code = m
            .get(stun::ERROR_CODE)
            .and_then(|v| stun::decode_error(v).ok())
            .map(|(c, _)| c);
        // 401 and 438 may come unauthenticated (RFC 8489 §9.2.5); everything else must verify.
        if matches!(code, Some(401) | Some(438)) && error {
            match self.on_challenge(&m, code == Some(438)) {
                Ok(()) => {
                    // The same request again with fresh credentials and a new transaction.
                    let mut again = self.base(pending.message.kind);
                    again.attributes = pending
                        .message
                        .attributes
                        .iter()
                        .filter(|a| !is_credential(a.kind))
                        .cloned()
                        .collect();
                    if let Some(x) = pending.message.get(stun::XOR_PEER_ADDRESS) {
                        // XOR-coded with the old transaction: re-encode.
                        if let Ok(peer) = stun::decode_xor_address(x, &pending.message.transaction)
                        {
                            again
                                .attributes
                                .retain(|a| a.kind != stun::XOR_PEER_ADDRESS);
                            again.push(
                                stun::XOR_PEER_ADDRESS,
                                stun::encode_xor_address(peer, &again.transaction),
                            );
                        }
                    }
                    wires.extend(self.request(pending.kind, again, now));
                }
                Err(()) => events.extend(self.fail(pending.kind, code.unwrap_or(0))),
            }
            return (wires, events);
        }
        let verified = self
            .key
            .as_ref()
            .is_some_and(|k| stun::verify_integrity(p, Integrity::Sha256(&k[..])).is_ok());
        if !verified {
            // Unauthenticated answers are ignored; the request is retransmitted or times out.
            self.pending.insert(m.transaction, pending);
            return (wires, events);
        }
        self.challenges = 0;
        if error {
            events.extend(self.fail(pending.kind, code.unwrap_or(0)));
            return (wires, events);
        }
        match pending.kind {
            Kind::Allocate => {
                let relayed = m
                    .get(stun::XOR_RELAYED_ADDRESS)
                    .and_then(|v| stun::decode_xor_address(v, &m.transaction).ok());
                let reflexive = m
                    .get(stun::XOR_MAPPED_ADDRESS)
                    .and_then(|v| stun::decode_xor_address(v, &m.transaction).ok());
                let lifetime = lifetime_of(&m).unwrap_or(600);
                match relayed {
                    Some(relayed) => {
                        self.relayed = Some(relayed);
                        self.schedule_refresh(lifetime, now);
                        events.push(Event::Allocated {
                            relayed,
                            alternate: None,
                            reflexive,
                            lifetime,
                        });
                    }
                    None => events.push(Event::Failed(0)),
                }
            }
            Kind::Refresh => {
                let lifetime = lifetime_of(&m).unwrap_or(600);
                self.schedule_refresh(lifetime, now);
            }
            Kind::Close => {
                self.relayed = None;
            }
            Kind::Permission(peer) => {
                self.permissions.insert(peer.ip(), (peer, Some(now)));
            }
            Kind::Channel(peer) => {
                if let Some((p, n, _)) = self.channel {
                    if p == peer {
                        let first = self.channel.is_some_and(|c| c.2.is_none());
                        self.channel = Some((p, n, Some(now)));
                        // The binding installs the permission too (§12.2).
                        self.permissions.insert(peer.ip(), (peer, Some(now)));
                        if first {
                            events.push(Event::ActiveDestination(peer));
                        }
                    }
                }
            }
        }
        (wires, events)
    }

    fn schedule_refresh(&mut self, lifetime: u32, now: u64) {
        // At 3/4 of the lifetime, as for MS-TURN (turn-08 §8.5; RFC 8656 §8 leaves it open).
        self.refresh_at = Some(now + u64::from(lifetime) * 750);
    }

    fn fail(&mut self, kind: Kind, code: u16) -> Option<Event> {
        match kind {
            Kind::Allocate | Kind::Refresh => {
                self.relayed = None;
                Some(Event::Failed(code))
            }
            Kind::Channel(_) => {
                self.channel = None;
                Some(Event::ActiveDestinationFailed(code))
            }
            Kind::Permission(p) => {
                self.permissions.remove(&p.ip());
                None
            }
            Kind::Close => None,
        }
    }

    /// RFC 8489 §9.2.5: realm, nonce with the cookie and Password algorithms, SHA-256 offered.
    fn on_challenge(&mut self, m: &Message, stale: bool) -> Result<(), ()> {
        self.challenges += 1;
        if self.challenges > MAX_CHALLENGES {
            return Err(());
        }
        let nonce = m.get(stun::NONCE).ok_or(())?;
        if nonce.len() > 763
            || nonce_features(nonce).is_none_or(|f| f & FEATURE_PASSWORD_ALGORITHMS == 0)
        {
            return Err(());
        }
        if stale && self.key.is_some() {
            // 438: only the nonce changes (§9.2.5); realm and algorithms stay.
            self.nonce = Some(nonce.to_vec());
            return Ok(());
        }
        let realm = m.get(stun::REALM).ok_or(())?;
        if realm.is_empty() || realm.len() > 763 {
            return Err(());
        }
        let algorithms = m.get(stun::PASSWORD_ALGORITHMS).ok_or(())?;
        if !offers_sha256(algorithms) {
            return Err(());
        }
        self.key = Some(Zeroizing::new(stun::long_term_key_sha256(
            &self.creds.username,
            realm,
            &self.creds.password,
        )));
        self.realm = Some(realm.to_vec());
        self.nonce = Some(nonce.to_vec());
        self.algorithms = Some(algorithms.to_vec());
        Ok(())
    }

    fn on_data_indication(&self, m: &Message) -> Option<Event> {
        let peer = stun::decode_xor_address(m.get(stun::XOR_PEER_ADDRESS)?, &m.transaction).ok()?;
        if !self.permissions.contains_key(&peer.ip()) {
            return None;
        }
        Some(Event::Data {
            from: Some(peer),
            data: m.get(stun::DATA)?.to_vec(),
        })
    }

    fn on_channel_data(&self, p: &[u8]) -> Option<Event> {
        let number = u16::from_be_bytes([*p.first()?, *p.get(1)?]);
        let len = usize::from(u16::from_be_bytes([*p.get(2)?, *p.get(3)?]));
        let data = p.get(4..4 + len)?;
        match self.channel {
            Some((peer, n, Some(_))) if n == number => Some(Event::Data {
                from: Some(peer),
                data: data.to_vec(),
            }),
            _ => None,
        }
    }
}

fn is_credential(kind: u16) -> bool {
    matches!(
        kind,
        stun::USERNAME
            | stun::REALM
            | stun::NONCE
            | stun::PASSWORD_ALGORITHMS
            | stun::PASSWORD_ALGORITHM
            | stun::MESSAGE_INTEGRITY
            | stun::MESSAGE_INTEGRITY_SHA256
            | stun::FINGERPRINT
    )
}

/// PASSWORD-ALGORITHMS (RFC 8489 §14.11): entries of algorithm (2), parameter length (2) and
/// parameters padded to 4 octets; true when SHA-256 is among them.
pub fn offers_sha256(v: &[u8]) -> bool {
    let mut off = 0;
    let mut n = 0;
    while let (Some(&[a0, a1, l0, l1]), true) = (
        v.get(off..off + 4)
            .and_then(|h| <&[u8; 4]>::try_from(h).ok()),
        n < 16,
    ) {
        let alg = u16::from_be_bytes([a0, a1]);
        let len = usize::from(u16::from_be_bytes([l0, l1]));
        if alg == stun::ALGORITHM_SHA256 {
            return true;
        }
        off += 4 + len + (4 - len % 4) % 4;
        n += 1;
    }
    false
}

fn lifetime_of(m: &Message) -> Option<u32> {
    let v = m.get(stun::LIFETIME)?;
    Some(u32::from_be_bytes(v.get(..4)?.try_into().ok()?))
}

/// A ChannelData message (§12.4); over UDP no padding is needed.
pub fn channel_data(number: u16, data: &[u8]) -> Option<Wire> {
    let len = u16::try_from(data.len()).ok()?;
    let mut w = Vec::with_capacity(4 + data.len() + 3);
    w.extend_from_slice(&number.to_be_bytes());
    w.extend_from_slice(&len.to_be_bytes());
    w.extend_from_slice(data);
    Some(w)
}

/// A ChannelData message for a stream: padded to a multiple of four with zero bytes, which
/// the length field does not count (§12.5).
pub fn channel_data_padded(number: u16, data: &[u8]) -> Option<Wire> {
    let mut w = channel_data(number, data)?;
    w.resize(w.len().next_multiple_of(4), 0);
    Some(w)
}

/// Where the next message of a TURN stream ends (§12.5, RFC 8489 §6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame {
    /// Not enough bytes yet.
    Incomplete,
    /// The first `n` bytes are one message (a ChannelData message with its padding).
    Len(usize),
    /// Neither a STUN nor a ChannelData message: the stream is broken (fail closed).
    Invalid,
}

/// Cuts a TURN stream: a STUN message (first two bits 00, header 20 bytes, length a multiple
/// of four) or a ChannelData message (first two bits 01, a channel 0x4000–0x4FFF, padded to
/// four). At most 65 535 + 20 bytes per message.
pub fn frame_len(buf: &[u8]) -> Frame {
    let (Some(&b0), Some(&b1), Some(&l0), Some(&l1)) =
        (buf.first(), buf.get(1), buf.get(2), buf.get(3))
    else {
        return Frame::Incomplete;
    };
    let len = usize::from(u16::from_be_bytes([l0, l1]));
    let n = match b0 & 0xC0 {
        0x00 => {
            if len % 4 != 0 {
                return Frame::Invalid;
            }
            20 + len
        }
        0x40 => {
            if !(FIRST_CHANNEL..=0x4FFF).contains(&u16::from_be_bytes([b0, b1])) {
                return Frame::Invalid;
            }
            (4 + len).next_multiple_of(4)
        }
        _ => return Frame::Invalid,
    };
    if buf.len() >= n {
        Frame::Len(n)
    } else {
        Frame::Incomplete
    }
}

#[cfg(test)]
mod tests;
