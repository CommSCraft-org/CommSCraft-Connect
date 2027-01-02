//! ICE agent for one media stream (MS-ICE2 over UDP, sans-I/O): candidate pairs, connectivity
//! checks in both STUN formats, peer-reflexive learning, triggered checks, regular nomination,
//! keep-alive and consent freshness.
//!
//! Evidence: `docs/protocol/evidence/13-ice-connectivity.md` (IC-01 … IC-17, K-IC-2, O-IC-2).
//! Sources: [MS-ICE2] 20250520 §2.2.2–2.2.3 (pp. 17–19), §3.1.4.8.2 (pp. 25–28), §3.1.5.2–3.1.5.3
//! (pp. 28–30), §3.1.6 (pp. 30–31); draft-ietf-mmusic-ice-19 §4.1.2 (priorities), §5.7
//! (pairs, priority, states), §5.8 (scheduling), §7.1 (requests, responses, peer-reflexive),
//! §7.2 (incoming requests, triggered checks), §8.1.1.1 (regular nomination), §16 (Ta, RTO).
//!
//! ICE after RFC 8445 (`set_rfc8445`, when both descriptions carry `a=ice-options:ice2`, RFC 8839
//! §5.6 – between CommSCraft clients at a CommSCraft Core): the same state machine with the
//! RFC's rules where they differ – RFC 5389 STUN only, without the MS-ICE2 attributes
//! (IMPLEMENTATION-VERSION, CANDIDATE-IDENTIFIER); retransmission timeout
//! `max(500 ms, Ta × N × (waiting + in-progress pairs))` (RFC 8445 §14.3); no shortened check phase
//! (an MS-ICE2 timer, IC-06); consent requests at random 4–6 s intervals (RFC 7675 §5.1).
//! Role conflicts in incoming requests are resolved by the tie-breaker in both modes (RFC 8445
//! §7.3.1.1, as ice-19 §7.2.1.1), and a role change recomputes the pair priorities.
//!
//! Scope: UDP candidates (TCP candidates – IC-10/IC-11 – follow with the TCP media path). The
//! 2007-generation duplicate with the misprinted CRC table (IC-14) is not sent (OB-42: only
//! towards peers without IMPLEMENTATION-VERSION from Office Communicator 2007).
//!
//! Security by design: requests must carry our ufrag, FINGERPRINT and a valid
//! MESSAGE-INTEGRITY (otherwise discarded or answered 401/431, §3.1.5.2.2); responses are
//! matched by transaction ID and by the exact address pair, and must verify with the peer's
//! password and carry a usable XOR-MAPPED-ADDRESS (§3.1.5.3.1); at most 40 local + 40 remote
//! candidates and 80 pairs (IC-10); retransmissions and all phases are bounded by timers.
//!
//! Bandwidth policy ([MS-ICE2BWM] 20250520 §3.1.4.8.2.1, §3.1.5.1.1, §3.1.5.2, pp. 18–20;
//! BW-03, BW-04): candidates of a site the policy server refused are never checked; a request
//! on them is answered with 274 Disable Candidate (the peer's candidate is refused) or 275
//! Disable Candidate Pair (ours is); 274/275 from the peer fail the candidate's pairs or the
//! pair.

#![warn(missing_docs)]

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use commscraft_stun::{self as stun, Integrity, Message};

/// Source of randomness (a CSPRNG in production): tie breaker and transaction IDs.
pub type Random = Box<dyn FnMut(&mut [u8]) + Send>;

/// The most local and the most remote candidates.
pub const MAX_CANDIDATES: usize = 40;
/// The most candidate pairs.
pub const MAX_PAIRS: usize = 80;
/// Pacing of checks (ice-19 §16: Ta ≥ 20 ms).
pub const TA_MS: u64 = 20;
/// Retransmissions of one check: RTO 100 ms doubled, 5 attempts (design within ice-19 §16).
const RTO_MS: u64 = 100;
const MAX_ATTEMPTS: u32 = 5;
/// RFC 8445 §14.3: the lower bound of the retransmission timeout of a check.
const RTO_RFC8445_MIN_MS: u64 = 500;
/// The check phase in RFC 8445 mode: a bound of our own (inference) for 5 attempts at the
/// 500 ms timeout of §14.3 (0.5 + 1 + 2 + 4 s, then 8 s waiting).
pub const CHECK_PHASE_RFC8445_MS: u64 = 20_000;
/// IC-06 timers (milliseconds).
pub const CHECK_PHASE_MS: u64 = 10_000;
/// What remains of the check phase once the peer's first check arrived.
pub const CHECK_PHASE_AFTER_PEER_MS: u64 = 5_000;
/// Time for the nomination.
pub const NOMINATION_MS: u64 = 10_000;
/// Keep-alive when no media went out for this long.
pub const KEEPALIVE_MS: u64 = 15_000;
/// Interval of the consent checks.
pub const CONSENT_INTERVAL_MS: u64 = 5_000;
/// Consent is lost without an answer for this long.
pub const CONSENT_TIMEOUT_MS: u64 = 30_000;
/// IMPLEMENTATION-VERSION we announce: we understand RFC 5389 (§3.1.5.2).
pub const OUR_IMPLEMENTATION_VERSION: u32 = 3;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_RESPONSE: u16 = 0x0101;
const BINDING_ERROR: u16 = 0x0111;

/// A candidate's type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A local interface address.
    Host,
    /// Our address as a STUN or TURN server sees it.
    ServerReflexive,
    /// An address learnt from a check.
    PeerReflexive,
    /// An address on a TURN server.
    Relayed,
}

impl Kind {
    /// Type preference (ice-19 §4.1.2.2; IE-05: host 126, srflx 100, relay 0, prflx 110).
    pub fn preference(self) -> u8 {
        match self {
            Kind::Host => 126,
            Kind::PeerReflexive => 110,
            Kind::ServerReflexive => 100,
            Kind::Relayed => 0,
        }
    }
}

/// A local candidate. `base` is where it sends from (host socket or TURN allocation); the
/// adapter maps `Transmit::local` back to that socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Local {
    /// The foundation.
    pub foundation: String,
    /// The component (1 RTP, 2 RTCP).
    pub component: u8,
    /// The transport.
    pub transport: Transport,
    /// The type.
    pub kind: Kind,
    /// The address.
    pub address: SocketAddr,
    /// See above.
    pub base: SocketAddr,
    /// The priority.
    pub priority: u32,
}

/// A remote candidate, from the peer's SDP or learnt from a check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remote {
    /// The foundation.
    pub foundation: String,
    /// The component (1 RTP, 2 RTCP).
    pub component: u8,
    /// Candidate type (for the bandwidth policy: relayed or not).
    pub kind: Kind,
    /// The transport.
    pub transport: Transport,
    /// The address.
    pub address: SocketAddr,
    /// The priority.
    pub priority: u32,
}

/// Transport of a candidate (IC-10; ice-tcp-07 §3: active/passive, no simultaneous-open).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// UDP.
    Udp,
    /// TCP, opening the connection.
    TcpActive,
    /// TCP, accepting the connection.
    TcpPassive,
}

impl Transport {
    /// ice-tcp-07 §4.2: UDP–UDP, tcp-act–tcp-pass, tcp-pass–tcp-act.
    fn pairs_with(self, remote: Transport) -> bool {
        matches!(
            (self, remote),
            (Transport::Udp, Transport::Udp)
                | (Transport::TcpActive, Transport::TcpPassive)
                | (Transport::TcpPassive, Transport::TcpActive)
        )
    }
}

/// Sites refused by the bandwidth policy server ([MS-ICE2BWM] §3.1.5.1.1): the site covers
/// host, server-reflexive and peer-derived candidates, the relay site the relayed ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Restrictions {
    /// Our site is refused.
    pub local_site: bool,
    /// Our relay site is refused.
    pub local_relay: bool,
    /// The peer's site is refused.
    pub remote_site: bool,
    /// The peer's relay site is refused.
    pub remote_relay: bool,
}

/// The state of a candidate pair (RFC 8445 §6.1.2.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Not checked yet, waiting for its foundation.
    Frozen,
    /// To be checked.
    Waiting,
    /// A check is under way.
    InProgress,
    /// A check succeeded.
    Succeeded,
    /// The checks failed.
    Failed,
}

#[derive(Debug, Clone)]
struct Pair {
    local: usize,
    remote: usize,
    priority: u64,
    state: State,
    nominated: bool,
    /// The peer asked for this pair with USE-CANDIDATE (controlled side).
    use_candidate_received: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Purpose {
    Check,
    Nomination,
    Consent,
}

#[derive(Debug, Clone)]
struct Transaction {
    pair: usize,
    purpose: Purpose,
    attempts: u32,
    next: u64,
    wire: Vec<Vec<u8>>,
}

/// Something the adapter sends: from local candidate `local` (its base socket) to `to`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transmit {
    /// The index of the local candidate.
    pub local: usize,
    /// The destination.
    pub to: SocketAddr,
    /// The packet.
    pub data: Vec<u8>,
}

/// What the agent reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Media may use this pair now (first succeeded RTP pair, §3.1.4.8.3).
    Usable {
        /// The local candidate's index.
        local: usize,
        /// The remote address.
        remote: SocketAddr,
    },
    /// The nominated pairs per component (1 = RTP, 2 = RTCP): the controlling agent puts them
    /// into the final offer (IC-07).
    Selected {
        /// The RTP pair (local candidate index, remote address).
        rtp: (usize, SocketAddr),
        /// The RTCP pair, if any.
        rtcp: Option<(usize, SocketAddr)>,
    },
    /// No usable path, nomination failed or consent lost: the call fails (IC-17, §3.1.6.5).
    Failed(&'static str),
}

/// STUN format of the peer (§3.1.5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerFormat {
    Unknown,
    Legacy,
    Rfc5389,
}

/// The ICE agent of one media stream (sans I/O).
pub struct Agent {
    controlling: bool,
    tie_breaker: [u8; 8],
    local_ufrag: String,
    local_pwd: String,
    remote_ufrag: String,
    remote_pwd: String,
    locals: Vec<Local>,
    remotes: Vec<Remote>,
    pairs: Vec<Pair>,
    triggered: Vec<usize>,
    transactions: HashMap<[u8; 16], Transaction>,
    next_check: u64,
    check_deadline: Option<u64>,
    shortened: bool,
    nomination_deadline: Option<u64>,
    selected: Option<(usize, Option<usize>)>,
    usable_sent: bool,
    format: PeerFormat,
    last_sent: u64,
    consent_next: u64,
    consent_deadline: Option<u64>,
    random: Random,
    done: bool,
    restrictions: Restrictions,
    /// Issue #484: whether an address is one of this host's (set by the adapter).
    this_host: Option<Arc<dyn Fn(IpAddr) -> bool + Send + Sync>>,
    /// ICE after RFC 8445 instead of MS-ICE2 (both sides announced `ice2`).
    rfc8445: bool,
}

impl std::fmt::Debug for Agent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Agent")
            .field("controlling", &self.controlling)
            .field("pairs", &self.pairs.len())
            .field("selected", &self.selected)
            .finish_non_exhaustive()
    }
}

/// ice-19 §5.7.2.
pub fn pair_priority(controlling: u32, controlled: u32) -> u64 {
    let (g, d) = (u64::from(controlling), u64::from(controlled));
    (g.min(d) << 32) + 2 * g.max(d) + u64::from(g > d)
}

impl Agent {
    /// `random` must be a CSPRNG (tie breaker, transaction IDs).
    pub fn new(
        controlling: bool,
        local_ufrag: String,
        local_pwd: String,
        mut random: Random,
    ) -> Self {
        let mut tie_breaker = [0u8; 8];
        random(&mut tie_breaker);
        Agent {
            controlling,
            tie_breaker,
            local_ufrag,
            local_pwd,
            remote_ufrag: String::new(),
            remote_pwd: String::new(),
            locals: Vec::new(),
            remotes: Vec::new(),
            pairs: Vec::new(),
            triggered: Vec::new(),
            transactions: HashMap::new(),
            next_check: 0,
            check_deadline: None,
            shortened: false,
            nomination_deadline: None,
            selected: None,
            usable_sent: false,
            format: PeerFormat::Unknown,
            last_sent: 0,
            consent_next: 0,
            consent_deadline: None,
            random,
            done: false,
            restrictions: Restrictions::default(),
            this_host: None,
            rfc8445: false,
        }
    }

    /// ICE after RFC 8445 (both descriptions carry `a=ice-options:ice2`, RFC 8839 §5.6); before
    /// `set_remote`. The peer is then known to use RFC 5389 STUN.
    pub fn set_rfc8445(&mut self) {
        self.rfc8445 = true;
        self.format = PeerFormat::Rfc5389;
    }

    /// Whether `remote` is the peer's end of a pair that passed an authenticated check (the
    /// valid list, RFC 8445 §7.2.5.3.2): media from it is the peer's.
    pub fn validated(&self, remote: SocketAddr) -> bool {
        self.pairs.iter().any(|p| {
            p.state == State::Succeeded
                && self
                    .remotes
                    .get(p.remote)
                    .is_some_and(|r| r.address == remote)
        })
    }

    /// Whether the agent has the controlling role (after any role change).
    pub fn controlling(&self) -> bool {
        self.controlling
    }

    /// Whether the agent follows RFC 8445.
    pub fn rfc8445(&self) -> bool {
        self.rfc8445
    }

    /// The retransmission timeout of a check: 100 ms (MS-ICE2 design) or RFC 8445 §14.3,
    /// `max(500 ms, Ta × N × (waiting + in-progress))` with N the number of checks (pairs).
    fn rto(&self) -> u64 {
        if !self.rfc8445 {
            return RTO_MS;
        }
        let active = self
            .pairs
            .iter()
            .filter(|p| matches!(p.state, State::Waiting | State::InProgress))
            .count() as u64;
        let n = self.pairs.len() as u64;
        RTO_RFC8445_MIN_MS.max(TA_MS.saturating_mul(n).saturating_mul(active))
    }

    /// The next consent request: 5 s (MS-ICE2 §3.1.6.5) or, after RFC 7675 §5.1, a random time
    /// between 0.8 and 1.2 times 5 s.
    fn consent_interval(&mut self) -> u64 {
        if !self.rfc8445 {
            return CONSENT_INTERVAL_MS;
        }
        let mut r = [0u8; 2];
        (self.random)(&mut r);
        let span = CONSENT_INTERVAL_MS * 2 / 5; // 2000 ms
        CONSENT_INTERVAL_MS * 4 / 5 + u64::from(u16::from_be_bytes(r)) % (span + 1)
    }

    /// A role change (RFC 8445 §7.2.5.1, §7.3.1.1): the pair priorities follow the new role.
    fn switch_role(&mut self) {
        self.controlling = !self.controlling;
        let prios: Vec<u64> = self
            .pairs
            .iter()
            .map(
                |p| match (self.locals.get(p.local), self.remotes.get(p.remote)) {
                    (Some(l), Some(r)) => self.pair_prio(l, r),
                    _ => p.priority,
                },
            )
            .collect();
        for (p, prio) in self.pairs.iter_mut().zip(prios) {
            p.priority = prio;
        }
    }

    /// Adds a local candidate; its index, or `None` beyond [`MAX_CANDIDATES`] or for a component other than 1 or 2.
    pub fn add_local(&mut self, c: Local) -> Option<usize> {
        if self.locals.len() >= MAX_CANDIDATES || !(1..=2).contains(&c.component) {
            return None;
        }
        self.locals.push(c);
        Some(self.locals.len() - 1)
    }

    /// Issues #42, #484: no checks towards this host (unless we test on loopback ourselves),
    /// the local link (unless we use it) or addresses that are never a destination. Our own
    /// addresses are the bases of host-side candidates; a relayed candidate's base is our
    /// allocation on the TURN server, whose address the peer's allocation shares when both use
    /// the same server – a destination, not this host.
    fn usable(&self, a: SocketAddr) -> bool {
        let ours: Vec<IpAddr> = self
            .locals
            .iter()
            .filter(|l| l.kind != Kind::Relayed)
            .map(|l| l.base.ip())
            .collect();
        match &self.this_host {
            Some(check) => commscraft_ice::usable_destination(a, &ours, check.as_ref()),
            None => commscraft_ice::usable_peer_address(a, &ours),
        }
    }

    /// Issue #42: a mapped address in an answer is ours as seen from outside.
    fn plausible_mapped(&self, a: SocketAddr) -> bool {
        let ours: Vec<IpAddr> = self.locals.iter().map(|l| l.base.ip()).collect();
        commscraft_ice::plausible_mapped_address(a, &ours)
    }

    /// Issue #484: the adapter's check whether an address belongs to this host (all its
    /// interfaces); a peer candidate there is refused like loopback.
    pub fn set_this_host(&mut self, check: Arc<dyn Fn(IpAddr) -> bool + Send + Sync>) {
        self.this_host = Some(check);
    }

    /// A diagnosis of the checks for a log (no credentials): our and the peer's candidates with
    /// type, transport and address, and the state of every pair.
    pub fn diagnosis(&self) -> String {
        use std::fmt::Write;
        let mut s = String::new();
        let _ = writeln!(
            s,
            "ICE ({}{}):",
            if self.controlling {
                "controlling"
            } else {
                "controlled"
            },
            if self.rfc8445 { ", RFC 8445" } else { "" }
        );
        for (i, l) in self.locals.iter().enumerate() {
            let _ = writeln!(
                s,
                "  local {i}: c{} {:?} {:?} {} (base {})",
                l.component, l.kind, l.transport, l.address, l.base
            );
        }
        for (i, r) in self.remotes.iter().enumerate() {
            let _ = writeln!(
                s,
                "  remote {i}: c{} {:?} {:?} {}",
                r.component, r.kind, r.transport, r.address
            );
        }
        for p in &self.pairs {
            let _ = writeln!(
                s,
                "  pair local {} -> remote {}: {:?}{}",
                p.local,
                p.remote,
                p.state,
                if p.nominated { " nominated" } else { "" }
            );
        }
        if self.pairs.is_empty() {
            s.push_str("  no pairs\n");
        }
        s
    }

    /// The local candidates, by index.
    pub fn locals(&self) -> &[Local] {
        &self.locals
    }

    /// The peer's credentials and candidates (from its offer or answer); starts the checks.
    pub fn set_remote(&mut self, ufrag: &str, pwd: &str, candidates: Vec<Remote>, now: u64) {
        self.remote_ufrag = ufrag.to_string();
        self.remote_pwd = pwd.to_string();
        for c in candidates.into_iter().take(MAX_CANDIDATES) {
            if (1..=2).contains(&c.component) && self.usable(c.address) {
                self.add_remote(c);
            }
        }
        self.form_pairs();
        self.next_check = now;
        self.check_deadline = Some(
            now + if self.rfc8445 {
                CHECK_PHASE_RFC8445_MS
            } else {
                CHECK_PHASE_MS
            },
        );
    }

    fn add_remote(&mut self, c: Remote) -> usize {
        if let Some(i) = self.remotes.iter().position(|r| {
            r.address == c.address && r.component == c.component && r.transport == c.transport
        }) {
            return i;
        }
        self.remotes.push(c);
        self.remotes.len() - 1
    }

    fn pair_prio(&self, l: &Local, r: &Remote) -> u64 {
        if self.controlling {
            pair_priority(l.priority, r.priority)
        } else {
            pair_priority(r.priority, l.priority)
        }
    }

    fn blocked_local(&self, li: usize) -> bool {
        self.locals.get(li).is_some_and(|l| {
            if l.kind == Kind::Relayed {
                self.restrictions.local_relay
            } else {
                self.restrictions.local_site
            }
        })
    }

    fn blocked_remote(&self, ri: usize) -> bool {
        self.remotes.get(ri).is_some_and(|r| {
            if r.kind == Kind::Relayed {
                self.restrictions.remote_relay
            } else {
                self.restrictions.remote_site
            }
        })
    }

    /// The bandwidth policy (BW-03): pairs with a refused candidate are failed and never checked.
    pub fn set_restrictions(&mut self, r: Restrictions) {
        self.restrictions = r;
        self.apply_restrictions();
    }

    fn apply_restrictions(&mut self) {
        let blocked: Vec<bool> = self
            .pairs
            .iter()
            .map(|p| self.blocked_local(p.local) || self.blocked_remote(p.remote))
            .collect();
        for (p, b) in self.pairs.iter_mut().zip(&blocked) {
            if *b && p.state != State::Succeeded {
                p.state = State::Failed;
            }
        }
        let pairs = &self.pairs;
        self.triggered
            .retain(|&i| pairs.get(i).is_some_and(|p| p.state != State::Failed));
    }

    fn form_pairs(&mut self) {
        for (li, l) in self.locals.iter().enumerate() {
            // Server-reflexive candidates send from their base: the host pair covers them
            // (ice-19 §5.7.3 pruning).
            if l.kind == Kind::ServerReflexive && l.transport == Transport::Udp {
                continue;
            }
            // ice-tcp-07 §4.2: pairs with a passive local candidate are pruned; they arise from
            // incoming checks (peer-reflexive learning).
            if l.transport == Transport::TcpPassive {
                continue;
            }
            for (ri, r) in self.remotes.iter().enumerate() {
                if l.component == r.component
                    && l.transport.pairs_with(r.transport)
                    && l.base.is_ipv4() == r.address.is_ipv4()
                    && !self.pairs.iter().any(|p| p.local == li && p.remote == ri)
                    && self.pairs.len() < MAX_PAIRS
                {
                    let priority = self.pair_prio(l, r);
                    self.pairs.push(Pair {
                        local: li,
                        remote: ri,
                        priority,
                        state: State::Frozen,
                        nominated: false,
                        use_candidate_received: false,
                    });
                }
            }
        }
        self.pairs.sort_by_key(|p| std::cmp::Reverse(p.priority));
        // ice-19 §5.7.4: per foundation the pair with the lowest component starts Waiting.
        let mut seen: Vec<(String, String)> = Vec::new();
        for p in self.pairs.iter_mut() {
            let (Some(l), Some(r)) = (self.locals.get(p.local), self.remotes.get(p.remote)) else {
                continue;
            };
            let f = (l.foundation.clone(), r.foundation.clone());
            if p.state == State::Frozen && l.component == 1 && !seen.contains(&f) {
                p.state = State::Waiting;
                seen.push(f);
            }
        }
        self.apply_restrictions();
    }

    /// A fresh transaction ID; IDs still in use (also by their low 96 bits, which identify the
    /// RFC 5389 duplicate) are drawn again.
    fn transaction_id(&mut self) -> [u8; 16] {
        let mut t = [0u8; 16];
        for _ in 0..8 {
            (self.random)(&mut t);
            if !self
                .transactions
                .keys()
                .any(|k| k.get(4..16) == t.get(4..16))
            {
                break;
            }
        }
        t
    }

    fn integrity_key(&self, outgoing: bool) -> Vec<u8> {
        // Short-term credentials (ice-19 §7.1.1.3): requests we send and responses to them use
        // the peer's password; requests we receive and our responses use ours.
        if outgoing {
            self.remote_pwd.as_bytes().to_vec()
        } else {
            self.local_pwd.as_bytes().to_vec()
        }
    }

    /// Encodes a message in one format with MI and FINGERPRINT.
    fn seal(&self, m: &Message, key: &[u8]) -> Option<Vec<u8>> {
        let raw = m.encode().ok()?;
        let integrity = match m.format() {
            stun::Format::Rfc5389 => Integrity::Rfc5389(key),
            stun::Format::Legacy => Integrity::LegacySha1(key),
        };
        stun::with_fingerprint(stun::with_integrity(raw, integrity).ok()?).ok()
    }

    fn request(&mut self, pair: usize, purpose: Purpose) -> Option<(Vec<Vec<u8>>, [u8; 16])> {
        let p = self.pairs.get(pair)?.clone();
        let l = self.locals.get(p.local)?.clone();
        let tid = self.transaction_id();
        let formats: Vec<stun::Format> = match (purpose, self.format) {
            // Consent requests always use RFC 5389 (§3.1.6.5).
            (Purpose::Consent, _) | (_, PeerFormat::Rfc5389) => vec![stun::Format::Rfc5389],
            (_, PeerFormat::Legacy) => vec![stun::Format::Legacy],
            // Unknown: STUN-02 plus an RFC 5389 duplicate (§3.1.5.2, IC-03).
            (_, PeerFormat::Unknown) => vec![stun::Format::Legacy, stun::Format::Rfc5389],
        };
        let prflx_priority = commscraft_ice::candidate_priority(
            Kind::PeerReflexive.preference(),
            ((l.priority >> 8) & 0xffff) as u16,
            l.component,
        );
        let key = self.integrity_key(true);
        let mut wires = Vec::new();
        for f in formats {
            let transaction = match f {
                stun::Format::Legacy => tid,
                stun::Format::Rfc5389 => {
                    let mut r = [0u8; 12];
                    r.copy_from_slice(tid.get(4..16).unwrap_or(&[0; 12]));
                    Message::rfc5389_transaction(r)
                }
            };
            let mut m = Message::new(BINDING_REQUEST, transaction);
            m.push(
                stun::USERNAME,
                format!("{}:{}", self.remote_ufrag, self.local_ufrag).into_bytes(),
            );
            m.push(stun::PRIORITY, prflx_priority.to_be_bytes().to_vec());
            if self.controlling {
                m.push(stun::ICE_CONTROLLING, self.tie_breaker.to_vec());
                if purpose == Purpose::Nomination {
                    m.push(stun::USE_CANDIDATE, Vec::new());
                }
            } else {
                m.push(stun::ICE_CONTROLLED, self.tie_breaker.to_vec());
            }
            if purpose != Purpose::Consent && !self.rfc8445 {
                // CANDIDATE-IDENTIFIER: foundation, NUL-padded to 4 octets (§2.2.2.1).
                let mut v = l.foundation.as_bytes().to_vec();
                v.resize(v.len().div_ceil(4) * 4, 0);
                m.push(stun::CANDIDATE_IDENTIFIER, v);
            }
            if !self.rfc8445 {
                m.push(
                    stun::IMPLEMENTATION_VERSION,
                    OUR_IMPLEMENTATION_VERSION.to_be_bytes().to_vec(),
                );
            }
            wires.push(self.seal(&m, &key)?);
        }
        Some((wires, tid))
    }

    fn send_check(&mut self, pair: usize, purpose: Purpose, now: u64, out: &mut Vec<Transmit>) {
        let Some((wires, tid)) = self.request(pair, purpose) else {
            return;
        };
        let (Some(p), Some(_)) = (self.pairs.get_mut(pair), Some(())) else {
            return;
        };
        if purpose == Purpose::Check || purpose == Purpose::Nomination {
            p.state = State::InProgress;
        }
        let (local, remote) = (p.local, p.remote);
        let Some(to) = self.remotes.get(remote).map(|r| r.address) else {
            return;
        };
        for w in &wires {
            out.push(Transmit {
                local,
                to,
                data: w.clone(),
            });
        }
        self.last_sent = now;
        let rto = self.rto();
        // Both formats share the 96 low bits; the key is the legacy 128-bit ID.
        self.transactions.insert(
            tid,
            Transaction {
                pair,
                purpose,
                attempts: 1,
                next: now + rto,
                wire: wires,
            },
        );
    }

    /// Consent from authenticated media of the peer on the selected path (design, for the
    /// application sharing stream: the Windows sharer answers no consent check after it
    /// nominated the pair, observed in the lab, but sends SRTCP reports on the TCP connection it
    /// opened itself – an authenticated packet on that path shows the same will to receive as
    /// a consent response, RFC 7675 §1).
    pub fn refresh_consent(&mut self, now: u64) {
        if self.selected.is_some() {
            self.consent_deadline = Some(now + CONSENT_TIMEOUT_MS);
        }
    }

    /// Note that media went out (resets the keep-alive timer, IC-05).
    pub fn on_media_sent(&mut self, now: u64) {
        self.last_sent = now;
    }

    /// Timers: checks, retransmissions, nomination, keep-alive and consent. `now` in milliseconds.
    pub fn on_tick(&mut self, now: u64) -> (Vec<Transmit>, Vec<Event>) {
        let mut out = Vec::new();
        let mut events = Vec::new();
        if self.done && self.selected.is_none() {
            return (out, events);
        }
        // Retransmissions.
        let due: Vec<[u8; 16]> = self
            .transactions
            .iter()
            .filter(|(_, t)| now >= t.next)
            .map(|(k, _)| *k)
            .collect();
        let rto = self.rto();
        for k in due {
            let Some(t) = self.transactions.get_mut(&k) else {
                continue;
            };
            if t.attempts >= MAX_ATTEMPTS {
                let (pair, purpose) = (t.pair, t.purpose);
                self.transactions.remove(&k);
                if purpose != Purpose::Consent {
                    if let Some(p) = self.pairs.get_mut(pair) {
                        if p.state == State::InProgress {
                            p.state = State::Failed;
                        }
                    }
                }
                continue;
            }
            t.attempts += 1;
            t.next = now + (rto << t.attempts.min(6));
            let (pair, wire) = (t.pair, t.wire.clone());
            if let Some((local, to)) = self.endpoints(pair) {
                for w in wire {
                    out.push(Transmit { local, to, data: w });
                }
            }
        }
        if self.selected.is_none() {
            self.run_checks(now, &mut out, &mut events);
        } else {
            self.run_keepalive(now, &mut out, &mut events);
        }
        (out, events)
    }

    fn endpoints(&self, pair: usize) -> Option<(usize, SocketAddr)> {
        let p = self.pairs.get(pair)?;
        Some((p.local, self.remotes.get(p.remote)?.address))
    }

    fn run_checks(&mut self, now: u64, out: &mut Vec<Transmit>, events: &mut Vec<Event>) {
        if let Some(d) = self.nomination_deadline {
            if now >= d {
                self.done = true;
                events.push(Event::Failed("nomination checks did not complete"));
                return;
            }
            // The controlled agent still answers USE-CANDIDATE with triggered checks; the
            // controlling one too, for a pair learned late (RTCP over a TCP connection the peer
            // opened, [MS-ICE2] §3.1.4.8.1.3), which it then nominates as RTCP partner.
            if now >= self.next_check && !self.triggered.is_empty() {
                self.next_check = now + TA_MS;
                let i = self.triggered.remove(0);
                self.send_check(i, Purpose::Check, now, out);
            }
            if self.controlling {
                if let Some((rtp, Some(rtcp))) = self.best() {
                    let rtp_nominated = self.pairs.get(rtp).is_some_and(|p| p.nominated)
                        || self
                            .transactions
                            .values()
                            .any(|t| t.pair == rtp && t.purpose == Purpose::Nomination);
                    let rtcp_pending = self.pairs.get(rtcp).is_some_and(|p| p.nominated)
                        || self
                            .transactions
                            .values()
                            .any(|t| t.pair == rtcp && t.purpose == Purpose::Nomination);
                    if rtp_nominated && !rtcp_pending {
                        self.send_check(rtcp, Purpose::Nomination, now, out);
                    }
                }
            }
            return;
        }
        if self.check_deadline.is_some_and(|d| now >= d) {
            self.check_deadline = None;
            if self.controlling {
                self.nominate(now, out, events);
            } else {
                // The controlled agent stops checking and waits for USE-CANDIDATE.
                self.nomination_deadline = Some(now + NOMINATION_MS);
            }
            return;
        }
        if self.check_deadline.is_none() || now < self.next_check {
            return;
        }
        self.next_check = now + TA_MS;
        let next = if self.triggered.is_empty() {
            self.pairs
                .iter()
                .position(|p| p.state == State::Waiting)
                .or_else(|| self.pairs.iter().position(|p| p.state == State::Frozen))
        } else {
            Some(self.triggered.remove(0))
        };
        if let Some(i) = next {
            self.send_check(i, Purpose::Check, now, out);
        }
        // All pairs done: end the phase early.
        if self
            .pairs
            .iter()
            .all(|p| matches!(p.state, State::Succeeded | State::Failed))
            && !self.pairs.is_empty()
            && self.triggered.is_empty()
            && self.transactions.is_empty()
        {
            self.check_deadline = Some(now);
        }
    }

    /// The best succeeded RTP pair and its RTCP partner (same local and remote foundations).
    fn best(&self) -> Option<(usize, Option<usize>)> {
        let rtp = self.pairs.iter().position(|p| {
            p.state == State::Succeeded
                && self.locals.get(p.local).is_some_and(|l| l.component == 1)
        })?;
        let p = self.pairs.get(rtp)?;
        let (lf, rf) = (
            self.locals.get(p.local)?.foundation.clone(),
            self.remotes.get(p.remote)?.foundation.clone(),
        );
        let rtcp = self.pairs.iter().position(|q| {
            q.state == State::Succeeded
                && self
                    .locals
                    .get(q.local)
                    .is_some_and(|l| l.component == 2 && l.foundation == lf)
                && self
                    .remotes
                    .get(q.remote)
                    .is_some_and(|r| r.foundation == rf)
        });
        Some((rtp, rtcp))
    }

    /// Regular nomination on the best valid pair (§3.1.4.8.2.6, ice-19 §8.1.1.1).
    fn nominate(&mut self, now: u64, out: &mut Vec<Transmit>, events: &mut Vec<Event>) {
        match self.best() {
            None => {
                self.done = true;
                events.push(Event::Failed("no valid candidate pair"));
            }
            Some((rtp, rtcp)) => {
                self.nomination_deadline = Some(now + NOMINATION_MS);
                self.transactions
                    .retain(|_, t| t.purpose == Purpose::Consent);
                for pair in std::iter::once(rtp).chain(rtcp) {
                    self.send_check(pair, Purpose::Nomination, now, out);
                }
            }
        }
    }

    fn check_selection(&mut self, events: &mut Vec<Event>) {
        if self.selected.is_some() {
            return;
        }
        let nominated = |c: u8| {
            self.pairs.iter().position(|p| {
                p.nominated
                    && p.state == State::Succeeded
                    && self.locals.get(p.local).is_some_and(|l| l.component == c)
            })
        };
        let Some(rtp) = nominated(1) else { return };
        let rtcp = nominated(2);
        let remote_has_rtcp = self.remotes.iter().any(|r| r.component == 2);
        // Over TCP, RTP and RTCP share the connection ([MS-ICE2] §3.1.4.8.1.3: "MUST multiplex
        // RTP and RTCP on the same port"); the Windows client checks only component 1 there
        // (observed in the lab), so the RTP pair carries RTCP too.
        let over_tcp = self
            .pairs
            .get(rtp)
            .and_then(|p| self.locals.get(p.local))
            .is_some_and(|l| l.transport != Transport::Udp);
        if remote_has_rtcp && rtcp.is_none() && !over_tcp {
            return;
        }
        let (Some(a), b) = (self.endpoints(rtp), rtcp.and_then(|r| self.endpoints(r))) else {
            return;
        };
        self.selected = Some((rtp, rtcp));
        self.nomination_deadline = None;
        self.done = true;
        events.push(Event::Selected { rtp: a, rtcp: b });
    }

    fn run_keepalive(&mut self, now: u64, out: &mut Vec<Transmit>, events: &mut Vec<Event>) {
        let Some((rtp, _)) = self.selected else {
            return;
        };
        if self.format == PeerFormat::Rfc5389 {
            // Consent freshness (§3.1.6.5, from SfB 2016).
            if self.consent_deadline.is_none() {
                self.consent_deadline = Some(now + CONSENT_TIMEOUT_MS);
            }
            if self.consent_deadline.is_some_and(|d| now >= d) {
                self.consent_deadline = None;
                self.selected = None;
                events.push(Event::Failed("consent lost"));
                return;
            }
            if now >= self.consent_next {
                self.consent_next = now + self.consent_interval();
                self.send_check(rtp, Purpose::Consent, now, out);
            }
        } else if now.saturating_sub(self.last_sent) >= KEEPALIVE_MS {
            // ICE keep-alive: Binding Request with MESSAGE-INTEGRITY only (§2.2.3, IC-05).
            let tid = self.transaction_id();
            let m = Message::new(BINDING_REQUEST, tid);
            let key = self.integrity_key(true);
            if let (Some(w), Some((local, to))) = (
                m.encode()
                    .ok()
                    .and_then(|raw| stun::with_integrity(raw, Integrity::LegacySha1(&key)).ok()),
                self.endpoints(rtp),
            ) {
                out.push(Transmit { local, to, data: w });
                self.last_sent = now;
            }
        }
    }

    /// A STUN packet received on local candidate `local` from `from`. Non-STUN data must not be
    /// passed here (first two bits 0 and a plausible length decide, the adapter checks).
    pub fn on_stun(
        &mut self,
        local: usize,
        from: SocketAddr,
        p: &[u8],
        now: u64,
    ) -> (Vec<Transmit>, Vec<Event>) {
        let mut out = Vec::new();
        let mut events = Vec::new();
        let Ok(m) = Message::decode(p) else {
            return (out, events);
        };
        match m.kind {
            BINDING_REQUEST => self.on_request(local, from, p, &m, now, &mut out, &mut events),
            BINDING_RESPONSE | BINDING_ERROR => {
                self.on_response(local, from, p, &m, now, &mut out, &mut events)
            }
            _ => {}
        }
        (out, events)
    }

    fn learn_format(&mut self, m: &Message) {
        if self.format != PeerFormat::Unknown {
            return;
        }
        let v = m
            .get(stun::IMPLEMENTATION_VERSION)
            .and_then(|v| <[u8; 4]>::try_from(v).ok())
            .map(u32::from_be_bytes);
        // §3.1.5.2: ≥ 3 or missing ⇒ RFC 5389; < 3 ⇒ STUN-02.
        self.format = match v {
            Some(v) if v < 3 => PeerFormat::Legacy,
            _ => PeerFormat::Rfc5389,
        };
    }

    #[allow(clippy::too_many_arguments)]
    fn on_request(
        &mut self,
        local: usize,
        from: SocketAddr,
        p: &[u8],
        m: &Message,
        now: u64,
        out: &mut Vec<Transmit>,
        events: &mut Vec<Event>,
    ) {
        // §3.1.5.2.2: USERNAME "ourUfrag:…" and FINGERPRINT required, else discard.
        let Some(user) = m.get(stun::USERNAME).map(|u| u.to_vec()) else {
            return;
        };
        let ours = user
            .split(|b| *b == b':')
            .next()
            .is_some_and(|first| first == self.local_ufrag.as_bytes());
        if !ours || stun::verify_fingerprint(p).is_err() || self.locals.get(local).is_none() {
            return;
        }
        // RFC 8445 mode: RFC 5389 STUN only (§7.2.2, RFC 5389); the 2007 format is discarded.
        if self.rfc8445 && m.format() != stun::Format::Rfc5389 {
            return;
        }
        let key = self.integrity_key(false);
        let integrity = match m.format() {
            stun::Format::Rfc5389 => Integrity::Rfc5389(&key),
            stun::Format::Legacy => Integrity::LegacySha1(&key),
        };
        let error = if m.get(stun::MESSAGE_INTEGRITY).is_none() {
            Some(401)
        } else if stun::verify_integrity(p, integrity).is_err() {
            Some(431)
        } else {
            None
        };
        let mut r = Message::new(
            if error.is_some() {
                BINDING_ERROR
            } else {
                BINDING_RESPONSE
            },
            m.transaction,
        );
        if let Some(code) = error {
            r.push(
                stun::ERROR_CODE,
                stun::encode_error(
                    code,
                    if code == 401 {
                        "Unauthorized"
                    } else {
                        "Integrity Check Failure"
                    },
                ),
            );
            r.push(stun::USERNAME, user);
            if let Ok(w) = r.encode() {
                out.push(Transmit {
                    local,
                    to: from,
                    data: w,
                });
            }
            return;
        }
        // [MS-ICE2BWM] §3.1.5.2.1: requests on refused candidates get 274/275. A sender not yet
        // known is peer-reflexive and belongs to the peer's site.
        let component = self.locals.get(local).map_or(1, |l| l.component);
        let remote_blocked = match self
            .remotes
            .iter()
            .position(|r| r.address == from && r.component == component)
        {
            Some(ri) => self.blocked_remote(ri),
            None => self.restrictions.remote_site,
        };
        let policy_error = if remote_blocked {
            Some((274, "Disable Candidate"))
        } else if self.blocked_local(local) {
            Some((275, "Disable Candidate Pair"))
        } else {
            None
        };
        if let Some((code, reason)) = policy_error {
            let mut e = Message::new(BINDING_ERROR, m.transaction);
            e.push(stun::ERROR_CODE, stun::encode_error(code, reason));
            e.push(stun::USERNAME, user);
            if !self.rfc8445 {
                e.push(
                    stun::IMPLEMENTATION_VERSION,
                    OUR_IMPLEMENTATION_VERSION.to_be_bytes().to_vec(),
                );
            }
            if let Some(w) = self.seal(&e, &key) {
                out.push(Transmit {
                    local,
                    to: from,
                    data: w,
                });
            }
            return;
        }
        // RFC 8445 §7.3.1.1 (ice-19 §7.2.1.1): a role conflict – both controlling or both
        // controlled – is resolved by the tie-breaker: the larger one keeps the controlling role.
        // Either we switch, or the peer gets 487 Role Conflict and switches.
        let theirs = |a| {
            m.get(a)
                .and_then(|v| <[u8; 8]>::try_from(v).ok())
                .map(u64::from_be_bytes)
        };
        let ours_tb = u64::from_be_bytes(self.tie_breaker);
        let conflict = if self.controlling {
            theirs(stun::ICE_CONTROLLING).map(|t| ours_tb >= t)
        } else {
            theirs(stun::ICE_CONTROLLED).map(|t| ours_tb < t)
        };
        match conflict {
            // We keep our role; the peer must switch.
            Some(true) => {
                let mut e = Message::new(BINDING_ERROR, m.transaction);
                e.push(stun::ERROR_CODE, stun::encode_error(487, "Role Conflict"));
                e.push(stun::USERNAME, user);
                if !self.rfc8445 {
                    e.push(
                        stun::IMPLEMENTATION_VERSION,
                        OUR_IMPLEMENTATION_VERSION.to_be_bytes().to_vec(),
                    );
                }
                if let Some(w) = self.seal(&e, &key) {
                    out.push(Transmit {
                        local,
                        to: from,
                        data: w,
                    });
                }
                return;
            }
            Some(false) => self.switch_role(),
            None => {}
        }
        self.learn_format(m);
        // §3.1.5.2.3: XOR-MAPPED-ADDRESS (0x0020), USERNAME, MI, IMPLEMENTATION-VERSION; plus
        // FINGERPRINT, which the receiver requires (§3.1.5.3.1, K-IC-2).
        r.push(
            stun::XOR_MAPPED_ADDRESS,
            stun::encode_xor_address(from, &m.transaction),
        );
        r.push(stun::USERNAME, user);
        if !self.rfc8445 {
            r.push(
                stun::IMPLEMENTATION_VERSION,
                OUR_IMPLEMENTATION_VERSION.to_be_bytes().to_vec(),
            );
        }
        if let Some(w) = self.seal(&r, &key) {
            out.push(Transmit {
                local,
                to: from,
                data: w,
            });
        }
        if self.check_deadline.is_some() && !self.shortened && !self.rfc8445 {
            // IC-06: after the first request (and response) of the peer, 5 s remain.
            self.shortened = true;
            self.check_deadline = Some(now + CHECK_PHASE_AFTER_PEER_MS);
        }
        if self.remote_pwd.is_empty() {
            return; // Candidates not yet known (§3.1.5.2.1): answered, no checks.
        }
        // ice-19 §7.2.1.3/§7.2.1.4: learn a peer-reflexive remote candidate, triggered check.
        let component = self.locals.get(local).map_or(1, |l| l.component);
        let priority = m
            .get(stun::PRIORITY)
            .and_then(|v| <[u8; 4]>::try_from(v).ok())
            .map(u32::from_be_bytes)
            .unwrap_or(0);
        let known = self
            .remotes
            .iter()
            .position(|r| r.address == from && r.component == component);
        let ri = match known {
            Some(i) => i,
            None if self.remotes.len() < MAX_CANDIDATES && self.usable(from) => {
                // ice-19 §7.2.1.3: the same address gives the same foundation, so the RTP and
                // RTCP candidates learned over one TCP connection pair up (`best`).
                let f = self
                    .remotes
                    .iter()
                    .find(|r| r.address == from && r.kind == Kind::PeerReflexive)
                    .map(|r| r.foundation.clone())
                    .unwrap_or_else(|| format!("prflx{}", self.remotes.len()));
                // The peer's end of the connection has the opposite TCP role.
                let transport = match self.locals.get(local).map(|l| l.transport) {
                    Some(Transport::TcpPassive) => Transport::TcpActive,
                    Some(Transport::TcpActive) => Transport::TcpPassive,
                    _ => Transport::Udp,
                };
                self.add_remote(Remote {
                    foundation: f,
                    component,
                    kind: Kind::PeerReflexive,
                    transport,
                    address: from,
                    priority,
                })
            }
            None => return,
        };
        let pi = match self
            .pairs
            .iter()
            .position(|q| q.local == local && q.remote == ri)
        {
            Some(i) => i,
            None if self.pairs.len() < MAX_PAIRS => {
                let (Some(l), Some(rc)) = (self.locals.get(local), self.remotes.get(ri)) else {
                    return;
                };
                let priority = self.pair_prio(l, rc);
                self.pairs.push(Pair {
                    local,
                    remote: ri,
                    priority,
                    state: State::Waiting,
                    nominated: false,
                    use_candidate_received: false,
                });
                self.pairs.len() - 1
            }
            None => return,
        };
        let use_candidate = m.get(stun::USE_CANDIDATE).is_some();
        if let Some(pair) = self.pairs.get_mut(pi) {
            if use_candidate && !self.controlling {
                pair.use_candidate_received = true;
                if pair.state == State::Succeeded {
                    pair.nominated = true;
                }
            }
            if !matches!(pair.state, State::Succeeded | State::InProgress)
                && self.selected.is_none()
                && !self.triggered.contains(&pi)
            {
                pair.state = State::Waiting;
                self.triggered.push(pi);
            }
        }
        self.check_selection(events);
    }

    #[allow(clippy::too_many_arguments)]
    fn on_response(
        &mut self,
        local: usize,
        from: SocketAddr,
        p: &[u8],
        m: &Message,
        now: u64,
        out: &mut Vec<Transmit>,
        events: &mut Vec<Event>,
    ) {
        // Correlate by transaction ID (legacy: all 128 bits; RFC 5389: the 96 low bits).
        let key_id = match m.format() {
            stun::Format::Legacy => Some(m.transaction),
            stun::Format::Rfc5389 => self
                .transactions
                .keys()
                .find(|k| k.get(4..16) == m.transaction.get(4..16))
                .copied(),
        };
        let Some(key_id) = key_id else { return };
        let Some(t) = self.transactions.get(&key_id).cloned() else {
            return;
        };
        // ice-19 §7.1.2.1: symmetric addresses only.
        if self.endpoints(t.pair) != Some((local, from)) {
            return;
        }
        // §3.1.5.3.1 validation.
        let pw = self.integrity_key(true);
        let integrity = match m.format() {
            stun::Format::Rfc5389 => Integrity::Rfc5389(&pw),
            stun::Format::Legacy => Integrity::LegacySha1(&pw),
        };
        if stun::verify_fingerprint(p).is_err() || stun::verify_integrity(p, integrity).is_err() {
            return;
        }
        // A success response without a usable XOR-MAPPED-ADDRESS is discarded before the
        // transaction is touched, so a forged answer cannot cancel the genuine one.
        if m.kind == BINDING_RESPONSE
            && !m
                .get(stun::XOR_MAPPED_ADDRESS)
                .and_then(|v| stun::decode_xor_address(v, &m.transaction).ok())
                .is_some_and(|a| self.plausible_mapped(a))
        {
            return;
        }
        self.learn_format(m);
        self.transactions.remove(&key_id);
        if t.purpose == Purpose::Consent {
            if m.kind == BINDING_RESPONSE {
                self.consent_deadline = Some(now + CONSENT_TIMEOUT_MS);
            }
            return;
        }
        if m.kind == BINDING_ERROR {
            let code = m
                .get(stun::ERROR_CODE)
                .and_then(|v| stun::decode_error(v).ok())
                .map_or(0, |(c, _)| c);
            let Some(pair) = self.pairs.get_mut(t.pair) else {
                return;
            };
            if pair.state == State::Succeeded {
                return;
            }
            match code {
                // ice-19 §7.1.2.1, RFC 8445 §7.2.5.1: role conflict – switch role (the pair
                // priorities follow) and retry.
                487 => {
                    pair.state = State::Waiting;
                    self.triggered.push(t.pair);
                    self.switch_role();
                    // RFC 8445 §7.2.5.1: "The agent MUST change the tiebreaker value."
                    let mut tb = [0u8; 8];
                    (self.random)(&mut tb);
                    self.tie_breaker = tb;
                }
                401 | 430 | 431 | 432 | 500 => {
                    pair.state = State::Waiting;
                    self.triggered.push(t.pair);
                }
                // [MS-ICE2BWM] §3.1.5.2.2: 274 fails every pair of this local candidate.
                274 => {
                    let local = pair.local;
                    for q in self.pairs.iter_mut().filter(|q| q.local == local) {
                        if q.state != State::Succeeded {
                            q.state = State::Failed;
                        }
                    }
                }
                _ => pair.state = State::Failed,
            }
            return;
        }
        // A different mapped address would reveal a peer-reflexive local candidate (ice-19
        // §7.1.2.2.1); the pair stays valid on its base, which is what we send from.
        let Some(pair) = self.pairs.get_mut(t.pair) else {
            return;
        };
        pair.state = State::Succeeded;
        if t.purpose == Purpose::Nomination || (!self.controlling && pair.use_candidate_received) {
            pair.nominated = true;
        }
        let (lf, rf) = match (self.locals.get(pair.local), self.remotes.get(pair.remote)) {
            (Some(l), Some(r)) => (l.foundation.clone(), r.foundation.clone()),
            _ => return,
        };
        // ice-19 §7.1.2.2.3: unfreeze pairs with the same foundation.
        for q in self.pairs.iter_mut() {
            if q.state == State::Frozen
                && self.locals.get(q.local).is_some_and(|l| l.foundation == lf)
                && self
                    .remotes
                    .get(q.remote)
                    .is_some_and(|r| r.foundation == rf)
            {
                q.state = State::Waiting;
            }
        }
        if self.check_deadline.is_some() && !self.shortened && !self.rfc8445 {
            self.shortened = true;
            self.check_deadline = Some(now + CHECK_PHASE_AFTER_PEER_MS);
        }
        if !self.usable_sent {
            if let Some((rtp, _)) = self.best() {
                if let Some((l, r)) = self.endpoints(rtp) {
                    self.usable_sent = true;
                    events.push(Event::Usable {
                        local: l,
                        remote: r,
                    });
                }
            }
        }
        let _ = out;
        self.check_selection(events);
    }
}

#[cfg(test)]
mod tests;
