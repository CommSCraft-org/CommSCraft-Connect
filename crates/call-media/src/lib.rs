//! The network side of a call's media (L2 adapter): UDP sockets for the host candidates, MS-TURN
//! allocations on the A/V Edge over UDP and over TCP (port 443, pseudo-TLS), the ICE agent, and
//! the audio media core. The caller drives it every few milliseconds with [`CallMedia::poll`],
//! feeds captured frames and takes frames for the speaker; devices (ALSA) stay outside.
//!
//! Evidence: OCS-UC12 ([MS-OCSPROT] §2.5.12, pp. 38–41); IC-07, IC-09 (peer without ICE: media to
//! the default address), IC-10/IC-11 and [MS-ICE2] §3.1.4.8.1.3 (regular mode: TCP relayed
//! candidates advertised as active and passive, RTP and RTCP on the same address and port);
//! TU-02/TU-04 (pseudo-TLS, TCP framing), TU-24/TU-25 (Send until the active destination is set);
//! draft-rosenberg-midcom-turn-08 §8.6–8.10 (TCP relay: Send opens the connection to the peer,
//! incoming connections from permitted peers); draft-ietf-mmusic-ice-tcp-07 §4.2/§5 and RFC 4571
//! (STUN and RTP over a TCP stream with a 16-bit length prefix); AV-04 (relay ports); SD-45 (the
//! default candidate is never TCP).
//!
//! Security by design: all sockets are non-blocking and every receive is bounded (1500 octets per
//! datagram or frame, write buffer 64 KiB); relay sockets accept only the TURN server, the TCP
//! relay only a valid pseudo-TLS answer and well-formed frames (otherwise it is dropped);
//! RTP/RTCP only from known peer addresses; keys and ICE passwords come from the OS CSPRNG (fail
//! closed).

#![warn(missing_docs)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

use commscraft_ice_agent::{self as ice, Agent};
use commscraft_media::{self as media, Audio, Kind};
use commscraft_sdp as sdp;
use commscraft_turn as turn;
use commscraft_turn_bwm as turn_bwm;

mod bwm;
pub mod dtls;
pub use bwm::{audio_amount, video_amount, BwmConfig};

const MAX_DATAGRAM: usize = 1500;
const MAX_WRITE_BUFFER: usize = 64 * 1024;
const TCP_CONNECT_MS: u64 = 3000;

/// The quality figures of a call and its media path (see [`CallMedia::quality`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QualitySnapshot {
    /// The audio figures (jitter, loss, round trip, …).
    pub audio: media::CallQuality,
    /// The local address of the selected path.
    pub local: SocketAddr,
    /// The remote address of the selected path.
    pub remote: SocketAddr,
    /// Whether the path runs over TCP.
    pub tcp: bool,
    /// Whether the media are encrypted (SRTP).
    pub encrypted: bool,
    /// The SRTP keys came from a DTLS-SRTP handshake with the peer (SR-85), not from SIP.
    pub dtls_srtp: bool,
    /// The SRTP transform in use (SR-96), for the user to see how the media are protected.
    pub cipher: Option<&'static str>,
    /// The DTLS key exchange group (SR-97), e.g. `SecP384r1MLKEM1024`; none with SDES.
    pub key_exchange: Option<&'static str>,
    /// The selected local candidate is a relay (TURN) – the media goes through the A/V Edge.
    pub relayed: bool,
}

/// A media path: ICE local candidate index and remote address.
type Path = (usize, SocketAddr);
/// The first TURN Allocates per socket index, returned by [`CallMedia::prepare`].
pub type InitialAllocates = Vec<(usize, Vec<u8>)>;
/// Candidate gathering ends after 10 s (IC-06).
pub const GATHER_MS: u64 = 10_000;

/// Issue #484: whether `ip` is an address of this host, checked against all its interfaces at
/// the moment of asking: the OS lets a socket bind only to an address it owns. Where the system
/// also binds foreign addresses (`ip_nonlocal_bind` or similar: a documentation address binds
/// too), this check cannot tell and only the addresses we use count.
pub fn on_this_host(ip: IpAddr) -> bool {
    let ip = commscraft_ice::canonical(ip);
    let probe: IpAddr = match ip {
        IpAddr::V4(_) => IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
        IpAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
    };
    if UdpSocket::bind(SocketAddr::new(probe, 0)).is_ok() {
        return false;
    }
    UdpSocket::bind(SocketAddr::new(ip, 0)).is_ok()
}

/// OS CSPRNG; aborts if the OS cannot deliver randomness (never continue with predictable keys).
pub fn os_random(buf: &mut [u8]) {
    if getrandom::fill(buf).is_err() {
        std::process::abort();
    }
}

fn random_token(len: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut raw = vec![0u8; len];
    os_random(&mut raw);
    raw.iter()
        .map(|b| {
            char::from(
                *ALPHABET
                    .get(usize::from(*b) % ALPHABET.len())
                    .unwrap_or(&b'A'),
            )
        })
        .collect()
}

/// A relay to use, with credentials from MS-AVEDGEA (`udpPort` and `tcpPort`, AV-04).
pub struct Relay {
    /// The relay's UDP address.
    pub server: SocketAddr,
    /// The relay's TCP address (port 443), for networks that block UDP.
    pub tcp_server: Option<SocketAddr>,
    /// The TURN user name and password, Base64-decoded from MRAS (TU-30).
    pub username: Vec<u8>,
    /// The TURN password, wiped when dropped.
    pub password: zeroize::Zeroizing<Vec<u8>>,
    /// Ask the relay for IPv4 only: the A/V conferencing server of a meeting refuses an offer
    /// with IPv6 relayed candidates (lab: 488, ms-diagnostics 7014 "Invalid ICE transport
    /// candidates"; observed, inference that it is the IPv6 ones – IPv4 alone is accepted).
    pub ipv4_only: bool,
    /// The relay speaks TURN after RFC 8656 (a CommSCraft Core announces it in its
    /// `/.well-known/commscraft`): UDP allocations use it instead of MS-TURN (SR-86). Never set
    /// for Skype for Business; TCP relays stay MS-TURN.
    pub rfc8656: bool,
    /// TLS to `tcp_server` for an RFC 8656 relay (§3.1): the client's trust store and the
    /// relay's name from MRAS, checked against its certificate (SR-86). Without it, or without
    /// `rfc8656`, `tcp_server` is the MS-TURN TCP relay.
    pub tls: Option<RelayTls>,
}

/// TLS to an RFC 8656 relay: the verified client configuration (system trust store, TLS 1.3/1.2)
/// and the name its certificate must carry.
#[derive(Clone)]
pub struct RelayTls {
    /// The TLS configuration (the trust anchors of the SIP connection).
    pub config: std::sync::Arc<rustls::ClientConfig>,
    /// The name the relay's certificate must carry.
    pub name: rustls::pki_types::ServerName<'static>,
}

impl std::fmt::Debug for RelayTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayTls")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// The way to a relay: UDP datagrams, or one TLS-over-TCP stream (RFC 8656 §3.1) that carries
/// STUN and padded ChannelData messages (§12.5).
enum Link {
    Udp(UdpSocket),
    Tls(Box<TlsLink>),
}

/// A non-blocking TLS stream to a relay. Plaintext waits in `out` (whole messages, bounded)
/// until the handshake is done; a TLS or framing error ends the link (fail closed).
struct TlsLink {
    tcp: TcpStream,
    tls: rustls::ClientConnection,
    /// Plaintext not yet handed to TLS.
    out: Vec<u8>,
    /// Plaintext received, not yet a whole message.
    inbuf: Vec<u8>,
    failed: bool,
}

/// The largest unframed plaintext kept from a relay stream (one maximal message and a bit).
const MAX_TLS_INBUF: usize = 2 * (65_535 + 20);

impl Link {
    fn send(&mut self, w: &[u8], server: SocketAddr) {
        match self {
            Link::Udp(s) => {
                let _ = s.send_to(w, server);
            }
            Link::Tls(t) => t.send(w),
        }
    }

    fn is_tls(&self) -> bool {
        matches!(self, Link::Tls(_))
    }
}

impl TlsLink {
    /// Connects (blocking, 3 s) and starts the handshake; the rest runs in `flush` and `recv`.
    /// The certificate is verified against `tls.name` (never disabled).
    fn connect(server: SocketAddr, tls: &RelayTls) -> std::io::Result<Self> {
        let tcp = TcpStream::connect_timeout(&server, Duration::from_millis(TCP_CONNECT_MS))?;
        tcp.set_nodelay(true)?;
        tcp.set_nonblocking(true)?;
        let conn = rustls::ClientConnection::new(tls.config.clone(), tls.name.clone())
            .map_err(std::io::Error::other)?;
        let mut me = TlsLink {
            tcp,
            tls: conn,
            out: Vec::new(),
            inbuf: Vec::new(),
            failed: false,
        };
        me.flush();
        Ok(me)
    }

    /// One whole message; dropped when the buffer is full (as UDP would lose it), so the
    /// stream never carries part of a message.
    fn send(&mut self, w: &[u8]) {
        if !self.failed && self.out.len() + w.len() <= MAX_WRITE_BUFFER {
            self.out.extend_from_slice(w);
            self.flush();
        }
    }

    fn flush(&mut self) {
        for _ in 0..64 {
            if self.failed {
                return;
            }
            if !self.tls.is_handshaking() && !self.out.is_empty() {
                match self.tls.writer().write(&self.out) {
                    Ok(n) => {
                        self.out.drain(..n.min(self.out.len()));
                    }
                    Err(_) => {
                        self.failed = true;
                        return;
                    }
                }
            }
            if !self.tls.wants_write() {
                return;
            }
            match self.tls.write_tls(&mut self.tcp) {
                Ok(0) => self.failed = true,
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return,
                Err(_) => self.failed = true,
            }
        }
    }

    /// Reads what arrived and returns the whole messages.
    fn recv(&mut self) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        let mut chunk = [0u8; 4096];
        for _ in 0..16 {
            if self.failed {
                break;
            }
            match self.tls.read_tls(&mut self.tcp) {
                Ok(0) => self.failed = true,
                Ok(_) => {
                    if self.tls.process_new_packets().is_err() {
                        // The alert that tells the relay why (a refused certificate).
                        let _ = self.tls.write_tls(&mut self.tcp);
                        self.failed = true;
                        break;
                    }
                    loop {
                        match self.tls.reader().read(&mut chunk) {
                            Ok(0) => break,
                            Ok(n) => {
                                if self.inbuf.len() + n > MAX_TLS_INBUF {
                                    self.failed = true;
                                    break;
                                }
                                self.inbuf.extend_from_slice(chunk.get(..n).unwrap_or(&[]));
                            }
                            Err(_) => break,
                        }
                    }
                    self.cut(&mut frames);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => self.failed = true,
            }
        }
        // Handshake messages and plaintext that waited for it.
        self.flush();
        frames
    }

    fn cut(&mut self, frames: &mut Vec<Vec<u8>>) {
        while !self.failed {
            match turn::rfc8656::frame_len(&self.inbuf) {
                turn::rfc8656::Frame::Incomplete => break,
                turn::rfc8656::Frame::Invalid => self.failed = true,
                turn::rfc8656::Frame::Len(n) => {
                    frames.push(self.inbuf.drain(..n.min(self.inbuf.len())).collect());
                }
            }
        }
    }
}

/// The component a STUN binding request names in its PRIORITY attribute (0x0024): the low byte
/// of the priority is 256 − component (ice-19 §4.1.2.1). Bounded walk over the attributes.
fn stun_component(p: &[u8]) -> Option<u8> {
    let mut i = 20usize;
    for _ in 0..32 {
        let head = p.get(i..i + 4)?;
        let kind = u16::from_be_bytes([*head.first()?, *head.get(1)?]);
        let len = usize::from(u16::from_be_bytes([*head.get(2)?, *head.get(3)?]));
        if kind == 0x0024 && len == 4 {
            let low = *p.get(i + 7)?;
            return match 256 - u16::from(low) {
                c @ 1..=2 => Some(c as u8),
                _ => None,
            };
        }
        i = i.checked_add(4 + len.div_ceil(4) * 4)?;
    }
    None
}

/// RFC 4571 framing: 16-bit length, then the packet.
pub fn frame_4571(p: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(p.len() + 2);
    v.extend_from_slice(&(p.len().min(0xffff) as u16).to_be_bytes());
    v.extend_from_slice(p.get(..p.len().min(0xffff)).unwrap_or(&[]));
    v
}

/// RFC 4571 stream reassembly, bounded to [`MAX_DATAGRAM`] per packet.
#[derive(Debug, Default)]
pub struct Deframer4571 {
    buf: Vec<u8>,
}

/// A frame longer than 1500 octets on an RFC 4571 stream: the stream is dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OversizedFrame;

impl Deframer4571 {
    /// Complete packets of the stream so far.
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, OversizedFrame> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        while let Some(&[a, b]) = self.buf.get(..2).and_then(|s| <&[u8; 2]>::try_from(s).ok()) {
            let len = usize::from(u16::from_be_bytes([a, b]));
            if len > MAX_DATAGRAM {
                return Err(OversizedFrame);
            }
            let Some(p) = self.buf.get(2..2 + len).map(<[u8]>::to_vec) else {
                break;
            };
            self.buf.drain(..2 + len);
            out.push(p);
        }
        Ok(out)
    }
}

struct TcpRelay {
    stream: TcpStream,
    client: Box<turn::Client>,
    frames: turn::Deframer,
    out: Vec<u8>,
    allocated: Option<SocketAddr>,
    active: Option<SocketAddr>,
    failed: bool,
    peers: HashMap<SocketAddr, Deframer4571>,
}

impl TcpRelay {
    /// Media into the write buffer; dropped when the buffer is full, as UDP would lose it.
    fn queue_media(&mut self, w: &[u8]) {
        if !self.failed && self.out.len() + w.len() <= MAX_WRITE_BUFFER {
            self.out.extend_from_slice(w);
        }
    }

    /// TURN control messages: a stalled connection that cannot take them is given up (fail
    /// closed) instead of growing the buffer or silently skipping a protocol step (issue #42).
    fn queue_control(&mut self, w: &[u8]) {
        if self.failed {
            return;
        }
        if self.out.len() + w.len() > MAX_WRITE_BUFFER {
            self.failed = true;
            self.out.clear();
        } else {
            self.out.extend_from_slice(w);
        }
    }
}

/// One TCP connection of an active host candidate to a passive peer candidate (ice-tcp-07 §3,
/// IC-10): RFC 4571 framing in both directions (IC-03).
struct TcpConn {
    peer: SocketAddr,
    stream: Option<TcpStream>,
    frames: Deframer4571,
    out: Vec<u8>,
    failed: bool,
    /// The peer connected to our passive candidate.
    accepted: bool,
}

impl TcpConn {
    fn queue(&mut self, w: &[u8]) {
        if !self.failed && self.out.len() + w.len() <= MAX_WRITE_BUFFER {
            self.out.extend_from_slice(w);
        }
    }
}

/// The TCP host candidates of an application sharing stream (function 43: RDP runs over TCP
/// only, [MS-RTASPF] §1.7): the active one connects to the peer's passive candidates on demand,
/// the passive one takes the peer's connections. The Windows sharer gives up at once when it
/// finds no candidate to connect to (observed in the lab), so both are offered, as it does itself.
struct TcpHost {
    conns: Vec<TcpConn>,
    listener: Option<TcpListener>,
    /// The port our active candidate names: 9 for application sharing (ice-tcp-07 §4.1), any
    /// port outside 0–1023 for audio and video ([MS-ICE2] §3.1.4.8.1.3, MUST).
    active_port: u16,
    /// The artificial active server-reflexive candidate of the regular mode without a TCP TURN
    /// server ([MS-ICE2] §3.1.4.8.1.3.2, SHOULD): active only, no listener.
    artificial: bool,
}

/// Most TCP connections one active candidate opens (design: one per passive peer candidate).
const MAX_TCP_CONNS: usize = 8;

enum Socket {
    Host(UdpSocket),
    TcpHost(Box<TcpHost>),
    Relay {
        /// UDP to the relay, or a TLS stream (RFC 8656 §3.1) where UDP may be blocked.
        link: Link,
        server: SocketAddr,
        client: Box<turn::UdpClient>,
        allocated: Option<SocketAddr>,
        /// The IPv6 relay of a dual allocation (MS-Alternate Mapped Address, TU-15 version 4).
        allocated6: Option<SocketAddr>,
        active: Option<SocketAddr>,
        failed: bool,
    },
    Tcp(Box<TcpRelay>),
}

/// What the media of a call report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// ICE selected the pairs (controlling side: send the final offer now, IC-07).
    Selected,
    /// A DTMF digit received (RFC 4733).
    Dtmf(char),
    /// The media path failed (no valid pair, consent lost, …): the call should end.
    Failed(String),
    /// The peer sent RTCP BYE.
    PeerBye,
    /// Video: an access unit, a key frame or source request (function 28).
    Video(media::VideoEvent),
    /// Application sharing: RDP bytes that arrived in order (function 43).
    Data(Vec<u8>),
}

/// The media of one call stream: its sockets, ICE, the SRTP keys and the audio or data on top.
pub struct CallMedia {
    sockets: Vec<Socket>,
    /// ICE local candidate index → (socket index, transport).
    candidate_socket: Vec<(usize, ice::Transport)>,
    ufrag: String,
    pwd: String,
    key: sdp::Key,
    /// Our AEAD_AES_256_GCM key (RFC 7714 §14.1), offered before `key` at a CommSCraft Core
    /// that announces `media.srtp_gcm` (see [`CallMedia::enable_gcm`]).
    gcm_key: Option<sdp::Key>,
    ice: Option<Agent>,
    audio: Option<Audio>,
    /// The video core when this is the video stream of a call (function 28).
    video: Option<media::Video>,
    /// The data core when this is an application sharing stream (function 43).
    data: Option<media::data::Data>,
    /// Peer without ICE (IC-09): RTP/RTCP straight to the default addresses.
    direct: Option<(SocketAddr, SocketAddr)>,
    selected: Option<(Path, Option<Path>)>,
    usable: Option<Path>,
    /// The peer's ICE parameters and key of the running media (to compare a final answer with
    /// the early one).
    remote_ice: Option<sdp::Ice>,
    remote_key: Option<sdp::Key>,
    /// DTLS-SRTP (SR-85): our certificate, when offered, and the call's association.
    dtls_identity: Option<dtls::Identity>,
    /// ICE after RFC 8445 offered (`a=ice-options:ice2`; only at a CommSCraft Core).
    ice2: bool,
    /// Several sources on the audio stream (a selective forwarding unit, RFC 7667 §3.7).
    sources: bool,
    /// The forwarding unit's side: its terms are answered, the peer's packets kept.
    forwarding: bool,
    /// End to end (SR-104): the SFrame keys of the conference's last epochs (at most two),
    /// applied to every audio core of this stream; `None`: not end to end.
    e2ee: Option<Vec<commscraft_sframe::media::EpochKey>>,
    /// The video stream is a shared screen: end to end with the member's screen keys.
    screen: bool,
    /// A shared screen is viewed on the video stream (its estimate judges only loss).
    screen_view: bool,
    dtls: Option<dtls::Session>,
    /// Remote TCP-passive candidates (to know our role on a TCP relay connection).
    remote_passive: Vec<SocketAddr>,
    /// We put the call on hold (MS-SDPEXT §3.1.5.23).
    local_hold: bool,
    hold_music: bool,
    /// The peer's direction from the last offer or answer (hold, music on hold).
    remote_direction: sdp::Direction,
    /// Bandwidth management (call admission control), when the server enables it.
    bwm: Option<bwm::Bwm>,
    /// Video: the send bit rate the policy server reserved, as last passed to the encoder.
    video_cap: Option<u32>,
    /// Answers to bandwidth requests from the TURN clients: (socket, event).
    bac_events: Vec<(usize, turn::Event)>,
    local_ip: IpAddr,
    started: u64,
}

impl std::fmt::Debug for CallMedia {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallMedia")
            .field("sockets", &self.sockets.len())
            .field("selected", &self.selected)
            .finish_non_exhaustive()
    }
}

fn bind(ip: IpAddr) -> std::io::Result<UdpSocket> {
    let s = UdpSocket::bind(SocketAddr::new(ip, 0))?;
    s.set_nonblocking(true)?;
    Ok(s)
}

/// A host socket on a port from `ports` (inclusive): random tries, then the range in order –
/// for a media server behind a firewall that opens only that range.
fn bind_in(ip: IpAddr, ports: (u16, u16)) -> std::io::Result<UdpSocket> {
    let (lo, hi) = (ports.0.min(ports.1), ports.0.max(ports.1));
    let span = u32::from(hi - lo) + 1;
    let start = {
        let mut b = [0u8; 4];
        os_random(&mut b);
        u32::from_le_bytes(b) % span
    };
    for i in 0..span {
        let port = lo.saturating_add(u16::try_from((start + i) % span).unwrap_or(0));
        if port == 0 {
            continue;
        }
        if let Ok(s) = UdpSocket::bind(SocketAddr::new(ip, port)) {
            s.set_nonblocking(true)?;
            return Ok(s);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AddrInUse,
        "no free port in the media port range",
    ))
}

/// The UDP allocation's client: RFC 8656 where the server announced it, else MS-TURN.
fn udp_client(r: &Relay, stream: turn::Stream) -> turn::UdpClient {
    if !r.rfc8656 {
        return turn::UdpClient::Ms(turn_client(r, turn::Transport::Udp, stream));
    }
    let mut c = turn::UdpClient::Rfc(turn::rfc8656::Client::new(
        turn::Credentials {
            username: r.username.clone(),
            password: r.password.clone(),
        },
        Box::new(os_random),
    ));
    // RFC 8656 allocates one family (§7.1: IPv4 unless asked); IPv6 only when asked for.
    match std::env::var("COMMSCRAFT_RELAY_FAMILY").as_deref() {
        Ok("6") if !r.ipv4_only => c.set_family(Some(2)),
        _ => c.set_family(Some(1)),
    }
    c
}

fn turn_client(r: &Relay, transport: turn::Transport, stream: turn::Stream) -> turn::Client {
    let mut c = turn::Client::new(
        turn::Credentials {
            username: r.username.clone(),
            password: r.password.clone(),
        },
        transport,
        stream,
        Box::new(os_random),
    );
    // Diagnosis (lab tests): one address family only, `4` or `6`; by default both – IPv4
    // only for a meeting's media.
    match std::env::var("COMMSCRAFT_RELAY_FAMILY").as_deref() {
        Ok("4") => c.set_family(Some(1)),
        Ok("6") => c.set_family(Some(2)),
        _ if r.ipv4_only => c.set_family(Some(1)),
        _ => {}
    }
    c
}

/// TCP connection to the relay with the pseudo-TLS handshake (TU-02); blocking with timeouts.
fn connect_tcp_relay(server: SocketAddr, now: u64) -> std::io::Result<TcpStream> {
    let timeout = Duration::from_millis(TCP_CONNECT_MS);
    let mut s = TcpStream::connect_timeout(&server, timeout)?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    let mut random = [0u8; 28];
    os_random(&mut random);
    s.write_all(&turn::pseudo_tls_client_hello((now / 1000) as u32, random))?;
    let mut answer = [0u8; turn::PSEUDO_TLS_SERVER_HELLO_LEN];
    s.read_exact(&mut answer)?;
    if !turn::check_pseudo_tls_server_hello(&answer) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "pseudo-TLS answer",
        ));
    }
    s.set_nonblocking(true)?;
    s.set_nodelay(true)?;
    Ok(s)
}

impl CallMedia {
    /// Binds the host sockets (RTP, RTCP) and starts the TURN allocations: one per component over
    /// UDP, one over TCP (both components share it, §3.1.4.8.1.1).
    pub fn prepare(
        local_ip: IpAddr,
        relay: Option<&Relay>,
        now: u64,
    ) -> std::io::Result<(Self, InitialAllocates)> {
        Self::prepare_stream(local_ip, relay, turn::Stream::Audio, now)
    }

    /// As [`prepare`](Self::prepare) with the host sockets on ports of `ports` (inclusive) –
    /// for a media server whose firewall or container opens only that range.
    pub fn prepare_in(
        local_ip: IpAddr,
        relay: Option<&Relay>,
        ports: (u16, u16),
        now: u64,
    ) -> std::io::Result<(Self, InitialAllocates)> {
        let host = [bind_in(local_ip, ports)?, bind_in(local_ip, ports)?];
        Self::prepare_stream_on(local_ip, relay, turn::Stream::Audio, host, now)
    }

    /// The TCP-only mode of [MS-ICE2] §3.1.4.8.1.3.1 for an audio stream: one active and one
    /// passive TCP host candidate (MUST in this mode) and the TCP relay, no UDP. MS-SDPEXT
    /// §3.1.5.22.2 says audio SHOULD NOT offer passive TCP host candidates; the mode is only
    /// used on request, where UDP does not get through (K-IC-3 in the evidence). The m= line
    /// stays RTP/SAVP (§3.1.5.9: no TCP transport in the first offer); its address is the passive
    /// candidate (IC-07: the default candidate is TCP in this mode).
    pub fn prepare_tcp_only(
        local_ip: IpAddr,
        relay: Option<&Relay>,
        now: u64,
    ) -> std::io::Result<(Self, InitialAllocates)> {
        let (mut me, mut first) = Self::prepare_stream(local_ip, relay, turn::Stream::Audio, now)?;
        let listener = TcpListener::bind(SocketAddr::new(local_ip, 0))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let host = Socket::TcpHost(Box::new(TcpHost {
            conns: Vec::new(),
            listener: Some(listener),
            active_port: port,
            artificial: false,
        }));
        // Keep only the TCP relay; its pending first allocate keeps its new index (1).
        let tcp_relay: Vec<(usize, Socket)> = std::mem::take(&mut me.sockets)
            .into_iter()
            .enumerate()
            .filter(|(_, s)| matches!(s, Socket::Tcp(_)))
            .collect();
        first.retain(|(i, _)| tcp_relay.iter().any(|(j, _)| j == i));
        for (n, (old, _)) in tcp_relay.iter().enumerate() {
            for f in first.iter_mut().filter(|(i, _)| i == old) {
                f.0 = n + 1;
            }
        }
        me.sockets = std::iter::once(host)
            .chain(tcp_relay.into_iter().map(|(_, s)| s))
            .collect();
        Ok((me, first))
    }

    /// As [`prepare`](Self::prepare) for the video stream of a call (its own sockets, ICE and
    /// relay allocations – every media line has its own candidates, SD-66 without multiplexing).
    pub fn prepare_video(
        local_ip: IpAddr,
        relay: Option<&Relay>,
        now: u64,
    ) -> std::io::Result<(Self, InitialAllocates)> {
        Self::prepare_stream(local_ip, relay, turn::Stream::Video, now)
    }

    /// As [`prepare_video`](Self::prepare_video) with the host sockets in the port range
    /// `ports` (a media node behind a firewall).
    pub fn prepare_video_in(
        local_ip: IpAddr,
        relay: Option<&Relay>,
        ports: (u16, u16),
        now: u64,
    ) -> std::io::Result<(Self, InitialAllocates)> {
        let host = [bind_in(local_ip, ports)?, bind_in(local_ip, ports)?];
        Self::prepare_stream_on(local_ip, relay, turn::Stream::Video, host, now)
    }

    /// The stream of application sharing (function 43): only an active TCP host candidate (RDP
    /// runs over TCP only, [MS-RTASPF] §1.7; ice-tcp-07: active candidates carry port 9).
    pub fn prepare_data(local_ip: IpAddr, now: u64) -> std::io::Result<Self> {
        let (mut me, _) = Self::prepare_stream(local_ip, None, turn::Stream::Video, now)?;
        let listener = TcpListener::bind(SocketAddr::new(local_ip, 0))?;
        listener.set_nonblocking(true)?;
        me.sockets = vec![Socket::TcpHost(Box::new(TcpHost {
            conns: Vec::new(),
            listener: Some(listener),
            active_port: 9,
            artificial: false,
        }))];
        Ok(me)
    }

    fn prepare_stream(
        local_ip: IpAddr,
        relay: Option<&Relay>,
        stream: turn::Stream,
        now: u64,
    ) -> std::io::Result<(Self, InitialAllocates)> {
        let host = [bind(local_ip)?, bind(local_ip)?];
        Self::prepare_stream_on(local_ip, relay, stream, host, now)
    }

    fn prepare_stream_on(
        local_ip: IpAddr,
        relay: Option<&Relay>,
        stream: turn::Stream,
        host: [UdpSocket; 2],
        now: u64,
    ) -> std::io::Result<(Self, InitialAllocates)> {
        let [rtp, rtcp] = host;
        let mut sockets = vec![Socket::Host(rtp), Socket::Host(rtcp)];
        let mut first = Vec::new();
        if let Some(r) = relay {
            for _ in 0..2 {
                // The relay's family: an IPv6 relay from a client signed in over IPv4 binds the
                // unspecified IPv6 address (the system picks the source).
                let socket = bind(match (r.server.is_ipv4(), local_ip.is_ipv6()) {
                    (true, _) => IpAddr::from([0, 0, 0, 0]),
                    (false, true) => local_ip,
                    (false, false) => IpAddr::from([0u16; 8]),
                })?;
                let mut client = udp_client(r, stream);
                if let Some(w) = client.start(now) {
                    first.push((sockets.len(), w));
                }
                sockets.push(Socket::Relay {
                    link: Link::Udp(socket),
                    server: r.server,
                    client: Box::new(client),
                    allocated: None,
                    allocated6: None,
                    active: None,
                    failed: false,
                });
            }
            // RFC 8656 over TLS (§3.1) to the relay's TCP port, one per component, for networks
            // that block UDP: the relayed addresses are UDP all the same (SR-86). Optional too.
            if let (true, Some(tcp), Some(tls)) = (r.rfc8656, r.tcp_server, r.tls.as_ref()) {
                for _ in 0..2 {
                    let Ok(link) = TlsLink::connect(tcp, tls) else {
                        break;
                    };
                    let mut client = udp_client(r, stream);
                    client.set_stream();
                    let mut link = Link::Tls(Box::new(link));
                    if let Some(w) = client.start(now) {
                        link.send(&w, tcp);
                    }
                    sockets.push(Socket::Relay {
                        link,
                        server: tcp,
                        client: Box::new(client),
                        allocated: None,
                        allocated6: None,
                        active: None,
                        failed: false,
                    });
                }
            }
            // The MS-TURN TCP relay is optional: without it, calls still work over UDP. Not at
            // an RFC 8656 relay, whose TCP port speaks TLS.
            if let (false, Some(tcp)) = (r.rfc8656, r.tcp_server) {
                if let Ok(connection) = connect_tcp_relay(tcp, now) {
                    let mut client = turn_client(r, turn::Transport::Tcp, stream);
                    let mut out = Vec::new();
                    if let Some(w) = client.start(now) {
                        out.extend_from_slice(&w);
                    }
                    sockets.push(Socket::Tcp(Box::new(TcpRelay {
                        stream: connection,
                        client: Box::new(client),
                        frames: turn::Deframer::default(),
                        out,
                        allocated: None,
                        active: None,
                        failed: false,
                        peers: HashMap::new(),
                    })));
                }
            }
        }
        // [MS-ICE2] §3.1.4.8.1.3.2: without a TCP TURN server, an artificial active TCP
        // server-reflexive candidate on the address of a UDP host candidate (we gather no UDP
        // server-reflexive ones), so a peer with passive TCP candidates can still be reached.
        // Not for application sharing, which has its own TCP host candidates.
        if stream == turn::Stream::Audio && !sockets.iter().any(|s| matches!(s, Socket::Tcp(_))) {
            let port = match sockets.first() {
                Some(Socket::Host(h)) => h.local_addr().map(|a| a.port()).unwrap_or(0),
                _ => 0,
            };
            if port >= 1024 {
                sockets.push(Socket::TcpHost(Box::new(TcpHost {
                    conns: Vec::new(),
                    listener: None,
                    active_port: port,
                    artificial: true,
                })));
            }
        }
        let mut raw = [0u8; 30];
        os_random(&mut raw);
        let me = CallMedia {
            sockets,
            candidate_socket: Vec::new(),
            ufrag: random_token(8),
            pwd: random_token(24),
            key: sdp::Key::new(1, raw),
            gcm_key: None,
            ice: None,
            audio: None,
            video: None,
            data: None,
            direct: None,
            selected: None,
            usable: None,
            remote_passive: Vec::new(),
            remote_ice: None,
            remote_key: None,
            dtls_identity: None,
            ice2: false,
            sources: false,
            forwarding: false,
            e2ee: None,
            screen: false,
            screen_view: false,
            dtls: None,
            local_hold: false,
            hold_music: false,
            remote_direction: sdp::Direction::SendRecv,
            bwm: None,
            video_cap: None,
            bac_events: Vec::new(),
            local_ip,
            started: now,
        };
        Ok((me, first))
    }

    /// Sends the first UDP TURN Allocates returned by [`prepare`] (the TCP one is queued).
    pub fn send_initial(&mut self, first: InitialAllocates) {
        for (i, w) in first {
            if let Some(Socket::Relay { link, server, .. }) = self.sockets.get_mut(i) {
                link.send(&w, *server);
            }
        }
        self.flush_tcp();
    }

    /// Bandwidth management for this call (`enableBWPolicyCheck`, [MS-ICE2BWM]): call right
    /// after [`prepare`]; with the caller's candidates (callee) the check runs while gathering.
    pub fn enable_bandwidth_management(&mut self, cfg: BwmConfig) {
        self.bwm = Some(bwm::Bwm::new(cfg));
    }

    /// The policy server refused every path (BW-03): the call must not be offered or answered.
    pub fn bandwidth_blocked(&self) -> bool {
        self.bwm
            .as_ref()
            .and_then(|b| b.policy)
            .is_some_and(|p| p.blocked())
    }

    /// True when every relay allocation succeeded or failed (and the bandwidth check is done),
    /// or the gathering time is over.
    pub fn gathered(&self, now: u64) -> bool {
        now >= self.started + GATHER_MS
            || (self.sockets.iter().all(|s| match s {
                Socket::Host(_) | Socket::TcpHost(_) => true,
                Socket::Relay {
                    allocated, failed, ..
                } => allocated.is_some() || *failed,
                Socket::Tcp(t) => t.allocated.is_some() || t.failed,
            }) && !self.bwm.as_ref().is_some_and(|b| b.checking(now)))
    }

    /// Local relayed candidates are allowed by the bandwidth policy (BW-03: otherwise they are
    /// not offered).
    /// The relay sockets' state for a log: server, allocated address or failure; and whether
    /// the bandwidth policy allows relay candidates.
    fn relay_diagnosis(&self) -> String {
        let mut out = format!("relays (allowed by policy: {}):\n", self.relay_allowed());
        let mut any = false;
        for s in &self.sockets {
            match s {
                Socket::Relay {
                    link,
                    server,
                    allocated,
                    allocated6,
                    failed,
                    ..
                } => {
                    any = true;
                    let t = if link.is_tls() { "TLS" } else { "UDP" };
                    out.push_str(&format!(
                        "  {t} relay {server}: allocated {allocated:?} (IPv6 {allocated6:?}), failed {failed}\n"
                    ));
                }
                Socket::Tcp(t) => {
                    any = true;
                    out.push_str(&format!(
                        "  TCP relay {:?}: allocated {:?}, failed {}\n",
                        t.stream.peer_addr().ok(),
                        t.allocated,
                        t.failed
                    ));
                }
                Socket::Host(_) | Socket::TcpHost(_) => {}
            }
        }
        if !any {
            out.push_str("  none (no relay given to the media stream)\n");
        }
        out
    }

    fn relay_allowed(&self) -> bool {
        self.bwm
            .as_ref()
            .and_then(|b| b.policy)
            .is_none_or(|p| p.local_relay_ok())
    }

    fn host_address(&self, i: usize) -> Option<SocketAddr> {
        match self.sockets.get(i)? {
            Socket::Host(s) => s.local_addr().ok(),
            _ => None,
        }
    }

    /// The local candidates in ICE order (host RTP/RTCP, UDP relay RTP/RTCP, TCP relay active
    /// RTP/RTCP and passive RTP/RTCP on one address).
    fn candidates(&self) -> Vec<(usize, ice::Local)> {
        let mut out = Vec::new();
        let local = |foundation: &str, component: u8, transport, kind, a: SocketAddr, priority| {
            ice::Local {
                foundation: foundation.into(),
                component,
                transport,
                kind,
                address: a,
                base: a,
                priority,
            }
        };
        for (i, s) in self.sockets.iter().enumerate() {
            let component = if i % 2 == 0 { 1 } else { 2 };
            match s {
                Socket::Host(_) => {
                    if let Some(a) = self.host_address(i) {
                        let p = commscraft_ice::candidate_priority(126, 0xffff, component);
                        out.push((
                            i,
                            local("1", component, ice::Transport::Udp, ice::Kind::Host, a, p),
                        ));
                    }
                }
                Socket::Relay {
                    link,
                    allocated: Some(a),
                    allocated6,
                    ..
                } if self.relay_allowed() => {
                    // IE-05: relay UDP: type 0, local preference 15·2^12 + 7·2^9 (= 0xfe00).
                    // Reached over TLS (RFC 8656 §3.1): another base, so its own foundation, and
                    // a lower local preference, so a relay reached over UDP comes first (RFC 8445
                    // §5.1.2.1; design).
                    let (foundation, lp) = if link.is_tls() {
                        ("10", 0xf000)
                    } else {
                        ("3", 0xfe00)
                    };
                    let p = commscraft_ice::candidate_priority(0, lp, component);
                    out.push((
                        i,
                        local(
                            foundation,
                            component,
                            ice::Transport::Udp,
                            ice::Kind::Relayed,
                            *a,
                            p,
                        ),
                    ));
                    // The IPv6 relay of the same allocation: its own foundation (another base,
                    // ICE-19 §4.1.1.3) and a lower local preference, so that IPv4 stays first
                    // where both work (design).
                    if let Some(a6) = allocated6.filter(|x| x.is_ipv6() && Some(*x) != Some(*a)) {
                        let p = commscraft_ice::candidate_priority(0, 0xfc00, component);
                        out.push((
                            i,
                            local(
                                "9",
                                component,
                                ice::Transport::Udp,
                                ice::Kind::Relayed,
                                a6,
                                p,
                            ),
                        ));
                    }
                }
                Socket::Tcp(t) if self.relay_allowed() => {
                    if let Some(a) = t.allocated {
                        // IE-04/IE-05: TCP (6), active (5) / passive (2), type relay (0).
                        for (f, tr, dir) in [
                            ("4", ice::Transport::TcpActive, 5),
                            ("5", ice::Transport::TcpPassive, 2),
                        ] {
                            for c in [1u8, 2] {
                                let lp = commscraft_ice::tcp_local_preference(6, dir, 0);
                                let p = commscraft_ice::candidate_priority(0, lp, c);
                                out.push((i, local(f, c, tr, ice::Kind::Relayed, a, p)));
                            }
                        }
                    }
                }
                Socket::TcpHost(h) if h.artificial => {
                    // §3.1.4.8.1.3.2: active, server reflexive (type preference 100), RTP and RTCP
                    // on one address.
                    let a = SocketAddr::new(self.local_ip, h.active_port);
                    for c in [1u8, 2] {
                        let lp = commscraft_ice::tcp_local_preference(6, 5, 0);
                        let p = commscraft_ice::candidate_priority(100, lp, c);
                        out.push((
                            i,
                            local(
                                "8",
                                c,
                                ice::Transport::TcpActive,
                                ice::Kind::ServerReflexive,
                                a,
                                p,
                            ),
                        ));
                    }
                }
                Socket::TcpHost(h) => {
                    // IE-04: TCP (6), active (5) and passive (2); host type; RTP and RTCP on one
                    // address. The active candidate names `active_port` (9 for application
                    // sharing, ice-tcp-07 §4.1).
                    let passive = h.listener.as_ref().and_then(|l| l.local_addr().ok());
                    let mut kinds = vec![(
                        "6",
                        ice::Transport::TcpActive,
                        5,
                        SocketAddr::new(self.local_ip, h.active_port),
                    )];
                    if let Some(a) = passive {
                        kinds.push(("7", ice::Transport::TcpPassive, 2, a));
                    }
                    for (f, tr, dir, a) in kinds {
                        for c in [1u8, 2] {
                            let lp = commscraft_ice::tcp_local_preference(6, dir, 0);
                            let p = commscraft_ice::candidate_priority(126, lp, c);
                            out.push((i, local(f, c, tr, ice::Kind::Host, a, p)));
                        }
                    }
                }
                Socket::Relay { .. } | Socket::Tcp(_) => {}
            }
        }
        out
    }

    /// Our SDP parameters: ICE credentials and candidates, key, default address (the UDP relay
    /// when allocated – it works from everywhere – otherwise the host; never TCP, SD-45).
    pub fn local_description(&self) -> sdp::Local {
        let cands = self.candidates();
        let to_sdp = |(_, c): &(usize, ice::Local)| sdp::Candidate {
            foundation: c.foundation.clone(),
            component: c.component,
            transport: match c.transport {
                ice::Transport::Udp => sdp::Transport::Udp,
                ice::Transport::TcpActive => sdp::Transport::TcpActive,
                ice::Transport::TcpPassive => sdp::Transport::TcpPassive,
            },
            priority: c.priority,
            address: c.address.ip(),
            port: c.address.port(),
            kind: match c.kind {
                ice::Kind::Relayed => sdp::CandidateType::Relay,
                ice::Kind::ServerReflexive | ice::Kind::PeerReflexive => {
                    sdp::CandidateType::ServerReflexive
                }
                ice::Kind::Host => sdp::CandidateType::Host,
            },
            // ICE-19 §15.1: server-reflexive and relayed candidates carry raddr/rport. The Windows
            // client refuses an offer whose relay candidates lack them (488, "Unsupported session
            // description", observed in the lab); as in its own offer ([MS-SDPEXT] 20250520 §4.1.3,
            // p. 54) a relayed candidate names its own address and port.
            related: match c.kind {
                ice::Kind::ServerReflexive => Some((c.base.ip(), c.base.port())),
                ice::Kind::Relayed => Some((c.address.ip(), c.address.port())),
                _ => None,
            },
        };
        let udp =
            |c: &ice::Local, comp: u8| c.transport == ice::Transport::Udp && c.component == comp;
        // Without UDP (application sharing) the passive TCP candidate, which can be reached.
        let passive = |c: &ice::Local, comp: u8| {
            c.transport == ice::Transport::TcpPassive && c.component == comp
        };
        let default = |comp: u8| {
            cands
                .iter()
                .find(|(_, c)| c.kind == ice::Kind::Relayed && udp(c, comp))
                .or_else(|| cands.iter().find(|(_, c)| udp(c, comp)))
                .or_else(|| cands.iter().find(|(_, c)| passive(c, comp)))
                .map(|(_, c)| c.address)
        };
        let rtp = default(1).unwrap_or_else(|| SocketAddr::new(self.local_ip, 9));
        sdp::Local {
            // A forwarding unit's terms (Cryptex, audio level) when several sources are taken.
            sfu: (self.sources || self.forwarding).then_some(sdp::AUDIO_LEVEL_ID),
            // End to end (SR-104): SFrame on every frame of this stream.
            sframe: self.e2ee.is_some(),
            // DTLS-SRTP (SR-85): the setup role is set by the offer (actpass) or the answer.
            dtls: self.dtls_identity.as_ref().map(|i| sdp::Dtls {
                fingerprint: i.fingerprint,
                setup: sdp::Setup::ActPass,
            }),
            address: rtp.ip(),
            rtp_port: rtp.port(),
            rtcp_port: default(2).map_or(rtp.port().saturating_add(1), |a| a.port()),
            key: Some(self.key.clone()),
            gcm: self.gcm_key.clone(),
            ice: Some(sdp::Ice {
                ufrag: self.ufrag.clone(),
                pwd: self.pwd.clone(),
                candidates: cands.iter().map(to_sdp).collect(),
                ice2: self.ice2,
                lite: false,
                ipv6_in_candidate: false,
            }),
            direction: sdp::Direction::SendRecv,
            remote_candidates: Vec::new(),
            ssrtp: false,
            music_on_hold: false,
            // Opus when this process has a coder for it (the SfB codecs are always there).
            opus: media::opus_available(),
        }
    }

    /// The final offer (IC-07): only the selected local candidates, plus remote-candidates.
    pub fn final_description(&self) -> Option<sdp::Local> {
        let ((rtp_l, rtp_r), rtcp) = self.selected?;
        let mut d = self.local_description();
        let cands = self.candidates();
        let keep: Vec<(SocketAddr, ice::Transport)> = std::iter::once(rtp_l)
            .chain(rtcp.map(|(l, _)| l))
            .filter_map(|l| cands.get(l).map(|(_, c)| (c.address, c.transport)))
            .collect();
        let tr = |t: sdp::Transport| match t {
            sdp::Transport::Udp => ice::Transport::Udp,
            sdp::Transport::TcpActive => ice::Transport::TcpActive,
            sdp::Transport::TcpPassive => ice::Transport::TcpPassive,
        };
        if let Some(ice) = d.ice.as_mut() {
            ice.candidates
                .retain(|c| keep.contains(&(SocketAddr::new(c.address, c.port), tr(c.transport))));
        }
        // An active TCP candidate is offered with port 9 (RFC 6544 §4.5). Once its connection
        // carries the selected pair, the final offer names the connection's real source port:
        // the peer binds its receive side to the address in the final offer, and the
        // application sharing MCU refused port 9 with a media connectivity failure
        // (observed in the lab, like the Windows clients do).
        let keep: Vec<(SocketAddr, ice::Transport)> = keep
            .into_iter()
            .enumerate()
            .map(|(i, (addr, t))| {
                let (local, peer) = if i == 0 {
                    (rtp_l, rtp_r)
                } else {
                    rtcp.unwrap_or((rtp_l, rtp_r))
                };
                match (t, self.active_source(local, peer)) {
                    (ice::Transport::TcpActive, Some(src)) => {
                        if let Some(ice) = d.ice.as_mut() {
                            let component = if i == 0 { 1 } else { 2 };
                            for c in ice.candidates.iter_mut().filter(|c| {
                                c.transport == sdp::Transport::TcpActive
                                    && c.component == component
                                    && SocketAddr::new(c.address, c.port) == addr
                            }) {
                                c.port = src.port();
                            }
                        }
                        (SocketAddr::new(addr.ip(), src.port()), t)
                    }
                    _ => (addr, t),
                }
            })
            .collect();
        if let Some((a, _)) = keep.first() {
            d.address = a.ip();
            d.rtp_port = a.port();
        }
        if let Some((a, _)) = keep.get(1) {
            d.rtcp_port = a.port();
        }
        let over_tcp = cands
            .get(rtp_l)
            .is_some_and(|(_, c)| c.transport != ice::Transport::Udp);
        let rtcp_remote = rtcp.map(|(_, r)| r).or_else(|| over_tcp.then_some(rtp_r));
        // The remote-candidates name the peer's end as ICE saw it – for a peer that opened the
        // TCP connection to our passive candidate its connection's source port, as the Windows
        // client names ours (observed in the lab); over TCP both components share the connection,
        // so RTCP names it too when no RTCP pair was nominated.
        d.remote_candidates = std::iter::once((1, rtp_r))
            .chain(rtcp_remote.map(|r| (2, r)))
            .collect();
        Some(d)
    }

    /// The source address of the connection our active TCP candidate `local` opened to `peer`.
    fn active_source(&self, local: usize, peer: SocketAddr) -> Option<SocketAddr> {
        let &(sock, transport) = self.candidate_socket.get(local)?;
        if transport != ice::Transport::TcpActive {
            return None;
        }
        match self.sockets.get(sock)? {
            Socket::TcpHost(h) => h
                .conns
                .iter()
                .find(|c| c.peer == peer && !c.accepted && !c.failed)?
                .stream
                .as_ref()?
                .local_addr()
                .ok(),
            _ => None,
        }
    }

    /// Our SRTP key for the SDP (`a=crypto`).
    pub fn key(&self) -> &sdp::Key {
        &self.key
    }

    /// Offer and accept DTLS-SRTP (SR-85; only towards CommSCraft Core servers that announce it):
    /// a fresh certificate whose fingerprint goes into our descriptions beside the SDES key.
    pub fn enable_dtls(&mut self) -> Result<(), String> {
        self.dtls_identity = Some(dtls::Identity::new()?);
        Ok(())
    }

    /// Offer and accept AEAD_AES_256_GCM over SDES (RFC 7714 §14.1) beside AES_CM (only towards
    /// CommSCraft Core servers that announce `media.srtp_gcm`): a fresh 256-bit key and 96-bit salt
    /// under tag 3 (1 is the AES_CM key, 2 its cryptoscale line, SD-12). The key travels in the
    /// SIP signalling, over TLS with a hybrid post-quantum key exchange.
    pub fn enable_gcm(&mut self) {
        let mut raw = [0u8; 44];
        os_random(&mut raw);
        self.gcm_key = Some(sdp::Key::new_gcm(3, raw));
        zeroize::Zeroize::zeroize(&mut raw);
    }

    /// Our key of the suite the peer's key has (AES_CM unless both have GCM).
    fn key_for(&self, theirs: &sdp::Key) -> &sdp::Key {
        match (&self.gcm_key, theirs.suite) {
            (Some(g), sdp::Suite::AeadAes256Gcm) => g,
            _ => &self.key,
        }
    }

    /// Offer a selective forwarding unit's terms (Cryptex, audio level; `sdp::Local::sfu`). When
    /// the answer takes them, the audio stream takes further sources – the participants the
    /// unit forwards with their own SSRCs – and mixes them; otherwise one source (RT-02). Only
    /// at a CommSCraft Core that announces a forwarding unit.
    pub fn allow_sources(&mut self) {
        self.sources = true;
    }

    /// End to end (SR-104): offer `a=sframe` and SFrame every frame of this stream with the
    /// conference group's keys ([`CallMedia::add_e2ee_key`]). An answer without `a=sframe`
    /// fails the stream: nothing is sent and nothing taken (draft-ietf-avtcore-rtp-sframe-03
    /// §6, no fallback to plaintext).
    pub fn enable_e2ee(&mut self) {
        if self.e2ee.is_none() {
            self.e2ee = Some(Vec::new());
        }
    }

    /// The video stream views a shared screen: its estimate of the incoming path judges only
    /// loss, not queueing delay (a screen's large key frames, paced out at a low rate, read as
    /// queueing and pulled the sender's rate down step by step; observed in the lab).
    pub fn view_screen(&mut self) {
        self.screen_view = true;
    }

    /// [`CallMedia::enable_e2ee`] for a shared screen (video-based sharing to a CommSCraft
    /// Core's sharing MCU): its own SFrame key context, apart from the camera's (SR-104).
    pub fn enable_e2ee_screen(&mut self) {
        self.enable_e2ee();
        self.screen = true;
    }

    /// Whether this stream is end to end.
    pub fn e2ee(&self) -> bool {
        self.e2ee.is_some()
    }

    /// The SFrame keys of a new epoch of the conference's group.
    pub fn add_e2ee_key(&mut self, key: &commscraft_sframe::media::EpochKey) {
        let Some(keys) = self.e2ee.as_mut() else {
            return;
        };
        if keys.len() >= 2 {
            keys.remove(0);
        }
        keys.push(key.clone());
        if let Some(a) = self.audio.as_mut() {
            let _ = a.add_e2ee_key(key);
        }
        if let Some(v) = self.video.as_mut() {
            let _ = v.add_e2ee_key(key);
        }
    }

    fn arm_e2ee(&self, audio: &mut Audio, n: &sdp::Negotiated) -> Result<(), String> {
        let Some(keys) = &self.e2ee else {
            return Ok(());
        };
        if !n.sframe {
            return Err("the conference unit does not take end-to-end encryption".into());
        }
        audio.enable_e2ee().map_err(|e| e.to_string())?;
        for k in keys {
            audio.add_e2ee_key(k).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// The forwarding unit's side of a leg (a CommSCraft Core): answer an offer with the
    /// unit's terms and, once taken, keep the client's decrypted packets for
    /// [`CallMedia::take_received`]. The leg itself takes one source only.
    pub fn serve_forwarding(&mut self) {
        self.forwarding = true;
    }

    /// The listener's volume for a forwarded source (see `media::Audio::set_source_volume`).
    pub fn set_source_volume(&mut self, ssrc: u32, percent: u16) -> bool {
        self.audio
            .as_mut()
            .is_some_and(|a| a.set_source_volume(ssrc, percent))
    }

    /// The further sources on the audio stream now (a forwarding unit's participants).
    pub fn audio_sources(&self) -> usize {
        self.audio.as_ref().map_or(0, |a| a.source_ssrcs().len())
    }

    /// True when the negotiation took a forwarding unit's terms on this leg.
    pub fn forwards(&self) -> bool {
        self.audio.as_ref().is_some_and(Audio::has_audio_level)
    }

    /// The client's decrypted packets since the last call (see [`CallMedia::serve_forwarding`]).
    pub fn take_received(&mut self) -> Vec<Vec<u8>> {
        self.audio
            .as_mut()
            .map(Audio::take_received)
            .unwrap_or_default()
    }

    /// The audio level (RFC 6464: voice activity, −dBov) of a packet from `take_received`.
    pub fn level_of(&self, plain: &[u8]) -> Option<(bool, u8)> {
        self.audio.as_ref()?.level_of(plain)
    }

    /// Sends another leg's packet (from its `take_received`) on this leg, protected with this
    /// leg's keys (Cryptex), its SSRC unchanged.
    pub fn forward_rtp(&mut self, plain: &[u8], now: u64) {
        let Some(packet) = self.audio.as_mut().and_then(|a| a.forward(plain)) else {
            return;
        };
        if let Some((rtp, _)) = self.direct {
            self.send_socket(0, rtp, &packet);
        } else if let Some((l, r)) = self.rtp_path() {
            self.send_from(l, r, &packet);
            if let Some(a) = self.ice.as_mut() {
                a.on_media_sent(now);
            }
        }
    }

    /// Announce ICE after RFC 8445 (`a=ice-options:ice2`, RFC 8839 §5.6; only at a CommSCraft
    /// Core): used when the peer's description carries it too, else MS-ICE2.
    pub fn enable_ice2(&mut self) {
        self.ice2 = true;
    }

    /// Starts the DTLS association when the answer or offer chose DTLS-SRTP; refuses one we
    /// did not offer (fail closed).
    fn start_dtls(&mut self, dtls: Option<sdp::Dtls>, now: u64) -> Result<(), String> {
        self.dtls = None;
        let Some(theirs) = dtls else {
            return Ok(());
        };
        let id = self
            .dtls_identity
            .as_ref()
            .ok_or("the peer chose DTLS-SRTP, which we did not offer")?;
        // RFC 8842 §5.1: the peer's active makes us passive; actpass (its offer) or passive makes
        // us the client.
        let active = theirs.setup != sdp::Setup::Active;
        self.dtls = Some(dtls::Session::new(id, active, theirs.fingerprint, now)?);
        Ok(())
    }

    /// The DTLS association: retransmissions, records on the RTP path, keys into the audio
    /// core, a failed handshake ends the call.
    fn drive_dtls(&mut self, now: u64, events: &mut Vec<Event>) {
        let Some(s) = self.dtls.as_mut() else {
            return;
        };
        s.on_tick(now);
        if let Some(why) = s.take_failure() {
            events.push(Event::Failed(format!("DTLS-SRTP: {why}")));
            return;
        }
        if let Some(keys) = s.take_keys() {
            match keys {
                Ok((tx, rx)) => {
                    if let Some(a) = self.audio.as_mut() {
                        a.set_srtp(tx, rx);
                    } else if let Some(v) = self.video.as_mut() {
                        v.set_srtp(tx, rx);
                    }
                }
                Err(e) => {
                    events.push(Event::Failed(e));
                    return;
                }
            }
        }
        let has_path = self.direct.is_some() || self.rtp_path().is_some();
        if !has_path {
            return;
        }
        let records = self
            .dtls
            .as_mut()
            .map(|s| s.take_outgoing())
            .unwrap_or_default();
        for r in records {
            if let Some((rtp, _)) = self.direct {
                self.send_socket(0, rtp, &r);
            } else if let Some((l, to)) = self.rtp_path() {
                self.send_from(l, to, &r);
            }
        }
    }

    /// True when the packet comes from the peer: a candidate path or the direct address
    /// (IC-09).
    /// Before the nomination each side sends on its own first valid pair, which need not be the
    /// mirror of ours; any address ICE validated with an authenticated check is the peer's
    /// (RFC 8445 §12.2 even asks to receive on every candidate; we keep to validated ones).
    fn is_peer(&self, peer: SocketAddr) -> bool {
        self.direct.is_some_and(|(r, c)| peer == r || peer == c)
            || self
                .selected
                .is_some_and(|((_, r), c)| peer == r || c.is_some_and(|(_, c)| peer == c))
            || self.usable.is_some_and(|(_, r)| peer == r)
            || self.ice.as_ref().is_some_and(|a| a.validated(peer))
    }

    /// The call is answered: start ICE (controlling = we called) and the audio core.
    pub fn start(
        &mut self,
        n: &sdp::Negotiated,
        controlling: bool,
        cname: &str,
        now: u64,
    ) -> Result<(), String> {
        let mut random = [0u8; 10];
        os_random(&mut random);
        let key = n.remote_key.as_ref().map(|r| self.key_for(r));
        let mut audio = Audio::new(n, key, random, cname).map_err(|e| format!("{e:?}"))?;
        self.arm_e2ee(&mut audio, n)?;
        // Several sources only from a forwarding unit that took the terms (else RT-02).
        if self.sources && n.sfu.is_some() {
            audio.allow_sources();
        }
        if self.forwarding && n.sfu.is_some() {
            audio.keep_received();
        }
        self.audio = Some(audio);
        self.remote_direction = n.direction;
        self.apply_direction();
        self.remote_key = n.remote_key.clone();
        self.start_dtls(n.dtls, now)?;
        self.start_transport(&n.remote_ice, n.remote_rtp, n.remote_rtcp, controlling, now)
    }

    /// The video stream is answered: start ICE and the video core. `our_range` is the SSRC
    /// range we declared, `layout` the stream layout of what we send.
    pub fn start_video(
        &mut self,
        n: &sdp::video::NegotiatedVideo,
        our_range: (u32, u32),
        layout: commscraft_h264uc::StreamLayout,
        controlling: bool,
        cname: &str,
        now: u64,
    ) -> Result<(), String> {
        let mut random = [0u8; 10];
        os_random(&mut random);
        let key = n.remote_key.as_ref().map(|r| self.key_for(r));
        let mut video = media::Video::new(n, key, our_range, layout, random, cname)
            .map_err(|e| format!("{e:?}"))?;
        // A forwarding unit's terms on the video line: further sources in slots.
        if n.sfu && self.sources {
            video.allow_slots();
        }
        if n.sfu && self.forwarding {
            video.serve_slots();
        }
        // SR-104: a member's video is SFrame with the group's keys, never plaintext; the unit
        // forwards SFrame frames without keys.
        if let Some(keys) = &self.e2ee {
            if !n.sframe {
                return Err("the conference unit does not take end-to-end encrypted video".into());
            }
            video.enable_e2ee().map_err(|e| format!("{e:?}"))?;
            if self.screen {
                video.set_screen();
            }
            for k in keys {
                video.add_e2ee_key(k).map_err(|e| format!("{e:?}"))?;
            }
        } else if n.sframe && self.forwarding {
            video.forward_sframe();
        }
        if self.screen_view {
            video.set_screen_view();
        }
        self.video = Some(video);
        self.remote_direction = n.direction;
        self.remote_key = n.remote_key.clone();
        // SR-85: video keyed by its own DTLS association on its own path.
        self.start_dtls(n.dtls, now)?;
        self.start_transport(&n.remote_ice, n.remote_rtp, n.remote_rtcp, controlling, now)
    }

    /// The application sharing stream is answered (function 43): ICE over TCP and the data core.
    pub fn start_data(
        &mut self,
        remote_key: Option<&sdp::Key>,
        remote_ice: &Option<sdp::Ice>,
        remote_rtp: sdp::Endpoint,
        controlling: bool,
        now: u64,
    ) -> Result<(), String> {
        let mut random = [0u8; 10];
        os_random(&mut random);
        let key = remote_key.map(|r| self.key_for(r));
        self.data =
            Some(media::data::Data::new(key, remote_key, random).map_err(|e| format!("{e:?}"))?);
        self.remote_key = remote_key.cloned();
        // RTCP runs on the RTP connection (`a=rtcp-mux`, always offered for RDP): the sharer
        // nominates only component 1 (observed in the lab), so its component 2 candidates are left
        // out and no RTCP pair is waited for.
        let remote_ice = remote_ice.clone().map(|mut ice| {
            ice.candidates.retain(|c| c.component == 1);
            ice
        });
        self.start_transport(&remote_ice, remote_rtp, remote_rtp, controlling, now)
    }

    /// Application sharing: RDP bytes to the peer (function 43).
    pub fn send_data(&mut self, bytes: &[u8], now: u64) {
        let Some(packets) = self.data.as_mut().map(|d| d.send(bytes, now)) else {
            return;
        };
        if let Some((l, r)) = self.rtp_path() {
            for p in packets {
                self.send_from(l, r, &p);
            }
        }
    }

    /// Application sharing: the CNAME of our reports (the Windows clients name their SIP URI).
    pub fn set_data_cname(&mut self, cname: &str) {
        if let Some(d) = self.data.as_mut() {
            d.set_cname(cname);
        }
    }

    /// Application sharing: the agreed `abs-send-time` header extension for our RTP packets.
    pub fn set_data_abs_send_time(&mut self, id: Option<u8>) {
        if let Some(d) = self.data.as_mut() {
            d.set_abs_send_time(id);
        }
    }

    /// Application sharing: whether the peer's RTCP came in on the data stream.
    pub fn data_peer_heard(&self) -> bool {
        self.data
            .as_ref()
            .is_some_and(media::data::Data::peer_heard)
    }

    /// Application sharing: whether a path to the peer is there (ICE found one), so the first
    /// RDP bytes can go out.
    pub fn data_path_ready(&self) -> bool {
        self.rtp_path().is_some()
    }

    /// The octets waiting in our TCP send buffers (a file transfer sends more only while this
    /// is small: a full buffer drops packets, and the data stream ends at a loss).
    pub fn tcp_backlog(&self) -> usize {
        self.sockets
            .iter()
            .map(|s| match s {
                Socket::TcpHost(h) => h.conns.iter().map(|c| c.out.len()).max().unwrap_or(0),
                Socket::Tcp(t) => t.out.len(),
                _ => 0,
            })
            .max()
            .unwrap_or(0)
    }

    /// Writes what the TCP send buffers hold, as far as the connections take it.
    pub fn flush(&mut self) {
        self.flush_tcp();
    }

    /// Application sharing: whether a lasting hole ended the received stream.
    pub fn data_broken(&self) -> bool {
        self.data.as_ref().is_some_and(media::data::Data::broken)
    }

    /// ICE towards the peer's candidates, or its default addresses without ICE (IC-09).
    fn start_transport(
        &mut self,
        remote_ice: &Option<sdp::Ice>,
        remote_rtp: sdp::Endpoint,
        remote_rtcp: sdp::Endpoint,
        controlling: bool,
        now: u64,
    ) -> Result<(), String> {
        self.remote_ice = remote_ice.clone();
        self.selected = None;
        self.usable = None;
        self.direct = None;
        match remote_ice {
            Some(remote) => {
                // RFC 8445 §6.1.1: facing an ice-lite peer (RFC 8839 §5.3), the full agent
                // takes the controlling role whatever the offer/answer order; a lite agent
                // sends no checks and nominates nothing. Only with ICE after RFC 8445 on both
                // sides (MS-ICE2 has no lite agents).
                let rfc8445 = self.ice2 && remote.ice2;
                let controlling = controlling || (rfc8445 && remote.lite);
                let mut agent = Agent::new(
                    controlling,
                    self.ufrag.clone(),
                    self.pwd.clone(),
                    Box::new(os_random),
                );
                agent.set_this_host(std::sync::Arc::new(on_this_host));
                if rfc8445 {
                    agent.set_rfc8445();
                }
                self.candidate_socket.clear();
                for (sock, c) in self.candidates() {
                    let tr = c.transport;
                    if agent.add_local(c).is_some() {
                        self.candidate_socket.push((sock, tr));
                    }
                }
                let remotes: Vec<ice::Remote> = remote
                    .candidates
                    .iter()
                    .map(|c| ice::Remote {
                        foundation: c.foundation.clone(),
                        component: c.component,
                        kind: match c.kind {
                            sdp::CandidateType::Host => ice::Kind::Host,
                            sdp::CandidateType::ServerReflexive => ice::Kind::ServerReflexive,
                            sdp::CandidateType::Relay => ice::Kind::Relayed,
                        },
                        transport: match c.transport {
                            sdp::Transport::Udp => ice::Transport::Udp,
                            sdp::Transport::TcpActive => ice::Transport::TcpActive,
                            sdp::Transport::TcpPassive => ice::Transport::TcpPassive,
                        },
                        address: SocketAddr::new(c.address, c.port),
                        priority: c.priority,
                    })
                    .collect();
                self.remote_passive = remotes
                    .iter()
                    .filter(|r| r.transport == ice::Transport::TcpPassive)
                    .map(|r| r.address)
                    .collect();
                agent.set_remote(&remote.ufrag, &remote.pwd, remotes, now);
                // [MS-ICE2BWM] §3.1.4.8.2.1: the policy of the check restricts the pairs.
                if let Some(p) = self.bwm.as_ref().and_then(|b| b.policy) {
                    agent.set_restrictions(ice::Restrictions {
                        local_site: !p.local_site_ok(),
                        local_relay: !p.local_relay_ok(),
                        remote_site: !p.remote_site_ok(),
                        remote_relay: !p.remote_relay_ok(),
                    });
                }
                self.ice = Some(agent);
            }
            None => {
                self.set_direct(remote_rtp, remote_rtcp)?;
                // §3.1.4.4.2: towards a peer without ICE the managing endpoint commits the path
                // from our host socket to the peer's address.
                if let (Some(local), Some((rtp, _))) = (self.host_address(0), self.direct) {
                    let sites = turn_bwm::Sites {
                        local,
                        local_relay: None,
                        remote: rtp,
                        remote_relay: None,
                    };
                    if let (Some(sock), Some(b)) = (self.policy_server(None), self.bwm.as_mut()) {
                        b.start_commit(sock, sites, now);
                    }
                }
            }
        }
        Ok(())
    }

    /// The socket of the bandwidth policy server for commits and updates: the UDP relay unless
    /// media runs over the TCP relay (§3.1.4.8.2).
    fn policy_server(&self, media_socket: Option<usize>) -> Option<usize> {
        if let Some(s) = media_socket {
            if matches!(self.sockets.get(s), Some(Socket::Tcp(t)) if t.allocated.is_some()) {
                return Some(s);
            }
        }
        self.sockets
            .iter()
            .position(|s| {
                matches!(
                    s,
                    Socket::Relay {
                        allocated: Some(_),
                        ..
                    }
                )
            })
            .or_else(|| {
                self.sockets
                    .iter()
                    .position(|s| matches!(s, Socket::Tcp(t) if t.allocated.is_some()))
            })
    }

    /// Sends a bandwidth request on a relay socket; returns its transaction ID.
    fn bac_on(
        &mut self,
        sock: usize,
        build: impl FnOnce(&[u8; 16]) -> Vec<(u16, Vec<u8>)>,
        now: u64,
    ) -> Option<[u8; 16]> {
        let tid = std::cell::Cell::new(None);
        let wrapped = |t: &[u8; 16]| {
            tid.set(Some(*t));
            build(t)
        };
        match self.sockets.get_mut(sock)? {
            Socket::Relay {
                link,
                server,
                client,
                ..
            } => {
                let w = client.bac(wrapped, now)?;
                link.send(&w, *server);
            }
            Socket::Tcp(t) => {
                let w = t.client.bac(wrapped, now)?;
                t.queue_control(&w);
            }
            Socket::Host(_) | Socket::TcpHost(_) => return None,
        }
        tid.get()
    }

    /// The bandwidth management timers: checks while gathering (callee), commits every 500 ms
    /// until answered, updates every 19 s.
    fn bwm_tick(&mut self, now: u64) {
        let Some(b) = self.bwm.as_ref() else {
            return;
        };
        let (profile, call_id, phase, amount) =
            (b.cfg.profile, b.cfg.call_id.clone(), b.phase, b.cfg.amount);
        match phase {
            bwm::Phase::Idle | bwm::Phase::Checking => {
                let Some(peer) = b.cfg.peer.clone() else {
                    return;
                };
                if phase == bwm::Phase::Checking && now >= b.check_deadline {
                    if let Some(b) = self.bwm.as_mut() {
                        b.phase = bwm::Phase::Checked;
                    }
                    return;
                }
                let (Some(remote), Some(local)) = (bwm::peer_site(&peer), self.host_address(0))
                else {
                    if let Some(b) = self.bwm.as_mut() {
                        b.phase = bwm::Phase::Checked;
                    }
                    return;
                };
                let remote_relay = bwm::peer_relay(&peer);
                // One check per policy server: the first UDP relay and the TCP relay (§3.1.4.8.1.1).
                let first_udp = self
                    .sockets
                    .iter()
                    .position(|s| matches!(s, Socket::Relay { .. }));
                let targets: Vec<(usize, SocketAddr)> = self
                    .sockets
                    .iter()
                    .enumerate()
                    .filter_map(|(i, s)| match s {
                        Socket::Relay {
                            allocated: Some(a), ..
                        } if Some(i) == first_udp => Some((i, *a)),
                        Socket::Tcp(t) => t.allocated.map(|a| (i, a)),
                        _ => None,
                    })
                    .filter(|(i, _)| !b.checked_on.contains(i))
                    .collect();
                let none_left = self.sockets.iter().all(|s| match s {
                    Socket::Host(_) | Socket::TcpHost(_) => true,
                    Socket::Relay { failed, .. } => *failed,
                    Socket::Tcp(t) => t.failed,
                });
                if phase == bwm::Phase::Idle && targets.is_empty() && none_left {
                    // No relay, so no policy server: nothing to check.
                    if let Some(b) = self.bwm.as_mut() {
                        b.phase = bwm::Phase::Checked;
                    }
                    return;
                }
                for (sock, relayed) in targets {
                    let sites = turn_bwm::Sites {
                        local,
                        local_relay: Some(relayed),
                        remote,
                        remote_relay,
                    };
                    let tid = self.bac_on(
                        sock,
                        |t| turn_bwm::check_attributes(&sites, amount, &call_id, profile, t),
                        now,
                    );
                    if let (Some(tid), Some(b)) = (tid, self.bwm.as_mut()) {
                        b.checks.push((sock, tid, remote_relay.is_some(), true));
                        b.checked_on.push(sock);
                        if b.phase == bwm::Phase::Idle {
                            b.phase = bwm::Phase::Checking;
                            b.check_deadline = now + bwm::CHECK_WAIT_MS;
                        }
                    }
                }
            }
            bwm::Phase::Committing if now >= b.next => {
                let Some((sock, sites)) = b.commit else {
                    return;
                };
                let tid = self.bac_on(
                    sock,
                    |t| turn_bwm::commit_attributes(&sites, amount, "", profile, t),
                    now,
                );
                if let Some(b) = self.bwm.as_mut() {
                    b.commits += 1;
                    b.next = now + bwm::COMMIT_MS;
                    if tid.is_some() {
                        b.commit_tid = tid;
                    }
                    if b.commits > bwm::MAX_COMMITS {
                        b.phase = bwm::Phase::Off;
                    }
                }
            }
            bwm::Phase::Committed if now >= b.next => {
                let (Some((sock, _)), Some(id)) = (b.commit, b.reservation) else {
                    return;
                };
                self.bac_on(
                    sock,
                    |_| turn_bwm::update_attributes(&id, Some(amount), ""),
                    now,
                );
                if let Some(b) = self.bwm.as_mut() {
                    b.next = now + bwm::UPDATE_MS;
                }
            }
            _ => {}
        }
    }

    /// The selected path's sites for the commit (§3.1.4.8.2.2) and the policy server for it.
    fn commit_target(&self, local: usize, remote: SocketAddr) -> Option<(usize, turn_bwm::Sites)> {
        let l = self.ice.as_ref()?.locals().get(local)?;
        let &(media_socket, _) = self.candidate_socket.get(local)?;
        let (local_site, local_relay) = if l.kind == ice::Kind::Relayed {
            (self.host_address(0)?, Some(l.address))
        } else {
            (l.address, None)
        };
        let peer = self.remote_ice.as_ref()?;
        let (remote_site, remote_relay) = if bwm::is_peer_relay(peer, remote) {
            (bwm::peer_site(peer)?, Some(remote))
        } else {
            (remote, None)
        };
        let sock = self.policy_server(Some(media_socket))?;
        Some((
            sock,
            turn_bwm::Sites {
                local: local_site,
                local_relay,
                remote: remote_site,
                remote_relay,
            },
        ))
    }

    /// Early media from an SDP answer in a provisional response (MS-SDPEXT §3.1.5.12): ICE runs
    /// as for a final answer (§3.1.5.12.4), incoming audio plays, only DTMF is sent. The caller
    /// is the controlling agent; the callee that answered early (SD-51) the controlled one.
    pub fn start_early(
        &mut self,
        n: &sdp::Negotiated,
        controlling: bool,
        cname: &str,
        now: u64,
    ) -> Result<(), String> {
        self.start(n, controlling, cname, now)?;
        if let Some(a) = self.audio.as_mut() {
            a.set_early(true);
        }
        Ok(())
    }

    /// The 200 of the early media's fork (§3.1.5.12.3): speech starts and the differences of the
    /// final answer take effect – direction, a changed key (the audio core is rebuilt with it);
    /// other ICE credentials mean a new start.
    pub fn confirm(
        &mut self,
        n: &sdp::Negotiated,
        controlling: bool,
        cname: &str,
        now: u64,
    ) -> Result<(), String> {
        let same_ice = match (&self.remote_ice, &n.remote_ice) {
            (Some(a), Some(b)) => a.ufrag == b.ufrag && a.pwd == b.pwd,
            _ => false,
        };
        let same_key = self.remote_key.as_ref().map(sdp::Key::attribute)
            == n.remote_key.as_ref().map(sdp::Key::attribute);
        if !same_ice {
            return self.start(n, controlling, cname, now);
        }
        if !same_key || self.audio.as_ref().map(Audio::codec) != Some(n.codec) {
            let mut random = [0u8; 10];
            os_random(&mut random);
            let key = n.remote_key.as_ref().map(|r| self.key_for(r));
            let mut audio = Audio::new(n, key, random, cname).map_err(|e| format!("{e:?}"))?;
            self.arm_e2ee(&mut audio, n)?;
            // DTLS-SRTP: the association goes on, the new core gets fresh contexts of its keys.
            if let Some(Ok((tx, rx))) = self.dtls.as_ref().and_then(dtls::Session::contexts) {
                audio.set_srtp(tx, rx);
            }
            self.audio = Some(audio);
            self.remote_key = n.remote_key.clone();
        }
        if let Some(a) = self.audio.as_mut() {
            a.set_early(false);
        }
        self.remote_direction = n.direction;
        self.apply_direction();
        Ok(())
    }

    /// 199 for the early media's fork: stop media, keep the sockets and relays for the answer.
    pub fn end_early(&mut self) {
        self.audio = None;
        self.dtls = None;
        self.ice = None;
        self.selected = None;
        self.usable = None;
        self.remote_ice = None;
        self.remote_key = None;
    }

    /// New parameters from a re-INVITE (the peer's final offer or hold): keep ICE, update the
    /// direct addresses of a non-ICE peer.
    pub fn update(&mut self, n: &sdp::Negotiated) {
        if self.ice.is_none() {
            // A refused new address keeps the old one (the call goes on as before).
            let _ = self.set_direct(n.remote_rtp, n.remote_rtcp);
        }
        self.remote_direction = n.direction;
        self.apply_direction();
    }

    /// Peer without ICE (IC-09): its default addresses, unless they point at this host or the
    /// local link (issue #42).
    fn set_direct(&mut self, rtp: sdp::Endpoint, rtcp: sdp::Endpoint) -> Result<(), String> {
        let (rtp, rtcp): (SocketAddr, SocketAddr) = (rtp.into(), rtcp.into());
        let ours = [self.local_ip];
        if !commscraft_ice::usable_destination(rtp, &ours, &on_this_host)
            || !commscraft_ice::usable_destination(rtcp, &ours, &on_this_host)
        {
            return Err("the peer's media address is not usable".into());
        }
        self.direct = Some((rtp, rtcp));
        Ok(())
    }

    /// Our hold (`true`) or resume: RTP stops at once; the re-INVITE is the engine's job.
    pub fn set_hold(&mut self, hold: bool) {
        self.local_hold = hold;
        self.apply_direction();
    }

    /// While we hold, we stream music on hold (SD-07: our offer is sendonly): audio goes on
    /// being sent; the application feeds the music instead of the microphone.
    pub fn set_hold_music(&mut self, on: bool) {
        self.hold_music = on;
        self.apply_direction();
    }

    /// RTP is sent only if we are not holding (or hold with music) and the peer receives
    /// (RFC 3264 §6.1: its `sendrecv` or `recvonly`); RTCP and ICE consent continue in every
    /// state.
    fn apply_direction(&mut self) {
        let peer_receives = matches!(
            self.remote_direction,
            sdp::Direction::SendRecv | sdp::Direction::RecvOnly
        );
        let sending = (!self.local_hold || self.hold_music) && peer_receives;
        if let Some(a) = self.audio.as_mut() {
            a.set_sending(sending);
        }
    }

    /// True while RTP is being sent (not on hold on either side, or our hold with music).
    pub fn sending(&self) -> bool {
        (!self.local_hold || self.hold_music)
            && matches!(
                self.remote_direction,
                sdp::Direction::SendRecv | sdp::Direction::RecvOnly
            )
    }

    /// Sends `data` from ICE local candidate `local` to `to`.
    fn send_from(&mut self, local: usize, to: SocketAddr, data: &[u8]) {
        let Some(&(sock, _)) = self.candidate_socket.get(local) else {
            return;
        };
        self.send_socket(sock, to, data);
    }

    fn send_socket(&mut self, sock: usize, to: SocketAddr, data: &[u8]) {
        match self.sockets.get_mut(sock) {
            Some(Socket::Host(s)) => {
                let _ = s.send_to(data, to);
            }
            Some(Socket::Relay {
                link,
                server,
                client,
                active,
                ..
            }) => {
                let wires = if *active == Some(to) {
                    client.send_raw(data).into_iter().collect()
                } else {
                    client.send(to, data)
                };
                for w in wires {
                    link.send(&w, *server);
                }
            }
            Some(Socket::TcpHost(h)) => {
                if !h.conns.iter().any(|c| c.peer == to) {
                    if h.conns.len() >= MAX_TCP_CONNS {
                        return;
                    }
                    // A short blocking connect on the LAN path; a failure is kept, not retried.
                    let stream = TcpStream::connect_timeout(&to, Duration::from_millis(1500))
                        .and_then(|s| {
                            s.set_nonblocking(true)?;
                            s.set_nodelay(true)?;
                            Ok(s)
                        })
                        .ok();
                    let failed = stream.is_none();
                    h.conns.push(TcpConn {
                        peer: to,
                        stream,
                        frames: Deframer4571::default(),
                        out: Vec::new(),
                        failed,
                        accepted: false,
                    });
                }
                if let Some(c) = h.conns.iter_mut().find(|c| c.peer == to) {
                    c.queue(&frame_4571(data));
                }
            }
            Some(Socket::Tcp(t)) => {
                // The peer connection is a byte stream: RFC 4571 framing inside TURN.
                let framed = frame_4571(data);
                let wire = if t.active == Some(to) {
                    t.client.send_raw(&framed)
                } else {
                    t.client.send(to, &framed)
                };
                if let Some(w) = wire {
                    t.queue_media(&w);
                }
            }
            None => {}
        }
        self.flush_tcp();
    }

    fn flush_tcp(&mut self) {
        for s in self.sockets.iter_mut() {
            if let Socket::Relay {
                link: Link::Tls(t), ..
            } = s
            {
                t.flush();
            }
            if let Socket::TcpHost(h) = s {
                for c in h.conns.iter_mut() {
                    let Some(stream) = c.stream.as_mut() else {
                        continue;
                    };
                    while !c.out.is_empty() && !c.failed {
                        match stream.write(&c.out) {
                            Ok(0) => c.failed = true,
                            Ok(n) => {
                                c.out.drain(..n.min(c.out.len()));
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                            Err(_) => c.failed = true,
                        }
                    }
                }
            }
            if let Socket::Tcp(t) = s {
                while !t.out.is_empty() && !t.failed {
                    match t.stream.write(&t.out) {
                        Ok(0) => {
                            t.failed = true;
                        }
                        Ok(n) => {
                            t.out.drain(..n.min(t.out.len()));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(_) => t.failed = true,
                    }
                }
            }
        }
    }

    fn rtp_path(&self) -> Option<Path> {
        self.selected.map(|(rtp, _)| rtp).or(self.usable)
    }

    fn rtcp_path(&self) -> Option<Path> {
        self.selected
            .and_then(|(_, rtcp)| rtcp)
            .or_else(|| self.rtp_path())
    }

    /// One captured 20 ms frame.
    pub fn send_frame(&mut self, pcm: &[i16], now: u64) {
        let Some(packet) = self.audio.as_mut().and_then(|a| a.on_capture(pcm)) else {
            return;
        };
        if let Some((rtp, _)) = self.direct {
            self.send_socket(0, rtp, &packet);
        } else if let Some((l, r)) = self.rtp_path() {
            self.send_from(l, r, &packet);
            if let Some(a) = self.ice.as_mut() {
                a.on_media_sent(now);
            }
        }
    }

    /// One encoded access unit (Annex B) of the video stream, captured at `timestamp` (90 kHz).
    /// Nothing is sent while we hold or the peer does not receive.
    pub fn send_access_unit(&mut self, au: &[u8], timestamp: u32, now: u64) {
        self.send_layer_access_unit(0, au, timestamp, now);
    }

    /// Video: one access unit of the simulcast stream with priority ID `prid`.
    pub fn send_layer_access_unit(&mut self, prid: u8, au: &[u8], timestamp: u32, now: u64) {
        if !self.sending() {
            return;
        }
        let Some(v) = self.video.as_mut() else {
            return;
        };
        let packets = v.on_layer_access_unit(prid, au, timestamp);
        for packet in packets {
            if let Some((rtp, _)) = self.direct {
                self.send_socket(0, rtp, &packet);
            } else if let Some((l, r)) = self.rtp_path() {
                self.send_from(l, r, &packet);
            }
        }
        if let Some(a) = self.ice.as_mut() {
            a.on_media_sent(now);
        }
    }

    /// Video: the stream layout of what we send changed (another size, other simulcast
    /// streams); `false` if the layout was refused and the old one stays.
    pub fn set_video_layout(&mut self, layout: commscraft_h264uc::StreamLayout) -> bool {
        self.video
            .as_mut()
            .is_some_and(|v| v.set_layout(layout).is_ok())
    }

    /// Video: access units received, access units lost, packets recovered by FEC.
    pub fn video_stats(&self) -> Option<(u64, u64, u64)> {
        self.video
            .as_ref()
            .map(|v| (v.received_units, v.lost_units, v.recovered_packets()))
    }

    /// Video: ask the peer for a key frame (PLI).
    pub fn request_key_frame(&mut self, now: u64) {
        if let Some(v) = self.video.as_mut() {
            v.request_key_frame(now);
        }
    }

    /// Video at a forwarding unit: ask for source `msi` in `slot` (1 … `media::MAX_SLOTS`;
    /// `SOURCE_NONE` frees it). Nothing without the unit's terms.
    pub fn request_video_slot(
        &mut self,
        slot: u8,
        msi: u32,
        entry: commscraft_rtp::feedback::VsrEntry,
        now: u64,
    ) {
        if let Some(v) = self.video.as_mut() {
            v.request_slot(slot, msi, entry, now);
        }
    }

    /// The forwarding unit's side: one access unit of a further source for the receiver's
    /// `slot`. Nothing while we hold, the peer does not receive or the slot is not served.
    pub fn send_slot_access_unit(&mut self, slot: u8, au: &[u8], timestamp: u32, now: u64) {
        if !self.sending() {
            return;
        }
        let Some(v) = self.video.as_mut() else {
            return;
        };
        for packet in v.on_slot_access_unit(slot, au, timestamp) {
            if let Some((rtp, _)) = self.direct {
                self.send_socket(0, rtp, &packet);
            } else if let Some((l, r)) = self.rtp_path() {
                self.send_from(l, r, &packet);
            }
        }
        if let Some(a) = self.ice.as_mut() {
            a.on_media_sent(now);
        }
    }

    /// The forwarding unit's side (SR-104): one SFrame frame of a member, unchanged, for the
    /// main video (slot 0) or a slot; `independent` is the sender's I bit. Nothing while we
    /// hold, the peer does not receive or the stream is not SFrame.
    pub fn send_sframe_unit(
        &mut self,
        slot: u8,
        frame: &[u8],
        independent: bool,
        timestamp: u32,
        now: u64,
    ) {
        if !self.sending() {
            return;
        }
        let Some(v) = self.video.as_mut() else {
            return;
        };
        for packet in v.on_sframe_unit(slot, frame, independent, timestamp) {
            if let Some((rtp, _)) = self.direct {
                self.send_socket(0, rtp, &packet);
            } else if let Some((l, r)) = self.rtp_path() {
                self.send_from(l, r, &packet);
            }
        }
        if let Some(a) = self.ice.as_mut() {
            a.on_media_sent(now);
        }
    }

    /// Whether the video stream is SFrame (SR-104).
    pub fn video_sframe(&self) -> bool {
        self.video.as_ref().is_some_and(|v| v.sframe())
    }

    /// Video frames that did not decrypt (SR-104).
    pub fn video_e2ee_dropped(&self) -> u64 {
        self.video.as_ref().map_or(0, |v| v.e2ee_dropped())
    }

    /// Video: ask the peer for video with these parameters (VSR).
    pub fn request_video(&mut self, msi: u32, entry: commscraft_rtp::feedback::VsrEntry, now: u64) {
        if let Some(v) = self.video.as_mut() {
            v.request_source(msi, entry, now);
        }
    }

    /// Video: a source request with several entries, one per simulcast size (the unit's
    /// request to a sender on its terms; [MS-RTP] §2.2.12.2, p. 29).
    pub fn request_video_entries(
        &mut self,
        msi: u32,
        entries: Vec<commscraft_rtp::feedback::VsrEntry>,
        now: u64,
    ) {
        if let Some(v) = self.video.as_mut() {
            v.request_source_entries(msi, entries, now);
        }
    }

    /// One frame for the speaker.
    pub fn playout(&mut self) -> Vec<i16> {
        self.audio.as_mut().map(Audio::playout).unwrap_or_default()
    }

    /// Samples per audio frame (320 before the audio is set up).
    pub fn frame_samples(&self) -> usize {
        self.audio.as_ref().map_or(320, Audio::frame_samples)
    }

    /// The audio's sample rate (16000 before the audio is set up).
    pub fn sample_rate(&self) -> u32 {
        self.audio.as_ref().map_or(16000, Audio::sample_rate)
    }

    /// Sends a DTMF digit; `false` without audio or for a character that is no digit.
    pub fn send_dtmf(&mut self, digit: char) -> bool {
        self.audio.as_mut().is_some_and(|a| a.send_dtmf(digit))
    }

    /// Mutes (`true`) or unmutes the microphone for this call.
    pub fn set_muted(&mut self, m: bool) {
        if let Some(a) = self.audio.as_mut() {
            a.set_muted(m);
        }
    }

    /// What the quality report needs (function 45, QE-02): the audio's measured figures and the
    /// media path – local and remote address of the selected (or direct) path, TCP or UDP – and
    /// whether the media was encrypted. `None` before the audio started.
    pub fn quality(&self) -> Option<QualitySnapshot> {
        let audio = self.audio.as_ref()?.quality();
        let cands = self.candidates();
        let (local, remote, tcp, relayed) = match (self.selected, self.direct) {
            (Some(((idx, remote), _)), _) => {
                let (_, c) = cands.get(idx)?;
                (
                    c.address,
                    remote,
                    c.transport != ice::Transport::Udp,
                    c.kind == ice::Kind::Relayed,
                )
            }
            (None, Some((rtp, _))) => {
                let l = self.local_description();
                (SocketAddr::new(l.address, l.rtp_port), rtp, false, false)
            }
            (None, None) => return None,
        };
        let dtls_srtp = self.dtls.as_ref().is_some_and(dtls::Session::keyed);
        Some(QualitySnapshot {
            audio,
            local,
            remote,
            tcp,
            encrypted: self.remote_key.is_some() || dtls_srtp,
            dtls_srtp,
            cipher: match (&self.dtls, &self.remote_key) {
                (Some(d), _) if dtls_srtp => d.cipher(),
                (_, Some(k)) => Some(match k.suite {
                    sdp::Suite::AeadAes256Gcm => "AES-256-GCM",
                    sdp::Suite::AesCm128HmacSha1_80 => "AES-128-CM/HMAC-SHA1-80",
                }),
                _ => None,
            },
            key_exchange: self
                .dtls
                .as_ref()
                .filter(|_| dtls_srtp)
                .and_then(|d| d.key_exchange()),
            relayed,
        })
    }

    /// RTCP BYE and TURN teardown.
    pub fn stop(&mut self, now: u64) {
        // Cancel the bandwidth reservation: an update with the amount 0 (§2.2.3).
        if let Some((Some((sock, _)), Some(id))) =
            self.bwm.as_ref().map(|b| (b.commit, b.reservation))
        {
            self.bac_on(
                sock,
                |_| turn_bwm::update_attributes(&id, Some(turn_bwm::Amount::default()), ""),
                now,
            );
        }
        let bye = self
            .audio
            .as_mut()
            .and_then(Audio::bye)
            .or_else(|| self.video.as_mut().and_then(media::Video::bye));
        if let Some(bye) = bye {
            if let Some((_, rtcp)) = self.direct {
                self.send_socket(1, rtcp, &bye);
            } else if let Some((l, r)) = self.rtcp_path() {
                self.send_from(l, r, &bye);
            }
        }
        for s in self.sockets.iter_mut() {
            match s {
                Socket::Relay {
                    link,
                    server,
                    client,
                    ..
                } => {
                    if let Some(w) = client.close(now) {
                        link.send(&w, *server);
                    }
                }
                Socket::Tcp(t) => {
                    if let Some(w) = t.client.close(now) {
                        t.queue_control(&w);
                    }
                }
                Socket::Host(_) | Socket::TcpHost(_) => {}
            }
        }
        self.flush_tcp();
    }

    /// Receives, runs TURN/ICE timers, RTCP. `now`: Unix time in milliseconds.
    pub fn poll(&mut self, now: u64) -> Vec<Event> {
        let mut events = Vec::new();
        // (socket index, peer, packet) of everything that arrived.
        let mut packets: Vec<(usize, SocketAddr, Vec<u8>)> = Vec::new();
        let mut buf = [0u8; MAX_DATAGRAM];
        let mut udp: Vec<(usize, SocketAddr, Vec<u8>)> = Vec::new();
        for (i, s) in self.sockets.iter_mut().enumerate() {
            match s {
                Socket::Relay {
                    link: Link::Tls(t),
                    server,
                    ..
                } => {
                    for f in t.recv() {
                        udp.push((i, *server, f));
                    }
                }
                Socket::Host(sock)
                | Socket::Relay {
                    link: Link::Udp(sock),
                    ..
                } => {
                    for _ in 0..64 {
                        match sock.recv_from(&mut buf) {
                            Ok((n, from)) => {
                                udp.push((i, from, buf.get(..n).unwrap_or(&[]).to_vec()))
                            }
                            Err(_) => break,
                        }
                    }
                }
                Socket::TcpHost(h) => {
                    // The peer's connections to our passive candidate.
                    while let Some(Ok((stream, peer))) = h.listener.as_ref().map(|l| l.accept()) {
                        let usable = h.conns.len() < MAX_TCP_CONNS
                            && stream.set_nonblocking(true).is_ok()
                            && stream.set_nodelay(true).is_ok();
                        if usable {
                            h.conns.retain(|c| c.peer != peer);
                            h.conns.push(TcpConn {
                                peer,
                                stream: Some(stream),
                                frames: Deframer4571::default(),
                                out: Vec::new(),
                                failed: false,
                                accepted: true,
                            });
                        }
                    }
                    let mut chunk = [0u8; 4096];
                    for c in h.conns.iter_mut().filter(|c| !c.failed) {
                        let Some(stream) = c.stream.as_mut() else {
                            continue;
                        };
                        for _ in 0..64 {
                            match stream.read(&mut chunk) {
                                Ok(0) => {
                                    c.failed = true;
                                    break;
                                }
                                Ok(n) => match c.frames.push(chunk.get(..n).unwrap_or(&[])) {
                                    Ok(frames) => {
                                        packets.extend(frames.into_iter().map(|f| (i, c.peer, f)))
                                    }
                                    Err(_) => {
                                        c.failed = true;
                                        break;
                                    }
                                },
                                Err(_) => break,
                            }
                        }
                    }
                }
                Socket::Tcp(t) => {
                    let mut chunk = [0u8; 4096];
                    for _ in 0..16 {
                        match t.stream.read(&mut chunk) {
                            Ok(0) => {
                                t.failed = true;
                                break;
                            }
                            Ok(n) => match t.frames.push(chunk.get(..n).unwrap_or(&[])) {
                                Ok(frames) => {
                                    for (kind, payload) in frames {
                                        Self::on_tcp_frame(
                                            t,
                                            i,
                                            kind,
                                            &payload,
                                            now,
                                            &mut packets,
                                            &mut self.bac_events,
                                        );
                                    }
                                }
                                Err(_) => {
                                    // TU-28: a framing violation ends the TCP relay.
                                    t.failed = true;
                                    break;
                                }
                            },
                            Err(_) => break,
                        }
                    }
                }
            }
        }
        for (i, from, data) in udp {
            if let Some(p) = self.on_udp(i, from, &data, now) {
                packets.push(p);
            }
        }
        for (i, peer, p) in packets {
            self.dispatch(i, peer, &p, now, &mut events);
        }
        // TURN timers.
        for s in self.sockets.iter_mut() {
            match s {
                Socket::Relay {
                    link,
                    server,
                    client,
                    failed,
                    ..
                } => {
                    let (w, e) = client.on_tick(now);
                    for x in w {
                        link.send(&x, *server);
                    }
                    let transport = if link.is_tls() { "TLS" } else { "UDP" };
                    if let Some(code) = e.iter().find_map(|e| match e {
                        turn::Event::Failed(c) => Some(*c),
                        _ => None,
                    }) {
                        *failed = true;
                        relay_failed_log(*server, transport, code);
                    }
                    // A broken TLS link (connection lost, TLS or framing error) ends the relay.
                    if matches!(link, Link::Tls(t) if t.failed) && !*failed {
                        *failed = true;
                        relay_failed_log(*server, transport, 0);
                    }
                }
                Socket::Tcp(t) => {
                    let (w, e) = t.client.on_tick(now);
                    for x in w {
                        t.queue_control(&x);
                    }
                    if let Some(code) = e.iter().find_map(|e| match e {
                        turn::Event::Failed(c) => Some(*c),
                        _ => None,
                    }) {
                        t.failed = true;
                        relay_failed_log(
                            t.stream
                                .peer_addr()
                                .unwrap_or(SocketAddr::from(([0, 0, 0, 0], 0))),
                            "TCP",
                            code,
                        );
                    }
                }
                Socket::Host(_) | Socket::TcpHost(_) => {}
            }
        }
        // Bandwidth management: answers, then timers.
        for (sock, e) in std::mem::take(&mut self.bac_events) {
            if let Some(b) = self.bwm.as_mut() {
                match e {
                    turn::Event::Bac {
                        attributes,
                        transaction,
                    } => b.on_answer(&attributes, &transaction, now),
                    turn::Event::BacFailed(_) => b.on_failed(sock),
                    _ => {}
                }
            }
        }
        self.bwm_tick(now);
        // [MS-RTP] §3.2: the policy server's bandwidth goes to the peer (inference: the reserved
        // maximum send bandwidth of the commit answer).
        if let (Some(kbps), Some(a)) = (
            self.bwm.as_ref().and_then(|b| b.reserved_send),
            self.audio.as_mut(),
        ) {
            a.set_policy_bandwidth(kbps.saturating_mul(1000));
        }
        // ICE.
        if let Some(agent) = self.ice.as_mut() {
            let (tx, ev) = agent.on_tick(now);
            for t in tx {
                self.send_from(t.local, t.to, &t.data);
            }
            self.on_ice_events(ev, now, &mut events);
        }
        self.drive_dtls(now, &mut events);
        // RTCP reports; NTP timestamp (RFC 3550 §4) from Unix time in ms.
        let ntp = ((now / 1000 + 2_208_988_800) << 32) | (((now % 1000) << 32) / 1000);
        // Probe, report and train packets back to back ([MS-RTP] §3.2.6).
        let mut due = self
            .audio
            .as_mut()
            .map(|a| a.rtcp_due(now, ntp))
            .unwrap_or_default();
        if let Some(v) = self.video.as_mut() {
            due.extend(v.rtcp_due(now, ntp));
        }
        // Application sharing: once ICE chose the path (RTCP runs on the RTP connection).
        if self.selected.is_some() {
            if let Some(d) = self.data.as_mut() {
                due.extend(d.rtcp_due(now, ntp));
            }
        }
        for p in due {
            if let Some((_, rtcp)) = self.direct {
                self.send_socket(1, rtcp, &p);
            } else if let Some((l, r)) = self.rtcp_path() {
                self.send_from(l, r, &p);
            }
        }
        self.cap_video_rate(&mut events, now);
        self.flush_tcp();
        events
    }

    /// Video: the send bit rate the policy server reserved for this stream (commit answer, BW-05)
    /// is the upper bound of what the encoder is asked for; a new reservation retargets it at
    /// once (inference: the reserved maximum send bandwidth bounds the stream like a path
    /// estimate, RT-30).
    fn cap_video_rate(&mut self, events: &mut Vec<Event>, now: u64) {
        let (Some(kbps), Some(v)) = (
            self.bwm.as_ref().and_then(|b| b.reserved_send),
            self.video.as_ref(),
        ) else {
            return;
        };
        let cap = kbps.saturating_mul(1000);
        for e in events.iter_mut() {
            if let Event::Video(media::VideoEvent::SendRate(bps)) = e {
                *bps = (*bps).min(cap);
            }
        }
        if self.video_cap != Some(cap) {
            self.video_cap = Some(cap);
            let target = v.send_target(now).unwrap_or(cap).min(cap);
            events.push(Event::Video(media::VideoEvent::SendRate(target)));
        }
    }

    /// One MS-TURN TCP frame: control (0x02) goes to the TURN client, data (0x03) is the stream
    /// of the active destination; peer streams are reassembled per RFC 4571.
    fn on_tcp_frame(
        t: &mut TcpRelay,
        sock: usize,
        kind: u8,
        payload: &[u8],
        now: u64,
        packets: &mut Vec<(usize, SocketAddr, Vec<u8>)>,
        bac: &mut Vec<(usize, turn::Event)>,
    ) {
        let (peer, bytes) = if kind == 2 {
            let (wires, evs) = t.client.on_packet(payload, now);
            for w in wires {
                t.queue_control(&w);
            }
            let mut got = None;
            for e in evs {
                match e {
                    turn::Event::Allocated { relayed, .. } => t.allocated = Some(relayed),
                    turn::Event::Data {
                        from: Some(f),
                        data,
                    } => got = Some((f, data)),
                    turn::Event::ActiveDestination(a) => t.active = Some(a),
                    turn::Event::Failed(c) => {
                        t.failed = true;
                        relay_failed_log(
                            t.stream
                                .peer_addr()
                                .unwrap_or(SocketAddr::from(([0, 0, 0, 0], 0))),
                            "TCP",
                            c,
                        );
                    }
                    turn::Event::Malformed => t.failed = true,
                    e @ (turn::Event::Bac { .. } | turn::Event::BacFailed(_)) => {
                        bac.push((sock, e))
                    }
                    _ => {}
                }
            }
            match got {
                Some(x) => x,
                None => return,
            }
        } else {
            match t.active {
                Some(a) => (a, payload.to_vec()),
                None => return,
            }
        };
        if !t.peers.contains_key(&peer) && t.peers.len() >= 16 {
            return;
        }
        let d = t.peers.entry(peer).or_default();
        match d.push(&bytes) {
            Ok(ps) => packets.extend(ps.into_iter().map(|p| (sock, peer, p))),
            Err(OversizedFrame) => {
                t.peers.remove(&peer);
            }
        }
    }

    fn on_ice_events(&mut self, ev: Vec<ice::Event>, now: u64, events: &mut Vec<Event>) {
        for e in ev {
            match e {
                ice::Event::Usable { local, remote } => self.usable = Some((local, remote)),
                ice::Event::Selected { rtp, rtcp } => {
                    self.selected = Some((rtp, rtcp));
                    if std::env::var_os("COMMSCRAFT_VERBOSE").is_some() {
                        if let Some(l) = self.ice.as_ref().and_then(|i| i.locals().get(rtp.0)) {
                            eprintln!(
                                "ICE selected: local {:?} {:?} {} -> remote {}",
                                l.kind, l.transport, l.address, rtp.1
                            );
                        }
                    }
                    // [MS-ICE2BWM] §3.1.4.8.2.2: the callee (managing endpoint) commits the path.
                    if self.bwm.as_ref().is_some_and(|b| b.cfg.peer.is_some()) {
                        if let Some((sock, sites)) = self.commit_target(rtp.0, rtp.1) {
                            if let Some(b) = self.bwm.as_mut() {
                                b.start_commit(sock, sites, now);
                            }
                        }
                    }
                    // [MS-RTP] §3.2: the TURN server's bandwidth of the RTP path goes to the peer.
                    let kbps = self.candidate_socket.get(rtp.0).and_then(|&(sock, _)| {
                        match self.sockets.get(sock) {
                            Some(Socket::Relay { client, .. }) => client.bandwidth(),
                            Some(Socket::Tcp(t)) => t.client.bandwidth(),
                            _ => None,
                        }
                    });
                    if let (Some(k), Some(a)) = (kbps, self.audio.as_mut()) {
                        a.set_turn_bandwidth(k.saturating_mul(1000));
                    }
                    // TU-25: a relayed path becomes the active destination.
                    for (l, r) in std::iter::once(rtp).chain(rtcp) {
                        let Some(&(sock, _)) = self.candidate_socket.get(l) else {
                            continue;
                        };
                        match self.sockets.get_mut(sock) {
                            Some(Socket::Relay {
                                link,
                                server,
                                client,
                                ..
                            }) => {
                                if let Some(w) = client.set_active(r, now) {
                                    link.send(&w, *server);
                                }
                            }
                            Some(Socket::Tcp(t)) if t.active.is_none() => {
                                if let Some(w) = t.client.set_active(r, now) {
                                    t.queue_control(&w);
                                }
                            }
                            _ => {}
                        }
                    }
                    events.push(Event::Selected);
                }
                ice::Event::Failed(why) => {
                    // Diagnosis for the log: which candidates and pairs there were.
                    if std::env::var_os("COMMSCRAFT_VERBOSE").is_some() {
                        if let Some(a) = self.ice.as_ref() {
                            eprint!("{}", a.diagnosis());
                        }
                        eprint!("{}", self.relay_diagnosis());
                    }
                    events.push(Event::Failed(why.into()))
                }
            }
        }
    }

    /// A UDP datagram: host sockets pass it on; relay sockets only accept the TURN server.
    fn on_udp(
        &mut self,
        sock: usize,
        from: SocketAddr,
        data: &[u8],
        now: u64,
    ) -> Option<(usize, SocketAddr, Vec<u8>)> {
        match self.sockets.get_mut(sock)? {
            Socket::Relay {
                link,
                server,
                client,
                allocated,
                allocated6,
                active,
                failed,
            } => {
                if from != *server {
                    return None;
                }
                let (wires, evs) = client.on_packet(data, now);
                for w in wires {
                    link.send(&w, *server);
                }
                let mut got = None;
                for e in evs {
                    match e {
                        turn::Event::Allocated {
                            relayed, alternate, ..
                        } => {
                            *allocated = Some(relayed);
                            if alternate.is_some() {
                                *allocated6 = alternate;
                            }
                        }
                        turn::Event::Data {
                            from: Some(f),
                            data,
                        } => got = Some((sock, f, data)),
                        turn::Event::ActiveDestination(a) => *active = Some(a),
                        turn::Event::Failed(c) => {
                            *failed = true;
                            relay_failed_log(*server, "UDP", c);
                        }
                        e @ (turn::Event::Bac { .. } | turn::Event::BacFailed(_)) => {
                            self.bac_events.push((sock, e))
                        }
                        _ => {}
                    }
                }
                got
            }
            Socket::Host(_) => Some((sock, from, data.to_vec())),
            Socket::Tcp(_) | Socket::TcpHost(_) => None,
        }
    }

    /// The ICE local candidate a packet from `peer` on socket `sock` belongs to. On the TCP relay
    /// our role follows the peer's: towards a passive peer candidate we are active.
    fn local_for(&self, sock: usize, peer: SocketAddr, component: u8) -> Option<usize> {
        let want = match self.sockets.get(sock)? {
            Socket::TcpHost(h) if h.conns.iter().any(|c| c.peer == peer && c.accepted) => {
                ice::Transport::TcpPassive
            }
            Socket::TcpHost(_) => ice::Transport::TcpActive,
            Socket::Tcp(_) if self.remote_passive.contains(&peer) => ice::Transport::TcpActive,
            Socket::Tcp(_) => ice::Transport::TcpPassive,
            _ => ice::Transport::Udp,
        };
        let candidates = self.candidates();
        let fits = |i: usize, s: usize, t: ice::Transport| {
            s == sock
                && t == want
                && (want == ice::Transport::Udp
                    || candidates
                        .get(i)
                        .is_some_and(|(_, c)| c.component == component))
        };
        // A relay socket carries an IPv4 and an IPv6 relayed candidate (one allocation): the
        // packet belongs to the one of the peer's address family (ICE-19 §5.7.1 pairs only
        // candidates of the same family).
        let same_family = |i: usize| {
            candidates
                .get(i)
                .is_some_and(|(_, c)| c.address.is_ipv4() == peer.is_ipv4())
        };
        let all = || self.candidate_socket.iter().enumerate();
        all()
            .position(|(i, &(s, t))| fits(i, s, t) && same_family(i))
            .or_else(|| all().position(|(i, &(s, t))| fits(i, s, t)))
    }

    fn dispatch(
        &mut self,
        sock: usize,
        peer: SocketAddr,
        payload: &[u8],
        now: u64,
        events: &mut Vec<Event>,
    ) {
        match media::classify(payload) {
            Kind::Stun => {
                // On a TCP connection both components share the stream: try RTP's candidate
                // first, then RTCP's for responses (they are matched by transaction ID).
                let is_request = payload.get(..2) == Some(&[0x00, 0x01]);
                // A request names its component in PRIORITY (ice-19 §4.1.2.1: the low byte is
                // 256 − component), so RTCP's checks reach RTCP's candidate (inference; needed
                // when RTP and RTCP share a TCP connection, [MS-ICE2] §3.1.4.8.1.3).
                let order: [u8; 2] = if is_request && stun_component(payload) == Some(2) {
                    [2, 1]
                } else {
                    [1, 2]
                };
                let tries: Vec<usize> = order
                    .iter()
                    .filter_map(|&c| self.local_for(sock, peer, c))
                    .collect();
                for (n, local) in tries.into_iter().enumerate() {
                    if n > 0 && is_request {
                        break;
                    }
                    let Some(agent) = self.ice.as_mut() else {
                        return;
                    };
                    let (tx, ev) = agent.on_stun(local, peer, payload, now);
                    let effect = !tx.is_empty() || !ev.is_empty();
                    for t in tx {
                        self.send_from(t.local, t.to, &t.data);
                    }
                    self.on_ice_events(ev, now, events);
                    if effect {
                        break;
                    }
                }
            }
            Kind::Dtls => {
                // SR-85: only from the peer and only while an association runs.
                if !self.is_peer(peer) {
                    return;
                }
                if let Some(s) = self.dtls.as_mut() {
                    s.on_packet(payload);
                    self.drive_dtls(now, events);
                }
            }
            Kind::Rtp | Kind::Rtcp => {
                // Only from the peer: a candidate path or the direct address (IC-09).
                if !self.is_peer(peer) {
                    return;
                }
                if let Some(data) = self.data.as_mut() {
                    if media::classify(payload) == Kind::Rtcp && data.on_rtcp(payload) {
                        if let Some(agent) = self.ice.as_mut() {
                            agent.refresh_consent(now);
                        }
                    }
                    if media::classify(payload) == Kind::Rtp {
                        let bytes = data.on_rtp(payload);
                        if !bytes.is_empty() {
                            events.push(Event::Data(bytes));
                        }
                    }
                    return;
                }
                if let Some(video) = self.video.as_mut() {
                    let evs = if media::classify(payload) == Kind::Rtcp {
                        video.on_rtcp(payload, now)
                    } else {
                        video.on_rtp(payload, (now as u32).wrapping_mul(90), now)
                    };
                    events.extend(evs.into_iter().map(Event::Video));
                    return;
                }
                let Some(audio) = self.audio.as_mut() else {
                    return;
                };
                if media::classify(payload) == Kind::Rtcp {
                    if audio.on_rtcp(payload, now) {
                        events.push(Event::PeerBye);
                    }
                } else if let Some(d) = audio.on_rtp(payload, (now as u32).wrapping_mul(8)) {
                    events.push(Event::Dtmf(d));
                }
            }
            Kind::Other => {}
        }
    }
}

#[cfg(test)]
mod tests;

/// A TURN allocation that failed, for the log (`COMMSCRAFT_VERBOSE`): server, transport, error.
fn relay_failed_log(server: SocketAddr, transport: &str, code: u16) {
    if std::env::var_os("COMMSCRAFT_VERBOSE").is_some() {
        eprintln!("relay {transport} {server}: allocation failed (error {code})");
    }
}
