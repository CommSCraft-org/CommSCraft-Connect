//! The audio media core of one call (sans-I/O): codec, RTP, SRTP, jitter buffer, DTMF and RTCP,
//! plus the classification of received packets (STUN, RTP, RTCP).
//!
//! Evidence: files 15 (SR-*), 16 (RT-01 … RT-10, RT-20), 17 (G7-*, G2-*, PL-30), 14 (SD-10,
//! SD-25). Sources: RFC 3550 §6.2 (RTCP interval ≥ 5 s), §6.4; RFC 5761 §4 (RTP/RTCP
//! demultiplexing by the second octet 192–223); draft-ietf-behave-rfc3489bis-02 §10.1 (STUN: the
//! two most significant bits are 0); RFC 4733 §2.5.1.2/§2.5.1.4; [MS-RTP] §2.1 (one packet per
//! datagram, ≤ 1500 octets), §2.2.3–2.2.11 and §3.2–3.2.6 (RTCP profile: probe and packet
//! pair before every report, the fast rates of 250 ms × 40 and 1 s × 21 for packet trains, audio
//! healer metrics and SDES "MS-EVT" with every report, the TURN bandwidth at least five times;
//! RT-22 … RT-24, RT-27); [MS-DTMF] §3.1–3.3.
//!
//! Security by design: nothing reaches the decoder without SRTP authentication (when keys are
//! negotiated); only the negotiated payload types and the peer's first SSRC are accepted; the
//! jitter buffer is bounded (50 packets) and drops late or far-ahead packets; packets > 1500
//! octets are dropped; the playout never blocks or panics.

#![warn(missing_docs)]

use std::collections::BTreeMap;

use commscraft_g711 as g711;
use commscraft_g722 as g722;
use commscraft_rtp as rtp;
use commscraft_sdp as sdp;
use commscraft_srtp as srtp;

/// One frame is 20 ms ([MS-RTP] §2.2.1: 20 ms usual; `a=ptime:20` in our SDP).
/// Loss (fraction of 256, RFC 3550 §6.4.1) in a peer report from which we send redundant
/// audio: about 2 % (inference).
pub const RED_ON_LOSS: u8 = 5;
/// Peer reports in a row without loss after which redundancy stops (inference).
pub const RED_OFF_REPORTS: u32 = 6;
/// Length of an audio frame (ms).
pub const FRAME_MS: u32 = 20;
/// Target jitter-buffer delay in frames (design: 60 ms) and its bound.
pub const JITTER_FRAMES: u32 = 3;
/// See [`JITTER_FRAMES`].
pub const MAX_BUFFERED: usize = 50;
/// After this many frames played from an empty buffer the playout starts over and waits for
/// the target delay again (design value: 100 ms) – a peer that paused (hold, silence) resumes
/// with sequence numbers behind our playout position.
pub const RESYNC_FRAMES: u32 = 5;
/// RTCP report interval (RFC 3550 §6.2: minimum 5 s).
pub const RTCP_INTERVAL_MS: u64 = 5000;
/// What we can receive on an audio-only path, the start of the audio estimate (design value:
/// the video capacity we declare, `sdp::video::MEDIABW_KBPS`).
pub const AUDIO_CAPACITY_BPS: u32 = sdp::video::MEDIABW_KBPS * 1000;
/// [MS-RTP] §3.2.2/§3.2.6: packet pair fast rate (250 ms, 40 times), packet train fast rate
/// (1 s, 21 times), five packet train packets after the pair (§2.2.7).
pub const PAIR_FAST_MS: u64 = 250;
/// See [`PAIR_FAST_MS`].
pub const PAIR_FAST_COUNT: u32 = 40;
/// See [`PAIR_FAST_MS`].
pub const TRAIN_FAST_MS: u64 = 1000;
/// See [`PAIR_FAST_MS`].
pub const TRAIN_FAST_COUNT: u32 = 21;
/// See [`PAIR_FAST_MS`].
pub const TRAIN_PACKETS: u8 = 5;
/// Policy and TURN bandwidth: sent at least five times per value ([MS-RTP] §3.2, RT-27).
const BANDWIDTH_REPEAT: u8 = 5;
/// Duration of a DTMF digit and update step, in 8 kHz units (100 ms, 20 ms).
const DTMF_DURATION: u16 = 800;
const DTMF_STEP: u16 = 160;

/// What a received datagram is (RFC 5761 §4, STUN-02 §10.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A STUN message.
    Stun,
    /// A DTLS record (DTLS-SRTP, SR-85).
    Dtls,
    /// An RTP packet.
    Rtp,
    /// An RTCP packet.
    Rtcp,
    /// Anything else.
    Other,
}

/// What a datagram on a media path is, by its first octet ([RFC 7983] §7: 0–3 STUN, 20–63
/// DTLS, 128–191 RTP/RTCP).
///
/// [RFC 7983]: https://www.rfc-editor.org/rfc/rfc7983
pub fn classify(p: &[u8]) -> Kind {
    match (p.first(), p.get(1)) {
        (Some(b0), _) if *b0 <= 3 && p.len() >= 20 => Kind::Stun,
        (Some(b0), _) if (20..=63).contains(b0) && p.len() >= 13 => Kind::Dtls,
        (Some(b0), Some(b1)) if b0 >> 6 == 2 && (192..=223).contains(b1) => Kind::Rtcp,
        (Some(b0), Some(_)) if b0 >> 6 == 2 && p.len() >= 12 => Kind::Rtp,
        _ => Kind::Other,
    }
}

/// Why a stream could not be set up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The negotiated codec is not one we implement (or Opus without a registered coder).
    Codec,
    /// The video stream cannot be set up (the reason).
    Video(&'static str),
}

/// The SRTP contexts of one stream from our key and the peer's (SDES, SD-10; RFC 7714 §14.1):
/// both keys must be of one suite, AES_CM_128_HMAC_SHA1_80 or AEAD_AES_256_GCM.
pub fn srtp_pair(
    ours: &sdp::Key,
    theirs: &sdp::Key,
) -> Result<(srtp::Context, srtp::Context), Error> {
    if ours.suite != theirs.suite {
        return Err(Error::Video("the keys are of two suites"));
    }
    Ok((srtp_context(ours)?, srtp_context(theirs)?))
}

fn srtp_context(k: &sdp::Key) -> Result<srtp::Context, Error> {
    const BAD: Error = Error::Video("SRTP key");
    match k.suite {
        sdp::Suite::AesCm128HmacSha1_80 => {
            let key: &[u8; 16] = k.master_key().try_into().map_err(|_| BAD)?;
            let salt: &[u8; 14] = k.master_salt().try_into().map_err(|_| BAD)?;
            Ok(srtp::Context::new(key, salt, k.mki))
        }
        sdp::Suite::AeadAes256Gcm => {
            let salt: &[u8; 12] = k.master_salt().try_into().map_err(|_| BAD)?;
            srtp::Context::new_gcm(srtp::AeadSuite::Aes256Gcm, k.master_key(), salt)
                .map_err(|_| BAD)
        }
    }
}

/// A codec implemented outside this crate (Opus through a system library): 20 ms of mono
/// samples at the coder's rate to one payload and back. Errors are reported as `false`; the
/// frame is then not sent, or concealed like a lost one.
pub trait AudioCodec: Send {
    /// Encodes one frame; `false` on an error.
    fn encode(&mut self, pcm: &[i16], out: &mut Vec<u8>) -> bool;
    /// Decodes one payload; `false` on an error.
    fn decode(&mut self, payload: &[u8], out: &mut Vec<i16>) -> bool;
}

/// Who codes Opus in this process, and at which sample rate the device side runs (the client
/// 48 kHz, a mixer 16 kHz; Opus codes and decodes at 8, 12, 16, 24 or 48 kHz).
#[derive(Clone, Copy)]
pub struct OpusProvider {
    /// The device side's sample rate.
    pub sample_rate: u32,
    /// Makes a coder for a sample rate.
    pub new: fn(u32) -> Result<Box<dyn AudioCodec>, String>,
}

static OPUS: std::sync::OnceLock<OpusProvider> = std::sync::OnceLock::new();

/// Registers the Opus coder once per process (a second registration is ignored). Without
/// one, offers and answers do not carry Opus.
pub fn register_opus(p: OpusProvider) -> bool {
    [8_000, 12_000, 16_000, 24_000, 48_000].contains(&p.sample_rate) && OPUS.set(p).is_ok()
}

/// Whether Opus can be negotiated here.
pub fn opus_available() -> bool {
    OPUS.get().is_some()
}

enum Encoder {
    G722(Box<g722::Encoder>),
    G711(g711::Law),
    External(Box<dyn AudioCodec>),
}

enum Decoder {
    G722(Box<g722::Decoder>),
    G711(g711::Law),
    External(Box<dyn AudioCodec>),
}

/// Statistics for the user interface and diagnostics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// RTP packets sent.
    pub sent: u64,
    /// RTP packets received.
    pub received: u64,
    /// Packets dropped.
    pub dropped: u64,
    /// Frames concealed (lost or not decodable).
    pub concealed: u64,
    /// Frames handed to the speaker since playout started.
    pub played: u64,
    /// Lost packets whose frame came from a redundant block of a later one ([MS-RTPRADEX]).
    pub recovered: u64,
    /// Packets sent with a redundant block.
    pub sent_redundant: u64,
    /// Other participants' packets forwarded on this stream (a forwarding unit).
    pub forwarded: u64,
}

/// Running average and maximum of a metric.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Acc {
    sum: u64,
    n: u32,
    max: u64,
    /// The latest value (for the live figures of the call window).
    last: u64,
}

impl Acc {
    fn add(&mut self, v: u64) {
        self.sum = self.sum.saturating_add(v);
        self.n = self.n.saturating_add(1);
        self.max = self.max.max(v);
        self.last = v;
    }

    fn last(&self) -> Option<u64> {
        (self.n > 0).then_some(self.last)
    }

    fn avg(&self) -> Option<u64> {
        (self.n > 0).then(|| self.sum / u64::from(self.n))
    }

    fn max(&self) -> Option<u64> {
        (self.n > 0).then_some(self.max)
    }
}

/// The network figures of one direction for the quality report ([MS-QoE] §2.2.1, Network:
/// Jitter/InterArrival in ms, PacketLoss/LossRate as a fraction, Delay/RoundTrip in ms,
/// Utilization/Packets; QE-02). Only what RTP/RTCP measures (OB-47: no MOS estimates).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StreamQuality {
    /// The stream's SSRC.
    pub ssrc: u32,
    /// Packets counted.
    pub packets: u64,
    /// Average jitter (ms).
    pub jitter_avg_ms: Option<u32>,
    /// Largest jitter (ms).
    pub jitter_max_ms: Option<u32>,
    /// Loss rate in parts per million (fraction lost / 256, RFC 3550 §6.4.1).
    pub loss_avg_ppm: Option<u32>,
    /// Largest loss rate (parts per million).
    pub loss_max_ppm: Option<u32>,
    /// Average round trip (ms).
    pub rtt_avg_ms: Option<u32>,
    /// Largest round trip (ms).
    pub rtt_max_ms: Option<u32>,
    /// The latest report's figures (the live view of the call; MCE-03).
    pub jitter_now_ms: Option<u32>,
    /// See `jitter_now_ms`.
    pub loss_now_ppm: Option<u32>,
    /// See `jitter_now_ms`.
    pub rtt_now_ms: Option<u32>,
}

/// Both directions of a call's audio for the quality report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallQuality {
    /// What we received (from our own reception statistics); `None` before the first packet.
    pub inbound: Option<StreamQuality>,
    /// What we sent (from the peer's reception reports about our stream; RTT from LSR/DLSR).
    pub outbound: StreamQuality,
    /// Codec name as in the SDP (rtpmap) and its sample rate.
    pub codec: &'static str,
    /// See `codec`.
    pub sample_rate: u32,
    /// The counters of the call (received, dropped, concealed, recovered from redundancy …).
    pub stats: Stats,
}

/// RTCPSendingRate ([MS-RTP] §3.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rate {
    Normal,
    PairFast,
    TrainFast,
}

/// What the peer told us in its reports' profile extensions (for bandwidth management).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PeerReports {
    /// The peer's estimate of the bandwidth from us, bits per second (positive values only).
    pub estimated_bps: Option<u32>,
    /// The bandwidth policy's limit the peer reported (bits per second).
    pub policy_bps: Option<u32>,
    /// The TURN server's bandwidth the peer reported (bits per second).
    pub turn_bps: Option<u32>,
    /// The peer's receive limit (bits per second).
    pub receiver_limit_bps: Option<u32>,
    /// Concealed and total 10 ms frames at the peer (audio healer, §2.2.11.7).
    pub healer: Option<(u32, u32)>,
    /// The peer's quality figures, if reported.
    pub quality: Option<rtp::Quality>,
}

/// The media of one call. Sample rate 16 kHz for G.722, 8 kHz for G.711.
pub struct Audio {
    codec: sdp::Codec,
    /// Device-side sample rate and RTP clock (8000 for G.711/G.722, RFC 3551 §4.5.2; 48000
    /// for Opus, RFC 7587 §4.1).
    device_rate: u32,
    clock: u32,
    pt: u8,
    dtmf_pt: Option<u8>,
    /// Redundant audio ([MS-RTPRADEX], PL-20): the negotiated payload type, whether we add the
    /// previous frame to each packet, the previous frame with its timestamp, and the peer's
    /// reports in a row without loss.
    red_pt: Option<u8>,
    red_sending: bool,
    red_previous: Option<(u32, Vec<u8>)>,
    red_clean_reports: u32,
    encoder: Encoder,
    tx_srtp: Option<srtp::Context>,
    rx_srtp: Option<srtp::Context>,
    /// DTLS-SRTP negotiated, keys not yet there (SR-85): nothing is sent or taken in the clear.
    awaiting_keys: bool,
    /// The peer (an MCU) sends SSRTP ([MS-SSRTP], SD-12); RTCP stays SRTCP (§3.1.5.2).
    rx_ssrtp: bool,
    sender: rtp::Sender,
    receiver: rtp::Receiver,
    remote_ssrc: Option<u32>,
    /// Our estimate of the incoming path, reported in every report (RT-28, RT-29).
    estimator: rate::Estimator,
    /// The peer's stream: jitter buffer and decoder.
    jitter: Jitter,
    /// Further sources of a selective forwarding unit, each with its own SSRC, jitter buffer
    /// and decoder, mixed into the playout (RFC 7667 §3.7); `None`: one source only (RT-02).
    sources: Option<Vec<Source>>,
    /// The listener's volume per source SSRC in percent (0–200; at most [`MAX_VOLUMES`]):
    /// only for further sources, the peer's own stream stays as it is.
    volumes: BTreeMap<u32, u16>,
    /// A forwarding unit's terms (`sdp::Negotiated::sfu`): every frame carries its audio level
    /// under this extension ID (RFC 6464), and SRTP runs with Cryptex (RFC 9335) both ways, so
    /// the level is not readable on the path (RFC 6464 §5).
    audio_level: Option<u8>,
    /// A forwarding unit's leg: the peer's decrypted packets of the negotiated codec, kept for
    /// [`Audio::take_received`] (at most [`MAX_KEPT`]).
    kept: Option<Vec<Vec<u8>>>,
    /// End to end (SR-104): every audio frame SFrame-encrypted for the conference's MLS group
    /// (draft-ietf-avtcore-rtp-sframe-03, per frame, one packet per frame). Nothing is sent
    /// before the first epoch's keys, no DTMF and no redundancy; what does not decrypt is
    /// dropped, never played as plaintext.
    e2ee: Option<Box<commscraft_sframe::media::MediaKeys>>,
    muted: bool,
    /// False while the call is on hold (ours or the peer's): no RTP is sent, RTCP continues.
    sending: bool,
    /// Early media (MS-SDPEXT §3.1.5.12.2): only DTMF is sent, and only after a packet arrived.
    early: bool,
    dtmf_queue: Vec<(bool, [u8; 4])>,
    dtmf_timestamp: u32,
    last_dtmf_end: Option<u32>,
    next_rtcp: u64,
    cname: String,
    /// Middle 32 bits of the peer's last SR NTP time and when it arrived (LSR/DLSR, RFC 3550
    /// §6.4.1).
    last_sr: Option<(u32, u64)>,
    rate: Rate,
    /// BandwidthEstSendingMode: packet pair (false) or packet train (true).
    train_mode: bool,
    fast_count: u32,
    /// The TURN server's bandwidth for this stream and how often it is still to be sent.
    turn_bps: Option<(u32, u8)>,
    /// The bandwidth policy server's bandwidth, the same way.
    policy_bps: Option<(u32, u8)>,
    /// What the peer reported.
    pub peer: PeerReports,
    /// The counters.
    pub stats: Stats,
    /// Quality figures: our reception (jitter, loss), the peer's reports about our stream
    /// (jitter, loss, round trip), and our last sender reports for the round trip (RFC 3550
    /// §6.4.1: RTT = arrival − LSR − DLSR).
    q_in_jitter: Acc,
    q_in_loss: Acc,
    q_out_jitter: Acc,
    q_out_loss: Acc,
    q_rtt: Acc,
    sr_sent: [(u32, u64); 4],
    sr_next: usize,
}

/// Further sources besides the first on one stream (a selective forwarding unit forwards the
/// loudest few participants; inference: eight leave room for turns of speakers).
pub const MAX_SOURCES: usize = 8;
/// Sources with a volume of their own (a conference has at most 250 users).
pub const MAX_VOLUMES: usize = 256;
/// Packets kept for forwarding between two calls of `take_received` (a frame every 20 ms; the
/// unit takes them every few ms).
pub const MAX_KEPT: usize = 16;
/// The level up to which a frame counts as voice activity (−dBov; inference).
pub const VAD_DBOV: u8 = 50;
/// A source silent for this many frames (10 s) gives its place to a new one.
pub const SOURCE_IDLE_FRAMES: u32 = 500;

/// A jitter buffer with its decoder: the peer's stream, or one further source.
struct Jitter {
    decoder: Decoder,
    /// Extended sequence → payload.
    buffer: BTreeMap<u64, Vec<u8>>,
    next_play: Option<u64>,
    /// Frames in a row played without a packet.
    starved: u32,
    highest: Option<u64>,
    last_frame: Vec<i16>,
}

/// What became of a packet given to the jitter buffer.
struct Stored {
    kept: bool,
    recovered: u32,
}

impl Jitter {
    fn new(decoder: Decoder) -> Self {
        Jitter {
            decoder,
            buffer: BTreeMap::new(),
            next_play: None,
            starved: 0,
            highest: None,
            last_frame: Vec::new(),
        }
    }

    /// Extends a 16-bit sequence number relative to the highest seen.
    fn extend(&mut self, seq: u16) -> u64 {
        let ext = match self.highest {
            None => u64::from(seq) + (1 << 16),
            Some(h) => {
                let base = h & !0xffff;
                let candidates = [base.wrapping_sub(1 << 16), base, base + (1 << 16)];
                candidates
                    .iter()
                    .map(|b| b + u64::from(seq))
                    .min_by_key(|c| c.abs_diff(h))
                    .unwrap_or(h)
            }
        };
        if self.highest.is_none_or(|h| ext > h) {
            self.highest = Some(ext);
        }
        ext
    }

    /// Stores a frame and the redundant older frames that came with it (distance in frames).
    fn insert(&mut self, seq: u16, primary: Vec<u8>, redundant: Vec<(u64, Vec<u8>)>) -> Stored {
        let ext = self.extend(seq);
        let mut recovered = 0;
        // A frame lost earlier and still to be played comes from the redundant block.
        for (distance, data) in redundant {
            let Some(at) = ext.checked_sub(distance) else {
                continue;
            };
            let playable = self.next_play.is_none_or(|n| at >= n);
            if playable && !self.buffer.contains_key(&at) && self.buffer.len() < MAX_BUFFERED {
                self.buffer.insert(at, data);
                recovered += 1;
            }
        }
        let window_ok = match self.next_play {
            Some(n) => ext >= n && ext < n + MAX_BUFFERED as u64,
            None => true,
        };
        if !window_ok || self.buffer.len() >= MAX_BUFFERED {
            return Stored {
                kept: false,
                recovered,
            };
        }
        self.buffer.insert(ext, primary);
        Stored {
            kept: true,
            recovered,
        }
    }

    /// One frame of `n` samples. Silence until the buffer holds the target delay; a missing
    /// packet is concealed by the previous frame at half level.
    fn play(&mut self, n: usize, stats: &mut Stats) -> Vec<i16> {
        let start = match self.next_play {
            Some(s) => s,
            None => {
                let (Some(&first), true) = (
                    self.buffer.keys().next(),
                    self.buffer.len() >= JITTER_FRAMES as usize,
                ) else {
                    return vec![0; n];
                };
                self.next_play = Some(first);
                first
            }
        };
        self.next_play = Some(start + 1);
        stats.played += 1;
        let mut out = Vec::with_capacity(n);
        match self.buffer.remove(&start) {
            Some(payload) => {
                self.starved = 0;
                let ok = match &mut self.decoder {
                    Decoder::G722(d) => {
                        d.decode(&payload, &mut out);
                        true
                    }
                    Decoder::G711(l) => {
                        l.decode(&payload, &mut out);
                        true
                    }
                    Decoder::External(c) => c.decode(&payload, &mut out),
                };
                if ok {
                    out.resize(n, 0);
                    self.last_frame.clone_from(&out);
                } else {
                    // Undecodable: concealed like a lost frame.
                    stats.concealed += 1;
                    out = self.last_frame.iter().map(|s| s / 2).collect();
                    out.resize(n, 0);
                    self.last_frame.clone_from(&out);
                }
            }
            None => {
                stats.concealed += 1;
                out = self.last_frame.iter().map(|s| s / 2).collect();
                out.resize(n, 0);
                self.last_frame.clone_from(&out);
                self.starved = self.starved.saturating_add(1);
                if self.starved >= RESYNC_FRAMES && self.buffer.is_empty() {
                    // Start over: the next packets set the playout position again.
                    self.next_play = None;
                    self.starved = 0;
                }
            }
        }
        // Drop anything that can no longer be played.
        self.buffer.retain(|k, _| *k > start);
        out
    }
}

/// A further source of a forwarding unit.
struct Source {
    ssrc: u32,
    receiver: rtp::Receiver,
    jitter: Jitter,
    /// Frames played since its last packet.
    idle: u32,
}

/// A decoder for a further source.
fn new_decoder(codec: sdp::Codec, device_rate: u32) -> Result<Decoder, Error> {
    Ok(match codec {
        sdp::Codec::G722 => Decoder::G722(Box::new(g722::Decoder::new())),
        sdp::Codec::Pcmu => Decoder::G711(g711::Law::Ulaw),
        sdp::Codec::Pcma => Decoder::G711(g711::Law::Alaw),
        sdp::Codec::Opus => {
            let p = OPUS.get().ok_or(Error::Codec)?;
            Decoder::External((p.new)(device_rate).map_err(|_| Error::Codec)?)
        }
    })
}

impl std::fmt::Debug for Audio {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Audio")
            .field("codec", &self.codec)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl Audio {
    /// `our_key`: the key we offered/answered (we encrypt with it); the peer's key is in
    /// `negotiated`. `random`: 10 bytes from a CSPRNG for SSRC/sequence/timestamp.
    pub fn new(
        negotiated: &sdp::Negotiated,
        our_key: Option<&sdp::Key>,
        random: [u8; 10],
        cname: &str,
    ) -> Result<Self, Error> {
        let mut device_rate = 8000;
        let (encoder, decoder) = match negotiated.codec {
            sdp::Codec::G722 => (
                Encoder::G722(Box::new(g722::Encoder::new())),
                Decoder::G722(Box::new(g722::Decoder::new())),
            ),
            sdp::Codec::Pcmu => (
                Encoder::G711(g711::Law::Ulaw),
                Decoder::G711(g711::Law::Ulaw),
            ),
            sdp::Codec::Pcma => (
                Encoder::G711(g711::Law::Alaw),
                Decoder::G711(g711::Law::Alaw),
            ),
            sdp::Codec::Opus => {
                let p = OPUS.get().ok_or(Error::Codec)?;
                device_rate = p.sample_rate;
                (
                    Encoder::External((p.new)(device_rate).map_err(|_| Error::Codec)?),
                    Decoder::External((p.new)(device_rate).map_err(|_| Error::Codec)?),
                )
            }
        };
        if negotiated.codec == sdp::Codec::G722 {
            device_rate = 16000;
        }
        // Both sides encrypt or neither (the SDP layer enforces the policy).
        let (tx_srtp, rx_srtp) = match (our_key, negotiated.remote_key.as_ref()) {
            (Some(o), Some(r)) => {
                let (mut tx, mut rx) = srtp_pair(o, r)?;
                if negotiated.sfu.is_some() {
                    tx.set_cryptex();
                    rx.set_cryptex();
                }
                (Some(tx), Some(rx))
            }
            _ => (None, None),
        };
        Ok(Audio {
            codec: negotiated.codec,
            device_rate,
            clock: negotiated.codec.clock_rate(),
            pt: negotiated.payload_type,
            dtmf_pt: negotiated.dtmf_payload_type,
            red_pt: negotiated.red_payload_type,
            red_sending: false,
            red_previous: None,
            red_clean_reports: 0,
            encoder,
            jitter: Jitter::new(decoder),
            sources: None,
            volumes: BTreeMap::new(),
            audio_level: negotiated.sfu,
            kept: None,
            e2ee: None,
            tx_srtp,
            rx_srtp,
            awaiting_keys: negotiated.dtls.is_some(),
            rx_ssrtp: negotiated.ssrtp,
            sender: rtp::Sender::new(random),
            receiver: rtp::Receiver::default(),
            remote_ssrc: None,
            estimator: rate::Estimator::new(AUDIO_CAPACITY_BPS),
            muted: false,
            sending: true,
            early: false,
            dtmf_queue: Vec::new(),
            dtmf_timestamp: 0,
            last_dtmf_end: None,
            next_rtcp: 0,
            last_sr: None,
            rate: Rate::Normal,
            train_mode: false,
            fast_count: 0,
            turn_bps: None,
            policy_bps: None,
            peer: PeerReports::default(),
            cname: cname
                .chars()
                .filter(|c| c.is_ascii_graphic())
                .take(64)
                .collect(),
            stats: Stats::default(),
            q_in_jitter: Acc::default(),
            q_in_loss: Acc::default(),
            q_out_jitter: Acc::default(),
            q_out_loss: Acc::default(),
            q_rtt: Acc::default(),
            sr_sent: [(0, 0); 4],
            sr_next: 0,
        })
    }

    /// The quality figures so far (function 45, QE-02).
    pub fn quality(&self) -> CallQuality {
        let per_ms = u64::from(self.clock / 1000).max(1);
        let ms = |a: &Acc, f: fn(&Acc) -> Option<u64>| {
            f(a).map(|v| u32::try_from(v / per_ms).unwrap_or(u32::MAX))
        };
        let frac = |v: Option<u64>| {
            v.map(|x| u32::try_from(x.min(256) * 1_000_000 / 256).unwrap_or(1_000_000))
        };
        let rtt = |v: Option<u64>| v.map(|x| u32::try_from(x).unwrap_or(u32::MAX));
        CallQuality {
            inbound: self.remote_ssrc.map(|ssrc| StreamQuality {
                ssrc,
                packets: self.stats.received,
                jitter_avg_ms: ms(&self.q_in_jitter, Acc::avg),
                jitter_max_ms: ms(&self.q_in_jitter, Acc::max),
                loss_avg_ppm: frac(self.q_in_loss.avg()),
                loss_max_ppm: frac(self.q_in_loss.max()),
                rtt_avg_ms: None,
                rtt_max_ms: None,
                jitter_now_ms: ms(&self.q_in_jitter, Acc::last),
                loss_now_ppm: frac(self.q_in_loss.last()),
                rtt_now_ms: None,
            }),
            outbound: StreamQuality {
                ssrc: self.sender.ssrc,
                packets: self.stats.sent,
                jitter_avg_ms: ms(&self.q_out_jitter, Acc::avg),
                jitter_max_ms: ms(&self.q_out_jitter, Acc::max),
                loss_avg_ppm: frac(self.q_out_loss.avg()),
                loss_max_ppm: frac(self.q_out_loss.max()),
                rtt_avg_ms: rtt(self.q_rtt.avg()),
                rtt_max_ms: rtt(self.q_rtt.max()),
                jitter_now_ms: ms(&self.q_out_jitter, Acc::last),
                loss_now_ppm: frac(self.q_out_loss.last()),
                rtt_now_ms: rtt(self.q_rtt.last()),
            },
            codec: self.codec.name(),
            sample_rate: self.sample_rate(),
            stats: self.stats,
        }
    }

    /// Samples per second of the device side.
    pub fn sample_rate(&self) -> u32 {
        self.device_rate
    }

    /// Samples per 20 ms frame.
    pub fn frame_samples(&self) -> usize {
        (self.sample_rate() / 1000 * FRAME_MS) as usize
    }

    /// RTP timestamp units per frame: 8000 Hz clock for G.711/G.722 (RFC 3551 §4.5.2), 48000
    /// for Opus (RFC 7587 §4.1).
    fn frame_ticks(&self) -> u32 {
        self.clock / 1000 * FRAME_MS
    }

    /// The codec clock per 8000 Hz tick (1, or 6 for Opus).
    fn clock_factor(&self) -> u32 {
        (self.clock / 8000).max(1)
    }

    /// Mutes (`true`: silence goes out instead of the input) or unmutes.
    pub fn set_muted(&mut self, muted: bool) {
        self.muted = muted;
    }

    /// The negotiated codec.
    pub fn codec(&self) -> sdp::Codec {
        self.codec
    }

    /// Early media until the call is answered: no speech, DTMF only after the first received
    /// packet (SD-50).
    pub fn set_early(&mut self, early: bool) {
        self.early = early;
    }

    /// Hold: no RTP while `false` (RFC 3264 §8.4: inactive/recvonly streams carry no media).
    pub fn set_sending(&mut self, sending: bool) {
        self.sending = sending;
        if !sending {
            self.dtmf_queue.clear();
        }
    }

    /// Queues a DTMF digit (RFC 4733, MS-DTMF); refused if no telephone-event was negotiated.
    pub fn send_dtmf(&mut self, digit: char) -> bool {
        // No telephone events end to end (SR-104).
        if self.e2ee.is_some() {
            return false;
        }
        match (self.dtmf_pt, rtp::dtmf_event(digit)) {
            (Some(_), Some(ev)) if self.dtmf_queue.is_empty() => {
                // Durations in the event clock, which is the codec's (RFC 4733 §2.1).
                let f = u16::try_from(self.clock_factor()).unwrap_or(1);
                self.dtmf_queue = rtp::dtmf_packets(
                    ev,
                    DTMF_DURATION.saturating_mul(f),
                    DTMF_STEP.saturating_mul(f),
                    10,
                );
                self.dtmf_timestamp = self.sender.timestamp();
                true
            }
            _ => false,
        }
    }

    fn protect(&mut self, packet: Vec<u8>) -> Option<Vec<u8>> {
        match self.tx_srtp.as_mut() {
            Some(c) => c.protect_rtp(&packet).ok(),
            None if self.awaiting_keys => None,
            None => Some(packet),
        }
    }

    /// The SRTP contexts from the DTLS handshake (SR-85): from now on media flows.
    pub fn set_srtp(&mut self, mut tx: srtp::Context, mut rx: srtp::Context) {
        if self.audio_level.is_some() {
            tx.set_cryptex();
            rx.set_cryptex();
        }
        self.tx_srtp = Some(tx);
        self.rx_srtp = Some(rx);
        self.awaiting_keys = false;
    }

    /// True while DTLS-SRTP keys are awaited.
    pub fn awaiting_keys(&self) -> bool {
        self.awaiting_keys
    }

    /// One captured frame (20 ms) → the RTP (or SRTP) packet to send. During a DTMF digit the
    /// event packets replace audio (RFC 4733 §2.5.1.2: same timestamp, cumulative duration).
    pub fn on_capture(&mut self, pcm: &[i16]) -> Option<Vec<u8>> {
        let ticks = self.frame_ticks();
        if self.e2ee.as_ref().is_some_and(|k| k.epoch().is_none()) {
            self.sender.skip(ticks);
            return None;
        }
        if self.e2ee.is_some() {
            // No telephone events end to end (they are not media frames, §6).
            self.dtmf_queue.clear();
        }
        if !self.sending || (self.early && (self.dtmf_queue.is_empty() || self.stats.received == 0))
        {
            self.sender.skip(ticks);
            return None;
        }
        if !self.dtmf_queue.is_empty() {
            let (marker, payload) = self.dtmf_queue.remove(0);
            let pt = self.dtmf_pt?;
            let p = self
                .sender
                .packet_at(pt, marker, &payload, self.dtmf_timestamp)
                .ok()?;
            self.sender.skip(ticks);
            self.stats.sent += 1;
            // Telephone events are never carried redundantly (PL-20).
            self.red_previous = None;
            return self.protect(p);
        }
        let mut payload = Vec::with_capacity(self.frame_samples());
        let silence;
        let input = if self.muted {
            silence = vec![0i16; self.frame_samples()];
            &silence[..]
        } else {
            pcm.get(..self.frame_samples().min(pcm.len()))?
        };
        match &mut self.encoder {
            Encoder::G722(e) => e.encode(input, &mut payload),
            Encoder::G711(l) => l.encode(input, &mut payload),
            Encoder::External(c) => {
                if !c.encode(input, &mut payload) || payload.is_empty() {
                    self.sender.skip(ticks);
                    return None;
                }
            }
        }
        if let Some(keys) = self.e2ee.as_mut() {
            let Some(p) = keys
                .encrypt(commscraft_sframe::media::Stream::Audio, &payload)
                .ok()
                .and_then(|ct| commscraft_sframe::rtp::packetize(&ct, rtp::MAX_PACKET).ok())
                .filter(|p| p.len() == 1)
                .and_then(|mut p| p.pop())
            else {
                self.sender.skip(ticks);
                return None;
            };
            payload = p;
        }
        let timestamp = self.sender.timestamp();
        let previous = self.red_previous.replace((timestamp, payload.clone()));
        // PL-20: one redundant block, the frame just before (distance 1 ≤ 3), the same codec.
        let red = match (
            self.red_pt,
            self.red_sending && self.e2ee.is_none(),
            previous,
        ) {
            (Some(rpt), true, Some((ts, data))) if timestamp.wrapping_sub(ts) == ticks => {
                rtp::red_payload(self.pt, ticks, &data, &payload).map(|p| (rpt, p))
            }
            _ => None,
        };
        let p = match red {
            Some((rpt, body)) => {
                self.stats.sent_redundant += 1;
                self.sender.packet(rpt, false, &body, ticks).ok()?
            }
            None => self.sender.packet(self.pt, false, &payload, ticks).ok()?,
        };
        // RFC 6464 §3: the level of what was coded, voice activity from the level (inference:
        // above −50 dBov).
        let p = match self.audio_level {
            Some(id) => {
                let level = rtp::level_dbov(input);
                let vad = level <= VAD_DBOV;
                rtp::add_extension(&p, id, &[(u8::from(vad) << 7) | level]).ok()?
            }
            None => p,
        };
        self.stats.sent += 1;
        self.protect(p)
    }

    /// Redundancy on or off from the peer's loss reports. [MS-RTPRADEX] leaves when to send it
    /// to the sender (inference): from [`RED_ON_LOSS`] lost (of 256) on, off again after
    /// [`RED_OFF_REPORTS`] reports in a row without loss.
    fn on_loss_report(&mut self, fraction_lost: u8) {
        if self.red_pt.is_none() {
            return;
        }
        if fraction_lost >= RED_ON_LOSS {
            self.red_sending = true;
            self.red_clean_reports = 0;
        } else if fraction_lost == 0 {
            self.red_clean_reports = self.red_clean_reports.saturating_add(1);
            if self.red_clean_reports >= RED_OFF_REPORTS {
                self.red_sending = false;
            }
        }
    }

    /// Whether packets currently carry the previous frame redundantly.
    pub fn sending_redundancy(&self) -> bool {
        self.red_sending
    }

    /// A received RTP/SRTP packet; `arrival_ticks` in 8000 Hz units (scaled here to the codec
    /// clock). Returns a DTMF digit when an event ended.
    pub fn on_rtp(&mut self, packet: &[u8], arrival_ticks: u32) -> Option<char> {
        let arrival_8k = arrival_ticks;
        let arrival_ticks = arrival_ticks.wrapping_mul(self.clock_factor());
        if packet.len() > rtp::MAX_PACKET {
            self.stats.dropped += 1;
            return None;
        }
        if self.awaiting_keys {
            self.stats.dropped += 1;
            return None;
        }
        let plain = match self.rx_srtp.as_mut() {
            Some(c) => match if self.rx_ssrtp {
                c.unprotect_ssrtp(packet)
            } else {
                c.unprotect_rtp(packet)
            } {
                Ok(p) => p,
                Err(_) => {
                    self.stats.dropped += 1;
                    return None;
                }
            },
            None => packet.to_vec(),
        };
        let Ok(parsed) = rtp::parse(&plain) else {
            self.stats.dropped += 1;
            return None;
        };
        let h = parsed.header;
        // The first authenticated SSRC is the peer; others are dropped (RT-02) – except the
        // further sources of a selective forwarding unit, when allowed.
        // Through a forwarding unit the peer is the unit, known from its first sender report
        // (it forwards RTP only, never the participants' RTCP); until then every packet is a
        // source.
        match self.remote_ssrc {
            None if self.peer_by_report() => {
                self.on_source_rtp(&h, parsed.payload, arrival_ticks);
                return None;
            }
            None => self.remote_ssrc = Some(h.ssrc),
            Some(s) if s != h.ssrc => {
                self.on_source_rtp(&h, parsed.payload, arrival_ticks);
                return None;
            }
            _ => {}
        }
        let is_dtmf = Some(h.payload_type) == self.dtmf_pt;
        let opened;
        let parsed_payload = if self.e2ee.is_some() {
            match (h.payload_type == self.pt)
                .then(|| self.e2ee_open(parsed.payload))
                .flatten()
            {
                Some(p) => {
                    opened = p;
                    &opened[..]
                }
                None => {
                    self.stats.dropped += 1;
                    return None;
                }
            }
        } else {
            parsed.payload
        };
        if !self.receiver.on_packet(&h, arrival_ticks, !is_dtmf) {
            self.stats.dropped += 1;
            return None;
        }
        self.stats.received += 1;
        // Arrival in 8 kHz ticks (wrapping; the estimator restarts its delay reference then).
        self.estimator.on_packet(
            packet.len(),
            h.sequence,
            h.timestamp,
            self.clock,
            u64::from(arrival_8k / 8),
        );
        if is_dtmf {
            let ev = rtp::TelephoneEvent::decode(parsed_payload)?;
            // Report each digit once: on the first end packet (it is sent three times).
            if ev.end && self.last_dtmf_end != Some(h.timestamp) {
                self.last_dtmf_end = Some(h.timestamp);
                return rtp::dtmf_char(ev.event);
            }
            return None;
        }
        if h.payload_type == self.pt {
            if let Some(k) = self.kept.as_mut() {
                if k.len() < MAX_KEPT {
                    k.push(plain.clone());
                }
            }
        }
        let (primary, redundant) = if Some(h.payload_type) == self.red_pt {
            let Ok(red) = rtp::Red::decode(parsed_payload) else {
                self.stats.dropped += 1;
                return None;
            };
            if red.primary_type != self.pt {
                self.stats.dropped += 1;
                return None;
            }
            // Same codec only (PL-20), distance 1–3 frames.
            let ticks = self.frame_ticks();
            let older: Vec<(u64, Vec<u8>)> = red
                .redundant
                .iter()
                .filter(|b| b.payload_type == self.pt)
                .filter_map(|b| {
                    let off = u32::from(b.timestamp_offset);
                    let d = off / ticks;
                    (off % ticks == 0 && (1..=3).contains(&d))
                        .then(|| (u64::from(d), b.data.to_vec()))
                })
                .collect();
            (red.primary.to_vec(), older)
        } else if h.payload_type == self.pt {
            (parsed_payload.to_vec(), Vec::new())
        } else {
            self.stats.dropped += 1;
            return None;
        };
        let stored = self.jitter.insert(h.sequence, primary, redundant);
        self.stats.recovered += u64::from(stored.recovered);
        if !stored.kept {
            self.stats.dropped += 1;
        }
        None
    }

    /// End to end (SR-104): from now on every frame is SFrame, sent only with keys. Once on,
    /// it stays on for this stream (no fallback to plaintext, draft-ietf-avtcore-rtp-sframe-03
    /// §6).
    pub fn enable_e2ee(&mut self) -> Result<(), commscraft_sframe::Error> {
        if self.e2ee.is_none() {
            self.e2ee = Some(Box::new(commscraft_sframe::media::MediaKeys::new()?));
        }
        Ok(())
    }

    /// The SFrame keys of a new epoch of the conference's group.
    pub fn add_e2ee_key(
        &mut self,
        key: &commscraft_sframe::media::EpochKey,
    ) -> Result<(), commscraft_sframe::Error> {
        match self.e2ee.as_mut() {
            Some(k) => k.add(key),
            None => Err(commscraft_sframe::Error::Epoch),
        }
    }

    /// Whether this stream is end to end, and its keys' epoch.
    pub fn e2ee_epoch(&self) -> Option<Option<u64>> {
        self.e2ee.as_ref().map(|k| k.epoch())
    }

    /// An SFrame payload of one packet (S and E set, T = 0, draft §5.1.1) decrypted; `None`
    /// for anything else (a fragment, a packetized payload, a wrong key, a replay).
    fn e2ee_open(&mut self, payload: &[u8]) -> Option<Vec<u8>> {
        use commscraft_sframe::rtp::{E, S, T};
        let keys = self.e2ee.as_mut()?;
        let (&d, ct) = payload.split_first()?;
        if d & (S | E | T) != S | E {
            return None;
        }
        keys.decrypt(commscraft_sframe::media::Stream::Audio, ct)
            .ok()
    }

    /// Allows further sources on this stream (a selective forwarding unit forwards the other
    /// participants with their own SSRCs, RFC 7667 §3.7): each gets its own jitter buffer and
    /// decoder, and the playout mixes them. At most [`MAX_SOURCES`] besides the first; a source
    /// silent for [`SOURCE_IDLE_FRAMES`] frames gives its place up.
    pub fn allow_sources(&mut self) {
        if self.sources.is_none() {
            self.sources = Some(Vec::new());
        }
    }

    /// The listener's volume for one forwarded source (its SSRC, from the roster's `src-id`):
    /// 0 silences it, 100 is as sent, up to 200. Bounded: beyond [`MAX_VOLUMES`] sources a new
    /// setting is refused (false); 100 removes the setting.
    pub fn set_source_volume(&mut self, ssrc: u32, percent: u16) -> bool {
        let percent = percent.min(200);
        if percent == 100 {
            self.volumes.remove(&ssrc);
            return true;
        }
        if !self.volumes.contains_key(&ssrc) && self.volumes.len() >= MAX_VOLUMES {
            return false;
        }
        self.volumes.insert(ssrc, percent);
        true
    }

    /// A forwarding unit's side of the stream: keep the peer's decrypted packets for
    /// [`Audio::take_received`], to be forwarded to the other participants.
    pub fn keep_received(&mut self) {
        if self.kept.is_none() {
            self.kept = Some(Vec::new());
        }
    }

    /// The peer's decrypted packets since the last call (plain RTP with its extension).
    pub fn take_received(&mut self) -> Vec<Vec<u8>> {
        self.kept.as_mut().map(std::mem::take).unwrap_or_default()
    }

    /// True when the stream runs on a forwarding unit's terms (audio level, Cryptex).
    pub fn has_audio_level(&self) -> bool {
        self.audio_level.is_some()
    }

    /// The audio level of a kept packet (RFC 6464) under this stream's extension ID.
    pub fn level_of(&self, plain: &[u8]) -> Option<(bool, u8)> {
        rtp::audio_level(plain, self.audio_level?)
    }

    /// Another participant's packet (from [`Audio::take_received`] of its leg), protected for
    /// this stream; its SSRC, sequence and timestamp stay (RFC 7667 §3.7). Only on a forwarding
    /// unit's terms, while sending, with this stream's payload type and an SSRC other than ours.
    pub fn forward(&mut self, plain: &[u8]) -> Option<Vec<u8>> {
        self.audio_level?;
        if !self.sending || self.early {
            return None;
        }
        let h = rtp::parse(plain).ok()?.header;
        if h.payload_type != self.pt || h.ssrc == self.sender.ssrc {
            return None;
        }
        let out = self.tx_srtp.as_mut()?.protect_rtp(plain).ok()?;
        self.stats.forwarded += 1;
        Some(out)
    }

    /// The SSRCs of the further sources (for the roster's `src-id`, RFC 4575 §5.7.1).
    pub fn source_ssrcs(&self) -> Vec<u32> {
        self.sources.iter().flatten().map(|s| s.ssrc).collect()
    }

    /// On a forwarding unit's terms with sources allowed, the peer is taken from its first
    /// sender report, not from the first packet (which may be a forwarded one).
    fn peer_by_report(&self) -> bool {
        self.sources.is_some() && self.audio_level.is_some()
    }

    /// The sender of the first report is the peer: a source with its SSRC becomes the peer's
    /// stream (its buffer and reception state move over).
    fn adopt_peer(&mut self, ssrc: u32) {
        self.remote_ssrc = Some(ssrc);
        let Some(sources) = self.sources.as_mut() else {
            return;
        };
        if let Some(i) = sources.iter().position(|s| s.ssrc == ssrc) {
            let mut src = sources.swap_remove(i);
            std::mem::swap(&mut self.jitter, &mut src.jitter);
            std::mem::swap(&mut self.receiver, &mut src.receiver);
        }
    }

    fn on_source_rtp(&mut self, h: &rtp::Header, payload: &[u8], arrival_ticks: u32) {
        // Plain frames of the negotiated codec only (no DTMF or redundancy from a forwarder),
        // never under our own SSRC (a collision, RFC 3550 §8.2).
        if h.payload_type != self.pt || h.ssrc == self.sender.ssrc {
            self.stats.dropped += 1;
            return;
        }
        let opened;
        let payload = if self.e2ee.is_some() {
            match self.e2ee_open(payload) {
                Some(p) => {
                    opened = p;
                    &opened[..]
                }
                None => {
                    self.stats.dropped += 1;
                    return;
                }
            }
        } else {
            payload
        };
        let (codec, rate) = (self.codec, self.device_rate);
        let Some(sources) = self.sources.as_mut() else {
            self.stats.dropped += 1;
            return;
        };
        let i = match sources.iter().position(|s| s.ssrc == h.ssrc) {
            Some(i) => i,
            None => {
                // Room for a new source: a free place, or one that has gone silent.
                if sources.len() >= MAX_SOURCES {
                    match sources.iter().position(|s| s.idle >= SOURCE_IDLE_FRAMES) {
                        Some(old) => {
                            sources.swap_remove(old);
                        }
                        None => {
                            self.stats.dropped += 1;
                            return;
                        }
                    }
                }
                let Ok(decoder) = new_decoder(codec, rate) else {
                    self.stats.dropped += 1;
                    return;
                };
                sources.push(Source {
                    ssrc: h.ssrc,
                    receiver: rtp::Receiver::default(),
                    jitter: Jitter::new(decoder),
                    idle: 0,
                });
                sources.len() - 1
            }
        };
        let Some(src) = sources.get_mut(i) else {
            return;
        };
        if !src.receiver.on_packet(h, arrival_ticks, true) {
            self.stats.dropped += 1;
            return;
        }
        self.stats.received += 1;
        src.idle = 0;
        if !src
            .jitter
            .insert(h.sequence, payload.to_vec(), Vec::new())
            .kept
        {
            self.stats.dropped += 1;
        }
    }

    /// One 20 ms frame for the speaker, called every 20 ms. Silence until the buffer holds the
    /// target delay; a missing packet is concealed by the previous frame at half level. Further
    /// sources (a forwarding unit) are mixed in, each with its own buffer.
    pub fn playout(&mut self) -> Vec<i16> {
        let n = self.frame_samples();
        let mut out = self.jitter.play(n, &mut self.stats);
        if let Some(sources) = self.sources.as_mut() {
            let mut unused = Stats::default();
            for src in sources.iter_mut() {
                src.idle = src.idle.saturating_add(1);
                let frame = src.jitter.play(n, &mut unused);
                let pct = i32::from(self.volumes.get(&src.ssrc).copied().unwrap_or(100));
                for (o, s) in out.iter_mut().zip(frame) {
                    let scaled = (i32::from(s) * pct / 100)
                        .clamp(i32::from(i16::MIN), i32::from(i16::MAX))
                        as i16;
                    *o = o.saturating_add(scaled);
                }
            }
        }
        out
    }

    /// The bandwidth the policy server reserved for this stream ([MS-TURNBWM], bit/s): passed on
    /// in the next five reports ([MS-RTP] §3.2, MUST; policy server bandwidth extension).
    pub fn set_policy_bandwidth(&mut self, bps: u32) {
        if self.policy_bps.map(|(b, _)| b) != Some(bps) {
            self.policy_bps = Some((bps, BANDWIDTH_REPEAT));
        }
    }

    /// The TURN server's bandwidth for this stream ([MS-TURN] §2.2.2.9, kbit/s → bit/s): it is
    /// passed on to the peer in the next five reports ([MS-RTP] §3.2, MUST).
    pub fn set_turn_bandwidth(&mut self, bps: u32) {
        if self.turn_bps.map(|(b, _)| b) != Some(bps) {
            self.turn_bps = Some((bps, BANDWIDTH_REPEAT));
        }
    }

    fn protect_rtcp(&mut self, p: &[u8]) -> Option<Vec<u8>> {
        match self.tx_srtp.as_mut() {
            Some(c) => c.protect_rtcp(p).ok(),
            None if self.awaiting_keys => None,
            None => Some(p.to_vec()),
        }
    }

    /// The RTCP packets due now (RFC 3550 §6.2, [MS-RTP] §3.2.6), protected, to be sent back to
    /// back: probe + report (packet pair), plus five packet train packets in train mode.
    pub fn rtcp_due(&mut self, now_ms: u64, ntp: u64) -> Vec<Vec<u8>> {
        self.estimator.update(now_ms);
        if now_ms < self.next_rtcp {
            return Vec::new();
        }
        self.next_rtcp = now_ms
            + match self.rate {
                Rate::Normal => RTCP_INTERVAL_MS,
                Rate::PairFast => PAIR_FAST_MS,
                Rate::TrainFast => TRAIN_FAST_MS,
            };
        match self.rate {
            Rate::PairFast => {
                self.fast_count += 1;
                if self.fast_count >= PAIR_FAST_COUNT {
                    self.rate = Rate::Normal;
                }
            }
            Rate::TrainFast => {
                self.fast_count += 1;
                if self.fast_count >= TRAIN_FAST_COUNT {
                    self.rate = Rate::Normal;
                }
            }
            Rate::Normal => {}
        }
        let info = rtp::SenderInfo {
            ntp,
            rtp_timestamp: self.sender.timestamp(),
            packets: self.sender.packets,
            octets: self.sender.octets,
        };
        let (lsr, dlsr) = self.last_sr.map_or((0, 0), |(mid, at)| {
            // DLSR in units of 1/65536 s.
            (
                mid,
                (now_ms.saturating_sub(at).saturating_mul(65536) / 1000).min(u64::from(u32::MAX))
                    as u32,
            )
        });
        let mut extensions = Vec::new();
        let reports: Vec<rtp::ReportBlock> = match self.remote_ssrc {
            Some(s) => {
                // Audio healer metrics in every report of the receiving side (§3.2), 10 ms frames.
                let per = u64::from(FRAME_MS / 10);
                let clamp = |v: u64| v.saturating_mul(per).min(u64::from(u32::MAX)) as u32;
                extensions.push(rtp::Extension::AudioHealer {
                    ssrc: s,
                    concealed: clamp(self.stats.concealed),
                    stretched: 0,
                    compressed: 0,
                    total: clamp(self.stats.played),
                    quality: 0,
                    fec_distance: 0,
                });
                // RT-28: our estimate of the peer's stream (§3.2: "MUST be sent").
                extensions.push(self.estimator.extension(s));
                let rb = self.receiver.report(s, lsr, dlsr);
                self.q_in_jitter.add(u64::from(rb.jitter));
                self.q_in_loss.add(u64::from(rb.fraction_lost));
                vec![rb]
            }
            None => Vec::new(),
        };
        // RT-29: peer info in every report until the peer's positive estimate for our stream
        // arrived ([MS-RTP] §2.2.11.10, §3.2). The link bandwidths are our capacity for the
        // stream (inference: the client knows no link speed; as the video stream does).
        if !self.peer.estimated_bps.is_some_and(|b| b > 0) {
            extensions.push(rtp::Extension::PeerInfo {
                ssrc: self.sender.ssrc,
                inbound: self.estimator.capacity(),
                outbound: self.estimator.capacity(),
                no_cache: true,
            });
        }
        // For the round trip: when this report's NTP middle bits went out.
        if let Some(slot) = self.sr_sent.get_mut(self.sr_next % 4) {
            *slot = ((ntp >> 16) as u32, now_ms);
        }
        self.sr_next = self.sr_next.wrapping_add(1);
        if let Some(c) = self.estimator.take_congestion(ntp) {
            extensions.push(c);
        }
        if let Some((bps, left)) = self.turn_bps.as_mut() {
            if *left > 0 {
                *left -= 1;
                extensions.push(rtp::Extension::TurnBandwidth(*bps));
            }
        }
        if let Some((bps, left)) = self.policy_bps.as_mut() {
            if *left > 0 {
                *left -= 1;
                extensions.push(rtp::Extension::PolicyBandwidth(*bps));
            }
        }
        let report = rtp::Report {
            ssrc: self.sender.ssrc,
            info: Some(info),
            reports: &reports,
            extensions: &extensions,
            cname: &self.cname,
            // m and q start at 0 (unknown); we detect no quality states yet (§3.2).
            quality: Some(rtp::Quality::default()),
        }
        .build();
        let mut plain = vec![rtp::probe(self.sender.ssrc, info), report.clone()];
        if self.train_mode {
            let size = report.len();
            let mut total = 0usize;
            for i in 0..TRAIN_PACKETS {
                total += size;
                let bytes = total.min(usize::from(u16::MAX)) as u16;
                plain.push(rtp::train_packet(
                    self.sender.ssrc,
                    i,
                    TRAIN_PACKETS,
                    bytes,
                    size,
                ));
            }
        }
        plain.iter().filter_map(|p| self.protect_rtcp(p)).collect()
    }

    /// RTCP BYE when the call ends (RFC 3550 §6.6).
    pub fn bye(&mut self) -> Option<Vec<u8>> {
        let p = rtp::bye(self.sender.ssrc, &self.cname);
        self.protect_rtcp(&p)
    }

    /// A received RTCP packet (authenticated and decrypted when keys are set). Returns true for
    /// a BYE of the peer. Applies the [MS-RTP] §3.2.5 rules: a report about our stream starts the
    /// packet pair fast rate once; a positive bandwidth estimate ends it; −6 switches to packet
    /// trains. Probe packets and packet pairs are parsed but not used for estimates (§3.2: "MAY
    /// not be used"), so we never claim to receive them (no −3/−5).
    pub fn on_rtcp(&mut self, packet: &[u8], now_ms: u64) -> bool {
        if self.awaiting_keys {
            return false;
        }
        let plain = match self.rx_srtp.as_mut() {
            Some(c) => match c.unprotect_rtcp(packet) {
                Ok(p) => p,
                Err(_) => return false,
            },
            None => packet.to_vec(),
        };
        let Ok(items) = rtp::parse_rtcp(&plain) else {
            return false;
        };
        if self.remote_ssrc.is_none() && self.peer_by_report() {
            if let Some(ssrc) = items.iter().find_map(|i| match i {
                rtp::Rtcp::SenderReport { ssrc, .. } => Some(*ssrc),
                _ => None,
            }) {
                self.adopt_peer(ssrc);
            }
        }
        let mut bye = false;
        for i in &items {
            let from_peer = |s: &u32| self.remote_ssrc.is_none_or(|r| r == *s);
            match i {
                rtp::Rtcp::Bye { sources } => {
                    bye |= self.remote_ssrc.is_some_and(|s| sources.contains(&s))
                }
                rtp::Rtcp::MediaQuality { ssrc, quality } if from_peer(ssrc) => {
                    self.peer.quality = Some(*quality)
                }
                rtp::Rtcp::SenderReport {
                    ssrc,
                    info,
                    reports,
                    extensions,
                } if from_peer(ssrc) => {
                    self.last_sr = Some(((info.ntp >> 16) as u32, now_ms));
                    self.on_report(reports, extensions, now_ms);
                }
                rtp::Rtcp::ReceiverReport {
                    ssrc,
                    reports,
                    extensions,
                } if from_peer(ssrc) => {
                    self.on_report(reports, extensions, now_ms);
                }
                _ => {}
            }
        }
        bye
    }

    fn on_report(
        &mut self,
        reports: &[rtp::ReportBlock],
        extensions: &[rtp::Extension],
        now_ms: u64,
    ) {
        let ours = reports.iter().any(|r| r.ssrc == self.sender.ssrc);
        let own = self.sender.ssrc;
        for r in reports.iter().filter(|r| r.ssrc == own) {
            self.q_out_jitter.add(u64::from(r.jitter));
            self.q_out_loss.add(u64::from(r.fraction_lost));
            self.on_loss_report(r.fraction_lost);
            // RFC 3550 §6.4.1: RTT = A − LSR − DLSR, here with our send time of that report.
            if r.lsr != 0 {
                if let Some(&(_, at)) = self
                    .sr_sent
                    .iter()
                    .find(|(mid, at)| *mid == r.lsr && *at > 0)
                {
                    let dlsr_ms = u64::from(r.dlsr).saturating_mul(1000) / 65536;
                    let rtt = now_ms.saturating_sub(at).saturating_sub(dlsr_ms);
                    if rtt < 60_000 {
                        self.q_rtt.add(rtt);
                    }
                }
            }
        }
        if ours && !self.train_mode && self.fast_count == 0 && self.rate == Rate::Normal {
            self.rate = Rate::PairFast;
            self.next_rtcp = self.next_rtcp.min(now_ms + PAIR_FAST_MS);
        }
        for e in extensions {
            match *e {
                rtp::Extension::Bandwidth { ssrc, bps, .. }
                    if ssrc == self.sender.ssrc || ssrc == 0 =>
                {
                    if bps == rtp::BANDWIDTH_SEND_TRAIN {
                        if !self.train_mode {
                            self.train_mode = true;
                            self.fast_count = 0;
                            self.rate = Rate::TrainFast;
                            self.next_rtcp = now_ms + TRAIN_FAST_MS;
                        }
                    } else if bps < rtp::BANDWIDTH_SEND_TRAIN {
                        self.peer.estimated_bps = Some(bps);
                        if self.rate == Rate::PairFast {
                            self.rate = Rate::Normal;
                        }
                    }
                }
                rtp::Extension::PolicyBandwidth(b) => self.peer.policy_bps = Some(b),
                rtp::Extension::TurnBandwidth(b) => self.peer.turn_bps = Some(b),
                rtp::Extension::ReceiverLimit(b) => self.peer.receiver_limit_bps = Some(b),
                rtp::Extension::AudioHealer {
                    ssrc,
                    concealed,
                    total,
                    ..
                } if ssrc == self.sender.ssrc => {
                    self.peer.healer = Some((concealed, total));
                }
                _ => {}
            }
        }
    }
}

pub mod data;
pub mod rate;
pub mod video;
mod video_e2ee;
pub use video::{Video, VideoEvent};

#[cfg(test)]
mod rate_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod video_tests;
