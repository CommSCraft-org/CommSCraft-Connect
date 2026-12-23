//! SFrame on video (SR-104): end-to-end encrypted video in a conference of a CommSCraft Core.
//!
//! Every access unit is one SFrame ciphertext (per frame, draft-ietf-avtcore-rtp-sframe-03
//! §5.1.1), split into RTP packets by the SFrame payload format (§5.1). The forwarding unit has
//! no keys: it reassembles the ciphertext and sends it on. To know frame boundaries and key
//! frames without decrypting, every packet carries Video Frame Marking (RFC 9626 §3.2), under
//! Cryptex (RFC 9335) on each hop.
//!
//! Security by design:
//! - The receiver never trusts the independent bit. A middlebox can set it (§9.4: it is
//!   exposed metadata). After decryption the receiver looks at the frame itself.
//! - A decrypted frame is handled as hostile, like any frame from the network (§9.3: the payload
//!   type is not authenticated).
//! - A frame that does not decrypt is dropped and counted, and a key frame is asked for.
//!
//! Without the group's keys a member sends and takes nothing (fail closed).

use std::collections::VecDeque;

use commscraft_rtp as rtp;
use commscraft_sframe as sf;
use commscraft_srtp as srtp;

/// Frames in flight whose Frame Marking is remembered until they complete (design).
const MARKS: usize = 16;

/// One received SFrame video stream (one SSRC): its depacketizer and the independent bit of
/// the frames in flight.
#[derive(Default)]
pub(crate) struct Incoming {
    depacketizer: sf::rtp::Depacketizer,
    marks: VecDeque<(u32, bool)>,
}

/// A reassembled SFrame frame.
pub(crate) struct Received {
    pub ciphertext: Vec<u8>,
    /// The sender's Frame Marking said: a key frame (I bit). Only for forwarding.
    pub independent: bool,
    /// A frame before this one was lost.
    pub lost: bool,
}

impl Incoming {
    /// The stream starts afresh (another source).
    pub fn restart(&mut self) {
        *self = Self::default();
    }

    /// One packet of payload type `pt` (SRTP checked, parsed). It returns the frame this
    /// packet completes. A fragment of another payload type, or a refused one, is dropped.
    pub fn push(
        &mut self,
        h: &rtp::Header,
        payload: &[u8],
        mark: Option<rtp::FrameMarking>,
        pt: u8,
    ) -> Option<Received> {
        if h.payload_type != pt {
            return None;
        }
        if let Some(m) = mark.filter(|m| m.start) {
            if !self.marks.iter().any(|(t, _)| *t == h.timestamp) {
                if self.marks.len() >= MARKS {
                    self.marks.pop_front();
                }
                self.marks.push_back((h.timestamp, m.independent));
            }
        }
        let frame = self
            .depacketizer
            .push(h.sequence, h.payload_type, h.marker, h.timestamp, payload)
            .ok()??;
        let independent = self
            .marks
            .iter()
            .find(|(t, _)| *t == frame.timestamp)
            .is_some_and(|(_, i)| *i);
        self.marks.retain(|(t, _)| *t != frame.timestamp);
        Some(Received {
            ciphertext: frame.ciphertext,
            independent,
            lost: frame.lost,
        })
    }
}

/// The SFrame state of a video stream.
pub(crate) struct State {
    /// The extension ID of Frame Marking (from the SDP).
    pub ext: u8,
    /// A member's keys (`None` on a forwarding unit and before [`crate::Video::enable_e2ee`]).
    pub keys: Option<Box<sf::media::MediaKeys>>,
    /// The forwarding unit's side: frames are forwarded as they are, never decrypted.
    pub forward: bool,
    /// Which of the member's streams this is (its own key context, §9.5).
    pub stream: sf::media::Stream,
    pub main: Incoming,
    /// Further sources in slots (client side), by slot index.
    pub slots: Vec<Incoming>,
    /// Frames that did not decrypt.
    pub dropped: u64,
}

impl State {
    pub fn new(ext: u8, slots: usize) -> Self {
        Self {
            ext,
            keys: None,
            forward: false,
            stream: sf::media::Stream::Video,
            main: Incoming::default(),
            slots: (0..slots).map(|_| Incoming::default()).collect(),
            dropped: 0,
        }
    }

    /// A member's access unit → its SFrame ciphertext; `None` without the group's keys.
    pub fn seal(&mut self, au: &[u8]) -> Option<Vec<u8>> {
        if self.forward {
            return None;
        }
        self.keys.as_mut()?.encrypt(self.stream, au).ok()
    }

    /// A reassembled frame → what goes to the decoder or to the forwarding: the plaintext for a
    /// member, the ciphertext with the sender's I bit on the unit, `None` if it does not
    /// decrypt (counted) or there are no keys. The returned flag is true when the
    /// sender's I bit is the one to use (the unit's side).
    pub fn open(&mut self, r: Received) -> Option<(Vec<u8>, Option<bool>)> {
        if self.forward {
            return Some((r.ciphertext, Some(r.independent)));
        }
        let keys = self.keys.as_mut()?;
        match keys.decrypt(self.stream, &r.ciphertext) {
            Ok(au) => Some((au, None)),
            Err(_) => {
                self.dropped += 1;
                None
            }
        }
    }
}

/// The protected RTP packets of one SFrame ciphertext (§5.1). Every packet carries Frame
/// Marking, and the last one has the marker bit. It returns nothing if the frame cannot be sent.
#[allow(clippy::too_many_arguments)]
pub(crate) fn packets(
    sender: &mut rtp::Sender,
    tx: &mut Option<srtp::Context>,
    pt: u8,
    ext: u8,
    ciphertext: &[u8],
    independent: bool,
    timestamp: u32,
    mtu: usize,
) -> Vec<Vec<u8>> {
    let Ok(payloads) = sf::rtp::packetize(ciphertext, mtu) else {
        return Vec::new();
    };
    let last = payloads.len().saturating_sub(1);
    let mut out = Vec::with_capacity(payloads.len());
    for (i, p) in payloads.iter().enumerate() {
        let mark = rtp::FrameMarking {
            start: i == 0,
            end: i == last,
            independent,
            discardable: false,
        };
        sender.skip_sequence_zero();
        let Ok(packet) = sender.packet_at(pt, i == last, p, timestamp) else {
            return Vec::new();
        };
        let Ok(packet) = rtp::add_extension(&packet, ext, &[mark.encode()]) else {
            return Vec::new();
        };
        let protected = match tx.as_mut() {
            Some(c) => match c.protect_rtp(&packet) {
                Ok(p) => p,
                Err(_) => return Vec::new(),
            },
            None => packet,
        };
        out.push(protected);
    }
    out
}
