//! The RTP payload format for SFrame (draft-ietf-avtcore-rtp-sframe-03).
//!
//! Every RTP payload starts with the SFrame payload descriptor `S E T 0 0 0 0 0` (§4): S on the
//! first fragment of an SFrame ciphertext, E on the last, T = 1 if the ciphertext protects an
//! RTP payload (per packet), 0 if it protects a whole media frame (per frame, §5.1.1).
//! CommSCraft Connect sends per frame only (T = 0) and refuses T = 1, so a middlebox that flips
//! the unauthenticated T bit (§9.2) cannot make a frame be handled as RTP payload.
//!
//! The depacketizer follows §5.2: consecutive sequence numbers from an S to an E fragment, one
//! payload type. It bounds what it buffers (§9.7): [`MAX_PACKETS`] fragments and
//! [`MAX_FRAME`] bytes, and drops everything older than a completed frame.

use std::collections::BTreeMap;

/// The descriptor bit of a first fragment.
pub const S: u8 = 0x80;
/// The descriptor bit of a last fragment.
pub const E: u8 = 0x40;
/// The descriptor bit of a packetized payload origin.
pub const T: u8 = 0x20;
/// Fragments buffered at most: room for a large key frame of about 1.2 MB, padded too
/// ([`crate::pad::padme`] adds up to about 12 %).
pub const MAX_PACKETS: usize = 1024;
/// The largest SFrame ciphertext reassembled (a large key frame).
pub const MAX_FRAME: usize = 4 << 20;

/// Errors of the payload format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// No room for a fragment: `max_payload` must exceed the descriptor byte.
    Mtu,
    /// An empty RTP payload (no descriptor).
    Empty,
    /// A fragment whose T bit says "packetized" (not sent by this format's users).
    Packetized,
}

/// Splits one SFrame ciphertext into RTP payloads of at most `max_payload` bytes, each
/// starting with its descriptor (§5.1, T = 0). The caller sets the RTP marker bit on the last
/// one when the media frame's packetization would (§5.1 step 4.8).
pub fn packetize(ciphertext: &[u8], max_payload: usize) -> Result<Vec<Vec<u8>>, Error> {
    let room = max_payload
        .checked_sub(1)
        .filter(|r| *r > 0)
        .ok_or(Error::Mtu)?;
    let chunks: Vec<&[u8]> = if ciphertext.is_empty() {
        vec![&[][..]]
    } else {
        ciphertext.chunks(room).collect()
    };
    let last = chunks.len() - 1;
    Ok(chunks
        .into_iter()
        .enumerate()
        .map(|(i, c)| {
            let mut d = 0u8;
            if i == 0 {
                d |= S;
            }
            if i == last {
                d |= E;
            }
            let mut p = Vec::with_capacity(c.len() + 1);
            p.push(d);
            p.extend_from_slice(c);
            p
        })
        .collect())
}

struct Fragment {
    descriptor: u8,
    pt: u8,
    marker: bool,
    timestamp: u32,
    data: Vec<u8>,
}

/// A reassembled SFrame ciphertext with the RTP metadata of its packets (§5.2 step 10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// The SFrame ciphertext.
    pub ciphertext: Vec<u8>,
    /// The payload type of its packets.
    pub pt: u8,
    /// The marker bit of the last packet.
    pub marker: bool,
    /// The RTP timestamp of the first packet.
    pub timestamp: u32,
    /// Packets between the previous frame and this one are missing, so at least one frame
    /// was lost. A video receiver then asks for a key frame.
    pub lost: bool,
}

/// Reassembles SFrame ciphertexts from the RTP packets of one stream (one SSRC).
#[derive(Default)]
pub struct Depacketizer {
    packets: BTreeMap<u64, Fragment>,
    bytes: usize,
    /// The highest extended sequence number seen.
    top: Option<u64>,
    /// Packets below this extended sequence number belong to frames already done.
    floor: u64,
    /// A frame was completed (`floor` is set).
    started: bool,
}

impl std::fmt::Debug for Depacketizer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Depacketizer")
            .field("packets", &self.packets.len())
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

impl Depacketizer {
    /// An empty depacketizer.
    pub fn new() -> Self {
        Self::default()
    }

    /// The extended sequence number of `seq`, nearest to the highest one seen.
    fn extend(&mut self, seq: u16) -> u64 {
        let Some(top) = self.top else {
            let ext = (1u64 << 16) | u64::from(seq);
            self.top = Some(ext);
            return ext;
        };
        let base = top & !0xffff;
        let candidates = [base.wrapping_sub(1 << 16), base, base + (1 << 16)];
        let ext = candidates
            .into_iter()
            .map(|b| b | u64::from(seq))
            .min_by_key(|c| c.abs_diff(top))
            .unwrap_or(base | u64::from(seq));
        if ext > top {
            self.top = Some(ext);
        }
        ext
    }

    /// Takes one RTP packet's payload (descriptor first) and returns the frame it completes.
    pub fn push(
        &mut self,
        seq: u16,
        pt: u8,
        marker: bool,
        timestamp: u32,
        payload: &[u8],
    ) -> Result<Option<Frame>, Error> {
        let (&descriptor, data) = payload.split_first().ok_or(Error::Empty)?;
        if descriptor & T != 0 {
            return Err(Error::Packetized);
        }
        let ext = self.extend(seq);
        if ext < self.floor || self.packets.contains_key(&ext) {
            return Ok(None);
        }
        self.bytes += data.len();
        self.packets.insert(
            ext,
            Fragment {
                descriptor,
                pt,
                marker,
                timestamp,
                data: data.to_vec(),
            },
        );
        while self.packets.len() > MAX_PACKETS || self.bytes > MAX_FRAME {
            let Some((_, f)) = self.packets.pop_first() else {
                break;
            };
            self.bytes -= f.data.len();
        }
        Ok(self.complete())
    }

    /// The first run of consecutive packets from an S to an E fragment (§5.2 step 3).
    fn complete(&mut self) -> Option<Frame> {
        let mut start = None;
        let mut prev = None;
        let mut found = None;
        for (&seq, f) in &self.packets {
            if prev.is_some_and(|p: u64| p + 1 != seq) {
                start = None;
            }
            if f.descriptor & S != 0 {
                start = Some(seq);
            }
            prev = Some(seq);
            if let Some(s) = start {
                if f.descriptor & E != 0 {
                    found = Some((s, seq));
                    break;
                }
            }
        }
        let (first, last) = found?;
        let run: Vec<Fragment> = (first..=last)
            .filter_map(|s| self.packets.remove(&s))
            .collect();
        // Older packets can no longer complete a frame before this one.
        let stale: Vec<u64> = self.packets.range(..first).map(|(s, _)| *s).collect();
        for s in stale {
            if let Some(f) = self.packets.remove(&s) {
                self.bytes -= f.data.len();
            }
        }
        let lost = self.started && first > self.floor;
        self.floor = last + 1;
        self.started = true;
        let pt = run.first()?.pt;
        let timestamp = run.first()?.timestamp;
        let marker = run.last()?.marker;
        let mut ciphertext = Vec::with_capacity(run.iter().map(|f| f.data.len()).sum());
        for f in &run {
            self.bytes -= f.data.len();
            ciphertext.extend_from_slice(&f.data);
        }
        // §5.2 step 7: one payload type per frame.
        if run.iter().any(|f| f.pt != pt) {
            return None;
        }
        Some(Frame {
            ciphertext,
            pt,
            marker,
            timestamp,
            lost,
        })
    }

    /// Fragments currently buffered.
    pub fn buffered(&self) -> usize {
        self.packets.len()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn frame(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 7) as u8).collect()
    }

    #[test]
    fn descriptors_follow_the_draft() {
        let p = packetize(&frame(25), 11).unwrap();
        assert_eq!(p.len(), 3);
        assert_eq!(p[0][0], S);
        assert_eq!(p[1][0], 0);
        assert_eq!(p[2][0], E);
        assert_eq!(p.iter().map(|x| x.len()).collect::<Vec<_>>(), [11, 11, 6]);
        let one = packetize(&frame(5), 1200).unwrap();
        assert_eq!(one, vec![[&[S | E][..], &frame(5)[..]].concat()]);
        assert_eq!(packetize(&[], 100).unwrap(), vec![vec![S | E]]);
        assert_eq!(packetize(&frame(5), 1), Err(Error::Mtu));
        assert_eq!(packetize(&frame(5), 0), Err(Error::Mtu));
    }

    #[test]
    fn frames_are_reassembled_in_and_out_of_order() {
        let a = frame(3000);
        let b = frame(10);
        let pa = packetize(&a, 1000).unwrap();
        let pb = packetize(&b, 1000).unwrap();
        let mut d = Depacketizer::new();
        // Sequence numbers wrap: 65534, 65535, 0, 1 for frame a; 2 for frame b.
        let seqs = [65534u16, 65535, 0, 1];
        assert_eq!(d.push(seqs[2], 96, false, 9, &pa[2]).unwrap(), None);
        assert_eq!(d.push(seqs[0], 96, false, 9, &pa[0]).unwrap(), None);
        assert_eq!(
            d.push(2, 96, true, 10, &pb[0]).unwrap().unwrap().ciphertext,
            b
        );
        // Frame a is older than the completed frame b: its fragments are gone.
        assert_eq!(d.buffered(), 0);
        assert_eq!(d.push(seqs[1], 96, false, 9, &pa[1]).unwrap(), None);
        let mut d = Depacketizer::new();
        for i in [3, 1, 0, 2] {
            let f = d.push(seqs[i], 96, i == 3, 9, &pa[i]).unwrap();
            if i == 2 {
                let f = f.unwrap();
                assert_eq!(f.ciphertext, a);
                assert!(f.marker);
                assert_eq!(f.timestamp, 9);
            } else {
                assert!(f.is_none());
            }
        }
        // A duplicate of a delivered fragment does nothing.
        assert_eq!(d.push(seqs[0], 96, false, 9, &pa[0]).unwrap(), None);
    }

    #[test]
    fn a_missing_frame_is_reported_with_the_next_one() {
        let mut d = Depacketizer::new();
        let f = d.push(10, 96, true, 0, &[S | E, 1]).unwrap().unwrap();
        assert!(!f.lost);
        let f = d.push(11, 96, true, 1, &[S | E, 2]).unwrap().unwrap();
        assert!(!f.lost);
        // Packet 12 (a whole frame) never comes; 13 … 14 are the next one.
        assert_eq!(d.push(13, 96, false, 3, &[S, 3]).unwrap(), None);
        let f = d.push(14, 96, true, 3, &[E, 4]).unwrap().unwrap();
        assert!(f.lost && f.ciphertext == [3, 4]);
        // A frame whose first fragment is lost is dropped and reported too.
        assert_eq!(d.push(16, 96, true, 4, &[E, 5]).unwrap(), None);
        let f = d.push(17, 96, true, 5, &[S | E, 6]).unwrap().unwrap();
        assert!(f.lost);
        assert_eq!(d.buffered(), 0);
    }

    #[test]
    fn hostile_fragments_are_bounded_and_refused() {
        let mut d = Depacketizer::new();
        assert_eq!(d.push(1, 96, false, 0, &[]), Err(Error::Empty));
        assert_eq!(
            d.push(1, 96, false, 0, &[S | E | T, 1]),
            Err(Error::Packetized)
        );
        // Fragments that never complete stay bounded.
        for s in 0..2000u16 {
            d.push(s, 96, false, 0, &[0; 100]).unwrap();
        }
        assert!(d.buffered() <= MAX_PACKETS);
        let mut d = Depacketizer::new();
        let big = vec![0u8; 60_000];
        for s in 0..200u16 {
            d.push(s, 96, false, 0, &[&[0u8][..], &big[..]].concat())
                .unwrap();
        }
        assert!(d.bytes <= MAX_FRAME);
        // A gap breaks a frame; another payload type in a frame discards it.
        let mut d = Depacketizer::new();
        assert_eq!(d.push(10, 96, false, 0, &[S, 1]).unwrap(), None);
        assert_eq!(d.push(12, 96, false, 0, &[E, 2]).unwrap(), None);
        assert_eq!(d.push(20, 96, false, 0, &[S, 1]).unwrap(), None);
        assert_eq!(d.push(21, 97, false, 0, &[E, 2]).unwrap(), None);
        assert_eq!(
            d.push(22, 96, false, 0, &[S | E, 3])
                .unwrap()
                .unwrap()
                .ciphertext,
            [3]
        );
    }
}
