//! RTP payloads of the royalty-free video codecs CommSCraft offers besides H.264 UC (which an
//! SfB peer or server keeps using): VP9 (RFC 9628) and AV1 ("RTP Payload Format For AV1",
//! AOMedia v1.0.0). One encoded frame (VP9) or temporal unit (AV1) becomes RTP payloads with
//! the marker on the last one, and back.
//!
//! What we send: VP9 in non-flexible mode with a 15-bit picture ID and no layers (RFC 9628
//! §4.2, pp. 7–13); AV1 OBU elements with length fields (W = 0), the temporal delimiter
//! dropped and OBUs without size fields (AV1 RTP §4.4, §4.5, §5). What we take: both VP9 modes
//! with layer indices, reference indices and a scalability structure skipped; AV1 with any W,
//! fragments joined; the frame handed to the decoder is a VP9 frame as sent, or an AV1
//! temporal unit in the low-overhead format (temporal delimiter first, every OBU with its
//! size).
//!
//! Security by design: every field is read through bounds checks (no indexing); a frame is at
//! most [`MAX_FRAME`] octets in at most [`MAX_PACKETS`] packets, a length field at most eight
//! octets and below 2^32; a gap in the sequence numbers drops the frame, and nothing but a key
//! frame is handed on until one arrives, so the decoder never sees a frame whose references are
//! missing; the depacketizer reports [`Output::Lost`] once per loss for a key frame request.

#![warn(missing_docs)]

/// RTP clock of both formats (RFC 9628 §4.1, p. 5; AV1 RTP §7.1).
pub const CLOCK_RATE: u32 = 90_000;
/// Largest frame or temporal unit (as H.264 UC access units).
pub const MAX_FRAME: usize = 2 * 1024 * 1024;
/// Most packets of one frame.
pub const MAX_PACKETS: usize = 4096;
/// Smallest payload size the packetizer accepts.
pub const MIN_MTU: usize = 64;

/// AV1 OBU types (AV1 Bitstream §6.2.2): sequence header, temporal delimiter, tile list.
const OBU_SEQUENCE_HEADER: u8 = 1;
const OBU_TEMPORAL_DELIMITER: u8 = 2;
const OBU_TILE_LIST: u8 = 8;

/// A video codec this crate packetizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    /// VP9 (RFC 9628).
    Vp9,
    /// AV1 (the AOM RTP payload format).
    Av1,
}

/// Why a frame could not be packetized or a payload was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The frame is larger than [`MAX_FRAME`].
    TooLarge,
    /// The MTU is below [`MIN_MTU`].
    Mtu,
    /// The payload or bitstream is malformed (what).
    Malformed(&'static str),
}

/// One RTP payload and the marker bit of its packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// The payload.
    pub payload: Vec<u8>,
    /// The RTP marker bit (the last packet of a frame).
    pub marker: bool,
}

/// Unsigned LEB128 (AV1 Bitstream §4.10.5): value and octets read; at most eight octets and
/// a value below 2^32.
fn leb128(data: &[u8]) -> Option<(usize, usize)> {
    let mut value: u64 = 0;
    for (i, &b) in data.iter().take(8).enumerate() {
        value |= u64::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            return (value <= u64::from(u32::MAX)).then(|| (value as usize, i + 1));
        }
    }
    None
}

fn put_leb128(mut v: usize, out: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn leb128_len(v: usize) -> usize {
    let mut n = 1;
    let mut v = v >> 7;
    while v > 0 {
        n += 1;
        v >>= 7;
    }
    n
}

/// One OBU of a low-overhead AV1 stream: its type, its header (one or two octets) and its
/// payload; `rest` is what follows. An OBU without size field runs to the end.
struct Obu<'a> {
    kind: u8,
    header: &'a [u8],
    payload: &'a [u8],
}

fn next_obu(data: &[u8]) -> Result<(Obu<'_>, &[u8]), Error> {
    let bad = Error::Malformed("OBU");
    let &h = data.first().ok_or(bad.clone())?;
    if h & 0x80 != 0 {
        return Err(Error::Malformed("OBU forbidden bit"));
    }
    let header_len = if h & 0x04 != 0 { 2 } else { 1 };
    let header = data.get(..header_len).ok_or(bad.clone())?;
    let after = data.get(header_len..).ok_or(bad.clone())?;
    let (payload, rest) = if h & 0x02 != 0 {
        let (size, n) = leb128(after).ok_or(bad.clone())?;
        let body = after.get(n..).ok_or(bad.clone())?;
        (
            body.get(..size).ok_or(bad.clone())?,
            body.get(size..).ok_or(bad)?,
        )
    } else {
        (after, &[][..])
    };
    Ok((
        Obu {
            kind: (h >> 3) & 0x0f,
            header,
            payload,
        },
        rest,
    ))
}

/// Whether a frame is a key frame: VP9 `frame_type` 0 in the uncompressed header (VP9
/// Bitstream §6.2), AV1 a temporal unit with a sequence header (our encoders send one with
/// every key frame).
pub fn is_key(codec: Codec, frame: &[u8]) -> bool {
    match codec {
        Codec::Vp9 => {
            let Some(&b) = frame.first() else {
                return false;
            };
            // frame_marker (2), profile_low_bit, profile_high_bit, [reserved_zero if
            // profile 3], show_existing_frame, frame_type – most significant bit first.
            if b >> 6 != 2 {
                return false;
            }
            let profile = ((b >> 5) & 1) | (((b >> 4) & 1) << 1);
            // Position of show_existing_frame, counted from the most significant bit.
            let mut bit = 4;
            if profile == 3 {
                bit += 1;
            }
            let show_existing = (b >> (7 - bit)) & 1;
            let frame_type = (b >> (6 - bit)) & 1;
            show_existing == 0 && frame_type == 0
        }
        Codec::Av1 => {
            let mut rest = frame;
            for _ in 0..256 {
                match next_obu(rest) {
                    Ok((o, r)) => {
                        if o.kind == OBU_SEQUENCE_HEADER {
                            return true;
                        }
                        if r.is_empty() {
                            return false;
                        }
                        rest = r;
                    }
                    Err(_) => return false,
                }
            }
            false
        }
    }
}

/// Splits encoded frames into RTP payloads.
#[derive(Debug, Clone)]
pub struct Packetizer {
    codec: Codec,
    mtu: usize,
    picture_id: u16,
}

impl Packetizer {
    /// `mtu`: the largest payload; `random`: the start of the VP9 picture ID (RFC 9628 §4.2:
    /// SHOULD start on a random number).
    pub fn new(codec: Codec, mtu: usize, random: u16) -> Result<Packetizer, Error> {
        if mtu < MIN_MTU {
            return Err(Error::Mtu);
        }
        Ok(Packetizer {
            codec,
            mtu,
            picture_id: random & 0x7fff,
        })
    }

    /// The codec.
    pub fn codec(&self) -> Codec {
        self.codec
    }

    /// One frame (VP9) or temporal unit (AV1, low-overhead format) → payloads; `key` marks a
    /// key frame (VP9 P bit, AV1 N bit).
    pub fn packetize(&mut self, frame: &[u8], key: bool) -> Result<Vec<Packet>, Error> {
        if frame.len() > MAX_FRAME {
            return Err(Error::TooLarge);
        }
        let out = match self.codec {
            Codec::Vp9 => self.vp9(frame, key),
            Codec::Av1 => self.av1(frame, key)?,
        };
        if out.len() > MAX_PACKETS {
            return Err(Error::TooLarge);
        }
        Ok(out)
    }

    /// RFC 9628 §4.2 (non-flexible mode, Figure 3): I = 1 with a 15-bit picture ID, P = not a
    /// key frame, B on the first and E on the last packet of the frame, no layers.
    fn vp9(&mut self, frame: &[u8], key: bool) -> Vec<Packet> {
        let pid = self.picture_id;
        self.picture_id = (self.picture_id + 1) & 0x7fff;
        let room = self.mtu - 3;
        let chunks: Vec<&[u8]> = if frame.is_empty() {
            vec![&[][..]]
        } else {
            frame.chunks(room).collect()
        };
        let last = chunks.len() - 1;
        chunks
            .into_iter()
            .enumerate()
            .map(|(i, c)| {
                let mut b0 = 0x80;
                if !key {
                    b0 |= 0x40;
                }
                if i == 0 {
                    b0 |= 0x08;
                }
                if i == last {
                    b0 |= 0x04;
                }
                let mut payload = vec![b0, 0x80 | (pid >> 8) as u8, pid as u8];
                payload.extend_from_slice(c);
                Packet {
                    payload,
                    marker: i == last,
                }
            })
            .collect()
    }

    /// AV1 RTP §4.4, §4.5, §5: OBU elements with leb128 lengths (W = 0); the temporal delimiter
    /// and tile lists are dropped, size fields removed; an element that does not fit is
    /// fragmented (Y on this packet, Z on the next); N on the first packet of a key frame.
    fn av1(&mut self, frame: &[u8], key: bool) -> Result<Vec<Packet>, Error> {
        let mut elements: Vec<Vec<u8>> = Vec::new();
        let mut rest = frame;
        while !rest.is_empty() {
            let (o, r) = next_obu(rest)?;
            rest = r;
            if o.kind == OBU_TEMPORAL_DELIMITER || o.kind == OBU_TILE_LIST {
                continue;
            }
            let mut e = o.header.to_vec();
            if let Some(h) = e.first_mut() {
                *h &= !0x02;
            }
            e.extend_from_slice(o.payload);
            elements.push(e);
            if elements.len() > MAX_PACKETS {
                return Err(Error::TooLarge);
            }
        }
        let mut packets: Vec<Packet> = Vec::new();
        // The packet being filled: payload (aggregation header first) and its Z bit.
        let mut cur = vec![0u8];
        let mut z = false;
        let flush = |cur: &mut Vec<u8>, z: bool, y: bool, packets: &mut Vec<Packet>| {
            let n = key && packets.is_empty();
            if let Some(h) = cur.first_mut() {
                *h = (u8::from(z) << 7) | (u8::from(y) << 6) | (u8::from(n) << 3);
            }
            packets.push(Packet {
                payload: std::mem::replace(cur, vec![0u8]),
                marker: false,
            });
        };
        for e in &elements {
            let mut piece_rest: &[u8] = e;
            loop {
                let room = self.mtu.saturating_sub(cur.len());
                let max_piece = room.saturating_sub(leb128_len(room));
                if max_piece == 0 {
                    // Full between elements: the last element here is complete.
                    flush(&mut cur, z, false, &mut packets);
                    z = false;
                    continue;
                }
                let n = piece_rest.len().min(max_piece);
                let (piece, after) = piece_rest.split_at(n);
                put_leb128(piece.len(), &mut cur);
                cur.extend_from_slice(piece);
                piece_rest = after;
                if piece_rest.is_empty() {
                    break;
                }
                flush(&mut cur, z, true, &mut packets);
                z = true;
                if packets.len() > MAX_PACKETS {
                    return Err(Error::TooLarge);
                }
            }
        }
        if cur.len() > 1 {
            flush(&mut cur, z, false, &mut packets);
        }
        if let Some(p) = packets.last_mut() {
            p.marker = true;
        }
        Ok(packets)
    }
}

/// What the depacketizer hands on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// A complete frame for the decoder.
    Frame {
        /// The frame's bitstream.
        data: Vec<u8>,
        /// Whether it is a key frame.
        key: bool,
    },
    /// Something was lost: ask the sender for a key frame (reported once per loss).
    Lost,
}

/// Reassembles frames from RTP payloads (one SSRC, packets in any order within a frame are not
/// reordered: a gap drops the frame).
#[derive(Debug, Clone)]
pub struct Depacketizer {
    codec: Codec,
    expected: Option<u16>,
    timestamp: Option<u32>,
    frame: Vec<u8>,
    packets: usize,
    started: bool,
    broken: bool,
    key: bool,
    /// Nothing but a key frame is handed on (at the start and after a loss).
    need_key: bool,
    lost_reported: bool,
    /// AV1: an OBU fragment continued in the next packet.
    fragment: Vec<u8>,
}

impl Depacketizer {
    /// A depacketizer for `codec`.
    pub fn new(codec: Codec) -> Depacketizer {
        Depacketizer {
            codec,
            expected: None,
            timestamp: None,
            frame: Vec::new(),
            packets: 0,
            started: false,
            broken: false,
            key: false,
            need_key: true,
            // A stream joined in the middle: the first dropped delta frame asks for a key frame.
            lost_reported: false,
            fragment: Vec::new(),
        }
    }

    /// The codec.
    pub fn codec(&self) -> Codec {
        self.codec
    }

    /// Forgets the frame in progress and waits for a key frame (a new SSRC, a re-INVITE).
    pub fn restart(&mut self) {
        *self = Depacketizer::new(self.codec);
    }

    fn reset_frame(&mut self) {
        self.frame.clear();
        self.fragment.clear();
        self.packets = 0;
        self.started = false;
        self.broken = false;
        self.key = false;
    }

    fn lose(&mut self, out: &mut Vec<Output>) {
        self.need_key = true;
        if !self.lost_reported {
            self.lost_reported = true;
            out.push(Output::Lost);
        }
    }

    fn finish(&mut self, out: &mut Vec<Output>) {
        if !self.started {
            self.reset_frame();
            return;
        }
        let ok = !self.broken && self.fragment.is_empty() && !self.frame.is_empty();
        if ok && (self.key || !self.need_key) {
            if self.key {
                self.need_key = false;
                self.lost_reported = false;
            }
            let mut data = std::mem::take(&mut self.frame);
            if self.codec == Codec::Av1 {
                // The low-overhead format starts a temporal unit with a temporal delimiter.
                let mut tu = vec![(OBU_TEMPORAL_DELIMITER << 3) | 0x02, 0];
                tu.append(&mut data);
                data = tu;
            }
            out.push(Output::Frame {
                data,
                key: self.key,
            });
        } else {
            // A broken frame, or a delta frame without its references.
            self.lose(out);
        }
        self.reset_frame();
    }

    /// One received payload with its RTP sequence number, timestamp and marker bit.
    pub fn push(
        &mut self,
        sequence: u16,
        timestamp: u32,
        marker: bool,
        payload: &[u8],
    ) -> Vec<Output> {
        let mut out = Vec::new();
        if let Some(e) = self.expected {
            let d = sequence.wrapping_sub(e);
            if d >= 0x8000 {
                // Old or repeated: ignored.
                return out;
            }
            if d != 0 {
                self.broken = true;
                self.lose(&mut out);
            }
        }
        self.expected = Some(sequence.wrapping_add(1));
        if self.started && self.timestamp != Some(timestamp) {
            // The previous frame ended without a marker (AV1 RTP §4.2 note).
            self.finish(&mut out);
        }
        self.timestamp = Some(timestamp);
        self.packets += 1;
        if self.packets > MAX_PACKETS {
            self.broken = true;
        }
        let end = match self.codec {
            Codec::Vp9 => self.vp9(payload),
            Codec::Av1 => self.av1(payload),
        };
        if self.frame.len() > MAX_FRAME {
            self.broken = true;
            self.frame.clear();
        }
        if marker || end {
            self.finish(&mut out);
        }
        out
    }

    /// RFC 9628 §4.2: the descriptor (both modes) is skipped; returns the E bit.
    fn vp9(&mut self, p: &[u8]) -> bool {
        let Some(rest) = vp9_descriptor(p) else {
            self.started = true;
            self.broken = true;
            return false;
        };
        let (b0, data) = rest;
        let begin = b0 & 0x08 != 0;
        let end = b0 & 0x04 != 0;
        if begin && !self.started {
            self.started = true;
            self.key = b0 & 0x40 == 0;
        } else if !self.started {
            // The start of the frame is missing.
            self.started = true;
            self.broken = true;
        }
        if !self.broken {
            self.frame.extend_from_slice(data);
        }
        end
    }

    /// AV1 RTP §4.4/§4.5: OBU elements, fragments joined; complete OBUs are written with their
    /// size field. Never the end of a frame by itself (the marker or a new timestamp is).
    fn av1(&mut self, p: &[u8]) -> bool {
        self.started = true;
        let Some((&agg, mut rest)) = p.split_first() else {
            self.broken = true;
            return false;
        };
        let z = agg & 0x80 != 0;
        let y = agg & 0x40 != 0;
        let w = usize::from((agg >> 4) & 0x03);
        if agg & 0x08 != 0 {
            self.key = true;
        }
        if z && self.fragment.is_empty() || !z && !self.fragment.is_empty() {
            self.broken = true;
        }
        let mut index = 0usize;
        while !rest.is_empty() {
            index += 1;
            let last_by_count = w != 0 && index == w;
            let element: &[u8] = if last_by_count {
                std::mem::take(&mut rest)
            } else {
                let Some((len, n)) = leb128(rest) else {
                    self.broken = true;
                    return false;
                };
                let Some(e) = rest.get(n..n.saturating_add(len)) else {
                    self.broken = true;
                    return false;
                };
                rest = rest.get(n + len..).unwrap_or(&[]);
                e
            };
            let first = index == 1;
            let last = rest.is_empty();
            if self.broken {
                continue;
            }
            // The first element continues the fragment (Z); any other starts a new OBU.
            if (first && z) || self.fragment.is_empty() {
                self.fragment.extend_from_slice(element);
            } else {
                self.broken = true;
                continue;
            }
            if self.fragment.len() > MAX_FRAME {
                self.broken = true;
                continue;
            }
            if !(last && y) {
                let obu = std::mem::take(&mut self.fragment);
                if !self.put_obu(&obu) {
                    self.broken = true;
                }
            }
        }
        false
    }

    /// A complete OBU into the temporal unit, with its size field; temporal delimiters and tile
    /// lists are ignored (AV1 RTP §5).
    fn put_obu(&mut self, obu: &[u8]) -> bool {
        let Some(&h) = obu.first() else {
            return false;
        };
        if h & 0x80 != 0 {
            return false;
        }
        let kind = (h >> 3) & 0x0f;
        let header_len = if h & 0x04 != 0 { 2 } else { 1 };
        let (Some(header), Some(after)) = (obu.get(..header_len), obu.get(header_len..)) else {
            return false;
        };
        let payload = if h & 0x02 != 0 {
            match leb128(after).and_then(|(size, n)| after.get(n..n.checked_add(size)?)) {
                Some(p) => p,
                None => return false,
            }
        } else {
            after
        };
        if kind == OBU_TEMPORAL_DELIMITER || kind == OBU_TILE_LIST {
            return true;
        }
        if kind == OBU_SEQUENCE_HEADER {
            self.key = true;
        }
        self.frame.push(h | 0x02);
        self.frame.extend_from_slice(header.get(1..).unwrap_or(&[]));
        put_leb128(payload.len(), &mut self.frame);
        self.frame.extend_from_slice(payload);
        true
    }
}

fn skip(r: &[u8], n: usize) -> Option<&[u8]> {
    r.get(n..)
}

/// The VP9 payload descriptor (RFC 9628 §4.2, Figures 2–4): the first octet and the frame data
/// after the descriptor, or `None` if it is cut short.
fn vp9_descriptor(p: &[u8]) -> Option<(u8, &[u8])> {
    let (&b0, mut rest) = p.split_first()?;
    let i = b0 & 0x80 != 0;
    let pred = b0 & 0x40 != 0;
    let l = b0 & 0x20 != 0;
    let f = b0 & 0x10 != 0;
    let v = b0 & 0x02 != 0;
    if i {
        let (&m, _) = rest.split_first()?;
        rest = skip(rest, if m & 0x80 != 0 { 2 } else { 1 })?;
    }
    if l {
        rest = skip(rest, if f { 1 } else { 2 })?;
    }
    if f && pred {
        // Up to three reference indices, each with N = another follows.
        for _ in 0..3 {
            let (&r, after) = rest.split_first()?;
            rest = after;
            if r & 0x01 == 0 {
                break;
            }
        }
    }
    if v {
        let (&ss, after) = rest.split_first()?;
        rest = after;
        let layers = usize::from(ss >> 5) + 1;
        if ss & 0x10 != 0 {
            rest = skip(rest, 4 * layers)?;
        }
        if ss & 0x08 != 0 {
            let (&n_g, after) = rest.split_first()?;
            rest = after;
            for _ in 0..n_g {
                let (&g, after) = rest.split_first()?;
                rest = skip(after, usize::from((g >> 2) & 0x03))?;
            }
        }
    }
    Some((b0, rest))
}

#[cfg(test)]
mod tests;
