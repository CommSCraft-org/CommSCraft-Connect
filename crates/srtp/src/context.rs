//! SRTP/SRTCP cryptographic contexts for one direction of one SRTP session (MS-SRTP profile of
//! RFC 3711).
//!
//! Evidence: `docs/protocol/evidence/15-srtp-ssrtp-media-encryption.md` (SR-01 … SR-07, SR-10 …
//! SR-14). Sources: [MS-SRTP] 20250520 §3.1.3–3.1.5 (pp. 10–13), §5.1 (p. 15); RFC 3711 §3.1
//! (packet format), §3.3 (index, ROC, s_l, replay), §3.4 (SRTCP), §4.1.1 (AES-CM IV), §4.2
//! (HMAC-SHA1 tag over the authenticated portion ‖ ROC), Appendix A (index estimation).
//! Receiving SSRTP from an MCU (SS-01 … SS-06): [MS-SSRTP] 20250520 §2.2.1 (packet, pp. 10–12),
//! §3.1.5.1.1–3.1.5.1.3.2 (index, IV, receive steps, pp. 14–17); SSRTCP is SRTCP (§3.1.5.2).
//!
//! Security by design: everything is authenticated before anything is decrypted or any state
//! changes (the tag is compared in constant time); replay window of 64 per SSRC and for SRTCP;
//! encrypted payloads only (SR-06: the E bit of incoming SRTCP is not honoured); the number of
//! receive streams is bounded; a wrong MKI is refused; keys are wiped on drop; failures are only
//! counted, never logged with packet content (§3.1.5.1.2).

use std::collections::HashMap;

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use zeroize::Zeroize;

use crate::gcm::{AeadSuite, GcmKeys, GCM_TAG_LEN};
use crate::{aes_cm, ssrtp_iv, SessionKeys, SrtpError, AUTH_TAG_LEN};

/// Replay list size (SR-04).
pub const REPLAY_WINDOW: u64 = 64;
/// Bound of SSRCs per context (design; MS-SRTP allows several streams per session, SR-05).
pub const MAX_STREAMS: usize = 32;
/// SRTCP index is 31 bits (RFC 3711 §3.4); the master key lifetime for RTCP is 2^31 − 1 (SR-03).
const SRTCP_INDEX_MASK: u32 = 0x7fff_ffff;

impl Drop for SessionKeys {
    fn drop(&mut self) {
        self.encryption.zeroize();
        self.authentication.zeroize();
        self.salt.zeroize();
    }
}

/// Sliding replay window over a 48-bit (SRTP) or 31-bit (SRTCP) index (RFC 3711 §3.3.2).
#[derive(Debug, Clone, Default)]
struct Replay {
    highest: Option<u64>,
    /// Bit k set ⇔ index `highest − k` was received.
    bits: u64,
}

impl Replay {
    fn check(&self, index: u64) -> Result<(), SrtpError> {
        let Some(h) = self.highest else { return Ok(()) };
        if index > h {
            return Ok(());
        }
        let diff = h - index;
        if diff >= REPLAY_WINDOW {
            return Err(SrtpError::Replay);
        }
        if self.bits & (1 << diff) != 0 {
            return Err(SrtpError::Replay);
        }
        Ok(())
    }

    fn add(&mut self, index: u64) {
        match self.highest {
            Some(h) if index <= h => self.bits |= 1 << (h - index),
            Some(h) => {
                let shift = index - h;
                self.bits = if shift >= REPLAY_WINDOW {
                    0
                } else {
                    self.bits << shift
                } | 1;
                self.highest = Some(index);
            }
            None => {
                self.highest = Some(index);
                self.bits = 1;
            }
        }
    }
}

/// Per-SSRC transform independent parameters (MS-SRTP §3.1.3.2): ROC, s_l, replay list.
#[derive(Debug, Clone, Default)]
struct Stream {
    roc: u32,
    s_l: u16,
    replay: Replay,
}

impl Stream {
    /// RFC 3711 Appendix A: v ∈ {ROC−1, ROC, ROC+1}.
    fn estimate(&self, seq: u16) -> u32 {
        let (s_l, seq32) = (i32::from(self.s_l), i32::from(seq));
        if s_l < 32768 {
            if seq32 - s_l > 32768 {
                self.roc.wrapping_sub(1)
            } else {
                self.roc
            }
        } else if s_l - 32768 > seq32 {
            self.roc.wrapping_add(1)
        } else {
            self.roc
        }
    }

    /// RFC 3711 §3.3.1 update after authentication.
    fn update(&mut self, v: u32, seq: u16) {
        if v == self.roc.wrapping_add(1) {
            self.roc = v;
            self.s_l = seq;
        } else if v == self.roc && seq > self.s_l {
            self.s_l = seq;
        }
    }
}

fn index(roc: u32, seq: u16) -> u64 {
    (u64::from(roc) << 16) | u64::from(seq)
}

/// AES-CM IV (RFC 3711 §4.1.1): (k_s·2^16) ⊕ (SSRC·2^64) ⊕ (i·2^16).
fn iv(salt: &[u8; 14], ssrc: u32, i: u64) -> u128 {
    let mut s = [0u8; 16];
    for (d, v) in s.iter_mut().zip(salt.iter()) {
        *d = *v;
    }
    u128::from_be_bytes(s) ^ (u128::from(ssrc) << 64) ^ (u128::from(i) << 16)
}

fn hmac(key: &[u8; 20]) -> Result<Hmac<Sha1>, SrtpError> {
    <Hmac<Sha1> as KeyInit>::new_from_slice(key).map_err(|_| SrtpError::Key)
}

fn tag(key: &[u8; 20], parts: &[&[u8]]) -> Result<[u8; AUTH_TAG_LEN], SrtpError> {
    let mut m = hmac(key)?;
    for p in parts {
        m.update(p);
    }
    let full = m.finalize().into_bytes();
    let mut t = [0u8; AUTH_TAG_LEN];
    for (d, s) in t.iter_mut().zip(full.iter()) {
        *d = *s;
    }
    Ok(t)
}

/// Constant-time check of an 80-bit tag.
fn verify(key: &[u8; 20], parts: &[&[u8]], received: &[u8]) -> Result<(), SrtpError> {
    let mut m = hmac(key)?;
    for p in parts {
        m.update(p);
    }
    m.verify_truncated_left(received)
        .map_err(|_| SrtpError::Authentication)
}

/// Length of the RTP header incl. CSRC list and header extension (RFC 3550 §5.1, §5.3.1).
fn rtp_header_len(p: &[u8]) -> Result<usize, SrtpError> {
    let first = *p.first().ok_or(SrtpError::MalformedHeader)?;
    if first >> 6 != 2 {
        return Err(SrtpError::MalformedHeader);
    }
    let mut len = 12 + usize::from(first & 0x0f) * 4;
    if first & 0x10 != 0 {
        len += 4 + usize::from(be16(p, len + 2)?) * 4;
    }
    if p.len() < len {
        return Err(SrtpError::MalformedHeader);
    }
    Ok(len)
}

/// The clear part of a rearranged Cryptex packet: fixed header and extension header.
const CRYPTEX_CLEAR: usize = 16;
/// RFC 9335 §5: the "defined by profile" values of the encrypted one- and two-byte forms and
/// their plain counterparts (RFC 8285 §4.2–4.3; the two-byte form without app bits).
const CRYPTEX_ONE: u16 = 0xC0DE;
const CRYPTEX_TWO: u16 = 0xC2DE;
const PLAIN_ONE: u16 = 0xBEDE;
const PLAIN_TWO: u16 = 0x1000;

fn csrc_count(p: &[u8]) -> usize {
    p.first().map_or(0, |b| usize::from(b & 0x0f))
}

/// RFC 9335 §5.1 for sending: `None` if the packet has neither CSRCs nor an extension
/// (protected as usual); else the packet with the encrypted profile value, an empty
/// extension added after CSRCs without one. Other extension forms are refused.
fn cryptex_mark(p: &[u8]) -> Result<Option<Vec<u8>>, SrtpError> {
    rtp_header_len(p)?;
    let first = *p.first().ok_or(SrtpError::MalformedHeader)?;
    let cc = csrc_count(p);
    let at = 12 + 4 * cc;
    if first & 0x10 == 0 {
        if cc == 0 {
            return Ok(None);
        }
        let mut out = Vec::with_capacity(p.len() + 4);
        out.push(first | 0x10);
        out.extend_from_slice(p.get(1..at).ok_or(SrtpError::MalformedHeader)?);
        out.extend_from_slice(&CRYPTEX_ONE.to_be_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(p.get(at..).ok_or(SrtpError::MalformedHeader)?);
        return Ok(Some(out));
    }
    let marked = match be16(p, at)? {
        PLAIN_ONE => CRYPTEX_ONE,
        PLAIN_TWO => CRYPTEX_TWO,
        _ => return Err(SrtpError::MalformedHeader),
    };
    let mut out = p.to_vec();
    out.get_mut(at..at + 2)
        .ok_or(SrtpError::MalformedHeader)?
        .copy_from_slice(&marked.to_be_bytes());
    Ok(Some(out))
}

/// RFC 9335 §5.2 for receiving (the mandatory form): true for an encrypted extension; a
/// packet with CSRCs or an extension in the clear is refused; one with neither is plain.
fn cryptex_received(p: &[u8]) -> Result<bool, SrtpError> {
    let first = *p.first().ok_or(SrtpError::MalformedHeader)?;
    let cc = csrc_count(p);
    if first & 0x10 == 0 {
        return if cc == 0 {
            Ok(false)
        } else {
            Err(SrtpError::MalformedHeader)
        };
    }
    match be16(p, 12 + 4 * cc)? {
        CRYPTEX_ONE | CRYPTEX_TWO => Ok(true),
        _ => Err(SrtpError::MalformedHeader),
    }
}

/// Back to the plain profile value after decryption (§5.2: an empty extension stays).
fn cryptex_unmark(mut p: Vec<u8>, cc: usize) -> Result<Vec<u8>, SrtpError> {
    let at = 12 + 4 * cc;
    let plain = match be16(&p, at)? {
        CRYPTEX_ONE => PLAIN_ONE,
        CRYPTEX_TWO => PLAIN_TWO,
        _ => return Err(SrtpError::MalformedHeader),
    };
    p.get_mut(at..at + 2)
        .ok_or(SrtpError::MalformedHeader)?
        .copy_from_slice(&plain.to_be_bytes());
    Ok(p)
}

/// RFC 9335 §6.2, Figure 2: fixed header ‖ extension header ‖ CSRCs ‖ the rest, so that the
/// clear part (the AAD) and the encrypted portion are contiguous.
fn cryptex_swap(p: &[u8], cc: usize) -> Result<Vec<u8>, SrtpError> {
    let at = 12 + 4 * cc;
    let mut out = Vec::with_capacity(p.len());
    out.extend_from_slice(p.get(..12).ok_or(SrtpError::MalformedHeader)?);
    out.extend_from_slice(p.get(at..at + 4).ok_or(SrtpError::MalformedHeader)?);
    out.extend_from_slice(p.get(12..at).ok_or(SrtpError::MalformedHeader)?);
    out.extend_from_slice(p.get(at + 4..).ok_or(SrtpError::MalformedHeader)?);
    Ok(out)
}

/// The inverse of [`cryptex_swap`].
fn cryptex_unswap(q: &[u8], cc: usize) -> Result<Vec<u8>, SrtpError> {
    let end = CRYPTEX_CLEAR + 4 * cc;
    let mut out = Vec::with_capacity(q.len());
    out.extend_from_slice(q.get(..12).ok_or(SrtpError::MalformedHeader)?);
    out.extend_from_slice(
        q.get(CRYPTEX_CLEAR..end)
            .ok_or(SrtpError::MalformedHeader)?,
    );
    out.extend_from_slice(q.get(12..CRYPTEX_CLEAR).ok_or(SrtpError::MalformedHeader)?);
    out.extend_from_slice(q.get(end..).ok_or(SrtpError::MalformedHeader)?);
    Ok(out)
}

fn be16(p: &[u8], at: usize) -> Result<u16, SrtpError> {
    let b = p.get(at..at + 2).ok_or(SrtpError::MalformedHeader)?;
    Ok(u16::from_be_bytes(
        b.try_into().map_err(|_| SrtpError::MalformedHeader)?,
    ))
}

fn be32(p: &[u8], at: usize) -> Result<u32, SrtpError> {
    let b = p.get(at..at + 4).ok_or(SrtpError::MalformedHeader)?;
    Ok(u32::from_be_bytes(
        b.try_into().map_err(|_| SrtpError::MalformedHeader)?,
    ))
}

/// SRTCP IV for AES-GCM (RFC 7714 §9.1): the 31-bit index in the last four octets.
fn rtcp_nonce(k: &GcmKeys, ssrc: u32, index: u32) -> aws_lc_rs::aead::Nonce {
    k.nonce(
        ssrc,
        index >> 16,
        u16::try_from(index & 0xffff).unwrap_or_default(),
    )
}

/// The session keys of a context: AES-CM with HMAC-SHA1 (RFC 3711, SDES) or AES-GCM (RFC 7714,
/// DTLS-SRTP), each for RTP and RTCP.
enum Keys {
    Cm { rtp: SessionKeys, rtcp: SessionKeys },
    Gcm(Box<(GcmKeys, GcmKeys)>),
}

/// The cryptographic context of one direction (MS-SRTP §3.1.3.1: one for all send streams, one
/// for all receive streams of a session).
pub struct Context {
    keys: Keys,
    mki: Option<u8>,
    streams: HashMap<u32, Stream>,
    /// Sender: next SRTCP index. Receiver: replay window of SRTCP.
    rtcp_index: u32,
    /// Sender: the last SRTCP index (2^31 − 1) was used, the key may protect no more RTCP.
    rtcp_exhausted: bool,
    rtcp_replay: Replay,
    /// Number of rejected packets (MS-SRTP §3.1.5.1.2: count, do not log each).
    pub failures: u64,
    /// Cryptex (RFC 9335): CSRCs and header extensions are encrypted too; when receiving,
    /// a packet with either in the clear is refused (§5.2, the mandatory form).
    cryptex: bool,
}

impl std::fmt::Debug for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Context")
            .field("mki", &self.mki)
            .field("streams", &self.streams.len())
            .field("failures", &self.failures)
            .finish_non_exhaustive()
    }
}

impl Context {
    /// `mki`: the one-byte master key identifier (SR-03: mandatory in MS-SRTP; `None` only for
    /// RFC 3711 test vectors).
    pub fn new(master_key: &[u8; 16], master_salt: &[u8; 14], mki: Option<u8>) -> Self {
        Self::with_keys(
            Keys::Cm {
                rtp: SessionKeys::derive(master_key, master_salt, false),
                rtcp: SessionKeys::derive(master_key, master_salt, true),
            },
            mki,
        )
    }

    fn with_keys(keys: Keys, mki: Option<u8>) -> Self {
        Context {
            keys,
            mki,
            streams: HashMap::new(),
            rtcp_index: 0,
            rtcp_exhausted: false,
            rtcp_replay: Replay::default(),
            failures: 0,
            cryptex: false,
        }
    }

    /// The AES-GCM keys (RTP, RTCP), if this is a GCM context.
    fn gcm(&self) -> Option<&(GcmKeys, GcmKeys)> {
        match &self.keys {
            Keys::Gcm(g) => Some(g),
            Keys::Cm { .. } => None,
        }
    }

    /// The AES-CM keys (RTP, RTCP); a GCM context has none.
    fn cm(&self) -> Result<(&SessionKeys, &SessionKeys), SrtpError> {
        match &self.keys {
            Keys::Cm { rtp, rtcp } => Ok((rtp, rtcp)),
            Keys::Gcm(_) => Err(SrtpError::Key),
        }
    }

    /// An AES-GCM context (RFC 7714) from DTLS-SRTP keying material: master key of the suite's
    /// length and a 96-bit master salt; no MKI.
    pub fn new_gcm(
        suite: AeadSuite,
        master_key: &[u8],
        master_salt: &[u8; 12],
    ) -> Result<Self, SrtpError> {
        let rtp = GcmKeys::derive(suite, master_key, master_salt, false)?;
        let rtcp = GcmKeys::derive(suite, master_key, master_salt, true)?;
        Ok(Self::with_gcm(rtp, rtcp))
    }

    fn with_gcm(rtp: GcmKeys, rtcp: GcmKeys) -> Self {
        Self::with_keys(Keys::Gcm(Box::new((rtp, rtcp))), None)
    }

    /// The session keys themselves (the test vectors of RFC 7714 §16–17 start there).
    #[cfg(test)]
    pub(crate) fn gcm_session(suite: AeadSuite, key: &[u8], salt: [u8; 12]) -> Self {
        let k = || GcmKeys::new(suite, key, salt).expect("key");
        Self::with_gcm(k(), k())
    }

    /// Encrypts CSRCs and header extensions too (Cryptex, RFC 9335), once negotiated
    /// (`a=cryptex`, §4): RTP only, RTCP is unchanged.
    pub fn set_cryptex(&mut self) {
        self.cryptex = true;
    }

    /// Sets the next SRTCP index of a send context (RFC 3711 §3.4 starts at 0).
    pub fn set_rtcp_index(&mut self, index: u32) {
        self.rtcp_index = index & SRTCP_INDEX_MASK;
        self.rtcp_exhausted = false;
    }

    fn trailer_len(&self) -> usize {
        usize::from(self.mki.is_some()) + AUTH_TAG_LEN
    }

    fn stream(&mut self, ssrc: u32, seq: u16) -> Result<&mut Stream, SrtpError> {
        if !self.streams.contains_key(&ssrc) && self.streams.len() >= MAX_STREAMS {
            return Err(SrtpError::TooManyStreams);
        }
        Ok(self.streams.entry(ssrc).or_insert_with(|| Stream {
            roc: 0,
            s_l: seq,
            replay: Replay::default(),
        }))
    }

    /// RTP → SRTP (RFC 3711 §3.3): encrypt the payload, append MKI and tag. With AES-GCM
    /// (RFC 7714 §8): the header is the AAD, the payload is encrypted and the tag appended.
    pub fn protect_rtp(&mut self, packet: &[u8]) -> Result<Vec<u8>, SrtpError> {
        if self.cryptex {
            if let Some(marked) = cryptex_mark(packet)? {
                return self.protect_rtp_cryptex(&marked);
            }
        }
        let hlen = rtp_header_len(packet)?;
        let seq = be16(packet, 2)?;
        let ssrc = be32(packet, 8)?;
        // The sender's ROC counts wraps of its own sequence numbers.
        let st = self.stream(ssrc, seq)?;
        let v = st.estimate(seq);
        st.update(v, seq);
        let i = index(v, seq);
        if let Some(g) = self.gcm() {
            let (header, payload) = packet.split_at(hlen);
            let mut data = payload.to_vec();
            g.0.seal(g.0.nonce(ssrc, v, seq), header, &mut data)?;
            let mut out = header.to_vec();
            out.extend_from_slice(&data);
            return Ok(out);
        }
        let mut out = packet.to_vec();
        let (_, payload) = out.split_at_mut(hlen);
        aes_cm(
            &self.cm()?.0.encryption,
            iv(&self.cm()?.0.salt, ssrc, i),
            payload,
        );
        let t = tag(&self.cm()?.0.authentication, &[&out, &v.to_be_bytes()])?;
        if let Some(m) = self.mki {
            out.push(m);
        }
        out.extend_from_slice(&t);
        Ok(out)
    }

    /// RFC 9335 §6.2: the encrypted portion is CSRCs ‖ header extension data ‖ payload; the
    /// fixed header and the 4-octet extension header stay clear (the AAD with AES-GCM). The
    /// packet is rearranged so that the clear part comes first, sealed, and put back.
    fn protect_rtp_cryptex(&mut self, marked: &[u8]) -> Result<Vec<u8>, SrtpError> {
        let seq = be16(marked, 2)?;
        let ssrc = be32(marked, 8)?;
        let st = self.stream(ssrc, seq)?;
        let v = st.estimate(seq);
        st.update(v, seq);
        let i = index(v, seq);
        let cc = csrc_count(marked);
        let mut swapped = cryptex_swap(marked, cc)?;
        if let Some(g) = self.gcm() {
            let mut data = swapped.split_off(CRYPTEX_CLEAR);
            g.0.seal(g.0.nonce(ssrc, v, seq), &swapped, &mut data)?;
            swapped.extend_from_slice(&data);
            return cryptex_unswap(&swapped, cc);
        }
        let (_, region) = swapped.split_at_mut(CRYPTEX_CLEAR);
        aes_cm(
            &self.cm()?.0.encryption,
            iv(&self.cm()?.0.salt, ssrc, i),
            region,
        );
        let mut out = cryptex_unswap(&swapped, cc)?;
        let t = tag(&self.cm()?.0.authentication, &[&out, &v.to_be_bytes()])?;
        if let Some(m) = self.mki {
            out.push(m);
        }
        out.extend_from_slice(&t);
        Ok(out)
    }

    /// SRTP → RTP: authenticate (constant time), replay check, decrypt, then update ROC/s_l and
    /// the replay list.
    pub fn unprotect_rtp(&mut self, packet: &[u8]) -> Result<Vec<u8>, SrtpError> {
        let r = self.unprotect_rtp_inner(packet);
        if r.is_err() {
            self.failures = self.failures.saturating_add(1);
        }
        r
    }

    fn unprotect_rtp_inner(&mut self, packet: &[u8]) -> Result<Vec<u8>, SrtpError> {
        let cryptex = self.cryptex && cryptex_received(packet)?;
        if self.gcm().is_some() {
            return self.unprotect_rtp_gcm(packet, cryptex);
        }
        let body_len = packet
            .len()
            .checked_sub(self.trailer_len())
            .ok_or(SrtpError::MalformedHeader)?;
        let (body, trailer) = packet.split_at(body_len);
        let hlen = rtp_header_len(body)?;
        let cc = csrc_count(body);
        let (mki, received_tag) = trailer.split_at(usize::from(self.mki.is_some()));
        if self.mki.is_some() && mki.first().copied() != self.mki {
            return Err(SrtpError::UnknownMki);
        }
        let seq = be16(body, 2)?;
        let ssrc = be32(body, 8)?;
        let (v, i) = match self.streams.get(&ssrc) {
            Some(st) => {
                let v = st.estimate(seq);
                let i = index(v, seq);
                st.replay.check(i)?;
                (v, i)
            }
            None if self.streams.len() >= MAX_STREAMS => return Err(SrtpError::TooManyStreams),
            None => (0, index(0, seq)),
        };
        verify(
            &self.cm()?.0.authentication,
            &[body, &v.to_be_bytes()],
            received_tag,
        )?;
        let out = if cryptex {
            let mut swapped = cryptex_swap(body, cc)?;
            let (_, region) = swapped.split_at_mut(CRYPTEX_CLEAR);
            aes_cm(
                &self.cm()?.0.encryption,
                iv(&self.cm()?.0.salt, ssrc, i),
                region,
            );
            cryptex_unmark(cryptex_unswap(&swapped, cc)?, cc)?
        } else {
            let mut out = body.to_vec();
            let (_, payload) = out.split_at_mut(hlen);
            aes_cm(
                &self.cm()?.0.encryption,
                iv(&self.cm()?.0.salt, ssrc, i),
                payload,
            );
            out
        };
        let st = self.stream(ssrc, seq)?;
        st.update(v, seq);
        st.replay.add(i);
        Ok(out)
    }

    /// RFC 7714 §8: authenticate and decrypt in one step (constant time in aws-lc), replay check
    /// before, ROC/s_l and the replay list after.
    fn unprotect_rtp_gcm(&mut self, packet: &[u8], cryptex: bool) -> Result<Vec<u8>, SrtpError> {
        let cc = csrc_count(packet);
        let swapped;
        let (packet, hlen) = if cryptex {
            swapped = cryptex_swap(packet, cc)?;
            (&swapped[..], CRYPTEX_CLEAR)
        } else {
            (packet, rtp_header_len(packet)?)
        };
        if packet.len() < hlen + GCM_TAG_LEN {
            return Err(SrtpError::MalformedHeader);
        }
        let seq = be16(packet, 2)?;
        let ssrc = be32(packet, 8)?;
        let (v, i) = match self.streams.get(&ssrc) {
            Some(st) => {
                let v = st.estimate(seq);
                let i = index(v, seq);
                st.replay.check(i)?;
                (v, i)
            }
            None if self.streams.len() >= MAX_STREAMS => return Err(SrtpError::TooManyStreams),
            None => (0, index(0, seq)),
        };
        let g = self.gcm().ok_or(SrtpError::Key)?;
        let (header, sealed) = packet.split_at(hlen);
        let mut data = sealed.to_vec();
        let n = g.0.open(g.0.nonce(ssrc, v, seq), header, &mut data)?;
        data.truncate(n);
        let mut out = header.to_vec();
        out.extend_from_slice(&data);
        if cryptex {
            out = cryptex_unmark(cryptex_unswap(&out, cc)?, cc)?;
        }
        let st = self.stream(ssrc, seq)?;
        st.update(v, seq);
        st.replay.add(i);
        Ok(out)
    }

    /// SSRTP → RTP ([MS-SSRTP] §3.1.5.1.3.2): authenticate the rearranged block (CSRC ‖
    /// encrypted payload ‖ ESN ‖ zero padding to 64 octets ‖ fixed header ‖ ROC) in constant
    /// time, check replay by the RTP index (never by the ESN, §3.1.5.1.1), decrypt with the ESN
    /// IV, then update ROC/s_l and the replay list; ESN, MKI and tag are removed. MKI is
    /// mandatory (§2.2.1). Inference (fail closed): §2.2.1 places the payload right after the
    /// CSRC list, so packets with a header extension are refused.
    pub fn unprotect_ssrtp(&mut self, packet: &[u8]) -> Result<Vec<u8>, SrtpError> {
        let r = self.unprotect_ssrtp_inner(packet);
        if r.is_err() {
            self.failures = self.failures.saturating_add(1);
        }
        r
    }

    fn unprotect_ssrtp_inner(&mut self, packet: &[u8]) -> Result<Vec<u8>, SrtpError> {
        const ESN_LEN: usize = 6;
        // SSRTP is an AES-CM transform of an MCU's SDES keys only.
        if self.gcm().is_some() {
            return Err(SrtpError::Key);
        }
        let mki = self.mki.ok_or(SrtpError::UnknownMki)?;
        let body_len = packet
            .len()
            .checked_sub(ESN_LEN + 1 + AUTH_TAG_LEN)
            .ok_or(SrtpError::MalformedHeader)?;
        let (body, trailer) = packet.split_at(body_len);
        let hlen = rtp_header_len(body)?;
        let first = *body.first().ok_or(SrtpError::MalformedHeader)?;
        if first & 0x10 != 0 {
            return Err(SrtpError::MalformedHeader);
        }
        let (esn, rest) = trailer.split_at(ESN_LEN);
        let (pkt_mki, received_tag) = rest.split_at(1);
        if pkt_mki.first().copied() != Some(mki) {
            return Err(SrtpError::UnknownMki);
        }
        let esn_value = esn.iter().fold(0u64, |a, b| (a << 8) | u64::from(*b));
        let seq = be16(body, 2)?;
        let ssrc = be32(body, 8)?;
        let (v, i) = match self.streams.get(&ssrc) {
            Some(st) => {
                let v = st.estimate(seq);
                let i = index(v, seq);
                st.replay.check(i)?;
                (v, i)
            }
            None if self.streams.len() >= MAX_STREAMS => return Err(SrtpError::TooManyStreams),
            None => (0, index(0, seq)),
        };
        let fixed = body.get(..12).ok_or(SrtpError::MalformedHeader)?;
        let csrc = body.get(12..hlen).ok_or(SrtpError::MalformedHeader)?;
        let encrypted = body.get(hlen..).ok_or(SrtpError::MalformedHeader)?;
        let mut block = Vec::with_capacity(csrc.len() + encrypted.len() + ESN_LEN + 64 + 16);
        block.extend_from_slice(csrc);
        block.extend_from_slice(encrypted);
        block.extend_from_slice(esn);
        let padding = (64 - block.len() % 64) % 64;
        block.resize(block.len() + padding, 0);
        block.extend_from_slice(fixed);
        verify(
            &self.cm()?.0.authentication,
            &[&block, &v.to_be_bytes()],
            received_tag,
        )?;
        let mut out = body.to_vec();
        let (_, payload) = out.split_at_mut(hlen);
        aes_cm(
            &self.cm()?.0.encryption,
            ssrtp_iv(&self.cm()?.0.salt, esn_value),
            payload,
        );
        let st = self.stream(ssrc, seq)?;
        st.update(v, seq);
        st.replay.add(i);
        Ok(out)
    }

    /// RTCP → SRTCP (RFC 3711 §3.4): the first 8 octets stay clear, the rest is encrypted;
    /// E bit set (SR-06: always encrypted), 31-bit index shared by all streams of the direction.
    pub fn protect_rtcp(&mut self, packet: &[u8]) -> Result<Vec<u8>, SrtpError> {
        if packet.len() < 8 || packet.first().map(|b| b >> 6) != Some(2) {
            return Err(SrtpError::MalformedHeader);
        }
        let ssrc = be32(packet, 4)?;
        // The index never wraps: a repeated index would repeat the keystream (issue #321;
        // RFC 3711 §9.2 – the key's lifetime ends after 2^31 SRTCP packets).
        if self.rtcp_exhausted {
            return Err(SrtpError::KeyExhausted);
        }
        let i = self.rtcp_index;
        if i == SRTCP_INDEX_MASK {
            self.rtcp_exhausted = true;
        } else {
            self.rtcp_index = i + 1;
        }
        let word = (0x8000_0000 | i).to_be_bytes();
        if let Some(g) = self.gcm() {
            // RFC 7714 §9.2, §17: first 8 octets ‖ cipher ‖ tag ‖ ESRTCP word.
            let (head, rest) = packet.split_at(8);
            let mut aad = head.to_vec();
            aad.extend_from_slice(&word);
            let mut data = rest.to_vec();
            g.1.seal(rtcp_nonce(&g.1, ssrc, i), &aad, &mut data)?;
            let mut out = head.to_vec();
            out.extend_from_slice(&data);
            out.extend_from_slice(&word);
            return Ok(out);
        }
        let mut out = packet.to_vec();
        let (_, rest) = out.split_at_mut(8);
        aes_cm(
            &self.cm()?.1.encryption,
            iv(&self.cm()?.1.salt, ssrc, u64::from(i)),
            rest,
        );
        out.extend_from_slice(&word);
        let t = tag(&self.cm()?.1.authentication, &[&out])?;
        if let Some(m) = self.mki {
            out.push(m);
        }
        out.extend_from_slice(&t);
        Ok(out)
    }

    /// RFC 7714 §9.2: first 8 octets ‖ cipher ‖ tag ‖ ESRTCP word; E = 0 is refused.
    fn unprotect_rtcp_gcm(&mut self, packet: &[u8]) -> Result<Vec<u8>, SrtpError> {
        let len = packet.len();
        if len < 8 + GCM_TAG_LEN + 4 || packet.first().map(|b| b >> 6) != Some(2) {
            return Err(SrtpError::MalformedHeader);
        }
        let word = be32(packet, len - 4)?;
        if word & 0x8000_0000 == 0 {
            return Err(SrtpError::Authentication);
        }
        let i = word & SRTCP_INDEX_MASK;
        self.rtcp_replay.check(u64::from(i))?;
        let ssrc = be32(packet, 4)?;
        let g = self.gcm().ok_or(SrtpError::Key)?;
        let head = packet.get(..8).ok_or(SrtpError::MalformedHeader)?;
        let mut aad = head.to_vec();
        aad.extend_from_slice(&word.to_be_bytes());
        let mut data = packet
            .get(8..len - 4)
            .ok_or(SrtpError::MalformedHeader)?
            .to_vec();
        let n = g.1.open(rtcp_nonce(&g.1, ssrc, i), &aad, &mut data)?;
        data.truncate(n);
        let mut out = head.to_vec();
        out.extend_from_slice(&data);
        self.rtcp_replay.add(u64::from(i));
        Ok(out)
    }

    /// SRTCP → RTCP. The E bit is ignored: every packet is treated as encrypted (SR-06).
    pub fn unprotect_rtcp(&mut self, packet: &[u8]) -> Result<Vec<u8>, SrtpError> {
        let r = self.unprotect_rtcp_inner(packet);
        if r.is_err() {
            self.failures = self.failures.saturating_add(1);
        }
        r
    }

    fn unprotect_rtcp_inner(&mut self, packet: &[u8]) -> Result<Vec<u8>, SrtpError> {
        if self.gcm().is_some() {
            return self.unprotect_rtcp_gcm(packet);
        }
        let auth_len = packet
            .len()
            .checked_sub(self.trailer_len())
            .filter(|&l| l >= 12)
            .ok_or(SrtpError::MalformedHeader)?;
        let (authenticated, trailer) = packet.split_at(auth_len);
        let (mki, received_tag) = trailer.split_at(usize::from(self.mki.is_some()));
        if self.mki.is_some() && mki.first().copied() != self.mki {
            return Err(SrtpError::UnknownMki);
        }
        if authenticated.first().map(|b| b >> 6) != Some(2) {
            return Err(SrtpError::MalformedHeader);
        }
        let e_index = be32(authenticated, auth_len - 4)?;
        let i = e_index & SRTCP_INDEX_MASK;
        self.rtcp_replay.check(u64::from(i))?;
        verify(&self.cm()?.1.authentication, &[authenticated], received_tag)?;
        let ssrc = be32(authenticated, 4)?;
        let mut out = authenticated
            .get(..auth_len - 4)
            .ok_or(SrtpError::MalformedHeader)?
            .to_vec();
        let (_, rest) = out.split_at_mut(8);
        aes_cm(
            &self.cm()?.1.encryption,
            iv(&self.cm()?.1.salt, ssrc, u64::from(i)),
            rest,
        );
        self.rtcp_replay.add(u64::from(i));
        Ok(out)
    }
}
