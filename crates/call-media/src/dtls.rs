//! DTLS-SRTP between CommSCraft clients at a CommSCraft Core (SR-85): the DTLS handshake on
//! the RTP path of a call ([RFC 5764]) gives the SRTP keys, so they never pass through SIP.
//!
//! - DTLS 1.3 ([RFC 9147]) with the sans-I/O engine `dimpl` (aws-lc-rs); both sides present a
//!   fresh self-signed P-384 certificate per call; the peer's is accepted only when its SHA-256
//!   hash equals the `a=fingerprint` of its SDP ([RFC 8122] §5) – before that no key is used.
//! - Key exchange SecP384r1MLKEM1024, or P-384 with a peer without it; no smaller curve.
//! - The SRTP profile is chosen in the handshake (`use_srtp`); dimpl prefers
//!   AEAD_AES_256_GCM, then AEAD_AES_128_GCM ([RFC 7714] §14.2), then
//!   AES128_CM_HMAC_SHA1_80 ([RFC 5764] §4.1.2).
//! - Keying material ([RFC 5764] §4.2): client write key ‖ server write key ‖ client salt ‖
//!   server salt; the DTLS client ("active", [RFC 8842] §5.1) sends with the client's.
//! - One association on the RTP component keys SRTP and SRTCP (**inference**: with RTCP on its
//!   own port RFC 5764 §4.1 would need a second handshake; our peers send both with the keys of
//!   the RTP component).
//! - Every engine error before the keys is fatal for the call (fail closed); afterwards DTLS
//!   records are ignored.
//!
//! [RFC 5764]: https://www.rfc-editor.org/rfc/rfc5764
//! [RFC 9147]: https://www.rfc-editor.org/rfc/rfc9147
//! [RFC 8122]: https://www.rfc-editor.org/rfc/rfc8122
//! [RFC 7714]: https://www.rfc-editor.org/rfc/rfc7714
//! [RFC 8842]: https://www.rfc-editor.org/rfc/rfc8842

use commscraft_sdp as sdp;
use commscraft_srtp as srtp;
use dimpl::{Config, Dtls, DtlsCertificate, Output, SrtpProfile};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

/// The key exchange groups we offer and accept, strongest first.
const KX_GROUPS: &[dimpl::crypto::NamedGroup] = &[
    dimpl::crypto::NamedGroup::SecP384r1MLKEM1024,
    dimpl::crypto::NamedGroup::Secp384r1,
];
/// Records waiting for a media path at most (inference: a full flight is far fewer).
const MAX_QUEUE: usize = 32;
/// Largest record dimpl writes: its MTU (1150) plus slack.
const RECORD_BUF: usize = 2048;

/// Our certificate for the calls of one media stream and its fingerprint for the SDP.
pub struct Identity {
    cert: DtlsCertificate,
    /// The certificate's fingerprint for `a=fingerprint`.
    pub fingerprint: sdp::Fingerprint,
}

impl Drop for Identity {
    fn drop(&mut self) {
        self.cert.private_key.zeroize();
    }
}

impl Identity {
    /// A new self-signed certificate for the calls of one media stream.
    pub fn new() -> Result<Self, String> {
        let cert = dimpl::certificate::generate_self_signed_certificate()
            .map_err(|e| format!("DTLS certificate: {e:?}"))?;
        let fingerprint = fingerprint_of(&cert.certificate);
        Ok(Self { cert, fingerprint })
    }
}

fn fingerprint_of(der: &[u8]) -> sdp::Fingerprint {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, der);
    let mut fp = [0u8; 32];
    for (d, s) in fp.iter_mut().zip(digest.as_ref()) {
        *d = *s;
    }
    sdp::Fingerprint(fp)
}

/// One DTLS association of a call.
pub struct Session {
    dtls: Dtls,
    expected: sdp::Fingerprint,
    active: bool,
    peer_verified: bool,
    /// Keying material and profile once the handshake is done (kept to rebuild the contexts
    /// when the audio core is rebuilt).
    material: Option<(Zeroizing<Vec<u8>>, SrtpProfile)>,
    fresh: bool,
    timeout: Option<Instant>,
    outgoing: Vec<Vec<u8>>,
    failed: Option<String>,
    /// Our clock (ms) mapped onto the engine's.
    base: (Instant, u64),
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("active", &self.active)
            .field("keyed", &self.material.is_some())
            .finish_non_exhaustive()
    }
}

impl Session {
    /// `active`: we send the ClientHello. `expected`: the peer's SDP fingerprint.
    pub fn new(
        id: &Identity,
        active: bool,
        expected: sdp::Fingerprint,
        now: u64,
    ) -> Result<Self, String> {
        // Key exchange on P-384 only: the hybrid first, classical P-384 for a peer without it.
        // Curves below 384 bits are deprecated and disallowed for new key establishment after
        // 2027-12-31 (NIST transition timelines, 2026-12).
        Self::with_groups(id, active, expected, now, KX_GROUPS)
    }

    fn with_groups(
        id: &Identity,
        active: bool,
        expected: sdp::Fingerprint,
        now: u64,
        groups: &[dimpl::crypto::NamedGroup],
    ) -> Result<Self, String> {
        let config = Config::builder()
            .kx_groups(groups)
            .build()
            .map_err(|e| format!("DTLS: {e:?}"))?;
        let base = (Instant::now(), now);
        let cert = DtlsCertificate {
            certificate: id.cert.certificate.clone(),
            private_key: id.cert.private_key.clone(),
        };
        let mut dtls = Dtls::new_13(Arc::new(config), cert, base.0);
        dtls.set_active(active);
        let mut s = Self {
            dtls,
            expected,
            active,
            peer_verified: false,
            material: None,
            fresh: false,
            timeout: None,
            outgoing: Vec::new(),
            failed: None,
            base,
        };
        // dimpl's contract: a first timeout before any packet sets the handshake random (both
        // roles) and sends the client's first flight at once.
        let at = s.at(now);
        if let Err(e) = s.dtls.handle_timeout(at) {
            s.fail(format!("{e:?}"));
        }
        s.drain();
        Ok(s)
    }

    fn at(&self, now: u64) -> Instant {
        self.base.0 + Duration::from_millis(now.saturating_sub(self.base.1))
    }

    fn fail(&mut self, why: String) {
        if self.failed.is_none() && self.material.is_none() {
            self.failed = Some(why);
        }
    }

    /// A DTLS record from the peer (RFC 7983 §7: first octet 20–63).
    pub fn on_packet(&mut self, record: &[u8]) {
        if self.failed.is_some() {
            return;
        }
        if let Err(e) = self.dtls.handle_packet(record) {
            self.fail(format!("{e:?}"));
        }
        self.drain();
    }

    /// Retransmissions and the handshake timeout.
    pub fn on_tick(&mut self, now: u64) {
        if self.failed.is_some() || self.material.is_some() {
            return;
        }
        let at = self.at(now);
        if self.timeout.is_some_and(|t| at >= t) {
            self.timeout = None;
            if let Err(e) = self.dtls.handle_timeout(at) {
                self.fail(format!("{e:?}"));
            }
            self.drain();
        }
    }

    fn drain(&mut self) {
        let mut buf = vec![0u8; RECORD_BUF];
        // Bounded: a poll cycle ends with Timeout (dimpl), the bound only guards against a bug.
        for _ in 0..256 {
            match self.dtls.poll_output(&mut buf) {
                Output::Packet(p) => {
                    if self.outgoing.len() < MAX_QUEUE {
                        self.outgoing.push(p.to_vec());
                    }
                }
                Output::Timeout(t) => {
                    self.timeout = Some(t);
                    break;
                }
                Output::PeerCert(der) => {
                    if fingerprint_of(der) == self.expected {
                        self.peer_verified = true;
                    } else {
                        self.fail("the peer's certificate does not match its fingerprint".into());
                    }
                }
                Output::KeyingMaterial(km, profile) => {
                    if !self.peer_verified {
                        self.fail("keys before a verified certificate".into());
                    } else if self.failed.is_none() && self.material.is_none() {
                        self.material = Some((Zeroizing::new(km.to_vec()), profile));
                        self.fresh = true;
                    }
                }
                Output::BufferTooSmall { .. } => {
                    self.fail("record too large".into());
                    break;
                }
                // Connected, application data (none is expected), close_notify: nothing to do.
                _ => {}
            }
        }
    }

    /// Records to send on the RTP path.
    pub fn take_outgoing(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.outgoing)
    }

    /// Why the handshake failed, once.
    pub fn take_failure(&mut self) -> Option<String> {
        // Stays failed (an empty reason): nothing more is processed.
        let f = self.failed.as_mut().filter(|f| !f.is_empty())?;
        Some(std::mem::take(f))
    }

    /// The SRTP contexts (send, receive) when the handshake just finished.
    pub fn take_keys(&mut self) -> Option<Result<(srtp::Context, srtp::Context), String>> {
        if !std::mem::take(&mut self.fresh) {
            return None;
        }
        self.contexts()
    }

    /// Fresh SRTP contexts (send, receive) from the keying material, if any.
    pub fn contexts(&self) -> Option<Result<(srtp::Context, srtp::Context), String>> {
        let (km, profile) = self.material.as_ref()?;
        Some(split(km, *profile, self.active))
    }

    /// Whether the handshake has given the SRTP keys.
    pub fn keyed(&self) -> bool {
        self.material.is_some()
    }

    /// The handshake's key exchange group (SR-97), for the call's figures: a hybrid
    /// post-quantum group such as `SecP384r1MLKEM1024`, or the classical group of an older peer.
    pub fn key_exchange(&self) -> Option<&'static str> {
        use dimpl::crypto::NamedGroup;
        self.dtls.kx_group().map(|g| match g {
            NamedGroup::SecP384r1MLKEM1024 => "SecP384r1MLKEM1024",
            NamedGroup::SecP256r1MLKEM768 => "SecP256r1MLKEM768",
            NamedGroup::X25519MLKEM768 => "X25519MLKEM768",
            NamedGroup::X25519 => "X25519",
            NamedGroup::Secp256r1 => "P-256",
            NamedGroup::Secp384r1 => "P-384",
            _ => "ECDHE",
        })
    }

    /// The negotiated SRTP transform, for the call's figures (never the key).
    pub fn cipher(&self) -> Option<&'static str> {
        self.material.as_ref().map(|(_, p)| match *p {
            SrtpProfile::AEAD_AES_256_GCM => "AES-256-GCM",
            SrtpProfile::AEAD_AES_128_GCM => "AES-128-GCM",
            _ => "AES-128-CM/HMAC-SHA1-80",
        })
    }
}

/// RFC 5764 §4.2: the material into the two directions' master keys and salts.
fn split(
    km: &[u8],
    profile: SrtpProfile,
    active: bool,
) -> Result<(srtp::Context, srtp::Context), String> {
    let (key_len, salt_len) = match profile {
        SrtpProfile::AES128_CM_SHA1_80 => (16, 14),
        SrtpProfile::AEAD_AES_128_GCM => (16, 12),
        SrtpProfile::AEAD_AES_256_GCM => (32, 12),
        _ => return Err("DTLS-SRTP: unknown SRTP profile".into()),
    };
    if km.len() != 2 * (key_len + salt_len) {
        return Err("DTLS-SRTP: keying material of the wrong length".into());
    }
    let (client_key, rest) = km.split_at(key_len);
    let (server_key, rest) = rest.split_at(key_len);
    let (client_salt, server_salt) = rest.split_at(salt_len);
    let ctx = |key: &[u8], salt: &[u8]| -> Result<srtp::Context, String> {
        let bad = |_| "DTLS-SRTP: key".to_string();
        if salt_len == 14 {
            let k: &[u8; 16] = key.try_into().map_err(bad)?;
            let s: &[u8; 14] = salt.try_into().map_err(bad)?;
            return Ok(srtp::Context::new(k, s, None));
        }
        let suite = if key_len == 16 {
            srtp::AeadSuite::Aes128Gcm
        } else {
            srtp::AeadSuite::Aes256Gcm
        };
        let s: &[u8; 12] = salt.try_into().map_err(bad)?;
        srtp::Context::new_gcm(suite, key, s).map_err(|e| format!("DTLS-SRTP: {e:?}"))
    };
    let client = ctx(client_key, client_salt)?;
    let server = ctx(server_key, server_salt)?;
    Ok(if active {
        (client, server)
    } else {
        (server, client)
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// Runs two sessions against each other until both are keyed or `rounds` pass; `tamper`
    /// may change records in flight.
    fn run(a: &mut Session, b: &mut Session, rounds: u32, tamper: &dyn Fn(&mut Vec<u8>)) {
        for r in 0..rounds {
            let now = u64::from(r) * 10;
            for mut p in a.take_outgoing() {
                tamper(&mut p);
                b.on_packet(&p);
            }
            for mut p in b.take_outgoing() {
                tamper(&mut p);
                a.on_packet(&p);
            }
            a.on_tick(now);
            b.on_tick(now);
            if a.keyed() && b.keyed() {
                return;
            }
        }
    }

    /// SR-85: a handshake between two clients gives matching AES-GCM SRTP contexts: what one
    /// protects, the other opens – in both directions, RTP and RTCP.
    #[test]
    fn two_clients_agree_on_srtp_keys() {
        let (ia, ib) = (Identity::new().unwrap(), Identity::new().unwrap());
        assert_ne!(ia.fingerprint, ib.fingerprint);
        let mut a = Session::new(&ia, true, ib.fingerprint, 0).unwrap();
        let mut b = Session::new(&ib, false, ia.fingerprint, 0).unwrap();
        run(&mut a, &mut b, 50, &|_| {});
        assert!(a.keyed() && b.keyed(), "handshake finished");
        let (mut a_tx, mut a_rx) = a.take_keys().unwrap().unwrap();
        let (mut b_tx, mut b_rx) = b.take_keys().unwrap().unwrap();
        assert!(a.take_keys().is_none(), "keys are handed out once");
        let rtp = [0x80, 0x09, 0, 1, 0, 0, 0, 160, 1, 2, 3, 4, 9, 9, 9, 9];
        let sealed = a_tx.protect_rtp(&rtp).unwrap();
        assert_eq!(sealed.len(), rtp.len() + 16, "AEAD tag: GCM was chosen");
        assert_eq!(b_rx.unprotect_rtp(&sealed).unwrap(), rtp);
        let back = b_tx.protect_rtp(&rtp).unwrap();
        assert_eq!(a_rx.unprotect_rtp(&back).unwrap(), rtp);
        assert!(
            a_rx.unprotect_rtp(&sealed).is_err(),
            "directions use other keys"
        );
        let rtcp = [0x81, 200, 0, 1, 1, 2, 3, 4];
        let c = a_tx.protect_rtcp(&rtcp).unwrap();
        assert_eq!(b_rx.unprotect_rtcp(&c).unwrap(), rtcp);
        assert!(a.take_failure().is_none() && b.take_failure().is_none());
    }

    /// SR-97: two clients agree on SecP384r1MLKEM1024 with P-384 certificates; a peer that
    /// offers only curves below 384 bits gets no handshake (fail closed).
    #[test]
    fn key_exchange_and_certificates_stay_on_p384() {
        use dimpl::crypto::NamedGroup;
        // id-ecPublicKey with the named curve secp384r1 (1.3.132.0.34, SEC 2 §A.2.1).
        const SECP384R1: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
        let (ia, ib) = (Identity::new().unwrap(), Identity::new().unwrap());
        assert!(ia
            .cert
            .certificate
            .windows(SECP384R1.len())
            .any(|w| w == SECP384R1));
        let mut a = Session::new(&ia, true, ib.fingerprint, 0).unwrap();
        let mut b = Session::new(&ib, false, ia.fingerprint, 0).unwrap();
        run(&mut a, &mut b, 50, &|_| {});
        assert_eq!(a.key_exchange(), Some("SecP384r1MLKEM1024"));
        assert_eq!(b.key_exchange(), Some("SecP384r1MLKEM1024"));
        // A peer with P-384 only (no hybrid) still gets a call on P-384.
        let mut a = Session::new(&ia, true, ib.fingerprint, 0).unwrap();
        let mut b =
            Session::with_groups(&ib, false, ia.fingerprint, 0, &[NamedGroup::Secp384r1]).unwrap();
        run(&mut a, &mut b, 50, &|_| {});
        assert_eq!(a.key_exchange(), Some("P-384"));
        for small in [
            NamedGroup::Secp256r1,
            NamedGroup::X25519,
            NamedGroup::X25519MLKEM768,
        ] {
            for we_are_active in [true, false] {
                let mut a = Session::new(&ia, we_are_active, ib.fingerprint, 0).unwrap();
                let mut b =
                    Session::with_groups(&ib, !we_are_active, ia.fingerprint, 0, &[small]).unwrap();
                run(&mut a, &mut b, 50, &|_| {});
                assert!(!a.keyed() && !b.keyed(), "{small:?}");
                assert!(a.take_keys().is_none());
            }
        }
    }

    /// SR-85: a certificate other than the one the SDP names gives no keys and fails the call
    /// (a man in the middle on the media path).
    #[test]
    fn a_foreign_certificate_fails() {
        let (ia, ib, im) = (
            Identity::new().unwrap(),
            Identity::new().unwrap(),
            Identity::new().unwrap(),
        );
        // A expects B, but the attacker M answers.
        let mut a = Session::new(&ia, true, ib.fingerprint, 0).unwrap();
        let mut m = Session::new(&im, false, ia.fingerprint, 0).unwrap();
        run(&mut a, &mut m, 50, &|_| {});
        assert!(!a.keyed());
        assert!(a.take_keys().is_none());
        assert!(a.take_failure().unwrap().contains("fingerprint"));
        assert!(a.take_failure().is_none(), "reported once");
        // The passive side checks as well.
        let mut a = Session::new(&ia, true, ib.fingerprint, 0).unwrap();
        let mut b = Session::new(&ib, false, im.fingerprint, 0).unwrap();
        run(&mut a, &mut b, 50, &|_| {});
        assert!(!b.keyed());
        assert!(b.take_failure().is_some());
    }

    /// SR-85: altered records never give keys; garbage is refused.
    #[test]
    fn altered_records_give_no_keys() {
        let (ia, ib) = (Identity::new().unwrap(), Identity::new().unwrap());
        let mut a = Session::new(&ia, true, ib.fingerprint, 0).unwrap();
        let mut b = Session::new(&ib, false, ia.fingerprint, 0).unwrap();
        run(&mut a, &mut b, 50, &|p| {
            if let Some(x) = p.last_mut() {
                *x ^= 0x40;
            }
        });
        assert!(!a.keyed() && !b.keyed());
        let mut b = Session::new(&ib, false, ia.fingerprint, 0).unwrap();
        b.on_packet(&[22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]);
        assert!(!b.keyed());
    }

    #[test]
    fn keying_material_split_follows_rfc_5764() {
        // client key 1…, server key 2…, client salt 3…, server salt 4… (AES-128-GCM).
        let mut km = vec![1u8; 16];
        km.extend([2u8; 16]);
        km.extend([3u8; 12]);
        km.extend([4u8; 12]);
        let (mut c_tx, _) = split(&km, SrtpProfile::AEAD_AES_128_GCM, true).unwrap();
        let (_, mut s_rx) = split(&km, SrtpProfile::AEAD_AES_128_GCM, false).unwrap();
        let mut reference =
            srtp::Context::new_gcm(srtp::AeadSuite::Aes128Gcm, &[1u8; 16], &[3u8; 12]).unwrap();
        let rtp = [0x80, 0x09, 0, 1, 0, 0, 0, 160, 1, 2, 3, 4, 9];
        let p = c_tx.protect_rtp(&rtp).unwrap();
        assert_eq!(p, reference.protect_rtp(&rtp).unwrap());
        assert_eq!(s_rx.unprotect_rtp(&p).unwrap(), rtp);
        assert!(split(&km[1..], SrtpProfile::AEAD_AES_128_GCM, true).is_err());
        let cm = vec![5u8; 60];
        assert!(split(&cm, SrtpProfile::AES128_CM_SHA1_80, true).is_ok());
    }
}
