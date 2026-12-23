//! Key exchange group implementations using aws-lc-rs.

use aws_lc_rs::agreement::{ECDH_P256, ECDH_P384, UnparsedPublicKey, X25519};
use aws_lc_rs::agreement::{EphemeralPrivateKey, agree_ephemeral};

use aws_lc_rs::kem::{
    Algorithm, AlgorithmId, Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768, ML_KEM_1024,
};

use super::super::{ActiveKeyExchange, SupportedKxGroup};
use crate::buffer::Buf;
use crate::types::NamedGroup;
use crate::{CryptoError, CryptoOperation};

/// ECDHE key exchange implementation.
struct EcdhKeyExchange {
    group: NamedGroup,
    private_key: EphemeralPrivateKey,
    public_key: Buf,
}

impl std::fmt::Debug for EcdhKeyExchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EcdhKeyExchange")
            .field("group", &self.group)
            .field("public_key_len", &self.public_key.len())
            .finish_non_exhaustive()
    }
}

impl EcdhKeyExchange {
    fn new(group: NamedGroup, mut buf: Buf) -> Result<Self, CryptoError> {
        let algorithm = match group {
            NamedGroup::X25519 => &X25519,
            NamedGroup::Secp256r1 => &ECDH_P256,
            NamedGroup::Secp384r1 => &ECDH_P384,
            _ => return Err(CryptoError::UnsupportedKeyExchangeGroup(group)),
        };

        let rng = aws_lc_rs::rand::SystemRandom::new();
        let private_key = EphemeralPrivateKey::generate(algorithm, &rng)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::GenerateEphemeralKey))?;

        let pk = private_key
            .compute_public_key()
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::ComputePublicKey))?;

        buf.clear();
        buf.extend_from_slice(pk.as_ref());

        Ok(EcdhKeyExchange {
            group,
            private_key,
            public_key: buf,
        })
    }

    fn algorithm(&self) -> &'static aws_lc_rs::agreement::Algorithm {
        match self.group {
            NamedGroup::X25519 => &X25519,
            NamedGroup::Secp256r1 => &ECDH_P256,
            NamedGroup::Secp384r1 => &ECDH_P384,
            _ => unreachable!("Unsupported group"),
        }
    }
}

impl ActiveKeyExchange for EcdhKeyExchange {
    fn pub_key(&self) -> &[u8] {
        &self.public_key
    }

    fn complete(self: Box<Self>, peer_pub: &[u8], out: &mut Buf) -> Result<(), CryptoError> {
        let algorithm = self.algorithm();
        let peer_key = UnparsedPublicKey::new(algorithm, peer_pub);

        // RFC 7748 §6.1: agree_ephemeral rejects non-contributory shared secrets internally
        agree_ephemeral(
            self.private_key,
            peer_key,
            "ECDH agreement failed",
            |secret| {
                out.clear();
                out.extend_from_slice(secret);
                Ok(())
            },
        )
        .map_err(|_| CryptoError::InvalidPublicKey(self.group))
    }

    fn group(&self) -> NamedGroup {
        self.group
    }
}

/// X25519 key exchange group.
#[derive(Debug)]
struct X25519Kx;

impl SupportedKxGroup for X25519Kx {
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }

    fn start_exchange(&self, buf: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        Ok(Box::new(EcdhKeyExchange::new(NamedGroup::X25519, buf)?))
    }
}

/// P-256 (secp256r1) key exchange group.
#[derive(Debug)]
struct P256;

impl SupportedKxGroup for P256 {
    fn name(&self) -> NamedGroup {
        NamedGroup::Secp256r1
    }

    fn start_exchange(&self, buf: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        Ok(Box::new(EcdhKeyExchange::new(NamedGroup::Secp256r1, buf)?))
    }
}

/// P-384 (secp384r1) key exchange group.
#[derive(Debug)]
struct P384;

impl SupportedKxGroup for P384 {
    fn name(&self) -> NamedGroup {
        NamedGroup::Secp384r1
    }

    fn start_exchange(&self, buf: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        Ok(Box::new(EcdhKeyExchange::new(NamedGroup::Secp384r1, buf)?))
    }
}

// ============================================================================
// Hybrid post-quantum groups (CommSCraft patch): draft-ietf-tls-ecdhe-mlkem-03 §4
// ============================================================================

/// A hybrid group: one ECDHE share and one ML-KEM (FIPS 203) part, concatenated (§4.1–4.3).
struct Hybrid {
    name: NamedGroup,
    ecdh: &'static aws_lc_rs::agreement::Algorithm,
    kem: &'static Algorithm<AlgorithmId>,
    /// The ECDHE share: 32 octets for X25519, an uncompressed point (65 or 97) for P-256/P-384.
    ecdh_len: usize,
    /// ML-KEM encapsulation key and ciphertext lengths (FIPS 203 Table 3).
    ek_len: usize,
    ct_len: usize,
    /// ML-KEM rank k: the encapsulation key holds 384·k octets of coefficients, then ρ.
    rank: usize,
    /// X25519MLKEM768 puts the ML-KEM part first in shares and secret (§4.1, §4.3).
    kem_first: bool,
}

/// SecP384r1MLKEM1024 (§4.1: 97 + 1568; §4.2: 97 + 1568; §4.3: 48 + 32).
static SECP384R1_MLKEM1024: Hybrid = Hybrid {
    name: NamedGroup::SecP384r1MLKEM1024,
    ecdh: &ECDH_P384,
    kem: &ML_KEM_1024,
    ecdh_len: 97,
    ek_len: 1568,
    ct_len: 1568,
    rank: 4,
    kem_first: false,
};

/// SecP256r1MLKEM768 (§4.1: 65 + 1184; §4.2: 65 + 1088; §4.3: 32 + 32).
static SECP256R1_MLKEM768: Hybrid = Hybrid {
    name: NamedGroup::SecP256r1MLKEM768,
    ecdh: &ECDH_P256,
    kem: &ML_KEM_768,
    ecdh_len: 65,
    ek_len: 1184,
    ct_len: 1088,
    rank: 3,
    kem_first: false,
};

/// X25519MLKEM768 (§4.1: 1184 + 32; §4.2: 1088 + 32; §4.3: 32 + 32, ML-KEM first).
static X25519_MLKEM768: Hybrid = Hybrid {
    name: NamedGroup::X25519MLKEM768,
    ecdh: &X25519,
    kem: &ML_KEM_768,
    ecdh_len: 32,
    ek_len: 1184,
    ct_len: 1088,
    rank: 3,
    kem_first: true,
};

impl std::fmt::Debug for Hybrid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Hybrid").field(&self.name).finish()
    }
}

impl Hybrid {
    /// Splits a share into its ECDHE and ML-KEM parts; `None` unless it has exactly the
    /// group's length (§4.2: a wrong length is an illegal_parameter).
    fn split<'a>(&self, share: &'a [u8], kem_len: usize) -> Option<(&'a [u8], &'a [u8])> {
        if share.len() != self.ecdh_len + kem_len {
            return None;
        }
        if self.kem_first {
            let (kem, ecdh) = share.split_at(kem_len);
            Some((ecdh, kem))
        } else {
            Some(share.split_at(self.ecdh_len))
        }
    }

    /// Joins the ECDHE and ML-KEM parts in the group's order.
    fn join(&self, ecdh: &[u8], kem: &[u8], out: &mut Buf) {
        out.clear();
        if self.kem_first {
            out.extend_from_slice(kem);
            out.extend_from_slice(ecdh);
        } else {
            out.extend_from_slice(ecdh);
            out.extend_from_slice(kem);
        }
    }

    /// FIPS 203 §7.2 encapsulation key check (the draft's §4.2 requires it): the 384·k
    /// octets before ρ decode (ByteDecode12) to coefficients that are all below q = 3329, so
    /// that re-encoding gives the same bytes. The length was checked by `split`.
    fn ek_valid(&self, ek: &[u8]) -> bool {
        const Q: u16 = 3329;
        let coefficients = 384 * self.rank;
        let Some(packed) = ek
            .get(..coefficients)
            .filter(|_| ek.len() == coefficients + 32)
        else {
            return false;
        };
        // Three octets hold two 12-bit coefficients (ByteDecode12, FIPS 203 Algorithm 6).
        packed.as_chunks::<3>().0.iter().all(|&[b0, b1, b2]| {
            let d1 = u16::from(b0) | (u16::from(b1 & 0x0F) << 8);
            let d2 = u16::from(b1 >> 4) | (u16::from(b2) << 4);
            d1 < Q && d2 < Q
        })
    }

    /// The client's side: an ECDHE key pair and an ML-KEM key pair, the share joined.
    fn begin(&self, mut buf: Buf) -> Result<HybridExchange, CryptoError> {
        let group: &'static Hybrid = match self.name {
            NamedGroup::SecP384r1MLKEM1024 => &SECP384R1_MLKEM1024,
            NamedGroup::SecP256r1MLKEM768 => &SECP256R1_MLKEM768,
            NamedGroup::X25519MLKEM768 => &X25519_MLKEM768,
            other => return Err(CryptoError::UnsupportedKeyExchangeGroup(other)),
        };
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let ecdh = EphemeralPrivateKey::generate(self.ecdh, &rng)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::GenerateEphemeralKey))?;
        let ecdh_public = ecdh
            .compute_public_key()
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::ComputePublicKey))?;
        let dk = DecapsulationKey::generate(self.kem)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::GenerateEphemeralKey))?;
        let ek = dk
            .encapsulation_key()
            .and_then(|k| k.key_bytes())
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::ComputePublicKey))?;
        self.join(ecdh_public.as_ref(), ek.as_ref(), &mut buf);
        Ok(HybridExchange {
            group,
            ecdh,
            dk,
            public: buf,
        })
    }

    fn ecdh_agree(
        &self,
        private_key: EphemeralPrivateKey,
        peer: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        // RFC 8446 §7.4.2 (the x-coordinate for P-256/P-384), RFC 7748 §6.1 (X25519, the
        // all-zero check inside agree_ephemeral); the draft's §4.3 requires both.
        agree_ephemeral(
            private_key,
            UnparsedPublicKey::new(self.ecdh, peer),
            "ECDH agreement failed",
            |secret| {
                out.extend_from_slice(secret);
                Ok(())
            },
        )
        .map_err(|_| CryptoError::InvalidPublicKey(self.name))
    }
}

/// The client's side: an ephemeral ECDHE key and an ML-KEM decapsulation key.
struct HybridExchange {
    group: &'static Hybrid,
    ecdh: EphemeralPrivateKey,
    dk: DecapsulationKey<AlgorithmId>,
    public: Buf,
}

impl std::fmt::Debug for HybridExchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridExchange")
            .field("group", &self.group.name)
            .field("share_len", &self.public.len())
            .finish_non_exhaustive()
    }
}

impl ActiveKeyExchange for HybridExchange {
    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn complete(self: Box<Self>, peer_pub: &[u8], out: &mut Buf) -> Result<(), CryptoError> {
        let g = self.group;
        // §4.2: the ciphertext must have the group's length (illegal_parameter).
        let (ecdh, ct) = g
            .split(peer_pub, g.ct_len)
            .ok_or(CryptoError::InvalidPublicKey(g.name))?;
        let mut ecdh_secret = Vec::with_capacity(48);
        g.ecdh_agree(self.ecdh, ecdh, &mut ecdh_secret)?;
        let kem_secret = self
            .dk
            .decapsulate(Ciphertext::from(ct))
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::CompleteKeyExchange))?;
        g.join(&ecdh_secret, kem_secret.as_ref(), out);
        ecdh_secret.fill(0);
        Ok(())
    }

    fn group(&self) -> NamedGroup {
        self.group.name
    }
}

impl SupportedKxGroup for Hybrid {
    fn name(&self) -> NamedGroup {
        self.name
    }

    fn start_exchange(&self, buf: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        Ok(Box::new(self.begin(buf)?))
    }

    fn encapsulate(
        &self,
        peer_share: &[u8],
        share: &mut Buf,
        secret: &mut Buf,
        _buf: Buf,
    ) -> Result<(), CryptoError> {
        // §4.2: the client's encapsulation key passes the FIPS 203 §7.2 check, else
        // illegal_parameter; the ECDHE part is checked as RFC 8446 §4.2.8.2 says.
        let (ecdh, ek) = self
            .split(peer_share, self.ek_len)
            .filter(|(_, ek)| self.ek_valid(ek))
            .ok_or(CryptoError::InvalidPublicKey(self.name))?;
        let ek = EncapsulationKey::new(self.kem, ek)
            .map_err(|_| CryptoError::InvalidPublicKey(self.name))?;
        let (ct, kem_secret) = ek
            .encapsulate()
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::CompleteKeyExchange))?;
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let private_key = EphemeralPrivateKey::generate(self.ecdh, &rng)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::GenerateEphemeralKey))?;
        let ecdh_public = private_key
            .compute_public_key()
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::ComputePublicKey))?;
        let mut ecdh_secret = Vec::with_capacity(48);
        self.ecdh_agree(private_key, ecdh, &mut ecdh_secret)?;
        self.join(ecdh_public.as_ref(), ct.as_ref(), share);
        self.join(&ecdh_secret, kem_secret.as_ref(), secret);
        ecdh_secret.fill(0);
        Ok(())
    }
}

/// Static instances of supported key exchange groups.
static KX_GROUP_X25519: X25519Kx = X25519Kx;
static KX_GROUP_P256: P256 = P256;
static KX_GROUP_P384: P384 = P384;

/// All supported key exchange groups, the strongest first (CommSCraft patch: the hybrid post-quantum
/// groups ahead of the classical ones; DTLS 1.2 skips the hybrids).
pub(super) static ALL_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    &SECP384R1_MLKEM1024,
    &SECP256R1_MLKEM768,
    &X25519_MLKEM768,
    &KX_GROUP_X25519,
    &KX_GROUP_P256,
    &KX_GROUP_P384,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x25519_non_contributory_peer_key_returns_invalid_public_key() {
        let exchange = X25519Kx
            .start_exchange(Buf::new())
            .expect("start key exchange");
        let mut out = Buf::new();

        assert_eq!(
            exchange.complete(&[0; 32], &mut out),
            Err(CryptoError::InvalidPublicKey(NamedGroup::X25519))
        );
    }

    // ---- CommSCraft patch: hybrid groups (draft-ietf-tls-ecdhe-mlkem-03 §4) ----

    const HYBRIDS: [(&Hybrid, usize, usize, usize); 3] = [
        // group, client share, server share, shared secret (§4.1–4.3)
        (&SECP384R1_MLKEM1024, 97 + 1568, 97 + 1568, 48 + 32),
        (&SECP256R1_MLKEM768, 65 + 1184, 65 + 1088, 32 + 32),
        (&X25519_MLKEM768, 1184 + 32, 1088 + 32, 32 + 32),
    ];

    #[test]
    fn hybrid_shares_and_secrets_have_the_draft_lengths_and_agree() {
        for (g, client_len, server_len, secret_len) in HYBRIDS {
            let client = g.start_exchange(Buf::new()).expect("start");
            assert_eq!(client.pub_key().len(), client_len, "{g:?}");
            assert_eq!(client.group(), g.name);
            let (mut share, mut server_secret) = (Buf::new(), Buf::new());
            g.encapsulate(client.pub_key(), &mut share, &mut server_secret, Buf::new())
                .expect("encapsulate");
            assert_eq!(share.len(), server_len, "{g:?}");
            assert_eq!(server_secret.len(), secret_len, "{g:?}");
            let mut client_secret = Buf::new();
            client
                .complete(&share, &mut client_secret)
                .expect("complete");
            assert_eq!(&*client_secret, &*server_secret, "{g:?}");
        }
    }

    #[test]
    fn x25519mlkem768_puts_the_mlkem_part_first() {
        // §4.1/§4.2: ML-KEM part, then X25519; §4.3: ML-KEM secret, then X25519 secret.
        let client = X25519_MLKEM768.begin(Buf::new()).expect("begin");
        let ek = client.dk.encapsulation_key().unwrap().key_bytes().unwrap();
        assert_eq!(&client.public[..1184], ek.as_ref());
        let (mut share, mut secret) = (Buf::new(), Buf::new());
        X25519_MLKEM768
            .encapsulate(&client.public, &mut share, &mut secret, Buf::new())
            .expect("encapsulate");
        let kem = client
            .dk
            .decapsulate(Ciphertext::from(&share[..1088]))
            .unwrap();
        assert_eq!(&secret[..32], kem.as_ref());
    }

    #[test]
    fn secp_hybrids_put_the_ecdh_part_first() {
        // §4.1: the uncompressed point (0x04) comes first; §4.3: the ECDH secret first.
        for g in [&SECP384R1_MLKEM1024, &SECP256R1_MLKEM768] {
            let client = g.begin(Buf::new()).expect("begin");
            assert_eq!(client.public[0], 0x04, "{g:?}");
            let ek = client.dk.encapsulation_key().unwrap().key_bytes().unwrap();
            assert_eq!(&client.public[g.ecdh_len..], ek.as_ref(), "{g:?}");
            let (mut share, mut secret) = (Buf::new(), Buf::new());
            g.encapsulate(&client.public, &mut share, &mut secret, Buf::new())
                .expect("encapsulate");
            let ct = &share[g.ecdh_len..];
            let kem = client.dk.decapsulate(Ciphertext::from(ct)).unwrap();
            assert_eq!(&secret[secret.len() - 32..], kem.as_ref(), "{g:?}");
        }
    }

    #[test]
    fn server_rejects_an_encapsulation_key_failing_the_fips203_check() {
        // FIPS 203 §7.2: a coefficient ≥ q (here 0xFFF) fails the modulus check (§4.2:
        // illegal_parameter).
        for (g, ..) in HYBRIDS {
            let client = g.start_exchange(Buf::new()).expect("start");
            let mut bad = client.pub_key().to_vec();
            let at = if g.kem_first { 0 } else { g.ecdh_len };
            bad[at] = 0xFF;
            bad[at + 1] |= 0x0F;
            let (mut share, mut secret) = (Buf::new(), Buf::new());
            assert_eq!(
                g.encapsulate(&bad, &mut share, &mut secret, Buf::new()),
                Err(CryptoError::InvalidPublicKey(g.name)),
                "{g:?}"
            );
            assert!(secret.is_empty());
        }
    }

    #[test]
    fn wrong_share_lengths_are_rejected() {
        for (g, ..) in HYBRIDS {
            let client = g.start_exchange(Buf::new()).expect("start");
            let mut long = client.pub_key().to_vec();
            long.push(0);
            let short = &client.pub_key()[1..];
            for bad in [&long[..], short, &[][..]] {
                let (mut share, mut secret) = (Buf::new(), Buf::new());
                assert_eq!(
                    g.encapsulate(bad, &mut share, &mut secret, Buf::new()),
                    Err(CryptoError::InvalidPublicKey(g.name)),
                    "{g:?}"
                );
            }
            // §4.2: the client checks the ciphertext length.
            let (mut share, mut secret) = (Buf::new(), Buf::new());
            g.encapsulate(client.pub_key(), &mut share, &mut secret, Buf::new())
                .expect("encapsulate");
            let mut out = Buf::new();
            assert_eq!(
                client.complete(&share[..share.len() - 1], &mut out),
                Err(CryptoError::InvalidPublicKey(g.name)),
                "{g:?}"
            );
        }
    }

    #[test]
    fn server_rejects_an_invalid_ecdh_point() {
        // RFC 8446 §4.2.8.2 / RFC 7748 §6.1 via the draft's §4.3: a point not on the curve
        // (all-zero) or the all-zero X25519 key fails.
        for (g, ..) in HYBRIDS {
            let client = g.start_exchange(Buf::new()).expect("start");
            let mut bad = client.pub_key().to_vec();
            let range = if g.kem_first {
                g.ek_len..g.ek_len + g.ecdh_len
            } else {
                1..g.ecdh_len
            };
            bad[range].fill(0);
            let (mut share, mut secret) = (Buf::new(), Buf::new());
            assert_eq!(
                g.encapsulate(&bad, &mut share, &mut secret, Buf::new()),
                Err(CryptoError::InvalidPublicKey(g.name)),
                "{g:?}"
            );
        }
    }

    #[test]
    fn hybrids_lead_the_default_list() {
        let names: Vec<_> = ALL_KX_GROUPS.iter().map(|g| g.name()).collect();
        assert_eq!(
            &names[..3],
            &[
                NamedGroup::SecP384r1MLKEM1024,
                NamedGroup::SecP256r1MLKEM768,
                NamedGroup::X25519MLKEM768
            ]
        );
        assert!(names[3..].iter().all(|n| !n.is_hybrid()));
    }
}
