//! The hybrid KEM of the suite: ML-KEM-1024 and P-384 as a composite KEM of NIST SP 800-227.
//!
//! Keys, ciphertexts and the component secrets (documented) are those of MLKEM1024-P384 in
//! draft-irtf-cfrg-concrete-hybrid-kems-04 §4.3 (the CG framework of
//! draft-irtf-cfrg-hybrid-kems-12 §5.5): PRG SHAKE-256 expands the 32-byte seed; P-384 as nominal
//! group (§3.1.1: uncompressed points, the shared secret is the X coordinate, scalars by
//! rejection sampling); ML-KEM-1024 after FIPS 203 with
//! `DeriveKeyPair(seed) = KeyGen_internal(seed[0:32], seed[32:64])` (§3.2.1).
//!
//! The key combiner is not the draft's SHA3-256 `C2PRICombiner`: BSI TR-02102-1 (2026-01)
//! Table 2.1 recommends only CatKDF or the KeyCombine of SP 800-227 §4.6.1 (9) with §4.6.2
//! equation (15), its function H realised by a KDF of TR-02102-1 (Table B.1: HKDF) or KMAC.
//! So the shared secret is
//! `HKDF-SHA384(salt = "", IKM = ss_PQ ‖ ss_T, info = ct_PQ ‖ ct_T ‖ ek_PQ ‖ ek_T ‖ label, 32)`,
//! the two-step key derivation of SP 800-56C Rev. 2 §5 (HKDF, RFC 5869) over both secrets
//! with every ciphertext and key and a domain separator as FixedInfo (SP 800-227 (14), (15)).
//! All inputs have fixed lengths, so the concatenation is unambiguous.
//!
//! The decapsulation key is the 32-byte seed; both component keys are derived from it on use,
//! so a component key never exists outside this hybrid (hybrid-kems-12 §5.1, "shared seed").
//! Recomputed: keys and ciphertexts against the ten vectors of concrete-hybrid-kems-04
//! Appendix B.3, and, with the draft's combiner in the tests, their shared secrets.

use aws_lc_rs::agreement::{
    self, ParsedPublicKey, ParsedPublicKeyFormat, PrivateKey, UnparsedPublicKey, ECDH_P384,
};
use libcrux_ml_kem::mlkem1024;
use zeroize::{Zeroize, Zeroizing};

use crate::Error;

/// Length of the seed, which is also the decapsulation key (Nseed = Ndk).
pub const SEED_LEN: usize = 32;
/// Length of an encapsulation key (Nek): ML-KEM-1024 key, then the P-384 point.
pub const EK_LEN: usize = PQ_EK_LEN + T_ELEM_LEN;
/// Length of a ciphertext (Nct): ML-KEM-1024 ciphertext, then the ephemeral P-384 point.
pub const CT_LEN: usize = PQ_CT_LEN + T_ELEM_LEN;
/// Length of the shared secret (Nss).
pub const SS_LEN: usize = 32;
/// Randomness of one encapsulation: 32 bytes for ML-KEM, 48 for the P-384 ephemeral scalar.
pub const ENCAPS_RANDOMNESS_LEN: usize = PQ_RANDOMNESS_LEN + T_SEED_LEN;

/// Domain separator of the combiner (SP 800-227 (15) `domain_sep`).
const LABEL: &[u8] = b"CommSCraft MLKEM1024-P384 HKDF-SHA384 v1";
const PQ_SEED_LEN: usize = 64;
const PQ_EK_LEN: usize = 1568;
const PQ_CT_LEN: usize = 1568;
const PQ_RANDOMNESS_LEN: usize = 32;
const T_SEED_LEN: usize = 48;
const T_ELEM_LEN: usize = 97;

/// Order of the P-384 group (SP 800-186 §3.2.1.4), big-endian.
const P384_ORDER: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];

/// The component keys expanded from a seed; secret parts are wiped on drop.
struct Expanded {
    pq: mlkem1024::MlKem1024KeyPair,
    dk_t: Zeroizing<[u8; T_SEED_LEN]>,
    ek_t: Vec<u8>,
}

/// `RandomScalar` of the P-384 nominal group: with Nseed = Nscalar there is one candidate,
/// refused when it is 0 or not below the group order.
fn random_scalar(seed: &[u8]) -> Result<Zeroizing<[u8; T_SEED_LEN]>, Error> {
    let s: [u8; T_SEED_LEN] = seed.try_into().map_err(|_| Error::Length)?;
    let s = Zeroizing::new(s);
    // Big-endian byte strings of equal length compare as the integers they encode.
    if *s == [0; T_SEED_LEN] || *s >= P384_ORDER {
        return Err(Error::Rejected);
    }
    Ok(s)
}

fn p384_key(scalar: &[u8; T_SEED_LEN]) -> Result<PrivateKey, Error> {
    PrivateKey::from_private_key(&ECDH_P384, scalar).map_err(|_| Error::Crypto)
}

fn p384_public(scalar: &[u8; T_SEED_LEN]) -> Result<Vec<u8>, Error> {
    let public = p384_key(scalar)?
        .compute_public_key()
        .map_err(|_| Error::Crypto)?;
    Ok(public.as_ref().to_vec())
}

/// Decodes a P-384 element. Only the uncompressed form (0x04, 97 bytes) of
/// concrete-hybrid-kems-04 §3.1.1 is accepted; aws-lc would also take the compressed, the
/// hybrid (0x06/0x07) and the SubjectPublicKeyInfo forms. aws-lc checks that the point is on the
/// curve.
fn p384_point(bytes: &[u8]) -> Result<ParsedPublicKey, Error> {
    if bytes.len() != T_ELEM_LEN {
        return Err(Error::Length);
    }
    let point = ParsedPublicKey::try_from(&UnparsedPublicKey::new(&ECDH_P384, bytes))
        .map_err(|_| Error::InvalidKey)?;
    if point.format() != ParsedPublicKeyFormat::Uncompressed {
        return Err(Error::InvalidKey);
    }
    Ok(point)
}

/// `ElementToSharedSecret(Exp(peer, scalar))`: the X coordinate of the shared point.
fn p384_shared(scalar: &[u8; T_SEED_LEN], peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let key = p384_key(scalar)?;
    agreement::agree(&key, p384_point(peer)?, Error::InvalidKey, |x| {
        Ok(Zeroizing::new(x.to_vec()))
    })
}

/// `expandDecapsKeyG`: SHAKE-256 of the seed gives the ML-KEM seed and the P-384 scalar seed.
fn expand(seed: &[u8; SEED_LEN]) -> Result<Expanded, Error> {
    let mut full = Zeroizing::new(libcrux_sha3::shake256::<{ PQ_SEED_LEN + T_SEED_LEN }>(seed));
    let (seed_pq, seed_t) = full.split_at_mut(PQ_SEED_LEN);
    let mut seed_pq: [u8; PQ_SEED_LEN] = (&*seed_pq).try_into().map_err(|_| Error::Length)?;
    // generate_key_pair wipes its copy of the seed.
    let pq = mlkem1024::generate_key_pair(seed_pq);
    seed_pq.zeroize();
    let dk_t = random_scalar(seed_t)?;
    let ek_t = p384_public(&dk_t)?;
    Ok(Expanded { pq, dk_t, ek_t })
}

/// The inputs of a key combiner.
pub(crate) struct Parts<'a> {
    pub ss_pq: &'a [u8],
    pub ss_t: &'a [u8],
    pub ct_pq: &'a [u8],
    pub ct_t: &'a [u8],
    pub ek_pq: &'a [u8],
    pub ek_t: &'a [u8],
}

/// A key combiner: the suite's [`combine`], or the draft's in the tests.
pub(crate) type Combiner = fn(&Parts<'_>) -> Result<Zeroizing<[u8; SS_LEN]>, Error>;

/// Output length for `hkdf::Prk::expand`.
struct Len(usize);

impl aws_lc_rs::hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// KeyCombine of SP 800-227 (15) with HKDF-SHA384 as H (see the module documentation).
pub(crate) fn combine(p: &Parts<'_>) -> Result<Zeroizing<[u8; SS_LEN]>, Error> {
    use aws_lc_rs::hkdf::{Salt, HKDF_SHA384};
    let mut ikm = Zeroizing::new(Vec::with_capacity(p.ss_pq.len() + p.ss_t.len()));
    ikm.extend_from_slice(p.ss_pq);
    ikm.extend_from_slice(p.ss_t);
    let prk = Salt::new(HKDF_SHA384, &[]).extract(&ikm);
    let info = [p.ct_pq, p.ct_t, p.ek_pq, p.ek_t, LABEL];
    let okm = prk.expand(&info, Len(SS_LEN)).map_err(|_| Error::Crypto)?;
    let mut ss = Zeroizing::new([0u8; SS_LEN]);
    okm.fill(&mut *ss).map_err(|_| Error::Crypto)?;
    Ok(ss)
}

/// The draft's `C2PRICombiner`, SHA3-256(ss_PQ ‖ ss_T ‖ ct_T ‖ ek_T ‖ "MLKEM1024-P384"), kept
/// only to check the components against the published vectors.
#[cfg(test)]
pub(crate) fn combine_cg(p: &Parts<'_>) -> Result<Zeroizing<[u8; SS_LEN]>, Error> {
    let mut input = Zeroizing::new(Vec::new());
    for part in [p.ss_pq, p.ss_t, p.ct_t, p.ek_t, b"MLKEM1024-P384"] {
        input.extend_from_slice(part);
    }
    Ok(Zeroizing::new(libcrux_sha3::sha256(&input)))
}

/// Splits an encapsulation key and checks both parts: the ML-KEM key with the FIPS 203 §7.2
/// modulus check, the P-384 point by decoding it (on the curve, not the identity).
fn parse_public(ek: &[u8]) -> Result<(mlkem1024::MlKem1024PublicKey, &[u8]), Error> {
    if ek.len() != EK_LEN {
        return Err(Error::Length);
    }
    let (ek_pq, ek_t) = ek.split_at(PQ_EK_LEN);
    let ek_pq: [u8; PQ_EK_LEN] = ek_pq.try_into().map_err(|_| Error::Length)?;
    let ek_pq = mlkem1024::MlKem1024PublicKey::from(ek_pq);
    if !mlkem1024::validate_public_key(&ek_pq) {
        return Err(Error::InvalidKey);
    }
    p384_point(ek_t)?;
    Ok((ek_pq, ek_t))
}

/// Checks an encapsulation key without using it.
pub fn validate_public(ek: &[u8]) -> Result<(), Error> {
    parse_public(ek).map(|_| ())
}

/// `DeriveKeyPair`: the encapsulation key of a seed (the seed is the decapsulation key).
pub fn derive_public(seed: &[u8; SEED_LEN]) -> Result<Vec<u8>, Error> {
    let e = expand(seed)?;
    let mut ek = Vec::with_capacity(EK_LEN);
    ek.extend_from_slice(e.pq.public_key().as_slice());
    ek.extend_from_slice(&e.ek_t);
    Ok(ek)
}

/// A new key pair from the system random generator: (seed, encapsulation key).
pub fn generate() -> Result<(Zeroizing<[u8; SEED_LEN]>, Vec<u8>), Error> {
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    aws_lc_rs::rand::fill(&mut *seed).map_err(|_| Error::Crypto)?;
    let ek = derive_public(&seed)?;
    Ok((seed, ek))
}

/// `Encaps` with fresh randomness: (shared secret, ciphertext).
pub fn encapsulate(ek: &[u8]) -> Result<(Zeroizing<[u8; SS_LEN]>, Vec<u8>), Error> {
    // A P-384 scalar seed is refused with probability below 2^-192; a few draws suffice.
    let mut last = Error::Rejected;
    for _ in 0..4 {
        let mut randomness = Zeroizing::new([0u8; ENCAPS_RANDOMNESS_LEN]);
        aws_lc_rs::rand::fill(&mut *randomness).map_err(|_| Error::Crypto)?;
        match encapsulate_derand(ek, &randomness) {
            Err(Error::Rejected) => last = Error::Rejected,
            other => return other,
        }
    }
    Err(last)
}

/// `Encaps` with the given randomness (for the published test vectors).
pub fn encapsulate_derand(
    ek: &[u8],
    randomness: &[u8; ENCAPS_RANDOMNESS_LEN],
) -> Result<(Zeroizing<[u8; SS_LEN]>, Vec<u8>), Error> {
    encapsulate_with(ek, randomness, combine)
}

pub(crate) fn encapsulate_with(
    ek: &[u8],
    randomness: &[u8; ENCAPS_RANDOMNESS_LEN],
    combiner: Combiner,
) -> Result<(Zeroizing<[u8; SS_LEN]>, Vec<u8>), Error> {
    let (ek_pq, ek_t) = parse_public(ek)?;
    let (rand_pq, rand_t) = randomness.split_at(PQ_RANDOMNESS_LEN);
    let rand_pq: [u8; PQ_RANDOMNESS_LEN] = rand_pq.try_into().map_err(|_| Error::Length)?;
    let sk_e = random_scalar(rand_t)?;
    // encapsulate wipes its copy of the randomness.
    let (ct_pq, ss_pq) = mlkem1024::encapsulate(&ek_pq, rand_pq);
    let ss_pq = Zeroizing::new(ss_pq);
    let ct_t = p384_public(&sk_e)?;
    let ss_t = p384_shared(&sk_e, ek_t)?;
    let ss = combiner(&Parts {
        ss_pq: &*ss_pq,
        ss_t: &ss_t,
        ct_pq: ct_pq.as_slice(),
        ct_t: &ct_t,
        ek_pq: ek_pq.as_slice(),
        ek_t,
    })?;
    let mut ct = Vec::with_capacity(CT_LEN);
    ct.extend_from_slice(ct_pq.as_slice());
    ct.extend_from_slice(&ct_t);
    Ok((ss, ct))
}

/// `Decaps`: the shared secret of `ct` for the key pair of `seed`.
pub fn decapsulate(seed: &[u8; SEED_LEN], ct: &[u8]) -> Result<Zeroizing<[u8; SS_LEN]>, Error> {
    decapsulate_with(seed, ct, combine)
}

pub(crate) fn decapsulate_with(
    seed: &[u8; SEED_LEN],
    ct: &[u8],
    combiner: Combiner,
) -> Result<Zeroizing<[u8; SS_LEN]>, Error> {
    if ct.len() != CT_LEN {
        return Err(Error::Length);
    }
    let (ct_pq, ct_t) = ct.split_at(PQ_CT_LEN);
    let ct_pq: [u8; PQ_CT_LEN] = ct_pq.try_into().map_err(|_| Error::Length)?;
    let ct_pq_bytes = ct_pq;
    let ct_pq = mlkem1024::MlKem1024Ciphertext::from(ct_pq);
    let e = expand(seed)?;
    // ML-KEM decapsulation never fails: a wrong ciphertext gives an unrelated secret (implicit
    // rejection, FIPS 203 §6.3).
    let ss_pq = Zeroizing::new(mlkem1024::decapsulate(e.pq.private_key(), &ct_pq));
    let ss_t = p384_shared(&e.dk_t, ct_t)?;
    combiner(&Parts {
        ss_pq: &*ss_pq,
        ss_t: &ss_t,
        ct_pq: &ct_pq_bytes,
        ct_t,
        ek_pq: e.pq.public_key().as_slice(),
        ek_t: &e.ek_t,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    /// The vectors of concrete-hybrid-kems-04 Appendix B.3, one map per vector.
    fn vectors() -> Vec<std::collections::HashMap<String, Vec<u8>>> {
        let text = include_str!("../tests/vectors/mlkem1024-p384.txt");
        let mut out = vec![std::collections::HashMap::new()];
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            if line.trim().is_empty() {
                if !out.last().unwrap().is_empty() {
                    out.push(Default::default());
                }
                continue;
            }
            let (k, v) = line.split_once(" = ").unwrap();
            let bytes = (0..v.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&v[i..i + 2], 16).unwrap())
                .collect();
            out.last_mut().unwrap().insert(k.to_string(), bytes);
        }
        out.retain(|m| !m.is_empty());
        out
    }

    /// Recomputed: every vector of Appendix B.3 – key derivation, encapsulation with the
    /// vector's randomness and decapsulation from the seed alone.
    #[test]
    fn the_published_vectors_are_met() {
        let all = vectors();
        assert_eq!(all.len(), 10);
        for v in all {
            let seed: [u8; SEED_LEN] = v["seed"].clone().try_into().unwrap();
            assert_eq!(v["decapsulation_key"], seed.to_vec());
            let ek = derive_public(&seed).unwrap();
            assert_eq!(ek, v["encapsulation_key"]);
            let randomness: [u8; ENCAPS_RANDOMNESS_LEN] =
                v["randomness"].clone().try_into().unwrap();
            let (ss, ct) = encapsulate_with(&ek, &randomness, combine_cg).unwrap();
            assert_eq!(ct, v["ciphertext"]);
            assert_eq!(ss.to_vec(), v["shared_secret"]);
            let ss = decapsulate_with(&seed, &v["ciphertext"], combine_cg).unwrap();
            assert_eq!(ss.to_vec(), v["shared_secret"]);
            // The suite's combiner: same ciphertext, both sides agree, another secret.
            let (ours, ct) = encapsulate_derand(&ek, &randomness).unwrap();
            assert_eq!(ct, v["ciphertext"]);
            assert_eq!(*decapsulate(&seed, &ct).unwrap(), *ours);
            assert_ne!(ours.to_vec(), v["shared_secret"]);
        }
    }

    /// The combiner against HKDF written out with HMAC-SHA384 (RFC 5869 §2.2, §2.3: empty salt
    /// = 48 zero bytes, one output block), and bound to every input.
    #[test]
    fn the_combiner_is_hkdf_over_all_inputs() {
        use aws_lc_rs::hmac;
        let parts = [
            [1u8; 32].to_vec(),
            [2; 48].to_vec(),
            [3; PQ_CT_LEN].to_vec(),
        ];
        let (ct_t, ek_pq, ek_t) = ([4u8; T_ELEM_LEN], [5u8; PQ_EK_LEN], [6u8; T_ELEM_LEN]);
        let p = Parts {
            ss_pq: &parts[0],
            ss_t: &parts[1],
            ct_pq: &parts[2],
            ct_t: &ct_t,
            ek_pq: &ek_pq,
            ek_t: &ek_t,
        };
        let ikm = [p.ss_pq, p.ss_t].concat();
        let prk = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA384, &[0; 48]), &ikm);
        let info = [p.ct_pq, p.ct_t, p.ek_pq, p.ek_t, LABEL, &[1]].concat();
        let t1 = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA384, prk.as_ref()), &info);
        let ss = combine(&p).unwrap();
        assert_eq!(&ss[..], &t1.as_ref()[..SS_LEN]);
        // Every input changes the secret.
        let mut changed = 0;
        for i in 0..6 {
            let mut bufs: Vec<Vec<u8>> = vec![
                p.ss_pq.to_vec(),
                p.ss_t.to_vec(),
                p.ct_pq.to_vec(),
                p.ct_t.to_vec(),
                p.ek_pq.to_vec(),
                p.ek_t.to_vec(),
            ];
            bufs[i][0] ^= 1;
            let q = Parts {
                ss_pq: &bufs[0],
                ss_t: &bufs[1],
                ct_pq: &bufs[2],
                ct_t: &bufs[3],
                ek_pq: &bufs[4],
                ek_t: &bufs[5],
            };
            if *combine(&q).unwrap() != *ss {
                changed += 1;
            }
        }
        assert_eq!(changed, 6);
    }

    #[test]
    fn a_fresh_key_pair_agrees_with_itself() {
        let (seed, ek) = generate().unwrap();
        let (ss, ct) = encapsulate(&ek).unwrap();
        assert_eq!(*decapsulate(&seed, &ct).unwrap(), *ss);
        // Another key pair gets another secret (ML-KEM implicit rejection, other P-384 key).
        let (other, _) = generate().unwrap();
        assert_ne!(*decapsulate(&other, &ct).unwrap(), *ss);
    }

    /// Hostile input: wrong lengths, a point off the curve, an ML-KEM key failing the
    /// FIPS 203 modulus check and out-of-range scalars are refused, never accepted.
    #[test]
    fn hostile_input_is_refused() {
        let (seed, ek) = generate().unwrap();
        assert_eq!(encapsulate(&ek[1..]).unwrap_err(), Error::Length);
        assert_eq!(
            decapsulate(&seed, &[0; CT_LEN - 1]).unwrap_err(),
            Error::Length
        );
        let mut off_curve = ek.clone();
        *off_curve.last_mut().unwrap() ^= 1;
        assert_eq!(encapsulate(&off_curve).unwrap_err(), Error::InvalidKey);
        let mut bad_pq = ek.clone();
        bad_pq[..2].copy_from_slice(&[0xff, 0xff]);
        assert_eq!(encapsulate(&bad_pq).unwrap_err(), Error::InvalidKey);
        let (_, ct) = encapsulate(&ek).unwrap();
        let mut bad_ct = ct.clone();
        *bad_ct.last_mut().unwrap() ^= 1;
        assert_eq!(decapsulate(&seed, &bad_ct).unwrap_err(), Error::InvalidKey);
        // The hybrid form (0x06/0x07) names the same point, but only 0x04 is the encoding.
        let mut hybrid_form = ek.clone();
        let y_odd = ek[EK_LEN - 1] & 1;
        hybrid_form[PQ_EK_LEN] = 0x06 | y_odd;
        assert_eq!(encapsulate(&hybrid_form).unwrap_err(), Error::InvalidKey);
        assert_eq!(
            validate_public(&hybrid_form).unwrap_err(),
            Error::InvalidKey
        );
        assert!(validate_public(&ek).is_ok());
        assert_eq!(random_scalar(&[0; 48]).unwrap_err(), Error::Rejected);
        assert_eq!(random_scalar(&P384_ORDER).unwrap_err(), Error::Rejected);
        assert!(random_scalar(&[0xff; 48]).is_err());
        let mut below = P384_ORDER;
        below[47] -= 1;
        assert!(random_scalar(&below).is_ok());
    }
}
