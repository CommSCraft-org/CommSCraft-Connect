//! Composite signature ML-DSA-87 with ECDSA P-384 (`id-MLDSA87-ECDSA-P384-SHA512`).
//!
//! Documented: draft-ietf-lamps-pq-composite-sigs-19 §2.2 (message representative
//! `M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M)`), §3.2–§3.3 (both components sign `M'`,
//! ML-DSA with the label as its context; valid only if both verify), §4 (encodings: ML-DSA after
//! FIPS 204 §7.2 with the 32-byte seed as private key, ECDSA public key uncompressed, signature
//! as `Ecdsa-Sig-Value`, private key as RFC 5915 `ECPrivateKey` without `publicKey`) and §6
//! (label, SHA-512 pre-hash, `ecdsa-with-SHA384` on secp384r1).
//! Checked against the test case `id-MLDSA87-ECDSA-P384-SHA512` of Appendix E (recomputed).

use aws_lc_rs::digest;
use aws_lc_rs::encoding::AsBigEndian;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    EcdsaKeyPair, KeyPair, ParsedPublicKey, PqdsaKeyPair, PqdsaVerifier, ECDSA_P384_SHA384_ASN1,
    ECDSA_P384_SHA384_ASN1_SIGNING, ML_DSA_87, ML_DSA_87_SIGNING,
};
use zeroize::Zeroizing;

use crate::Error;

const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const LABEL: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";

const MLDSA_SEED_LEN: usize = 32;
const MLDSA_PK_LEN: usize = 2592;
const MLDSA_SIG_LEN: usize = 4627;
const P384_SCALAR_LEN: usize = 48;
const P384_POINT_LEN: usize = 97;
/// Longest DER `Ecdsa-Sig-Value` for P-384: SEQUENCE of two INTEGERs of up to 49 bytes.
const ECDSA_SIG_MAX_LEN: usize = 2 + 2 * (2 + P384_SCALAR_LEN + 1);

/// RFC 5915 `ECPrivateKey` without `publicKey`: version 1, the scalar, secp384r1.
const EC_SK_HEAD: [u8; 7] = [0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];
const EC_SK_TAIL: [u8; 9] = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
const EC_SK_LEN: usize = EC_SK_HEAD.len() + P384_SCALAR_LEN + EC_SK_TAIL.len();

/// Length of a composite private key: ML-DSA seed, then the `ECPrivateKey`.
pub const SECRET_KEY_LEN: usize = MLDSA_SEED_LEN + EC_SK_LEN;
/// Length of a composite public key.
pub const PUBLIC_KEY_LEN: usize = MLDSA_PK_LEN + P384_POINT_LEN;
/// Longest composite signature.
pub const SIGNATURE_MAX_LEN: usize = MLDSA_SIG_LEN + ECDSA_SIG_MAX_LEN;
/// Longest application context (FIPS 204 Algorithm 2).
pub const CONTEXT_MAX_LEN: usize = 255;

/// `M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M)`.
fn representative(message: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
    let ctx_len = u8::try_from(ctx.len()).map_err(|_| Error::Length)?;
    let hash = digest::digest(&digest::SHA512, message);
    let mut out = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + ctx.len() + 64);
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(LABEL);
    out.push(ctx_len);
    out.extend_from_slice(ctx);
    out.extend_from_slice(hash.as_ref());
    Ok(out)
}

/// The two component signing keys of a composite private key.
fn signing_keys(sk: &[u8]) -> Result<(PqdsaKeyPair, EcdsaKeyPair), Error> {
    if sk.len() != SECRET_KEY_LEN {
        return Err(Error::Length);
    }
    let (seed, ec) = sk.split_at(MLDSA_SEED_LEN);
    // Only the exact encoding of §4 is accepted (DER is unique; no publicKey, no other curve).
    if !ec.starts_with(&EC_SK_HEAD) || !ec.ends_with(&EC_SK_TAIL) {
        return Err(Error::InvalidKey);
    }
    let mldsa = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed).map_err(|_| Error::InvalidKey)?;
    let ecdsa = EcdsaKeyPair::from_private_key_der(&ECDSA_P384_SHA384_ASN1_SIGNING, ec)
        .map_err(|_| Error::InvalidKey)?;
    Ok((mldsa, ecdsa))
}

fn public_of(mldsa: &PqdsaKeyPair, ecdsa: &EcdsaKeyPair) -> Vec<u8> {
    let mut pk = Vec::with_capacity(PUBLIC_KEY_LEN);
    pk.extend_from_slice(mldsa.public_key().as_ref());
    pk.extend_from_slice(ecdsa.public_key().as_ref());
    pk
}

/// A new composite key pair: (private key, public key).
pub fn generate() -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), Error> {
    let mut seed = Zeroizing::new([0u8; MLDSA_SEED_LEN]);
    aws_lc_rs::rand::fill(&mut *seed).map_err(|_| Error::Crypto)?;
    let ecdsa =
        EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING).map_err(|_| Error::Crypto)?;
    let scalar = ecdsa
        .private_key()
        .as_be_bytes()
        .map_err(|_| Error::Crypto)?;
    let scalar = Zeroizing::new(scalar.as_ref().to_vec());
    if scalar.len() != P384_SCALAR_LEN {
        return Err(Error::Crypto);
    }
    let mut sk = Zeroizing::new(Vec::with_capacity(SECRET_KEY_LEN));
    sk.extend_from_slice(&*seed);
    sk.extend_from_slice(&EC_SK_HEAD);
    sk.extend_from_slice(&scalar);
    sk.extend_from_slice(&EC_SK_TAIL);
    let pk = derive_public(&sk)?;
    Ok((sk, pk))
}

/// The length of a root secret for [`from_seed`].
pub const ROOT_SEED_LEN: usize = 32;

/// A composite private key derived from a 256-bit root secret, for a service key kept as one
/// key file (the CommSCraft Core's credential key). HKDF-SHA384 (RFC 5869; BSI TR-02102-1
/// Table B.1) with the salt `"CommSCraft composite key v1"`: the ML-DSA-87 seed from the info
/// `"ML-DSA-87"` (32 bytes), the P-384 scalar from `"ECDSA P-384" ‖ counter` (48 bytes), the
/// next counter while the scalar is 0 or not below the group order (probability below 2^-190).
pub fn from_seed(root: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    use aws_lc_rs::hkdf;
    struct Len(usize);
    impl hkdf::KeyType for Len {
        fn len(&self) -> usize {
            self.0
        }
    }
    if root.len() != ROOT_SEED_LEN {
        return Err(Error::Length);
    }
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA384, b"CommSCraft composite key v1").extract(root);
    let mut seed = Zeroizing::new([0u8; MLDSA_SEED_LEN]);
    prk.expand(&[b"ML-DSA-87"], Len(MLDSA_SEED_LEN))
        .and_then(|o| o.fill(&mut *seed))
        .map_err(|_| Error::Crypto)?;
    for counter in 0u8..=255 {
        let mut scalar = Zeroizing::new([0u8; P384_SCALAR_LEN]);
        prk.expand(&[b"ECDSA P-384", &[counter]], Len(P384_SCALAR_LEN))
            .and_then(|o| o.fill(&mut *scalar))
            .map_err(|_| Error::Crypto)?;
        let mut sk = Zeroizing::new(Vec::with_capacity(SECRET_KEY_LEN));
        sk.extend_from_slice(&*seed);
        sk.extend_from_slice(&EC_SK_HEAD);
        sk.extend_from_slice(&*scalar);
        sk.extend_from_slice(&EC_SK_TAIL);
        // aws-lc refuses a scalar of 0 or not below the order.
        if signing_keys(&sk).is_ok() {
            return Ok(sk);
        }
    }
    Err(Error::Rejected)
}

/// The public key of a composite private key.
pub fn derive_public(sk: &[u8]) -> Result<Vec<u8>, Error> {
    let (mldsa, ecdsa) = signing_keys(sk)?;
    Ok(public_of(&mldsa, &ecdsa))
}

/// `Composite-ML-DSA.Sign(sk, M, ctx)`.
pub fn sign(sk: &[u8], message: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
    let m = representative(message, ctx)?;
    let (mldsa, ecdsa) = signing_keys(sk)?;
    let mut sig = vec![0u8; MLDSA_SIG_LEN];
    let n = mldsa
        .sign_with_context(&m, LABEL, &mut sig)
        .map_err(|_| Error::Crypto)?;
    if n != MLDSA_SIG_LEN {
        return Err(Error::Crypto);
    }
    let trad = ecdsa
        .sign(&SystemRandom::new(), &m)
        .map_err(|_| Error::Crypto)?;
    sig.extend_from_slice(trad.as_ref());
    Ok(sig)
}

/// Checks a composite public key: the ML-DSA-87 key decodes and the P-384 part is an
/// uncompressed point on the curve.
pub fn validate_public(pk: &[u8]) -> Result<(), Error> {
    parse_public(pk).map(|_| ())
}

fn parse_public(pk: &[u8]) -> Result<(PqdsaVerifier, ParsedPublicKey), Error> {
    if pk.len() != PUBLIC_KEY_LEN {
        return Err(Error::Length);
    }
    let (mldsa_pk, ec_pk) = pk.split_at(MLDSA_PK_LEN);
    // §4: uncompressed X9.62 only; aws-lc would also take other forms of the same length.
    if ec_pk.first() != Some(&0x04) {
        return Err(Error::InvalidKey);
    }
    let mldsa = ParsedPublicKey::new(&ML_DSA_87, mldsa_pk).map_err(|_| Error::InvalidKey)?;
    let mldsa = PqdsaVerifier::new(&mldsa).map_err(|_| Error::InvalidKey)?;
    let ecdsa =
        ParsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, ec_pk).map_err(|_| Error::InvalidKey)?;
    Ok((mldsa, ecdsa))
}

/// `Composite-ML-DSA.Verify(pk, M, s, ctx)`: `Ok` only if both component signatures verify.
pub fn verify(pk: &[u8], message: &[u8], signature: &[u8], ctx: &[u8]) -> Result<(), Error> {
    let m = representative(message, ctx)?;
    if signature.len() <= MLDSA_SIG_LEN || signature.len() > SIGNATURE_MAX_LEN {
        return Err(Error::Signature);
    }
    let (mldsa_sig, ecdsa_sig) = signature.split_at(MLDSA_SIG_LEN);
    let (mldsa, ecdsa) = parse_public(pk)?;
    mldsa
        .verify_with_context(&m, LABEL, mldsa_sig)
        .map_err(|_| Error::Signature)?;
    ecdsa
        .verify_sig(&m, ecdsa_sig)
        .map_err(|_| Error::Signature)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn vector() -> std::collections::HashMap<String, Vec<u8>> {
        include_str!("../tests/vectors/mldsa87-ecdsa-p384.txt")
            .lines()
            .filter(|l| !l.starts_with('#'))
            .filter_map(|l| l.split_once(" = "))
            .map(|(k, v)| {
                let bytes = (0..v.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&v[i..i + 2], 16).unwrap())
                    .collect();
                (k.to_string(), bytes)
            })
            .collect()
    }

    /// Recomputed: Appendix E, `id-MLDSA87-ECDSA-P384-SHA512` – both published signatures
    /// verify, the public key follows from the private key, and a new signature with the
    /// published private key verifies.
    #[test]
    fn the_published_composite_vector_is_met() {
        let v = vector();
        let (pk, sk, m, ctx) = (&v["pk"], &v["sk"], &v["m"], &v["ctx"]);
        assert_eq!(derive_public(sk).unwrap(), *pk);
        verify(pk, m, &v["s"], b"").unwrap();
        verify(pk, m, &v["s_with_context"], ctx).unwrap();
        // The context is bound: the signatures do not verify under the other context.
        assert!(verify(pk, m, &v["s"], ctx).is_err());
        assert!(verify(pk, m, &v["s_with_context"], b"").is_err());
        let fresh = sign(sk, m, ctx).unwrap();
        verify(pk, m, &fresh, ctx).unwrap();
    }

    /// BSI TR-02102-1 Table 5.7 recommends ML-DSA in the "hedged" variant (fresh randomness in
    /// every signature, FIPS 204 Algorithm 2): two signatures of one message differ in the
    /// ML-DSA part, and both verify.
    #[test]
    fn a_key_derives_from_a_root_seed() {
        let a = from_seed(&[7u8; ROOT_SEED_LEN]).unwrap();
        assert_eq!(a.len(), SECRET_KEY_LEN);
        assert_eq!(*a, *from_seed(&[7u8; ROOT_SEED_LEN]).unwrap());
        assert_ne!(*a, *from_seed(&[8u8; ROOT_SEED_LEN]).unwrap());
        let pk = derive_public(&a).unwrap();
        let sig = sign(&a, b"m", b"ctx").unwrap();
        verify(&pk, b"m", &sig, b"ctx").unwrap();
        assert_eq!(from_seed(&[7u8; 31]).unwrap_err(), Error::Length);
    }

    #[test]
    fn ml_dsa_signs_hedged() {
        let (sk, pk) = generate().unwrap();
        let a = sign(&sk, b"same", b"").unwrap();
        let b = sign(&sk, b"same", b"").unwrap();
        assert_ne!(a[..MLDSA_SIG_LEN], b[..MLDSA_SIG_LEN]);
        verify(&pk, b"same", &a, b"").unwrap();
        verify(&pk, b"same", &b, b"").unwrap();
    }

    #[test]
    fn a_fresh_key_pair_signs_and_verifies() {
        let (sk, pk) = generate().unwrap();
        assert_eq!(sk.len(), SECRET_KEY_LEN);
        assert_eq!(pk.len(), PUBLIC_KEY_LEN);
        let sig = sign(&sk, b"message", b"").unwrap();
        verify(&pk, b"message", &sig, b"").unwrap();
        assert!(verify(&pk, b"other", &sig, b"").is_err());
        let (_, other_pk) = generate().unwrap();
        assert!(verify(&other_pk, b"message", &sig, b"").is_err());
    }

    /// Hostile input: each component alone, a changed byte in either component, a swapped
    /// ECDSA part, broken keys and oversized contexts are refused.
    #[test]
    fn hostile_input_is_refused() {
        let (sk, pk) = generate().unwrap();
        let sig = sign(&sk, b"m", b"").unwrap();
        // Separability: neither component alone is a valid composite signature.
        assert!(verify(&pk, b"m", &sig[..MLDSA_SIG_LEN], b"").is_err());
        assert!(verify(&pk, b"m", &sig[MLDSA_SIG_LEN..], b"").is_err());
        let mut bad = sig.clone();
        bad[0] ^= 1;
        assert_eq!(verify(&pk, b"m", &bad, b"").unwrap_err(), Error::Signature);
        let mut bad = sig.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(verify(&pk, b"m", &bad, b"").unwrap_err(), Error::Signature);
        // The ECDSA part of another signature over the same message does not fit.
        let other = sign(&generate().unwrap().0, b"m", b"").unwrap();
        let mut mixed = sig[..MLDSA_SIG_LEN].to_vec();
        mixed.extend_from_slice(&other[MLDSA_SIG_LEN..]);
        assert!(verify(&pk, b"m", &mixed, b"").is_err());
        let mut long = sig.clone();
        long.resize(SIGNATURE_MAX_LEN + 1, 0);
        assert!(verify(&pk, b"m", &long, b"").is_err());
        // Keys: wrong length, hybrid point form, a point off the curve.
        assert_eq!(validate_public(&pk[1..]).unwrap_err(), Error::Length);
        let mut hybrid_form = pk.clone();
        hybrid_form[MLDSA_PK_LEN] = 0x06 | (pk[PUBLIC_KEY_LEN - 1] & 1);
        assert_eq!(
            validate_public(&hybrid_form).unwrap_err(),
            Error::InvalidKey
        );
        let mut off_curve = pk.clone();
        *off_curve.last_mut().unwrap() ^= 1;
        assert!(validate_public(&off_curve).is_err());
        assert!(validate_public(&pk).is_ok());
        // Private keys: wrong length, another encoding, a zero scalar.
        assert_eq!(derive_public(&sk[1..]).unwrap_err(), Error::Length);
        let mut other_curve = sk.to_vec();
        *other_curve.last_mut().unwrap() ^= 1;
        assert_eq!(derive_public(&other_curve).unwrap_err(), Error::InvalidKey);
        let mut zero = sk.to_vec();
        zero[MLDSA_SEED_LEN + EC_SK_HEAD.len()..MLDSA_SEED_LEN + EC_SK_HEAD.len() + 48].fill(0);
        assert!(derive_public(&zero).is_err());
        // Context longer than 255 bytes.
        let ctx = [0u8; CONTEXT_MAX_LEN + 1];
        assert_eq!(sign(&sk, b"m", &ctx).unwrap_err(), Error::Length);
        assert_eq!(verify(&pk, b"m", &sig, &ctx).unwrap_err(), Error::Length);
    }
}
