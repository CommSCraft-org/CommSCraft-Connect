//! HPKE (RFC 9180) with the suite's hybrid KEM, HKDF-SHA384 and AES-256-GCM.
//!
//! Documented: draft-ietf-hpke-pq-05 §4 maps a hybrid KEM onto the HPKE KEM interface
//! (`DeriveKeyPair(ikm) = KEM.DeriveKeyPair(SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "",
//! 32))`, keys serialised as they are); `LabeledDerive` is draft-ietf-hpke-hpke-06 §4.4. The key
//! schedule, the encryption context and the exporter come from `mls-rs-crypto-hpke`, which skips
//! the RFC 9180 `dkp_prk` step for such KEMs.
//!
//! The KEM differs from MLKEM1024-P384 (0x0051) in its combiner (see [`crate::hybrid_kem`]), so
//! it carries its own KEM id [`KEM_ID`]. The HPKE KEM registry has no private-use range; the
//! value is not registered and serves only as domain separator inside this suite (inference).
//! Recomputed: with the draft's combiner in the tests, the whole of draft-ietf-hpke-pq-05
//! Appendix A.6 (key derivation, encapsulation, ten encryptions, five exports).

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::{hkdf, hmac};
use mls_rs_core::crypto::{HpkePublicKey, HpkeSecretKey};
use mls_rs_core::error::IntoAnyError;
use mls_rs_crypto_hpke::hpke::Hpke;
use mls_rs_crypto_traits::{AeadType, KdfType, KemResult, KemType};
use zeroize::Zeroizing;

use crate::{hybrid_kem, Error};

/// HPKE KEM id of the suite's hybrid KEM (unregistered, see the module documentation).
pub const KEM_ID: u16 = 0xF051;
/// HPKE KDF id of HKDF-SHA384 (RFC 9180 §7.2).
pub const KDF_ID: u16 = 0x0002;
/// HPKE AEAD id of AES-256-GCM (RFC 9180 §7.3).
pub const AEAD_ID: u16 = 0x0002;

/// The HPKE instance of the suite.
pub type SuiteHpke = Hpke<HybridKem, HkdfSha384, Aes256Gcm>;

/// A new HPKE instance of the suite.
pub fn hpke() -> SuiteHpke {
    Hpke::new(HybridKem, HkdfSha384, Some(Aes256Gcm))
}

impl IntoAnyError for Error {
    fn into_dyn_error(self) -> Result<Box<dyn std::error::Error + Send + Sync>, Self> {
        Ok(Box::new(self))
    }
}

/// `SHAKE256.LabeledDerive(ikm, label, "", L)` with the suite id `KEM ‖ kem_id`.
fn labeled_derive<const L: usize>(
    kem_id: u16,
    ikm: &[u8],
    label: &[u8],
) -> Result<Zeroizing<[u8; L]>, Error> {
    let label_len = u16::try_from(label.len()).map_err(|_| Error::Length)?;
    let out_len = u16::try_from(L).map_err(|_| Error::Length)?;
    let mut input = Zeroizing::new(Vec::with_capacity(ikm.len() + 32));
    input.extend_from_slice(ikm);
    input.extend_from_slice(b"HPKE-v1");
    input.extend_from_slice(b"KEM");
    input.extend_from_slice(&kem_id.to_be_bytes());
    input.extend_from_slice(&label_len.to_be_bytes());
    input.extend_from_slice(label);
    input.extend_from_slice(&out_len.to_be_bytes());
    Ok(Zeroizing::new(libcrux_sha3::shake256::<L>(&input)))
}

fn derive_key_pair(kem_id: u16, ikm: &[u8]) -> Result<(HpkeSecretKey, HpkePublicKey), Error> {
    let seed = labeled_derive::<{ hybrid_kem::SEED_LEN }>(kem_id, ikm, b"DeriveKeyPair")?;
    let ek = hybrid_kem::derive_public(&seed)?;
    Ok((seed.to_vec().into(), ek.into()))
}

/// The suite's hybrid KEM as HPKE KEM; the secret key is the 32-byte seed.
#[derive(Debug, Clone, Copy, Default)]
pub struct HybridKem;

impl HybridKem {
    fn seed(sk: &HpkeSecretKey) -> Result<[u8; hybrid_kem::SEED_LEN], Error> {
        sk.as_ref().try_into().map_err(|_| Error::Length)
    }
}

impl KemType for HybridKem {
    type Error = Error;

    fn kem_id(&self) -> u16 {
        KEM_ID
    }

    fn generate_deterministic(
        &self,
        ikm: &[u8],
    ) -> Result<(HpkeSecretKey, HpkePublicKey), Self::Error> {
        derive_key_pair(KEM_ID, ikm)
    }

    fn generate(&self) -> Result<(HpkeSecretKey, HpkePublicKey), Self::Error> {
        let (seed, ek) = hybrid_kem::generate()?;
        Ok((seed.to_vec().into(), ek.into()))
    }

    fn public_key_validate(&self, key: &HpkePublicKey) -> Result<(), Self::Error> {
        hybrid_kem::validate_public(key.as_ref())
    }

    fn encap(&self, remote_key: &HpkePublicKey) -> Result<KemResult, Self::Error> {
        let (ss, enc) = hybrid_kem::encapsulate(remote_key.as_ref())?;
        Ok(KemResult::new(ss.to_vec(), enc))
    }

    fn decap(
        &self,
        enc: &[u8],
        secret_key: &HpkeSecretKey,
        _local_public: &HpkePublicKey,
    ) -> Result<Vec<u8>, Self::Error> {
        let seed = Zeroizing::new(Self::seed(secret_key)?);
        Ok(hybrid_kem::decapsulate(&seed, enc)?.to_vec())
    }

    fn seed_length_for_derive(&self) -> usize {
        hybrid_kem::SEED_LEN
    }

    fn derive_key_pair_uses_dkp_prk(&self) -> bool {
        false
    }
}

/// HKDF-SHA384 (RFC 5869) from aws-lc-rs.
#[derive(Debug, Clone, Copy, Default)]
pub struct HkdfSha384;

/// Output length for `hkdf::Prk::expand`.
struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// SHA-384 output length (Nh).
const NH: usize = 48;

impl KdfType for HkdfSha384 {
    type Error = Error;

    fn kdf_id(&self) -> u16 {
        KDF_ID
    }

    fn expand(&self, prk: &[u8], info: &[u8], len: usize) -> Result<Vec<u8>, Self::Error> {
        if len > 255 * NH {
            return Err(Error::Length);
        }
        let prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA384, prk);
        let info = [info];
        let okm = prk.expand(&info, Len(len)).map_err(|_| Error::Crypto)?;
        let mut out = vec![0u8; len];
        okm.fill(&mut out).map_err(|_| Error::Crypto)?;
        Ok(out)
    }

    fn extract(&self, salt: &[u8], ikm: &[u8]) -> Result<Vec<u8>, Self::Error> {
        // RFC 5869 §2.2: an empty salt is HashLen zero bytes, which HMAC pads to the same key.
        let key = hmac::Key::new(hmac::HMAC_SHA384, salt);
        Ok(hmac::sign(&key, ikm).as_ref().to_vec())
    }

    fn extract_size(&self) -> usize {
        NH
    }
}

/// AES-256-GCM from aws-lc-rs.
#[derive(Debug, Clone, Copy, Default)]
pub struct Aes256Gcm;

const NK: usize = 32;
const NN: usize = 12;

fn aead_key(key: &[u8]) -> Result<LessSafeKey, Error> {
    if key.len() != NK {
        return Err(Error::Length);
    }
    Ok(LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, key).map_err(|_| Error::Crypto)?,
    ))
}

fn aead_nonce(nonce: &[u8]) -> Result<Nonce, Error> {
    Nonce::try_assume_unique_for_key(nonce).map_err(|_| Error::Length)
}

impl AeadType for Aes256Gcm {
    type Error = Error;

    fn aead_id(&self) -> u16 {
        AEAD_ID
    }

    fn seal(
        &self,
        key: &[u8],
        data: &[u8],
        aad: Option<&[u8]>,
        nonce: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        let key = aead_key(key)?;
        let mut buf = data.to_vec();
        key.seal_in_place_append_tag(
            aead_nonce(nonce)?,
            Aad::from(aad.unwrap_or_default()),
            &mut buf,
        )
        .map_err(|_| Error::Crypto)?;
        Ok(buf)
    }

    fn open(
        &self,
        key: &[u8],
        ciphertext: &[u8],
        aad: Option<&[u8]>,
        nonce: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        let key = aead_key(key)?;
        let mut buf = ciphertext.to_vec();
        let len = key
            .open_in_place(
                aead_nonce(nonce)?,
                Aad::from(aad.unwrap_or_default()),
                &mut buf,
            )
            .map_err(|_| Error::Decrypt)?
            .len();
        buf.truncate(len);
        Ok(buf)
    }

    fn key_size(&self) -> usize {
        NK
    }

    fn nonce_size(&self) -> usize {
        NN
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use mls_rs_core::crypto::{HpkeContextR, HpkeContextS};

    fn unhex(v: &str) -> Vec<u8> {
        (0..v.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&v[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The vector of Appendix A.6: setup values, then encryptions and exports in order.
    struct Vector {
        setup: std::collections::HashMap<String, String>,
        encryptions: Vec<std::collections::HashMap<String, String>>,
        exports: Vec<std::collections::HashMap<String, String>>,
    }

    fn vector() -> Vector {
        let text = include_str!("../tests/vectors/hpke-mlkem1024-p384.txt");
        let mut v = Vector {
            setup: Default::default(),
            encryptions: vec![],
            exports: vec![],
        };
        let mut section = 0;
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            let Some((k, val)) = line.split_once(" = ") else {
                continue;
            };
            match k {
                "sequence_number" => {
                    section = 1;
                    v.encryptions.push(Default::default());
                }
                "exporter_context" => {
                    section = 2;
                    v.exports.push(Default::default());
                }
                _ => {}
            }
            let map = match section {
                0 => &mut v.setup,
                1 => v.encryptions.last_mut().unwrap(),
                _ => v.exports.last_mut().unwrap(),
            };
            map.insert(k.to_string(), val.to_string());
        }
        v
    }

    /// MLKEM1024-P384 of the draft (KEM id 0x0051, its combiner) with the vector's
    /// encapsulation randomness (`ikmE`), to check the HPKE layer against Appendix A.6.
    struct FixedEncap(Vec<u8>);

    const DRAFT_KEM_ID: u16 = 0x0051;

    impl KemType for FixedEncap {
        type Error = Error;
        fn kem_id(&self) -> u16 {
            DRAFT_KEM_ID
        }
        fn generate_deterministic(
            &self,
            ikm: &[u8],
        ) -> Result<(HpkeSecretKey, HpkePublicKey), Error> {
            derive_key_pair(DRAFT_KEM_ID, ikm)
        }
        fn generate(&self) -> Result<(HpkeSecretKey, HpkePublicKey), Error> {
            HybridKem.generate()
        }
        fn public_key_validate(&self, key: &HpkePublicKey) -> Result<(), Error> {
            HybridKem.public_key_validate(key)
        }
        fn encap(&self, remote_key: &HpkePublicKey) -> Result<KemResult, Error> {
            let randomness = self.0.clone().try_into().unwrap();
            let (ss, enc) = hybrid_kem::encapsulate_with(
                remote_key.as_ref(),
                &randomness,
                hybrid_kem::combine_cg,
            )?;
            Ok(KemResult::new(ss.to_vec(), enc))
        }
        fn decap(
            &self,
            enc: &[u8],
            sk: &HpkeSecretKey,
            _pk: &HpkePublicKey,
        ) -> Result<Vec<u8>, Error> {
            let seed = HybridKem::seed(sk)?;
            Ok(hybrid_kem::decapsulate_with(&seed, enc, hybrid_kem::combine_cg)?.to_vec())
        }
        fn seed_length_for_derive(&self) -> usize {
            HybridKem.seed_length_for_derive()
        }
        fn derive_key_pair_uses_dkp_prk(&self) -> bool {
            HybridKem.derive_key_pair_uses_dkp_prk()
        }
    }

    /// Recomputed: draft-ietf-hpke-pq-05 Appendix A.6 – key derivation from `ikmR`, the
    /// encapsulation, all ten encryptions in both directions and all five exports.
    #[test]
    fn the_published_hpke_vector_is_met() {
        let v = vector();
        let s = |k: &str| unhex(&v.setup[k]);
        assert_eq!(v.setup["mode"], "0");
        assert_eq!(v.setup["kem_id"], DRAFT_KEM_ID.to_string());
        assert_eq!(v.setup["kdf_id"], KDF_ID.to_string());
        assert_eq!(v.setup["aead_id"], AEAD_ID.to_string());
        assert_eq!(v.encryptions.len(), 10);
        assert_eq!(v.exports.len(), 5);

        let hpke = Hpke::new(FixedEncap(s("ikmE")), HkdfSha384, Some(Aes256Gcm));
        let (sk, pk) = hpke.derive(&s("ikmR")).unwrap();
        assert_eq!(sk.as_ref(), s("skRm"));
        assert_eq!(pk.as_ref(), s("pkRm"));
        // The suite's own KEM id separates its key derivation from the draft's.
        let (own_sk, _) = super::hpke().derive(&s("ikmR")).unwrap();
        assert_ne!(own_sk.as_ref(), s("skRm"));

        let info = s("info");
        let (enc, mut sender) = hpke.setup_sender(&pk, &info, None).unwrap();
        assert_eq!(enc, s("enc"));
        let shared = FixedEncap(vec![]).decap(&enc, &sk, &pk).unwrap();
        assert_eq!(shared, s("shared_secret"));
        let mut receiver = hpke.setup_receiver(&enc, &sk, &pk, &info, None).unwrap();

        for e in &v.encryptions {
            let (pt, aad, ct) = (unhex(&e["pt"]), unhex(&e["aad"]), unhex(&e["ct"]));
            assert_eq!(sender.seal(Some(&aad), &pt).unwrap(), ct);
            assert_eq!(*receiver.open(Some(&aad), &ct).unwrap(), pt);
        }
        for x in &v.exports {
            let len: usize = x["L"].parse().unwrap();
            let ctx = unhex(&x["exporter_context"]);
            let want = unhex(&x["exported_value"]);
            assert_eq!(*sender.export(&ctx, len).unwrap(), want);
            assert_eq!(*receiver.export(&ctx, len).unwrap(), want);
        }
    }

    /// Hostile input: a changed ciphertext, wrong AAD, a wrong-length secret key and a broken
    /// public key are refused.
    #[test]
    fn hpke_refuses_tampering() {
        let hpke = hpke();
        let (sk, pk) = hpke.generate().unwrap();
        let ct = hpke
            .seal(&pk, b"info", None, Some(b"aad"), b"secret")
            .unwrap();
        assert_eq!(
            hpke.open(&ct, &sk, &pk, b"info", None, Some(b"aad"))
                .unwrap(),
            zeroize::Zeroizing::new(b"secret".to_vec())
        );
        let mut bad = ct.clone();
        bad.ciphertext[0] ^= 1;
        assert!(hpke
            .open(&bad, &sk, &pk, b"info", None, Some(b"aad"))
            .is_err());
        assert!(hpke
            .open(&ct, &sk, &pk, b"info", None, Some(b"other"))
            .is_err());
        assert!(hpke
            .open(&ct, &sk, &pk, b"other", None, Some(b"aad"))
            .is_err());
        let short: HpkeSecretKey = sk.as_ref()[1..].to_vec().into();
        assert!(hpke
            .open(&ct, &short, &pk, b"info", None, Some(b"aad"))
            .is_err());
        let mut broken = pk.as_ref().to_vec();
        *broken.last_mut().unwrap() ^= 1;
        assert!(hpke.public_key_validate(&broken.into()).is_err());
    }
}
