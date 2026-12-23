//! The hybrid post-quantum MLS suite with hostile input: hybrid KEM ciphertexts and keys,
//! composite signatures and keys, HPKE ciphertexts and member credentials.
#![no_main]
use commscraft_mls_suite::{credential, hpke, hybrid_kem, hybrid_sig};
use mls_rs_core::crypto::{HpkeCiphertext, HpkePublicKey, HpkeSecretKey};
use mls_rs_crypto_traits::KemType;

/// A fixed composite private key: ML-DSA seed, then the RFC 5915 encoding of the scalar 1…1.
fn signing_key() -> Vec<u8> {
    let mut sk = vec![9u8; 32];
    sk.extend_from_slice(&[0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30]);
    sk.extend_from_slice(&[1; 48]);
    sk.extend_from_slice(&[0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]);
    sk
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&kind, rest)) = data.split_first() else {
        return;
    };
    let seed = [7u8; hybrid_kem::SEED_LEN];
    match kind % 7 {
        0 => {
            let _ = hybrid_kem::decapsulate(&seed, rest);
        }
        1 => {
            let _ = hybrid_kem::validate_public(rest);
            let _ = hybrid_kem::encapsulate(rest);
        }
        2 => {
            if let Ok(pk) = hybrid_sig::derive_public(&signing_key()) {
                let (msg, sig) = rest.split_at(rest.len().min(16));
                let _ = hybrid_sig::verify(&pk, msg, sig, b"");
            }
        }
        3 => {
            let _ = hybrid_sig::validate_public(rest);
            let _ = hybrid_sig::verify(rest, b"m", &[0; 4700], b"");
            let _ = hybrid_sig::derive_public(rest);
        }
        4 => {
            let Ok(pk) = hybrid_kem::derive_public(&seed) else {
                return;
            };
            let sk: HpkeSecretKey = seed.to_vec().into();
            let pk: HpkePublicKey = pk.into();
            let split = rest.len().min(hybrid_kem::CT_LEN);
            let (enc, ct) = rest.split_at(split);
            let ct = HpkeCiphertext {
                kem_output: enc.to_vec(),
                ciphertext: ct.to_vec(),
            };
            let _ = hpke::hpke().open(&ct, &sk, &pk, b"info", None, None);
        }
        5 => {
            let Ok(pk) = hybrid_sig::derive_public(&signing_key()) else {
                return;
            };
            if let Ok(c) = credential::MemberCredential::decode(rest) {
                let _ = c.verify(rest, &pk, 1_800_000_000);
            }
        }
        _ => {
            let _ = hpke::HybridKem.generate_deterministic(rest);
        }
    }
});
