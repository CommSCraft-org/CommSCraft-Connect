//! The MLS cipher suite of CommSCraft Connect for end-to-end encrypted conferences.
//!
//! The suite is used only between CommSCraft Connect clients (a private-use code point of
//! RFC 9420 §17.1) and combines, after BSI TR-02102-1 (23 January 2026) §2.2 and §5.3.4, a
//! post-quantum with a classical method in every asymmetric part:
//!
//! - key encapsulation [`hybrid_kem`]: ML-KEM-1024 with P-384, keys and ciphertexts as
//!   MLKEM1024-P384 of draft-irtf-cfrg-concrete-hybrid-kems-04 §4.3, the shared secrets combined
//!   by the KeyCombine of NIST SP 800-227 §4.6 with HKDF-SHA384 (BSI TR-02102-1 Table 2.1);
//! - signatures [`hybrid_sig`]: ML-DSA-87 with ECDSA P-384 as composite signature
//!   (draft-ietf-lamps-pq-composite-sigs-19, `id-MLDSA87-ECDSA-P384-SHA512`), valid only if both
//!   components verify;
//! - HPKE [`hpke`] after draft-ietf-hpke-pq-05 with AES-256-GCM and HKDF-SHA384, the AEAD and
//!   KDF of that suite.
//!
//! - member credentials [`credential`]: signed by the CommSCraft Core for the SIP URI, checked
//!   by every member, keys pinned per contact with a safety number to compare.
//!
//! Evidence: `docs/protocol/evidence/41-e2ee-mls-sframe.md`.

#![warn(missing_docs)]

pub mod credential;
pub mod hpke;
pub mod hybrid_kem;
pub mod hybrid_sig;
pub mod provider;

/// Errors of the suite. They carry no key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// An encapsulation key, ciphertext or seed of the wrong length.
    Length,
    /// An encapsulation key whose ML-KEM part fails the FIPS 203 §7.2 input check, or whose
    /// P-384 part is not a point on the curve.
    InvalidKey,
    /// A scalar seed that rejection sampling refuses (probability below 2^-192).
    Rejected,
    /// The system random generator or the P-384 implementation failed.
    Crypto,
    /// An AEAD ciphertext failed authentication.
    Decrypt,
    /// A composite signature that does not verify (either component).
    Signature,
    /// A member credential that is malformed, not signed by a trusted CommSCraft Core, not
    /// valid at the time or not naming the leaf's key.
    Credential,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Error::Length => "wrong length",
            Error::InvalidKey => "invalid public key",
            Error::Rejected => "seed rejected",
            Error::Crypto => "cryptographic operation failed",
            Error::Decrypt => "decryption failed",
            Error::Signature => "invalid signature",
            Error::Credential => "invalid member credential",
        })
    }
}

impl std::error::Error for Error {}
