//! AES-GCM for SRTP and SRTCP ([RFC 7714] 2015): the transform of DTLS-SRTP between CommSCraft
//! clients at a CommSCraft Core (SR-85). AEAD_AES_128_GCM and AEAD_AES_256_GCM, 16-octet tag,
//! no MKI (DTLS-SRTP keys have none, [RFC 5764] §4.1.2).
//!
//! - SRTP (§8): AAD = the RTP header with CSRC list and extension; the payload is encrypted and
//!   the tag appended; IV = salt ⊕ (0x0000 ‖ SSRC ‖ ROC ‖ SEQ) (§8.1).
//! - SRTCP (§9): AAD = first 8 octets ‖ ESRTCP word (E = 1, 31-bit index); the rest is
//!   encrypted, then tag, then the ESRTCP word; IV = salt ⊕ (0x0000 ‖ SSRC ‖ 0x0000 ‖ index)
//!   (§9.1). Packets with E = 0 (tag only) are refused (fail closed, as SR-06).
//! - Session keys (§11, Tables 2–3): AES_CM PRF of [RFC 3711] §4.3 for 128-bit keys,
//!   AES_256_CM_PRF of [RFC 6188] §5.1 for 256-bit keys; the 96-bit master salt fills the first
//!   12 of the PRF's 14 salt octets, the last two are zero (inference: §12 names a 96-bit salt
//!   for a PRF defined on 112 bits).
//!
//! The AEAD itself is aws-lc-rs (FIPS-capable, used by TLS as well).
//!
//! [RFC 7714]: https://www.rfc-editor.org/rfc/rfc7714
//! [RFC 5764]: https://www.rfc-editor.org/rfc/rfc5764
//! [RFC 3711]: https://www.rfc-editor.org/rfc/rfc3711
//! [RFC 6188]: https://www.rfc-editor.org/rfc/rfc6188

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes::Aes256;
use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM};
use zeroize::Zeroizing;

use crate::{Label, SrtpError};

/// Length of the AEAD tag (§12).
pub const GCM_TAG_LEN: usize = 16;

/// The AEAD suites of RFC 7714.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadSuite {
    /// AEAD_AES_128_GCM.
    Aes128Gcm,
    /// AEAD_AES_256_GCM.
    Aes256Gcm,
}

impl AeadSuite {
    /// The length of the master key in bytes (16 or 32).
    pub fn key_len(self) -> usize {
        match self {
            AeadSuite::Aes128Gcm => 16,
            AeadSuite::Aes256Gcm => 32,
        }
    }
}

/// AES-256-CM key stream (RFC 6188 §4) XORed into `data`.
fn aes256_cm(key: &[u8; 32], iv: u128, data: &mut [u8]) {
    let cipher = Aes256::new(&(*key).into());
    for (i, chunk) in data.chunks_mut(16).enumerate() {
        let mut block = iv.wrapping_add(i as u128).to_be_bytes().into();
        cipher.encrypt_block(&mut block);
        for (d, k) in chunk.iter_mut().zip(block.iter()) {
            *d ^= *k;
        }
    }
}

/// AES_256_CM_PRF with key derivation rate 0 (RFC 6188 §5.1, as RFC 3711 §4.3 with AES-256).
pub fn derive256(
    master_key: &[u8; 32],
    master_salt: &[u8; 14],
    label: Label,
    len: usize,
) -> Vec<u8> {
    let mut x = [0u8; 16];
    for (dst, src) in x.iter_mut().zip(master_salt.iter()) {
        *dst = *src;
    }
    x[7] ^= label as u8;
    let mut out = vec![0u8; len];
    aes256_cm(master_key, u128::from_be_bytes(x), &mut out);
    out
}

/// One direction's AEAD key and salt for RTP or RTCP.
pub(crate) struct GcmKeys {
    pub(crate) key: LessSafeKey,
    pub(crate) salt: [u8; 12],
}

impl GcmKeys {
    pub(crate) fn new(suite: AeadSuite, key: &[u8], salt: [u8; 12]) -> Result<Self, SrtpError> {
        let alg = match suite {
            AeadSuite::Aes128Gcm => &AES_128_GCM,
            AeadSuite::Aes256Gcm => &AES_256_GCM,
        };
        if key.len() != suite.key_len() {
            return Err(SrtpError::Key);
        }
        let k = UnboundKey::new(alg, key).map_err(|_| SrtpError::Key)?;
        Ok(Self {
            key: LessSafeKey::new(k),
            salt,
        })
    }

    /// Session keys of RTP (`rtcp = false`) or RTCP from the master key and 96-bit salt (§11).
    pub(crate) fn derive(
        suite: AeadSuite,
        master_key: &[u8],
        master_salt: &[u8; 12],
        rtcp: bool,
    ) -> Result<Self, SrtpError> {
        let mut salt14 = [0u8; 14];
        for (d, s) in salt14.iter_mut().zip(master_salt.iter()) {
            *d = *s;
        }
        let (e, s) = if rtcp {
            (Label::RtcpEncryption, Label::RtcpSalt)
        } else {
            (Label::RtpEncryption, Label::RtpSalt)
        };
        let len = suite.key_len();
        let (key, salt) = match suite {
            AeadSuite::Aes128Gcm => {
                let mk: [u8; 16] = master_key.try_into().map_err(|_| SrtpError::Key)?;
                (
                    Zeroizing::new(crate::derive(&mk, &salt14, e, len)),
                    Zeroizing::new(crate::derive(&mk, &salt14, s, 12)),
                )
            }
            AeadSuite::Aes256Gcm => {
                let mk: [u8; 32] = master_key.try_into().map_err(|_| SrtpError::Key)?;
                (
                    Zeroizing::new(derive256(&mk, &salt14, e, len)),
                    Zeroizing::new(derive256(&mk, &salt14, s, 12)),
                )
            }
        };
        let salt12: [u8; 12] = salt.as_slice().try_into().map_err(|_| SrtpError::Key)?;
        Self::new(suite, &key, salt12)
    }

    /// IV = salt ⊕ (0x0000 ‖ SSRC ‖ middle ‖ last) (§8.1, §9.1).
    pub(crate) fn nonce(&self, ssrc: u32, middle: u32, last: u16) -> Nonce {
        let mut iv = [0u8; 12];
        iv[2..6].copy_from_slice(&ssrc.to_be_bytes());
        iv[6..10].copy_from_slice(&middle.to_be_bytes());
        iv[10..12].copy_from_slice(&last.to_be_bytes());
        for (d, s) in iv.iter_mut().zip(self.salt.iter()) {
            *d ^= *s;
        }
        Nonce::assume_unique_for_key(iv)
    }

    /// Encrypts `data` in place and appends the tag.
    pub(crate) fn seal(
        &self,
        nonce: Nonce,
        aad: &[u8],
        data: &mut Vec<u8>,
    ) -> Result<(), SrtpError> {
        self.key
            .seal_in_place_append_tag(nonce, Aad::from(aad), data)
            .map_err(|_| SrtpError::Key)
    }

    /// Verifies and decrypts `data` (cipher ‖ tag) in place; returns the plaintext length.
    pub(crate) fn open(
        &self,
        nonce: Nonce,
        aad: &[u8],
        data: &mut [u8],
    ) -> Result<usize, SrtpError> {
        self.key
            .open_in_place(nonce, Aad::from(aad), data)
            .map(|p| p.len())
            .map_err(|_| SrtpError::Authentication)
    }
}
