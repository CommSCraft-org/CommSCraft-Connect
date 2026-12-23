//! The `mls-rs` crypto provider of the suite.
//!
//! The suite has the private-use code point [`CIPHER_SUITE`] (RFC 9420 §17.1: 0xF000–0xFFFF
//! is reserved for private use). Inference: it follows
//! `MLS_192_MLKEM1024P384_AES256GCM_SHA384_P384` (0x0014, draft-ietf-mls-pq-ciphersuites-09) –
//! ML-KEM-1024 with P-384, AES-256-GCM, SHA-384 and HKDF-SHA384 – with two changes: the KEM's
//! key combiner is the one BSI TR-02102-1 recommends (see [`crate::hybrid_kem`]), and the
//! signature is the composite ML-DSA-87/ECDSA P-384 instead of ECDSA P-384 alone, so that
//! authentication is post-quantum secure as well (§7.1 of that draft: a classical signature
//! protects against passive attackers only). The provider offers this suite only; a group
//! with any other suite is refused.

use aws_lc_rs::{digest, hmac};
use mls_rs_core::crypto::{
    CipherSuite, CipherSuiteProvider, CryptoProvider, HpkeCiphertext, HpkePsk, HpkePublicKey,
    HpkeSecretKey, SignaturePublicKey, SignatureSecretKey,
};
use mls_rs_crypto_hpke::context::{ContextR, ContextS};
use mls_rs_crypto_traits::{AeadType, KdfType};
use zeroize::Zeroizing;

use crate::hpke::{hpke, Aes256Gcm, HkdfSha384, HybridKem, SuiteHpke};
use crate::{hybrid_sig, Error};

/// The private-use MLS cipher suite of CommSCraft Connect.
pub const CIPHER_SUITE: CipherSuite = CipherSuite::new(0xF014);

/// Provides only [`CIPHER_SUITE`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SuiteCryptoProvider;

impl CryptoProvider for SuiteCryptoProvider {
    type CipherSuiteProvider = SuiteProvider;

    fn supported_cipher_suites(&self) -> Vec<CipherSuite> {
        vec![CIPHER_SUITE]
    }

    fn cipher_suite_provider(&self, cipher_suite: CipherSuite) -> Option<SuiteProvider> {
        (cipher_suite == CIPHER_SUITE).then(SuiteProvider::new)
    }
}

/// The operations of [`CIPHER_SUITE`].
#[derive(Clone)]
pub struct SuiteProvider {
    hpke: SuiteHpke,
}

impl std::fmt::Debug for SuiteProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SuiteProvider")
    }
}

impl SuiteProvider {
    fn new() -> Self {
        Self { hpke: hpke() }
    }
}

fn hpke_err(_: mls_rs_crypto_hpke::hpke::HpkeError) -> Error {
    Error::Crypto
}

fn hpke_open_err(_: mls_rs_crypto_hpke::hpke::HpkeError) -> Error {
    Error::Decrypt
}

impl CipherSuiteProvider for SuiteProvider {
    type Error = Error;
    type HpkeContextS = ContextS<HkdfSha384, Aes256Gcm>;
    type HpkeContextR = ContextR<HkdfSha384, Aes256Gcm>;

    fn cipher_suite(&self) -> CipherSuite {
        CIPHER_SUITE
    }

    fn hash(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(digest::digest(&digest::SHA384, data).as_ref().to_vec())
    }

    fn mac(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>, Error> {
        let key = hmac::Key::new(hmac::HMAC_SHA384, key);
        Ok(hmac::sign(&key, data).as_ref().to_vec())
    }

    fn aead_seal(
        &self,
        key: &[u8],
        data: &[u8],
        aad: Option<&[u8]>,
        nonce: &[u8],
    ) -> Result<Vec<u8>, Error> {
        Aes256Gcm.seal(key, data, aad, nonce)
    }

    fn aead_open(
        &self,
        key: &[u8],
        ciphertext: &[u8],
        aad: Option<&[u8]>,
        nonce: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        Aes256Gcm
            .open(key, ciphertext, aad, nonce)
            .map(Zeroizing::new)
    }

    fn aead_key_size(&self) -> usize {
        Aes256Gcm.key_size()
    }

    fn aead_nonce_size(&self) -> usize {
        Aes256Gcm.nonce_size()
    }

    fn kdf_extract(&self, salt: &[u8], ikm: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        HkdfSha384.extract(salt, ikm).map(Zeroizing::new)
    }

    fn kdf_expand(&self, prk: &[u8], info: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
        HkdfSha384.expand(prk, info, len).map(Zeroizing::new)
    }

    fn kdf_extract_size(&self) -> usize {
        HkdfSha384.extract_size()
    }

    fn hpke_seal(
        &self,
        remote_key: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
        pt: &[u8],
    ) -> Result<HpkeCiphertext, Error> {
        self.hpke
            .seal(remote_key, info, None, aad, pt)
            .map_err(hpke_err)
    }

    fn hpke_seal_psk(
        &self,
        remote_key: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
        pt: &[u8],
        psk: HpkePsk<'_>,
    ) -> Result<HpkeCiphertext, Error> {
        self.hpke
            .seal(remote_key, info, Some(psk), aad, pt)
            .map_err(hpke_err)
    }

    fn hpke_open(
        &self,
        ciphertext: &HpkeCiphertext,
        local_secret: &HpkeSecretKey,
        local_public: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.hpke
            .open(ciphertext, local_secret, local_public, info, None, aad)
            .map_err(hpke_open_err)
    }

    fn hpke_open_psk(
        &self,
        ciphertext: &HpkeCiphertext,
        local_secret: &HpkeSecretKey,
        local_public: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
        psk: HpkePsk<'_>,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.hpke
            .open(ciphertext, local_secret, local_public, info, Some(psk), aad)
            .map_err(hpke_open_err)
    }

    fn hpke_setup_s(
        &self,
        remote_key: &HpkePublicKey,
        info: &[u8],
    ) -> Result<(Vec<u8>, Self::HpkeContextS), Error> {
        self.hpke
            .setup_sender(remote_key, info, None)
            .map_err(hpke_err)
    }

    fn hpke_setup_r(
        &self,
        kem_output: &[u8],
        local_secret: &HpkeSecretKey,
        local_public: &HpkePublicKey,
        info: &[u8],
    ) -> Result<Self::HpkeContextR, Error> {
        self.hpke
            .setup_receiver(kem_output, local_secret, local_public, info, None)
            .map_err(hpke_open_err)
    }

    fn kem_derive(&self, ikm: &[u8]) -> Result<(HpkeSecretKey, HpkePublicKey), Error> {
        self.hpke.derive(ikm).map_err(hpke_err)
    }

    fn kem_generate(&self) -> Result<(HpkeSecretKey, HpkePublicKey), Error> {
        self.hpke.generate().map_err(hpke_err)
    }

    fn kem_public_key_validate(&self, key: &HpkePublicKey) -> Result<(), Error> {
        use mls_rs_crypto_traits::KemType;
        HybridKem.public_key_validate(key)
    }

    fn random_bytes(&self, out: &mut [u8]) -> Result<(), Error> {
        aws_lc_rs::rand::fill(out).map_err(|_| Error::Crypto)
    }

    fn signature_key_generate(&self) -> Result<(SignatureSecretKey, SignaturePublicKey), Error> {
        let (sk, pk) = hybrid_sig::generate()?;
        Ok((sk.to_vec().into(), pk.into()))
    }

    fn signature_key_derive_public(
        &self,
        secret_key: &SignatureSecretKey,
    ) -> Result<SignaturePublicKey, Error> {
        hybrid_sig::derive_public(secret_key.as_ref()).map(Into::into)
    }

    /// MLS `SignWithLabel` passes its labelled content as `data`; the composite application
    /// context stays empty.
    fn sign(&self, secret_key: &SignatureSecretKey, data: &[u8]) -> Result<Vec<u8>, Error> {
        hybrid_sig::sign(secret_key.as_ref(), data, b"")
    }

    fn verify(
        &self,
        public_key: &SignaturePublicKey,
        signature: &[u8],
        data: &[u8],
    ) -> Result<(), Error> {
        hybrid_sig::verify(public_key.as_ref(), data, signature, b"")
    }
}
