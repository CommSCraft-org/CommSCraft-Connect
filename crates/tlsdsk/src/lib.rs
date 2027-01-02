//! The TLS-DSK sign-in (function 6) as an adapter: the user's key pair and certificate request for
//! the certificate provisioning service, the TLS handshake that MS-SIPAE tunnels in
//! `gssapi-data`, and the signing keys derived from it.
//!
//! Evidence: `docs/protocol/evidence/03-sipae-authentication.md` (AE-26, AE-27, AE-30),
//! `09-ocauthws-webticket-certificate.md` (AW-10 … AW-15). Sources: [MS-SIPAE] 20250520
//! §3.2.5.1 steps 3–5 (pp. 24–25), §3.2.4.1 step 3 (HMAC, p. 22), example §4.4 (pp. 47–50);
//! [MS-OCAUTHWS] 20250520 §3.1.4.1 (pp. 25–30).
//!
//! - **Keys:** RSA 3072 (BSI TR-02102-1 asks for at least 3000 bits for RSA since 2024). The `rsa` crate only
//!   generates the key pair; every private key operation – signing the certificate request, the
//!   TLS certificate_verify – runs in `ring`, which works in constant time.
//! - **Certificate request:** PKCS#10 with the subject CN = the entity (the SIP URI without `sip:`,
//!   AW-13), key usage digital signature and key encipherment, extended key usage client
//!   authentication (the service refuses other EKUs: InvalidEKU), signed with SHA-256.
//! - **Handshake:** rustls as the TLS client over buffers instead of a socket, TLS 1.2 only (the
//!   keys come from the TLS 1.2 PRF, AE-27) with SHA-256 cipher suites only, so the HMAC and the key
//!   length are those of SHA-256 (K-AE-3). The server certificate is checked against the same trust
//!   anchors and the same name rules as the SIP connection (the challenge's `targetname`).
//! - **Signing keys:** PRF(master secret, "client EAP encryption", client random ‖ server random)
//!   to 128 bytes – in TLS 1.2 exactly the keying material exporter of RFC 5705 with that label and
//!   no context; client key = bytes 64–95, server key = bytes 96–127; HMAC-SHA256.
//!
//! Security by design: the private key is kept in a wiped buffer and written only with mode 0600
//! in a directory with mode 0700; a stored certificate is used only while it is valid and only if
//! it carries the stored key; keys and tokens are never printed.

#![warn(missing_docs)]

mod der;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use commscraft_register::{TlsDskHandshake, TlsDskProvider, TlsDskStart, TlsDskStep};
use commscraft_sipae::{Error as SipaeError, Mic};
use hmac::{Hmac, KeyInit, Mac};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// RSA modulus length of the user key (bits).
pub const KEY_BITS: usize = 3072;
/// The exporter label of the TLS-DSK keys (AE-27).
const KEY_LABEL: &[u8] = b"client EAP encryption";
/// Largest token accepted from the server and size of the TLS output per step (design).
const MAX_TOKEN: usize = 64 * 1024;

/// Why a key, a request or a certificate could not be made, stored or used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The key pair could not be made.
    KeyGeneration,
    /// The certificate request could not be encoded.
    Encoding,
    /// The certificate request could not be signed.
    Signing,
    /// The identity could not be stored (the reason).
    Storage(String),
    /// The certificate is refused: unreadable, for another key, or not valid now.
    Certificate(&'static str),
}

/// The user key and certificate of TLS-DSK.
pub struct Identity {
    /// The certificate (DER).
    pub certificate: Vec<u8>,
    key_pkcs8: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Identity { certificate, key: <redacted> }")
    }
}

/// A new key pair and its certificate request (DER) for `entity`. The key stays with the caller
/// until the certificate arrives ([`Identity::new`]).
pub struct Request {
    /// The certificate request (PKCS #10, DER).
    pub csr: Vec<u8>,
    key_pkcs8: Zeroizing<Vec<u8>>,
    public_key_info: Vec<u8>,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Request { csr, key: <redacted> }")
    }
}

impl Request {
    /// Generates the key pair and the PKCS#10 request.
    pub fn generate(entity: &str) -> Result<Request, Error> {
        use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};
        let mut rng = getrandom::SysRng;
        let key = rsa::PrivateKey::new(&mut rng, KEY_BITS).map_err(|_| Error::KeyGeneration)?;
        let key_pkcs8 = Zeroizing::new(
            key.to_pkcs8_der()
                .map_err(|_| Error::Encoding)?
                .as_bytes()
                .to_vec(),
        );
        let public_key_info = key
            .to_public_key()
            .to_public_key_der()
            .map_err(|_| Error::Encoding)?
            .as_bytes()
            .to_vec();
        drop(key);
        let info = der::certification_request_info(entity, &public_key_info);
        let signature = sign_sha256(&key_pkcs8, &info)?;
        Ok(Request {
            csr: der::certification_request(&info, &signature),
            key_pkcs8,
            public_key_info,
        })
    }
}

/// RSASSA-PKCS1-v1_5 with SHA-256 by `ring`.
fn sign_sha256(key_pkcs8: &[u8], data: &[u8]) -> Result<Vec<u8>, Error> {
    let pair = ring::rsa::KeyPair::from_pkcs8(key_pkcs8).map_err(|_| Error::Signing)?;
    let mut sig = vec![0u8; pair.public().modulus_len()];
    pair.sign(
        &ring::signature::RSA_PKCS1_SHA256,
        &ring::rand::SystemRandom::new(),
        data,
        &mut sig,
    )
    .map_err(|_| Error::Signing)?;
    Ok(sig)
}

/// Seconds since 1970 now.
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Identity {
    /// The issued certificate for a request: accepted only if it carries the request's public key
    /// and is valid now.
    pub fn new(request: Request, certificate: Vec<u8>) -> Result<Identity, Error> {
        let c = der::certificate_facts(&certificate).ok_or(Error::Certificate("unreadable"))?;
        if c.public_key_info != request.public_key_info {
            return Err(Error::Certificate("another public key"));
        }
        if !(c.not_before..c.not_after).contains(&now()) {
            return Err(Error::Certificate("not valid now"));
        }
        Ok(Identity {
            certificate,
            key_pkcs8: request.key_pkcs8,
        })
    }

    /// Seconds the certificate stays valid.
    pub fn remaining(&self) -> Option<u64> {
        der::certificate_facts(&self.certificate).map(|c| c.not_after.saturating_sub(now()))
    }

    /// Writes certificate and key to `dir` as one file (issues #211, #360): the directory must
    /// be a real directory (not a symbolic link) and is set to 0700; the pair is written to a
    /// new temporary file (created exclusively, 0600, so no existing file or link is followed),
    /// synced and renamed over the old one in one step – an interrupted update leaves the old
    /// pair, never a cut one or a certificate with another key. The files of the earlier
    /// two-file layout are removed afterwards.
    pub fn store(&self, dir: &Path) -> Result<(), Error> {
        let storage = |e: std::io::Error| Error::Storage(e.to_string());
        let length = u32::try_from(self.certificate.len())
            .map_err(|_| Error::Storage("certificate too large".into()))?;
        let mut pair = Zeroizing::new(Vec::with_capacity(
            4 + self.certificate.len() + self.key_pkcs8.len(),
        ));
        pair.extend_from_slice(&length.to_be_bytes());
        pair.extend_from_slice(&self.certificate);
        pair.extend_from_slice(&self.key_pkcs8);
        // The directory is checked (a real one, 0700) or made by the replace.
        commscraft_private_file::replace(&dir.join(IDENTITY_FILE), &pair).map_err(storage)?;
        for old in LEGACY_FILES {
            match std::fs::remove_file(dir.join(old)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(storage(e)),
                _ => {}
            }
        }
        // The renames themselves are durable once the directory is synced (Unix; Windows
        // opens no directory as a file, and its rename is durable by itself).
        #[cfg(unix)]
        std::fs::File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(storage)?;
        Ok(())
    }

    /// The stored identity, if it is still valid (at least `margin` seconds) and the key fits.
    /// Only private regular files are read (no symbolic link, nothing readable by others); the
    /// two-file layout of earlier versions is still read.
    pub fn load(dir: &Path, margin: u64) -> Option<Identity> {
        let (certificate, key_pkcs8) = match read_private(&dir.join(IDENTITY_FILE)) {
            Some(pair) => {
                let pair = Zeroizing::new(pair);
                let (length, rest) = pair.split_first_chunk::<4>()?;
                let (c, k) =
                    rest.split_at_checked(usize::try_from(u32::from_be_bytes(*length)).ok()?)?;
                (c.to_vec(), Zeroizing::new(k.to_vec()))
            }
            None => (
                read_private(&dir.join("certificate.der"))?,
                Zeroizing::new(read_private(&dir.join("key.pk8"))?),
            ),
        };
        let c = der::certificate_facts(&certificate)?;
        let pair = ring::rsa::KeyPair::from_pkcs8(&key_pkcs8).ok()?;
        let fits = der::rsa_public_key_of(&c.public_key_info)
            .is_some_and(|k| k == ring::signature::KeyPair::public_key(&pair).as_ref());
        (fits && now() >= c.not_before && now().saturating_add(margin) < c.not_after).then_some(
            Identity {
                certificate,
                key_pkcs8,
            },
        )
    }
}

/// The file holding the certificate and the key together.
const IDENTITY_FILE: &str = "identity.bin";
/// The two files of earlier versions (certificate, key), read when the pair file is missing.
const LEGACY_FILES: [&str; 2] = ["certificate.der", "key.pk8"];
/// The largest identity file read (design: a certificate and an RSA key take a few KiB).
const MAX_IDENTITY_FILE: u64 = 64 * 1024;

/// A regular file that only its owner can read (0600 or stricter), not through a symbolic link
/// and at most `MAX_IDENTITY_FILE` octets (issue #355), checked on the opened file.
fn read_private(path: &Path) -> Option<Vec<u8>> {
    commscraft_private_file::read_secret(path, MAX_IDENTITY_FILE)
}

/// The registrar's TLS-DSK provider: the stored identity of the account, the trust anchors of
/// the SIP connection.
pub struct TlsDsk {
    dir: PathBuf,
    roots: Arc<RootCertStore>,
}

impl TlsDsk {
    /// A provider with the identities in `dir` and the SIP connection's trust anchors.
    pub fn new(dir: PathBuf, roots: Arc<RootCertStore>) -> TlsDsk {
        TlsDsk { dir, roots }
    }
}

/// Renew the certificate when less than this is left (design: a day).
pub const RENEW_MARGIN: u64 = 86_400;

impl TlsDskProvider for TlsDsk {
    fn start(&mut self, target: &str) -> Result<TlsDskStart, String> {
        let Some(identity) = Identity::load(&self.dir, RENEW_MARGIN) else {
            return Ok(TlsDskStart::NeedCertificate);
        };
        Ok(TlsDskStart::Handshake(Box::new(Handshake::new(
            target,
            identity,
            self.roots.clone(),
        )?)))
    }

    /// SR-113: the server refused the certificate: its files go (a file that cannot be removed
    /// stays, the next start then offers it again and the registrar ends the sign-in).
    fn discard(&mut self) {
        for name in std::iter::once(IDENTITY_FILE).chain(LEGACY_FILES) {
            let _ = std::fs::remove_file(self.dir.join(name));
        }
    }
}

/// The TLS client of one TLS-DSK handshake.
pub struct Handshake {
    conn: ClientConnection,
    lifetime: Option<u64>,
}

impl Handshake {
    /// A handshake with the server named `target`, authenticated with `identity`; the server is
    /// verified against `roots`.
    pub fn new(
        target: &str,
        identity: Identity,
        roots: Arc<RootCertStore>,
    ) -> Result<Self, String> {
        let lifetime = identity.remaining();
        let mut provider = crypto_provider();
        // TLS 1.2 suites with SHA-256 only (AE-27, K-AE-3).
        provider.cipher_suites.retain(|s| {
            matches!(
                s.suite(),
                rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                    | rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                    | rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
                    | rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
            )
        });
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key_pkcs8.to_vec()));
        let config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![CertificateDer::from(identity.certificate)], key)
            .map_err(|e| e.to_string())?;
        let name = ServerName::try_from(target.to_string()).map_err(|e| e.to_string())?;
        let conn = ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
        Ok(Handshake { conn, lifetime })
    }

    /// What TLS wants to send now.
    fn output(&mut self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        while self.conn.wants_write() {
            self.conn.write_tls(&mut out).map_err(|e| e.to_string())?;
            if out.len() > MAX_TOKEN {
                return Err("TLS output too large".into());
            }
        }
        Ok(out)
    }

    /// The signing keys once the handshake is complete (AE-27).
    fn keys(&self) -> Result<TlsDskMic, String> {
        let mut block = Zeroizing::new([0u8; 128]);
        self.conn
            .export_keying_material(&mut block[..], KEY_LABEL, None)
            .map_err(|e| e.to_string())?;
        let mut mic = TlsDskMic {
            client: Zeroizing::new([0u8; 32]),
            server: Zeroizing::new([0u8; 32]),
        };
        let (Some(client), Some(server)) = (block.get(64..96), block.get(96..128)) else {
            return Err("key block".into());
        };
        mic.client.copy_from_slice(client);
        mic.server.copy_from_slice(server);
        Ok(mic)
    }
}

impl TlsDskHandshake for Handshake {
    fn hello(&mut self) -> Result<Vec<u8>, String> {
        self.output()
    }

    fn step(&mut self, token: &[u8]) -> Result<TlsDskStep, String> {
        if token.len() > MAX_TOKEN {
            return Err("TLS token too large".into());
        }
        let mut input = token;
        while !input.is_empty() {
            let n = self.conn.read_tls(&mut input).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            self.conn.process_new_packets().map_err(|e| e.to_string())?;
        }
        if self.conn.is_handshaking() {
            let out = self.output()?;
            if out.is_empty() {
                return Err("the TLS handshake stalled".into());
            }
            return Ok(TlsDskStep::Send(out));
        }
        Ok(TlsDskStep::Done {
            mic: Box::new(self.keys()?),
            lifetime: self.lifetime,
        })
    }
}

/// HMAC-SHA256 signatures with the TLS-DSK keys (AE-30).
pub struct TlsDskMic {
    client: Zeroizing<[u8; 32]>,
    server: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for TlsDskMic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TlsDskMic { keys: <redacted> }")
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, SipaeError> {
    let mut m = Hmac::<Sha256>::new_from_slice(key).map_err(|_| SipaeError::WrongState)?;
    m.update(data);
    Ok(m.finalize().into_bytes().to_vec())
}

impl Mic for TlsDskMic {
    fn get_mic(&mut self, buffer: &[u8]) -> Result<Vec<u8>, SipaeError> {
        hmac_sha256(&self.client[..], buffer)
    }

    fn verify_mic(&mut self, buffer: &[u8], token: &[u8]) -> bool {
        hmac_sha256(&self.server[..], buffer)
            .is_ok_and(|e| e.len() == token.len() && bool::from(e.ct_eq(token)))
    }
}

/// The TLS crypto provider: rustls on aws-lc-rs with classical P-384 only.
///
/// TLS-DSK runs the handshake inside MS-SIPAE headers to Skype for Business Server, which
/// negotiates classical ECDHE only; a hybrid key share would add about 2 KB to every header
/// without any use. P-384 only: curves below 384 bits are deprecated and disallowed for new key
/// establishment after 2027-12-31 (NIST transition timelines, 2026-12); Skype for Business
/// Server takes P-384.
pub fn crypto_provider() -> rustls::crypto::CryptoProvider {
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    rustls::crypto::CryptoProvider {
        kx_groups: vec![kx_group::SECP384R1],
        ..default_provider()
    }
}

#[cfg(test)]
mod tests;
