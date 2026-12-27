//! SFrame (RFC 9605): end-to-end encryption of media frames for CommSCraft Connect conferences.
//!
//! Only the strongest suite of RFC 9605 is implemented, `AES_256_GCM_SHA512_128` (0x0005):
//! AES-256-GCM with the full 128-bit tag (BSI TR-02102-1 §3.1.2 and §5.2 advise against short
//! GCM tags; the AES-CTR suites with 32 to 80-bit tags are left out on purpose) and HKDF-SHA512.
//!
//! - [`header`]: the SFrame header (§4.3), encoded and parsed strictly (minimal encodings only);
//! - [`Context`]: keys by KID, each for encryption or decryption only (§4.4.1), a counter per
//!   encryption key that never repeats and stops at 2^32 uses (TR-02102-1 §3.1.2), a replay
//!   window per decryption key (§9.3);
//! - [`mls`]: keys from the MLS exporter per epoch and the KID layout of §5.2.
//!
//! Evidence: `docs/protocol/evidence/41-e2ee-mls-sframe.md`.

#![warn(missing_docs)]

use std::collections::HashMap;

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::hkdf;
use zeroize::Zeroizing;

pub mod header;
pub mod media;
pub mod mls;
pub mod pad;
pub mod rtp;

pub use header::Header;

/// The cipher suite `AES_256_GCM_SHA512_128` (RFC 9605 §8.1).
pub const CIPHER_SUITE: u16 = 0x0005;
/// AEAD.Nk: the AES-256 key length.
pub const NK: usize = 32;
/// AEAD.Nn: the nonce length.
pub const NN: usize = 12;
/// AEAD.Nt: the tag length.
pub const NT: usize = 16;
/// The shortest base key accepted (the RFC 9605 C.3 vectors use 16 bytes; MLS gives [`NK`]).
pub const MIN_BASE_KEY: usize = 16;
/// Encryptions allowed under one key: BSI TR-02102-1 §3.1.2 bounds a GCM key to at most 2^32
/// calls of the authenticated encryption.
pub const MAX_ENCRYPTIONS: u64 = 1 << 32;
/// Frames a decryption key accepts behind the highest counter seen (§9.3, after RFC 3711
/// §3.3.2).
pub const REPLAY_WINDOW: u64 = 128;

/// Errors of SFrame. They carry no key material; a KID or counter is not secret (§7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A header that is truncated or not minimally encoded.
    Header,
    /// No key for this KID: the caller may keep the frame until the key arrives (§4.4.4).
    UnknownKey(u64),
    /// A KID already in use, or an encryption with a decryption key (or the other way round).
    KeyRole,
    /// A base key shorter than [`MIN_BASE_KEY`].
    BaseKey,
    /// The key has done [`MAX_ENCRYPTIONS`] encryptions and must be replaced.
    Exhausted,
    /// A counter already accepted, or too far behind the highest one.
    Replay,
    /// The frame fails authentication.
    Decrypt,
    /// The MLS key layout cannot hold the value (§5.2).
    Layout,
    /// An MLS epoch not newer than the current one.
    Epoch,
    /// The AEAD or HKDF implementation failed.
    Crypto,
    /// A frame that does not fit its padding, or a padded frame without its marker.
    Padding,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Header => f.write_str("malformed SFrame header"),
            Self::UnknownKey(kid) => write!(f, "no SFrame key for KID {kid:#x}"),
            Self::KeyRole => f.write_str("SFrame key used outside its role"),
            Self::BaseKey => f.write_str("SFrame base key too short"),
            Self::Exhausted => f.write_str("SFrame key exhausted"),
            Self::Replay => f.write_str("SFrame counter replayed"),
            Self::Decrypt => f.write_str("SFrame frame failed authentication"),
            Self::Layout => f.write_str("value does not fit the SFrame KID layout"),
            Self::Epoch => f.write_str("MLS epoch not newer than the current one"),
            Self::Crypto => f.write_str("SFrame cryptography failed"),
            Self::Padding => f.write_str("SFrame frame without its padding"),
        }
    }
}

impl std::error::Error for Error {}

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// The key and salt of one KID (§4.4.2).
pub(crate) struct KeySalt {
    key: LessSafeKey,
    salt: [u8; NN],
}

impl Drop for KeySalt {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.salt);
    }
}

fn label(kind: &[u8], kid: u64) -> Vec<u8> {
    let mut l = Vec::with_capacity(kind.len() + 10);
    l.extend_from_slice(kind);
    l.extend_from_slice(&kid.to_be_bytes());
    l.extend_from_slice(&CIPHER_SUITE.to_be_bytes());
    l
}

/// `derive_key_salt` of §4.4.2 with HKDF-SHA512.
pub(crate) fn derive_key_salt(kid: u64, base_key: &[u8]) -> Result<KeySalt, Error> {
    if base_key.len() < MIN_BASE_KEY {
        return Err(Error::BaseKey);
    }
    let secret = hkdf::Salt::new(hkdf::HKDF_SHA512, &[]).extract(base_key);
    let mut key = Zeroizing::new([0u8; NK]);
    let mut salt = [0u8; NN];
    let key_label = label(b"SFrame 1.0 Secret key ", kid);
    let salt_label = label(b"SFrame 1.0 Secret salt ", kid);
    secret
        .expand(&[&key_label], Len(NK))
        .and_then(|okm| okm.fill(&mut key[..]))
        .map_err(|_| Error::Crypto)?;
    secret
        .expand(&[&salt_label], Len(NN))
        .and_then(|okm| okm.fill(&mut salt))
        .map_err(|_| Error::Crypto)?;
    let key = UnboundKey::new(&AES_256_GCM, &key[..]).map_err(|_| Error::Crypto)?;
    Ok(KeySalt {
        key: LessSafeKey::new(key),
        salt,
    })
}

impl KeySalt {
    fn nonce(&self, ctr: u64) -> Nonce {
        let mut n = self.salt;
        for (b, c) in n.iter_mut().skip(NN - 8).zip(ctr.to_be_bytes()) {
            *b ^= c;
        }
        Nonce::assume_unique_for_key(n)
    }

    fn seal(&self, header: Header, metadata: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out = Vec::with_capacity(header::MAX_LEN + plaintext.len() + NT);
        header.encode(&mut out);
        let mut aad = out.clone();
        aad.extend_from_slice(metadata);
        let start = out.len();
        out.extend_from_slice(plaintext);
        let mut body = out.split_off(start);
        self.key
            .seal_in_place_append_tag(self.nonce(header.ctr), Aad::from(&aad[..]), &mut body)
            .map_err(|_| Error::Crypto)?;
        out.extend_from_slice(&body);
        Ok(out)
    }

    fn open(
        &self,
        header: Header,
        header_bytes: &[u8],
        metadata: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if ciphertext.len() < NT {
            return Err(Error::Decrypt);
        }
        let mut aad = Vec::with_capacity(header_bytes.len() + metadata.len());
        aad.extend_from_slice(header_bytes);
        aad.extend_from_slice(metadata);
        let mut body = ciphertext.to_vec();
        let len = self
            .key
            .open_in_place(self.nonce(header.ctr), Aad::from(&aad[..]), &mut body)
            .map_err(|_| Error::Decrypt)?
            .len();
        body.truncate(len);
        Ok(body)
    }
}

/// Which counters a decryption key has accepted.
#[derive(Default)]
struct ReplayWindow {
    /// The highest accepted counter plus one (0: none yet).
    top: u64,
    /// Bit `i` set: counter `top - 1 - i` was accepted.
    seen: u128,
}

impl ReplayWindow {
    fn check(&self, ctr: u64) -> Result<(), Error> {
        if ctr >= self.top {
            return Ok(());
        }
        let back = self.top - 1 - ctr;
        if back >= REPLAY_WINDOW || self.seen & (1u128 << back) != 0 {
            return Err(Error::Replay);
        }
        Ok(())
    }

    /// Records `ctr` after it was authenticated; [`Self::check`] has accepted it.
    fn accept(&mut self, ctr: u64) {
        if ctr >= self.top {
            let shift = ctr - self.top + 1;
            self.seen = if shift >= REPLAY_WINDOW {
                0
            } else {
                self.seen << shift
            };
            self.seen |= 1;
            self.top = ctr.saturating_add(1);
        } else {
            self.seen |= 1u128 << (self.top - 1 - ctr);
        }
    }
}

enum Role {
    Encrypt { next_ctr: u64 },
    Decrypt(ReplayWindow),
}

struct Entry {
    keys: KeySalt,
    role: Role,
}

/// An SFrame context: keys by KID, each usable for encryption or for decryption, never both
/// (§4.4.1).
#[derive(Default)]
pub struct Context {
    keys: HashMap<u64, Entry>,
}

impl std::fmt::Debug for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Context")
            .field("kids", &self.keys.len())
            .finish_non_exhaustive()
    }
}

impl Context {
    /// An empty context.
    pub fn new() -> Self {
        Self::default()
    }

    fn insert(&mut self, kid: u64, base_key: &[u8], role: Role) -> Result<(), Error> {
        if self.keys.contains_key(&kid) {
            return Err(Error::KeyRole);
        }
        let keys = derive_key_salt(kid, base_key)?;
        self.keys.insert(kid, Entry { keys, role });
        Ok(())
    }

    /// Adds `base_key` under `kid` for encryption, its counter starting at 0.
    pub fn add_encrypt_key(&mut self, kid: u64, base_key: &[u8]) -> Result<(), Error> {
        self.insert(kid, base_key, Role::Encrypt { next_ctr: 0 })
    }

    /// Adds `base_key` under `kid` for decryption.
    pub fn add_decrypt_key(&mut self, kid: u64, base_key: &[u8]) -> Result<(), Error> {
        self.insert(kid, base_key, Role::Decrypt(ReplayWindow::default()))
    }

    /// Removes the key of `kid`; true if there was one.
    pub fn remove_key(&mut self, kid: u64) -> bool {
        self.keys.remove(&kid).is_some()
    }

    /// Whether a key for `kid` is present.
    pub fn has_key(&self, kid: u64) -> bool {
        self.keys.contains_key(&kid)
    }

    /// Encrypts one frame under the key of `kid` with the next counter (§4.4.3). The counter
    /// advances before the result is returned, so no (key, nonce) is ever used twice (§7.4).
    pub fn encrypt(
        &mut self,
        kid: u64,
        metadata: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let entry = self.keys.get_mut(&kid).ok_or(Error::UnknownKey(kid))?;
        let Role::Encrypt { next_ctr } = &mut entry.role else {
            return Err(Error::KeyRole);
        };
        let ctr = *next_ctr;
        if ctr >= MAX_ENCRYPTIONS {
            return Err(Error::Exhausted);
        }
        *next_ctr = ctr + 1;
        entry.keys.seal(Header { kid, ctr }, metadata, plaintext)
    }

    /// Decrypts one SFrame ciphertext (§4.4.4). A replayed counter is refused before, and a
    /// counter is recorded only after, authentication.
    pub fn decrypt(&mut self, metadata: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        let (header, len) = Header::parse(ciphertext)?;
        let (header_bytes, body) = ciphertext.split_at_checked(len).ok_or(Error::Header)?;
        let entry = self
            .keys
            .get_mut(&header.kid)
            .ok_or(Error::UnknownKey(header.kid))?;
        let Role::Decrypt(window) = &mut entry.role else {
            return Err(Error::KeyRole);
        };
        window.check(header.ctr)?;
        let plaintext = entry.keys.open(header, header_bytes, metadata, body)?;
        window.accept(header.ctr);
        Ok(plaintext)
    }

    /// Tries `base_key` for a frame whose KID has no key yet and keeps the key only if the frame
    /// authenticates, so frames with invented KIDs leave nothing behind.
    pub(crate) fn decrypt_with_new_key(
        &mut self,
        base_key: &[u8],
        metadata: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let (header, len) = Header::parse(ciphertext)?;
        let (header_bytes, body) = ciphertext.split_at_checked(len).ok_or(Error::Header)?;
        if self.keys.contains_key(&header.kid) {
            return Err(Error::KeyRole);
        }
        let keys = derive_key_salt(header.kid, base_key)?;
        let plaintext = keys.open(header, header_bytes, metadata, body)?;
        let mut window = ReplayWindow::default();
        window.accept(header.ctr);
        self.keys.insert(
            header.kid,
            Entry {
                keys,
                role: Role::Decrypt(window),
            },
        );
        Ok(plaintext)
    }

    /// The number of keys held.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether no key is held.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    #[cfg(test)]
    fn set_next_ctr(&mut self, kid: u64, ctr: u64) {
        if let Some(Entry {
            role: Role::Encrypt { next_ctr },
            ..
        }) = self.keys.get_mut(&kid)
        {
            *next_ctr = ctr;
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use aws_lc_rs::hmac;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // RFC 9605 Appendix C.3, cipher_suite 0x0005.
    const KID: u64 = 0x123;
    const CTR: u64 = 0x4567;
    const BASE_KEY: &str = "000102030405060708090a0b0c0d0e0f";
    const KEY_LABEL: &str = "534672616d6520312e30205365637265 74206b65792000000000000001230005";
    const SALT_LABEL: &str = "534672616d6520312e30205365637265 742073616c7420000000000000012300 05";
    const SECRET: &str = "0fc3ea6de6aac97a35f194cf9bed94d4 b5230f1cb45a785c9fe5dce9c188938a
        b6ba005bc4c0a19181599e9d1bcf7b74 aca48b60bf5e254e546d809313e083a3";
    const KEY: &str = "d3e27b0d4a5ae9e55df01a70e6d4d28d 969b246e2936f4b7a5d9b494da6b9633";
    const SALT: &str = "84991c167b8cd23c93708ec7";
    const METADATA: &str = "4945544620534672616d65205747";
    const NONCE: &str = "84991c167b8cd23c9370cba0";
    const PT: &str = "64726166742d696574662d736672616d 652d656e63";
    const CT: &str = "990123456794f509d36e9beacb0e261d 99c7d1e972f1fed787d4049f17ca2135
        3c1cc24d56ceabced279";

    #[test]
    fn the_published_frame_vector_is_met() {
        let base = hex(BASE_KEY);
        assert_eq!(label(b"SFrame 1.0 Secret key ", KID), hex(KEY_LABEL));
        assert_eq!(label(b"SFrame 1.0 Secret salt ", KID), hex(SALT_LABEL));
        // sframe_secret = HKDF-Extract("", base_key) = HMAC-SHA512("", base_key).
        let secret = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA512, &[]), &base);
        assert_eq!(secret.as_ref(), &hex(SECRET)[..]);
        // HKDF-Expand to one block is HMAC(secret, label ‖ 0x01).
        let expand = |l: &str, n: usize| {
            let mut m = hex(l);
            m.push(1);
            hmac::sign(&hmac::Key::new(hmac::HMAC_SHA512, secret.as_ref()), &m).as_ref()[..n]
                .to_vec()
        };
        assert_eq!(expand(KEY_LABEL, NK), hex(KEY));
        assert_eq!(expand(SALT_LABEL, NN), hex(SALT));

        let keys = derive_key_salt(KID, &base).unwrap();
        assert_eq!(keys.salt.to_vec(), hex(SALT));
        assert_eq!(keys.nonce(CTR).as_ref().to_vec(), hex(NONCE));

        let mut sender = Context::new();
        sender.add_encrypt_key(KID, &base).unwrap();
        sender.set_next_ctr(KID, CTR);
        let ct = sender.encrypt(KID, &hex(METADATA), &hex(PT)).unwrap();
        assert_eq!(ct, hex(CT));

        let mut receiver = Context::new();
        receiver.add_decrypt_key(KID, &base).unwrap();
        assert_eq!(receiver.decrypt(&hex(METADATA), &hex(CT)).unwrap(), hex(PT));
    }

    #[test]
    fn every_change_is_refused() {
        let base = hex(BASE_KEY);
        let ct = hex(CT);
        let meta = hex(METADATA);
        for i in 0..ct.len() {
            for bit in [0x01u8, 0x80] {
                let mut bad = ct.clone();
                bad[i] ^= bit;
                let mut r = Context::new();
                r.add_decrypt_key(KID, &base).unwrap();
                assert!(r.decrypt(&meta, &bad).is_err(), "byte {i} bit {bit:#x}");
            }
        }
        let mut r = Context::new();
        r.add_decrypt_key(KID, &base).unwrap();
        assert_eq!(r.decrypt(b"other", &ct), Err(Error::Decrypt));
        assert_eq!(r.decrypt(&meta, &ct[..ct.len() - 1]), Err(Error::Decrypt));
        assert_eq!(r.decrypt(&meta, &ct[..5]), Err(Error::Decrypt));
        assert_eq!(r.decrypt(&meta, &ct[..2]), Err(Error::Header));
        assert_eq!(r.decrypt(&meta, &[]), Err(Error::Header));
        // A wrong key fails like a changed frame.
        let mut r = Context::new();
        r.add_decrypt_key(KID, &[7u8; 32]).unwrap();
        assert_eq!(r.decrypt(&meta, &ct), Err(Error::Decrypt));
    }

    #[test]
    fn a_key_has_one_role() {
        let base = [1u8; 32];
        let mut c = Context::new();
        c.add_encrypt_key(1, &base).unwrap();
        assert_eq!(c.add_decrypt_key(1, &base), Err(Error::KeyRole));
        assert_eq!(c.add_encrypt_key(1, &base), Err(Error::KeyRole));
        let frame = c.encrypt(1, b"", b"x").unwrap();
        assert_eq!(c.decrypt(b"", &frame), Err(Error::KeyRole));
        c.add_decrypt_key(2, &base).unwrap();
        assert_eq!(c.encrypt(2, b"", b"x"), Err(Error::KeyRole));
        assert_eq!(c.encrypt(3, b"", b"x"), Err(Error::UnknownKey(3)));
        assert_eq!(c.add_decrypt_key(4, &[0u8; 15]), Err(Error::BaseKey));
        assert!(c.remove_key(1));
        assert!(!c.has_key(1));
    }

    #[test]
    fn counters_never_repeat_and_stop_at_the_limit() {
        let base = [2u8; 32];
        let mut c = Context::new();
        c.add_encrypt_key(9, &base).unwrap();
        let a = c.encrypt(9, b"", b"same").unwrap();
        let b = c.encrypt(9, b"", b"same").unwrap();
        assert_ne!(a, b);
        assert_eq!(Header::parse(&a).unwrap().0.ctr, 0);
        assert_eq!(Header::parse(&b).unwrap().0.ctr, 1);
        c.set_next_ctr(9, MAX_ENCRYPTIONS - 1);
        let last = c.encrypt(9, b"", b"last").unwrap();
        assert_eq!(Header::parse(&last).unwrap().0.ctr, MAX_ENCRYPTIONS - 1);
        assert_eq!(c.encrypt(9, b"", b"more"), Err(Error::Exhausted));
        assert_eq!(c.encrypt(9, b"", b"more"), Err(Error::Exhausted));
    }

    #[test]
    fn replays_are_refused_and_reordering_is_kept() {
        let base = [3u8; 32];
        let mut tx = Context::new();
        tx.add_encrypt_key(5, &base).unwrap();
        let frames: Vec<_> = (0..300)
            .map(|i| tx.encrypt(5, b"m", &[i as u8]).unwrap())
            .collect();
        let mut rx = Context::new();
        rx.add_decrypt_key(5, &base).unwrap();
        assert_eq!(rx.decrypt(b"m", &frames[10]).unwrap(), [10]);
        assert_eq!(rx.decrypt(b"m", &frames[10]), Err(Error::Replay));
        // Out of order inside the window.
        assert_eq!(rx.decrypt(b"m", &frames[3]).unwrap(), [3]);
        assert_eq!(rx.decrypt(b"m", &frames[3]), Err(Error::Replay));
        assert_eq!(rx.decrypt(b"m", &frames[200]).unwrap(), [200]);
        // 200 - 72 = 128 behind: outside the window.
        assert_eq!(rx.decrypt(b"m", &frames[72]), Err(Error::Replay));
        assert_eq!(rx.decrypt(b"m", &frames[73]).unwrap(), [73]);
        assert_eq!(rx.decrypt(b"m", &frames[199]).unwrap(), [199]);
        assert_eq!(rx.decrypt(b"m", &frames[199]), Err(Error::Replay));
        // A forged frame with a fresh counter does not move the window.
        let mut forged = frames[299].clone();
        let last = forged.len() - 1;
        forged[last] ^= 1;
        assert_eq!(rx.decrypt(b"m", &forged), Err(Error::Decrypt));
        assert_eq!(rx.decrypt(b"m", &frames[150]).unwrap(), [150]);
        assert_eq!(rx.decrypt(b"m", &frames[299]).unwrap(), [(299 % 256) as u8]);
    }

    #[test]
    fn decrypt_with_new_key_keeps_only_authentic_keys() {
        let base = [4u8; 32];
        let mut tx = Context::new();
        tx.add_encrypt_key(0x77, &base).unwrap();
        let frame = tx.encrypt(0x77, b"", b"hi").unwrap();
        let mut rx = Context::new();
        assert_eq!(
            rx.decrypt_with_new_key(&[5u8; 32], b"", &frame),
            Err(Error::Decrypt)
        );
        assert!(rx.is_empty());
        assert_eq!(rx.decrypt_with_new_key(&base, b"", &frame).unwrap(), b"hi");
        assert_eq!(rx.len(), 1);
        assert_eq!(rx.decrypt(b"", &frame), Err(Error::Replay));
    }
}
