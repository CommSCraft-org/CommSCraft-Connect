//! Member credentials of end-to-end encrypted conferences: issued by the CommSCraft Core,
//! checked by every member, and pinned per contact.
//!
//! RFC 9420 §5.3.1 leaves the Authentication Service to the application. Here it has two
//! parts:
//!
//! - the CommSCraft Core signs, after the user's authenticated sign-in, a credential binding the
//!   SIP URI to the member's composite ML-DSA-87/ECDSA P-384 key ([`issue`]); members accept a
//!   leaf only if the credential verifies under a trusted Core key, names the leaf's own
//!   signature key and is valid at the time ([`CoreIdentityProvider`]);
//! - because a Core operator could still sign a false key, every client also remembers the key
//!   it saw per contact ([`PinStore`]), warns when it changes, and shows a safety number
//!   ([`safety_number`]) the two people can compare out of band.
//!
//! The credential type is private-use (RFC 9420 §17.5: 0xF000–0xFFFF). Encoding, all integers
//! big-endian, nothing after the signature:
//!
//! ```text
//! version (1) = 1 ‖ issuer = SHA-384(Core public key) (48) ‖ not_before (8) ‖ not_after (8)
//! ‖ uri_len (2) ‖ sip_uri ‖ member_key (hybrid_sig::PUBLIC_KEY_LEN) ‖ sig_len (2) ‖ signature
//! ```
//!
//! The signature is the composite signature of the Core key over every byte before `sig_len`,
//! with the context [`SIGNATURE_CONTEXT`].

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest;
use mls_rs_core::extension::ExtensionList;
use mls_rs_core::identity::{
    Credential, CredentialType, CustomCredential, IdentityProvider, MemberValidationContext,
    SigningIdentity,
};
use mls_rs_core::time::MlsTime;

use crate::{hybrid_sig, Error};

/// The private-use credential type of CommSCraft Core credentials.
pub const CREDENTIAL_TYPE: CredentialType = CredentialType::new(0xF0C5);
/// The format version.
pub const VERSION: u8 = 1;
/// The signature context binding the Core's signature to this use.
pub const SIGNATURE_CONTEXT: &[u8] = b"CommSCraft Core member credential v1";
/// The length of a key fingerprint (SHA-384).
pub const FINGERPRINT_LEN: usize = 48;
/// The longest SIP URI accepted.
pub const MAX_URI_LEN: usize = 256;
/// The longest validity a credential may claim: short lives stand in for revocation
/// (RFC 9420 §5.3.2).
pub const MAX_VALIDITY_SECS: u64 = 31 * 24 * 3600;
/// Longest encoded credential.
pub const MAX_LEN: usize = 1
    + FINGERPRINT_LEN
    + 8
    + 8
    + 2
    + MAX_URI_LEN
    + hybrid_sig::PUBLIC_KEY_LEN
    + 2
    + hybrid_sig::SIGNATURE_MAX_LEN;

/// SHA-384 of a composite public key: the issuer field, the pin and the safety number input.
pub fn fingerprint(public_key: &[u8]) -> [u8; FINGERPRINT_LEN] {
    let mut out = [0u8; FINGERPRINT_LEN];
    out.copy_from_slice(digest::digest(&digest::SHA384, public_key).as_ref());
    out
}

/// A decoded, not yet verified credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberCredential {
    /// Fingerprint of the Core key that signed it.
    pub issuer: [u8; FINGERPRINT_LEN],
    /// Start of validity, seconds since the Unix epoch.
    pub not_before: u64,
    /// End of validity, seconds since the Unix epoch.
    pub not_after: u64,
    /// The member's SIP URI, as `sip:user@domain` in lower case.
    pub sip_uri: String,
    /// The member's composite public key.
    pub member_key: Vec<u8>,
    signed_len: usize,
    signature: Vec<u8>,
}

/// Whether `uri` is a SIP URI as credentials carry it: `sip:`, one `@`, lower-case ASCII
/// letters, digits and `.-_+`, nothing empty.
fn valid_uri(uri: &str) -> bool {
    let Some(rest) = uri.strip_prefix("sip:") else {
        return false;
    };
    let Some((user, domain)) = rest.split_once('@') else {
        return false;
    };
    let ok = |s: &str, extra: &[u8]| {
        !s.is_empty()
            && s.bytes().all(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || b"-.".contains(&b)
                    || extra.contains(&b)
            })
    };
    uri.len() <= MAX_URI_LEN && ok(user, b"_+") && ok(domain, b"") && !domain.contains("..")
}

fn tbs(
    issuer: &[u8; FINGERPRINT_LEN],
    not_before: u64,
    not_after: u64,
    uri: &str,
    key: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + FINGERPRINT_LEN + 18 + uri.len() + key.len());
    out.push(VERSION);
    out.extend_from_slice(issuer);
    out.extend_from_slice(&not_before.to_be_bytes());
    out.extend_from_slice(&not_after.to_be_bytes());
    out.extend_from_slice(&(uri.len() as u16).to_be_bytes());
    out.extend_from_slice(uri.as_bytes());
    out.extend_from_slice(key);
    out
}

/// Issues a credential (CommSCraft Core side): `core_secret` and `core_public` the Core's
/// composite key pair, `member_key` the composite public key the member proved it holds.
pub fn issue(
    core_secret: &[u8],
    core_public: &[u8],
    sip_uri: &str,
    member_key: &[u8],
    not_before: u64,
    not_after: u64,
) -> Result<Vec<u8>, Error> {
    if !valid_uri(sip_uri) || not_after <= not_before || not_after - not_before > MAX_VALIDITY_SECS
    {
        return Err(Error::Credential);
    }
    hybrid_sig::validate_public(member_key)?;
    let mut out = tbs(
        &fingerprint(core_public),
        not_before,
        not_after,
        sip_uri,
        member_key,
    );
    let sig = hybrid_sig::sign(core_secret, &out, SIGNATURE_CONTEXT)?;
    out.extend_from_slice(&(sig.len() as u16).to_be_bytes());
    out.extend_from_slice(&sig);
    Ok(out)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(Error::Credential)?;
        self.0 = rest;
        Ok(head)
    }

    fn u16(&mut self) -> Result<usize, Error> {
        let b = self.take(2)?;
        Ok(usize::from(u16::from_be_bytes([
            *b.first().ok_or(Error::Credential)?,
            *b.get(1).ok_or(Error::Credential)?,
        ])))
    }

    fn u64(&mut self) -> Result<u64, Error> {
        let mut a = [0u8; 8];
        a.copy_from_slice(self.take(8)?);
        Ok(u64::from_be_bytes(a))
    }
}

impl MemberCredential {
    /// Decodes a credential strictly: the version, every length, the URI form and the key
    /// encoding; no byte after the signature.
    pub fn decode(data: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(data);
        if r.take(1)? != [VERSION] {
            return Err(Error::Credential);
        }
        let mut issuer = [0u8; FINGERPRINT_LEN];
        issuer.copy_from_slice(r.take(FINGERPRINT_LEN)?);
        let not_before = r.u64()?;
        let not_after = r.u64()?;
        let uri_len = r.u16()?;
        if uri_len > MAX_URI_LEN {
            return Err(Error::Credential);
        }
        let sip_uri = std::str::from_utf8(r.take(uri_len)?)
            .map_err(|_| Error::Credential)?
            .to_owned();
        if !valid_uri(&sip_uri) {
            return Err(Error::Credential);
        }
        let member_key = r.take(hybrid_sig::PUBLIC_KEY_LEN)?.to_vec();
        hybrid_sig::validate_public(&member_key).map_err(|_| Error::Credential)?;
        let signed_len = data.len() - r.0.len();
        let sig_len = r.u16()?;
        if sig_len > hybrid_sig::SIGNATURE_MAX_LEN {
            return Err(Error::Credential);
        }
        let signature = r.take(sig_len)?.to_vec();
        if !r.0.is_empty() || not_after <= not_before {
            return Err(Error::Credential);
        }
        Ok(Self {
            issuer,
            not_before,
            not_after,
            sip_uri,
            member_key,
            signed_len,
            signature,
        })
    }

    /// Verifies the credential under the trusted Core key `core_public` at `now` (seconds since
    /// the Unix epoch).
    pub fn verify(&self, data: &[u8], core_public: &[u8], now: u64) -> Result<(), Error> {
        if self.issuer != fingerprint(core_public)
            || self.not_after - self.not_before > MAX_VALIDITY_SECS
            || now < self.not_before
            || now > self.not_after
        {
            return Err(Error::Credential);
        }
        let signed = data.get(..self.signed_len).ok_or(Error::Credential)?;
        hybrid_sig::verify(core_public, signed, &self.signature, SIGNATURE_CONTEXT)
            .map_err(|_| Error::Credential)
    }
}

/// The MLS signing identity of a member: the credential and the leaf signature key it names.
pub fn signing_identity(credential: Vec<u8>, member_key: Vec<u8>) -> SigningIdentity {
    SigningIdentity::new(
        Credential::Custom(CustomCredential::new(CREDENTIAL_TYPE, credential)),
        member_key.into(),
    )
}

/// The Authentication Service of a member (RFC 9420 §5.3.1): trusted Core keys, checked for
/// every credential that enters a group.
#[derive(Debug, Clone)]
pub struct CoreIdentityProvider {
    trusted: HashMap<[u8; FINGERPRINT_LEN], Vec<u8>>,
}

impl CoreIdentityProvider {
    /// A provider trusting the given Core public keys (from the signed-in Core, over TLS).
    pub fn new<'a>(core_keys: impl IntoIterator<Item = &'a [u8]>) -> Result<Self, Error> {
        let mut trusted = HashMap::new();
        for k in core_keys {
            hybrid_sig::validate_public(k)?;
            trusted.insert(fingerprint(k), k.to_vec());
        }
        if trusted.is_empty() {
            return Err(Error::Credential);
        }
        Ok(Self { trusted })
    }

    /// Decodes and verifies `identity` at `now`: a credential of [`CREDENTIAL_TYPE`], signed by
    /// a trusted Core key, naming exactly the identity's signature key.
    pub fn check(&self, identity: &SigningIdentity, now: u64) -> Result<MemberCredential, Error> {
        let Credential::Custom(c) = &identity.credential else {
            return Err(Error::Credential);
        };
        if c.credential_type != CREDENTIAL_TYPE {
            return Err(Error::Credential);
        }
        let cred = MemberCredential::decode(&c.data)?;
        let core = self.trusted.get(&cred.issuer).ok_or(Error::Credential)?;
        cred.verify(&c.data, core, now)?;
        if cred.member_key != identity.signature_key.as_bytes() {
            return Err(Error::Credential);
        }
        Ok(cred)
    }

    fn uri(identity: &SigningIdentity) -> Result<String, Error> {
        let Credential::Custom(c) = &identity.credential else {
            return Err(Error::Credential);
        };
        Ok(MemberCredential::decode(&c.data)?.sip_uri)
    }
}

fn seconds(timestamp: Option<MlsTime>) -> u64 {
    timestamp.map_or_else(
        || {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        },
        |t| t.seconds_since_epoch(),
    )
}

impl IdentityProvider for CoreIdentityProvider {
    type Error = Error;

    fn validate_member(
        &self,
        signing_identity: &SigningIdentity,
        timestamp: Option<MlsTime>,
        _context: MemberValidationContext<'_>,
    ) -> Result<(), Error> {
        self.check(signing_identity, seconds(timestamp)).map(|_| ())
    }

    /// External senders are not used: conferences add and remove members by commits of
    /// members only.
    fn validate_external_sender(
        &self,
        _signing_identity: &SigningIdentity,
        _timestamp: Option<MlsTime>,
        _extensions: Option<&ExtensionList>,
    ) -> Result<(), Error> {
        Err(Error::Credential)
    }

    fn identity(
        &self,
        signing_identity: &SigningIdentity,
        _: &ExtensionList,
    ) -> Result<Vec<u8>, Error> {
        Self::uri(signing_identity).map(String::into_bytes)
    }

    /// A successor must carry the same SIP URI (RFC 9420 §5.3.1).
    fn valid_successor(
        &self,
        predecessor: &SigningIdentity,
        successor: &SigningIdentity,
        _: &ExtensionList,
    ) -> Result<bool, Error> {
        Ok(Self::uri(predecessor)? == Self::uri(successor)?)
    }

    fn supported_types(&self) -> Vec<CredentialType> {
        vec![CREDENTIAL_TYPE]
    }
}

/// What a client knows about a contact's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pin {
    /// First key seen for this contact: now remembered.
    New,
    /// The remembered key.
    Same,
    /// Another key than the remembered one: warn, and show the safety number to compare.
    Changed,
}

/// Remembered key fingerprints per SIP URI (trust on first use, then a warning on change).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PinStore {
    pins: HashMap<String, [u8; FINGERPRINT_LEN]>,
}

impl PinStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Compares `member_key` with the key remembered for `sip_uri`; remembers it if none is.
    /// A changed key is not taken over: [`Self::accept`] does that after the user confirmed.
    pub fn observe(&mut self, sip_uri: &str, member_key: &[u8]) -> Pin {
        let fp = fingerprint(member_key);
        match self.pins.get(sip_uri) {
            None => {
                self.pins.insert(sip_uri.to_owned(), fp);
                Pin::New
            }
            Some(old) if *old == fp => Pin::Same,
            Some(_) => Pin::Changed,
        }
    }

    /// Takes `member_key` as the key of `sip_uri` (after the user compared the safety number).
    pub fn accept(&mut self, sip_uri: &str, member_key: &[u8]) {
        self.pins
            .insert(sip_uri.to_owned(), fingerprint(member_key));
    }

    /// The remembered pins, for storage.
    pub fn entries(&self) -> impl Iterator<Item = (&str, &[u8; FINGERPRINT_LEN])> {
        self.pins.iter().map(|(k, v)| (k.as_str(), v))
    }

    /// Restores a remembered pin.
    pub fn insert(&mut self, sip_uri: String, fingerprint: [u8; FINGERPRINT_LEN]) {
        self.pins.insert(sip_uri, fingerprint);
    }
}

/// The safety number of two members: 60 digits in 12 groups of five, the same on both sides.
/// Each half comes from SHA-384 over a label, the URI and the key fingerprint; the halves are
/// ordered so both members compute the same string.
pub fn safety_number(uri_a: &str, key_a: &[u8], uri_b: &str, key_b: &[u8]) -> String {
    let half = |uri: &str, key: &[u8]| {
        let mut ctx = digest::Context::new(&digest::SHA384);
        ctx.update(b"CommSCraft safety number v1");
        ctx.update(&(uri.len() as u16).to_be_bytes());
        ctx.update(uri.as_bytes());
        ctx.update(&fingerprint(key));
        let d = ctx.finish();
        // Six 5-digit groups from 40-bit chunks (bias below 2^-23 per group).
        d.as_ref()
            .as_chunks::<5>()
            .0
            .iter()
            .take(6)
            .map(|c| {
                let v = c.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
                format!("{:05}", v % 100_000)
            })
            .collect::<Vec<_>>()
    };
    let (mut a, mut b) = (half(uri_a, key_a), half(uri_b, key_b));
    if (uri_a, key_a) > (uri_b, key_b) {
        std::mem::swap(&mut a, &mut b);
    }
    a.extend(b);
    a.join(" ")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    struct Fixture {
        core_sk: zeroize::Zeroizing<Vec<u8>>,
        core_pk: Vec<u8>,
        member_pk: Vec<u8>,
        cred: Vec<u8>,
    }

    fn fixture() -> Fixture {
        let (core_sk, core_pk) = hybrid_sig::generate().unwrap();
        let (_, member_pk) = hybrid_sig::generate().unwrap();
        let cred = issue(
            &core_sk,
            &core_pk,
            "sip:alice@example.com",
            &member_pk,
            NOW - 10,
            NOW + 86_400,
        )
        .unwrap();
        Fixture {
            core_sk,
            core_pk,
            member_pk,
            cred,
        }
    }

    #[test]
    fn an_issued_credential_verifies() {
        let f = fixture();
        let c = MemberCredential::decode(&f.cred).unwrap();
        assert_eq!(c.sip_uri, "sip:alice@example.com");
        assert_eq!(c.member_key, f.member_pk);
        assert_eq!(c.issuer, fingerprint(&f.core_pk));
        c.verify(&f.cred, &f.core_pk, NOW).unwrap();
        let p = CoreIdentityProvider::new([&f.core_pk[..]]).unwrap();
        let id = signing_identity(f.cred.clone(), f.member_pk.clone());
        assert_eq!(p.check(&id, NOW).unwrap(), c);
        assert_eq!(
            p.identity(&id, &ExtensionList::new()).unwrap(),
            b"sip:alice@example.com"
        );
        assert_eq!(p.supported_types(), vec![CREDENTIAL_TYPE]);
    }

    #[test]
    fn hostile_credentials_are_refused() {
        let f = fixture();
        let p = CoreIdentityProvider::new([&f.core_pk[..]]).unwrap();
        let check = |cred: &[u8], key: &[u8], now| {
            p.check(&signing_identity(cred.to_vec(), key.to_vec()), now)
        };
        // Outside its validity.
        assert_eq!(
            check(&f.cred, &f.member_pk, NOW - 11),
            Err(Error::Credential)
        );
        assert_eq!(
            check(&f.cred, &f.member_pk, NOW + 86_401),
            Err(Error::Credential)
        );
        // Another leaf key than the credential names.
        let (_, other) = hybrid_sig::generate().unwrap();
        assert_eq!(check(&f.cred, &other, NOW), Err(Error::Credential));
        // Signed by an untrusted Core.
        let (rogue_sk, rogue_pk) = hybrid_sig::generate().unwrap();
        let rogue = issue(
            &rogue_sk,
            &rogue_pk,
            "sip:alice@example.com",
            &f.member_pk,
            NOW,
            NOW + 60,
        )
        .unwrap();
        assert_eq!(check(&rogue, &f.member_pk, NOW), Err(Error::Credential));
        // A rogue signature under the trusted issuer's fingerprint.
        let mut forged = rogue.clone();
        forged[1..1 + FINGERPRINT_LEN].copy_from_slice(&fingerprint(&f.core_pk));
        assert_eq!(check(&forged, &f.member_pk, NOW), Err(Error::Credential));
        // Every changed byte, every truncation and a trailing byte.
        for i in (0..f.cred.len()).step_by(37) {
            let mut bad = f.cred.clone();
            bad[i] ^= 1;
            assert!(check(&bad, &f.member_pk, NOW).is_err(), "byte {i}");
        }
        for cut in [0, 1, 49, 65, 80, f.cred.len() - 1] {
            assert!(MemberCredential::decode(&f.cred[..cut]).is_err());
        }
        let mut long = f.cred.clone();
        long.push(0);
        assert!(MemberCredential::decode(&long).is_err());
        // Another credential type, a basic credential.
        let id = SigningIdentity::new(
            Credential::Custom(CustomCredential::new(
                CredentialType::new(0xF0C6),
                f.cred.clone(),
            )),
            f.member_pk.clone().into(),
        );
        assert!(p.check(&id, NOW).is_err());
        let basic = mls_rs_core::identity::BasicCredential::new(b"sip:alice@example.com".to_vec());
        let id = SigningIdentity::new(basic.into_credential(), f.member_pk.clone().into());
        assert!(p.check(&id, NOW).is_err());
        assert!(p.validate_external_sender(&id, None, None).is_err());
        // The Core refuses bad requests.
        for uri in [
            "alice@example.com",
            "sip:Alice@example.com",
            "sip:alice@",
            "sip:@example.com",
            "sip:a@b@c",
            "sip:a@ex..com",
            "sip:a b@example.com",
        ] {
            assert!(
                issue(&f.core_sk, &f.core_pk, uri, &f.member_pk, NOW, NOW + 60).is_err(),
                "{uri}"
            );
        }
        assert!(issue(
            &f.core_sk,
            &f.core_pk,
            "sip:a@example.com",
            &f.member_pk,
            NOW,
            NOW
        )
        .is_err());
        assert!(issue(
            &f.core_sk,
            &f.core_pk,
            "sip:a@example.com",
            &f.member_pk,
            NOW,
            NOW + MAX_VALIDITY_SECS + 1
        )
        .is_err());
        assert!(issue(
            &f.core_sk,
            &f.core_pk,
            "sip:a@example.com",
            &[4u8; 10],
            NOW,
            NOW + 60
        )
        .is_err());
        assert!(CoreIdentityProvider::new(std::iter::empty()).is_err());
    }

    #[test]
    fn a_successor_keeps_the_uri() {
        let f = fixture();
        let p = CoreIdentityProvider::new([&f.core_pk[..]]).unwrap();
        let (_, new_pk) = hybrid_sig::generate().unwrap();
        let same = issue(
            &f.core_sk,
            &f.core_pk,
            "sip:alice@example.com",
            &new_pk,
            NOW,
            NOW + 60,
        )
        .unwrap();
        let other = issue(
            &f.core_sk,
            &f.core_pk,
            "sip:bob@example.com",
            &new_pk,
            NOW,
            NOW + 60,
        )
        .unwrap();
        let ext = ExtensionList::new();
        let old = signing_identity(f.cred.clone(), f.member_pk.clone());
        assert!(p
            .valid_successor(&old, &signing_identity(same, new_pk.clone()), &ext)
            .unwrap());
        assert!(!p
            .valid_successor(&old, &signing_identity(other, new_pk), &ext)
            .unwrap());
    }

    #[test]
    fn pins_warn_on_a_changed_key() {
        let mut pins = PinStore::new();
        let (k1, k2) = ([1u8; 8], [2u8; 8]);
        assert_eq!(pins.observe("sip:bob@example.com", &k1), Pin::New);
        assert_eq!(pins.observe("sip:bob@example.com", &k1), Pin::Same);
        assert_eq!(pins.observe("sip:bob@example.com", &k2), Pin::Changed);
        assert_eq!(pins.observe("sip:bob@example.com", &k2), Pin::Changed);
        pins.accept("sip:bob@example.com", &k2);
        assert_eq!(pins.observe("sip:bob@example.com", &k2), Pin::Same);
        let mut restored = PinStore::new();
        for (u, fp) in pins.entries() {
            restored.insert(u.to_owned(), *fp);
        }
        assert_eq!(restored, pins);
    }

    #[test]
    fn the_safety_number_is_the_same_on_both_sides() {
        let (a, b) = (b"key of alice".as_slice(), b"key of bob".as_slice());
        let ab = safety_number("sip:alice@example.com", a, "sip:bob@example.com", b);
        let ba = safety_number("sip:bob@example.com", b, "sip:alice@example.com", a);
        assert_eq!(ab, ba);
        assert_eq!(ab.len(), 12 * 5 + 11);
        assert!(ab
            .split(' ')
            .all(|g| g.len() == 5 && g.bytes().all(|c| c.is_ascii_digit())));
        assert_ne!(
            ab,
            safety_number(
                "sip:alice@example.com",
                b"another key",
                "sip:bob@example.com",
                b
            )
        );
    }
}
