//! What a member keeps between sessions, as one file (sans I/O; the client writes it 0600):
//! its composite key pair, its credential, the Core keys it trusts and the pinned contacts.

use commscraft_mls_suite::credential::{self, PinStore, FINGERPRINT_LEN};
use commscraft_mls_suite::hybrid_sig;
use zeroize::Zeroizing;

use crate::wire::MAX_CORE_KEYS;
use crate::Error;

const VERSION: u8 = 1;
/// Pinned contacts kept, at most (oldest entries beyond are not written).
pub const MAX_PINS: usize = 10_000;
const MAX_PIN_URI: usize = credential::MAX_URI_LEN;
/// Upper bound for a stored file.
pub const MAX_FILE: usize = 1
    + 4
    + hybrid_sig::SECRET_KEY_LEN
    + 4
    + hybrid_sig::PUBLIC_KEY_LEN
    + 4
    + credential::MAX_LEN
    + 4
    + MAX_CORE_KEYS * (4 + hybrid_sig::PUBLIC_KEY_LEN)
    + 4
    + MAX_PINS * (4 + MAX_PIN_URI + FINGERPRINT_LEN);

/// A member's state.
pub struct Member {
    /// The composite secret key, wiped when dropped.
    pub secret: Zeroizing<Vec<u8>>,
    /// The composite public key.
    pub public: Vec<u8>,
    /// The credential, if the Core issued one (empty: none yet).
    pub credential: Vec<u8>,
    /// The Core keys it trusts.
    pub core_keys: Vec<Vec<u8>>,
    /// The pinned contacts.
    pub pins: PinStore,
}

impl std::fmt::Debug for Member {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Member")
            .field("key", &credential::fingerprint(&self.public))
            .field("credential", &!self.credential.is_empty())
            .field("core_keys", &self.core_keys.len())
            .finish_non_exhaustive()
    }
}

fn put(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

fn take<'a>(data: &mut &'a [u8], n: usize) -> Result<&'a [u8], Error> {
    let (h, r) = data.split_at_checked(n).ok_or(Error::Malformed)?;
    *data = r;
    Ok(h)
}

fn count(data: &mut &[u8], max: usize) -> Result<usize, Error> {
    let mut a = [0u8; 4];
    a.copy_from_slice(take(data, 4)?);
    let n = usize::try_from(u32::from_be_bytes(a)).map_err(|_| Error::Malformed)?;
    if n > max {
        return Err(Error::Malformed);
    }
    Ok(n)
}

fn get<'a>(data: &mut &'a [u8], max: usize) -> Result<&'a [u8], Error> {
    let n = count(data, max)?;
    take(data, n)
}

impl Member {
    /// A new member with a fresh key pair and nothing else.
    pub fn generate() -> Result<Self, Error> {
        let (secret, public) = hybrid_sig::generate().map_err(|_| Error::Crypto)?;
        Ok(Self {
            secret,
            public,
            credential: Vec::new(),
            core_keys: Vec::new(),
            pins: PinStore::new(),
        })
    }

    /// The file's content (wiped when dropped).
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(vec![VERSION]);
        put(&mut out, &self.secret);
        put(&mut out, &self.public);
        put(&mut out, &self.credential);
        out.extend_from_slice(&(self.core_keys.len() as u32).to_be_bytes());
        for k in &self.core_keys {
            put(&mut out, k);
        }
        let pins: Vec<_> = self.pins.entries().take(MAX_PINS).collect();
        out.extend_from_slice(&(pins.len() as u32).to_be_bytes());
        for (uri, fp) in pins {
            put(&mut out, uri.as_bytes());
            out.extend_from_slice(fp);
        }
        out
    }

    /// Reads a stored member; the key pair must match.
    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        if data.len() > MAX_FILE || take(&mut data, 1)? != [VERSION] {
            return Err(Error::Malformed);
        }
        let d = &mut data;
        let secret = Zeroizing::new(get(d, hybrid_sig::SECRET_KEY_LEN)?.to_vec());
        let public = get(d, hybrid_sig::PUBLIC_KEY_LEN)?.to_vec();
        if hybrid_sig::derive_public(&secret).ok().as_deref() != Some(&public[..]) {
            return Err(Error::Malformed);
        }
        let credential = get(d, credential::MAX_LEN)?.to_vec();
        let n = count(d, MAX_CORE_KEYS)?;
        let core_keys = (0..n)
            .map(|_| get(d, hybrid_sig::PUBLIC_KEY_LEN).map(<[u8]>::to_vec))
            .collect::<Result<Vec<_>, _>>()?;
        let n = count(d, MAX_PINS)?;
        let mut pins = PinStore::new();
        for _ in 0..n {
            let uri = std::str::from_utf8(get(d, MAX_PIN_URI)?).map_err(|_| Error::Malformed)?;
            let mut fp = [0u8; FINGERPRINT_LEN];
            fp.copy_from_slice(take(d, FINGERPRINT_LEN)?);
            pins.insert(uri.to_owned(), fp);
        }
        if !data.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(Self {
            secret,
            public,
            credential,
            core_keys,
            pins,
        })
    }

    /// The credential is there and valid for `sip_uri` until at least `until`.
    pub fn credential_valid(&self, sip_uri: &str, now: u64, until: u64) -> bool {
        let Ok(c) = credential::MemberCredential::decode(&self.credential) else {
            return false;
        };
        let signer = self
            .core_keys
            .iter()
            .find(|k| credential::fingerprint(k) == c.issuer);
        signer.is_some_and(|k| c.verify(&self.credential, k, now).is_ok())
            && c.sip_uri.eq_ignore_ascii_case(sip_uri)
            && c.member_key == self.public
            && c.not_after >= until
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::service::{CoreKey, Issuer};
    use crate::wire::CredentialRequest;

    #[test]
    fn a_member_round_trips_and_checks_its_credential() {
        let mut m = Member::generate().unwrap();
        assert!(!m.credential_valid("sip:a@example.com", 1_800_000_000, 1_800_000_000));
        let issuer = Issuer::new(CoreKey::from_root(&[5; 32]).unwrap(), vec![]).unwrap();
        let req = CredentialRequest::new("sip:a@example.com", &m.secret, &m.public)
            .unwrap()
            .encode();
        let resp = issuer
            .issue("sip:a@example.com", &req, 1_800_000_000)
            .unwrap();
        m.credential = resp.credential;
        m.core_keys = resp.core_keys;
        m.pins.accept("sip:b@example.com", &m.public.clone());
        let back = Member::decode(&m.encode()).unwrap();
        assert_eq!(*back.secret, *m.secret);
        assert_eq!(back.pins.entries().count(), 1);
        assert!(back.credential_valid("sip:a@example.com", 1_800_000_000, 1_800_000_000 + 3600));
        assert!(!back.credential_valid("sip:b@example.com", 1_800_000_000, 1_800_000_000));
        assert!(!back.credential_valid("sip:a@example.com", 1_800_000_000, 1_900_000_000));
    }

    #[test]
    fn hostile_files_are_refused() {
        let m = Member::generate().unwrap();
        let e = m.encode();
        for cut in [0, 1, 5, 40, e.len() - 1] {
            assert!(Member::decode(&e[..cut]).is_err());
        }
        let mut long = e.to_vec();
        long.push(0);
        assert!(Member::decode(&long).is_err());
        // A public key that does not belong to the secret.
        let other = Member::generate().unwrap();
        let mut mixed = Member::generate().unwrap();
        mixed.public = other.public;
        assert!(Member::decode(&mixed.encode()).is_err());
    }
}
