//! The CommSCraft Core's side of a credential request (SIP SERVICE, [`crate::wire`]).

use commscraft_mls_suite::{credential, hybrid_sig};
use zeroize::Zeroizing;

use crate::wire::{CredentialRequest, CredentialResponse, MAX_CORE_KEYS};
use crate::Error;

/// How long an issued credential is valid: a week, so a member renews it while it signs in and
/// a credential of a removed account runs out soon (RFC 9420 §5.3.2; inference). The
/// credential format allows at most [`credential::MAX_VALIDITY_SECS`].
pub const VALIDITY_SECS: u64 = 7 * 24 * 3600;
/// Clock skew allowed at the start of the validity.
pub const SKEW_SECS: u64 = 300;

/// The Core's credential key, derived from its 256-bit key file.
pub struct CoreKey {
    secret: Zeroizing<Vec<u8>>,
    public: Vec<u8>,
}

impl std::fmt::Debug for CoreKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreKey")
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

impl CoreKey {
    /// The key of the 32-byte root secret `root`.
    pub fn from_root(root: &[u8]) -> Result<Self, Error> {
        let secret = hybrid_sig::from_seed(root).map_err(|_| Error::Crypto)?;
        let public = hybrid_sig::derive_public(&secret).map_err(|_| Error::Crypto)?;
        Ok(Self { secret, public })
    }

    /// The public key members trust.
    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// Its SHA-384 fingerprint (announced in `/.well-known/commscraft`).
    pub fn fingerprint(&self) -> [u8; credential::FINGERPRINT_LEN] {
        credential::fingerprint(&self.public)
    }
}

/// The Core's issuer: the current key signs, the previous ones of a rotation stay trusted
/// until the credentials they signed have run out.
#[derive(Debug)]
pub struct Issuer {
    current: CoreKey,
    previous: Vec<CoreKey>,
}

impl Issuer {
    /// An issuer signing with `current`; `previous` are the keys of a rotation still trusted.
    pub fn new(current: CoreKey, previous: Vec<CoreKey>) -> Result<Self, Error> {
        if previous.len() >= MAX_CORE_KEYS {
            return Err(Error::TooLarge);
        }
        Ok(Self { current, previous })
    }

    /// The fingerprints to announce, the signing key first.
    pub fn fingerprints(&self) -> Vec<[u8; credential::FINGERPRINT_LEN]> {
        std::iter::once(&self.current)
            .chain(&self.previous)
            .map(CoreKey::fingerprint)
            .collect()
    }

    /// Answers a credential request of the user the Core authenticated as `authenticated_uri`:
    /// the proof of possession must hold for that URI; the credential names it in lower case.
    pub fn issue(
        &self,
        authenticated_uri: &str,
        request: &[u8],
        now: u64,
    ) -> Result<CredentialResponse, Error> {
        let uri = authenticated_uri.to_ascii_lowercase();
        let req = CredentialRequest::decode(request)?;
        req.verify(&uri)?;
        let credential = credential::issue(
            &self.current.secret,
            &self.current.public,
            &uri,
            &req.member_key,
            now.saturating_sub(SKEW_SECS),
            now.saturating_add(VALIDITY_SECS),
        )
        .map_err(|_| Error::Proof)?;
        Ok(CredentialResponse {
            credential,
            core_keys: std::iter::once(&self.current)
                .chain(&self.previous)
                .map(|k| k.public.clone())
                .collect(),
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use commscraft_mls_suite::credential::MemberCredential;

    const NOW: u64 = 1_800_000_000;

    #[test]
    fn the_core_issues_only_for_the_authenticated_uri() {
        let issuer = Issuer::new(CoreKey::from_root(&[3u8; 32]).unwrap(), vec![]).unwrap();
        let (sk, pk) = hybrid_sig::generate().unwrap();
        let req = CredentialRequest::new("sip:alice@example.com", &sk, &pk)
            .unwrap()
            .encode();
        let resp = issuer.issue("sip:Alice@Example.com", &req, NOW).unwrap();
        let resp = CredentialResponse::decode(&resp.encode()).unwrap();
        let c = MemberCredential::decode(&resp.credential).unwrap();
        assert_eq!(c.sip_uri, "sip:alice@example.com");
        assert_eq!(c.not_after - c.not_before, VALIDITY_SECS + SKEW_SECS);
        // The client takes it only for its own URI and key, with announced Core keys.
        let fp = issuer.fingerprints();
        let (cred, keys) = resp
            .clone()
            .accept(&fp, "sip:alice@example.com", &pk, NOW)
            .unwrap();
        assert_eq!((cred, keys.len()), (resp.credential.clone(), 1));
        assert_eq!(
            resp.clone()
                .accept(&[[0; 48]], "sip:alice@example.com", &pk, NOW),
            Err(Error::Proof)
        );
        assert_eq!(
            resp.clone().accept(&fp, "sip:bob@example.com", &pk, NOW),
            Err(Error::Proof)
        );
        let (_, other) = hybrid_sig::generate().unwrap();
        assert_eq!(
            resp.clone()
                .accept(&fp, "sip:alice@example.com", &other, NOW),
            Err(Error::Proof)
        );
        assert_eq!(
            resp.accept(&fp, "sip:alice@example.com", &pk, NOW + VALIDITY_SECS + 1),
            Err(Error::Proof)
        );
        // Another authenticated user cannot get a credential with alice's proof.
        assert_eq!(
            issuer
                .issue("sip:mallory@example.com", &req, NOW)
                .unwrap_err(),
            Error::Proof
        );
        assert!(issuer
            .issue("sip:alice@example.com", &req[1..], NOW)
            .is_err());
        assert!(CoreKey::from_root(&[1u8; 16]).is_err());
    }

    #[test]
    fn a_rotation_keeps_the_previous_key_trusted() {
        let old = CoreKey::from_root(&[1u8; 32]).unwrap();
        let old_fp = old.fingerprint();
        let issuer = Issuer::new(CoreKey::from_root(&[2u8; 32]).unwrap(), vec![old]).unwrap();
        let fp = issuer.fingerprints();
        assert_eq!((fp.len(), fp[1]), (2, old_fp));
        let (sk, pk) = hybrid_sig::generate().unwrap();
        let req = CredentialRequest::new("sip:a@example.com", &sk, &pk)
            .unwrap()
            .encode();
        let resp = issuer.issue("sip:a@example.com", &req, NOW).unwrap();
        // Signed with the current key; the client still trusts both.
        let (_, keys) = resp
            .clone()
            .accept(&fp, "sip:a@example.com", &pk, NOW)
            .unwrap();
        assert_eq!(keys.len(), 2);
        // Without the previous key announced, the answer is refused.
        assert!(resp
            .accept(&fp[..1], "sip:a@example.com", &pk, NOW)
            .is_err());
        let many = (0..4)
            .map(|i| CoreKey::from_root(&[i + 10; 32]).unwrap())
            .collect();
        assert!(Issuer::new(CoreKey::from_root(&[9u8; 32]).unwrap(), many).is_err());
    }

    #[test]
    fn hostile_responses_are_refused() {
        let ok = CredentialResponse {
            credential: vec![1, 2],
            core_keys: vec![vec![3]],
        };
        let e = ok.encode();
        assert_eq!(CredentialResponse::decode(&e).unwrap(), ok);
        for cut in 0..e.len() {
            assert!(CredentialResponse::decode(&e[..cut]).is_err());
        }
        let none = CredentialResponse {
            credential: vec![1],
            core_keys: vec![],
        };
        assert!(CredentialResponse::decode(&none.encode()).is_err());
        let five = CredentialResponse {
            credential: vec![1],
            core_keys: vec![vec![1]; 5],
        };
        assert!(CredentialResponse::decode(&five.encode()).is_err());
    }
}
