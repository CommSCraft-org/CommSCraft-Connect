//! Sign-in with an OpenID Connect provider at a CommSCraft Core (sans-I/O: no sockets, no
//! clock, no browser – the caller does the HTTP and hands in the time).
//!
//! The server names its provider in `/.well-known/commscraft` (`auth.oidc`: issuer, client id,
//! scope). The client then
//!
//! 1. reads the provider's metadata ([`metadata`]),
//! 2. gets tokens with the authorization code flow in the system browser, loopback redirect and
//!    PKCE ([`authorize`], RFC 8252, RFC 7636), or with the device grant on the command line
//!    ([`token::parse_device`], RFC 8628),
//! 3. binds them to a device key with DPoP ([`dpop`], RFC 9449),
//! 4. opens the WebSocket with `Authorization: DPoP <token>` and a proof for `GET` and the
//!    `https` form of the WebSocket URL ([`handshake_headers`]),
//! 5. opens a new connection with fresh tokens before the old ones run out ([`renew_at`]) – the
//!    server closes a connection when its token expires.
//!
//! Security by design (`docs/security.md`, rule SR-84): tokens, codes, verifiers and the private
//! key live in zeroized memory and have no printable form; every answer is bounded; only `https`
//! endpoints of the named issuer; tokens must be DPoP-bound.

#![warn(missing_docs)]

pub mod authorize;
pub mod b64;
pub mod dpop;
pub mod metadata;
pub mod pkce;
mod secret_json;
pub mod stored;
pub mod token;

pub use b64::{form, form_decode};

/// Why a document or an answer was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Larger than the limit.
    TooLarge,
    /// Not the document the protocol describes.
    Malformed,
    /// The metadata or an answer names another issuer.
    Issuer,
    /// An endpoint that is not `https`.
    NotHttps,
    /// The provider lacks what we need (`S256`, `ES384`).
    Unsupported(&'static str),
    /// The answer's `state` is not ours.
    State,
    /// The provider's error code (printable, bounded).
    Provider(String),
    /// An HTTP status without an OAuth error.
    Http(u16),
    /// A token that is not DPoP-bound.
    NotBound,
    /// An access token longer than the server takes ([`token::MAX_TOKEN`]).
    TokenTooLarge,
    /// The system's random source or key handling failed.
    Crypto,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge => f.write_str("answer too large"),
            Self::Malformed => f.write_str("malformed answer"),
            Self::Issuer => f.write_str("the answer names another identity provider"),
            Self::NotHttps => f.write_str("an endpoint of the identity provider is not https"),
            Self::Unsupported(what) => write!(f, "the identity provider does not support {what}"),
            Self::State => f.write_str("the sign-in answer does not belong to this sign-in"),
            Self::Provider(code) => write!(f, "the identity provider refused: {code}"),
            Self::Http(s) => write!(f, "the identity provider answered HTTP {s}"),
            Self::NotBound => f.write_str("the identity provider issued a token not bound to this device"),
            Self::TokenTooLarge => f.write_str("the identity provider issued an access token larger than 8 KiB (the server takes no more)"),
            Self::Crypto => f.write_str("key handling failed"),
        }
    }
}

impl std::error::Error for Error {}

/// `N` octets from the system's random source.
pub fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut b = [0u8; N];
    aws_lc_rs::rand::fill(&mut b).map_err(|_| Error::Crypto)?;
    Ok(b)
}

/// The two headers of the WebSocket handshake ([RFC 9449] §7.1): `Authorization` and `DPoP`.
///
/// [RFC 9449]: https://www.rfc-editor.org/rfc/rfc9449
pub fn handshake_headers(
    key: &dpop::DeviceKey,
    access_token: &str,
    websocket_url: &str,
    now: u64,
) -> Result<[(&'static str, zeroize::Zeroizing<String>); 2], Error> {
    let proof = key.proof(&dpop::ProofFor {
        method: "GET",
        uri: websocket_url,
        now,
        access_token: Some(access_token),
        nonce: None,
    })?;
    Ok([
        ("authorization", authorization(access_token)),
        ("dpop", zeroize::Zeroizing::new(proof)),
    ])
}

/// `DPoP <token>` for an `Authorization` header, built in zeroized memory reserved up front
/// (`format!` may reallocate and leave a copy behind; issue #486).
pub fn authorization(access_token: &str) -> zeroize::Zeroizing<String> {
    let mut v = zeroize::Zeroizing::new(String::with_capacity(5 + access_token.len()));
    v.push_str("DPoP ");
    v.push_str(access_token);
    v
}

/// When to open the next connection with fresh tokens: a fifth of the lifetime before the end,
/// at least 60 s and at most 10 minutes before it (inference: enough for a refresh and a new
/// registration, even on a slow network), never before `now`.
pub fn renew_at(issued: u64, expires_at: u64, now: u64) -> u64 {
    let lifetime = expires_at.saturating_sub(issued);
    let margin = (lifetime / 5).clamp(60, 600);
    expires_at.saturating_sub(margin).max(now)
}

/// The `error` of a `WWW-Authenticate: DPoP …` answer (RFC 9449 §7.1, RFC 6750 §3), if any.
pub fn challenge_error(www_authenticate: &str) -> Option<String> {
    let rest = www_authenticate.trim().strip_prefix("DPoP")?;
    let i = rest.find("error=\"")?;
    let v = rest.get(i + 7..)?;
    let end = v.find('"')?;
    Some(authorize::printable(v.get(..end)?))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn handshake_headers_name_the_token_and_a_proof_for_the_websocket() {
        let k = dpop::DeviceKey::generate().unwrap();
        let [a, d] = handshake_headers(&k, "at.b.c", "wss://pool.contoso.test/sip", 5).unwrap();
        assert_eq!((a.0, a.1.as_str()), ("authorization", "DPoP at.b.c"));
        assert_eq!(d.0, "dpop");
        let claims = b64::decode(d.1.split('.').nth(1).unwrap()).unwrap();
        let c: serde_json::Value = serde_json::from_slice(&claims).unwrap();
        assert_eq!(c["htu"], "https://pool.contoso.test/sip");
        assert_eq!(c["ath"], dpop::ath("at.b.c"));
    }

    #[test]
    fn renewal_comes_early_enough() {
        assert_eq!(renew_at(0, 300, 0), 240); // 5 min token: 60 s before
        assert_eq!(renew_at(0, 3600, 0), 3000); // 1 h: a fifth is 12 min, capped at 10 min
        assert_eq!(renew_at(0, 36_000, 0), 35_400); // 10 h: 10 min before
        assert_eq!(renew_at(0, 30, 10), 10); // shorter than the margin: now
    }

    #[test]
    fn challenge_errors() {
        assert_eq!(
            challenge_error(r#"DPoP algs="ES256 PS256", error="invalid_token""#).as_deref(),
            Some("invalid_token")
        );
        assert_eq!(challenge_error(r#"DPoP algs="ES256""#), None);
        assert_eq!(challenge_error(r#"Bearer error="invalid_token""#), None);
    }
}
