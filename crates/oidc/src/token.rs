//! The token endpoint ([RFC 6749] §4.1.3, §6; [RFC 8628] §3.4) and the device authorization
//! endpoint ([RFC 8628] §3.1) as request bodies and parsed answers.
//!
//! - Every token request goes with a DPoP proof ([RFC 9449] §5); the answer must say
//!   `token_type` `DPoP` – a Bearer token is refused, it would not be bound to our key.
//! - `use_dpop_nonce` (§8) asks to repeat the request with the server's nonce;
//!   `authorization_pending` and `slow_down` (RFC 8628 §3.5) keep the device grant polling.
//! - Refresh tokens rotate ([RFC 9700] §4.14.2): a new one in the answer replaces the old.
//! - Answers are at most 64 KiB; tokens are kept in zeroized memory and never printed.
//!
//! [RFC 6749]: https://www.rfc-editor.org/rfc/rfc6749
//! [RFC 8628]: https://www.rfc-editor.org/rfc/rfc8628
//! [RFC 9449]: https://www.rfc-editor.org/rfc/rfc9449
//! [RFC 9700]: https://www.rfc-editor.org/rfc/rfc9700

use crate::secret_json::{self, Field, Fields};
use crate::{authorize::printable, b64, Error};
use zeroize::Zeroizing;

/// The largest answer read.
pub const MAX_ANSWER: usize = 64 * 1024;
/// When the provider does not say how long a token lives (`expires_in` is only recommended,
/// RFC 6749 §5.1), we assume five minutes (inference: short, so we renew early rather than late).
pub const DEFAULT_LIFETIME: u64 = 300;
/// The longest token we take (the CommSCraft Core accepts 8 KiB).
pub const MAX_TOKEN: usize = 8 * 1024;
/// RFC 8628 §3.2: polling interval when the provider names none; `slow_down` adds 5 s (§3.5).
pub const DEFAULT_INTERVAL: u64 = 5;

/// Tokens of a sign-in.
pub struct Tokens {
    /// The access token, wiped when dropped.
    pub access: Zeroizing<String>,
    /// The refresh token, if one was given.
    pub refresh: Option<Zeroizing<String>>,
    /// Unix seconds.
    pub expires_at: u64,
}

impl std::fmt::Debug for Tokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tokens")
            .field("expires_at", &self.expires_at)
            .field("refresh", &self.refresh.is_some())
            .finish_non_exhaustive()
    }
}

/// What the token endpoint said.
#[derive(Debug)]
pub enum Answer {
    /// The tokens.
    Tokens(Tokens),
    /// Repeat with this nonce (RFC 9449 §8).
    UseNonce(String),
    /// Device grant: not yet (RFC 8628 §3.5).
    Pending,
    /// Device grant: wait 5 s longer between polls.
    SlowDown,
}

/// Authorization code exchange (RFC 6749 §4.1.3, RFC 7636 §4.5).
pub fn code_request(
    code: &str,
    redirect_uri: &str,
    client_id: &str,
    verifier: &str,
) -> Zeroizing<String> {
    Zeroizing::new(b64::form(&[
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("client_id", client_id),
        ("code_verifier", verifier),
    ]))
}

/// Refresh (RFC 6749 §6).
pub fn refresh_request(refresh: &str, client_id: &str) -> Zeroizing<String> {
    Zeroizing::new(b64::form(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh),
        ("client_id", client_id),
    ]))
}

/// Device authorization request (RFC 8628 §3.1) with a PKCE challenge. RFC 8628 does not name
/// PKCE; providers that enforce PKCE for a client may ask for it here too, and
/// a provider without it ignores the parameters (RFC 6749 §3.1, §3.2: unknown parameters are
/// ignored). Inference: it also binds the device code to this client instance.
pub fn device_request(client_id: &str, scope: &str, challenge: &str) -> String {
    b64::form(&[
        ("client_id", client_id),
        ("scope", scope),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
    ])
}

/// Device access token request (RFC 8628 §3.4) with the PKCE verifier.
pub fn device_token_request(
    device_code: &str,
    client_id: &str,
    verifier: &str,
) -> Zeroizing<String> {
    Zeroizing::new(b64::form(&[
        ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
        ("device_code", device_code),
        ("client_id", client_id),
        ("code_verifier", verifier),
    ]))
}

/// The fields of an answer the client reads; every other one (an `id_token` included) is
/// skipped without a copy (`secret_json`).
const TOKEN_FIELDS: &[&str] = &[
    "error",
    "token_type",
    "access_token",
    "refresh_token",
    "expires_in",
];
const DEVICE_FIELDS: &[&str] = &[
    "error",
    "device_code",
    "user_code",
    "verification_uri",
    "verification_uri_complete",
    "expires_in",
    "interval",
];

fn json(body: &[u8], names: &'static [&'static str]) -> Result<Fields, Error> {
    if body.len() > MAX_ANSWER {
        return Err(Error::TooLarge);
    }
    secret_json::fields(body, names)
}

/// A token text: printable ASCII, bounded (RFC 6749 Appendix A.12 allows VSCHAR). The
/// zeroized text of the answer is moved, not copied.
fn token_text(v: Option<Field>, max: usize) -> Result<Zeroizing<String>, Error> {
    let Some(Field::Text(s)) = v else {
        return Err(Error::Malformed);
    };
    if s.is_empty() || s.len() > max || !s.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Error::Malformed);
    }
    Ok(s)
}

/// Parses a token endpoint answer: HTTP `status`, `nonce` from a `DPoP-Nonce` header, at `now`.
pub fn parse(status: u16, nonce: Option<&str>, body: &[u8], now: u64) -> Result<Answer, Error> {
    let mut doc = json(body, TOKEN_FIELDS)?;
    if status != 200 {
        let code = doc.text("error").unwrap_or_default();
        return match code {
            "use_dpop_nonce" => {
                let n = nonce
                    .filter(|n| {
                        !n.is_empty() && n.len() <= 512 && n.bytes().all(|b| b.is_ascii_graphic())
                    })
                    .ok_or(Error::Malformed)?;
                Ok(Answer::UseNonce(n.to_string()))
            }
            "authorization_pending" => Ok(Answer::Pending),
            "slow_down" => Ok(Answer::SlowDown),
            "" => Err(Error::Http(status)),
            c => Err(Error::Provider(printable(c))),
        };
    }
    let kind = doc.text("token_type").unwrap_or_default();
    if !kind.eq_ignore_ascii_case("DPoP") {
        return Err(Error::NotBound);
    }
    if doc
        .text("access_token")
        .is_some_and(|s| s.len() > MAX_TOKEN)
    {
        return Err(Error::TokenTooLarge);
    }
    let access = token_text(doc.take("access_token"), MAX_TOKEN)?;
    let refresh = match doc.take("refresh_token") {
        None | Some(Field::Null) => None,
        v => Some(token_text(v, MAX_ANSWER)?),
    };
    let lifetime = match doc.get("expires_in") {
        None => DEFAULT_LIFETIME,
        Some(_) => doc
            .uint("expires_in")
            .filter(|s| (1..=366 * 86_400).contains(s))
            .ok_or(Error::Malformed)?,
    };
    Ok(Answer::Tokens(Tokens {
        access,
        refresh,
        expires_at: now.saturating_add(lifetime),
    }))
}

/// The device authorization answer (RFC 8628 §3.2).
#[derive(Clone, PartialEq, Eq)]
pub struct Device {
    /// The device code, wiped when dropped.
    pub device_code: Zeroizing<String>,
    /// The code the user enters.
    pub user_code: String,
    /// Where the user enters it.
    pub verification_uri: String,
    /// The same with the code filled in, if given.
    pub verification_uri_complete: Option<String>,
    /// When the codes expire (Unix seconds).
    pub expires_at: u64,
    /// Seconds to wait between two polls.
    pub interval: u64,
}

impl std::fmt::Debug for Device {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Device")
            .field("user_code", &self.user_code)
            .field("verification_uri", &self.verification_uri)
            .field("expires_at", &self.expires_at)
            .field("interval", &self.interval)
            .finish_non_exhaustive()
    }
}

/// Reads the device authorization answer (RFC 8628 §3.2) with its HTTP status.
pub fn parse_device(status: u16, body: &[u8], now: u64) -> Result<Device, Error> {
    let mut doc = json(body, DEVICE_FIELDS)?;
    if status != 200 {
        let code = doc.text("error").unwrap_or_default();
        return Err(if code.is_empty() {
            Error::Http(status)
        } else {
            Error::Provider(printable(code))
        });
    }
    let s = |k: &str| doc.text(k);
    let uri = |k: &str| -> Result<Option<String>, Error> {
        match doc.get(k) {
            Some(Field::Text(_)) => {}
            None => return Ok(None),
            Some(_) => return Err(Error::NotHttps),
        }
        match s(k) {
            None => Ok(None),
            Some(u) if crate::metadata::https_url(u) => Ok(Some(u.to_string())),
            Some(_) => Err(Error::NotHttps),
        }
    };
    let user_code = s("user_code")
        .filter(|c| !c.is_empty() && c.len() <= 64 && c.bytes().all(|b| b.is_ascii_graphic()))
        .ok_or(Error::Malformed)?;
    let user_code = user_code.to_string();
    let lifetime = doc
        .uint("expires_in")
        .filter(|s| (1..=86_400).contains(s))
        .ok_or(Error::Malformed)?;
    let interval = match doc.get("interval") {
        None => DEFAULT_INTERVAL,
        Some(_) => doc
            .uint("interval")
            .filter(|s| (1..=300).contains(s))
            .ok_or(Error::Malformed)?,
    };
    let verification_uri = uri("verification_uri")?.ok_or(Error::Malformed)?;
    let verification_uri_complete = uri("verification_uri_complete")?;
    Ok(Device {
        device_code: token_text(doc.take("device_code"), 4096)?,
        user_code,
        verification_uri,
        verification_uri_complete,
        expires_at: now.saturating_add(lifetime),
        interval,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;

    #[test]
    fn requests_are_form_encoded() {
        assert_eq!(
            code_request("c d", "http://127.0.0.1:1/callback", "cid", "v").as_str(),
            "grant_type=authorization_code&code=c+d&redirect_uri=http%3A%2F%2F127.0.0.1%3A1%2Fcallback&client_id=cid&code_verifier=v"
        );
        assert_eq!(
            refresh_request("r", "cid").as_str(),
            "grant_type=refresh_token&refresh_token=r&client_id=cid"
        );
        assert_eq!(
            device_request("cid", "openid sip", "ch"),
            "client_id=cid&scope=openid+sip&code_challenge=ch&code_challenge_method=S256"
        );
        let t = device_token_request("d", "cid", "v");
        assert!(
            t.contains("urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code")
                && t.ends_with("&code_verifier=v")
        );
    }

    #[test]
    fn dpop_tokens_are_taken_and_bearer_tokens_refused() {
        let ok = parse(200, None, br#"{"access_token":"at.x.y","token_type":"DPoP","expires_in":300,"refresh_token":"rt"}"#, 1000).unwrap();
        let Answer::Tokens(t) = ok else { panic!() };
        assert_eq!(
            (
                t.access.as_str(),
                t.refresh.as_deref().map(|r| r.as_str()),
                t.expires_at
            ),
            ("at.x.y", Some("rt"), 1300)
        );
        assert!(!format!("{t:?}").contains("at.x.y") && !format!("{t:?}").contains("\"rt\""));
        let Answer::Tokens(t) =
            parse(200, None, br#"{"access_token":"a","token_type":"dpop"}"#, 0).unwrap()
        else {
            panic!()
        };
        assert_eq!(t.expires_at, DEFAULT_LIFETIME);
        assert_eq!(
            parse(
                200,
                None,
                br#"{"access_token":"a","token_type":"Bearer"}"#,
                0
            )
            .unwrap_err(),
            Error::NotBound
        );
        assert_eq!(
            parse(200, None, br#"{"token_type":"DPoP"}"#, 0).unwrap_err(),
            Error::Malformed
        );
        assert_eq!(
            parse(
                200,
                None,
                br#"{"access_token":"a b","token_type":"DPoP"}"#,
                0
            )
            .unwrap_err(),
            Error::Malformed
        );
        assert_eq!(
            parse(
                200,
                None,
                br#"{"access_token":"a","token_type":"DPoP","expires_in":0}"#,
                0
            )
            .unwrap_err(),
            Error::Malformed
        );
        let big = format!(
            r#"{{"access_token":"{}","token_type":"DPoP"}}"#,
            "a".repeat(MAX_TOKEN + 1)
        );
        assert_eq!(
            parse(200, None, big.as_bytes(), 0).unwrap_err(),
            Error::TokenTooLarge
        );
        let edge = format!(
            r#"{{"access_token":"{}","token_type":"DPoP"}}"#,
            "a".repeat(MAX_TOKEN)
        );
        assert!(parse(200, None, edge.as_bytes(), 0).is_ok());
        assert_eq!(
            parse(200, None, &vec![b' '; MAX_ANSWER + 1], 0).unwrap_err(),
            Error::TooLarge
        );
    }

    #[test]
    fn errors_nonces_and_polling() {
        assert!(
            matches!(parse(400, Some("n1"), br#"{"error":"use_dpop_nonce"}"#, 0), Ok(Answer::UseNonce(n)) if n == "n1")
        );
        assert_eq!(
            parse(400, None, br#"{"error":"use_dpop_nonce"}"#, 0).unwrap_err(),
            Error::Malformed
        );
        assert_eq!(
            parse(400, Some("bad nonce"), br#"{"error":"use_dpop_nonce"}"#, 0).unwrap_err(),
            Error::Malformed
        );
        assert!(matches!(
            parse(400, None, br#"{"error":"authorization_pending"}"#, 0),
            Ok(Answer::Pending)
        ));
        assert!(matches!(
            parse(400, None, br#"{"error":"slow_down"}"#, 0),
            Ok(Answer::SlowDown)
        ));
        assert_eq!(
            parse(400, None, br#"{"error":"invalid_grant\n"}"#, 0).unwrap_err(),
            Error::Provider("invalid_grant".into())
        );
        assert_eq!(parse(502, None, b"{}", 0).unwrap_err(), Error::Http(502));
    }

    #[test]
    fn device_answers() {
        let d = parse_device(
            200,
            br#"{"device_code":"dc","user_code":"WDJB-MJHT","verification_uri":"https://idp.contoso.test/device",
                 "verification_uri_complete":"https://idp.contoso.test/device?user_code=WDJB-MJHT","expires_in":1800}"#,
            100,
        )
        .unwrap();
        assert_eq!(
            (d.user_code.as_str(), d.expires_at, d.interval),
            ("WDJB-MJHT", 1900, DEFAULT_INTERVAL)
        );
        assert!(!format!("{d:?}").contains("\"dc\""));
        assert_eq!(
            parse_device(200, br#"{"device_code":"d","user_code":"U","verification_uri":"http://x.test","expires_in":60}"#, 0).unwrap_err(),
            Error::NotHttps
        );
        assert_eq!(
            parse_device(200, br#"{"device_code":"d","user_code":"U","verification_uri":"https://x.test","expires_in":60,"interval":0}"#, 0).unwrap_err(),
            Error::Malformed
        );
        assert_eq!(
            parse_device(400, br#"{"error":"invalid_client"}"#, 0).unwrap_err(),
            Error::Provider("invalid_client".into())
        );
    }

    /// Issue #486: only the fields the client needs are read; an `id_token` (or anything
    /// else) is skipped, an escaped token is decoded, a field given twice is refused, and the
    /// device grant reads its secret the same way.
    #[test]
    fn answers_are_read_field_by_field() {
        let body = br#"{"id_token":"id.secret","access_token":"a\/b","token_type":"DPoP","refresh_token":null,"x":{"y":[1,"z"]}}"#;
        let Answer::Tokens(t) = parse(200, None, body, 0).unwrap() else {
            panic!()
        };
        assert_eq!((t.access.as_str(), t.refresh.is_none()), ("a/b", true));
        for twice in [
            &br#"{"access_token":"a","access_token":"b","token_type":"DPoP"}"#[..],
            br#"{"access_token":"a","token_type":"DPoP","token_type":"DPoP"}"#,
        ] {
            assert_eq!(parse(200, None, twice, 0).unwrap_err(), Error::Malformed);
        }
        // A refresh token that is not text, an expiry that is not a number.
        for bad in [
            &br#"{"access_token":"a","token_type":"DPoP","refresh_token":7}"#[..],
            br#"{"access_token":"a","token_type":"DPoP","expires_in":"60"}"#,
            br#"{"access_token":"a","token_type":"DPoP","expires_in":-1}"#,
        ] {
            assert_eq!(parse(200, None, bad, 0).unwrap_err(), Error::Malformed);
        }
        let d = parse_device(
            200,
            br#"{"device_code":"dc","user_code":"U-1","verification_uri":"https://idp.contoso.test/d","expires_in":60,"extra":"x"}"#,
            0,
        )
        .unwrap();
        assert_eq!(
            (d.device_code.as_str(), d.interval),
            ("dc", DEFAULT_INTERVAL)
        );
        assert_eq!(
            parse_device(
                200,
                br#"{"device_code":"dc","user_code":"U-1","verification_uri":7,"expires_in":60}"#,
                0
            )
            .unwrap_err(),
            Error::NotHttps
        );
    }
}
