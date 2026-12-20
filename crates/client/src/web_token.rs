//! SR-84: after a sign-in at a CommsCraft server's identity provider, the server's address book
//! services (MS-DLX search and expansion, MS-ABS files, directory photos) take the same
//! DPoP-bound access token: `Authorization: DPoP <token>` and a fresh `DPoP` proof for the
//! request's method and URL without query ([RFC 9449] §4.2, §7.1).
//!
//! Security by design: the token goes only to hosts of the user's SIP domain (the server's own
//! services), over verified TLS; a proof is made per request and is useless for any other URL or
//! method; token and key are zeroized when replaced or cleared, never logged.
//!
//! [RFC 9449]: https://www.rfc-editor.org/rfc/rfc9449

use std::sync::Mutex;
use zeroize::Zeroizing;

struct Current {
    access: Zeroizing<String>,
    /// The device key (PKCS#8); a key object is made from it per proof.
    pkcs8: Zeroizing<Vec<u8>>,
    /// The user's SIP domain, lower case.
    domain: String,
}

static CURRENT: Mutex<Option<Current>> = Mutex::new(None);

/// The `Authorization` and `DPoP` values of one request.
pub type Credentials = (Zeroizing<String>, Zeroizing<String>);

/// One request with extra headers and an `Authorization` step.
pub type SendWith<'a> = dyn FnMut(
        &[(&str, &str)],
        &mut commscraft_net::http::Authorize<'_>,
    ) -> Result<commscraft_net::http::HttpResponse, commscraft_net::NetError>
    + 'a;

/// The access token of the current sign-in (after each renewal) for the services of the SIP
/// domain of `account` (`sip:user@domain`, or the domain itself).
pub fn set(access: &str, key: &commscraft_oidc::dpop::DeviceKey, account: &str) {
    let domain = account.rsplit('@').next().unwrap_or_default();
    if let Ok(mut c) = CURRENT.lock() {
        *c = Some(Current {
            access: Zeroizing::new(access.to_string()),
            pkcs8: Zeroizing::new(key.pkcs8().to_vec()),
            domain: domain.trim_end_matches('.').to_ascii_lowercase(),
        });
    }
}

/// Clears the token when dropped (the end of a session).
pub struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        clear();
    }
}

/// The sign-in ended: no token any more.
pub fn clear() {
    if let Ok(mut c) = CURRENT.lock() {
        *c = None;
    }
}

/// The host is the domain or below it.
fn in_domain(host: &str, domain: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    !domain.is_empty()
        && (host == domain
            || host
                .strip_suffix(domain)
                .is_some_and(|rest| rest.ends_with('.')))
}

/// The target URI of a proof: scheme, host, port (left out when 443) and path, no query or
/// fragment (RFC 9449 §4.2).
fn target(url: &commscraft_url::HttpsUrl) -> String {
    let path = url.path.split(['?', '#']).next().unwrap_or("/");
    if url.port == 443 {
        format!("https://{}{path}", url.host)
    } else {
        format!("https://{}:{}{path}", url.host, url.port)
    }
}

/// The `Authorization` and `DPoP` values for one request, when signed in with a token and the
/// host belongs to the user's SIP domain; `None` otherwise (the caller signs in as before).
pub fn headers(
    method: &str,
    url: &commscraft_url::HttpsUrl,
    now: u64,
) -> Option<Result<Credentials, String>> {
    let c = CURRENT.lock().ok()?;
    let c = c.as_ref()?;
    if !in_domain(&url.host, &c.domain) {
        return None;
    }
    let made = commscraft_oidc::dpop::DeviceKey::from_pkcs8(&c.pkcs8)
        .and_then(|key| {
            key.proof(&commscraft_oidc::dpop::ProofFor {
                method,
                uri: &target(url),
                now,
                access_token: Some(&c.access),
                nonce: None,
            })
        })
        .map(|proof| {
            (
                Zeroizing::new(format!("DPoP {}", c.access.as_str())),
                Zeroizing::new(proof),
            )
        })
        .map_err(|e| e.to_string());
    Some(made)
}

/// One request with the token: `send` gets the extra `DPoP` header and the `Authorization`
/// step; a second challenge (the token refused) ends it with an error, no other scheme follows.
pub fn send_with(
    method: &str,
    url: &commscraft_url::HttpsUrl,
    send: &mut SendWith<'_>,
) -> Option<Result<commscraft_net::http::HttpResponse, String>> {
    let (authorization, proof) = match headers(method, url, crate::signin::now())? {
        Ok(h) => h,
        Err(e) => return Some(Err(format!("sign-in token: {e}"))),
    };
    let mut auth = |challenge: Option<&str>, _cert: Option<&[u8]>| match challenge {
        None => Ok(authorization.to_string()),
        Some(_) => Err(commscraft_net::NetError::Io(std::io::Error::other(
            "the server refused the sign-in token",
        ))),
    };
    Some(send(&[("DPoP", proof.as_str())], &mut auth).map_err(|e| e.to_string()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    fn url(s: &str) -> commscraft_url::HttpsUrl {
        commscraft_url::parse_https(s).unwrap()
    }

    /// SR-84: the token goes only to the user's SIP domain, with a proof for the request's
    /// method and URL without query; nothing without a sign-in.
    #[test]
    fn the_token_goes_only_to_the_users_domain() {
        assert!(in_domain("web.example.test", "example.test"));
        assert!(in_domain("EXAMPLE.test.", "example.test"));
        assert!(!in_domain("badexample.test", "example.test"));
        assert!(!in_domain("example.test.evil.test", "example.test"));
        assert!(!in_domain("web.example.test", ""));
        assert_eq!(
            target(&url(
                "https://web.example.test:443/abs/handler/F-1.lsabs?x=1"
            )),
            "https://web.example.test/abs/handler/F-1.lsabs"
        );
        assert_eq!(
            target(&url(
                "https://web.example.test:4443/groupexpansion/service.svc"
            )),
            "https://web.example.test:4443/groupexpansion/service.svc"
        );
        clear();
        let u = url("https://web.example.test:4443/abs/handler/F-1.lsabs");
        assert!(headers("GET", &u, 1).is_none());
        let key = commscraft_oidc::dpop::DeviceKey::generate().unwrap();
        set("tok.en.value", &key, "sip:alice@Example.Test");
        let (a, p) = headers("GET", &u, 1_800_000_000).unwrap().unwrap();
        assert_eq!(a.as_str(), "DPoP tok.en.value");
        let claims = p.split('.').nth(1).unwrap();
        let claims: serde_json::Value =
            serde_json::from_slice(&commscraft_oidc::b64::decode(claims).unwrap()).unwrap();
        assert_eq!(claims["htm"], "GET");
        assert_eq!(
            claims["htu"],
            "https://web.example.test:4443/abs/handler/F-1.lsabs"
        );
        assert_eq!(claims["ath"], commscraft_oidc::dpop::ath("tok.en.value"));
        assert!(headers("GET", &url("https://web.other.test/abs"), 1).is_none());
        // A refused token is an error, no second scheme.
        let mut rounds = 0;
        let r = send_with("POST", &u, &mut |extra, auth| {
            assert_eq!(extra[0].0, "DPoP");
            rounds += 1;
            auth(None, None)?;
            auth(Some("DPoP error=\"invalid_token\""), None)?;
            panic!("a second round")
        });
        assert!(r.unwrap().is_err());
        assert_eq!(rounds, 1);
        clear();
        assert!(headers("GET", &u, 1).is_none());
    }
}
