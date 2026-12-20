//! The authorization code flow of a native app ([RFC 8252]): the system browser opens the
//! provider's authorization endpoint, the provider sends the browser back to a loopback address
//! of ours (§7.3: `http://127.0.0.1:<port>/…`, any port, IP literal rather than `localhost`,
//! §8.3), and we read the code from that one request.
//!
//! - PKCE `S256` ([RFC 7636]), a fresh `state` against cross-site request forgery
//!   (RFC 6749 §10.12; compared exactly), and `dpop_jkt` ([RFC 9449] §10) so the code works only
//!   with our device key.
//! - The answer's `iss` ([RFC 9207] §2.4), when present, must be the issuer we asked (mix-up
//!   attacks); an `error` (RFC 6749 §4.1.2.1) is reported, its text bounded and printable.
//!
//! [RFC 8252]: https://www.rfc-editor.org/rfc/rfc8252
//! [RFC 7636]: https://www.rfc-editor.org/rfc/rfc7636
//! [RFC 9449]: https://www.rfc-editor.org/rfc/rfc9449
//! [RFC 9207]: https://www.rfc-editor.org/rfc/rfc9207

use crate::{b64, metadata::Metadata, pkce::Pkce, Error};
use zeroize::Zeroizing;

/// The path of our loopback redirect.
pub const CALLBACK: &str = "/callback";
/// The longest request line we read from the browser.
pub const MAX_REQUEST_LINE: usize = 8 * 1024;

/// One authorization request in flight.
#[derive(Debug)]
pub struct Pending {
    /// Open this in the system browser.
    pub url: String,
    pub redirect_uri: String,
    state: String,
    pub pkce: Pkce,
}

/// The loopback redirect URI for a port (RFC 8252 §7.3).
pub fn redirect_uri(port: u16) -> String {
    format!("http://127.0.0.1:{port}{CALLBACK}")
}

/// Builds the request; `random` gives the state (16 octets).
pub fn start(
    m: &Metadata,
    client_id: &str,
    scope: &str,
    port: u16,
    jkt: &str,
    pkce: Pkce,
    random: [u8; 16],
) -> Pending {
    let state = b64::encode(&random);
    let redirect_uri = redirect_uri(port);
    let query = b64::form(&[
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", &redirect_uri),
        ("scope", scope),
        ("state", &state),
        ("code_challenge", &pkce.challenge),
        ("code_challenge_method", "S256"),
        ("dpop_jkt", jkt),
    ]);
    let sep = if m.authorization_endpoint.contains('?') {
        '&'
    } else {
        '?'
    };
    Pending {
        url: format!("{}{sep}{query}", m.authorization_endpoint),
        redirect_uri,
        state,
        pkce,
    }
}

/// The authorization code (secret until exchanged).
pub struct Code(pub Zeroizing<String>);

impl std::fmt::Debug for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Code(…)")
    }
}

/// The request target of the browser's first line (`GET <target> HTTP/1.1`), bounded.
pub fn request_target(first_line: &[u8]) -> Result<String, Error> {
    if first_line.len() > MAX_REQUEST_LINE {
        return Err(Error::TooLarge);
    }
    let line = std::str::from_utf8(first_line).map_err(|_| Error::Malformed)?;
    let mut parts = line.trim_end().split(' ');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some("GET"), Some(t), Some(v), None) if v.starts_with("HTTP/1.") => Ok(t.to_string()),
        _ => Err(Error::Malformed),
    }
}

impl Pending {
    /// Reads the redirect's request target.
    pub fn finish(&self, target: &str, issuer: &str) -> Result<Code, Error> {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        if path != CALLBACK {
            return Err(Error::Malformed);
        }
        let mut code = None;
        let mut state = None;
        let mut iss = None;
        let mut error = None;
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let v = b64::form_decode(v).ok_or(Error::Malformed)?;
            let slot = match k {
                "code" => &mut code,
                "state" => &mut state,
                "iss" => &mut iss,
                "error" => &mut error,
                _ => continue,
            };
            // A parameter twice is an attack or a bug (RFC 6749 §3.1).
            if slot.replace(v).is_some() {
                return Err(Error::Malformed);
            }
        }
        if state.as_deref() != Some(self.state.as_str()) {
            return Err(Error::State);
        }
        if let Some(i) = iss {
            if i != issuer {
                return Err(Error::Issuer);
            }
        }
        if let Some(e) = error {
            return Err(Error::Provider(printable(&e)));
        }
        let code = code
            .filter(|c| !c.is_empty() && c.len() <= 4096)
            .ok_or(Error::Malformed)?;
        Ok(Code(Zeroizing::new(code)))
    }
}

/// A provider's error code for display: printable ASCII, at most 64 characters.
pub(crate) fn printable(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_graphic())
        .take(64)
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const ISS: &str = "https://idp.contoso.test/realms/cs";

    fn pending() -> Pending {
        let m = Metadata {
            issuer: ISS.into(),
            authorization_endpoint: format!("{ISS}/auth"),
            token_endpoint: format!("{ISS}/token"),
            device_authorization_endpoint: None,
        };
        start(
            &m,
            "commscraft-client",
            "openid sip",
            49152,
            "jkt-1",
            Pkce::from_verifier(&"v".repeat(43)),
            [7; 16],
        )
    }

    #[test]
    fn the_request_names_pkce_state_loopback_and_key() {
        let p = pending();
        assert!(p.url.starts_with(&format!(
            "{ISS}/auth?response_type=code&client_id=commscraft-client"
        )));
        assert!(p
            .url
            .contains("&redirect_uri=http%3A%2F%2F127.0.0.1%3A49152%2Fcallback&"));
        assert!(p.url.contains("&scope=openid+sip&"));
        assert!(p.url.contains(&format!(
            "&code_challenge={}&code_challenge_method=S256",
            p.pkce.challenge
        )));
        assert!(p.url.contains("&dpop_jkt=jkt-1"));
        assert!(p.url.contains(&format!("&state={}", b64::encode(&[7; 16]))));
    }

    #[test]
    fn the_redirect_gives_the_code_only_with_our_state_and_issuer() {
        let p = pending();
        let st = b64::encode(&[7; 16]);
        let ok = p.finish(&format!("/callback?code=abc%2B1&state={st}&iss=https%3A%2F%2Fidp.contoso.test%2Frealms%2Fcs"), ISS);
        assert_eq!(ok.unwrap().0.as_str(), "abc+1");
        assert!(
            p.finish(&format!("/callback?code=abc&state={st}"), ISS)
                .is_ok(),
            "iss optional"
        );
        assert_eq!(
            p.finish("/callback?code=abc&state=other", ISS).unwrap_err(),
            Error::State
        );
        assert_eq!(
            p.finish("/callback?code=abc", ISS).unwrap_err(),
            Error::State
        );
        assert_eq!(
            p.finish(
                &format!("/callback?code=abc&state={st}&iss=https%3A%2F%2Fevil.test"),
                ISS
            )
            .unwrap_err(),
            Error::Issuer
        );
        assert_eq!(
            p.finish(&format!("/callback?code=a&code=b&state={st}"), ISS)
                .unwrap_err(),
            Error::Malformed
        );
        assert_eq!(
            p.finish(
                &format!("/callback?error=access_denied%0D%0A%3Cx%3E&state={st}"),
                ISS
            )
            .unwrap_err(),
            Error::Provider("access_denied<x>".into())
        );
        assert_eq!(
            p.finish(&format!("/other?code=a&state={st}"), ISS)
                .unwrap_err(),
            Error::Malformed
        );
        assert_eq!(
            p.finish(&format!("/callback?state={st}"), ISS).unwrap_err(),
            Error::Malformed
        );
    }

    #[test]
    fn the_browser_request_line() {
        assert_eq!(
            request_target(b"GET /callback?code=a HTTP/1.1\r\n").unwrap(),
            "/callback?code=a"
        );
        assert_eq!(
            request_target(b"POST /callback HTTP/1.1").unwrap_err(),
            Error::Malformed
        );
        assert_eq!(
            request_target(b"GET /a b HTTP/1.1").unwrap_err(),
            Error::Malformed
        );
        assert_eq!(
            request_target(&vec![b'a'; MAX_REQUEST_LINE + 1]).unwrap_err(),
            Error::TooLarge
        );
    }
}
