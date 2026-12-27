//! The authorization code flow of a native app ([RFC 8252]): the system browser opens the
//! provider's authorization endpoint, the provider sends the browser back to a loopback address
//! of ours (§7.3: `http://127.0.0.1:<port>/…`, any port, IP literal rather than `localhost`,
//! §8.3), and we read the code from that one request.
//!
//! - PKCE `S256` ([RFC 7636]), a fresh `state` against cross-site request forgery
//!   (RFC 6749 §10.12; compared exactly), and `dpop_jkt` ([RFC 9449] §10) so the code works only
//!   with our device key.
//! - Mix-up attacks ([RFC 9207] §2.4, [RFC 9700] §4.4.2): each request records the issuer it
//!   goes to and whether that provider promises `iss` (its metadata,
//!   `authorization_response_iss_parameter_supported`). The answer's `iss` must be exactly that
//!   issuer (RFC 3986 §6.2.1 simple comparison), on success and on error alike. Where the
//!   provider promises it, an answer without `iss` is refused; a provider that does not (older
//!   ones) may leave it out, but an `iss` it sends is still checked. An `error`
//!   (RFC 6749 §4.1.2.1) is reported only after these checks, its text bounded and printable.
//!
//! [RFC 9700]: https://www.rfc-editor.org/rfc/rfc9700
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
    /// The redirect URI of the request (the loopback listener).
    pub redirect_uri: String,
    state: String,
    /// The PKCE pair of the request.
    pub pkce: Pkce,
    /// The issuer this request goes to, and whether its answer must name it.
    issuer: String,
    iss_required: bool,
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
        issuer: m.issuer.clone(),
        iss_required: m.iss_parameter_supported,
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
pub fn request_target(first_line: &[u8]) -> Result<Zeroizing<String>, Error> {
    if first_line.len() > MAX_REQUEST_LINE {
        return Err(Error::TooLarge);
    }
    let line = std::str::from_utf8(first_line).map_err(|_| Error::Malformed)?;
    let mut parts = line.trim_end().split(' ');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        // The target carries the authorization code (issue #486).
        (Some("GET"), Some(t), Some(v), None) if v.starts_with("HTTP/1.") => {
            Ok(Zeroizing::new(t.to_string()))
        }
        _ => Err(Error::Malformed),
    }
}

impl Pending {
    /// The issuer this request goes to.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Reads the redirect's request target.
    pub fn finish(&self, target: &str) -> Result<Code, Error> {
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
            // Each value wiped when it goes, the code above all (issue #486).
            let v = Zeroizing::new(b64::form_decode(v).ok_or(Error::Malformed)?);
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
        if state.as_ref().map(|s| s.as_str()) != Some(self.state.as_str()) {
            return Err(Error::State);
        }
        match iss {
            Some(i) if *i != self.issuer => return Err(Error::Issuer),
            None if self.iss_required => return Err(Error::Issuer),
            _ => {}
        }
        if let Some(e) = error {
            return Err(Error::Provider(printable(&e)));
        }
        let code = code
            .filter(|c| !c.is_empty() && c.len() <= 4096)
            .ok_or(Error::Malformed)?;
        Ok(Code(code))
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
        pending_at(false)
    }

    /// A request to a provider that does (`true`) or does not promise `iss` (RFC 9207 §3).
    fn pending_at(iss_parameter_supported: bool) -> Pending {
        let m = Metadata {
            issuer: ISS.into(),
            authorization_endpoint: format!("{ISS}/auth"),
            token_endpoint: format!("{ISS}/token"),
            device_authorization_endpoint: None,
            iss_parameter_supported,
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
        let ok = p.finish(&format!(
            "/callback?code=abc%2B1&state={st}&iss=https%3A%2F%2Fidp.contoso.test%2Frealms%2Fcs"
        ));
        assert_eq!(ok.unwrap().0.as_str(), "abc+1");
        assert!(
            p.finish(&format!("/callback?code=abc&state={st}")).is_ok(),
            "iss optional"
        );
        assert_eq!(
            p.finish("/callback?code=abc&state=other").unwrap_err(),
            Error::State
        );
        assert_eq!(p.finish("/callback?code=abc").unwrap_err(), Error::State);
        assert_eq!(
            p.finish(&format!(
                "/callback?code=abc&state={st}&iss=https%3A%2F%2Fevil.test"
            ))
            .unwrap_err(),
            Error::Issuer
        );
        assert_eq!(
            p.finish(&format!("/callback?code=a&code=b&state={st}"))
                .unwrap_err(),
            Error::Malformed
        );
        assert_eq!(
            p.finish(&format!(
                "/callback?error=access_denied%0D%0A%3Cx%3E&state={st}"
            ))
            .unwrap_err(),
            Error::Provider("access_denied<x>".into())
        );
        assert_eq!(
            p.finish(&format!("/other?code=a&state={st}")).unwrap_err(),
            Error::Malformed
        );
        assert_eq!(
            p.finish(&format!("/callback?state={st}")).unwrap_err(),
            Error::Malformed
        );
    }

    /// RFC 9207 §2.4, RFC 9700 §4.4.2: a provider that promises `iss` must send it, on success
    /// and on error; the issuer compared is the one recorded with the request.
    #[test]
    fn a_provider_that_promises_iss_must_send_it() {
        let p = pending_at(true);
        assert_eq!(p.issuer(), ISS);
        let st = b64::encode(&[7; 16]);
        let iss = "iss=https%3A%2F%2Fidp.contoso.test%2Frealms%2Fcs";
        assert_eq!(
            p.finish(&format!("/callback?code=abc&state={st}&{iss}"))
                .unwrap()
                .0
                .as_str(),
            "abc"
        );
        for bad in [
            // Missing.
            format!("/callback?code=abc&state={st}"),
            // Another provider, a trailing slash, another case, a prefix of ours.
            format!("/callback?code=abc&state={st}&iss=https%3A%2F%2Fevil.test"),
            format!("/callback?code=abc&state={st}&{iss}%2F"),
            format!(
                "/callback?code=abc&state={st}&iss=https%3A%2F%2FIDP.contoso.test%2Frealms%2Fcs"
            ),
            format!("/callback?code=abc&state={st}&iss=https%3A%2F%2Fidp.contoso.test%2Frealms"),
            format!("/callback?code=abc&state={st}&iss="),
            // An error answer without iss is not reported as the provider's (mix-up).
            format!("/callback?error=access_denied&state={st}"),
        ] {
            assert_eq!(p.finish(&bad).unwrap_err(), Error::Issuer, "{bad}");
        }
        // Twice, even both right: refused.
        assert_eq!(
            p.finish(&format!("/callback?code=abc&state={st}&{iss}&{iss}"))
                .unwrap_err(),
            Error::Malformed
        );
        // An error with the right iss is the provider's.
        assert_eq!(
            p.finish(&format!("/callback?error=access_denied&state={st}&{iss}"))
                .unwrap_err(),
            Error::Provider("access_denied".into())
        );
    }

    /// Older providers (no `authorization_response_iss_parameter_supported`) may leave `iss`
    /// out, but one they send is still checked, on error too.
    #[test]
    fn a_legacy_provider_may_leave_iss_out() {
        let p = pending_at(false);
        let st = b64::encode(&[7; 16]);
        assert!(p.finish(&format!("/callback?code=abc&state={st}")).is_ok());
        assert_eq!(
            p.finish(&format!(
                "/callback?error=access_denied&state={st}&iss=https%3A%2F%2Fevil.test"
            ))
            .unwrap_err(),
            Error::Issuer
        );
    }

    #[test]
    fn the_browser_request_line() {
        assert_eq!(
            request_target(b"GET /callback?code=a HTTP/1.1\r\n")
                .unwrap()
                .as_str(),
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
