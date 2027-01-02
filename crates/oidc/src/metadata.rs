//! The provider's metadata: `<issuer>/.well-known/openid-configuration` ([OIDC Discovery 1.0]
//! §4; the same members as [RFC 8414] §2).
//!
//! - The `issuer` in the document must be identical to the one we asked for (RFC 8414 §3.3,
//!   OIDC Discovery §4.3) – else a document could send us elsewhere.
//! - The issuer and every endpoint we use pass the strict `https` URL policy of
//!   `commscraft-url` (DNS host name, no user info, no IP literal, valid port, nothing that
//!   breaks a request line) and carry no fragment ([RFC 9700] §2.6, RFC 6749 §3.1, §3.1.2);
//!   the issuer has no query either (RFC 8414 §2).
//! - `authorization_response_iss_parameter_supported` ([RFC 9207] §3) is kept: when `true`, an
//!   authorization response without `iss` is refused ([RFC 9207] §2.4, [RFC 9700] §4.4.2.1).
//! - When the provider lists them: `S256` among `code_challenge_methods_supported`
//!   (RFC 8414 §2) and `ES384` among `dpop_signing_alg_values_supported` ([RFC 9449] §5.1).
//! - At most 64 KiB.
//!
//! [OIDC Discovery 1.0]: https://openid.net/specs/openid-connect-discovery-1_0.html
//! [RFC 8414]: https://www.rfc-editor.org/rfc/rfc8414
//! [RFC 9700]: https://www.rfc-editor.org/rfc/rfc9700
//! [RFC 9449]: https://www.rfc-editor.org/rfc/rfc9449
//! [RFC 9207]: https://www.rfc-editor.org/rfc/rfc9207

use crate::Error;

/// The largest metadata document read.
pub const MAX_DOCUMENT: usize = 64 * 1024;

/// The endpoints we use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metadata {
    /// The issuer, equal to the one asked for.
    pub issuer: String,
    /// The authorization endpoint (`https`).
    pub authorization_endpoint: String,
    /// The token endpoint (`https`).
    pub token_endpoint: String,
    /// RFC 8628 §4: only for the device grant (command line).
    pub device_authorization_endpoint: Option<String>,
    /// RFC 9207 §3: the provider puts `iss` into every authorization response.
    pub iss_parameter_supported: bool,
}

/// The metadata URL of an issuer (OIDC Discovery §4.1: the path appended to the issuer).
pub fn url(issuer: &str) -> String {
    format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    )
}

/// An endpoint we accept: the strict `https` URL policy of `commscraft-url`, lower-case scheme,
/// printable ASCII only, and no fragment (RFC 6749 §3.1, §3.1.2).
pub fn https_url(u: &str) -> bool {
    u.starts_with("https://")
        && u.bytes().all(|b| b.is_ascii_graphic())
        && !u.contains('#')
        && commscraft_url::parse_https(u).is_some()
}

/// An issuer we accept: an endpoint URL without a query (RFC 8414 §2).
pub fn issuer_url(u: &str) -> bool {
    https_url(u) && !u.contains('?')
}

/// Reads the provider's metadata (RFC 8414) and checks it names `issuer` and only `https`
/// endpoints.
pub fn parse(body: &[u8], issuer: &str) -> Result<Metadata, Error> {
    if body.len() > MAX_DOCUMENT {
        return Err(Error::TooLarge);
    }
    if !issuer_url(issuer) {
        return Err(Error::NotHttps);
    }
    let doc: serde_json::Value = serde_json::from_slice(body).map_err(|_| Error::Malformed)?;
    let s = |k: &str| doc.get(k).and_then(serde_json::Value::as_str);
    if s("issuer") != Some(issuer) {
        return Err(Error::Issuer);
    }
    // RFC 9207 §3: a boolean, absent means false.
    let iss_parameter_supported = match doc.get("authorization_response_iss_parameter_supported") {
        None => false,
        Some(v) => v.as_bool().ok_or(Error::Malformed)?,
    };
    let endpoint = |k: &str| -> Result<String, Error> {
        let v = s(k).ok_or(Error::Malformed)?;
        if https_url(v) {
            Ok(v.to_string())
        } else {
            Err(Error::NotHttps)
        }
    };
    let listed = |k: &str, want: &str| -> bool {
        match doc.get(k).and_then(serde_json::Value::as_array) {
            None => true,
            Some(a) => a.iter().any(|v| v.as_str() == Some(want)),
        }
    };
    if !listed("code_challenge_methods_supported", "S256") {
        return Err(Error::Unsupported("S256"));
    }
    if !listed("dpop_signing_alg_values_supported", "ES384") {
        return Err(Error::Unsupported("ES384"));
    }
    let device = match s("device_authorization_endpoint") {
        Some(_) => Some(endpoint("device_authorization_endpoint")?),
        None => None,
    };
    Ok(Metadata {
        issuer: issuer.to_string(),
        authorization_endpoint: endpoint("authorization_endpoint")?,
        token_endpoint: endpoint("token_endpoint")?,
        device_authorization_endpoint: device,
        iss_parameter_supported,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISS: &str = "https://idp.contoso.test/realms/cs";

    fn doc(extra: &str) -> String {
        format!(
            r#"{{"issuer":"{ISS}","authorization_endpoint":"{ISS}/auth","token_endpoint":"{ISS}/token",
               "device_authorization_endpoint":"{ISS}/device"{extra}}}"#
        )
    }

    #[test]
    fn the_endpoints_come_from_a_document_of_the_same_issuer() {
        let m = parse(doc("").as_bytes(), ISS);
        assert_eq!(
            m,
            Ok(Metadata {
                issuer: ISS.into(),
                authorization_endpoint: format!("{ISS}/auth"),
                token_endpoint: format!("{ISS}/token"),
                device_authorization_endpoint: Some(format!("{ISS}/device")),
                iss_parameter_supported: false,
            })
        );
        assert_eq!(
            url(&format!("{ISS}/")),
            format!("{ISS}/.well-known/openid-configuration")
        );
    }

    /// RFC 9207 §3: the promise of `iss` is kept; it must be a boolean.
    #[test]
    fn the_iss_promise_is_read() {
        let m = parse(
            doc(r#","authorization_response_iss_parameter_supported":true"#).as_bytes(),
            ISS,
        )
        .unwrap();
        assert!(m.iss_parameter_supported);
        let m = parse(
            doc(r#","authorization_response_iss_parameter_supported":false"#).as_bytes(),
            ISS,
        )
        .unwrap();
        assert!(!m.iss_parameter_supported);
        assert_eq!(
            parse(
                doc(r#","authorization_response_iss_parameter_supported":"true""#).as_bytes(),
                ISS
            ),
            Err(Error::Malformed)
        );
    }

    /// The strict URL policy for the issuer and the endpoints.
    #[test]
    fn issuers_and_endpoints_follow_the_strict_https_policy() {
        for bad in [
            "https://192.0.2.10/auth",
            "https://[2001:db8::1]/auth",
            "https://idp.contoso.test:0/auth",
            "https://idp.contoso.test:65536/auth",
            "https://idp.contoso.test/auth#frag",
            "HTTPS://idp.contoso.test/auth",
            "https://idp/auth",
            "https://idp.contoso.test/a b",
            "https://user:pw@idp.contoso.test/auth",
        ] {
            assert!(!https_url(bad), "{bad}");
            let d = doc("").replace(&format!("\"{ISS}/auth\""), &format!("\"{bad}\""));
            assert_eq!(parse(d.as_bytes(), ISS), Err(Error::NotHttps), "{bad}");
        }
        assert!(https_url("https://idp.contoso.test:8443/auth?x=1"));
        for bad in [
            "https://idp.contoso.test/realms/cs?x=1",
            "https://idp.contoso.test/realms/cs#x",
            "https://192.0.2.10/realms/cs",
            "http://idp.contoso.test/realms/cs",
        ] {
            assert!(!issuer_url(bad), "{bad}");
            assert_eq!(
                parse(doc("").as_bytes(), bad),
                Err(Error::NotHttps),
                "{bad}"
            );
        }
    }

    #[test]
    fn hostile_documents_are_refused() {
        assert_eq!(
            parse(doc("").as_bytes(), "https://other.test"),
            Err(Error::Issuer)
        );
        let http = doc("").replace(
            "\"https://idp.contoso.test/realms/cs/token\"",
            "\"http://x.test/token\"",
        );
        assert_eq!(parse(http.as_bytes(), ISS), Err(Error::NotHttps));
        let userinfo = doc("").replace(&format!("\"{ISS}/auth\""), "\"https://a@evil.test/auth\"");
        assert_eq!(parse(userinfo.as_bytes(), ISS), Err(Error::NotHttps));
        assert_eq!(
            parse(
                doc(r#","code_challenge_methods_supported":["plain"]"#).as_bytes(),
                ISS
            ),
            Err(Error::Unsupported("S256"))
        );
        assert_eq!(
            parse(
                doc(r#","dpop_signing_alg_values_supported":["RS256","ES256"]"#).as_bytes(),
                ISS
            ),
            Err(Error::Unsupported("ES384"))
        );
        assert!(parse(
            doc(r#","dpop_signing_alg_values_supported":["RS256","ES384"]"#).as_bytes(),
            ISS
        )
        .is_ok());
        assert_eq!(
            parse(&vec![b' '; MAX_DOCUMENT + 1], ISS),
            Err(Error::TooLarge)
        );
        assert_eq!(parse(b"[]", ISS), Err(Error::Issuer));
        assert_eq!(parse(b"{", ISS), Err(Error::Malformed));
    }
}
