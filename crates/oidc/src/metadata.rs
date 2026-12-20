//! The provider's metadata: `<issuer>/.well-known/openid-configuration` ([OIDC Discovery 1.0]
//! §4; the same members as [RFC 8414] §2).
//!
//! - The `issuer` in the document must be identical to the one we asked for (RFC 8414 §3.3,
//!   OIDC Discovery §4.3) – else a document could send us elsewhere.
//! - Every endpoint we use must be `https` ([RFC 9700] §2.6 / RFC 6749 §3.1).
//! - When the provider lists them: `S256` among `code_challenge_methods_supported`
//!   (RFC 8414 §2) and `ES256` among `dpop_signing_alg_values_supported` ([RFC 9449] §5.1).
//! - At most 64 KiB.
//!
//! [OIDC Discovery 1.0]: https://openid.net/specs/openid-connect-discovery-1_0.html
//! [RFC 8414]: https://www.rfc-editor.org/rfc/rfc8414
//! [RFC 9700]: https://www.rfc-editor.org/rfc/rfc9700
//! [RFC 9449]: https://www.rfc-editor.org/rfc/rfc9449

use crate::Error;

pub const MAX_DOCUMENT: usize = 64 * 1024;

/// The endpoints we use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    /// RFC 8628 §4: only for the device grant (command line).
    pub device_authorization_endpoint: Option<String>,
}

/// The metadata URL of an issuer (OIDC Discovery §4.1: the path appended to the issuer).
pub fn url(issuer: &str) -> String {
    format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    )
}

/// An `https` URL with a host and nothing that breaks a header or a form: what we accept for an
/// endpoint.
pub fn https_url(u: &str) -> bool {
    let Some(rest) = u.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    !host.is_empty()
        && !host.contains('@')
        && u.len() <= 2048
        && u.bytes().all(|b| b.is_ascii_graphic())
}

pub fn parse(body: &[u8], issuer: &str) -> Result<Metadata, Error> {
    if body.len() > MAX_DOCUMENT {
        return Err(Error::TooLarge);
    }
    let doc: serde_json::Value = serde_json::from_slice(body).map_err(|_| Error::Malformed)?;
    let s = |k: &str| doc.get(k).and_then(serde_json::Value::as_str);
    if s("issuer") != Some(issuer) {
        return Err(Error::Issuer);
    }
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
    if !listed("dpop_signing_alg_values_supported", "ES256") {
        return Err(Error::Unsupported("ES256"));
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
            })
        );
        assert_eq!(
            url(&format!("{ISS}/")),
            format!("{ISS}/.well-known/openid-configuration")
        );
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
                doc(r#","dpop_signing_alg_values_supported":["RS256"]"#).as_bytes(),
                ISS
            ),
            Err(Error::Unsupported("ES256"))
        );
        assert!(parse(
            doc(r#","dpop_signing_alg_values_supported":["RS256","ES256"]"#).as_bytes(),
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
