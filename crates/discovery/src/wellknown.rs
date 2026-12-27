//! Discovery of a CommSCraft Core: `https://<SIP domain>/.well-known/commscraft`.
//!
//! The well-known URI follows [RFC 8615] §3 (a path below `/.well-known/` on the origin of the
//! user's SIP domain). The document is JSON ([RFC 8259]) and our own format (**inference**: no
//! standard names SIP-over-WebSocket endpoints):
//!
//! ```json
//! { "version": 1, "sip": { "websocket": "wss://pool.contoso.test:8445/sip" } }
//! ```
//!
//! Unknown members are ignored, so later versions can add endpoints (sign-in, media). A server
//! that accepts tokens of an OpenID Connect provider names it (read by [`parse_auth`]):
//!
//! ```json
//! { "auth": { "oidc": { "issuer": "https://idp.contoso.test/realms/cs",
//!                       "client_id": "commscraft", "scope": "openid", "dpop": true } } }
//! ```
//!
//! The provider may live outside the SIP domain (inference: enterprises run one provider for
//! many services); the document itself comes over verified HTTPS from the SIP domain, so the
//! domain's owner names it.
//! A Skype for Business deployment has no such document: any failure (no answer, an HTTP error,
//! an unusable document) means "no CommSCraft Core", and the caller goes on with Autodiscover
//! unchanged.
//!
//! Security by design (`docs/security.md`, rule "Discovery"): fetched over verified HTTPS only;
//! the answer is bounded in size and depth; only `wss://` with a DNS host name inside the user's
//! SIP domain is accepted, as for DNS SRV targets (CON-16), so a document cannot send the client
//! to a foreign host.
//!
//! [RFC 8615]: https://www.rfc-editor.org/rfc/rfc8615
//! [RFC 8259]: https://www.rfc-editor.org/rfc/rfc8259

use commscraft_url::{dns_host, in_domain};

/// The `Accept` header for the document.
pub const ACCEPT: &str = "application/json";
/// Upper bound for the document (inference: the format needs well below 1 KiB).
pub const MAX_BODY: usize = 16 * 1024;
/// The document version this client understands.
pub const VERSION: u64 = 1;

/// The well-known URL for `domain` (RFC 8615 §3), `None` for a domain that is no DNS host name.
pub fn url(domain: &str) -> Option<String> {
    Some(format!(
        "https://{}/.well-known/commscraft",
        dns_host(domain)?
    ))
}

/// A SIP-over-WebSocket endpoint ([RFC 7118]).
///
/// [RFC 7118]: https://www.rfc-editor.org/rfc/rfc7118
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebSocketTarget {
    /// The host.
    pub host: String,
    /// The port.
    pub port: u16,
    /// The handshake path, starting with `/`.
    pub path: String,
}

/// Why the document was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Larger than the limit.
    TooLarge,
    /// Not JSON, or not the expected shape.
    Malformed,
    /// A version this client does not know.
    Version(u64),
    /// No usable SIP-over-WebSocket endpoint.
    NoEndpoint,
    /// The endpoint lies outside the user's SIP domain.
    OutsideDomain(String),
}

/// Reads the document for the SIP domain `domain`.
pub fn parse(body: &[u8], domain: &str) -> Result<WebSocketTarget, Error> {
    if body.len() > MAX_BODY {
        return Err(Error::TooLarge);
    }
    // serde_json limits nesting to 128 levels; the size bound above keeps the rest small.
    let doc: serde_json::Value = serde_json::from_slice(body).map_err(|_| Error::Malformed)?;
    let version = doc
        .get("version")
        .and_then(serde_json::Value::as_u64)
        .ok_or(Error::Malformed)?;
    if version != VERSION {
        return Err(Error::Version(version));
    }
    let ws = doc
        .get("sip")
        .and_then(|s| s.get("websocket"))
        .and_then(serde_json::Value::as_str)
        .ok_or(Error::NoEndpoint)?;
    let target = parse_wss(ws).ok_or(Error::NoEndpoint)?;
    if !in_domain(&target.host, domain) {
        return Err(Error::OutsideDomain(target.host));
    }
    Ok(target)
}

/// The identity provider a CommSCraft Core names (`auth.oidc`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityProvider {
    /// An `https` URL (OpenID Connect Discovery 1.0 §2).
    pub issuer: String,
    /// Our client ID at the provider.
    pub client_id: String,
    /// The scope to ask for.
    pub scope: String,
}

/// Reads `auth.oidc` from the same document: `None` when it is missing, does not promise
/// DPoP-bound tokens or is unusable (sign-in then works as without it).
pub fn parse_auth(body: &[u8]) -> Option<IdentityProvider> {
    if body.len() > MAX_BODY {
        return None;
    }
    let doc: serde_json::Value = serde_json::from_slice(body).ok()?;
    let o = doc.get("auth")?.get("oidc")?;
    let s = |k: &str| o.get(k).and_then(serde_json::Value::as_str);
    let text = |v: &str, spaces: bool| {
        !v.is_empty()
            && v.len() <= 512
            && v.bytes()
                .all(|b| b.is_ascii_graphic() || (spaces && b == b' '))
    };
    if o.get("dpop").and_then(serde_json::Value::as_bool) != Some(true) {
        return None;
    }
    let issuer = s("issuer").filter(|i| text(i, false))?;
    let url = commscraft_url::parse_https(issuer)?;
    // RFC 8414 §2: no query or fragment in an issuer.
    if issuer.contains(['?', '#']) || url.host.is_empty() {
        return None;
    }
    Some(IdentityProvider {
        issuer: issuer.to_string(),
        client_id: s("client_id").filter(|c| text(c, false))?.to_string(),
        scope: s("scope")
            .filter(|c| text(c, true))
            .unwrap_or("openid")
            .to_string(),
    })
}

/// Reads `media.dtls_srtp` from the same document (SR-85): the server lets its clients key
/// SRTP between each other with DTLS-SRTP. Anything but `true` (or an unusable document): no.
pub fn parse_dtls_srtp(body: &[u8]) -> bool {
    media_flag(body, "dtls_srtp")
}

/// Reads `media.srtp_gcm` (SR-96): the server's clients and its conferencing unit key SRTP
/// with AEAD_AES_256_GCM over SDES (RFC 7714 §14.1), the key carried by the SIP signalling over
/// TLS with a hybrid post-quantum key exchange. Anything but `true`: no.
pub fn parse_srtp_gcm(body: &[u8]) -> bool {
    media_flag(body, "srtp_gcm")
}

/// Reads `media.turn_rfc8656` (SR-86): the media relay the Media Relay Authentication Service
/// names also speaks TURN after RFC 8656, with the same address and credentials. Anything but
/// `true` (or an unusable document): no – MS-TURN as before.
pub fn parse_turn_rfc8656(body: &[u8]) -> bool {
    media_flag(body, "turn_rfc8656")
}

/// Reads `media.sfu`: the server's A/V conferencing unit forwards each participant's audio
/// with its own SSRC (a selective forwarding unit, RFC 7667 §3.7) to clients that offer it.
/// Anything but `true` (or an unusable document): no – conferences are mixed as before.
pub fn parse_sfu(body: &[u8]) -> bool {
    media_flag(body, "sfu")
}

/// Length of a Core key fingerprint (SHA-384).
pub const E2EE_FINGERPRINT_LEN: usize = 48;
/// Core key fingerprints a document may announce, at most.
pub const MAX_E2EE_KEYS: usize = 4;

/// Reads `e2ee.core_keys` (SR-102): the SHA-384 fingerprints of the Core keys that sign the
/// member credentials of end-to-end encrypted meetings, as 96 hex digits each, the signing key
/// first:
///
/// ```json
/// { "e2ee": { "core_keys": ["8f1c…"] } }
/// ```
///
/// `None` (no end-to-end meetings at this server) unless every entry is well formed and there
/// are one to [`MAX_E2EE_KEYS`] of them; the document comes over verified HTTPS from the
/// user's SIP domain, so the domain's owner names the keys (inference).
pub fn parse_e2ee(body: &[u8]) -> Option<Vec<[u8; E2EE_FINGERPRINT_LEN]>> {
    if body.len() > MAX_BODY {
        return None;
    }
    let doc = serde_json::from_slice::<serde_json::Value>(body).ok()?;
    let keys = doc.get("e2ee")?.get("core_keys")?.as_array()?;
    if keys.is_empty() || keys.len() > MAX_E2EE_KEYS {
        return None;
    }
    keys.iter()
        .map(|k| {
            let hex = k.as_str()?.as_bytes();
            if hex.len() != 2 * E2EE_FINGERPRINT_LEN {
                return None;
            }
            let mut out = [0u8; E2EE_FINGERPRINT_LEN];
            for (o, pair) in out.iter_mut().zip(hex.as_chunks::<2>().0) {
                let pair = std::str::from_utf8(pair).ok()?;
                if !pair.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                *o = u8::from_str_radix(pair, 16).ok()?;
            }
            Some(out)
        })
        .collect()
}

/// Reads `sip.access` (SR-86): `"external"` where the document comes from the server's edge,
/// so the client signs in from outside and takes the media relay towards the internet first
/// ([MS-AVEDGEA] 20250520 §1.5, the TURN server with two interfaces); `"internal"` or nothing:
/// inside. The values as Autodiscover's `AccessLocation`, in any case.
pub fn parse_access(body: &[u8]) -> Option<crate::AccessLocation> {
    let v = field(body, "sip", "access")?;
    let a = v.as_str()?;
    if a.eq_ignore_ascii_case("external") {
        Some(crate::AccessLocation::External)
    } else if a.eq_ignore_ascii_case("internal") {
        Some(crate::AccessLocation::Internal)
    } else {
        None
    }
}

/// `section.name` of the document, if it is one.
fn field(body: &[u8], section: &str, name: &str) -> Option<serde_json::Value> {
    if body.len() > MAX_BODY {
        return None;
    }
    let mut d = serde_json::from_slice::<serde_json::Value>(body).ok()?;
    d.get_mut(section)?
        .get_mut(name)
        .map(serde_json::Value::take)
}

fn media_flag(body: &[u8], name: &str) -> bool {
    field(body, "media", name).and_then(|v| v.as_bool()) == Some(true)
}

/// `wss://host[:port]/path` ([RFC 6455] §3): DNS host name only (no IP literal, no user info),
/// a path without query, fragment, spaces or control characters.
///
/// [RFC 6455]: https://www.rfc-editor.org/rfc/rfc6455
pub fn parse_wss(value: &str) -> Option<WebSocketTarget> {
    if value.len() > 2048 {
        return None;
    }
    let (scheme, rest) = value.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("wss") {
        return None;
    }
    let slash = rest.find('/').unwrap_or(rest.len());
    let (authority, path) = rest.split_at(slash);
    if authority.contains(['@', '[', ']']) {
        return None;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => {
            if p.is_empty() || p.starts_with('0') || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (h, p.parse::<u16>().ok()?)
        }
        None => (authority, 443),
    };
    let path = if path.is_empty() { "/" } else { path };
    if path
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || "?#\"<>\\^`{|}".contains(c))
    {
        return None;
    }
    Some(WebSocketTarget {
        host: dns_host(host)?,
        port,
        path: path.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_websocket_endpoint() {
        let doc =
            br#"{"version":1,"sip":{"websocket":"wss://Pool.Contoso.test:8445/sip"},"later":{}}"#;
        assert_eq!(
            parse(doc, "contoso.test"),
            Ok(WebSocketTarget {
                host: "pool.contoso.test".into(),
                port: 8445,
                path: "/sip".into()
            })
        );
        let doc = br#"{"version":1,"sip":{"websocket":"wss://contoso.test"}}"#;
        assert_eq!(
            parse(doc, "contoso.test").map(|t| (t.port, t.path)),
            Ok((443, "/".into()))
        );
    }

    #[test]
    fn refuses_what_it_cannot_trust() {
        let p = |s: &str| parse(s.as_bytes(), "contoso.test");
        assert_eq!(p("<html/>"), Err(Error::Malformed));
        assert_eq!(p(r#"{"sip":{}}"#), Err(Error::Malformed));
        assert_eq!(p(r#"{"version":2}"#), Err(Error::Version(2)));
        assert_eq!(p(r#"{"version":1}"#), Err(Error::NoEndpoint));
        assert_eq!(
            p(r#"{"version":1,"sip":{"websocket":"wss://evil.example.test/sip"}}"#),
            Err(Error::OutsideDomain("evil.example.test".into()))
        );
        assert_eq!(
            p(r#"{"version":1,"sip":{"websocket":"wss://notcontoso.test/sip"}}"#),
            Err(Error::OutsideDomain("notcontoso.test".into()))
        );
        for bad in [
            "ws://pool.contoso.test/sip",
            "https://pool.contoso.test/sip",
            "wss://192.0.2.1/sip",
            "wss://[2001:db8::1]/sip",
            "wss://user@pool.contoso.test/sip",
            "wss://pool.contoso.test:0/sip",
            "wss://pool.contoso.test:70000/sip",
            "wss://pool.contoso.test/sip?x=1",
            "wss://pool.contoso.test/s ip",
            "wss://pool.contoso.test/sip\r\nX: y",
        ] {
            let doc = format!(
                r#"{{"version":1,"sip":{{"websocket":{}}}}}"#,
                serde_json::Value::from(bad)
            );
            assert_eq!(p(&doc), Err(Error::NoEndpoint), "{bad}");
        }
        let big = vec![b' '; MAX_BODY + 1];
        assert_eq!(parse(&big, "contoso.test"), Err(Error::TooLarge));
        let deep = "[".repeat(10_000);
        assert_eq!(p(&deep), Err(Error::Malformed));
    }

    #[test]
    fn reads_the_identity_provider() {
        let doc = br#"{"version":1,"sip":{"websocket":"wss://contoso.test/sip"},
            "auth":{"oidc":{"issuer":"https://idp.example.test/realms/cs","client_id":"commscraft",
            "scope":"openid sip","dpop":true}}}"#;
        assert_eq!(
            parse_auth(doc),
            Some(IdentityProvider {
                issuer: "https://idp.example.test/realms/cs".into(),
                client_id: "commscraft".into(),
                scope: "openid sip".into()
            })
        );
        let a = |o: &str| parse_auth(format!(r#"{{"auth":{{"oidc":{o}}}}}"#).as_bytes());
        assert!(
            a(r#"{"issuer":"https://i.test","client_id":"c","dpop":true}"#)
                .is_some_and(|p| p.scope == "openid")
        );
        assert_eq!(
            a(r#"{"issuer":"https://i.test","client_id":"c"}"#),
            None,
            "no DPoP promise"
        );
        assert_eq!(
            a(r#"{"issuer":"http://i.test","client_id":"c","dpop":true}"#),
            None
        );
        assert_eq!(
            a(r#"{"issuer":"https://i.test/?x","client_id":"c","dpop":true}"#),
            None
        );
        assert_eq!(
            a(r#"{"issuer":"https://u@i.test","client_id":"c","dpop":true}"#),
            None
        );
        assert_eq!(
            a(r#"{"issuer":"https://i.test","client_id":"c d","dpop":true}"#),
            None
        );
        assert_eq!(a(r#"{"issuer":"https://i.test","dpop":true}"#), None);
        assert_eq!(parse_auth(br#"{"version":1}"#), None);
        assert_eq!(parse_auth(&vec![b' '; MAX_BODY + 1]), None);
    }

    /// SR-96: AES-256-GCM over SDES only when the server says exactly `true`.
    #[test]
    fn srtp_gcm_only_when_announced() {
        assert!(parse_srtp_gcm(
            br#"{"version":1,"media":{"srtp_gcm":true,"dtls_srtp":true}}"#
        ));
        for no in [
            &br#"{"media":{"srtp_gcm":false}}"#[..],
            br#"{"media":{"srtp_gcm":"true"}}"#,
            br#"{"srtp_gcm":true}"#,
            br#"{"media":{"dtls_srtp":true}}"#,
            b"not json",
        ] {
            assert!(!parse_srtp_gcm(no));
        }
    }

    /// SR-102: Core key fingerprints only when every entry is well formed.
    #[test]
    fn e2ee_keys_only_when_well_formed() {
        let one = "ab".repeat(48);
        let two = "0F".repeat(48);
        let doc = format!(r#"{{"version":1,"e2ee":{{"core_keys":["{one}","{two}"]}}}}"#);
        assert_eq!(
            parse_e2ee(doc.as_bytes()),
            Some(vec![[0xab; 48], [0x0f; 48]])
        );
        let five =
            format!(r#"{{"e2ee":{{"core_keys":["{one}","{one}","{one}","{one}","{one}"]}}}}"#);
        let short = format!(r#"{{"e2ee":{{"core_keys":["{}"]}}}}"#, &one[2..]);
        let signed = format!(r#"{{"e2ee":{{"core_keys":["+{}"]}}}}"#, &one[1..]);
        let mixed = format!(r#"{{"e2ee":{{"core_keys":["{one}",7]}}}}"#);
        for no in [
            five.as_str(),
            short.as_str(),
            signed.as_str(),
            mixed.as_str(),
            r#"{"e2ee":{"core_keys":[]}}"#,
            r#"{"e2ee":{}}"#,
            r#"{"media":{"sfu":true}}"#,
            "not json",
        ] {
            assert_eq!(parse_e2ee(no.as_bytes()), None, "{no}");
        }
    }

    /// SR-86: the edge's document says the client is outside; anything else is inside.
    #[test]
    fn outside_only_when_the_edge_says_so() {
        use crate::AccessLocation::{External, Internal};
        assert_eq!(
            parse_access(
                br#"{"version":1,"sip":{"websocket":"wss://edge.example.test/sip","access":"external"}}"#
            ),
            Some(External)
        );
        assert_eq!(
            parse_access(br#"{"sip":{"access":"External"}}"#),
            Some(External)
        );
        assert_eq!(
            parse_access(br#"{"sip":{"access":"internal"}}"#),
            Some(Internal)
        );
        for no in [
            &br#"{"sip":{"websocket":"wss://a.example.test/sip"}}"#[..],
            br#"{"sip":{"access":"outside"}}"#,
            br#"{"sip":{"access":true}}"#,
            br#"{"access":"external"}"#,
            b"not json",
        ] {
            assert_eq!(parse_access(no), None);
        }
    }

    /// SR-85: DTLS-SRTP only when the server says exactly `true`.
    #[test]
    fn sfu_only_when_announced() {
        assert!(parse_sfu(
            br#"{"version":1,"media":{"sfu":true,"dtls_srtp":true}}"#
        ));
        for no in [
            &br#"{"media":{"sfu":false}}"#[..],
            br#"{"media":{"sfu":"true"}}"#,
            br#"{"sfu":true}"#,
            br#"{"media":{"dtls_srtp":true}}"#,
        ] {
            assert!(!parse_sfu(no));
        }
    }

    #[test]
    fn dtls_srtp_only_when_announced() {
        assert!(parse_dtls_srtp(
            br#"{"version":1,"media":{"dtls_srtp":true}}"#
        ));
        for no in [
            &br#"{"version":1}"#[..],
            br#"{"media":{"dtls_srtp":false}}"#,
            br#"{"media":{"dtls_srtp":"true"}}"#,
            br#"{"media":true}"#,
            b"not json",
        ] {
            assert!(!parse_dtls_srtp(no));
        }
        let mut big = br#"{"media":{"dtls_srtp":true}}"#.to_vec();
        big.resize(MAX_BODY + 1, b' ');
        assert!(!parse_dtls_srtp(&big));
    }

    /// SR-86: RFC 8656 TURN only when the server says exactly `true`; independent of DTLS-SRTP.
    #[test]
    fn rfc_turn_only_when_announced() {
        let both = br#"{"version":1,"media":{"dtls_srtp":true,"turn_rfc8656":true}}"#;
        assert!(parse_turn_rfc8656(both) && parse_dtls_srtp(both));
        assert!(parse_turn_rfc8656(br#"{"media":{"turn_rfc8656":true}}"#));
        assert!(!parse_dtls_srtp(br#"{"media":{"turn_rfc8656":true}}"#));
        for no in [
            &br#"{"version":1}"#[..],
            br#"{"media":{"dtls_srtp":true}}"#,
            br#"{"media":{"turn_rfc8656":1}}"#,
            br#"{"media":{"turn_rfc8656":"true"}}"#,
            br#"{"turn_rfc8656":true}"#,
            b"not json",
        ] {
            assert!(!parse_turn_rfc8656(no));
        }
        let mut big = br#"{"media":{"turn_rfc8656":true}}"#.to_vec();
        big.resize(MAX_BODY + 1, b' ');
        assert!(!parse_turn_rfc8656(&big));
    }

    #[test]
    fn the_url_lies_on_the_sip_domain() {
        assert_eq!(
            url("Contoso.test").as_deref(),
            Some("https://contoso.test/.well-known/commscraft")
        );
        assert_eq!(url("192.0.2.1"), None);
        assert_eq!(url("contoso.test/x"), None);
    }
}
