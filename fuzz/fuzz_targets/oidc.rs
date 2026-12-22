//! The sign-in at an identity provider (SR-84): provider metadata, token and device answers,
//! the browser's redirect, the stored secret, `auth.oidc` of the server document and the
//! handshake's 401 challenge.
#![no_main]
use commscraft_oidc::{authorize, metadata, pkce::Pkce, stored::Stored, token};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let issuer = "https://idp.contoso.test";
    let status = if sel & 0x80 == 0 { 200 } else { 400 };
    let _ = metadata::parse(rest, issuer);
    let _ = token::parse(status, Some("n"), rest, u64::from(sel));
    let _ = token::parse_device(status, rest, u64::MAX - u64::from(sel));
    let _ = commscraft_discovery::wellknown::parse_auth(rest);
    if let Ok(text) = std::str::from_utf8(rest) {
        let _ = Stored::from_secret(text);
        let _ = commscraft_oidc::challenge_error(text);
    }
    let _ = authorize::request_target(rest);
    // Both kinds of provider: one that promises `iss` (RFC 9207) and one that does not.
    let doc: &[u8] = if sel & 1 == 1 {
        br#"{"issuer":"https://idp.contoso.test","authorization_endpoint":"https://idp.contoso.test/a","token_endpoint":"https://idp.contoso.test/t","authorization_response_iss_parameter_supported":true}"#
    } else {
        br#"{"issuer":"https://idp.contoso.test","authorization_endpoint":"https://idp.contoso.test/a","token_endpoint":"https://idp.contoso.test/t"}"#
    };
    if let Ok(m) = metadata::parse(doc, issuer) {
        let p = authorize::start(&m, "c", "openid", 1, "j", Pkce::from_random([sel; 32]), [sel; 16]);
        if let Ok(t) = std::str::from_utf8(rest) {
            let _ = p.finish(t);
        }
    }
});
