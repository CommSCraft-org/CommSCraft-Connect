//! The address book web service (MS-DLX): search and distribution list expansion over HTTPS,
//! for the command-line tool and the desktop client. A Kerberos sign-in tries HTTP Negotiate
//! with Kerberos first (RFC 4559; servers without NTLM, e.g. under BSI rules); a refusal falls
//! back to NTLM (MS-NTHT) as before, and the host is not asked with Kerberos again in this
//! process.
//!
//! Security by design: only services in the user's SIP domain or a trusted domain get any
//! authentication; TLS is verified; answers are parsed by the bounded `dlx` parser.

use crate::setup::Trust;
use commscraft_net::TlsClient;
use commscraft_provisioning::{ServerConfiguration, ServiceUrl};
use std::time::Duration;

/// The NTLM step of the session's registrar for HTTP: NEGOTIATE, CHALLENGE and the server's
/// certificate (channel binding) in, AUTHENTICATE out.
pub type HttpNtlm<'a> = dyn FnMut(&[u8], &[u8], Option<&[u8]>) -> Result<Vec<u8>, String> + 'a;

/// A Kerberos token for HTTP Negotiate to the web service on a host (`HTTP/<host>`); `None` when
/// the sign-in does not use Kerberos.
pub type HttpKerberos<'a> = dyn FnMut(&str, Option<&[u8]>) -> Option<Result<Vec<u8>, String>> + 'a;

/// Hosts that refused HTTP Negotiate in this process: asked with NTLM only from then on.
static KERBEROS_REFUSED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

fn kerberos_refused(host: &str) -> bool {
    KERBEROS_REFUSED
        .lock()
        .map(|l| l.iter().any(|h| h.eq_ignore_ascii_case(host)))
        .unwrap_or(false)
}

fn refuse_kerberos(host: &str) {
    if let Ok(mut l) = KERBEROS_REFUSED.lock() {
        if l.len() < 64 && !l.iter().any(|h| h.eq_ignore_ascii_case(host)) {
            l.push(host.to_ascii_lowercase());
        }
    }
}

/// One request with HTTP Negotiate and a Kerberos token (one leg, RFC 4559 §4.2) when the
/// sign-in uses Kerberos and the host has not refused it; `None` means "use NTLM": no token, a
/// 401 (the host is remembered) or a failed request.
pub fn try_kerberos(
    url: &commscraft_url::HttpsUrl,
    kerberos: Option<&mut HttpKerberos<'_>>,
    send: &mut dyn FnMut(
        &mut commscraft_net::http::Authorize<'_>,
    )
        -> Result<commscraft_net::http::HttpResponse, commscraft_net::NetError>,
    log: &mut dyn FnMut(&str),
) -> Option<commscraft_net::http::HttpResponse> {
    use commscraft_sipae::base64;
    let kerberos = kerberos?;
    if kerberos_refused(&url.host) {
        return None;
    }
    // The token is made for the connection the request goes over: its server certificate gives
    // the channel binding (RFC 5929 `tls-server-end-point`, as for NTLM).
    let mut failed: Option<String> = None;
    let host = url.host.clone();
    let mut auth = |challenge: Option<&str>, cert: Option<&[u8]>| match challenge {
        None => match kerberos(&host, cert) {
            Some(Ok(token)) => Ok(format!("Negotiate {}", base64::encode(&token))),
            Some(Err(e)) => {
                failed = Some(e.clone());
                Err(commscraft_net::NetError::Io(std::io::Error::other(e)))
            }
            None => {
                failed = Some("the sign-in does not use Kerberos".into());
                Err(commscraft_net::NetError::Io(std::io::Error::other(
                    "no Kerberos",
                )))
            }
        },
        // A further leg is not part of a Kerberos exchange: stop here.
        Some(_) => Err(commscraft_net::NetError::Io(std::io::Error::other(
            "Negotiate needs another leg",
        ))),
    };
    let sent = send(&mut auth);
    // A failure to make the token is not the host's refusal.
    if let Some(e) = failed {
        log(&format!("  Kerberos not used ({e}); NTLM"));
        return None;
    }
    match sent {
        Ok(r) if r.status != 401 => {
            log("  authentication: Kerberos (HTTP Negotiate)");
            Some(r)
        }
        Ok(_) => {
            log("  Kerberos not accepted (401); NTLM");
            refuse_kerberos(&url.host);
            None
        }
        Err(e) => {
            log(&format!("  Kerberos not used ({e}); NTLM"));
            refuse_kerberos(&url.host);
            None
        }
    }
}

/// A POST with Kerberos ([`try_kerberos`]) or else NTLM ([`ntlm_post`]).
#[allow(clippy::too_many_arguments)]
pub fn auth_post(
    tls: &TlsClient,
    url: &commscraft_url::HttpsUrl,
    headers: &[(&str, &str)],
    body: &str,
    user_agent: &str,
    ntlm: &mut HttpNtlm<'_>,
    kerberos: Option<&mut HttpKerberos<'_>>,
    log: &mut dyn FnMut(&str),
) -> Result<commscraft_net::http::HttpResponse, String> {
    // SR-84: signed in with a token of the server's identity provider, its services take it.
    let mut with_token = |extra: &[(&str, &str)],
                          auth: &mut commscraft_net::http::Authorize<'_>| {
        let all: Vec<(&str, &str)> = headers.iter().chain(extra).copied().collect();
        commscraft_net::http::post_with_auth(
            tls,
            url,
            &all,
            body.as_bytes(),
            user_agent,
            Duration::from_secs(15),
            auth,
        )
    };
    if let Some(r) = crate::web_token::send_with("POST", url, &mut with_token) {
        if r.is_ok() {
            log("  authentication: sign-in token (DPoP)");
        }
        return r;
    }
    let mut send = |auth: &mut commscraft_net::http::Authorize<'_>| {
        commscraft_net::http::post_with_auth(
            tls,
            url,
            headers,
            body.as_bytes(),
            user_agent,
            Duration::from_secs(15),
            auth,
        )
    };
    match try_kerberos(url, kerberos, &mut send, log) {
        Some(r) => Ok(r),
        None => ntlm_post(tls, url, headers, body, user_agent, ntlm),
    }
}

/// A POST with NTLM per MS-NTHT on one connection: NEGOTIATE in the first request,
/// AUTHENTICATE after the 401 with the CHALLENGE.
pub fn ntlm_post(
    tls: &TlsClient,
    url: &commscraft_url::HttpsUrl,
    headers: &[(&str, &str)],
    body: &str,
    user_agent: &str,
    ntlm: &mut HttpNtlm<'_>,
) -> Result<commscraft_net::http::HttpResponse, String> {
    use commscraft_sipae::base64;
    let negotiate =
        commscraft_ntlm::messages::negotiate_message(commscraft_ntlm::messages::HTTP_NEGOTIATE);
    let mut auth_err: Option<String> = None;
    commscraft_net::http::post_with_auth(
        tls,
        url,
        headers,
        body.as_bytes(),
        user_agent,
        Duration::from_secs(15),
        &mut |challenge, cert| match challenge {
            None => Ok(format!("NTLM {}", base64::encode(&negotiate))),
            Some(ch) => {
                let token = ch
                    .strip_prefix("NTLM ")
                    .and_then(|b| base64::decode(b.trim()).ok());
                let answer = token
                    .ok_or_else(|| "no NTLM challenge".to_string())
                    .and_then(|t| ntlm(&negotiate, &t, cert));
                match answer {
                    Ok(a) => Ok(format!("NTLM {}", base64::encode(&a))),
                    Err(e) => {
                        auth_err = Some(e);
                        Err(commscraft_net::NetError::Io(std::io::Error::other("NTLM")))
                    }
                }
            }
        },
    )
    .map_err(|e| auth_err.take().unwrap_or_else(|| e.to_string()))
}

/// One SOAP call to the first usable address book service of provisioning; `log` gets the
/// URL used.
#[allow(clippy::too_many_arguments)]
pub fn dlx_call(
    tls: &TlsClient,
    trust: &Trust,
    services: Option<&ServerConfiguration>,
    action: &str,
    body: &str,
    user_agent: &str,
    ntlm: &mut HttpNtlm<'_>,
    mut kerberos: Option<&mut HttpKerberos<'_>>,
    log: &mut dyn FnMut(&str),
) -> Result<(u16, String), String> {
    let c = services.ok_or("no provisioning yet (address book service unknown)")?;
    if c.dlx_enabled == Some(false) {
        return Err("the address book web service is disabled by the server".into());
    }
    // The client's own side first (internal inside, external outside the company network).
    let mut candidates: Vec<&ServiceUrl> =
        crate::calls::own_side_first(&c.dlx_internal, &c.dlx_external)
            .into_iter()
            .chain(crate::calls::own_side_first(
                &c.abwq_internal,
                &c.abwq_external,
            ))
            .flatten()
            .collect();
    // The service that answered last is asked first (also where the location is wrong).
    if let Some(last) = ANSWERED.lock().ok().and_then(|l| l.clone()) {
        if let Some(i) = candidates.iter().position(|s| s.url == last) {
            let s = candidates.remove(i);
            candidates.insert(0, s);
        }
    }
    if candidates.is_empty() {
        return Err("the server announced no address book web service".into());
    }
    // Every service's error: outside the company network the own side's comes first, and an
    // unreachable internal URL tried after it does not hide it.
    let mut errors: Vec<String> = Vec::new();
    for s in candidates {
        if !s.in_user_domain && !trust.trusts(&s.host) {
            errors.push(format!(
                "{} is outside your SIP domain and not trusted",
                s.host
            ));
            continue;
        }
        let Some(url) = commscraft_url::parse_https(&s.url) else {
            continue;
        };
        log(&format!("  POST {} ({action})", s.url));
        match auth_post(
            tls,
            &url,
            &[
                ("Content-Type", commscraft_dlx::CONTENT_TYPE),
                ("SOAPAction", action),
            ],
            body,
            user_agent,
            ntlm,
            kerberos.as_deref_mut(),
            log,
        ) {
            Ok(r) if r.status == 401 => return Err("not authorized (401)".into()),
            Ok(r) => {
                if let Ok(mut l) = ANSWERED.lock() {
                    *l = Some(s.url.clone());
                }
                return Ok((r.status, String::from_utf8_lossy(&r.body).to_string()));
            }
            Err(e) => errors.push(e),
        }
    }
    Err(if errors.is_empty() {
        "no usable service".to_string()
    } else {
        errors.join("; ")
    })
}

/// The URL of the address book web service that answered last (for this process).
static ANSWERED: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Address book search (MS-DLX SearchAbEntry, OB-44).
#[allow(clippy::too_many_arguments)]
pub fn search(
    tls: &TlsClient,
    trust: &Trust,
    services: Option<&ServerConfiguration>,
    query: &str,
    user_agent: &str,
    ntlm: &mut HttpNtlm<'_>,
    kerberos: Option<&mut HttpKerberos<'_>>,
    log: &mut dyn FnMut(&str),
) -> Result<Vec<commscraft_dlx::Entry>, String> {
    let body = commscraft_dlx::search_request(query).map_err(|e| format!("{e:?}"))?;
    let (status, text) = dlx_call(
        tls,
        trust,
        services,
        commscraft_dlx::SOAP_ACTION,
        &body,
        user_agent,
        ntlm,
        kerberos,
        log,
    )?;
    // A SOAP fault comes with 500.
    match commscraft_dlx::parse_response(&text) {
        Ok(found) if status == 200 => Ok(found),
        Err(commscraft_dlx::Error::Fault(f)) => Err(format!("server fault: {f}")),
        Err(e) if status == 200 => Err(format!("{e:?}")),
        _ => Err(format!("HTTP {status}")),
    }
}

/// Distribution list expansion (MS-DLX ExpandDistributionList, DL-04).
#[allow(clippy::too_many_arguments)]
pub fn expand(
    tls: &TlsClient,
    trust: &Trust,
    services: Option<&ServerConfiguration>,
    group: &str,
    user_agent: &str,
    ntlm: &mut HttpNtlm<'_>,
    kerberos: Option<&mut HttpKerberos<'_>>,
    log: &mut dyn FnMut(&str),
) -> Result<commscraft_dlx::Expansion, String> {
    expand_with_answer(tls, trust, services, group, user_agent, ntlm, kerberos, log).map(|(x, _)| x)
}

/// [`expand`] with the server's answer as text (to keep it: `dl_cache`).
#[allow(clippy::too_many_arguments)]
pub fn expand_with_answer(
    tls: &TlsClient,
    trust: &Trust,
    services: Option<&ServerConfiguration>,
    group: &str,
    user_agent: &str,
    ntlm: &mut HttpNtlm<'_>,
    kerberos: Option<&mut HttpKerberos<'_>>,
    log: &mut dyn FnMut(&str),
) -> Result<(commscraft_dlx::Expansion, String), String> {
    let body = commscraft_dlx::expand_request(group).map_err(|e| format!("{e:?}"))?;
    let (status, text) = dlx_call(
        tls,
        trust,
        services,
        commscraft_dlx::EXPAND_SOAP_ACTION,
        &body,
        user_agent,
        ntlm,
        kerberos,
        log,
    )?;
    match commscraft_dlx::parse_expand_response(&text) {
        Ok(x) if status == 200 => Ok((x, text)),
        Err(commscraft_dlx::Error::Fault(f)) => Err(format!("server fault: {f}")),
        Err(e) if status == 200 => Err(format!("{e:?}")),
        _ => Err(format!("HTTP {status}")),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use commscraft_net::http::{Authorize, HttpResponse};
    use commscraft_net::NetError;

    fn answer(status: u16) -> HttpResponse {
        HttpResponse {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    /// Calls `try_kerberos` for `host` with a server that answers `status`; returns the result
    /// and the Authorization header the server saw.
    fn run(
        host: &str,
        kerberos: Option<&mut HttpKerberos<'_>>,
        status: u16,
    ) -> (Option<HttpResponse>, Option<String>) {
        let url = commscraft_url::parse_https(&format!("https://{host}/abs/handler")).unwrap();
        let mut seen = None;
        let mut send = |auth: &mut Authorize<'_>| -> Result<HttpResponse, NetError> {
            // The connection's server certificate goes to the token (channel binding).
            seen = Some(auth(None, Some(b"CERT"))?);
            if status == 401 {
                // A Negotiate continuation is refused: Kerberos has one leg only.
                assert!(auth(Some("Negotiate abc"), None).is_err());
            }
            Ok(answer(status))
        };
        let r = try_kerberos(&url, kerberos, &mut send, &mut |_| {});
        (r, seen)
    }

    #[test]
    fn kerberos_goes_first_and_a_refusing_host_gets_ntlm_from_then_on() {
        let mut k = |h: &str, cert: Option<&[u8]>| {
            assert_eq!(cert, Some(&b"CERT"[..]), "made for the connection");
            Some(Ok(format!("ticket for {h}").into_bytes()))
        };
        let (r, seen) = run("dlx.kerberos.invalid", Some(&mut k), 200);
        assert_eq!(r.map(|r| r.status), Some(200));
        assert_eq!(
            seen.as_deref(),
            Some("Negotiate dGlja2V0IGZvciBkbHgua2VyYmVyb3MuaW52YWxpZA==")
        );
        // A 401 means NTLM, and the host is not asked with Kerberos again.
        let (r, _) = run("sfb.refuses.invalid", Some(&mut k), 401);
        assert!(r.is_none());
        let (r, seen) = run("sfb.refuses.invalid", Some(&mut k), 200);
        assert!(r.is_none() && seen.is_none());
    }

    #[test]
    fn without_a_kerberos_sign_in_nothing_is_sent() {
        let (r, seen) = run("ntlm.only.invalid", None, 200);
        assert!(r.is_none() && seen.is_none());
        let mut none = |_: &str, _: Option<&[u8]>| None;
        let (r, seen) = run("ntlm.only.invalid", Some(&mut none), 200);
        assert!(r.is_none() && seen.is_none());
        let mut failing = |_: &str, _: Option<&[u8]>| Some(Err("no ticket".to_string()));
        let (r, seen) = run("ntlm.only.invalid", Some(&mut failing), 200);
        assert!(r.is_none() && seen.is_none());
    }
}
