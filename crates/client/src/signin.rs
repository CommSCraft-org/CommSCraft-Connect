//! Sign-in at a CommSCraft Core with its OpenID Connect provider (SR-84): the HTTP side of
//! `commscraft-oidc`.
//!
//! - The provider comes from the server's `/.well-known/commscraft` (`auth.oidc`), its endpoints
//!   from its metadata – `https` only, verified like every other connection.
//! - Desktop: authorization code flow in the system browser with a loopback redirect on
//!   `127.0.0.1` and PKCE ([RFC 8252] §7.3, [RFC 7636]); the client never sees the password.
//! - Command line: the device grant ([RFC 8628]); the user signs in on any browser.
//! - Every token is DPoP-bound to a device key ([RFC 9449]); a stolen token alone is worthless.
//! - Tokens and the key are never written to logs.
//!
//! [RFC 8252]: https://www.rfc-editor.org/rfc/rfc8252
//! [RFC 7636]: https://www.rfc-editor.org/rfc/rfc7636
//! [RFC 8628]: https://www.rfc-editor.org/rfc/rfc8628
//! [RFC 9449]: https://www.rfc-editor.org/rfc/rfc9449

use commscraft_discovery::wellknown::IdentityProvider;
use commscraft_net::TlsClient;
use commscraft_oidc::{authorize, dpop::DeviceKey, dpop::ProofFor, metadata, token, Error};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(10);
/// How long we wait for the browser to come back (inference: a sign-in with a second factor).
pub const BROWSER_WAIT: Duration = Duration::from_secs(300);

fn user_agent() -> String {
    format!("CommSCraft/{}", env!("CARGO_PKG_VERSION"))
}

/// Unix seconds.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// A provider with its endpoints and the device key of this sign-in.
pub struct Provider {
    /// The identity provider.
    pub idp: IdentityProvider,
    /// Its metadata.
    pub meta: metadata::Metadata,
    /// The device key.
    pub key: DeviceKey,
}

impl std::fmt::Debug for Provider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Provider")
            .field("issuer", &self.idp.issuer)
            .finish_non_exhaustive()
    }
}

impl Provider {
    /// Reads the provider's metadata; `key` is the stored device key or a new one.
    pub fn discover(
        tls: &TlsClient,
        idp: IdentityProvider,
        key: DeviceKey,
    ) -> Result<Self, String> {
        let url = commscraft_url::parse_https(&metadata::url(&idp.issuer))
            .ok_or("identity provider: unusable issuer")?;
        let resp = commscraft_net::http::get(tls, &url, "application/json", &user_agent(), TIMEOUT)
            .map_err(|e| format!("identity provider: {e}"))?;
        if resp.status != 200 {
            return Err(format!("identity provider metadata: HTTP {}", resp.status));
        }
        let meta = metadata::parse(&resp.body, &idp.issuer)
            .map_err(|e| format!("identity provider metadata: {e}"))?;
        Ok(Self { idp, meta, key })
    }

    /// One token endpoint request with a fresh proof; repeated once with the server's nonce.
    fn token_call(&self, tls: &TlsClient, body: &str) -> Result<token::Answer, String> {
        let url = commscraft_url::parse_https(&self.meta.token_endpoint)
            .ok_or("identity provider: unusable token endpoint")?;
        let mut nonce: Option<String> = None;
        for _ in 0..2 {
            let proof = self
                .key
                .proof(&ProofFor {
                    method: "POST",
                    uri: &self.meta.token_endpoint,
                    now: now(),
                    access_token: None,
                    nonce: nonce.as_deref(),
                })
                .map_err(|e| e.to_string())?;
            let resp = commscraft_net::http::post(
                tls,
                &url,
                &[
                    ("Content-Type", "application/x-www-form-urlencoded"),
                    ("Accept", "application/json"),
                    ("DPoP", &proof),
                ],
                body.as_bytes(),
                &user_agent(),
                TIMEOUT,
            )
            .map_err(|e| format!("identity provider: {e}"))?;
            let n = resp.header("dpop-nonce").ok().flatten();
            match token::parse(resp.status, n, &resp.body, now()) {
                Ok(token::Answer::UseNonce(n)) if nonce.is_none() => nonce = Some(n),
                Ok(token::Answer::UseNonce(_)) => {
                    return Err("identity provider: nonce refused".into())
                }
                Ok(a) => return Ok(a),
                Err(e) => return Err(format!("identity provider: {e}")),
            }
        }
        Err("identity provider: nonce refused".into())
    }

    /// Fresh tokens for a refresh token (RFC 6749 §6); a rotated refresh token replaces the
    /// old one, else the old one stays.
    pub fn refresh(&self, tls: &TlsClient, refresh: &str) -> Result<token::Tokens, String> {
        match self.token_call(tls, &token::refresh_request(refresh, &self.idp.client_id))? {
            token::Answer::Tokens(mut t) => {
                if t.refresh.is_none() {
                    t.refresh = Some(zeroize::Zeroizing::new(refresh.to_string()));
                }
                Ok(t)
            }
            _ => Err("identity provider: unexpected answer to a refresh".into()),
        }
    }

    /// The device grant (RFC 8628): `show` gets the code and the address for the user;
    /// `cancelled` is asked between polls.
    pub fn device(
        &self,
        tls: &TlsClient,
        show: &mut dyn FnMut(&token::Device),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<token::Tokens, String> {
        let endpoint = self
            .meta
            .device_authorization_endpoint
            .as_deref()
            .ok_or("the identity provider offers no device sign-in")?;
        let url = commscraft_url::parse_https(endpoint)
            .ok_or("identity provider: unusable device endpoint")?;
        let pkce = commscraft_oidc::pkce::Pkce::generate().map_err(|e| e.to_string())?;
        let resp = commscraft_net::http::post(
            tls,
            &url,
            &[
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Accept", "application/json"),
            ],
            token::device_request(&self.idp.client_id, &self.idp.scope, &pkce.challenge).as_bytes(),
            &user_agent(),
            TIMEOUT,
        )
        .map_err(|e| format!("identity provider: {e}"))?;
        let device = token::parse_device(resp.status, &resp.body, now())
            .map_err(|e| format!("identity provider: {e}"))?;
        show(&device);
        let mut interval = device.interval;
        let body =
            token::device_token_request(&device.device_code, &self.idp.client_id, pkce.verifier());
        loop {
            let until = Instant::now() + Duration::from_secs(interval);
            while Instant::now() < until {
                if cancelled() {
                    return Err("sign-in cancelled".into());
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            if now() >= device.expires_at {
                return Err("the sign-in code expired".into());
            }
            match self.token_call(tls, &body)? {
                token::Answer::Tokens(t) => return Ok(t),
                token::Answer::Pending | token::Answer::UseNonce(_) => {}
                // RFC 8628 §3.5: five seconds more for this and all later polls.
                token::Answer::SlowDown => interval = interval.saturating_add(5).min(300),
            }
        }
    }

    /// The authorization code flow in the system browser: `open` shows the URL (portal
    /// OpenURI); the answer comes to a loopback listener on `127.0.0.1` (RFC 8252 §7.3).
    pub fn browser(
        &self,
        tls: &TlsClient,
        open: &mut dyn FnMut(&str) -> Result<(), String>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<token::Tokens, String> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| format!("loopback: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("loopback: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("loopback: {e}"))?
            .port();
        let pkce = commscraft_oidc::pkce::Pkce::generate().map_err(|e| e.to_string())?;
        let random = commscraft_oidc::random::<16>().map_err(|e| e.to_string())?;
        let pending = authorize::start(
            &self.meta,
            &self.idp.client_id,
            &self.idp.scope,
            port,
            &self.key.thumbprint(),
            pkce,
            random,
        );
        open(&pending.url)?;
        let until = Instant::now() + BROWSER_WAIT;
        let code = loop {
            if cancelled() {
                return Err("sign-in cancelled".into());
            }
            if Instant::now() >= until {
                return Err("no answer from the browser".into());
            }
            let stream = match listener.accept() {
                Ok((s, _)) => s,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
                Err(e) => return Err(format!("loopback: {e}")),
            };
            match callback(stream, &pending) {
                // Another request (a favicon, a stale tab): keep waiting.
                Ok(None) => {}
                Ok(Some(c)) => break c,
                Err(e) => return Err(format!("sign-in: {e}")),
            }
        };
        let body = token::code_request(
            &code.0,
            &pending.redirect_uri,
            &self.idp.client_id,
            pending.pkce.verifier(),
        );
        match self.token_call(tls, &body)? {
            token::Answer::Tokens(t) => Ok(t),
            _ => Err("identity provider: unexpected answer to the code exchange".into()),
        }
    }
}

/// A connection that took over the endpoint (make-before-break, SR-84).
pub struct Moved {
    /// The new connection.
    pub conn: commscraft_net::SipConnection,
    /// Its registrar.
    pub reg: commscraft_register::Registrar<commscraft_net::OsRandom>,
    /// Its registration.
    pub registration: commscraft_register::Registration,
    /// `host:port` of the new connection for Via.
    pub via_host: String,
    /// The local address of the new connection.
    pub local_ip: std::net::IpAddr,
}

/// Opens a new connection to `target` with the handshake `headers` (fresh tokens) and
/// registers the same endpoint there (`template`: the registration settings of the running
/// one; same endpoint ID, so the same instance – the registrar moves the binding). The caller
/// hands it to its engine (`Engine::hand_over`) and drops the old connection.
pub fn new_connection(
    tls: &TlsClient,
    target: (&str, u16),
    path: &str,
    headers: commscraft_net::HandshakeHeaders<'_>,
    template: &commscraft_register::Config,
    trace: &mut dyn FnMut(&str, &commscraft_sip_msg::Message),
) -> Result<Moved, String> {
    use commscraft_register::{Event, Password, Registrar};
    let mut conn = tls
        .connect_ws_with(target.0, target.1, path, TIMEOUT, Some(headers))
        .map_err(|e| e.to_string())?;
    let local = conn.local_addr().map_err(|e| e.to_string())?;
    let local_host = match local {
        std::net::SocketAddr::V4(v4) => v4.ip().to_string(),
        std::net::SocketAddr::V6(v6) => format!("[{}]", v6.ip()),
    };
    let mut cfg = template.clone();
    cfg.local_host = local_host.clone();
    cfg.local_port = local.port();
    let rng = commscraft_net::OsRandom::new().map_err(|e| e.to_string())?;
    let mut reg = Registrar::new(cfg, Password::new(String::new()), rng)
        .map_err(|e| format!("configuration: {e:?}"))?
        .with_transport_binding();
    conn.set_timeout(Duration::from_millis(100))
        .map_err(|e| e.to_string())?;
    let first = reg.start(now());
    trace(">>>", &first);
    conn.send(&first).map_err(|e| e.to_string())?;
    let until = Instant::now() + TIMEOUT;
    while Instant::now() < until {
        let Some(m) = conn.recv().map_err(|e| e.to_string())? else {
            continue;
        };
        trace("<<<", &m);
        let mut registered = None;
        for e in reg.on_message(&m, now()) {
            match e {
                Event::Send(m) => {
                    trace(">>>", &m);
                    conn.send(&m).map_err(|e| e.to_string())?
                }
                Event::Registered(r) => registered = Some(r),
                Event::Failed(f) => return Err(format!("registration: {f:?}")),
                _ => {}
            }
        }
        if let Some(registration) = registered {
            return Ok(Moved {
                conn,
                reg,
                registration,
                via_host: format!("{local_host}:{}", local.port()),
                local_ip: local.ip(),
            });
        }
    }
    Err("no answer to the registration on the new connection".into())
}

/// The page the browser shows after the redirect (no external resources, no script).
const DONE_PAGE: &str =
    "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>CommSCraft</title></head>\
<body><p>CommSCraft: sign-in finished. You can close this tab.</p></body></html>";

/// The page after a redirect that ends the sign-in with an error (the provider refused, or the
/// answer named another provider): never "finished".
const FAILED_PAGE: &str =
    "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>CommSCraft</title></head>\
<body><p>CommSCraft: sign-in failed. Close this tab and see CommSCraft.</p></body></html>";

/// Ends the answer without a reset: the rest of the browser's request (its headers) is still
/// unread, and closing a socket with unread data sends a TCP RST that can make the browser drop
/// the page (RFC 1122 §4.2.2.13; RFC 9112 §9.6 asks for this half-close). The rest is read and
/// discarded, at most 64 KiB and 500 ms.
fn close_gently(s: &mut TcpStream) {
    let _ = s.flush();
    let _ = s.shutdown(Shutdown::Write);
    let _ = s.set_read_timeout(Some(Duration::from_millis(100)));
    let until = Instant::now() + Duration::from_millis(500);
    let mut buf = [0u8; 4096];
    let mut left = 64 * 1024usize;
    while left > 0 && Instant::now() < until {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => left = left.saturating_sub(n),
        }
    }
}

/// Reads one request on the loopback listener: `Some(code)` for our redirect, `None` for any
/// other request (answered 404 or 400), `Err` when the provider refused.
fn callback(s: TcpStream, pending: &authorize::Pending) -> Result<Option<authorize::Code>, Error> {
    callback_within(s, pending, CALLBACK_BUDGET)
}

/// How long one connection to the loopback port may take to send its request line, in total
/// (SR-87): a browser sends it at once; a local process that trickles octets cannot hold the
/// wait – and with it the user's cancel – any longer.
const CALLBACK_BUDGET: Duration = Duration::from_secs(2);

fn callback_within(
    mut s: TcpStream,
    pending: &authorize::Pending,
    budget: Duration,
) -> Result<Option<authorize::Code>, Error> {
    let _ = s.set_nonblocking(false);
    let until = Instant::now() + budget;
    // The request line carries the authorization code: reserved once, wiped when it goes
    // (issue #486).
    let mut line = zeroize::Zeroizing::new(Vec::with_capacity(authorize::MAX_REQUEST_LINE + 1));
    let mut b = [0u8; 1];
    while line.len() <= authorize::MAX_REQUEST_LINE {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() || s.set_read_timeout(Some(left)).is_err() {
            return Ok(None);
        }
        match s.read(&mut b) {
            Ok(1) if b[0] == b'\n' => break,
            Ok(1) => line.push(b[0]),
            _ => return Ok(None),
        }
    }
    let answer = |s: &mut TcpStream, status: &str, body: &str| {
        let _ = write!(
            s,
            "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
             Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        close_gently(s);
    };
    let Ok(target) = authorize::request_target(&line) else {
        answer(&mut s, "400 Bad Request", "");
        return Ok(None);
    };
    match pending.finish(&target) {
        Ok(code) => {
            answer(&mut s, "200 OK", DONE_PAGE);
            Ok(Some(code))
        }
        Err(Error::Malformed) | Err(Error::State) => {
            answer(&mut s, "404 Not Found", "");
            Ok(None)
        }
        Err(e) => {
            answer(&mut s, "200 OK", FAILED_PAGE);
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn pending() -> authorize::Pending {
        let meta = metadata::Metadata {
            issuer: "https://idp.contoso.test".into(),
            authorization_endpoint: "https://idp.contoso.test/auth".into(),
            token_endpoint: "https://idp.contoso.test/token".into(),
            device_authorization_endpoint: None,
            iss_parameter_supported: false,
        };
        let pkce = commscraft_oidc::pkce::Pkce::from_random([7; 32]);
        authorize::start(&meta, "cid", "openid", 1, "jkt", pkce, [1; 16])
    }

    /// Sends `request` to a loopback listener and returns what `callback` made of it and the
    /// browser's answer.
    fn ask(request: &str) -> (Result<Option<String>, Error>, String) {
        let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = l.local_addr().unwrap();
        let req = request.to_string();
        let browser = std::thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            c.write_all(req.as_bytes()).unwrap();
            let mut out = String::new();
            let _ = c.read_to_string(&mut out);
            out
        });
        let (s, _) = l.accept().unwrap();
        let p = pending();
        let got = callback(s, &p).map(|c| c.map(|c| c.0.to_string()));
        (got, browser.join().unwrap())
    }

    /// SR-84: only our redirect with our state yields a code; anything else is ignored or ends
    /// the sign-in with the provider's error.
    #[test]
    fn the_loopback_takes_only_our_redirect() {
        let state = "AQEBAQEBAQEBAQEBAQEBAQ";
        let (got, page) = ask(&format!(
            "GET /callback?code=abc&state={state} HTTP/1.1\r\nHost: x\r\n\r\n"
        ));
        assert_eq!(got.unwrap().as_deref(), Some("abc"));
        assert!(
            page.starts_with("HTTP/1.1 200")
                && page.contains("no-store")
                && page.contains("sign-in finished")
        );
        let (got, page) = ask("GET /favicon.ico HTTP/1.1\r\n\r\n");
        assert!(matches!(got, Ok(None)) && page.starts_with("HTTP/1.1 404"));
        let (got, _) = ask("GET /callback?code=abc&state=other HTTP/1.1\r\n\r\n");
        assert!(matches!(got, Ok(None)));
        let (got, page) = ask("POST /callback HTTP/1.1\r\n\r\n");
        assert!(matches!(got, Ok(None)) && page.starts_with("HTTP/1.1 400"));
        let (got, page) = ask(&format!(
            "GET /callback?error=access_denied&state={state} HTTP/1.1\r\n\r\n"
        ));
        assert_eq!(got.unwrap_err(), Error::Provider("access_denied".into()));
        assert!(page.contains("sign-in failed") && !page.contains("finished"));
        let (got, page) = ask(&format!(
            "GET /callback?code=abc&state={state}&iss=https%3A%2F%2Fevil.test HTTP/1.1\r\n\r\n"
        ));
        assert_eq!(got.unwrap_err(), Error::Issuer);
        assert!(page.contains("sign-in failed") && !page.contains("finished"));
        let (got, _) = ask(&format!(
            "GET /{} HTTP/1.1\r\n\r\n",
            "a".repeat(authorize::MAX_REQUEST_LINE + 10)
        ));
        assert!(matches!(got, Ok(None)));
    }

    /// SR-87: a local process that trickles its request line (one octet every 50 ms, faster
    /// than any per-read timeout) is cut off by the connection's budget, not served for ever.
    #[test]
    fn a_trickling_loopback_client_is_cut_off() {
        let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = l.local_addr().unwrap();
        let slow = std::thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            for _ in 0..200 {
                if c.write_all(b"G").is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let (s, _) = l.accept().unwrap();
        let p = pending();
        let started = Instant::now();
        let got = callback_within(s, &p, Duration::from_millis(300));
        assert!(matches!(got, Ok(None)));
        let took = started.elapsed();
        assert!(took < Duration::from_secs(2), "took {took:?}");
        slow.join().unwrap();
    }
}
