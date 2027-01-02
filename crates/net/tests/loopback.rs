//! TLS over the loopback interface with a throw-away test CA (generated with the `openssl` command
//! at test time; no key material is committed). No external server is contacted.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)] // test helpers outside #[test] functions

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use commscraft_net::{NetError, TlsClient};
use commscraft_sip_msg::{Limits, Message, StreamDecoder};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::RootCertStore;

const NAME: &str = "pool.contoso.test";

fn openssl(dir: &Path, args: &[&str]) -> bool {
    Command::new("openssl")
        .current_dir(dir)
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Creates CA and leaf certificate; `None` if the openssl command is not available.
fn make_certs(tag: &str) -> Option<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("tls-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).ok()?;
    std::fs::write(
        dir.join("ext.cnf"),
        format!("subjectAltName=DNS:{NAME}\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n"),
    )
    .ok()?;
    let ok = openssl(
        &dir,
        &[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
            "-days",
            "2",
            "-subj",
            "/CN=CommSCraft Test CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign",
        ],
    ) && openssl(
        &dir,
        &[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            "leaf.key",
            "-out",
            "leaf.csr",
            "-subj",
            &format!("/CN={NAME}"),
        ],
    ) && openssl(
        &dir,
        &[
            "x509",
            "-req",
            "-in",
            "leaf.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            "leaf.pem",
            "-days",
            "2",
            "-extfile",
            "ext.cnf",
        ],
    );
    ok.then_some(dir)
}

fn server(
    dir: &Path,
) -> (
    std::net::SocketAddr,
    std::thread::JoinHandle<Option<Vec<u8>>>,
) {
    server_with(dir, commscraft_net::crypto_provider())
}

fn server_with(
    dir: &Path,
    provider: rustls::crypto::CryptoProvider,
) -> (
    std::net::SocketAddr,
    std::thread::JoinHandle<Option<Vec<u8>>>,
) {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(dir.join("leaf.pem"))
        .unwrap()
        .map(|c| c.unwrap())
        .collect();
    let key = PrivateKeyDer::from_pem_file(dir.join("leaf.key")).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().ok()?;
        tcp.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        let conn = rustls::ServerConnection::new(Arc::new(config)).ok()?;
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let mut decoder = StreamDecoder::new(Limits::default());
        let mut buf = [0u8; 4096];
        loop {
            if let Ok(Some(m)) = decoder.next_message() {
                let mut ok = Message::response(200, "OK");
                ok.push_header("Call-ID", m.call_id().ok()??);
                tls.write_all(&ok.to_bytes().ok()?).ok()?;
                tls.flush().ok()?;
                return m.to_bytes().ok();
            }
            let n = tls.read(&mut buf).ok()?;
            if n == 0 {
                return None;
            }
            decoder.push(&buf[..n]).ok()?;
        }
    });
    (addr, handle)
}

fn roots(dir: &Path) -> RootCertStore {
    let mut r = RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(dir.join("ca.pem")).unwrap() {
        r.add(c.unwrap()).unwrap();
    }
    r
}

#[test]
fn verified_tls_round_trip() {
    let Some(dir) = make_certs("ok") else {
        eprintln!("openssl not available; skipping");
        return;
    };
    let (addr, handle) = server(&dir);
    let client = TlsClient::with_roots(roots(&dir)).unwrap();
    let mut conn = client
        .connect_addr(addr, NAME, Duration::from_secs(5))
        .unwrap();
    assert!(conn
        .protocol_version()
        .is_some_and(|v| v.contains("TLSv1_3") || v.contains("TLSv1_2")));
    let mut req = Message::request("OPTIONS", "sip:pool.contoso.test");
    req.push_header("Call-ID", "abc");
    conn.send_raw(b"\r\n\r\n").unwrap(); // a keep-alive before the request is ignored
    conn.send(&req).unwrap();
    let resp = conn.recv().unwrap().unwrap();
    assert_eq!(resp.status_code(), Some(200));
    assert_eq!(resp.call_id().unwrap(), Some("abc"));
    assert_eq!(handle.join().unwrap(), Some(req.to_bytes().unwrap()));
}

#[test]
fn certificate_problems_fail_closed() {
    let Some(dir) = make_certs("bad") else {
        eprintln!("openssl not available; skipping");
        return;
    };
    // Wrong host name.
    let (addr, _h) = server(&dir);
    let client = TlsClient::with_roots(roots(&dir)).unwrap();
    assert!(matches!(
        client.connect_addr(addr, "other.contoso.test", Duration::from_secs(5)),
        Err(NetError::Tls(_))
    ));
    // Unknown CA (system trust store only).
    let (addr, _h) = server(&dir);
    if let Ok(system) = TlsClient::new(None) {
        assert!(matches!(
            system.connect_addr(addr, NAME, Duration::from_secs(5)),
            Err(NetError::Tls(_))
        ));
    }
    // The CA given as enterprise CA file works together with the system store.
    let (addr, h) = server(&dir);
    let pem = std::fs::read(dir.join("ca.pem")).unwrap();
    let with_ca = TlsClient::new(Some(&pem)).unwrap();
    let mut conn = with_ca
        .connect_addr(addr, NAME, Duration::from_secs(5))
        .unwrap();
    let mut req = Message::request("OPTIONS", "sip:pool.contoso.test");
    req.push_header("Call-ID", "x");
    conn.send(&req).unwrap();
    assert!(conn.recv().unwrap().is_some());
    drop(h);
}

/// HTTPS GET as used for Autodiscover: request line and headers, chunked answer.
#[test]
fn https_get_for_autodiscover() {
    let Some(dir) = make_certs("http") else {
        eprintln!("openssl not available; skipping");
        return;
    };
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(dir.join("leaf.pem"))
        .unwrap()
        .map(|c| c.unwrap())
        .collect();
    let key = PrivateKeyDer::from_pem_file(dir.join("leaf.key")).unwrap();
    let config =
        rustls::ServerConfig::builder_with_provider(Arc::new(commscraft_net::crypto_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let mut req = Vec::new();
        let mut b = [0u8; 1];
        while !req.ends_with(b"\r\n\r\n") {
            tls.read_exact(&mut b).unwrap();
            req.push(b[0]);
        }
        let body =
            "<AutodiscoverResponse AccessLocation=\"internal\"><Domain/></AutodiscoverResponse>";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.microsoft.rtc.autodiscover+xml; v=1\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
            body.len()
        );
        tls.write_all(resp.as_bytes()).unwrap();
        tls.conn.send_close_notify();
        let _ = tls.flush();
        String::from_utf8(req).unwrap()
    });
    let client = TlsClient::with_roots(roots(&dir)).unwrap();
    let url = commscraft_url::parse_https(&format!(
        "https://{NAME}:{}/?sipuri=john@contoso.test",
        addr.port()
    ))
    .unwrap();
    let mut r = commscraft_net::http::get_at(
        &client,
        addr,
        &url,
        "application/vnd.microsoft.rtc.autodiscover+xml;v=1",
        "CommSCraft/test",
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(r.status, 200);
    assert!(String::from_utf8(r.take_body())
        .unwrap()
        .starts_with("<AutodiscoverResponse"));
    let req = handle.join().unwrap();
    assert!(
        req.starts_with("GET /?sipuri=john@contoso.test HTTP/1.1\r\n"),
        "{req}"
    );
    assert!(req.contains(&format!("Host: {NAME}:{}\r\n", addr.port())));
    assert!(req.contains("Accept: application/vnd.microsoft.rtc.autodiscover+xml;v=1\r\n"));
    assert!(req.contains("Connection: close\r\n"));
}

/// POST with a two-round authentication on one kept-alive TLS connection (RFC 4559 style).
#[test]
fn post_with_connection_bound_authentication() {
    let Some(dir) = make_certs("auth") else {
        eprintln!("openssl not available; skipping");
        return;
    };
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(dir.join("leaf.pem"))
        .unwrap()
        .map(|c| c.unwrap())
        .collect();
    let leaf = certs[0].as_ref().to_vec();
    let key = PrivateKeyDer::from_pem_file(dir.join("leaf.key")).unwrap();
    let config =
        rustls::ServerConfig::builder_with_provider(Arc::new(commscraft_net::crypto_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let mut seen = Vec::new();
        for round in 0..2 {
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") {
                tls.read_exact(&mut b).unwrap();
                req.push(b[0]);
            }
            let head = String::from_utf8(req).unwrap();
            let len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            let mut body = vec![0u8; len];
            tls.read_exact(&mut body).unwrap();
            seen.push(
                head.lines()
                    .find(|l| l.starts_with("Authorization: "))
                    .unwrap()
                    .to_string(),
            );
            let resp = if round == 0 {
                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM Q0hBTExFTkdF\r\nContent-Length: 0\r\n\r\n".to_string()
            } else {
                "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: 2\r\n\r\nok"
                    .to_string()
            };
            tls.write_all(resp.as_bytes()).unwrap();
            tls.flush().unwrap();
        }
        seen
    });
    let client = TlsClient::with_roots(roots(&dir)).unwrap();
    // Connect by name to the loopback address: resolve through the test's own address.
    let url = commscraft_url::parse_https(&format!(
        "https://{NAME}:{}/groupexpansion/service.svc",
        addr.port()
    ))
    .unwrap();
    let mut rounds = Vec::new();
    let r = commscraft_net::http::post_with_auth_at(
        &client,
        addr,
        &url,
        &[("SOAPAction", "\"x\"")],
        b"<x/>",
        "CommSCraft/test",
        Duration::from_secs(5),
        &mut |ch, cert| {
            // Issue #42: the certificate of this very connection, for NTLM channel bindings.
            assert_eq!(cert, Some(leaf.as_slice()));
            rounds.push(ch.map(str::to_string));
            Ok(if ch.is_none() {
                "NTLM TkVHT1RJQVRF".into()
            } else {
                "NTLM QVVUSA==".into()
            })
        },
    )
    .unwrap();
    assert_eq!((r.status, r.body.as_slice()), (200, b"ok".as_slice()));
    assert_eq!(rounds, vec![None, Some("NTLM Q0hBTExFTkdF".into())]);
    assert_eq!(
        handle.join().unwrap(),
        vec![
            "Authorization: NTLM TkVHT1RJQVRF".to_string(),
            "Authorization: NTLM QVVUSA==".to_string()
        ]
    );
}

/// Issue #210: a server that trickles one octet just before each socket timeout cannot hold
/// the reader beyond the exchange's deadline (DEADLINE_FACTOR × timeout).
#[test]
fn a_trickling_server_meets_the_deadline() {
    let Some(dir) = make_certs("trickle") else {
        eprintln!("openssl not available; skipping");
        return;
    };
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(dir.join("leaf.pem"))
        .unwrap()
        .map(|c| c.unwrap())
        .collect();
    let key = PrivateKeyDer::from_pem_file(dir.join("leaf.key")).unwrap();
    let config =
        rustls::ServerConfig::builder_with_provider(Arc::new(commscraft_net::crypto_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let mut req = Vec::new();
        let mut b = [0u8; 1];
        while !req.ends_with(b"\r\n\r\n") {
            if tls.read_exact(&mut b).is_err() {
                return;
            }
            req.push(b[0]);
        }
        let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n");
        let _ = tls.flush();
        // One octet every 150 ms – faster than the client's 400 ms socket timeout.
        for _ in 0..200 {
            std::thread::sleep(Duration::from_millis(150));
            if tls.write_all(b"x").and_then(|()| tls.flush()).is_err() {
                return;
            }
        }
    });
    let client = TlsClient::with_roots(roots(&dir)).unwrap();
    let url = commscraft_url::parse_https(&format!("https://{NAME}:{}/slow", addr.port())).unwrap();
    let started = std::time::Instant::now();
    let r = commscraft_net::http::get_at(
        &client,
        addr,
        &url,
        "*/*",
        "CommSCraft/test",
        Duration::from_millis(400),
    );
    let took = started.elapsed();
    assert!(r.is_err(), "{r:?}");
    // The deadline is 5 × 400 ms; the trickle alone would take 30 s.
    assert!(took < Duration::from_secs(4), "took {took:?}");
}

/// A SIP-over-WebSocket server (RFC 7118) on one connection: answers the handshake with `sip`
/// (or without it, `with_sip = false`), then echoes one SIP request as `200 OK` in a text
/// message and returns the request it got.
fn ws_server(
    dir: &Path,
    with_sip: bool,
) -> (
    std::net::SocketAddr,
    std::thread::JoinHandle<Option<Vec<u8>>>,
) {
    use tungstenite::handshake::server::{Request, Response};
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(dir.join("leaf.pem"))
        .unwrap()
        .map(|c| c.unwrap())
        .collect();
    let key = PrivateKeyDer::from_pem_file(dir.join("leaf.key")).unwrap();
    let provider = Arc::new(commscraft_net::crypto_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().ok()?;
        tcp.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        let conn = rustls::ServerConnection::new(Arc::new(config)).ok()?;
        let tls = rustls::StreamOwned::new(conn, tcp);
        let check = |req: &Request, mut resp: Response| {
            assert_eq!(req.uri().path(), "/sip");
            assert_eq!(req.headers().get("sec-websocket-protocol").unwrap(), "sip");
            if with_sip {
                resp.headers_mut()
                    .insert("sec-websocket-protocol", "sip".parse().unwrap());
            }
            Ok(resp)
        };
        let mut ws = tungstenite::accept_hdr(tls, check).ok()?;
        loop {
            match ws.read().ok()? {
                tungstenite::Message::Text(t) => {
                    let m = commscraft_sip_msg::parse(t.as_bytes(), &Limits::default()).ok()?;
                    let mut ok = Message::response(200, "OK");
                    ok.push_header("Call-ID", m.call_id().ok()??);
                    let text = String::from_utf8(ok.to_bytes().ok()?).ok()?;
                    ws.send(tungstenite::Message::Text(text.into())).ok()?;
                    return Some(t.as_bytes().to_vec());
                }
                // The client's keep-alive arrives as a Ping, never as a message.
                tungstenite::Message::Ping(_) => {}
                _ => return None,
            }
        }
    });
    (addr, handle)
}

/// RFC 7118: handshake with `sip`, keep-alive as Ping, one SIP message per WebSocket message.
#[test]
fn sip_over_websocket_round_trip() {
    let Some(dir) = make_certs("ws") else {
        eprintln!("openssl not available; skipping");
        return;
    };
    let (addr, handle) = ws_server(&dir, true);
    let client = TlsClient::with_roots(roots(&dir)).unwrap();
    let mut conn = client
        .connect_addr_ws(addr, NAME, "/sip", Duration::from_secs(5))
        .unwrap();
    assert!(conn.is_websocket());
    let mut req = Message::request("OPTIONS", "sip:pool.contoso.test");
    req.push_header("Via", "SIP/2.0/WSS df7jal23ls0d.invalid;branch=z9hG4bK1");
    req.push_header("Call-ID", "ws");
    conn.send_raw(b"\r\n\r\n").unwrap();
    conn.send(&req).unwrap();
    let resp = conn.recv().unwrap().unwrap();
    assert_eq!(resp.status_code(), Some(200));
    assert_eq!(resp.call_id().unwrap(), Some("ws"));
    assert_eq!(handle.join().unwrap(), Some(req.to_bytes().unwrap()));
    // No SIP compression over WebSocket (a Skype for Business extension of SIP over TLS).
    assert!(!conn
        .negotiate_compression("sip:alice@contoso.test", "1")
        .unwrap());
}

/// A server that does not take the `sip` subprotocol is refused (RFC 7118 §4.1).
#[test]
fn websocket_without_the_sip_subprotocol_is_refused() {
    let Some(dir) = make_certs("ws-nosip") else {
        eprintln!("openssl not available; skipping");
        return;
    };
    let (addr, _h) = ws_server(&dir, false);
    let client = TlsClient::with_roots(roots(&dir)).unwrap();
    assert!(client
        .connect_addr_ws(addr, NAME, "/sip", Duration::from_secs(5))
        .is_err());
    assert!(matches!(
        client.connect_addr_ws(addr, NAME, "sip", Duration::from_secs(5)),
        Err(NetError::BadHostName)
    ));
}

/// A server offering a hybrid post-quantum group gets it; one with classical groups only (as
/// Skype for Business Server) gets a classical one, without a failed handshake.
#[test]
fn hybrid_post_quantum_key_exchange_when_the_server_offers_it() {
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    let Some(dir) = make_certs("pq") else {
        eprintln!("openssl not available; skipping");
        return;
    };
    let client = TlsClient::with_roots(roots(&dir)).unwrap();
    for (groups, want) in [
        (
            vec![kx_group::SECP384R1MLKEM1024, kx_group::SECP384R1],
            "secp384r1MLKEM1024",
        ),
        (vec![kx_group::SECP256R1MLKEM768], "secp256r1MLKEM768"),
        (vec![kx_group::X25519MLKEM768], "X25519MLKEM768"),
        (vec![kx_group::SECP384R1], "secp384r1"),
        (vec![kx_group::SECP256R1], "secp256r1"),
    ] {
        let provider = rustls::crypto::CryptoProvider {
            kx_groups: groups,
            ..default_provider()
        };
        let (addr, _h) = server_with(&dir, provider);
        let conn = client
            .connect_addr(addr, NAME, Duration::from_secs(5))
            .unwrap();
        assert_eq!(conn.key_exchange_group().as_deref(), Some(want));
    }
}

/// A WebSocket server that wants `Authorization: DPoP good` and one `DPoP` header: answers 101
/// then, else 401 with `WWW-Authenticate: DPoP … error="invalid_token"` (RFC 9449 §7.1).
fn ws_token_server(
    dir: &Path,
) -> (
    std::net::SocketAddr,
    std::thread::JoinHandle<Option<(String, usize)>>,
) {
    use tungstenite::handshake::server::{ErrorResponse, Request, Response};
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(dir.join("leaf.pem"))
        .unwrap()
        .map(|c| c.unwrap())
        .collect();
    let key = PrivateKeyDer::from_pem_file(dir.join("leaf.key")).unwrap();
    let provider = Arc::new(commscraft_net::crypto_provider());
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut seen = None;
        // A refused token, its one retry, the new key: a second refused token and its
        // retry, then a good one.
        for _ in 0..5 {
            let (tcp, _) = listener.accept().ok()?;
            tcp.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
            let conn = rustls::ServerConnection::new(config.clone()).ok()?;
            let tls = rustls::StreamOwned::new(conn, tcp);
            let check = |req: &Request, mut resp: Response| {
                let auth = req
                    .headers()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_string();
                let proofs = req.headers().get_all("dpop").iter().count();
                let known_now = seen.as_ref().is_some_and(|(a, _)| a == &auth);
                seen = Some((auth.clone(), proofs));
                // "rotated": refused the first time it is seen (the server loads the new key
                // set then), taken when it comes again.
                let good = auth == "DPoP good" || (auth == "DPoP rotated" && known_now);
                if !good || proofs != 1 {
                    let mut e = ErrorResponse::new(None);
                    *e.status_mut() = tungstenite::http::StatusCode::UNAUTHORIZED;
                    e.headers_mut().insert(
                        "www-authenticate",
                        "DPoP algs=\"ES256\", error=\"invalid_token\""
                            .parse()
                            .unwrap(),
                    );
                    return Err(e);
                }
                resp.headers_mut()
                    .insert("sec-websocket-protocol", "sip".parse().unwrap());
                Ok(resp)
            };
            let _ = tungstenite::accept_hdr(tls, check);
        }
        seen
    });
    (addr, handle)
}

/// SR-84: the sign-in headers go with the handshake, made fresh per attempt; a token refused
/// as `invalid_token` is offered exactly once more (a key rotation at the identity provider);
/// a refusal of both comes back as `Unauthorized` with the server's error code.
#[test]
fn websocket_handshake_with_a_token() {
    let Some(dir) = make_certs("ws-token") else {
        eprintln!("openssl not available; skipping");
        return;
    };
    let (addr, handle) = ws_token_server(&dir);
    let client = TlsClient::with_roots(roots(&dir)).unwrap();
    let made = std::cell::Cell::new(0);
    let headers = |token: &'static str| {
        move || -> Result<Vec<(&'static str, zeroize::Zeroizing<String>)>, String> {
            Ok(vec![
                (
                    "authorization",
                    zeroize::Zeroizing::new(format!("DPoP {token}")),
                ),
                ("dpop", zeroize::Zeroizing::new("proof".into())),
            ])
        }
    };
    let bad = headers("bad");
    let counted = || {
        made.set(made.get() + 1);
        bad()
    };
    match client.connect_addr_ws_with(addr, NAME, "/sip", Duration::from_secs(5), Some(&counted)) {
        Err(NetError::Unauthorized(e)) => assert_eq!(e.as_deref(), Some("invalid_token")),
        other => panic!("{:?}", other.err()),
    }
    assert_eq!(made.get(), 2, "one retry, no loop");
    let rotated = headers("rotated");
    let conn = client
        .connect_addr_ws_with(addr, NAME, "/sip", Duration::from_secs(5), Some(&rotated))
        .unwrap();
    assert!(conn.is_websocket());
    drop(conn);
    let good = headers("good");
    let conn = client
        .connect_addr_ws_with(addr, NAME, "/sip", Duration::from_secs(5), Some(&good))
        .unwrap();
    assert!(conn.is_websocket());
    assert_eq!(handle.join().unwrap(), Some(("DPoP good".to_string(), 1)));
}

fn server_config(dir: &Path) -> Arc<rustls::ServerConfig> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(dir.join("leaf.pem"))
        .unwrap()
        .map(|c| c.unwrap())
        .collect();
    let key = PrivateKeyDer::from_pem_file(dir.join("leaf.key")).unwrap();
    Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(commscraft_net::crypto_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap(),
    )
}

/// Sends `bytes` one octet at a time, `every` apart, until done or the peer is gone.
fn trickle(w: &mut impl Write, bytes: &[u8], every: Duration) {
    for b in bytes {
        std::thread::sleep(every);
        if w.write_all(&[*b]).and_then(|()| w.flush()).is_err() {
            return;
        }
    }
}

/// SR-87: a server that spreads its TLS handshake over many socket timeouts (one octet every
/// 100 ms against a 400 ms timeout) is cut off by the handshake's deadline.
#[test]
fn a_trickled_tls_handshake_ends_by_the_deadline() {
    let Some(dir) = make_certs("slow-hs") else {
        eprintln!("openssl not available; skipping");
        return;
    };
    let config = server_config(&dir);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        let mut conn = rustls::ServerConnection::new(config).unwrap();
        // Take the ClientHello, then send the whole answer octet by octet.
        while !conn.wants_write() {
            if conn.read_tls(&mut tcp).unwrap_or(0) == 0 {
                return;
            }
            if conn.process_new_packets().is_err() {
                return;
            }
        }
        let mut flight = Vec::new();
        while conn.wants_write() {
            conn.write_tls(&mut flight).unwrap();
        }
        trickle(&mut tcp, &flight, Duration::from_millis(100));
    });
    let client = TlsClient::with_roots(roots(&dir)).unwrap();
    let started = std::time::Instant::now();
    let r = client.connect_addr(addr, NAME, Duration::from_millis(400));
    let took = started.elapsed();
    assert!(r.is_err());
    assert!(took < Duration::from_secs(2), "took {took:?}");
}

/// SR-87: the WebSocket upgrade ends by the same deadline, however slowly the 101 comes.
#[test]
fn a_trickled_websocket_upgrade_ends_by_the_deadline() {
    let Some(dir) = make_certs("slow-ws") else {
        eprintln!("openssl not available; skipping");
        return;
    };
    let config = server_config(&dir);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = rustls::ServerConnection::new(config).unwrap();
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let mut req = Vec::new();
        let mut b = [0u8; 1];
        while !req.ends_with(b"\r\n\r\n") {
            if tls.read_exact(&mut b).is_err() {
                return;
            }
            req.push(b[0]);
        }
        let answer = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                       Connection: Upgrade\r\nSec-WebSocket-Protocol: sip\r\n\r\n";
        trickle(&mut tls, answer, Duration::from_millis(100));
    });
    let client = TlsClient::with_roots(roots(&dir)).unwrap();
    let started = std::time::Instant::now();
    let r = client.connect_addr_ws(addr, NAME, "/sip", Duration::from_millis(400));
    let took = started.elapsed();
    assert!(r.is_err());
    assert!(took < Duration::from_secs(2), "took {took:?}");
}

/// SR-87: a SIP message trickled over TLS (one octet every 20 ms against a 200 ms receive
/// timeout) does not hold the receiver: each receive returns by its timeout, and what arrived
/// is kept, so the message is complete in the end.
#[test]
fn a_trickled_sip_message_does_not_hold_the_receiver() {
    let Some(dir) = make_certs("slow-sip") else {
        eprintln!("openssl not available; skipping");
        return;
    };
    let config = server_config(&dir);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut ok = Message::response(200, "OK");
    ok.push_header("Call-ID", "slow");
    let bytes = ok.to_bytes().unwrap();
    let server = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = rustls::ServerConnection::new(config).unwrap();
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        // Finish the handshake first (the client sends nothing after it).
        while tls.conn.is_handshaking() {
            if tls.conn.complete_io(&mut tls.sock).is_err() {
                return;
            }
        }
        trickle(&mut tls, &bytes, Duration::from_millis(20));
        std::thread::sleep(Duration::from_millis(500));
    });
    let client = TlsClient::with_roots(roots(&dir)).unwrap();
    let mut conn = client
        .connect_addr(addr, NAME, Duration::from_secs(5))
        .unwrap();
    conn.set_timeout(Duration::from_millis(200)).unwrap();
    let mut empty = 0;
    let got = loop {
        let started = std::time::Instant::now();
        let r = conn.recv().unwrap();
        let took = started.elapsed();
        assert!(
            took < Duration::from_millis(700),
            "one receive took {took:?}"
        );
        match r {
            Some(m) => break m,
            None => empty += 1,
        }
        assert!(empty < 100, "the message never completed");
    };
    assert!(empty >= 2, "{empty}");
    assert_eq!(got.status_code(), Some(200));
    assert_eq!(got.call_id().unwrap(), Some("slow"));
    server.join().unwrap();
}

/// SR-87: a WebSocket peer that keeps sending pings (every 20 ms) does not hold the receiver
/// past its timeout; the SIP message after the pings still arrives.
#[test]
fn a_ping_flood_does_not_hold_the_websocket_receiver() {
    use tungstenite::handshake::server::{Request, Response};
    let Some(dir) = make_certs("ws-pings") else {
        eprintln!("openssl not available; skipping");
        return;
    };
    let config = server_config(&dir);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = rustls::ServerConnection::new(config).unwrap();
        let tls = rustls::StreamOwned::new(conn, tcp);
        let check = |_: &Request, mut resp: Response| {
            resp.headers_mut()
                .insert("sec-websocket-protocol", "sip".parse().unwrap());
            Ok(resp)
        };
        let mut ws = tungstenite::accept_hdr(tls, check).unwrap();
        for _ in 0..60 {
            std::thread::sleep(Duration::from_millis(20));
            if ws
                .send(tungstenite::Message::Ping(Vec::new().into()))
                .is_err()
            {
                return;
            }
        }
        let mut ok = Message::response(200, "OK");
        ok.push_header("Call-ID", "after-pings");
        let text = String::from_utf8(ok.to_bytes().unwrap()).unwrap();
        let _ = ws.send(tungstenite::Message::Text(text.into()));
        std::thread::sleep(Duration::from_millis(500));
    });
    let client = TlsClient::with_roots(roots(&dir)).unwrap();
    let mut conn = client
        .connect_addr_ws(addr, NAME, "/sip", Duration::from_secs(5))
        .unwrap();
    conn.set_timeout(Duration::from_millis(200)).unwrap();
    let mut empty = 0;
    let got = loop {
        let started = std::time::Instant::now();
        let r = conn.recv().unwrap();
        let took = started.elapsed();
        assert!(
            took < Duration::from_millis(700),
            "one receive took {took:?}"
        );
        match r {
            Some(m) => break m,
            None => empty += 1,
        }
        assert!(empty < 100, "the message never came");
    };
    assert!(empty >= 2, "{empty}");
    assert_eq!(got.call_id().unwrap(), Some("after-pings"));
    server.join().unwrap();
}
