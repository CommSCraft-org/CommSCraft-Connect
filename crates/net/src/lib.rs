//! Network adapter: TLS connections for SIP, the OS random source and a blocking SIP connection.
//!
//! This is the first adapter crate: protocol crates stay sans-I/O, this crate owns
//! sockets and TLS. Evidence: MS-CONMGMT CON-01 … CON-04 (`docs/protocol/evidence/02-conmgmt-connection.md`).
//!
//! Security by design (`docs/security.md`, rule "TLS"):
//! - rustls with the `ring` provider; TLS 1.2 and 1.3 only (no SSL 3.0/TLS 1.0/1.1), AEAD cipher
//!   suites with forward secrecy only, as rustls offers them;
//! - certificates are always verified against the system trust store, optionally plus an
//!   explicitly given enterprise CA file; there is no way to switch verification off;
//! - the server name is the discovered host name (a checked DNS name), never an IP address;
//! - connect, read and write have timeouts; incoming data goes through the bounded, poisoning
//!   `StreamDecoder`;
//! - random numbers come from the OS CSPRNG; if it fails, the process aborts instead of continuing
//!   with predictable values.

#![warn(missing_docs)]

pub mod deadline;
pub mod dns;
#[cfg(windows)]
mod dns_win;
pub mod download;
pub mod http;

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use commscraft_sip_msg::{Limits, Message, StreamDecoder};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use deadline::Sock;

/// Why a connection failed or ended.
#[derive(Debug)]
pub enum NetError {
    /// No usable root certificate (system store empty and no CA file).
    NoTrustAnchors,
    /// The CA file could not be read or contains no certificate.
    BadCaFile(String),
    /// The host is not a DNS name acceptable as TLS server name.
    BadHostName,
    /// The host name could not be resolved.
    Resolve(std::io::Error),
    /// No connection could be made.
    Connect(std::io::Error),
    /// TLS handshake or record error (certificate validation failures included).
    Tls(std::io::Error),
    /// Reading or writing failed.
    Io(std::io::Error),
    /// A SIP message could not be read or written.
    Sip(commscraft_sip_msg::Error),
    /// The peer closed the connection.
    Closed,
    /// The WebSocket handshake was refused with 401: the `error` of `WWW-Authenticate: DPoP`
    /// (RFC 9449 §7.1), if any – the token or proof was not accepted.
    Unauthorized(Option<String>),
}

/// The pause before a refused token is offered once more: time for the server to fetch the
/// identity provider's key set (a CommSCraft Core does so at the first unknown key; measured
/// in the lab: within a second).
pub const TOKEN_RETRY_PAUSE: Duration = Duration::from_secs(2);

/// Headers for one WebSocket handshake (`Authorization`, `DPoP`), made fresh for every attempt
/// since a DPoP proof is good for one request only (RFC 9449 §11.1).
pub type HandshakeHeaders<'a> =
    &'a dyn Fn() -> Result<Vec<(&'static str, zeroize::Zeroizing<String>)>, String>;

impl std::fmt::Display for NetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NetError::NoTrustAnchors => f.write_str("no trusted root certificates"),
            NetError::BadCaFile(e) => write!(f, "CA file: {e}"),
            NetError::BadHostName => f.write_str("host name is not an acceptable DNS name"),
            NetError::Resolve(e) => write!(f, "name resolution: {e}"),
            NetError::Connect(e) => write!(f, "connect: {e}"),
            NetError::Tls(e) => write!(f, "TLS: {e}"),
            NetError::Io(e) => write!(f, "I/O: {e}"),
            NetError::Sip(e) => write!(f, "SIP framing: {e:?}"),
            NetError::Closed => f.write_str("connection closed by peer"),
            NetError::Unauthorized(Some(e)) => write!(f, "sign-in token refused ({e})"),
            NetError::Unauthorized(None) => f.write_str("sign-in token required"),
        }
    }
}

impl std::error::Error for NetError {}

/// Builds TLS client configurations.
#[derive(Clone)]
pub struct TlsClient {
    config: Arc<ClientConfig>,
    roots: Arc<RootCertStore>,
}

impl std::fmt::Debug for TlsClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TlsClient")
    }
}

impl TlsClient {
    /// System trust store, plus the certificates of `extra_ca_pem` if given (an enterprise CA that
    /// is not installed system-wide).
    pub fn new(extra_ca_pem: Option<&[u8]>) -> Result<Self, NetError> {
        let mut roots = RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            // Single unparsable system certificates are skipped, like other TLS stacks do.
            let _ = roots.add(cert);
        }
        if let Some(pem) = extra_ca_pem {
            let mut n = 0;
            for cert in CertificateDer::pem_slice_iter(pem) {
                let cert = cert.map_err(|e| NetError::BadCaFile(format!("{e:?}")))?;
                roots
                    .add(cert)
                    .map_err(|e| NetError::BadCaFile(e.to_string()))?;
                n += 1;
            }
            if n == 0 {
                return Err(NetError::BadCaFile("no certificate in file".into()));
            }
        }
        Self::with_roots(roots)
    }

    /// Only the given roots (tests, or a user who wants to pin the enterprise CA).
    pub fn with_roots(roots: RootCertStore) -> Result<Self, NetError> {
        if roots.is_empty() {
            return Err(NetError::NoTrustAnchors);
        }
        let provider = Arc::new(crypto_provider());
        let roots = Arc::new(roots);
        let config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| NetError::Tls(std::io::Error::other(e)))?
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        Ok(Self {
            config: Arc::new(config),
            roots,
        })
    }

    /// The verified client configuration, for TLS run elsewhere with the same trust and
    /// versions (TLS to an RFC 8656 media relay).
    pub fn config(&self) -> Arc<ClientConfig> {
        self.config.clone()
    }

    /// The trust anchors, for TLS run elsewhere with the same trust (the TLS-DSK handshake).
    pub fn roots(&self) -> Arc<RootCertStore> {
        self.roots.clone()
    }

    /// Resolves `host` and connects to the first address that accepts the connection.
    pub fn connect(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<SipConnection, NetError> {
        let host = commscraft_url::dns_host(host).ok_or(NetError::BadHostName)?;
        let addrs: Vec<SocketAddr> = (host.as_str(), port)
            .to_socket_addrs()
            .map_err(NetError::Resolve)?
            .collect();
        let mut last = None;
        for addr in addrs {
            match self.connect_addr(addr, &host, timeout) {
                Ok(c) => return Ok(c),
                Err(e @ NetError::Connect(_)) => last = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last.unwrap_or(NetError::Resolve(std::io::Error::other("no address"))))
    }

    /// Connects to `addr` and verifies the certificate for `server_name`.
    pub fn connect_addr(
        &self,
        addr: SocketAddr,
        server_name: &str,
        timeout: Duration,
    ) -> Result<SipConnection, NetError> {
        let mut tls = self.handshake(addr, server_name, timeout)?;
        tls.sock.set_deadline(None);
        Ok(SipConnection {
            tls: Wire::Tls(Box::new(tls)),
            decoder: StreamDecoder::new(Limits::default()),
            compression: None,
        })
    }

    /// SIP over secure WebSocket ([RFC 7118] §4.1) to the CommSCraft Core: resolves `host`,
    /// connects to the first address that accepts, verifies the certificate for `host` and asks
    /// for the `sip` subprotocol at `path`. A server that does not answer 101 with `sip` is an
    /// error (§4.1: a transaction error).
    ///
    /// [RFC 7118]: https://www.rfc-editor.org/rfc/rfc7118
    pub fn connect_ws(
        &self,
        host: &str,
        port: u16,
        path: &str,
        timeout: Duration,
    ) -> Result<SipConnection, NetError> {
        self.connect_ws_with(host, port, path, timeout, None)
    }

    /// [`Self::connect_ws`] with sign-in headers for the handshake (an access token and its DPoP
    /// proof, SR-84).
    pub fn connect_ws_with(
        &self,
        host: &str,
        port: u16,
        path: &str,
        timeout: Duration,
        headers: Option<HandshakeHeaders<'_>>,
    ) -> Result<SipConnection, NetError> {
        let host = commscraft_url::dns_host(host).ok_or(NetError::BadHostName)?;
        if !path.starts_with('/') || path.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(NetError::BadHostName);
        }
        let addrs: Vec<SocketAddr> = (host.as_str(), port)
            .to_socket_addrs()
            .map_err(NetError::Resolve)?
            .collect();
        let mut last = None;
        for addr in addrs {
            match self.connect_addr_ws_with(addr, &host, path, timeout, headers) {
                Ok(c) => return Ok(c),
                Err(e @ NetError::Connect(_)) => last = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last.unwrap_or(NetError::Resolve(std::io::Error::other("no address"))))
    }

    /// [`Self::connect_ws`] to `addr`, verifying the certificate for `server_name`.
    pub fn connect_addr_ws(
        &self,
        addr: SocketAddr,
        server_name: &str,
        path: &str,
        timeout: Duration,
    ) -> Result<SipConnection, NetError> {
        self.connect_addr_ws_with(addr, server_name, path, timeout, None)
    }

    /// [`Self::connect_addr_ws`] with sign-in headers.
    ///
    /// A token refused as `invalid_token` is offered once more, after [`TOKEN_RETRY_PAUSE`], on
    /// a new connection with fresh headers (a new DPoP proof): a server that has not yet loaded
    /// the identity provider's new signing key refuses the first token after a key rotation and
    /// fetches the key set then (RFC 7517 §4.5 `kid`; RFC 6750 §3.1 `invalid_token`). Once
    /// only – a second refusal is returned.
    pub fn connect_addr_ws_with(
        &self,
        addr: SocketAddr,
        server_name: &str,
        path: &str,
        timeout: Duration,
        headers: Option<HandshakeHeaders<'_>>,
    ) -> Result<SipConnection, NetError> {
        match self.connect_addr_ws_once(addr, server_name, path, timeout, headers) {
            Err(NetError::Unauthorized(Some(e))) if headers.is_some() && e == "invalid_token" => {
                std::thread::sleep(TOKEN_RETRY_PAUSE);
                self.connect_addr_ws_once(addr, server_name, path, timeout, headers)
            }
            r => r,
        }
    }

    fn connect_addr_ws_once(
        &self,
        addr: SocketAddr,
        server_name: &str,
        path: &str,
        timeout: Duration,
        headers: Option<HandshakeHeaders<'_>>,
    ) -> Result<SipConnection, NetError> {
        if !path.starts_with('/') || path.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(NetError::BadHostName);
        }
        let tls = self.handshake(addr, server_name, timeout)?;
        // The proof is made after TLS is up, so it is as fresh as it can be.
        let extra = match headers {
            Some(h) => h().map_err(|e| NetError::Io(std::io::Error::other(e)))?,
            None => Vec::new(),
        };
        ws_handshake(tls, server_name, addr.port(), path, &extra)
    }

    /// A TLS connection for raw bytes (the PSOM connection of the web conferencing MCU):
    /// resolves `host`, connects to the first address that accepts, and verifies the
    /// certificate for `certificate_name` – the `alternativeName` the server names in place of
    /// the host ([MS-PSOM] 20250520 §3.2.3.1.1.1, p. 53).
    pub fn connect_stream(
        &self,
        host: &str,
        port: u16,
        certificate_name: &str,
        timeout: Duration,
    ) -> Result<TlsStream, NetError> {
        let host = commscraft_url::dns_host(host).ok_or(NetError::BadHostName)?;
        let addrs: Vec<SocketAddr> = (host.as_str(), port)
            .to_socket_addrs()
            .map_err(NetError::Resolve)?
            .collect();
        let mut last = None;
        for addr in addrs {
            match self.handshake(addr, certificate_name, timeout) {
                Ok(mut tls) => {
                    tls.sock.set_deadline(None);
                    return Ok(TlsStream { tls });
                }
                Err(e @ NetError::Connect(_)) => last = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last.unwrap_or(NetError::Resolve(std::io::Error::other("no address"))))
    }

    fn handshake(
        &self,
        addr: SocketAddr,
        server_name: &str,
        timeout: Duration,
    ) -> Result<Tls, NetError> {
        let name = commscraft_url::dns_host(server_name).ok_or(NetError::BadHostName)?;
        let name = ServerName::try_from(name).map_err(|_| NetError::BadHostName)?;
        // SR-87: connecting and the whole TLS handshake end by one deadline, however the
        // server spreads its octets over the socket timeouts.
        let deadline = deadline::after(Some(timeout));
        let tcp = TcpStream::connect_timeout(&addr, timeout).map_err(NetError::Connect)?;
        tcp.set_read_timeout(Some(timeout)).map_err(NetError::Io)?;
        tcp.set_write_timeout(Some(timeout)).map_err(NetError::Io)?;
        tcp.set_nodelay(true).map_err(NetError::Io)?;
        let conn = ClientConnection::new(self.config.clone(), name)
            .map_err(|e| NetError::Tls(std::io::Error::other(e)))?;
        let mut sock = Sock::new(tcp);
        sock.set_deadline(deadline);
        let mut tls = StreamOwned::new(conn, sock);
        // Complete the handshake now, so certificate errors surface here.
        while tls.conn.is_handshaking() {
            tls.conn.complete_io(&mut tls.sock).map_err(|e| {
                if e.kind() == ErrorKind::TimedOut {
                    NetError::Io(std::io::Error::new(
                        ErrorKind::TimedOut,
                        "the TLS handshake took longer than allowed",
                    ))
                } else {
                    NetError::Tls(e)
                }
            })?;
        }
        // The deadline stays for the WebSocket upgrade; the caller clears it.
        Ok(tls)
    }
}

/// The WebSocket handshake on an established TLS connection (RFC 7118 §4.1, RFC 6455 §4).
fn ws_handshake(
    tls: Tls,
    host: &str,
    port: u16,
    path: &str,
    extra: &[(&'static str, zeroize::Zeroizing<String>)],
) -> Result<SipConnection, NetError> {
    use tungstenite::client::IntoClientRequest;
    let authority = if port == 443 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let mut req = format!("wss://{authority}{path}")
        .into_client_request()
        .map_err(ws_error)?;
    req.headers_mut().insert(
        "sec-websocket-protocol",
        tungstenite::http::HeaderValue::from_static(WS_SUBPROTOCOL),
    );
    for (name, value) in extra {
        let mut v = tungstenite::http::HeaderValue::from_str(value)
            .map_err(|_| NetError::Io(std::io::Error::other("sign-in header not representable")))?;
        // Never shown in debug output of the request.
        v.set_sensitive(true);
        req.headers_mut().append(*name, v);
    }
    let limit = Limits::default().max_message_len;
    let config = tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(limit))
        .max_frame_size(Some(limit));
    // SR-87: the upgrade ends by the deadline of the TLS handshake (still set on the socket).
    let (mut ws, resp) =
        tungstenite::client::client_with_config(req, tls, Some(config)).map_err(|e| match e {
            tungstenite::HandshakeError::Failure(e) => ws_error(e),
            tungstenite::HandshakeError::Interrupted(_) => NetError::Io(std::io::Error::new(
                ErrorKind::TimedOut,
                "WebSocket handshake timed out",
            )),
        })?;
    let sip = resp
        .headers()
        .get_all("sec-websocket-protocol")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|p| p.trim() == WS_SUBPROTOCOL);
    if !sip {
        return Err(NetError::Io(std::io::Error::other(
            "the server did not accept the sip WebSocket subprotocol",
        )));
    }
    ws.get_mut().sock.set_deadline(None);
    Ok(SipConnection {
        tls: Wire::Ws(Box::new(ws)),
        decoder: StreamDecoder::new(Limits::default()),
        compression: None,
    })
}

/// The `error` of a `WWW-Authenticate: DPoP …` value (RFC 9449 §7.1): printable, bounded.
fn dpop_error(v: &str) -> Option<String> {
    let rest = v.trim().strip_prefix("DPoP")?;
    let i = rest.find("error=\"")?;
    let tail = rest.get(i + 7..)?;
    let end = tail.find('"')?;
    Some(
        tail.get(..end)?
            .chars()
            .filter(char::is_ascii_graphic)
            .take(64)
            .collect(),
    )
}

/// The WebSocket subprotocol for SIP (RFC 7118 §4.1).
const WS_SUBPROTOCOL: &str = "sip";

fn ws_error(e: tungstenite::Error) -> NetError {
    match e {
        tungstenite::Error::Io(e) => NetError::Io(e),
        tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed => {
            NetError::Closed
        }
        tungstenite::Error::Http(r) if r.status().as_u16() == 401 => {
            let error = r
                .headers()
                .get_all("www-authenticate")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .find_map(dpop_error);
            NetError::Unauthorized(error)
        }
        tungstenite::Error::Http(r) => NetError::Io(std::io::Error::other(format!(
            "WebSocket handshake refused: HTTP {}",
            r.status().as_u16()
        ))),
        other => NetError::Io(std::io::Error::new(
            ErrorKind::InvalidData,
            format!("WebSocket: {other}"),
        )),
    }
}

/// Only CRLFs: the keep-alive of a byte stream (CON-35); over WebSocket a Ping takes its place
/// (RFC 7118 §6), since a WebSocket message must be a SIP message (§5).
fn is_keepalive(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|b| matches!(b, b'\r' | b'\n'))
}

/// A TLS connection carrying raw bytes (blocking).
pub struct TlsStream {
    tls: Tls,
}

impl TlsStream {
    /// Sends all of `bytes` within the socket's write timeout in total (SR-87).
    pub fn send(&mut self, bytes: &[u8]) -> Result<(), NetError> {
        use std::io::Write;
        let by = deadline::after(self.tls.sock.write_timeout().map_err(NetError::Io)?);
        self.tls.sock.set_deadline(by);
        let r = self
            .tls
            .write_all(bytes)
            .and_then(|()| self.tls.flush())
            .map_err(NetError::Io);
        self.tls.sock.set_deadline(None);
        r
    }

    /// Reads what is there into `buf`: `Ok(0)` when the peer closed, `Ok(None)` when nothing
    /// came within the socket timeout (in total, SR-87).
    pub fn recv(&mut self, buf: &mut [u8]) -> Result<Option<usize>, NetError> {
        use std::io::Read;
        let by = deadline::after(self.tls.sock.read_timeout().map_err(NetError::Io)?);
        self.tls.sock.set_deadline(by);
        let r = self.tls.read(buf);
        self.tls.sock.set_deadline(None);
        match r {
            Ok(n) => Ok(Some(n)),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(NetError::Io(e)),
        }
    }

    /// Sets how long a read waits.
    pub fn set_timeout(&mut self, timeout: Duration) -> Result<(), NetError> {
        self.tls
            .sock
            .set_read_timeout(Some(timeout))
            .map_err(NetError::Io)
    }
}

type Tls = StreamOwned<ClientConnection, Sock>;

/// How SIP travels on the connection.
enum Wire {
    /// SIP over TLS: a byte stream (Skype for Business).
    Tls(Box<Tls>),
    /// SIP over secure WebSocket ([RFC 7118]): one SIP message per WebSocket message
    /// (CommSCraft Core).
    ///
    /// [RFC 7118]: https://www.rfc-editor.org/rfc/rfc7118
    Ws(Box<tungstenite::WebSocket<Tls>>),
}

impl Wire {
    fn stream(&self) -> &Tls {
        match self {
            Wire::Tls(t) => t,
            Wire::Ws(w) => w.get_ref(),
        }
    }

    fn sock(&self) -> &TcpStream {
        &self.stream().sock
    }

    fn set_deadline(&mut self, by: Option<std::time::Instant>) {
        match self {
            Wire::Tls(t) => t.sock.set_deadline(by),
            Wire::Ws(w) => w.get_mut().sock.set_deadline(by),
        }
    }
}

/// Raw bytes (the HTTP requests of `http`) go only on a TLS byte stream.
impl Write for Wire {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Wire::Tls(t) => t.write(buf),
            Wire::Ws(_) => Err(std::io::Error::new(
                ErrorKind::Unsupported,
                "raw bytes on a WebSocket connection",
            )),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Wire::Tls(t) => t.flush(),
            Wire::Ws(_) => Ok(()),
        }
    }
}

/// A connection carrying SIP (blocking): TLS, or secure WebSocket to the CommSCraft Core.
pub struct SipConnection {
    tls: Wire,
    decoder: StreamDecoder,
    /// SIP compression, once negotiated ([MS-SIPCOMP], function 3).
    compression: Option<Compression>,
}

#[derive(Default)]
struct Compression {
    inbound: commscraft_sipcomp::Inbound,
    outbound: commscraft_sipcomp::Outbound,
}

/// Packet counts of a compressed connection (diagnostics).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompressionStats {
    /// Packets sent.
    pub sent: u64,
    /// Of them compressed.
    pub sent_compressed: u64,
    /// Packets received.
    pub received: u64,
    /// Of them compressed.
    pub received_compressed: u64,
}

/// Timer F for the NEGOTIATE transaction: 5 s in place of 32 s ([MS-SIPCOMP] 20250520 §3.1,
/// p. 11, CP-03).
const NEGOTIATE_TIMEOUT: Duration = Duration::from_secs(5);

/// The local address the system would send from to `peer` now, or `None` when there is no
/// route to it any more – a cheap look at the routing table (a connected UDP socket, nothing is
/// sent). A connection whose own address differs from it no longer has a path (network
/// changed, a VPN went away).
pub fn route_source(peer: SocketAddr) -> Option<std::net::IpAddr> {
    let any: SocketAddr = if peer.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        ([0u16; 8], 0).into()
    };
    let s = std::net::UdpSocket::bind(any).ok()?;
    s.connect(peer).ok()?;
    s.local_addr().ok().map(|a| a.ip())
}

impl SipConnection {
    /// One read that ends by `deadline` at the latest (issue #210): the socket's read timeout is
    /// lowered to what is left, and past the deadline the read fails with `TimedOut` – a peer
    /// that trickles a few octets before each socket timeout cannot hold the reader longer.
    pub(crate) fn read_by(
        &mut self,
        buf: &mut [u8],
        deadline: std::time::Instant,
    ) -> std::io::Result<usize> {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "the response took longer than allowed",
            ));
        }
        let Wire::Tls(tls) = &mut self.tls else {
            return Err(std::io::Error::new(
                ErrorKind::Unsupported,
                "raw reads on a WebSocket connection",
            ));
        };
        let per_read = tls.sock.read_timeout()?.unwrap_or(left).min(left);
        tls.sock.set_read_timeout(Some(per_read))?;
        tls.read(buf)
    }

    /// The server's end-entity certificate (DER) as sent in the TLS handshake.
    pub fn server_certificate(&self) -> Option<Vec<u8>> {
        self.tls
            .stream()
            .conn
            .peer_certificates()?
            .first()
            .map(|c| c.as_ref().to_vec())
    }
}

impl std::fmt::Debug for SipConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SipConnection")
    }
}

impl SipConnection {
    /// Negotiated TLS version, for diagnostics.
    pub fn protocol_version(&self) -> Option<String> {
        self.tls
            .stream()
            .conn
            .protocol_version()
            .map(|v| format!("{v:?}"))
    }

    /// Negotiated key exchange group (e.g. `secp384r1MLKEM1024`), for diagnostics.
    pub fn key_exchange_group(&self) -> Option<String> {
        self.tls
            .stream()
            .conn
            .negotiated_key_exchange_group()
            .map(|g| format!("{:?}", g.name()))
    }

    /// Local address of the TCP connection (for Via and Contact).
    pub fn local_addr(&self) -> Result<SocketAddr, NetError> {
        self.tls.sock().local_addr().map_err(NetError::Io)
    }

    /// The server's address of the TCP connection.
    pub fn peer_addr(&self) -> Result<SocketAddr, NetError> {
        self.tls.sock().peer_addr().map_err(NetError::Io)
    }

    /// Sends a SIP message.
    pub fn send(&mut self, msg: &Message) -> Result<(), NetError> {
        let bytes = msg.to_bytes().map_err(NetError::Sip)?;
        self.send_raw(&bytes)
    }

    /// Sends within the socket's write timeout in total (SR-87): a peer that reads slowly
    /// cannot hold the sender longer.
    pub fn send_raw(&mut self, bytes: &[u8]) -> Result<(), NetError> {
        let by = deadline::after(self.tls.sock().write_timeout().map_err(NetError::Io)?);
        self.tls.set_deadline(by);
        let r = self.send_bounded(bytes);
        self.tls.set_deadline(None);
        r
    }

    fn send_bounded(&mut self, bytes: &[u8]) -> Result<(), NetError> {
        if let Wire::Ws(ws) = &mut self.tls {
            let m = if is_keepalive(bytes) {
                tungstenite::Message::Ping(Vec::new().into())
            } else {
                match String::from_utf8(bytes.to_vec()) {
                    // RFC 7118 §4.2: text when UTF-8, binary otherwise.
                    Ok(t) => tungstenite::Message::Text(t.into()),
                    Err(e) => tungstenite::Message::Binary(e.into_bytes().into()),
                }
            };
            return ws.send(m).map_err(ws_error);
        }
        let Wire::Tls(tls) = &mut self.tls else {
            return Err(NetError::Closed);
        };
        if let Some(c) = &mut self.compression {
            // CP-04: compressed only after the server's first compressed packet.
            let framed = c
                .outbound
                .frame(bytes, c.inbound.peer_compressed)
                .map_err(compression_error)?;
            tls.write_all(&framed).map_err(NetError::Io)?;
        } else {
            tls.write_all(bytes).map_err(NetError::Io)?;
        }
        tls.flush().map_err(NetError::Io)
    }

    /// Asks the server for SIP compression ([MS-SIPCOMP] 20250520 §3.1.4.1, p. 11): a NEGOTIATE
    /// as the first SIP message after the TLS handshake (CP-01, CP-02), answered within 5 s.
    /// `Ok(true)`: compression is on for the rest of the connection. `Ok(false)`: no or another
    /// answer in time – the connection goes on uncompressed (CP-03). A 200 without `LZ77-8K` is
    /// an error, the caller closes the connection (CP-03). Call it right after connecting.
    pub fn negotiate_compression(&mut self, from: &str, tag: &str) -> Result<bool, NetError> {
        // MS-SIPCOMP is a Skype for Business extension of SIP over TLS.
        if matches!(self.tls, Wire::Ws(_)) {
            return Ok(false);
        }
        // Injection-safe: both go into header lines unquoted.
        if from
            .chars()
            .chain(tag.chars())
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | '"'))
        {
            return Err(NetError::Io(std::io::Error::new(
                ErrorKind::InvalidInput,
                "unusable From for NEGOTIATE",
            )));
        }
        let local = self.local_addr()?;
        let peer = self.tls.sock().peer_addr().map_err(NetError::Io)?;
        let mut id = [0u8; 16];
        getrandom::fill(&mut id).map_err(|e| NetError::Io(std::io::Error::other(e.to_string())))?;
        let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
        let (branch, call_id) = hex.split_at(12);
        let request = format!(
            "NEGOTIATE sip:{peer} SIP/2.0\r\nVia: SIP/2.0/TLS {local};branch=z9hG4bK{branch}\r\n\
             Max-Forwards: 0\r\nFrom: <{from}>;tag={tag}\r\nTo: <sip:{peer}>\r\n\
             Call-ID: {call_id}\r\nCSeq: 1 NEGOTIATE\r\nCompression: LZ77-8K\r\n\
             Content-Length: 0\r\n\r\n"
        );
        let before = self.tls.sock().read_timeout().map_err(NetError::Io)?;
        self.tls
            .sock()
            .set_read_timeout(Some(NEGOTIATE_TIMEOUT))
            .map_err(NetError::Io)?;
        self.send_raw(request.as_bytes())?;
        let deadline = std::time::Instant::now() + NEGOTIATE_TIMEOUT;
        let mut answer = None;
        while std::time::Instant::now() < deadline {
            match self.recv()? {
                Some(m)
                    if m.is_response()
                        && m.cseq()
                            .ok()
                            .flatten()
                            .is_some_and(|c| c.method == "NEGOTIATE") =>
                {
                    answer = Some(m);
                    break;
                }
                Some(_) => {}
                None => break,
            }
        }
        self.tls
            .sock()
            .set_read_timeout(before)
            .map_err(NetError::Io)?;
        let Some(m) = answer.filter(|m| m.status_code() == Some(200)) else {
            return Ok(false);
        };
        let lz = m
            .header_values("Compression")
            .flat_map(|v| v.split(','))
            .any(|v| v.trim().eq_ignore_ascii_case("LZ77-8K"));
        if !lz {
            return Err(NetError::Io(std::io::Error::other(
                "the server accepted compression without naming LZ77-8K",
            )));
        }
        self.compression = Some(Compression::default());
        Ok(true)
    }

    /// Packet counts while SIP compression is on.
    pub fn compression_stats(&self) -> Option<CompressionStats> {
        self.compression.as_ref().map(|c| CompressionStats {
            sent: c.outbound.packets,
            sent_compressed: c.outbound.compressed,
            received: c.inbound.packets,
            received_compressed: c.inbound.compressed,
        })
    }

    /// Waits up to the socket timeout – in total, however the octets arrive (SR-87) – for the
    /// next complete message; `Ok(None)` on timeout. What arrived of an unfinished message is
    /// kept for the next call.
    pub fn recv(&mut self) -> Result<Option<Message>, NetError> {
        // A deadline set by the caller (`read_by`) is kept; otherwise the socket timeout.
        let own = self.tls.stream().sock.deadline();
        if own.is_none() {
            let by = deadline::after(self.tls.sock().read_timeout().map_err(NetError::Io)?);
            self.tls.set_deadline(by);
        }
        let r = self.recv_bounded();
        if own.is_none() {
            self.tls.set_deadline(None);
        }
        r
    }

    fn recv_bounded(&mut self) -> Result<Option<Message>, NetError> {
        if let Wire::Ws(ws) = &mut self.tls {
            loop {
                let m = match ws.read() {
                    Ok(m) => m,
                    Err(tungstenite::Error::Io(e))
                        if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
                    {
                        return Ok(None)
                    }
                    Err(e) => return Err(ws_error(e)),
                };
                let data: &[u8] = match &m {
                    tungstenite::Message::Text(t) => t.as_bytes(),
                    tungstenite::Message::Binary(b) => b,
                    tungstenite::Message::Close(_) => return Err(NetError::Closed),
                    // Pings are answered by the WebSocket layer.
                    _ => continue,
                };
                // One SIP message per WebSocket message (RFC 7118 §5).
                let msg =
                    commscraft_sip_msg::parse(data, &Limits::default()).map_err(NetError::Sip)?;
                return Ok(Some(msg));
            }
        }
        let Wire::Tls(tls) = &mut self.tls else {
            return Err(NetError::Closed);
        };
        loop {
            if let Some(m) = self.decoder.next_message().map_err(NetError::Sip)? {
                return Ok(Some(m));
            }
            let mut buf = [0u8; 16 * 1024];
            match tls.read(&mut buf) {
                Ok(0) => return Err(NetError::Closed),
                Ok(n) => {
                    let data = buf.get(..n).unwrap_or_default();
                    match &mut self.compression {
                        Some(c) => {
                            let plain = c.inbound.push(data).map_err(compression_error)?;
                            self.decoder.push(&plain).map_err(NetError::Sip)?;
                        }
                        None => self.decoder.push(data).map_err(NetError::Sip)?,
                    }
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    return Ok(None)
                }
                Err(e) => return Err(NetError::Io(e)),
            }
        }
    }

    /// Sets how long a read waits.
    pub fn set_timeout(&mut self, timeout: Duration) -> Result<(), NetError> {
        self.tls
            .sock()
            .set_read_timeout(Some(timeout))
            .map_err(NetError::Io)
    }

    /// Whether SIP travels over secure WebSocket (to the CommSCraft Core).
    pub fn is_websocket(&self) -> bool {
        matches!(self.tls, Wire::Ws(_))
    }
}

/// A compression error closes the connection ([MS-SIPCOMP] §3.2.5.2, CP-08).
fn compression_error(e: commscraft_sipcomp::Error) -> NetError {
    NetError::Io(std::io::Error::new(
        ErrorKind::InvalidData,
        format!("SIP compression: {e:?}"),
    ))
}

/// The OS CSPRNG for the protocol crates (`commscraft_register::Random`).
#[derive(Debug, Default, Clone, Copy)]
pub struct OsRandom;

impl OsRandom {
    /// Checks once that the OS random source works.
    pub fn new() -> Result<Self, NetError> {
        let mut probe = [0u8; 16];
        getrandom::fill(&mut probe)
            .map_err(|e| NetError::Io(std::io::Error::other(e.to_string())))?;
        Ok(Self)
    }
}

impl commscraft_register::Random for OsRandom {
    fn fill(&mut self, buf: &mut [u8]) {
        if getrandom::fill(buf).is_err() {
            // Fail closed: never continue with predictable nonces or keys.
            std::process::abort();
        }
    }
}

/// The TLS crypto provider: rustls on aws-lc-rs with hybrid post-quantum key exchange first.
///
/// Groups in order of preference: the hybrids SecP384r1MLKEM1024 and SecP256r1MLKEM768, which
/// [BSI TR-02102-2] 2026-01 p. 13 announces for TLS, then X25519MLKEM768 (the hybrid most servers
/// offer), then the classical groups as before. Skype for Business Server, Exchange and their
/// reverse proxies negotiate a classical group, so nothing changes there; a server that offers a
/// hybrid (the CommSCraft Core) gets one, which protects recorded traffic against a future
/// quantum computer ("harvest now, decrypt later").
pub fn crypto_provider() -> rustls::crypto::CryptoProvider {
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    rustls::crypto::CryptoProvider {
        kx_groups: vec![
            kx_group::SECP384R1MLKEM1024,
            kx_group::SECP256R1MLKEM768,
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ],
        ..default_provider()
    }
}

#[cfg(test)]
mod tests;
