//! A file download over HTTPS for the setup assistant (local models, owner decision of
//! 2026-11-30): one file of a known size and SHA-256, streamed to disk, so that gigabytes never
//! sit in memory.
//!
//! Security by design: TLS is verified with the system's roots ([`crate::TlsClient`]); redirects
//! are followed only to HTTPS hosts the caller allows, at most [`MAX_REDIRECTS`]; the response
//! head is bounded; the body may not exceed the expected size; the file counts only once its
//! size and SHA-256 match – a mismatch deletes it. An interrupted download is continued with a
//! `Range` request (RFC 9110 §14.2) and checked as a whole at the end.

use crate::{NetError, TlsClient};
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::Duration;

/// Redirects followed at most (Hugging Face: 1–2 to its CDN).
pub const MAX_REDIRECTS: usize = 5;
/// The largest response head read (bytes).
const MAX_HEAD: usize = 32 * 1024;
const TIMEOUT: Duration = Duration::from_secs(30);
/// The slowest transfer accepted (bytes per second) and the extra time on top: a file of `n`
/// bytes must arrive within `n / MIN_RATE + SLACK`, so a server that trickles a byte now and
/// then cannot hold a download open for ever (issue #319; design).
const MIN_RATE: u64 = 50 * 1024;
const SLACK: Duration = Duration::from_secs(5 * 60);

/// The time a file of `size` bytes may take at most.
pub fn deadline_for(size: u64) -> Duration {
    SLACK.saturating_add(Duration::from_secs(size / MIN_RATE))
}

/// Why a download failed.
#[derive(Debug)]
pub enum DownloadError {
    /// The connection failed.
    Net(NetError),
    /// The file could not be written.
    Io(std::io::Error),
    /// The server answered with something we do not accept (status, header, length).
    Http(String),
    /// A redirect to a host that is not allowed (or not HTTPS).
    Redirect(String),
    /// Size or SHA-256 differ from what is expected: the file was deleted.
    Check(String),
    /// The caller cancelled it.
    Cancelled,
    /// The file did not arrive in time (the partial file stays for a later try).
    TooSlow,
}

impl std::fmt::Display for DownloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DownloadError::Net(e) => write!(f, "{e}"),
            DownloadError::Io(e) => write!(f, "file: {e}"),
            DownloadError::Http(e) => write!(f, "server: {e}"),
            DownloadError::Redirect(e) => write!(f, "redirect refused: {e}"),
            DownloadError::Check(e) => write!(f, "check failed: {e}"),
            DownloadError::Cancelled => f.write_str("cancelled"),
            DownloadError::TooSlow => {
                f.write_str("too slow: the server did not send the file in time")
            }
        }
    }
}

impl From<NetError> for DownloadError {
    fn from(e: NetError) -> Self {
        DownloadError::Net(e)
    }
}

impl From<std::io::Error> for DownloadError {
    fn from(e: std::io::Error) -> Self {
        DownloadError::Io(e)
    }
}

/// A byte stream to a host (TLS in production, in memory in the tests).
pub trait Stream {
    /// Sends all of `bytes`.
    fn send(&mut self, bytes: &[u8]) -> Result<(), NetError>;
    /// What is there: `Ok(0)` when the peer closed.
    fn recv(&mut self, buf: &mut [u8]) -> Result<usize, NetError>;
}

/// Opens streams to hosts.
pub trait Connector {
    /// Opens a stream to `host` on `port`.
    fn open(&self, host: &str, port: u16) -> Result<Box<dyn Stream>, NetError>;
}

struct Tls(crate::TlsStream);

impl Stream for Tls {
    fn send(&mut self, bytes: &[u8]) -> Result<(), NetError> {
        self.0.send(bytes)
    }

    fn recv(&mut self, buf: &mut [u8]) -> Result<usize, NetError> {
        match self.0.recv(buf)? {
            Some(n) => Ok(n),
            None => Err(NetError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "no data",
            ))),
        }
    }
}

impl Connector for TlsClient {
    fn open(&self, host: &str, port: u16) -> Result<Box<dyn Stream>, NetError> {
        let mut s = self.connect_stream(host, port, host, TIMEOUT)?;
        s.set_timeout(TIMEOUT)?;
        Ok(Box::new(Tls(s)))
    }
}

/// What is downloaded.
pub struct Fetch<'a> {
    /// The `https` URL.
    pub url: &'a str,
    /// The expected size in bytes.
    pub size: u64,
    /// The expected SHA-256 (32 bytes).
    pub sha256: [u8; 32],
    /// The `User-Agent` header.
    pub user_agent: &'a str,
    /// Whether a (redirect) host may be contacted.
    pub allow: &'a dyn Fn(&str) -> bool,
}

/// The head of a response.
struct Head {
    status: u16,
    location: Option<String>,
    length: Option<u64>,
    range_start: Option<u64>,
    /// Bytes of the body that came with the head.
    rest: Vec<u8>,
}

fn read_head(s: &mut dyn Stream) -> Result<Head, DownloadError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        if buf.len() > MAX_HEAD {
            return Err(DownloadError::Http("response head too large".into()));
        }
        let n = s.recv(&mut chunk)?;
        if n == 0 {
            return Err(DownloadError::Http("connection closed in the head".into()));
        }
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
    };
    let head = std::str::from_utf8(buf.get(..end).unwrap_or_default())
        .map_err(|_| DownloadError::Http("head is not text".into()))?;
    let rest = buf.get(end + 4..).unwrap_or_default().to_vec();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| {
            l.strip_prefix("HTTP/1.1 ")
                .or_else(|| l.strip_prefix("HTTP/1.0 "))
        })
        .and_then(|l| l.get(..3))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| DownloadError::Http("bad status line".into()))?;
    let (mut location, mut length, mut range_start, mut chunked) = (None, None, None, false);
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(DownloadError::Http("bad header line".into()));
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "location" => location = Some(value.to_string()),
            "content-length" => {
                let n = value
                    .parse::<u64>()
                    .map_err(|_| DownloadError::Http("bad Content-Length".into()))?;
                if length.is_some_and(|l| l != n) {
                    return Err(DownloadError::Http("two Content-Length values".into()));
                }
                length = Some(n);
            }
            "transfer-encoding" => chunked = true,
            "content-range" => {
                // "bytes START-END/TOTAL"
                range_start = value
                    .strip_prefix("bytes ")
                    .and_then(|r| r.split('-').next())
                    .and_then(|s| s.parse::<u64>().ok());
            }
            _ => {}
        }
    }
    if chunked && (200..300).contains(&status) {
        return Err(DownloadError::Http(
            "chunked body not accepted for downloads".into(),
        ));
    }
    Ok(Head {
        status,
        location,
        length,
        range_start,
        rest,
    })
}

/// The redirect target of `location` seen from `from` (absolute HTTPS, or a path on the host).
fn redirect_target(from: &commscraft_url::HttpsUrl, location: &str) -> Option<String> {
    if location.starts_with("https://") {
        Some(location.to_string())
    } else if location.starts_with('/') && !location.starts_with("//") {
        let port = if from.port == 443 {
            String::new()
        } else {
            format!(":{}", from.port)
        };
        Some(format!("https://{}{port}{location}", from.host))
    } else {
        None
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The SHA-256 of a file (read in blocks).
pub fn file_sha256(path: &Path) -> std::io::Result<[u8; 32]> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(buf.get(..n).unwrap_or_default());
    }
    Ok(h.finalize().into())
}

/// Downloads `fetch` into `dest` (continuing a partial file there). `progress(done, total)`
/// is called while bytes arrive; returning `false` cancels (the partial file stays for later).
pub fn download(
    connector: &dyn Connector,
    fetch: &Fetch<'_>,
    dest: &Path,
    progress: &mut dyn FnMut(u64, u64) -> bool,
) -> Result<(), DownloadError> {
    download_within(connector, fetch, dest, progress, deadline_for(fetch.size))
}

/// The destination is written only as a regular file, never through a symbolic link (or onto
/// another kind of file) placed there (issue #320).
fn check_destination(dest: &Path) -> Result<(), DownloadError> {
    match std::fs::symlink_metadata(dest) {
        Ok(m) if !m.is_file() => Err(DownloadError::Io(std::io::Error::other(format!(
            "{} is not a regular file",
            dest.display()
        )))),
        _ => Ok(()),
    }
}

fn download_within(
    connector: &dyn Connector,
    fetch: &Fetch<'_>,
    dest: &Path,
    progress: &mut dyn FnMut(u64, u64) -> bool,
    budget: Duration,
) -> Result<(), DownloadError> {
    let started = std::time::Instant::now();
    check_destination(dest)?;
    // A complete file from before: only checked.
    let have = std::fs::metadata(dest).map(|m| m.len()).unwrap_or(0);
    if have > fetch.size {
        std::fs::remove_file(dest)?;
    }
    let have = std::fs::metadata(dest).map(|m| m.len()).unwrap_or(0);
    if have < fetch.size {
        let mut url = fetch.url.to_string();
        let mut redirects = 0;
        loop {
            let u = commscraft_url::parse_https(&url)
                .ok_or_else(|| DownloadError::Redirect(format!("not an HTTPS URL: {url}")))?;
            if !(fetch.allow)(&u.host) {
                return Err(DownloadError::Redirect(u.host));
            }
            let safe = |s: &str| !s.chars().any(|c| c.is_control());
            if !safe(&u.path) || !safe(fetch.user_agent) {
                return Err(DownloadError::Http("unsafe request value".into()));
            }
            let offset = std::fs::metadata(dest).map(|m| m.len()).unwrap_or(0);
            let range = if offset > 0 {
                format!("Range: bytes={offset}-\r\n")
            } else {
                String::new()
            };
            let host = if u.port == 443 {
                u.host.clone()
            } else {
                format!("{}:{}", u.host, u.port)
            };
            let mut s = connector.open(&u.host, u.port)?;
            s.send(
                format!(
                    "GET {} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {}\r\nAccept: */*\r\n{range}Connection: close\r\n\r\n",
                    u.path, fetch.user_agent
                )
                .as_bytes(),
            )?;
            let head = read_head(s.as_mut())?;
            match head.status {
                301 | 302 | 303 | 307 | 308 => {
                    redirects += 1;
                    if redirects > MAX_REDIRECTS {
                        return Err(DownloadError::Redirect("too many redirects".into()));
                    }
                    let loc = head
                        .location
                        .ok_or_else(|| DownloadError::Http("redirect without Location".into()))?;
                    url = redirect_target(&u, &loc)
                        .ok_or_else(|| DownloadError::Redirect(format!("not HTTPS: {loc}")))?;
                    continue;
                }
                200 | 206 => {
                    let start = if head.status == 206 {
                        let st = head.range_start.ok_or_else(|| {
                            DownloadError::Http("206 without Content-Range".into())
                        })?;
                        if st != offset {
                            return Err(DownloadError::Http("unexpected range".into()));
                        }
                        st
                    } else {
                        0
                    };
                    let length = head
                        .length
                        .ok_or_else(|| DownloadError::Http("no Content-Length".into()))?;
                    if start.saturating_add(length) != fetch.size {
                        return Err(DownloadError::Check(format!(
                            "the server announces {} bytes, {} expected",
                            start.saturating_add(length),
                            fetch.size
                        )));
                    }
                    check_destination(dest)?;
                    let mut file = std::fs::OpenOptions::new()
                        .create(true)
                        .truncate(false)
                        .write(true)
                        .open(dest)?;
                    file.set_len(start)?;
                    file.seek(SeekFrom::Start(start))?;
                    let mut done = start;
                    let mut write = |bytes: &[u8], done: &mut u64| -> Result<(), DownloadError> {
                        let room = fetch.size.saturating_sub(*done);
                        let take = bytes
                            .get(..bytes.len().min(room as usize))
                            .unwrap_or_default();
                        file.write_all(take)?;
                        *done += take.len() as u64;
                        Ok(())
                    };
                    write(&head.rest, &mut done)?;
                    let mut buf = vec![0u8; 1 << 16];
                    while done < fetch.size {
                        if !progress(done, fetch.size) {
                            file.flush()?;
                            return Err(DownloadError::Cancelled);
                        }
                        if started.elapsed() > budget {
                            file.flush()?;
                            return Err(DownloadError::TooSlow);
                        }
                        let n = s.recv(&mut buf)?;
                        if n == 0 {
                            file.flush()?;
                            return Err(DownloadError::Http(format!(
                                "connection closed after {done} of {} bytes",
                                fetch.size
                            )));
                        }
                        write(buf.get(..n).unwrap_or_default(), &mut done)?;
                    }
                    file.flush()?;
                    progress(done, fetch.size);
                    break;
                }
                416 if offset > 0 => {
                    // The range is not there (the file changed?): start over.
                    std::fs::remove_file(dest)?;
                    continue;
                }
                s => return Err(DownloadError::Http(format!("status {s}"))),
            }
        }
    }
    check_destination(dest)?;
    let len = std::fs::metadata(dest)?.len();
    let sum = file_sha256(dest)?;
    if len != fetch.size || sum != fetch.sha256 {
        let _ = std::fs::remove_file(dest);
        return Err(DownloadError::Check(format!(
            "{len} bytes, SHA-256 {} (expected {} bytes, {})",
            hex(&sum),
            fetch.size,
            hex(&fetch.sha256)
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// A server in memory: per host a list of responses (consumed in order); records requests.
    /// Per host the queued responses.
    type Responses = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

    #[derive(Clone, Default)]
    struct Mock {
        responses: Responses,
        requests: Arc<Mutex<Vec<String>>>,
    }

    struct MockStream {
        reply: std::io::Cursor<Vec<u8>>,
        requests: Arc<Mutex<Vec<String>>>,
        host: String,
    }

    impl Stream for MockStream {
        fn send(&mut self, bytes: &[u8]) -> Result<(), NetError> {
            self.requests.lock().unwrap().push(format!(
                "{} {}",
                self.host,
                String::from_utf8_lossy(bytes)
            ));
            Ok(())
        }
        fn recv(&mut self, buf: &mut [u8]) -> Result<usize, NetError> {
            // Small reads, as a network gives them.
            let n = buf.len().min(7);
            self.reply.read(&mut buf[..n]).map_err(NetError::Io)
        }
    }

    impl Connector for Mock {
        fn open(&self, host: &str, _port: u16) -> Result<Box<dyn Stream>, NetError> {
            let mut r = self.responses.lock().unwrap();
            let i = r
                .iter()
                .position(|(h, _)| h == host)
                .expect("unexpected host");
            let (_, reply) = r.remove(i);
            Ok(Box::new(MockStream {
                reply: std::io::Cursor::new(reply),
                requests: self.requests.clone(),
                host: host.to_string(),
            }))
        }
    }

    fn sha(data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("cc-dl-{}-{name}", std::process::id()));
        let _ = std::fs::remove_file(&d);
        d
    }

    fn allow(h: &str) -> bool {
        h == "huggingface.co" || h.ends_with(".hf.co")
    }

    /// A redirect to the CDN, then the file in small pieces: written, checked, progress seen.
    #[test]
    fn redirect_then_file() {
        let body = b"model bytes 0123456789".to_vec();
        let m = Mock::default();
        m.responses.lock().unwrap().extend([
            (
                "huggingface.co".to_string(),
                b"HTTP/1.1 302 Found\r\nLocation: https://us.aws.cdn.hf.co/x/abc\r\nContent-Length: 0\r\n\r\n".to_vec(),
            ),
            (
                "us.aws.cdn.hf.co".to_string(),
                [
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes(),
                    body.clone(),
                ]
                .concat(),
            ),
        ]);
        let dest = tmp("a");
        let mut seen = 0;
        let f = Fetch {
            url: "https://huggingface.co/o/r/resolve/rev/f.onnx",
            size: body.len() as u64,
            sha256: sha(&body),
            user_agent: "CommSCraft/test",
            allow: &allow,
        };
        download(&m, &f, &dest, &mut |d, _| {
            seen = d;
            true
        })
        .unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), body);
        assert_eq!(seen, body.len() as u64);
        let reqs = m.requests.lock().unwrap();
        assert!(reqs[0].starts_with("huggingface.co GET /o/r/resolve/rev/f.onnx HTTP/1.1"));
        assert!(reqs[1].starts_with("us.aws.cdn.hf.co GET /x/abc HTTP/1.1"));
        let _ = std::fs::remove_file(&dest);
    }

    /// A partial file is continued with Range; the whole is checked.
    #[test]
    fn resume_with_range() {
        let body = b"abcdefghijklmnopqrstuvwxyz".to_vec();
        let dest = tmp("b");
        std::fs::write(&dest, &body[..10]).unwrap();
        let m = Mock::default();
        m.responses.lock().unwrap().push((
            "huggingface.co".into(),
            [
                b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 10-25/26\r\nContent-Length: 16\r\n\r\n".to_vec(),
                body[10..].to_vec(),
            ]
            .concat(),
        ));
        let f = Fetch {
            url: "https://huggingface.co/f",
            size: 26,
            sha256: sha(&body),
            user_agent: "t",
            allow: &allow,
        };
        download(&m, &f, &dest, &mut |_, _| true).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), body);
        assert!(m.requests.lock().unwrap()[0].contains("Range: bytes=10-\r\n"));
        let _ = std::fs::remove_file(&dest);
    }

    /// Refused: a redirect to another host, a wrong checksum (the file is deleted), a server
    /// announcing another size, too many redirects, plain HTTP.
    #[test]
    fn refusals() {
        let f = |url: &'static str, size: u64, sum: [u8; 32]| Fetch {
            url,
            size,
            sha256: sum,
            user_agent: "t",
            allow: &allow,
        };
        let m = Mock::default();
        m.responses.lock().unwrap().push((
            "huggingface.co".into(),
            b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/x\r\n\r\n".to_vec(),
        ));
        let dest = tmp("c");
        assert!(matches!(
            download(&m, &f("https://huggingface.co/f", 3, [0; 32]), &dest, &mut |_, _| true),
            Err(DownloadError::Redirect(h)) if h == "evil.example"
        ));
        m.responses.lock().unwrap().push((
            "huggingface.co".into(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nxyz".to_vec(),
        ));
        assert!(matches!(
            download(
                &m,
                &f("https://huggingface.co/f", 3, [0; 32]),
                &dest,
                &mut |_, _| true
            ),
            Err(DownloadError::Check(_))
        ));
        assert!(!dest.exists(), "a file that fails the check is deleted");
        m.responses.lock().unwrap().push((
            "huggingface.co".into(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n".to_vec(),
        ));
        assert!(matches!(
            download(
                &m,
                &f("https://huggingface.co/f", 3, [0; 32]),
                &dest,
                &mut |_, _| true
            ),
            Err(DownloadError::Check(_))
        ));
        for _ in 0..=MAX_REDIRECTS {
            m.responses.lock().unwrap().push((
                "huggingface.co".into(),
                b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /again\r\n\r\n".to_vec(),
            ));
        }
        assert!(matches!(
            download(
                &m,
                &f("https://huggingface.co/f", 3, [0; 32]),
                &dest,
                &mut |_, _| true
            ),
            Err(DownloadError::Redirect(_))
        ));
        assert!(matches!(
            download(
                &m,
                &f("http://huggingface.co/f", 3, [0; 32]),
                &dest,
                &mut |_, _| true
            ),
            Err(DownloadError::Redirect(_))
        ));
    }

    /// Cancelling keeps the partial file for a later resume.
    #[test]
    fn cancel_keeps_the_partial_file() {
        let body = vec![7u8; 100];
        let m = Mock::default();
        m.responses.lock().unwrap().push((
            "huggingface.co".into(),
            [
                b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n".to_vec(),
                body.clone(),
            ]
            .concat(),
        ));
        let dest = tmp("d");
        let f = Fetch {
            url: "https://huggingface.co/f",
            size: 100,
            sha256: sha(&body),
            user_agent: "t",
            allow: &allow,
        };
        let mut calls = 0;
        let r = download(&m, &f, &dest, &mut |_, _| {
            calls += 1;
            calls < 3
        });
        assert!(matches!(r, Err(DownloadError::Cancelled)));
        let partial = std::fs::metadata(&dest).unwrap().len();
        assert!(partial > 0 && partial < 100);
        let _ = std::fs::remove_file(&dest);
    }

    /// A server too slow for the deadline: the download stops, the partial file stays.
    #[test]
    fn a_trickling_server_runs_into_the_deadline() {
        let body = vec![7u8; 100];
        let m = Mock::default();
        m.responses.lock().unwrap().push((
            "huggingface.co".into(),
            [
                b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n".to_vec(),
                body.clone(),
            ]
            .concat(),
        ));
        let dest = tmp("slow");
        let f = Fetch {
            url: "https://huggingface.co/f",
            size: 100,
            sha256: sha(&body),
            user_agent: "t",
            allow: &allow,
        };
        let r = download_within(&m, &f, &dest, &mut |_, _| true, Duration::ZERO);
        assert!(matches!(r, Err(DownloadError::TooSlow)));
        assert!(dest.exists(), "the partial file stays for a later try");
        let _ = std::fs::remove_file(&dest);
        // The budget grows with the size: about 1.5 GB may take a few hours, not for ever.
        assert!(deadline_for(1_500_000_000) > Duration::from_secs(8 * 3600));
        assert!(deadline_for(1_500_000_000) < Duration::from_secs(10 * 3600));
    }

    /// A symbolic link at the destination is never written through. Windows makes one only with
    /// a privilege (the CI runner has it); without, there is nothing to test.
    #[test]
    fn a_symbolic_link_at_the_destination_is_refused() {
        let victim = tmp("victim");
        std::fs::write(&victim, b"keep").unwrap();
        let dest = tmp("link");
        let _ = std::fs::remove_file(&dest);
        #[cfg(unix)]
        std::os::unix::fs::symlink(&victim, &dest).unwrap();
        #[cfg(windows)]
        if std::os::windows::fs::symlink_file(&victim, &dest).is_err() {
            return;
        }
        let body = vec![7u8; 4];
        let m = Mock::default();
        m.responses.lock().unwrap().push((
            "huggingface.co".into(),
            [
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n".to_vec(),
                body.clone(),
            ]
            .concat(),
        ));
        let f = Fetch {
            url: "https://huggingface.co/f",
            size: 4,
            sha256: sha(&body),
            user_agent: "t",
            allow: &allow,
        };
        assert!(matches!(
            download(&m, &f, &dest, &mut |_, _| true),
            Err(DownloadError::Io(_))
        ));
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        let _ = std::fs::remove_file(&dest);
        let _ = std::fs::remove_file(&victim);
    }
}
