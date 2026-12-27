//! The TCP socket under every TLS connection, with an optional absolute deadline (issue #483,
//! SR-87).
//!
//! A socket timeout bounds one read or one write. An operation that takes many of them (the
//! TLS handshake, the WebSocket upgrade, one SIP message, one send) is bounded only by a
//! deadline: a peer that trickles a few octets just before each socket timeout, or that keeps
//! sending WebSocket pings, could otherwise hold the caller as long as it likes – and with it
//! the session loop, which looks at the user's commands (sign-out included) only between two
//! receives.
//!
//! While a deadline is set, each read and write waits at most for what is left of it (the
//! socket's timeout is lowered for that call and put back after it), and once it has passed
//! they fail with `TimedOut` without touching the socket. rustls and tungstenite keep what
//! they already read, so a receive cut short by its deadline goes on where it stopped.

use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// A TCP stream whose reads and writes end by a deadline when one is set.
#[derive(Debug)]
pub struct Sock {
    tcp: TcpStream,
    deadline: Option<Instant>,
}

impl Sock {
    /// A stream without a deadline.
    pub fn new(tcp: TcpStream) -> Self {
        Self {
            tcp,
            deadline: None,
        }
    }

    /// Sets (or with `None` clears) the deadline of the following reads and writes.
    pub fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.deadline = deadline;
    }

    /// The deadline set, if any.
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// What is left of the deadline: `Ok(None)` without one, an error once it has passed.
    fn left(&self) -> std::io::Result<Option<Duration>> {
        let Some(d) = self.deadline else {
            return Ok(None);
        };
        let left = d.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "the operation took longer than allowed",
            ));
        }
        Ok(Some(left))
    }

    /// Runs one socket call with the timeout lowered to `left` (when that is shorter), then
    /// restores the socket's own timeout.
    fn bounded<T>(
        &mut self,
        write: bool,
        call: impl FnOnce(&mut TcpStream) -> std::io::Result<T>,
    ) -> std::io::Result<T> {
        let Some(left) = self.left()? else {
            return call(&mut self.tcp);
        };
        let own = if write {
            self.tcp.write_timeout()?
        } else {
            self.tcp.read_timeout()?
        };
        let lowered = own.map_or(left, |o| o.min(left));
        let set = |tcp: &TcpStream, t: Option<Duration>| {
            if write {
                tcp.set_write_timeout(t)
            } else {
                tcp.set_read_timeout(t)
            }
        };
        if Some(lowered) != own {
            set(&self.tcp, Some(lowered))?;
        }
        let r = call(&mut self.tcp);
        if Some(lowered) != own {
            set(&self.tcp, own)?;
        }
        r
    }
}

impl std::ops::Deref for Sock {
    type Target = TcpStream;
    fn deref(&self) -> &TcpStream {
        &self.tcp
    }
}

impl Read for Sock {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.bounded(false, |t| t.read(buf))
    }
}

impl Write for Sock {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.bounded(true, |t| t.write(buf))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}

/// The deadline of an operation that may wait up to `timeout` (the socket's own timeout):
/// `None` for a blocking socket without one.
pub fn after(timeout: Option<Duration>) -> Option<Instant> {
    timeout.and_then(|t| Instant::now().checked_add(t))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::net::TcpListener;

    fn pair() -> (Sock, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (s, _) = l.accept().unwrap();
        (Sock::new(c), s)
    }

    /// SR-87: past its deadline a read fails at once, before that it waits at most for what is
    /// left, and the socket's own timeout is unchanged afterwards.
    #[test]
    fn reads_end_by_the_deadline_and_keep_the_socket_timeout() {
        let (mut sock, mut peer) = pair();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        sock.set_deadline(Some(Instant::now() + Duration::from_millis(150)));
        let started = Instant::now();
        let mut b = [0u8; 4];
        let e = sock.read(&mut b).unwrap_err();
        assert!(matches!(
            e.kind(),
            ErrorKind::WouldBlock | ErrorKind::TimedOut
        ));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(sock.read_timeout().unwrap(), Some(Duration::from_secs(5)));
        std::thread::sleep(Duration::from_millis(200));
        peer.write_all(b"abcd").unwrap();
        // Past the deadline: no read at all, the data stays for later.
        let e = sock.read(&mut b).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::TimedOut);
        sock.set_deadline(None);
        assert_eq!(sock.read(&mut b).unwrap(), 4);
        assert_eq!(&b, b"abcd");
    }

    /// SR-87: writes are bounded the same way.
    #[test]
    fn writes_end_by_the_deadline() {
        let (mut sock, _peer) = pair();
        sock.set_deadline(Some(Instant::now()));
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(sock.write(b"x").unwrap_err().kind(), ErrorKind::TimedOut);
        sock.set_deadline(None);
        assert_eq!(sock.write(b"x").unwrap(), 1);
        assert!(after(None).is_none());
        assert!(after(Some(Duration::from_secs(1))).is_some());
    }
}
