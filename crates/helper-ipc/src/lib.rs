//! Messages and file descriptors between CommSCraft and its sandboxed helper processes (the
//! video decoder, the video window, the inference of the local models; plan for #315 and I-22).
//!
//! A [`Channel`] is one end of a Unix `SOCK_SEQPACKET` socket pair: every message arrives whole
//! or not at all, together with the file descriptors sent with it (`SCM_RIGHTS`), so a reader
//! never sees half a message. Bodies above [`INLINE_MAX`] travel in a sealed memfd instead of
//! the socket (a socket's buffer is small; video key frames are not).
//!
//! Security by design: both ends distrust each other. Every length, count and size is checked
//! against a fixed bound before anything is allocated; a message with more descriptors than
//! [`MAX_FDS`], a truncated message or truncated control data is refused; received descriptors
//! are close-on-exec; a memfd body must be sealed against shrinking (so reading it cannot fault)
//! and is read with `pread`, never mapped. No `unsafe` code: `rustix` provides the system calls.

#![warn(missing_docs)]

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
    SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags, SocketType,
};
use std::io::{IoSlice, IoSliceMut};
use std::mem::MaybeUninit;

mod message;
pub use message::{FrameInfo, Message, Plane, MAX_PLANES};

/// Bodies up to this size go through the socket itself; larger ones in a memfd (design: well
/// below the default socket buffer of about 200 KiB).
pub const INLINE_MAX: usize = 32 * 1024;
/// The largest body of any message (design: above the largest video access unit and the
/// largest uncompressed picture, 7680 × 4320 I420 ≈ 50 MB).
pub const MAX_BODY: usize = 64 * 1024 * 1024;
/// The most file descriptors one message carries (a picture has at most four planes).
pub const MAX_FDS: usize = 4;
/// Header: version, kind, descriptor count, flags, body length (big endian).
const HEADER: usize = 8;
const VERSION: u8 = 1;
/// Header flag: the body is in the last descriptor (a memfd), not in the datagram.
const FLAG_MEMFD_BODY: u8 = 1;

/// Why a message could not be sent or received.
#[derive(Debug)]
pub enum Error {
    /// The socket failed.
    Io(std::io::Error),
    /// The other end sent something that breaks the rules (with a short reason).
    Protocol(&'static str),
    /// The other end closed the channel.
    Closed,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "{e}"),
            Error::Protocol(why) => write!(f, "protocol: {why}"),
            Error::Closed => f.write_str("closed"),
        }
    }
}

impl From<rustix::io::Errno> for Error {
    fn from(e: rustix::io::Errno) -> Self {
        Error::Io(e.into())
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

/// A message as it travels: its kind, its body and its file descriptors.
#[derive(Debug)]
pub struct Raw {
    /// The message kind.
    pub kind: u8,
    /// The body.
    pub body: Vec<u8>,
    /// The file descriptors passed with it.
    pub fds: Vec<OwnedFd>,
}

/// One end of a channel.
#[derive(Debug)]
pub struct Channel {
    socket: OwnedFd,
}

impl Channel {
    /// A connected pair (close-on-exec: a helper gets its end as standard input or output).
    pub fn pair() -> Result<(Channel, Channel), Error> {
        let (a, b) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )?;
        Ok((Channel { socket: a }, Channel { socket: b }))
    }

    /// A channel on a descriptor the process got (a helper's standard input or output).
    pub fn from_fd(socket: OwnedFd) -> Channel {
        Channel { socket }
    }

    /// The channel's socket, to hand to the other process.
    pub fn into_fd(self) -> OwnedFd {
        self.socket
    }

    /// Sends a typed message.
    pub fn send(&self, m: &Message) -> Result<(), Error> {
        let (kind, body, fds) = m.encode()?;
        let borrowed: Vec<BorrowedFd<'_>> = fds.iter().map(|f| f.as_fd()).collect();
        self.send_flags(kind, &body, &borrowed, SendFlags::NOSIGNAL)
    }

    /// Sends a typed message without waiting: `Ok(false)` when the other end is behind and the
    /// socket full (the message is not sent; a real-time sender drops it).
    pub fn try_send(&self, m: &Message) -> Result<bool, Error> {
        let (kind, body, fds) = m.encode()?;
        let borrowed: Vec<BorrowedFd<'_>> = fds.iter().map(|f| f.as_fd()).collect();
        match self.send_flags(
            kind,
            &body,
            &borrowed,
            SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
        ) {
            Ok(()) => Ok(true),
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Receives a typed message.
    pub fn recv(&self) -> Result<Message, Error> {
        Message::decode(self.recv_raw()?)
    }

    /// Sends `body` and `fds` as one message of `kind`.
    pub fn send_raw(&self, kind: u8, body: &[u8], fds: &[BorrowedFd<'_>]) -> Result<(), Error> {
        self.send_flags(kind, body, fds, SendFlags::NOSIGNAL)
    }

    fn send_flags(
        &self,
        kind: u8,
        body: &[u8],
        fds: &[BorrowedFd<'_>],
        flags: SendFlags,
    ) -> Result<(), Error> {
        if body.len() > MAX_BODY {
            return Err(Error::Protocol("body too large"));
        }
        let memfd = if body.len() > INLINE_MAX {
            Some(sealed_memfd("commscraft-body", body, true)?)
        } else {
            None
        };
        let mut all: Vec<BorrowedFd<'_>> = fds.to_vec();
        if let Some(m) = &memfd {
            all.push(m.as_fd());
        }
        if all.len() > MAX_FDS + 1 || fds.len() > MAX_FDS {
            return Err(Error::Protocol("too many descriptors"));
        }
        let length = u32::try_from(body.len()).map_err(|_| Error::Protocol("body too large"))?;
        let count = u8::try_from(fds.len()).map_err(|_| Error::Protocol("descriptors"))?;
        let body_flags = if memfd.is_some() { FLAG_MEMFD_BODY } else { 0 };
        let mut header = Vec::with_capacity(HEADER);
        header.extend_from_slice(&[VERSION, kind, count, body_flags]);
        header.extend_from_slice(&length.to_be_bytes());
        let inline: &[u8] = if memfd.is_some() { &[] } else { body };
        let iov = [IoSlice::new(&header), IoSlice::new(inline)];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS + 1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        if !all.is_empty() && !control.push(SendAncillaryMessage::ScmRights(&all)) {
            return Err(Error::Protocol("control data"));
        }
        let sent = rustix::net::sendmsg(&self.socket, &iov, &mut control, flags)?;
        if sent != HEADER + inline.len() {
            return Err(Error::Protocol("short send"));
        }
        Ok(())
    }

    /// Receives one message; refuses anything outside the bounds.
    pub fn recv_raw(&self) -> Result<Raw, Error> {
        let mut buf = vec![0u8; HEADER + INLINE_MAX];
        // One more descriptor than allowed fits, so an excess is seen and refused.
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS + 2))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let mut iov = [IoSliceMut::new(&mut buf)];
        let got = rustix::net::recvmsg(
            &self.socket,
            &mut iov,
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        )?;
        let mut fds: Vec<OwnedFd> = Vec::new();
        for m in control.drain() {
            if let RecvAncillaryMessage::ScmRights(r) = m {
                fds.extend(r);
            }
        }
        if got.bytes == 0 && fds.is_empty() {
            return Err(Error::Closed);
        }
        if got.flags.contains(ReturnFlags::TRUNC) {
            return Err(Error::Protocol("message too long"));
        }
        if got.flags.contains(ReturnFlags::CTRUNC) {
            return Err(Error::Protocol("control data truncated"));
        }
        let data = buf.get(..got.bytes).ok_or(Error::Protocol("length"))?;
        let header = data.get(..HEADER).ok_or(Error::Protocol("short header"))?;
        let (version, kind, count, flags) = match header {
            [v, k, c, f, ..] => (*v, *k, usize::from(*c), *f),
            _ => return Err(Error::Protocol("short header")),
        };
        if version != VERSION {
            return Err(Error::Protocol("version"));
        }
        if flags & !FLAG_MEMFD_BODY != 0 {
            return Err(Error::Protocol("flags"));
        }
        let length = header
            .get(4..8)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map(u32::from_be_bytes)
            .ok_or(Error::Protocol("short header"))? as usize;
        if length > MAX_BODY || count > MAX_FDS {
            return Err(Error::Protocol("bounds"));
        }
        let via_memfd = flags & FLAG_MEMFD_BODY != 0;
        if fds.len() != count + usize::from(via_memfd) {
            return Err(Error::Protocol("descriptor count"));
        }
        let body = if via_memfd {
            if data.len() != HEADER || length <= INLINE_MAX {
                return Err(Error::Protocol("memfd body"));
            }
            let m = fds.pop().ok_or(Error::Protocol("memfd body"))?;
            read_sealed(&m, length)?
        } else {
            let b = data.get(HEADER..).ok_or(Error::Protocol("length"))?;
            if b.len() != length {
                return Err(Error::Protocol("body length"));
            }
            b.to_vec()
        };
        Ok(Raw { kind, body, fds })
    }
}

impl AsFd for Channel {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

/// A memfd holding `data`, sealed against shrinking and growing (and writing, when
/// `seal_write`): its reader can rely on the size. A picture for the compositor is not sealed
/// against writing (compositors may map shared memory writable).
pub fn sealed_memfd(name: &str, data: &[u8], seal_write: bool) -> Result<OwnedFd, Error> {
    use rustix::fs::{MemfdFlags, SealFlags};
    let fd = rustix::fs::memfd_create(name, MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING)?;
    let mut done = 0;
    while done < data.len() {
        let rest = data.get(done..).unwrap_or_default();
        let n = rustix::io::write(&fd, rest)?;
        if n == 0 {
            return Err(Error::Protocol("short write"));
        }
        done += n;
    }
    let mut seals = SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL;
    if seal_write {
        seals |= SealFlags::WRITE;
    }
    rustix::fs::fcntl_add_seals(&fd, seals)?;
    Ok(fd)
}

/// Reads exactly `length` bytes of a memfd that must be sealed against shrinking (so it cannot
/// change size under the reader) and hold at least `length` bytes. Never mapped.
pub fn read_sealed(fd: &OwnedFd, length: usize) -> Result<Vec<u8>, Error> {
    use rustix::fs::SealFlags;
    if length > MAX_BODY {
        return Err(Error::Protocol("memfd too large"));
    }
    let seals = rustix::fs::fcntl_get_seals(fd)?;
    if !seals.contains(SealFlags::SHRINK) {
        return Err(Error::Protocol("memfd not sealed"));
    }
    let size = rustix::fs::fstat(fd)?.st_size;
    if u64::try_from(size).map_or(true, |s| s < length as u64) {
        return Err(Error::Protocol("memfd too small"));
    }
    let mut out = vec![0u8; length];
    let mut done = 0;
    while done < length {
        let rest = out.get_mut(done..).ok_or(Error::Protocol("length"))?;
        let n = rustix::io::pread(fd, rest, done as u64)?;
        if n == 0 {
            return Err(Error::Protocol("memfd short"));
        }
        done += n;
    }
    Ok(out)
}

#[cfg(test)]
mod tests;

/// A helper ends when the process that started it ends (`PR_SET_PDEATHSIG`), so no helper keeps
/// working for a client that is gone. Called first thing in a helper.
pub fn die_with_parent() -> Result<(), Error> {
    rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL))?;
    Ok(())
}
