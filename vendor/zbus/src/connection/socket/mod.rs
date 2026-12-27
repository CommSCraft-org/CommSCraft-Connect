#[cfg(feature = "p2p")]
pub mod channel;
#[cfg(feature = "p2p")]
pub use channel::Channel;

mod split;
pub use split::{BoxedSplit, Split};

#[cfg(unix)]
pub(crate) mod command;
#[cfg(unix)]
pub(crate) use command::Command;
mod tcp;
mod unix;
mod vsock;

#[cfg(feature = "async-io")]
use async_io::Async;
#[cfg(feature = "async-io")]
use std::sync::Arc;
use std::{io, mem, num::NonZeroU32};
use tracing::trace;

use crate::{
    Message,
    conn::AuthMechanism,
    fdo::ConnectionCredentials,
    message::header::{MAX_MESSAGE_SIZE, MIN_MESSAGE_SIZE},
    padding_for_8_bytes,
};
#[cfg(unix)]
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use zvariant::{
    Endian,
    serialized::{self, Context},
};

#[cfg(unix)]
type RecvmsgResult = io::Result<(usize, Vec<OwnedFd>)>;

#[cfg(not(unix))]
type RecvmsgResult = io::Result<usize>;

/// Trait representing some transport layer over which the DBus protocol can be used.
///
/// In order to allow simultaneous reading and writing, this trait requires you to split the socket
/// into a read half and a write half. The reader and writer halves can be any types that implement
/// [`ReadHalf`] and [`WriteHalf`] respectively.
///
/// The crate provides implementations for `async_io` and `tokio`'s `UnixStream` wrappers if you
/// enable the corresponding crate features (`async_io` is enabled by default).
///
/// You can implement it manually to integrate with other runtimes or other dbus transports.  Feel
/// free to submit pull requests to add support for more runtimes to zbus itself so rust's orphan
/// rules don't force the use of a wrapper struct (and to avoid duplicating the work across many
/// projects).
pub trait Socket {
    type ReadHalf: ReadHalf;
    type WriteHalf: WriteHalf;

    /// Split the socket into a read half and a write half.
    fn split(self) -> Split<Self::ReadHalf, Self::WriteHalf>
    where
        Self: Sized;
}

/// The read half of a socket.
///
/// See [`Socket`] for more details.
#[async_trait::async_trait]
pub trait ReadHalf: std::fmt::Debug + Send + Sync + 'static {
    /// Receive a message on the socket.
    ///
    /// This is the higher-level method to receive a full D-Bus message.
    ///
    /// The default implementation uses `recvmsg` to receive the message. Implementers should
    /// override either this or `recvmsg`. Note that if you override this method, zbus will not be
    /// able perform an authentication handshake and hence will skip the handshake. Therefore your
    /// implementation will only be useful for pre-authenticated connections or connections that do
    /// not require authentication.
    ///
    /// # Parameters
    ///
    /// - `seq`: The sequence number of the message. The returned message should have this sequence.
    /// - `already_received_bytes`: Sometimes, zbus already received some bytes from the socket
    ///   belonging to the first message(s) (as part of the connection handshake process). This is
    ///   the buffer containing those bytes (if any). If you're implementing this method, most
    ///   likely you can safely ignore this parameter.
    /// - `already_received_fds`: Same goes for file descriptors belonging to first messages.
    async fn receive_message(
        &mut self,
        seq: u64,
        already_received_bytes: &mut Vec<u8>,
        #[cfg(unix)] already_received_fds: &mut Vec<OwnedFd>,
    ) -> crate::Result<Message> {
        // CommSCraft patch (RUSTSEC-2026-0724): a message is framed from the fixed fields of its
        // first 16 bytes alone (endianness, body length, header fields length). Once framed, a
        // message the parser refuses – a header it cannot read, too large – ends only that
        // message, not the connection: it is dropped and the next one is read. Any peer on the
        // bus can send such a message, so one of them can no longer cut the program off from the
        // bus. A dropped reply (method return or error) is reported as
        // `Error::UnreadableReply` with the serial of the call it answers, if that can be read,
        // so the socket reader fails only that call instead of leaving it waiting. As before the
        // patch, the connection still ends on errors of the stream itself (I/O, an unknown
        // endianness byte, a length that overflows), where the framing is lost, and while
        // descriptors received with the handshake are pending, which only the other end of the
        // connection can send.
        loop {
            #[cfg(unix)]
            let mut fds = vec![];
            let mut bytes = if already_received_bytes.len() < MIN_MESSAGE_SIZE {
                let mut bytes = vec![];
                if !already_received_bytes.is_empty() {
                    mem::swap(already_received_bytes, &mut bytes);
                }
                let mut pos = bytes.len();
                bytes.resize(MIN_MESSAGE_SIZE, 0);
                // We don't have enough data to make a proper message header yet.
                // Some partial read may be in raw_in_buffer, so we try to complete it
                // until we have MIN_MESSAGE_SIZE bytes
                //
                // Given that MIN_MESSAGE_SIZE is 16, this codepath is actually extremely unlikely
                // to be taken more than once
                while pos < MIN_MESSAGE_SIZE {
                    let res = self.recvmsg(&mut bytes[pos..]).await?;
                    let len = {
                        #[cfg(unix)]
                        {
                            fds.extend(res.1);
                            res.0
                        }
                        #[cfg(not(unix))]
                        {
                            res
                        }
                    };
                    pos += len;
                    if len == 0 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "failed to receive message",
                        )
                        .into());
                    }
                }

                bytes
            } else {
                already_received_bytes.drain(..MIN_MESSAGE_SIZE).collect()
            };

            let (endian, header_len, total_len) = frame(&bytes)?;
            // The message type is the second byte: 2 a method return, 3 an error.
            let is_reply = matches!(bytes.get(1), Some(2 | 3));
            #[cfg(unix)]
            let droppable = already_received_fds.is_empty();
            #[cfg(not(unix))]
            let droppable = true;
            if total_len > MAX_MESSAGE_SIZE {
                if !droppable {
                    return Err(crate::Error::ExcessData);
                }
                trace!("Dropping a message of {} bytes, above the limit", total_len);
                // For a reply, its header is read (if it is within the limit itself) to find
                // the call it answers; the rest is thrown away unread.
                let mut serial = None;
                if is_reply && header_len <= MAX_MESSAGE_SIZE {
                    self.fill(&mut bytes, header_len, already_received_bytes)
                        .await?;
                    let fields = serialized::Data::new(&bytes[..], Context::new_dbus(endian, 0));
                    serial = reply_serial(&fields, header_len);
                }
                self.discard(total_len - bytes.len(), already_received_bytes)
                    .await?;
                if is_reply {
                    return Err(crate::Error::UnreadableReply(serial));
                }
                continue;
            }

            // By this point we have a full primary header, so we know the exact length of the complete
            // message.
            if !already_received_bytes.is_empty() {
                // still have some bytes buffered.
                let pending = total_len - bytes.len();
                let to_take = std::cmp::min(pending, already_received_bytes.len());
                bytes.extend(already_received_bytes.drain(..to_take));
            }
            let mut pos = bytes.len();
            bytes.resize(total_len, 0);

            // Read the rest, if any
            while pos < total_len {
                let res = self.recvmsg(&mut bytes[pos..]).await?;
                let read = {
                    #[cfg(unix)]
                    {
                        fds.extend(res.1);
                        res.0
                    }
                    #[cfg(not(unix))]
                    {
                        res
                    }
                };
                pos += read;
                if read == 0 {
                    return Err(crate::Error::InputOutput(
                        std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "failed to receive message",
                        )
                        .into(),
                    ));
                }
            }

            // If we reach here, the message is complete; return it

            #[cfg(unix)]
            if !already_received_fds.is_empty() {
                use crate::message::header::PRIMARY_HEADER_SIZE;

                let ctxt = Context::new_dbus(endian, PRIMARY_HEADER_SIZE);
                let encoded_fields =
                    serialized::Data::new(&bytes[PRIMARY_HEADER_SIZE..header_len], ctxt);
                let fields: crate::message::Fields<'_> = encoded_fields.deserialize()?.0;
                let num_required_fds = match fields.unix_fds {
                    Some(num_fds) => num_fds as usize,
                    _ => 0,
                };
                let num_pending = num_required_fds
                    .checked_sub(fds.len())
                    .ok_or_else(|| crate::Error::ExcessData)?;
                // If we had previously received FDs, `num_pending` has to be > 0
                if num_pending == 0 {
                    return Err(crate::Error::MissingParameter("Missing file descriptors"));
                }
                // CommSCraft patch: more than were received is refused instead of a panic.
                if num_pending > already_received_fds.len() {
                    return Err(crate::Error::ExcessData);
                }
                // All previously received FDs must go first in the list.
                let mut already_received: Vec<_> =
                    already_received_fds.drain(..num_pending).collect();
                mem::swap(&mut already_received, &mut fds);
                fds.extend(already_received);
            }

            let ctxt = Context::new_dbus(endian, 0);
            #[cfg(unix)]
            let bytes = serialized::Data::new_fds(bytes, ctxt, fds);
            #[cfg(not(unix))]
            let bytes = serialized::Data::new(bytes, ctxt);
            match Message::from_raw_parts(bytes.clone(), seq) {
                Ok(msg) => return Ok(msg),
                Err(e) if !droppable => return Err(e),
                Err(e) if is_reply => {
                    trace!("Dropping a reply whose header could not be read: {:?}", e);
                    return Err(crate::Error::UnreadableReply(reply_serial(
                        &bytes, header_len,
                    )));
                }
                Err(e) => trace!("Dropping a message whose header could not be read: {:?}", e),
            }
        }
    }

    /// CommSCraft patch: read into `buf` until it holds `len` bytes, taking first what was
    /// buffered; descriptors received on the way are closed (the message is dropped).
    #[doc(hidden)]
    async fn fill(
        &mut self,
        buf: &mut Vec<u8>,
        len: usize,
        buffered: &mut Vec<u8>,
    ) -> crate::Result<()> {
        let from_buffer = len.saturating_sub(buf.len()).min(buffered.len());
        buf.extend(buffered.drain(..from_buffer));
        let mut pos = buf.len();
        buf.resize(len.max(pos), 0);
        while pos < len {
            let read = {
                #[cfg(unix)]
                {
                    self.recvmsg(&mut buf[pos..]).await?.0
                }
                #[cfg(not(unix))]
                {
                    self.recvmsg(&mut buf[pos..]).await?
                }
            };
            if read == 0 {
                return Err(crate::Error::InputOutput(
                    std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "failed to receive message",
                    )
                    .into(),
                ));
            }
            pos += read;
        }
        Ok(())
    }

    /// CommSCraft patch: read `len` bytes of a message that is dropped and throw them away,
    /// taking first what was buffered; at most 64 KiB are held at a time.
    #[doc(hidden)]
    async fn discard(&mut self, mut len: usize, buffered: &mut Vec<u8>) -> crate::Result<()> {
        let from_buffer = len.min(buffered.len());
        buffered.drain(..from_buffer);
        len -= from_buffer;
        let mut chunk = vec![0; len.min(64 * 1024)];
        while len > 0 {
            let want = len.min(chunk.len());
            let read = {
                #[cfg(unix)]
                {
                    self.recvmsg(&mut chunk[..want]).await?.0
                }
                #[cfg(not(unix))]
                {
                    self.recvmsg(&mut chunk[..want]).await?
                }
            };
            if read == 0 {
                return Err(crate::Error::InputOutput(
                    std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "failed to receive message",
                    )
                    .into(),
                ));
            }
            len -= read;
        }
        Ok(())
    }

    /// Attempt to receive bytes from the socket.
    ///
    /// On success, returns the number of bytes read as well as a `Vec` containing
    /// any associated file descriptors.
    ///
    /// The default implementation simply panics. Implementers must override either `read_message`
    /// or this method.
    async fn recvmsg(&mut self, _buf: &mut [u8]) -> RecvmsgResult {
        unimplemented!("`ReadHalf` implementers must either override `read_message` or `recvmsg`");
    }

    /// Return whether passing file descriptors is supported.
    ///
    /// Default implementation returns `false`.
    fn can_pass_unix_fd(&self) -> bool {
        false
    }

    /// The peer credentials.
    async fn peer_credentials(&mut self) -> io::Result<ConnectionCredentials> {
        Ok(ConnectionCredentials::default())
    }

    /// The authentication mechanism to use for this socket on the target OS.
    ///
    /// Default is `AuthMechanism::External`.
    fn auth_mechanism(&self) -> AuthMechanism {
        AuthMechanism::External
    }
}

/// The write half of a socket.
///
/// See [`Socket`] for more details.
#[async_trait::async_trait]
pub trait WriteHalf: std::fmt::Debug + Send + Sync + 'static {
    /// Send a message on the socket.
    ///
    /// This is the higher-level method to send a full D-Bus message.
    ///
    /// The default implementation uses `sendmsg` to send the message. Implementers should override
    /// either this or `sendmsg`.
    async fn send_message(&mut self, msg: &Message) -> crate::Result<()> {
        let data = msg.data();
        let serial = msg.primary_header().serial_num();

        trace!("Sending message: {:?}", msg);
        let mut pos = 0;
        while pos < data.len() {
            #[cfg(unix)]
            let fds = if pos == 0 {
                data.fds().iter().map(|f| f.as_fd()).collect()
            } else {
                vec![]
            };
            pos += self
                .sendmsg(
                    &data[pos..],
                    #[cfg(unix)]
                    &fds,
                )
                .await?;
        }
        trace!("Sent message with serial: {}", serial);

        Ok(())
    }

    /// Attempt to send a message on the socket
    ///
    /// On success, return the number of bytes written. There may be a partial write, in
    /// which case the caller is responsible for sending the remaining data by calling this
    /// method again until everything is written or it returns an error of kind `WouldBlock`.
    ///
    /// If at least one byte has been written, then all the provided file descriptors will
    /// have been sent as well, and should not be provided again in subsequent calls.
    ///
    /// If the underlying transport does not support transmitting file descriptors, this
    /// will return `Err(ErrorKind::InvalidInput)`.
    ///
    /// The default implementation simply panics. Implementers must override either `send_message`
    /// or this method.
    async fn sendmsg(
        &mut self,
        _buffer: &[u8],
        #[cfg(unix)] _fds: &[BorrowedFd<'_>],
    ) -> io::Result<usize> {
        unimplemented!("`WriteHalf` implementers must either override `send_message` or `sendmsg`");
    }

    /// The dbus daemon on `freebsd` and `dragonfly` currently requires sending the zero byte
    /// as a separate message with SCM_CREDS, as part of the `EXTERNAL` authentication on unix
    /// sockets. This method is used by the authentication machinery in zbus to send this
    /// zero byte. Socket implementations based on unix sockets should implement this method.
    #[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
    async fn send_zero_byte(&mut self) -> io::Result<Option<usize>> {
        Ok(None)
    }

    /// Close the socket.
    ///
    /// After this call, it is valid for all reading and writing operations to fail.
    async fn close(&mut self) -> io::Result<()>;

    /// Whether passing file descriptors is supported.
    ///
    /// Default implementation returns `false`.
    fn can_pass_unix_fd(&self) -> bool {
        false
    }

    /// The peer credentials.
    async fn peer_credentials(&mut self) -> io::Result<ConnectionCredentials> {
        Ok(ConnectionCredentials::default())
    }
}

#[async_trait::async_trait]
impl ReadHalf for Box<dyn ReadHalf> {
    fn can_pass_unix_fd(&self) -> bool {
        (**self).can_pass_unix_fd()
    }

    async fn receive_message(
        &mut self,
        seq: u64,
        already_received_bytes: &mut Vec<u8>,
        #[cfg(unix)] already_received_fds: &mut Vec<OwnedFd>,
    ) -> crate::Result<Message> {
        (**self)
            .receive_message(
                seq,
                already_received_bytes,
                #[cfg(unix)]
                already_received_fds,
            )
            .await
    }

    async fn recvmsg(&mut self, buf: &mut [u8]) -> RecvmsgResult {
        (**self).recvmsg(buf).await
    }

    async fn peer_credentials(&mut self) -> io::Result<ConnectionCredentials> {
        (**self).peer_credentials().await
    }

    fn auth_mechanism(&self) -> AuthMechanism {
        (**self).auth_mechanism()
    }
}

#[async_trait::async_trait]
impl WriteHalf for Box<dyn WriteHalf> {
    async fn send_message(&mut self, msg: &Message) -> crate::Result<()> {
        (**self).send_message(msg).await
    }

    async fn sendmsg(
        &mut self,
        buffer: &[u8],
        #[cfg(unix)] fds: &[BorrowedFd<'_>],
    ) -> io::Result<usize> {
        (**self)
            .sendmsg(
                buffer,
                #[cfg(unix)]
                fds,
            )
            .await
    }

    #[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
    async fn send_zero_byte(&mut self) -> io::Result<Option<usize>> {
        (**self).send_zero_byte().await
    }

    async fn close(&mut self) -> io::Result<()> {
        (**self).close().await
    }

    fn can_pass_unix_fd(&self) -> bool {
        (**self).can_pass_unix_fd()
    }

    async fn peer_credentials(&mut self) -> io::Result<ConnectionCredentials> {
        (**self).peer_credentials().await
    }
}

#[cfg(feature = "async-io")]
impl<T> Socket for Async<T>
where
    T: std::fmt::Debug + Send + Sync,
    Arc<Async<T>>: ReadHalf + WriteHalf,
{
    type ReadHalf = Arc<Async<T>>;
    type WriteHalf = Arc<Async<T>>;

    fn split(self) -> Split<Self::ReadHalf, Self::WriteHalf> {
        let arc = Arc::new(self);

        Split {
            read: arc.clone(),
            write: arc,
        }
    }
}

/// CommSCraft patch (RUSTSEC-2026-0724): the endianness, the header length (with the header
/// fields, unpadded) and the total length of a message, read from the fixed fields of its first
/// 16 bytes only. Only an endianness byte other than `l` or `B` is an error: the stream cannot be
/// framed then. Everything else in the primary header is checked when the message is parsed.
fn frame(bytes: &[u8]) -> crate::Result<(Endian, usize, usize)> {
    let first = bytes.first().copied().unwrap_or_default();
    let endian = Endian::from(crate::message::EndianSig::try_from(first)?);
    let word = |at: usize| {
        bytes
            .get(at..at + 4)
            .map(|w| endian.read_u32(w) as usize)
            .ok_or(crate::Error::ExcessData)
    };
    let (body_len, fields_len) = (word(4)?, word(12)?);
    // Checked, so a length near the top of a 32-bit `usize` cannot wrap: the framing would be
    // lost, so that ends the connection.
    let header_len = MIN_MESSAGE_SIZE
        .checked_add(fields_len)
        .ok_or(crate::Error::ExcessData)?;
    let total_len = header_len
        .checked_add(padding_for_8_bytes(header_len))
        .and_then(|n| n.checked_add(body_len))
        .ok_or(crate::Error::ExcessData)?;
    Ok((endian, header_len, total_len))
}

/// CommSCraft patch (RUSTSEC-2026-0724): the serial of the call a reply answers, read from its
/// header fields even if they cannot be read as a whole; `data` is the message from its start.
fn reply_serial(data: &serialized::Data<'_, '_>, header_len: usize) -> Option<NonZeroU32> {
    use crate::message::header::PRIMARY_HEADER_SIZE;
    if header_len > data.len() || header_len < PRIMARY_HEADER_SIZE {
        return None;
    }
    data.slice(PRIMARY_HEADER_SIZE..header_len)
        .deserialize::<crate::message::ReplySerialScan>()
        .ok()
        .and_then(|(scan, _)| scan.0)
}

// CommSCraft patch (RUSTSEC-2026-0724): a framed message whose header cannot be read is dropped
// and the next one is read; a broken stream still ends the connection.
#[cfg(test)]
pub(crate) mod unreadable_message_tests {
    use super::{ReadHalf, RecvmsgResult};
    use crate::message::Message;
    use std::num::NonZeroU32;
    use zvariant::{Endian, ObjectPath, Value, serialized::Context};

    /// Bytes handed out in pieces as a socket would; `gap` zero bytes are made up after the
    /// first `gap_at` bytes, so a stream can be large without being held.
    #[derive(Debug)]
    pub(crate) struct Bytes {
        data: Vec<u8>,
        pos: usize,
        gap_at: usize,
        gap: usize,
    }

    impl Bytes {
        pub(crate) fn new(data: Vec<u8>) -> Self {
            Bytes {
                data,
                pos: 0,
                gap_at: usize::MAX,
                gap: 0,
            }
        }
    }

    #[async_trait::async_trait]
    impl ReadHalf for Bytes {
        async fn recvmsg(&mut self, buf: &mut [u8]) -> RecvmsgResult {
            let n = if self.pos == self.gap_at && self.gap > 0 {
                let n = buf.len().min(self.gap);
                buf[..n].fill(0);
                self.gap -= n;
                n
            } else {
                let end = if self.pos < self.gap_at {
                    self.gap_at
                } else {
                    usize::MAX
                };
                let n = buf
                    .len()
                    .min(self.data.len() - self.pos)
                    .min(end - self.pos)
                    .min(5);
                buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                n
            };
            #[cfg(unix)]
            return Ok((n, vec![]));
            #[cfg(not(unix))]
            return Ok(n);
        }
    }

    pub(crate) fn framed(fields: Vec<(u8, Value<'_>)>) -> Vec<u8> {
        let ctxt = Context::new_dbus(Endian::Little, 0);
        let header = (b'l', 4u8, 0u8, 1u8, 0u32, 9u32, fields);
        let mut bytes = zvariant::to_bytes(ctxt, &header).unwrap().to_vec();
        while !bytes.len().is_multiple_of(8) {
            bytes.push(0);
        }
        bytes
    }

    pub(crate) fn signal(member: &'static str) -> Vec<(u8, Value<'static>)> {
        vec![
            (1, Value::from(ObjectPath::from_static_str_unchecked("/a"))),
            (2, Value::from("org.example.I")),
            (3, Value::from(member)),
        ]
    }

    async fn next(socket: &mut Bytes) -> crate::Result<Message> {
        socket
            .receive_message(
                1,
                &mut vec![],
                #[cfg(unix)]
                &mut vec![],
            )
            .await
    }

    fn member(m: &Message) -> Option<String> {
        m.header().member().map(|n| n.to_string())
    }

    #[test]
    fn a_message_of_an_unknown_type_is_dropped() {
        let mut stream = framed(signal("Future"));
        stream[1] = 5;
        stream.extend(framed(signal("Good")));
        let m = crate::utils::block_on(next(&mut Bytes::new(stream))).unwrap();
        assert_eq!(member(&m).as_deref(), Some("Good"));
    }

    #[test]
    fn a_message_above_the_limit_is_dropped() {
        // A signal whose body is claimed to be 129 MiB: the body is made up, never held.
        let mut big = framed(signal("Big"));
        let body = 129 * 1024 * 1024;
        big[4..8].copy_from_slice(&(body as u32).to_le_bytes());
        let gap_at = big.len();
        big.extend(framed(signal("Good")));
        let mut socket = Bytes {
            data: big,
            pos: 0,
            gap_at,
            gap: body,
        };
        let m = crate::utils::block_on(next(&mut socket)).unwrap();
        assert_eq!(member(&m).as_deref(), Some("Good"));
    }

    /// A reply (type 2) to the call of `serial`, whose sender field is of the wrong type.
    pub(crate) fn unreadable_reply(serial: u32) -> Vec<u8> {
        let mut reply = framed(vec![(5, Value::from(serial)), (7, Value::from(1u32))]);
        reply[1] = 2;
        reply
    }

    #[test]
    fn an_unreadable_reply_is_reported_with_its_call() {
        let mut stream = unreadable_reply(7);
        // An error (type 3) to the call of serial 9, claimed to be above the limit.
        let mut big = framed(vec![(5, Value::from(9u32)), (7, Value::from(":1.1"))]);
        big[1] = 3;
        let body = 129 * 1024 * 1024;
        big[4..8].copy_from_slice(&(body as u32).to_le_bytes());
        let gap_at = stream.len() + big.len();
        stream.extend(big);
        stream.extend(framed(signal("Good")));
        let mut socket = Bytes {
            data: stream,
            pos: 0,
            gap_at,
            gap: body,
        };
        let first = crate::utils::block_on(next(&mut socket)).unwrap_err();
        assert_eq!(first, crate::Error::UnreadableReply(NonZeroU32::new(7)));
        let second = crate::utils::block_on(next(&mut socket)).unwrap_err();
        assert_eq!(second, crate::Error::UnreadableReply(NonZeroU32::new(9)));
        // The stream is still in step.
        let m = crate::utils::block_on(next(&mut socket)).unwrap();
        assert_eq!(member(&m).as_deref(), Some("Good"));
    }

    #[test]
    fn a_length_that_overflows_ends_the_connection() {
        // A header fields length that does not fit beside the rest, as on a 32-bit target.
        let mut bytes = framed(signal("Good"))[..16].to_vec();
        bytes[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        bytes[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        let frame = super::frame(&bytes);
        if usize::BITS <= 32 {
            assert!(frame.is_err());
        } else {
            assert!(frame.is_ok());
        }
    }

    #[cfg(unix)]
    #[test]
    fn with_descriptors_from_the_handshake_an_unreadable_message_ends_the_connection() {
        use std::os::fd::AsFd;
        let mut bad = signal("Bad");
        bad[0] = (1, Value::from("/a"));
        let mut stream = framed(bad);
        stream.extend(framed(signal("Good")));
        let fd = std::io::stdin().as_fd().try_clone_to_owned().unwrap();
        let mut fds = vec![fd];
        let mut socket = Bytes::new(stream);
        // Only the other end of the connection sends descriptors with the handshake: as before
        // the patch, a message it sends that cannot be read ends the connection.
        assert!(crate::utils::block_on(socket.receive_message(1, &mut vec![], &mut fds)).is_err());
    }

    #[test]
    fn an_unreadable_message_is_dropped_and_the_next_one_read() {
        // A path field of the wrong type, then a fd field without a descriptor: both framed.
        let mut bad = signal("Bad");
        bad[0] = (1, Value::from("/a"));
        let mut stream = framed(bad);
        // The descriptor stays behind: only the bytes are sent, so the index points nowhere.
        #[cfg(unix)]
        {
            let stdin = std::io::stdin();
            let mut no_fd: Vec<(u8, Value<'_>)> = signal("NoFd");
            no_fd.push((10, Value::from(zvariant::Fd::from(&stdin))));
            stream.extend(framed(no_fd));
        }
        stream.extend(framed(signal("Good")));
        let mut socket = Bytes::new(stream);
        let m = crate::utils::block_on(next(&mut socket)).unwrap();
        assert_eq!(m.header().member().map(|n| n.as_str()), Some("Good"));
    }

    #[test]
    fn a_broken_stream_still_ends_the_connection() {
        // Not a valid endianness byte: the framing is lost.
        let mut stream = framed(signal("Good"));
        stream[0] = b'x';
        let mut socket = Bytes::new(stream);
        assert!(crate::utils::block_on(next(&mut socket)).is_err());
        // A stream that ends inside a message.
        let mut socket = Bytes::new(framed(signal("Good"))[..20].to_vec());
        assert!(crate::utils::block_on(next(&mut socket)).is_err());
    }
}
