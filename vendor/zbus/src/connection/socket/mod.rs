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
use std::{io, mem};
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
        // message the parser refuses – an unknown message type, a header it cannot read, too
        // large – ends only that message, not the connection: it is dropped and the next one is
        // read. One message from a peer can thus no longer cut the program off from the bus.
        // Errors of the stream itself (I/O, an unknown endianness byte) still end the
        // connection, as the framing is then lost.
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
            if total_len > MAX_MESSAGE_SIZE {
                trace!("Dropping a message of {} bytes, above the limit", total_len);
                self.discard(total_len - bytes.len(), already_received_bytes)
                    .await?;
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

                // CommSCraft patch: the header fields are read with every descriptor at hand (those
                // from the handshake, then those received with this message), as the parser of the
                // whole message will, so a field it skips is read the same here. Only the number
                // of descriptors the message needs is taken from them. A message whose header
                // cannot be read, or that needs more descriptors than there are, is dropped like
                // any other unreadable one; which of the handshake's descriptors were its own is
                // then unknown, so they are all closed, and a later message missing them is
                // refused on its own. A message that needs none of them leaves them as they are.
                // The descriptors are duplicated for this read and closed again right after it.
                let at_hand = already_received_fds
                    .iter()
                    .chain(fds.iter())
                    .map(|fd| fd.as_fd().try_clone_to_owned())
                    .collect::<io::Result<Vec<OwnedFd>>>()?;
                let required = {
                    let ctxt = Context::new_dbus(endian, PRIMARY_HEADER_SIZE);
                    let fields = bytes
                        .get(PRIMARY_HEADER_SIZE..header_len)
                        .unwrap_or_default();
                    serialized::Data::new_fds(fields, ctxt, at_hand)
                        .deserialize::<crate::message::Fields<'_>>()
                        .map(|(fields, _)| fields.unix_fds.unwrap_or(0) as usize)
                };
                let num_pending = required.map(|n| n.saturating_sub(fds.len()));
                let Some(num_pending) = num_pending
                    .ok()
                    .filter(|n| *n <= already_received_fds.len())
                else {
                    trace!("Dropping a message whose header could not be read");
                    already_received_fds.clear();
                    continue;
                };
                if num_pending > 0 {
                    // All previously received FDs must go first in the list.
                    let mut already_received: Vec<_> =
                        already_received_fds.drain(..num_pending).collect();
                    mem::swap(&mut already_received, &mut fds);
                    fds.extend(already_received);
                }
            }

            let ctxt = Context::new_dbus(endian, 0);
            #[cfg(unix)]
            let bytes = serialized::Data::new_fds(bytes, ctxt, fds);
            #[cfg(not(unix))]
            let bytes = serialized::Data::new(bytes, ctxt);
            match Message::from_raw_parts(bytes, seq) {
                Ok(msg) => return Ok(msg),
                Err(e) => trace!("Dropping a message whose header could not be read: {:?}", e),
            }
        }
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
    let header_len = MIN_MESSAGE_SIZE + fields_len;
    let total_len = header_len + padding_for_8_bytes(header_len) + body_len;
    Ok((endian, header_len, total_len))
}

// CommSCraft patch (RUSTSEC-2026-0724): a framed message whose header cannot be read is dropped
// and the next one is read; a broken stream still ends the connection.
#[cfg(test)]
mod unreadable_message_tests {
    use super::{ReadHalf, RecvmsgResult};
    use crate::message::Message;
    use zvariant::{Endian, ObjectPath, Value, serialized::Context};

    /// Bytes handed out in pieces as a socket would; `gap` zero bytes are made up after the
    /// first `gap_at` bytes, so a stream can be large without being held.
    #[derive(Debug)]
    struct Bytes {
        data: Vec<u8>,
        pos: usize,
        gap_at: usize,
        gap: usize,
    }

    impl Bytes {
        fn new(data: Vec<u8>) -> Self {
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

    fn framed(fields: Vec<(u8, Value<'_>)>) -> Vec<u8> {
        let ctxt = Context::new_dbus(Endian::Little, 0);
        let header = (b'l', 4u8, 0u8, 1u8, 0u32, 9u32, fields);
        let mut bytes = zvariant::to_bytes(ctxt, &header).unwrap().to_vec();
        while bytes.len() % 8 != 0 {
            bytes.push(0);
        }
        bytes
    }

    fn signal(member: &'static str) -> Vec<(u8, Value<'static>)> {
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

    #[cfg(unix)]
    #[test]
    fn a_descriptor_from_the_handshake_goes_to_a_message_with_an_unknown_fd_field() {
        use std::os::fd::AsFd;
        let stdin = std::io::stdin();
        let mut fields: Vec<(u8, Value<'_>)> = signal("WithFd");
        fields.push((42, Value::from(zvariant::Fd::from(&stdin))));
        fields.push((9, Value::from(1u32)));
        let fd = stdin.as_fd().try_clone_to_owned().unwrap();
        let mut fds = vec![fd];
        let mut socket = Bytes::new(framed(fields));
        let m = crate::utils::block_on(socket.receive_message(1, &mut vec![], &mut fds)).unwrap();
        assert_eq!(member(&m).as_deref(), Some("WithFd"));
        assert_eq!(m.data().fds().len(), 1);
        assert!(fds.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_message_needing_no_descriptor_leaves_those_of_the_handshake() {
        use std::os::fd::AsFd;
        let fd = std::io::stdin().as_fd().try_clone_to_owned().unwrap();
        let mut fds = vec![fd];
        let mut socket = Bytes::new(framed(signal("Good")));
        let m = crate::utils::block_on(socket.receive_message(1, &mut vec![], &mut fds)).unwrap();
        assert_eq!(member(&m).as_deref(), Some("Good"));
        assert_eq!(fds.len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn with_descriptors_from_the_handshake_an_unreadable_message_is_dropped() {
        use std::os::fd::AsFd;
        let mut bad = signal("Bad");
        bad[0] = (1, Value::from("/a"));
        let mut stream = framed(bad);
        stream.extend(framed(signal("Good")));
        let fd = std::io::stdin().as_fd().try_clone_to_owned().unwrap();
        let mut fds = vec![fd];
        let mut socket = Bytes::new(stream);
        let m = crate::utils::block_on(socket.receive_message(1, &mut vec![], &mut fds)).unwrap();
        assert_eq!(member(&m).as_deref(), Some("Good"));
        assert!(fds.is_empty());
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
