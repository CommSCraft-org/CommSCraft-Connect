//! The file in the data stream (secondary: SIPE's description, checked by interop tests): frames
//! of a 3-octet header – the type (0 data, 1 start of the stream, 2 end of the stream) and the
//! length of the payload as 16 bits big endian – and the payload. Start and end carry the ID of
//! the `downloadFile` request as decimal text; the data frames carry the file.
//!
//! We send every frame in one RTP payload of its own (at most [`MAX_PAYLOAD`] octets of data),
//! so that a peer reading frames per packet and one reading a byte stream both understand us;
//! we read the stream as bytes (a frame may span packets).

/// The frame types.
pub const DATA: u8 = 0;
/// Starts a transfer (payload: its request ID as text).
pub const START: u8 = 1;
/// Ends a transfer (payload: its request ID as text).
pub const END: u8 = 2;
/// Largest data payload we put in one frame: the data stream's RTP payload (1400 octets,
/// `media::data::DATA_MTU`) less the header.
pub const MAX_PAYLOAD: usize = 1397;
/// Longest start/end payload taken (a request ID as text; design).
const MAX_MARK: usize = 16;

/// One frame (header and payload).
pub fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let len = u16::try_from(payload.len()).unwrap_or(u16::MAX);
    let mut f = Vec::with_capacity(3 + payload.len());
    f.push(kind);
    f.extend_from_slice(&len.to_be_bytes());
    f.extend_from_slice(payload.get(..usize::from(len)).unwrap_or(payload));
    f
}

/// The start frame of transfer `request`.
pub fn start(request: u32) -> Vec<u8> {
    frame(START, request.to_string().as_bytes())
}

/// The end frame of transfer `request`.
pub fn end(request: u32) -> Vec<u8> {
    frame(END, request.to_string().as_bytes())
}

/// The data frames of a piece of the file (each at most [`MAX_PAYLOAD`]).
pub fn data(bytes: &[u8]) -> impl Iterator<Item = Vec<u8>> + '_ {
    bytes.chunks(MAX_PAYLOAD).map(|c| frame(DATA, c))
}

/// What a frame says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A transfer starts (its request ID).
    Start(u32),
    /// A piece of the file.
    Data(Vec<u8>),
    /// A transfer ends (its request ID).
    End(u32),
}

/// Why the data stream was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A frame of an unknown type, or a start/end mark that is not a request ID.
    Malformed,
}

/// Reads frames from the received data stream (a byte stream: frames may span packets).
#[derive(Default)]
pub struct Reader {
    buf: Vec<u8>,
    broken: bool,
}

impl Reader {
    /// A reader with nothing received yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes received octets; the frames they complete. After an error nothing more is read.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<Event>, Error> {
        if self.broken {
            return Err(Error::Malformed);
        }
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        let mut at = 0usize;
        while let Some(&[kind, hi, lo]) = self.buf.get(at..at + 3) {
            let len = usize::from(u16::from_be_bytes([hi, lo]));
            let Some(payload) = self.buf.get(at + 3..at + 3 + len) else {
                break;
            };
            let mark = || -> Result<u32, Error> {
                if payload.len() > MAX_MARK {
                    return Err(Error::Malformed);
                }
                std::str::from_utf8(payload)
                    .ok()
                    .map(|s| s.trim_end_matches('\0').trim())
                    .and_then(|s| s.parse().ok())
                    .ok_or(Error::Malformed)
            };
            let event = match kind {
                DATA => Ok(Event::Data(payload.to_vec())),
                START => mark().map(Event::Start),
                END => mark().map(Event::End),
                _ => Err(Error::Malformed),
            };
            match event {
                Ok(e) => out.push(e),
                Err(e) => {
                    self.broken = true;
                    self.buf.clear();
                    return Err(e);
                }
            }
            at += 3 + len;
        }
        self.buf.drain(..at);
        Ok(out)
    }
}
