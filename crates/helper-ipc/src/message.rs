//! The messages of the helpers, with a fixed binary form (big endian) that is read field by
//! field against bounds – no general-purpose serialisation to parse.
//!
//! One vocabulary for every helper (planned in advance so the inference helper of I-22 needs no
//! new channel): compressed video in, pictures out (as DMA-BUF or memfd descriptors, with their
//! release coming back), audio in and text out, short notices and faults.

use crate::{Error, Raw, MAX_BODY, MAX_FDS};
use rustix::fd::OwnedFd;

/// The most planes of a picture (DMA-BUF formats have at most four).
pub const MAX_PLANES: usize = 4;
/// The largest picture side accepted (design: 8K).
const MAX_SIDE: u32 = 8192;
/// The longest text (captions, notices; design).
const MAX_TEXT: usize = 16 * 1024;
/// The most audio samples per message (design: 1 s at 48 kHz).
const MAX_SAMPLES: usize = 48_000;

const K_VIDEO_UNIT: u8 = 1;
const K_FRAME: u8 = 2;
const K_FRAME_RELEASE: u8 = 3;
const K_AUDIO: u8 = 4;
const K_TEXT: u8 = 5;
const K_NOTICE: u8 = 6;
const K_FAULT: u8 = 7;
const K_CLOSE: u8 = 8;
const K_STREAM_END: u8 = 9;
const K_CONFIG: u8 = 10;
/// The longest setting name and value (design).
const MAX_SETTING: usize = 64;

/// One plane of a picture: which of the message's descriptors holds it, where and how wide.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plane {
    /// Index into the message's descriptors.
    pub fd: u8,
    /// Where the plane starts (bytes).
    pub offset: u32,
    /// Bytes per row.
    pub stride: u32,
}

/// A picture handed over as descriptors: a DMA-BUF (GPU) or a memfd (CPU).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameInfo {
    /// Names the picture in its release.
    pub id: u32,
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// DRM fourcc of the format (e.g. NV12, YUV420, ARGB8888).
    pub fourcc: u32,
    /// DRM format modifier (0: linear).
    pub modifier: u64,
    /// The planes.
    pub planes: Vec<Plane>,
}

/// The messages between the client and its helper processes.
#[derive(Debug)]
pub enum Message {
    /// One access unit of compressed video.
    VideoUnit(Vec<u8>),
    /// A picture and its descriptors (one per distinct buffer the planes name).
    Frame(FrameInfo, Vec<OwnedFd>),
    /// The receiver is done with a picture: its buffer may be used again.
    FrameRelease {
        /// The picture's [`FrameInfo::id`].
        id: u32,
    },
    /// Audio samples (mono, 16 bit) at a rate, of a numbered stream.
    Audio {
        /// The stream's number.
        stream: u8,
        /// Samples per second.
        rate: u32,
        /// The samples.
        samples: Vec<i16>,
    },
    /// A stream ends: what is still queued of it is dropped (issue #318).
    StreamEnd {
        /// The stream's number.
        stream: u8,
    },
    /// A setting of the helper (`language`, `translate` …; empty value: none).
    Config {
        /// The setting's name.
        key: String,
        /// Its value.
        value: String,
    },
    /// Text a helper produced (a caption, a translation), on a numbered stream.
    Text {
        /// The stream's number.
        stream: u8,
        /// The text.
        text: String,
    },
    /// Something to tell the user (bounded, cleaned by the receiver).
    Notice(String),
    /// The helper cannot go on (why).
    Fault(String),
    /// The other end should end in an orderly way.
    Close,
}

struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, rest) = self
            .b
            .split_at_checked(n)
            .ok_or(Error::Protocol("short body"))?;
        self.b = rest;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        self.take(1)?
            .first()
            .copied()
            .ok_or(Error::Protocol("short body"))
    }
    fn u32(&mut self) -> Result<u32, Error> {
        let b = <[u8; 4]>::try_from(self.take(4)?).map_err(|_| Error::Protocol("short"))?;
        Ok(u32::from_be_bytes(b))
    }
    fn u64(&mut self) -> Result<u64, Error> {
        let b = <[u8; 8]>::try_from(self.take(8)?).map_err(|_| Error::Protocol("short"))?;
        Ok(u64::from_be_bytes(b))
    }
    fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.b)
    }
    fn end(&self) -> Result<(), Error> {
        if self.b.is_empty() {
            Ok(())
        } else {
            Err(Error::Protocol("trailing bytes"))
        }
    }
}

fn text(b: &[u8]) -> Result<String, Error> {
    if b.len() > MAX_TEXT {
        return Err(Error::Protocol("text too long"));
    }
    String::from_utf8(b.to_vec()).map_err(|_| Error::Protocol("text not UTF-8"))
}

impl Message {
    /// Kind, body and descriptors.
    pub(crate) fn encode(&self) -> Result<(u8, Vec<u8>, Vec<&OwnedFd>), Error> {
        let mut b = Vec::new();
        let mut fds: Vec<&OwnedFd> = Vec::new();
        let kind = match self {
            Message::VideoUnit(unit) => {
                if unit.len() > MAX_BODY {
                    return Err(Error::Protocol("unit too large"));
                }
                b.extend_from_slice(unit);
                K_VIDEO_UNIT
            }
            Message::Frame(info, descriptors) => {
                info.check(descriptors.len())?;
                b.extend_from_slice(&info.id.to_be_bytes());
                b.extend_from_slice(&info.width.to_be_bytes());
                b.extend_from_slice(&info.height.to_be_bytes());
                b.extend_from_slice(&info.fourcc.to_be_bytes());
                b.extend_from_slice(&info.modifier.to_be_bytes());
                b.push(u8::try_from(info.planes.len()).map_err(|_| Error::Protocol("planes"))?);
                for p in &info.planes {
                    b.push(p.fd);
                    b.extend_from_slice(&p.offset.to_be_bytes());
                    b.extend_from_slice(&p.stride.to_be_bytes());
                }
                fds.extend(descriptors.iter());
                K_FRAME
            }
            Message::FrameRelease { id } => {
                b.extend_from_slice(&id.to_be_bytes());
                K_FRAME_RELEASE
            }
            Message::Audio {
                stream,
                rate,
                samples,
            } => {
                if samples.len() > MAX_SAMPLES || *rate == 0 || *rate > 192_000 {
                    return Err(Error::Protocol("audio bounds"));
                }
                b.push(*stream);
                b.extend_from_slice(&rate.to_be_bytes());
                for s in samples {
                    b.extend_from_slice(&s.to_be_bytes());
                }
                K_AUDIO
            }
            Message::Text { stream, text } => {
                if text.len() > MAX_TEXT {
                    return Err(Error::Protocol("text too long"));
                }
                b.push(*stream);
                b.extend_from_slice(text.as_bytes());
                K_TEXT
            }
            Message::Notice(t) | Message::Fault(t) => {
                if t.len() > MAX_TEXT {
                    return Err(Error::Protocol("text too long"));
                }
                b.extend_from_slice(t.as_bytes());
                if matches!(self, Message::Notice(_)) {
                    K_NOTICE
                } else {
                    K_FAULT
                }
            }
            Message::Close => K_CLOSE,
            Message::StreamEnd { stream } => {
                b.push(*stream);
                K_STREAM_END
            }
            Message::Config { key, value } => {
                if key.is_empty() || key.len() > MAX_SETTING || value.len() > MAX_SETTING {
                    return Err(Error::Protocol("setting bounds"));
                }
                b.push(key.len() as u8);
                b.extend_from_slice(key.as_bytes());
                b.extend_from_slice(value.as_bytes());
                K_CONFIG
            }
        };
        Ok((kind, b, fds))
    }

    /// A message from what was received; every field is checked.
    pub fn decode(raw: Raw) -> Result<Message, Error> {
        let mut r = Reader { b: &raw.body };
        let no_fds = |m: Message| {
            if raw.fds.is_empty() {
                Ok(m)
            } else {
                Err(Error::Protocol("unexpected descriptors"))
            }
        };
        match raw.kind {
            K_VIDEO_UNIT => no_fds(Message::VideoUnit(raw.body.clone())),
            K_FRAME => {
                let id = r.u32()?;
                let width = r.u32()?;
                let height = r.u32()?;
                let fourcc = r.u32()?;
                let modifier = r.u64()?;
                let n = usize::from(r.u8()?);
                if n == 0 || n > MAX_PLANES {
                    return Err(Error::Protocol("planes"));
                }
                let mut planes = Vec::with_capacity(n);
                for _ in 0..n {
                    planes.push(Plane {
                        fd: r.u8()?,
                        offset: r.u32()?,
                        stride: r.u32()?,
                    });
                }
                r.end()?;
                let info = FrameInfo {
                    id,
                    width,
                    height,
                    fourcc,
                    modifier,
                    planes,
                };
                info.check(raw.fds.len())?;
                Ok(Message::Frame(info, raw.fds))
            }
            K_FRAME_RELEASE => {
                let id = r.u32()?;
                r.end()?;
                no_fds(Message::FrameRelease { id })
            }
            K_AUDIO => {
                let stream = r.u8()?;
                let rate = r.u32()?;
                if rate == 0 || rate > 192_000 {
                    return Err(Error::Protocol("audio rate"));
                }
                let rest = r.rest();
                if !rest.len().is_multiple_of(2) || rest.len() / 2 > MAX_SAMPLES {
                    return Err(Error::Protocol("audio length"));
                }
                let samples = rest
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| i16::from_be_bytes(*c))
                    .collect();
                no_fds(Message::Audio {
                    stream,
                    rate,
                    samples,
                })
            }
            K_TEXT => {
                let stream = r.u8()?;
                let t = text(r.rest())?;
                no_fds(Message::Text { stream, text: t })
            }
            K_NOTICE => no_fds(Message::Notice(text(r.rest())?)),
            K_FAULT => no_fds(Message::Fault(text(r.rest())?)),
            K_CLOSE => {
                r.end()?;
                no_fds(Message::Close)
            }
            K_STREAM_END => {
                let stream = r.u8()?;
                r.end()?;
                no_fds(Message::StreamEnd { stream })
            }
            K_CONFIG => {
                let n = usize::from(r.u8()?);
                if n == 0 || n > MAX_SETTING {
                    return Err(Error::Protocol("setting"));
                }
                let key = text(r.take(n)?)?;
                let value = text(r.rest())?;
                if value.len() > MAX_SETTING {
                    return Err(Error::Protocol("setting"));
                }
                no_fds(Message::Config { key, value })
            }
            _ => Err(Error::Protocol("unknown kind")),
        }
    }
}

impl FrameInfo {
    /// Sizes within bounds, at least one plane, every plane naming one of `fds` descriptors,
    /// and every descriptor used.
    fn check(&self, fds: usize) -> Result<(), Error> {
        if self.width == 0 || self.height == 0 || self.width > MAX_SIDE || self.height > MAX_SIDE {
            return Err(Error::Protocol("picture size"));
        }
        if self.planes.is_empty() || self.planes.len() > MAX_PLANES {
            return Err(Error::Protocol("planes"));
        }
        if fds == 0 || fds > MAX_FDS {
            return Err(Error::Protocol("picture descriptors"));
        }
        for p in &self.planes {
            if usize::from(p.fd) >= fds || p.stride == 0 || p.stride > MAX_SIDE * 16 {
                return Err(Error::Protocol("plane"));
            }
        }
        if (0..fds).any(|i| !self.planes.iter().any(|p| usize::from(p.fd) == i)) {
            return Err(Error::Protocol("unused descriptor"));
        }
        Ok(())
    }
}
