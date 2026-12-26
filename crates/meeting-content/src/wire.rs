//! The operations on the wire (our own format, **inference**): one kind octet, then the fields
//! in order; integers big-endian, texts as a u32 length and UTF-8, lists as a u32 count. Every
//! length and count is checked against the bounds and the octets left before anything is
//! allocated; a message must be read whole, with nothing left over.

use crate::{
    Entry, Error, Object, ObjectId, Op, Snapshot, Tool, MAX_CHOICES, MAX_LABEL, MAX_MESSAGE,
    MAX_OBJECTS, MAX_POINTS, MAX_TEXT, MAX_URI, MAX_VOTES,
};

const SET: u8 = 1;
const DELETE: u8 = 2;
const VOTE: u8 = 3;
const SNAPSHOT: u8 = 4;

const STROKE: u8 = 1;
const TEXT: u8 = 2;
const POLL: u8 = 3;
const NOTE: u8 = 4;
const WHITEBOARD: u8 = 5;
const PRESENTED: u8 = 6;
const PARAGRAPH: u8 = 7;

struct Writer(Vec<u8>);

impl Writer {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn i32(&mut self, v: i32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn count(&mut self, n: usize) {
        self.u32(u32::try_from(n).unwrap_or(u32::MAX));
    }
    fn text(&mut self, t: &str) {
        self.count(t.len());
        self.0.extend_from_slice(t.as_bytes());
    }
    fn object(&mut self, o: &Object) {
        match o {
            Object::Whiteboard { title, cleared } => {
                self.u8(WHITEBOARD);
                self.text(title);
                self.u64(*cleared);
            }
            Object::Presented { content } => {
                self.u8(PRESENTED);
                self.0.extend_from_slice(content);
            }
            Object::Stroke {
                board,
                tool,
                colour,
                width,
                points,
            } => {
                self.u8(STROKE);
                self.0.extend_from_slice(board);
                self.u8(match tool {
                    Tool::Pen => 1,
                    Tool::Highlighter => 2,
                    Tool::Line => 3,
                });
                self.u32(*colour);
                self.u16(*width);
                self.count(points.len());
                for (x, y) in points {
                    self.i32(*x);
                    self.i32(*y);
                }
            }
            Object::Text {
                board,
                at,
                colour,
                size,
                text,
            } => {
                self.u8(TEXT);
                self.0.extend_from_slice(board);
                self.i32(at.0);
                self.i32(at.1);
                self.u32(*colour);
                self.u16(*size);
                self.text(text);
            }
            Object::Poll {
                question,
                choices,
                open,
            } => {
                self.u8(POLL);
                self.text(question);
                self.count(choices.len());
                for c in choices {
                    self.text(c);
                }
                self.u8(u8::from(*open));
            }
            Object::Note { title, text } => {
                self.u8(NOTE);
                self.text(title);
                self.text(text);
            }
            Object::Paragraph { note, pos, text } => {
                self.u8(PARAGRAPH);
                self.0.extend_from_slice(note);
                self.u64(*pos);
                self.text(text);
            }
        }
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (h, r) = self.0.split_at_checked(n).ok_or(Error::Malformed)?;
        self.0 = r;
        Ok(h)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(u8::from_be_bytes(self.array()?))
    }
    fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    fn i32(&mut self) -> Result<i32, Error> {
        Ok(i32::from_be_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    /// A count of at most `max` items of at least `each` octets, which must fit what is left.
    fn count(&mut self, max: usize, each: usize) -> Result<usize, Error> {
        let n = usize::try_from(self.u32()?).map_err(|_| Error::Malformed)?;
        if n > max || n.saturating_mul(each) > self.0.len() {
            return Err(Error::Malformed);
        }
        Ok(n)
    }
    fn text(&mut self, max: usize) -> Result<String, Error> {
        let n = self.count(max, 1)?;
        let b = self.take(n)?;
        String::from_utf8(b.to_vec()).map_err(|_| Error::Malformed)
    }
    fn id(&mut self) -> Result<ObjectId, Error> {
        self.array()
    }
    fn flag(&mut self) -> Result<bool, Error> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::Malformed),
        }
    }
    fn object(&mut self) -> Result<Object, Error> {
        Ok(match self.u8()? {
            WHITEBOARD => Object::Whiteboard {
                title: self.text(MAX_LABEL)?,
                cleared: self.u64()?,
            },
            PRESENTED => Object::Presented {
                content: self.id()?,
            },
            STROKE => {
                let board = self.id()?;
                let tool = match self.u8()? {
                    1 => Tool::Pen,
                    2 => Tool::Highlighter,
                    3 => Tool::Line,
                    _ => return Err(Error::Malformed),
                };
                let colour = self.u32()?;
                let width = self.u16()?;
                let n = self.count(MAX_POINTS, 8)?;
                let mut points = Vec::with_capacity(n);
                for _ in 0..n {
                    points.push((self.i32()?, self.i32()?));
                }
                Object::Stroke {
                    board,
                    tool,
                    colour,
                    width,
                    points,
                }
            }
            TEXT => Object::Text {
                board: self.id()?,
                at: (self.i32()?, self.i32()?),
                colour: self.u32()?,
                size: self.u16()?,
                text: self.text(MAX_TEXT)?,
            },
            POLL => {
                let question = self.text(MAX_LABEL)?;
                let n = self.count(MAX_CHOICES, 4)?;
                let mut choices = Vec::with_capacity(n);
                for _ in 0..n {
                    choices.push(self.text(MAX_LABEL)?);
                }
                Object::Poll {
                    question,
                    choices,
                    open: self.flag()?,
                }
            }
            NOTE => Object::Note {
                title: self.text(MAX_LABEL)?,
                text: self.text(MAX_TEXT)?,
            },
            PARAGRAPH => Object::Paragraph {
                note: self.id()?,
                pos: self.u64()?,
                text: self.text(MAX_TEXT)?,
            },
            _ => return Err(Error::Malformed),
        })
    }
}

/// An object's encoded octets.
pub(crate) fn object_len(o: &Object) -> usize {
    let mut w = Writer(Vec::new());
    w.object(o);
    w.0.len()
}

impl Op {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer(Vec::new());
        match self {
            Op::Set { id, time, object } => {
                w.u8(SET);
                w.0.extend_from_slice(id);
                w.u64(*time);
                w.object(object);
            }
            Op::Delete { id, time } => {
                w.u8(DELETE);
                w.0.extend_from_slice(id);
                w.u64(*time);
            }
            Op::Vote { poll, time, choice } => {
                w.u8(VOTE);
                w.0.extend_from_slice(poll);
                w.u64(*time);
                w.u8(*choice);
            }
            Op::Snapshot(s) => {
                w.u8(SNAPSHOT);
                w.u64(s.horizon);
                w.count(s.objects.len());
                for e in &s.objects {
                    w.0.extend_from_slice(&e.id);
                    w.text(&e.creator);
                    w.u64(e.time);
                    w.text(&e.writer);
                    match &e.object {
                        Some(o) => {
                            w.u8(1);
                            w.object(o);
                        }
                        None => w.u8(0),
                    }
                }
                w.count(s.votes.len());
                for (poll, voter, time, choice) in &s.votes {
                    w.0.extend_from_slice(poll);
                    w.text(voter);
                    w.u64(*time);
                    w.u8(*choice);
                }
            }
        }
        w.0
    }

    /// Decodes one operation; anything beyond the bounds, or left over, is refused.
    pub fn decode(data: &[u8]) -> Result<Self, Error> {
        if data.len() > MAX_MESSAGE {
            return Err(Error::Malformed);
        }
        let mut r = Reader(data);
        let op = match r.u8()? {
            SET => Op::Set {
                id: r.id()?,
                time: r.u64()?,
                object: r.object()?,
            },
            DELETE => Op::Delete {
                id: r.id()?,
                time: r.u64()?,
            },
            VOTE => Op::Vote {
                poll: r.id()?,
                time: r.u64()?,
                choice: r.u8()?,
            },
            SNAPSHOT => {
                let horizon = r.u64()?;
                // An entry takes at least 16 + 4 + 8 + 4 + 1 octets, a vote 16 + 4 + 8 + 1.
                let n = r.count(MAX_OBJECTS, 33)?;
                let mut objects = Vec::with_capacity(n);
                for _ in 0..n {
                    let id = r.id()?;
                    let creator = r.text(MAX_URI)?;
                    let time = r.u64()?;
                    let writer = r.text(MAX_URI)?;
                    let object = if r.flag()? { Some(r.object()?) } else { None };
                    objects.push(Entry {
                        id,
                        creator,
                        time,
                        writer,
                        object,
                    });
                }
                let n = r.count(MAX_VOTES, 29)?;
                let mut votes = Vec::with_capacity(n);
                for _ in 0..n {
                    votes.push((r.id()?, r.text(MAX_URI)?, r.u64()?, r.u8()?));
                }
                Op::Snapshot(Box::new(Snapshot {
                    horizon,
                    objects,
                    votes,
                }))
            }
            _ => return Err(Error::Malformed),
        };
        if !r.0.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(op)
    }
}
