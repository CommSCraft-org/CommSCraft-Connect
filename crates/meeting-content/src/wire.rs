//! The operations on the wire (our own format, **inference**): one kind octet, then the fields
//! in order; integers big-endian, texts as a u32 length and UTF-8, lists as a u32 count. Every
//! length and count is checked against the bounds and the octets left before anything is
//! allocated; a message must be read whole, with nothing left over.

use crate::slides::{
    Align, Format, Item, Line, Paragraph, Picture, Rect, Run, Slide, Source, VAlign, MAX_ITEMS,
    MAX_PARAGRAPHS, MAX_RUN, MAX_RUNS, MAX_SHAPE_POINTS,
};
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
const DECK: u8 = 8;
const SLIDE: u8 = 9;
const SHARED_PICTURE: u8 = 10;

const SHAPE: u8 = 1;
const TEXT_BOX: u8 = 2;
const PICTURE: u8 = 3;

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
    fn colour(&mut self, c: Option<u32>) {
        match c {
            Some(c) => {
                self.u8(1);
                self.u32(c);
            }
            None => self.u8(0),
        }
    }
    fn rect(&mut self, r: &Rect) {
        self.i32(r.x);
        self.i32(r.y);
        self.u32(r.w);
        self.u32(r.h);
    }
    /// A picture: its format (1 PNG, 2 JPEG; 0 is a shared one's place) and data.
    fn picture(&mut self, p: &Picture) {
        self.u8(match p.format {
            Format::Png => 1,
            Format::Jpeg => 2,
        });
        self.count(p.data.len());
        self.0.extend_from_slice(&p.data);
    }
    fn slide(&mut self, s: &Slide) {
        self.u32(s.width);
        self.u32(s.height);
        self.colour(s.background);
        self.count(s.items.len());
        for item in &s.items {
            match item {
                Item::Shape {
                    points,
                    closed,
                    fill,
                    line,
                } => {
                    self.u8(SHAPE);
                    self.u8(u8::from(*closed));
                    self.colour(*fill);
                    match line {
                        Some(l) => {
                            self.u8(1);
                            self.u32(l.colour);
                            self.u32(l.width);
                        }
                        None => self.u8(0),
                    }
                    self.count(points.len());
                    for (x, y) in points {
                        self.i32(*x);
                        self.i32(*y);
                    }
                }
                Item::Text {
                    rect,
                    valign,
                    paragraphs,
                } => {
                    self.u8(TEXT_BOX);
                    self.rect(rect);
                    self.u8(match valign {
                        VAlign::Top => 0,
                        VAlign::Middle => 1,
                        VAlign::Bottom => 2,
                    });
                    self.count(paragraphs.len());
                    for p in paragraphs {
                        self.u8(match p.align {
                            Align::Start => 0,
                            Align::Centre => 1,
                            Align::End => 2,
                            Align::Justify => 3,
                        });
                        self.u8(p.level);
                        self.count(p.runs.len());
                        for r in &p.runs {
                            self.text(&r.text);
                            self.u16(r.size);
                            self.u32(r.colour);
                            self.u8(u8::from(r.bold)
                                | u8::from(r.italic) << 1
                                | u8::from(r.underline) << 2);
                        }
                    }
                }
                Item::Picture { rect, source } => {
                    self.u8(PICTURE);
                    self.rect(rect);
                    match source {
                        Source::Inline(p) => self.picture(p),
                        Source::Shared(i) => {
                            self.u8(0);
                            self.u16(*i);
                        }
                    }
                }
            }
        }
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
            Object::Note { title, cleared } => {
                self.u8(NOTE);
                self.text(title);
                self.u64(*cleared);
            }
            Object::Paragraph { note, pos, text } => {
                self.u8(PARAGRAPH);
                self.0.extend_from_slice(note);
                self.u64(*pos);
                self.text(text);
            }
            Object::Deck {
                title,
                slides,
                at,
                cleared,
            } => {
                self.u8(DECK);
                self.text(title);
                self.u16(*slides);
                self.u16(*at);
                self.u64(*cleared);
            }
            Object::Slide { deck, index, slide } => {
                self.u8(SLIDE);
                self.0.extend_from_slice(deck);
                self.u16(*index);
                self.slide(slide);
            }
            Object::Picture {
                deck,
                index,
                picture,
            } => {
                self.u8(SHARED_PICTURE);
                self.0.extend_from_slice(deck);
                self.u16(*index);
                self.picture(picture);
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
    fn colour(&mut self) -> Result<Option<u32>, Error> {
        Ok(if self.flag()? {
            Some(self.u32()?)
        } else {
            None
        })
    }
    fn rect(&mut self) -> Result<Rect, Error> {
        Ok(Rect {
            x: self.i32()?,
            y: self.i32()?,
            w: self.u32()?,
            h: self.u32()?,
        })
    }
    fn picture_of(&mut self, format: u8) -> Result<Picture, Error> {
        let format = match format {
            1 => Format::Png,
            2 => Format::Jpeg,
            _ => return Err(Error::Malformed),
        };
        let n = self.count(MAX_MESSAGE, 1)?;
        let data = self.take(n)?.to_vec();
        Ok(Picture { format, data })
    }
    fn slide(&mut self) -> Result<Slide, Error> {
        let width = self.u32()?;
        let height = self.u32()?;
        let background = self.colour()?;
        // An item takes at least 1 + 1 + 1 + 1 + 4 octets (a shape without points).
        let n = self.count(MAX_ITEMS, 8)?;
        let mut items = Vec::with_capacity(n);
        for _ in 0..n {
            items.push(match self.u8()? {
                SHAPE => {
                    let closed = self.flag()?;
                    let fill = self.colour()?;
                    let line = if self.flag()? {
                        Some(Line {
                            colour: self.u32()?,
                            width: self.u32()?,
                        })
                    } else {
                        None
                    };
                    let n = self.count(MAX_SHAPE_POINTS, 8)?;
                    let mut points = Vec::with_capacity(n);
                    for _ in 0..n {
                        points.push((self.i32()?, self.i32()?));
                    }
                    Item::Shape {
                        points,
                        closed,
                        fill,
                        line,
                    }
                }
                TEXT_BOX => {
                    let rect = self.rect()?;
                    let valign = match self.u8()? {
                        0 => VAlign::Top,
                        1 => VAlign::Middle,
                        2 => VAlign::Bottom,
                        _ => return Err(Error::Malformed),
                    };
                    // A paragraph takes at least 1 + 1 + 4 octets, a run 4 + 2 + 4 + 1.
                    let n = self.count(MAX_PARAGRAPHS, 6)?;
                    let mut paragraphs = Vec::with_capacity(n);
                    for _ in 0..n {
                        let align = match self.u8()? {
                            0 => Align::Start,
                            1 => Align::Centre,
                            2 => Align::End,
                            3 => Align::Justify,
                            _ => return Err(Error::Malformed),
                        };
                        let level = self.u8()?;
                        let n = self.count(MAX_RUNS, 11)?;
                        let mut runs = Vec::with_capacity(n);
                        for _ in 0..n {
                            let text = self.text(MAX_RUN)?;
                            let size = self.u16()?;
                            let colour = self.u32()?;
                            let style = self.u8()?;
                            if style > 7 {
                                return Err(Error::Malformed);
                            }
                            runs.push(Run {
                                text,
                                size,
                                colour,
                                bold: style & 1 != 0,
                                italic: style & 2 != 0,
                                underline: style & 4 != 0,
                            });
                        }
                        paragraphs.push(Paragraph { align, level, runs });
                    }
                    Item::Text {
                        rect,
                        valign,
                        paragraphs,
                    }
                }
                PICTURE => {
                    let rect = self.rect()?;
                    let source = match self.u8()? {
                        0 => Source::Shared(self.u16()?),
                        f => Source::Inline(self.picture_of(f)?),
                    };
                    Item::Picture { rect, source }
                }
                _ => return Err(Error::Malformed),
            });
        }
        Ok(Slide {
            width,
            height,
            background,
            items,
        })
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
                cleared: self.u64()?,
            },
            PARAGRAPH => Object::Paragraph {
                note: self.id()?,
                pos: self.u64()?,
                text: self.text(MAX_TEXT)?,
            },
            DECK => Object::Deck {
                title: self.text(MAX_LABEL)?,
                slides: self.u16()?,
                at: self.u16()?,
                cleared: self.u64()?,
            },
            SLIDE => Object::Slide {
                deck: self.id()?,
                index: self.u16()?,
                slide: Box::new(self.slide()?),
            },
            SHARED_PICTURE => {
                let deck = self.id()?;
                let index = self.u16()?;
                let f = self.u8()?;
                Object::Picture {
                    deck,
                    index,
                    picture: self.picture_of(f)?,
                }
            }
            _ => return Err(Error::Malformed),
        })
    }
}

/// An object's encoded octets.
pub fn object_len(o: &Object) -> usize {
    let mut w = Writer(Vec::new());
    w.object(o);
    w.0.len()
}

/// The encoded length of a presentation's slide as an object, without building the object.
pub fn slide_object_len(s: &Slide) -> usize {
    let mut w = Writer(Vec::new());
    w.slide(s);
    // Kind, presentation and place.
    w.0.len() + 1 + 16 + 2
}

/// The encoded length of a presentation's shared picture as an object, its data not copied.
pub fn picture_object_len(p: &Picture) -> usize {
    let mut w = Writer(Vec::new());
    w.u8(0);
    w.count(p.data.len());
    w.0.len() + p.data.len() + 1 + 16 + 2
}

impl Op {
    /// The operation's wire form.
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
