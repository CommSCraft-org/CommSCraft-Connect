//! A presentation's slides as members see them (our own model, **inference**): what the
//! presenter's client made of an OpenDocument presentation, so members never read the file
//! itself – only shapes as polygons, text boxes of paragraphs and pictures in PNG or JPEG.
//!
//! Lengths are in 1/100 mm, as a slide's own coordinates (0, 0 its top left corner); font sizes
//! in 1/10 pt; colours 0xRRGGBB. Every count and length is bounded ([`MAX_ITEMS`] …), checked
//! on decoding (see [`crate::wire`]) and by [`Slide::check`].

/// Slides of one presentation.
pub const MAX_SLIDES: u16 = 256;
/// Pictures one presentation shares between its slides ([`Source::Shared`]). With the
/// slides, a presentation is at most 322 messages: within what a CommSCraft Core lets a
/// member send at once (400).
pub const MAX_PICTURES: u16 = 64;
/// Items (shapes, text boxes, pictures) of one slide.
pub const MAX_ITEMS: usize = 512;
/// Points of one shape.
pub const MAX_SHAPE_POINTS: usize = 1024;
/// Paragraphs of one text box.
pub const MAX_PARAGRAPHS: usize = 512;
/// Runs of one paragraph.
pub const MAX_RUNS: usize = 256;
/// Octets of a run's text.
pub const MAX_RUN: usize = 4096;
/// The largest coordinate or extent (10 m): far beyond any page.
pub const MAX_LENGTH: i32 = 1_000_000;
/// The largest font size (1/10 pt): 400 pt.
pub const MAX_FONT: u16 = 4000;
/// The deepest list level.
pub const MAX_LEVEL: u8 = 10;
/// Encoded octets of one slide object: one operation, its framing and a snapshot entry's
/// names included, stays within [`crate::MAX_MESSAGE`].
pub const MAX_SLIDE: usize = crate::MAX_MESSAGE - 1024;

/// One slide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slide {
    /// Width (1/100 mm).
    pub width: u32,
    /// Height (1/100 mm).
    pub height: u32,
    /// The page's fill.
    pub background: Option<u32>,
    /// From the back to the front.
    pub items: Vec<Item>,
}

/// A rectangle (1/100 mm).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rect {
    /// Left.
    pub x: i32,
    /// Top.
    pub y: i32,
    /// Width.
    pub w: u32,
    /// Height.
    pub h: u32,
}

/// A shape's outline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Line {
    /// 0xRRGGBB.
    pub colour: u32,
    /// 0: the thinnest line shown.
    pub width: u32,
}

/// One item of a slide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    /// A polygon (closed) or a polyline; a closed one may be filled.
    Shape {
        /// The corners.
        points: Vec<(i32, i32)>,
        /// Closed (a polygon) or open.
        closed: bool,
        /// The fill (0xRRGGBB), if any.
        fill: Option<u32>,
        /// The outline, if any.
        line: Option<Line>,
    },
    /// Text laid out by the viewer within `rect`.
    Text {
        /// Where the text goes.
        rect: Rect,
        /// Its vertical alignment.
        valign: VAlign,
        /// The paragraphs.
        paragraphs: Vec<Paragraph>,
    },
    /// A picture stretched to `rect`.
    Picture {
        /// See above.
        rect: Rect,
        /// Where the picture is.
        source: Source,
    },
}

/// Where a picture is: in the slide, or shared by the presentation's slides (a master's
/// background, a logo) as [`crate::Object::Picture`] of that place, sent once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// In the slide.
    Inline(Picture),
    /// Shared, at this place.
    Shared(u16),
}

/// Vertical alignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VAlign {
    /// At the top.
    Top,
    /// In the middle.
    Middle,
    /// At the bottom.
    Bottom,
}

/// Horizontal alignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Align {
    /// At the start of the line.
    Start,
    /// Centred.
    Centre,
    /// At the end of the line.
    End,
    /// Justified.
    Justify,
}

/// A paragraph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paragraph {
    /// Its alignment.
    pub align: Align,
    /// 0: no list; 1 … [`MAX_LEVEL`]: a list item at that level, with a bullet.
    pub level: u8,
    /// Its runs.
    pub runs: Vec<Run>,
}

/// A run of text in one format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// One line: no CR or LF.
    pub text: String,
    /// 1/10 pt.
    pub size: u16,
    /// 0xRRGGBB.
    pub colour: u32,
    /// Bold.
    pub bold: bool,
    /// Italic.
    pub italic: bool,
    /// Underlined.
    pub underline: bool,
}

/// A picture's format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// PNG.
    Png,
    /// JPEG.
    Jpeg,
}

/// A picture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picture {
    /// Its format.
    pub format: Format,
    /// The encoded picture; only its signature is checked here, the viewer decodes it within
    /// its own bounds.
    pub data: Vec<u8>,
}

impl Picture {
    /// Whether the data starts as its format does (PNG: ISO/IEC 15948 §5.2; JPEG: SOI,
    /// ITU-T T.81 B.2.1).
    pub fn plausible(&self) -> bool {
        match self.format {
            Format::Png => self.data.starts_with(b"\x89PNG\r\n\x1a\n"),
            Format::Jpeg => self.data.starts_with(&[0xFF, 0xD8, 0xFF]),
        }
    }
}

fn length(v: i32) -> bool {
    (-MAX_LENGTH..=MAX_LENGTH).contains(&v)
}

fn extent(v: u32) -> bool {
    i32::try_from(v).is_ok_and(|v| v <= MAX_LENGTH)
}

fn rect(r: &Rect) -> bool {
    length(r.x) && length(r.y) && extent(r.w) && extent(r.h)
}

impl Run {
    fn check(&self) -> bool {
        self.text.len() <= MAX_RUN
            && !self.text.contains(['\n', '\r'])
            && (1..=MAX_FONT).contains(&self.size)
            && self.colour <= 0xFF_FFFF
    }
}

impl Item {
    fn check(&self) -> bool {
        match self {
            Item::Shape {
                points, fill, line, ..
            } => {
                (2..=MAX_SHAPE_POINTS).contains(&points.len())
                    && points.iter().all(|(x, y)| length(*x) && length(*y))
                    && fill.is_none_or(|c| c <= 0xFF_FFFF)
                    && line.is_none_or(|l| l.colour <= 0xFF_FFFF && extent(l.width))
            }
            Item::Text {
                rect: r,
                paragraphs,
                ..
            } => {
                rect(r)
                    && paragraphs.len() <= MAX_PARAGRAPHS
                    && paragraphs.iter().all(|p| {
                        p.level <= MAX_LEVEL
                            && p.runs.len() <= MAX_RUNS
                            && p.runs.iter().all(Run::check)
                    })
            }
            Item::Picture { rect: r, source } => {
                rect(r)
                    && match source {
                        Source::Inline(p) => p.plausible(),
                        Source::Shared(i) => *i < MAX_PICTURES,
                    }
            }
        }
    }
}

impl Slide {
    /// Within the bounds: a page of some size, at most [`MAX_ITEMS`] items, each within its
    /// own bounds.
    pub fn check(&self) -> bool {
        (1..=MAX_LENGTH).contains(&i32::try_from(self.width).unwrap_or(0))
            && (1..=MAX_LENGTH).contains(&i32::try_from(self.height).unwrap_or(0))
            && self.background.is_none_or(|c| c <= 0xFF_FFFF)
            && self.items.len() <= MAX_ITEMS
            && self.items.iter().all(Item::check)
    }

    /// The slide's text, paragraph by paragraph (for a terminal, a screen reader).
    pub fn lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        for item in &self.items {
            if let Item::Text { paragraphs, .. } = item {
                for p in paragraphs {
                    let text: String = p.runs.iter().map(|r| r.text.as_str()).collect();
                    let text = text.trim();
                    if !text.is_empty() {
                        let indent = "  ".repeat(usize::from(p.level.saturating_sub(1)));
                        let bullet = if p.level > 0 { "• " } else { "" };
                        out.push(format!("{indent}{bullet}{text}"));
                    }
                }
            }
        }
        out
    }
}

/// Encoded octets a presentation takes at most: the board's bound less room for the rest
/// (the operations' framing, whiteboards, polls and notes beside it).
pub const MAX_DECK: usize = crate::MAX_BOARD - 512 * 1024;

/// The kind of part that is a slide ([`part_id`]).
pub const SLIDE: u8 = 1;
/// The kind of part that is a shared picture ([`part_id`]).
pub const PICTURE: u8 = 2;

/// The ID of a presentation's part ([`SLIDE`] or [`PICTURE`]) at `index`: the presentation's
/// own ID with its last three octets replaced, so the parts need no IDs of their own (and
/// every member finds a slide at the same place). A presentation's ID ends in 0
/// ([`deck_id`]), so no part has it.
pub const fn part_id(deck: &crate::ObjectId, kind: u8, index: u16) -> crate::ObjectId {
    let mut id = *deck;
    let [hi, lo] = index.to_be_bytes();
    id[13] = kind;
    id[14] = hi;
    id[15] = lo;
    id
}

/// A presentation's ID from a random one.
pub const fn deck_id(random: crate::ObjectId) -> crate::ObjectId {
    let mut id = random;
    id[13] = 0;
    id
}

/// The operations that present a presentation: the presentation at its first slide, its
/// shared pictures, its slides, then what is presented. Their times are given when each is
/// applied ([`crate::Board::local`]).
pub fn present(
    deck: crate::ObjectId,
    title: &str,
    slides: Vec<Slide>,
    pictures: Vec<Picture>,
) -> Vec<crate::Op> {
    use crate::{Object, Op};
    let n = u16::try_from(slides.len()).unwrap_or(u16::MAX);
    let mut ops = vec![Op::Set {
        id: deck,
        time: 0,
        object: Object::Deck {
            title: title.chars().take(crate::MAX_LABEL / 4).collect(),
            slides: n,
            at: 0,
            cleared: 0,
        },
    }];
    for (i, picture) in pictures.into_iter().enumerate() {
        let index = u16::try_from(i).unwrap_or(u16::MAX);
        ops.push(Op::Set {
            id: part_id(&deck, PICTURE, index),
            time: 0,
            object: Object::Picture {
                deck,
                index,
                picture,
            },
        });
    }
    for (i, slide) in slides.into_iter().enumerate() {
        let index = u16::try_from(i).unwrap_or(u16::MAX);
        ops.push(Op::Set {
            id: part_id(&deck, SLIDE, index),
            time: 0,
            object: Object::Slide {
                deck,
                index,
                slide: Box::new(slide),
            },
        });
    }
    ops.push(Op::Set {
        id: crate::PRESENTED,
        time: 0,
        object: Object::Presented { content: deck },
    });
    ops
}

/// The operations that present a presentation on `board` ([`present`]), after the
/// deletions of the presentations already there that it needs room from (the oldest first);
/// [`crate::Error::Full`] when it does not fit even without them, before anything is applied.
pub fn present_on(
    board: &crate::Board,
    deck: crate::ObjectId,
    title: &str,
    slides: Vec<Slide>,
    pictures: Vec<Picture>,
) -> Result<Vec<crate::Op>, crate::Error> {
    use crate::Op;
    let ops = present(deck, title, slides, pictures);
    let octets = ops
        .iter()
        .map(|op| match op {
            Op::Set { object, .. } => crate::wire::object_len(object),
            _ => 0,
        })
        .sum();
    let gone = board
        .room_for(ops.len(), octets)
        .ok_or(crate::Error::Full)?;
    Ok(gone
        .into_iter()
        .map(|id| Op::Delete { id, time: 0 })
        .chain(ops)
        .collect())
}

/// The operation that shows slide `at` (from 0) of the presentation `deck` to everybody;
/// `None` when it is no presentation or has no such slide.
pub fn show(board: &crate::Board, deck: &crate::ObjectId, at: usize) -> Option<crate::Op> {
    let Some(crate::Object::Deck {
        title,
        slides,
        cleared,
        ..
    }) = board.get(deck)
    else {
        return None;
    };
    let at = u16::try_from(at).ok().filter(|a| a < slides)?;
    Some(crate::Op::Set {
        id: *deck,
        time: 0,
        object: crate::Object::Deck {
            title: title.clone(),
            slides: *slides,
            at,
            cleared: *cleared,
        },
    })
}
