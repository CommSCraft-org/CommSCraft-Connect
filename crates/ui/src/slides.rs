//! Slides of a presentation in an end-to-end meeting as the view draws them: shapes, text
//! boxes and pictures, lengths in 1/100 mm on the slide. Pictures stay encoded (PNG or JPEG)
//! until shown: the application gives the decoder ([`crate::app::CommsUi::picture_decoder`]),
//! and only the textures of slides shown are kept.

use std::sync::Arc;

/// Slides one presentation shows.
pub const MAX_SLIDES: usize = 256;
/// Lines of the presenter's notes per slide.
pub const MAX_NOTE_LINES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Area {
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Align {
    Start,
    Centre,
    End,
    Justify,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VAlign {
    Top,
    Middle,
    Bottom,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextRun {
    pub text: String,
    /// 1/10 pt.
    pub size: u16,
    pub colour: [u8; 3],
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextLine {
    pub align: Align,
    /// 0: no list; from 1 a list item at that level.
    pub level: u8,
    pub runs: Vec<TextRun>,
}

/// A decoded picture: RGBA, row by row.
#[derive(Debug, PartialEq, Eq)]
pub struct Rgba {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
}

/// A picture as it came: PNG or JPEG.
#[derive(Debug, PartialEq, Eq)]
pub struct Encoded {
    pub png: bool,
    pub data: Vec<u8>,
}

/// Decodes a picture within the application's bounds.
pub type Decoder = fn(&Encoded) -> Option<Rgba>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlideItem {
    Shape {
        points: Vec<(i32, i32)>,
        closed: bool,
        fill: Option<[u8; 3]>,
        /// Colour and width (0: the thinnest).
        line: Option<([u8; 3], u32)>,
    },
    Text {
        area: Area,
        valign: VAlign,
        lines: Vec<TextLine>,
    },
    /// `None`: a picture that could not be shown.
    Picture {
        area: Area,
        picture: Option<Arc<Encoded>>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlideView {
    pub width: u32,
    pub height: u32,
    pub background: Option<[u8; 3]>,
    pub items: Vec<SlideItem>,
}

/// A presentation: its slides as they came (`None` until one does), the slide shown to
/// everybody, and – only at the presenter's own client – the notes per slide.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeckView {
    pub at: usize,
    pub slides: Vec<Option<Arc<SlideView>>>,
    pub notes: Vec<Vec<String>>,
}

impl SlideView {
    /// The slide's text, paragraph by paragraph.
    pub fn lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        for item in &self.items {
            if let SlideItem::Text { lines, .. } = item {
                for l in lines {
                    let t: String = l.runs.iter().map(|r| r.text.as_str()).collect();
                    let t = t.trim();
                    if !t.is_empty() {
                        out.push(t.to_string());
                    }
                }
            }
        }
        out
    }
}
