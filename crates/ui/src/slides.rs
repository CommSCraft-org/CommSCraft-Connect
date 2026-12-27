//! Slides of a presentation in an end-to-end meeting as the view draws them: shapes, text
//! boxes and pictures, lengths in 1/100 mm on the slide. Pictures stay encoded (PNG or JPEG)
//! until shown: the application gives the decoder ([`crate::app::CommsUi::picture_decoder`]),
//! and only the textures of slides shown are kept.

use std::sync::Arc;

/// Slides one presentation shows.
pub const MAX_SLIDES: usize = 256;
/// Lines of the presenter's notes per slide.
pub const MAX_NOTE_LINES: usize = 256;

/// A box on the slide (1/100 mm).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Area {
    /// Left (1/100 mm).
    pub x: i32,
    /// Top (1/100 mm).
    pub y: i32,
    /// Width (1/100 mm).
    pub w: u32,
    /// Height (1/100 mm).
    pub h: u32,
}

/// Horizontal alignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Align {
    /// Left.
    Start,
    /// Centred.
    Centre,
    /// Right.
    End,
    /// Justified.
    Justify,
}

/// Vertical alignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VAlign {
    /// Top.
    Top,
    /// Middle.
    Middle,
    /// Bottom.
    Bottom,
}

/// A run of text in one format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextRun {
    /// The text.
    pub text: String,
    /// 1/10 pt.
    pub size: u16,
    /// RGB.
    pub colour: [u8; 3],
    /// Bold.
    pub bold: bool,
    /// Italic.
    pub italic: bool,
    /// Underlined.
    pub underline: bool,
}

/// A line (paragraph) of a text box.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextLine {
    /// The alignment.
    pub align: Align,
    /// 0: no list; from 1 a list item at that level.
    pub level: u8,
    /// Its runs.
    pub runs: Vec<TextRun>,
}

/// A decoded picture: RGBA, row by row.
#[derive(Debug, PartialEq, Eq)]
pub struct Rgba {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// RGBA, row by row.
    pub pixels: Vec<u8>,
}

/// A picture as it came: PNG or JPEG.
#[derive(Debug, PartialEq, Eq)]
pub struct Encoded {
    /// PNG (`true`) or JPEG.
    pub png: bool,
    /// The bytes.
    pub data: Vec<u8>,
}

/// Decodes a picture within the application's bounds.
pub type Decoder = fn(&Encoded) -> Option<Rgba>;

/// An item of a slide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlideItem {
    /// A shape.
    Shape {
        /// Its outline.
        points: Vec<(i32, i32)>,
        /// A closed outline.
        closed: bool,
        /// The fill's triangles ([`triangulate`]); empty: drawn without its fill.
        triangles: Vec<u32>,
        /// The fill colour, if any.
        fill: Option<[u8; 3]>,
        /// Colour and width (0: the thinnest).
        line: Option<([u8; 3], u32)>,
    },
    /// A text box.
    Text {
        /// Where it is.
        area: Area,
        /// Vertical alignment.
        valign: VAlign,
        /// Its lines.
        lines: Vec<TextLine>,
    },
    /// `None`: a picture that could not be shown.
    Picture {
        /// Where it is.
        area: Area,
        /// The picture (`None`: could not be shown).
        picture: Option<Arc<Encoded>>,
    },
}

/// A slide as the view draws it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlideView {
    /// Width (1/100 mm).
    pub width: u32,
    /// Height (1/100 mm).
    pub height: u32,
    /// The background colour, if any.
    pub background: Option<[u8; 3]>,
    /// Its items, back to front.
    pub items: Vec<SlideItem>,
}

/// A presentation: its slides as they came (`None` until one does), the slide shown to
/// everybody, and – only at the presenter's own client – the notes per slide.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeckView {
    /// The slide shown to everybody.
    pub at: usize,
    /// The slides (`None` until one came).
    pub slides: Vec<Option<Arc<SlideView>>>,
    /// The presenter's notes per slide (empty elsewhere).
    pub notes: Vec<Vec<String>>,
}

/// Work (point tests) for the fills of one slide's shapes: beyond it a shape is drawn
/// without its fill, so no slide can stall the view.
pub const MAX_FILL_WORK: u64 = 1 << 24;

/// A closed shape's fill as triangles (indices into `points`), by ear clipping, so concave
/// shapes fill right; empty for fewer than three points, one that does not come apart
/// (self-intersecting) or once `work` is used up. Made once when the slide comes, not when it
/// is drawn.
pub fn triangulate(points: &[(i32, i32)], work: &mut u64) -> Vec<u32> {
    ear_clip(points, work).unwrap_or_default()
}

fn ear_clip(points: &[(i32, i32)], work: &mut u64) -> Option<Vec<u32>> {
    let n = points.len();
    if n < 3 || u32::try_from(n).is_err() {
        return None;
    }
    let p = |i: usize| points.get(i).map(|(x, y)| (i64::from(*x), i64::from(*y)));
    let mut twice_area = 0i64;
    for i in 0..n {
        let (a, b) = (p(i)?, p((i + 1) % n)?);
        twice_area = twice_area.saturating_add(a.0 * b.1 - b.0 * a.1);
    }
    let ccw = twice_area > 0;
    let cross = |a: (i64, i64), b: (i64, i64), c: (i64, i64)| {
        (b.0 - a.0) * (c.1 - a.1) - (b.1 - a.1) * (c.0 - a.0)
    };
    let inside = |q: (i64, i64), a, b, c| {
        let (d1, d2, d3) = (cross(a, b, q), cross(b, c, q), cross(c, a, q));
        !((d1 < 0 || d2 < 0 || d3 < 0) && (d1 > 0 || d2 > 0 || d3 > 0))
    };
    let mut idx: Vec<usize> = (0..n).collect();
    let mut out = Vec::with_capacity(3 * (n - 2));
    let index = |i: usize| u32::try_from(i).ok();
    while idx.len() > 3 {
        let m = idx.len();
        let mut cut = None;
        for i in 0..m {
            let (ia, ib, ic) = (
                *idx.get((i + m - 1) % m)?,
                *idx.get(i)?,
                *idx.get((i + 1) % m)?,
            );
            let (a, b, c) = (p(ia)?, p(ib)?, p(ic)?);
            let turn = cross(a, b, c);
            if turn == 0 || (turn > 0) != ccw {
                continue;
            }
            *work = work.checked_sub(u64::try_from(m).ok()?)?;
            let ear = idx.iter().all(|&j| {
                j == ia || j == ib || j == ic || p(j).is_none_or(|q| !inside(q, a, b, c))
            });
            if ear {
                cut = Some((i, ia, ib, ic));
                break;
            }
        }
        let (i, ia, ib, ic) = cut?;
        out.extend([index(ia)?, index(ib)?, index(ic)?]);
        idx.remove(i);
    }
    if let [a, b, c] = idx.as_slice() {
        out.extend([index(*a)?, index(*b)?, index(*c)?]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concave_polygons_come_apart_into_triangles() {
        // An L: six corners, four triangles, its notch left empty.
        let l = [(0, 0), (20, 0), (20, 10), (10, 10), (10, 20), (0, 20)];
        let mut work = MAX_FILL_WORK;
        assert_eq!(triangulate(&l, &mut work).len(), 12);
        assert!(triangulate(&l[..2], &mut work).is_empty());
        // Clockwise works too.
        let mut r = l;
        r.reverse();
        assert_eq!(triangulate(&r, &mut work).len(), 12);
        // Without work left, no fill.
        let mut none = 0;
        assert!(triangulate(&l, &mut none).is_empty());
    }
}
