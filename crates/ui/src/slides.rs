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
        /// The fill's triangles ([`triangulate`]); empty: drawn without its fill.
        triangles: Vec<u32>,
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
