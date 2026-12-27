//! Whiteboard annotations: their property values read and written.
//!
//! [MS-PSOM] 20250520 §3.1.4.1.12 (pp. 45–46) names the properties (ANCHOR, EXTENT, DRAWINGTYPE,
//! STROKE, STROKETHICKNESS, FILL, DATA, TEXT, FONTFACE, FONTSIZE, FONTCOLOR, …) but not their value
//! formats. The formats below were observed in the lab (observed in the lab, a Windows client drawing
//! on a whiteboard): **observed**, not documented.
//! - ANCHOR: `<AnnotationLocation xmlns="http://schemas.microsoft.com/2008/08/annotation-location">
//!   <Type>Whiteboard</Type><WhiteboardAnnotationLocation X=".." Y=".." Page="0"/>
//!   </AnnotationLocation>` – the top left corner.
//! - DATA: points `x,y x,y …` relative to the anchor; EXTENT `w,h`.
//! - DRAWINGTYPE: 1 pen, 2 highlighter, 3 straight line.
//! - STROKE, FILL, FONTCOLOR: a colour as a decimal `0x00BBGGRR` value (yellow came as 65535).
//! - STROKETHICKNESS, FONTSIZE: decimal numbers.

use crate::client::Annotation;

/// Most points taken from one DATA value (design).
pub const MAX_POINTS: usize = 4096;
/// Coordinates we accept (design: far beyond any whiteboard).
pub const MAX_COORD: i32 = 100_000;

const ANCHOR_NS: &str = "http://schemas.microsoft.com/2008/08/annotation-location";

/// The kind of an annotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShapeKind {
    /// Pen ink.
    Pen,
    /// Highlighter ink.
    Highlighter,
    /// A straight line.
    Line,
    /// A drawing type we have not seen; drawn through its points.
    OtherDrawing(i64),
    /// A text.
    Text,
    /// A picture.
    Image,
}

/// An annotation ready to draw: the anchor, the absolute points, colours as RGB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shape {
    /// The annotation's ID.
    pub id: i64,
    /// Its stacking order.
    pub z: i64,
    /// Its kind.
    pub kind: ShapeKind,
    /// The anchor's column.
    pub x: i32,
    /// The anchor's row.
    pub y: i32,
    /// The anchor's page.
    pub page: i32,
    /// Absolute points (anchor plus DATA).
    pub points: Vec<(i32, i32)>,
    /// RGB.
    pub color: [u8; 3],
    /// Line thickness.
    pub thickness: i32,
    /// The text of a text annotation.
    pub text: String,
    /// Its font size.
    pub font_size: i32,
}

/// `0x00BBGGRR` as text into RGB; anything else black.
pub fn color_of(v: &str) -> [u8; 3] {
    let n = v.trim().parse::<u32>().unwrap_or(0);
    let [r, g, b, _] = n.to_le_bytes();
    [r, g, b]
}

/// RGB as the decimal `0x00BBGGRR` value.
pub fn color_value(rgb: [u8; 3]) -> String {
    u32::from_le_bytes([rgb[0], rgb[1], rgb[2], 0]).to_string()
}

fn coord(v: &str) -> Option<i32> {
    v.trim()
        .parse::<i32>()
        .ok()
        .filter(|n| n.abs() <= MAX_COORD)
}

/// The value of attribute `name` in a short XML text (no entities needed: numbers only).
fn attr<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let key = format!(" {name}=\"");
    let at = xml.find(&key)?.checked_add(key.len())?;
    let rest = xml.get(at..)?;
    rest.get(..rest.find('"')?)
}

/// X, Y and the page of a whiteboard anchor.
pub fn parse_anchor(xml: &str) -> Option<(i32, i32, i32)> {
    let at = xml.find("<WhiteboardAnnotationLocation")?;
    let loc = xml.get(at..)?;
    let loc = loc.get(..loc.find('>')?)?;
    Some((
        coord(attr(loc, "X")?)?,
        coord(attr(loc, "Y")?)?,
        attr(loc, "Page").and_then(coord).unwrap_or(0),
    ))
}

/// A whiteboard anchor as the Windows client writes it.
pub fn anchor_xml(x: i32, y: i32) -> String {
    format!(
        "<AnnotationLocation xmlns=\"{ANCHOR_NS}\"><Type>Whiteboard</Type>\
         <WhiteboardAnnotationLocation X=\"{x}\" Y=\"{y}\" Page=\"0\"/></AnnotationLocation>"
    )
}

/// `x,y x,y …` into points (bounded; bad pairs are skipped).
pub fn parse_points(data: &str) -> Vec<(i32, i32)> {
    data.split_whitespace()
        .filter_map(|p| {
            let (x, y) = p.split_once(',')?;
            Some((coord(x)?, coord(y)?))
        })
        .take(MAX_POINTS)
        .collect()
}

impl Shape {
    /// The shape of a whiteboard annotation; `None` for a telepointer, an anchor that is not on
    /// a whiteboard, or a broken one.
    pub fn of(a: &Annotation) -> Option<Self> {
        let (x, y, page) = parse_anchor(a.get("ANCHOR")?)?;
        let num = |k: &str| a.get(k).and_then(coord).unwrap_or(0);
        let kind = match a.kind {
            0 => match num("DRAWINGTYPE") {
                1 => ShapeKind::Pen,
                2 => ShapeKind::Highlighter,
                3 => ShapeKind::Line,
                n => ShapeKind::OtherDrawing(i64::from(n)),
            },
            1 => ShapeKind::Text,
            2 => ShapeKind::Image,
            _ => return None,
        };
        let points = parse_points(a.get("DATA").unwrap_or(""))
            .into_iter()
            .map(|(px, py)| (x.saturating_add(px), y.saturating_add(py)))
            .collect();
        let color = if kind == ShapeKind::Text {
            color_of(a.get("FONTCOLOR").unwrap_or("0"))
        } else {
            color_of(a.get("STROKE").unwrap_or("0"))
        };
        Some(Self {
            id: a.id,
            z: a.get("ZORDER").and_then(coord).map_or(a.id, i64::from),
            kind,
            x,
            y,
            page,
            points,
            color,
            thickness: num("STROKETHICKNESS").clamp(0, 100),
            text: a.get("TEXT").unwrap_or("").to_string(),
            font_size: num("FONTSIZE").clamp(0, 200),
        })
    }
}

/// The properties of a new drawing from absolute points (pen, highlighter or line), as the
/// Windows client sends them: the anchor 2 units above and left of the points, DATA relative to
/// it, EXTENT 14 units beyond the last point (all observed).
pub fn drawing_properties(
    kind: ShapeKind,
    points: &[(i32, i32)],
    rgb: [u8; 3],
    thickness: i32,
    local_id: &str,
) -> Option<Vec<(String, String)>> {
    let drawing = match kind {
        ShapeKind::Pen => 1,
        ShapeKind::Highlighter => 2,
        ShapeKind::Line => 3,
        _ => return None,
    };
    if points.is_empty() || points.len() > MAX_POINTS {
        return None;
    }
    let min_x = points.iter().map(|p| p.0).min()?;
    let min_y = points.iter().map(|p| p.1).min()?;
    let (ax, ay) = (min_x.saturating_sub(2), min_y.saturating_sub(2));
    let rel: Vec<(i32, i32)> = points
        .iter()
        .map(|(x, y)| (x.saturating_sub(ax), y.saturating_sub(ay)))
        .collect();
    let w = rel.iter().map(|p| p.0).max()?.saturating_add(14);
    let h = rel.iter().map(|p| p.1).max()?.saturating_add(14);
    let data: Vec<String> = rel.iter().map(|(x, y)| format!("{x},{y}")).collect();
    Some(vec![
        ("ANCHOR".into(), anchor_xml(ax, ay)),
        ("DATA".into(), data.join(" ")),
        ("DRAWINGTYPE".into(), drawing.to_string()),
        ("EXTENT".into(), format!("{w},{h}")),
        ("FILL".into(), "0".into()),
        ("LOCALID".into(), local_id.into()),
        ("STROKE".into(), color_value(rgb)),
        (
            "STROKETHICKNESS".into(),
            thickness.clamp(1, 100).to_string(),
        ),
    ])
}

/// The properties of a new text annotation (observed: Verdana 12, text direction 1, width 0).
pub fn text_properties(
    x: i32,
    y: i32,
    text: &str,
    rgb: [u8; 3],
    local_id: &str,
) -> Vec<(String, String)> {
    vec![
        ("ANCHOR".into(), anchor_xml(x, y)),
        ("FONTCOLOR".into(), color_value(rgb)),
        ("FONTFACE".into(), "Verdana".into()),
        ("FONTSIZE".into(), "12".into()),
        ("LOCALID".into(), local_id.into()),
        ("TEXT".into(), text.into()),
        ("TEXTDIRECTION".into(), "1".into()),
        ("WIDTH".into(), "0".into()),
    ]
}
