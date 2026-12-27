//! Lengths, colours, transformations and outlines of drawing shapes.
//!
//! **Documented:** lengths are a number and a unit as in XSL §5.9.13 (ODF 1.4 Part 3
//! §18.3.19), colours `#rrggbb` (§18.3.9); `draw:transform` is a list of `matrix`, `rotate`
//! (radians), `scale`, `skewX`, `skewY` and `translate`, applied in the order listed
//! (§19.228); `draw:points` are pairs in the `svg:viewBox` of the shape (§19.208, §19.565).
//! **Inference:** a pixel is 1/96 in (CSS); everything is kept in 1/100 mm.

use commscraft_meeting_content::slides::{Rect, MAX_LENGTH};

/// 1/100 mm per unit.
fn unit(u: &str) -> Option<f64> {
    Some(match u {
        "mm" => 100.0,
        "cm" => 1000.0,
        "in" | "inch" => 2540.0,
        "pt" => 2540.0 / 72.0,
        "pc" => 2540.0 / 6.0,
        "px" => 2540.0 / 96.0,
        _ => return None,
    })
}

/// A number at the start of `s` and what follows it.
fn number(s: &str) -> Option<(f64, &str)> {
    let s = s.trim_start();
    let end = s
        .char_indices()
        .find(|&(i, c)| {
            !(c.is_ascii_digit()
                || c == '.'
                || ((c == '-' || c == '+')
                    && (i == 0 || s.get(..i).is_some_and(|h| h.ends_with(['e', 'E']))))
                || ((c == 'e' || c == 'E') && i > 0))
        })
        .map_or(s.len(), |(i, _)| i);
    let v: f64 = s.get(..end)?.parse().ok()?;
    v.is_finite().then_some((v, s.get(end..)?))
}

/// A length in 1/100 mm, within the model's bounds.
pub fn length(s: &str) -> Option<i32> {
    let (v, rest) = number(s)?;
    let v = v * unit(rest.trim())?;
    clamp(v)
}

/// Rounds a length to whole units, bounded to ±`MAX_LENGTH`; `None` if not finite.
pub fn clamp(v: f64) -> Option<i32> {
    let max = f64::from(MAX_LENGTH);
    v.is_finite().then(|| v.clamp(-max, max).round() as i32)
}

/// A font size in 1/10 pt from a length (in pt or another unit).
pub fn font_size(s: &str) -> Option<f64> {
    let (v, rest) = number(s)?;
    let v = v * unit(rest.trim())? * 72.0 / 2540.0 * 10.0;
    (v.is_finite() && v > 0.0).then_some(v)
}

/// A percentage (`45%`) as a factor.
pub fn percent(s: &str) -> Option<f64> {
    let (v, rest) = number(s)?;
    (rest.trim() == "%" && v.is_finite()).then_some(v / 100.0)
}

/// A colour `#rrggbb` as `0xRRGGBB`.
pub fn colour(s: &str) -> Option<u32> {
    let h = s.trim().strip_prefix('#')?;
    if h.len() != 6 {
        return None;
    }
    u32::from_str_radix(h, 16).ok()
}

/// An affine transformation: x' = a x + c y + e, y' = b x + d y + f.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Affine {
    /// See the formula above.
    pub a: f64,
    /// See the formula above.
    pub b: f64,
    /// See the formula above.
    pub c: f64,
    /// See the formula above.
    pub d: f64,
    /// See the formula above.
    pub e: f64,
    /// See the formula above.
    pub f: f64,
}

impl Affine {
    /// The identity.
    pub const ID: Self = Self {
        a: 1.0,
        b: 0.0,
        c: 0.0,
        d: 1.0,
        e: 0.0,
        f: 0.0,
    };

    /// `self` after `first`.
    pub fn then(self, first: Self) -> Self {
        Self {
            a: self.a * first.a + self.c * first.b,
            b: self.b * first.a + self.d * first.b,
            c: self.a * first.c + self.c * first.d,
            d: self.b * first.c + self.d * first.d,
            e: self.a * first.e + self.c * first.f + self.e,
            f: self.b * first.e + self.d * first.f + self.f,
        }
    }

    /// A shift by `x`, `y`.
    pub fn translate(x: f64, y: f64) -> Self {
        Self {
            e: x,
            f: y,
            ..Self::ID
        }
    }

    /// The transformed point.
    pub fn apply(&self, (x, y): (f64, f64)) -> (f64, f64) {
        (
            self.a * x + self.c * y + self.e,
            self.b * x + self.d * y + self.f,
        )
    }

    /// The transformed point, rounded and bounded (see [`clamp`]).
    pub fn point(&self, p: (f64, f64)) -> Option<(i32, i32)> {
        let (x, y) = self.apply(p);
        Some((clamp(x)?, clamp(y)?))
    }

    /// The bounds of `r` transformed.
    pub fn bounds(&self, r: Rect) -> Option<Rect> {
        let (x, y) = (f64::from(r.x), f64::from(r.y));
        let (w, h) = (f64::from(r.w), f64::from(r.h));
        let corners = [(x, y), (x + w, y), (x + w, y + h), (x, y + h)].map(|p| self.apply(p));
        let min_x = corners.iter().map(|p| p.0).fold(f64::INFINITY, f64::min);
        let max_x = corners
            .iter()
            .map(|p| p.0)
            .fold(f64::NEG_INFINITY, f64::max);
        let min_y = corners.iter().map(|p| p.1).fold(f64::INFINITY, f64::min);
        let max_y = corners
            .iter()
            .map(|p| p.1)
            .fold(f64::NEG_INFINITY, f64::max);
        Some(Rect {
            x: clamp(min_x)?,
            y: clamp(min_y)?,
            w: u32::try_from(clamp(max_x - min_x)?).ok()?,
            h: u32::try_from(clamp(max_y - min_y)?).ok()?,
        })
    }

    /// A `draw:transform` value; `None` if any part of it is not understood.
    pub fn parse(s: &str) -> Option<Self> {
        let mut m = Self::ID;
        let mut rest = s.trim();
        let mut n = 0;
        while !rest.is_empty() {
            n += 1;
            if n > 16 {
                return None;
            }
            let open = rest.find('(')?;
            let close = rest.find(')')?;
            let name = rest.get(..open)?.trim().trim_start_matches(',').trim();
            let args: Vec<&str> = rest
                .get(open + 1..close)?
                .split([' ', ','])
                .filter(|a| !a.is_empty())
                .collect();
            rest = rest.get(close + 1..)?.trim_start_matches([' ', ',']);
            let num = |i: usize| args.get(i).and_then(|a| number(a)).map(|(v, _)| v);
            // translate's values are lengths (with a unit) in LibreOffice's files, or plain
            // numbers in 1/100 mm.
            let len = |i: usize| {
                args.get(i).and_then(|a| {
                    length(a)
                        .map(f64::from)
                        .or_else(|| number(a).filter(|(_, r)| r.is_empty()).map(|(v, _)| v))
                })
            };
            let t = match name {
                "rotate" => {
                    // ODF rotates the other way round than SVG: counter-clockwise on the page
                    // (inference from LibreOffice's files, which write rotate(-θ) for a
                    // clockwise turn).
                    let r = -num(0)?;
                    Self {
                        a: r.cos(),
                        b: r.sin(),
                        c: -r.sin(),
                        d: r.cos(),
                        e: 0.0,
                        f: 0.0,
                    }
                }
                "translate" => Self::translate(len(0)?, len(1).unwrap_or(0.0)),
                "scale" => {
                    let sx = num(0)?;
                    Self {
                        a: sx,
                        d: num(1).unwrap_or(sx),
                        ..Self::ID
                    }
                }
                "skewX" => Self {
                    c: num(0)?.tan(),
                    ..Self::ID
                },
                "skewY" => Self {
                    b: num(0)?.tan(),
                    ..Self::ID
                },
                "matrix" => Self {
                    a: num(0)?,
                    b: num(1)?,
                    c: num(2)?,
                    d: num(3)?,
                    e: len(4)?,
                    f: len(5)?,
                },
                _ => return None,
            };
            m = t.then(m);
        }
        Some(m)
    }
}

/// A view box `x y w h`.
pub fn view_box(s: &str) -> Option<(f64, f64, f64, f64)> {
    let v: Vec<f64> = s
        .split([' ', ','])
        .filter(|a| !a.is_empty())
        .map(|a| a.parse::<f64>().ok().filter(|v| v.is_finite()))
        .collect::<Option<_>>()?;
    match v.as_slice() {
        [x, y, w, h] if *w > 0.0 && *h > 0.0 => Some((*x, *y, *w, *h)),
        _ => None,
    }
}

/// Points `x,y x,y …` (at most `max`).
pub fn points(s: &str, max: usize) -> Option<Vec<(f64, f64)>> {
    let mut out = Vec::new();
    for pair in s.split_whitespace() {
        if out.len() >= max {
            return None;
        }
        let (x, y) = pair.split_once(',')?;
        let (x, y): (f64, f64) = (x.parse().ok()?, y.parse().ok()?);
        if !x.is_finite() || !y.is_finite() {
            return None;
        }
        out.push((x, y));
    }
    Some(out)
}

/// An ellipse within `(0, 0, w, h)` as a polygon.
pub fn ellipse(w: f64, h: f64) -> Vec<(f64, f64)> {
    const N: u32 = 64;
    (0..N)
        .map(|i| {
            let t = f64::from(i) * std::f64::consts::TAU / f64::from(N);
            (w / 2.0 * (1.0 + t.cos()), h / 2.0 * (1.0 + t.sin()))
        })
        .collect()
}

/// A path's outlines: each one's points and whether it is closed.
pub type Outline = (Vec<(f64, f64)>, bool);

/// An enhanced path (ODF 1.4 Part 3 §19.145) of numbers only – `M`, `L`, `Z`, `N`, `F`,
/// `S` – as closed or open polygons in its view box; `None` for formulas, modifiers,
/// curves or arcs, which are not drawn.
pub fn enhanced_path(s: &str, max: usize) -> Option<Vec<Outline>> {
    let mut out: Vec<Outline> = Vec::new();
    let mut cur: Vec<(f64, f64)> = Vec::new();
    let mut nums: Vec<f64> = Vec::new();
    let mut total = 0usize;
    let flush = |cur: &mut Vec<(f64, f64)>, out: &mut Vec<Outline>, closed| {
        if cur.len() >= 2 {
            out.push((std::mem::take(cur), closed));
        }
        cur.clear();
    };
    let take = |nums: &mut Vec<f64>, cur: &mut Vec<(f64, f64)>, total: &mut usize| -> Option<()> {
        if !nums.len().is_multiple_of(2) {
            return None;
        }
        for p in nums.chunks(2) {
            *total += 1;
            if *total > max {
                return None;
            }
            cur.push((*p.first()?, *p.get(1)?));
        }
        nums.clear();
        Some(())
    };
    for tok in s.split_whitespace() {
        match tok {
            "M" => {
                take(&mut nums, &mut cur, &mut total)?;
                flush(&mut cur, &mut out, false);
            }
            "L" => take(&mut nums, &mut cur, &mut total)?,
            "Z" => {
                take(&mut nums, &mut cur, &mut total)?;
                flush(&mut cur, &mut out, true);
            }
            "N" | "F" | "S" => {
                take(&mut nums, &mut cur, &mut total)?;
            }
            t => nums.push(t.parse::<f64>().ok().filter(|v| v.is_finite())?),
        }
    }
    take(&mut nums, &mut cur, &mut total)?;
    flush(&mut cur, &mut out, false);
    Some(out)
}

/// SVG path data (SVG 1.1 §8.3, ODF 1.4 Part 3 §18.3.23) as polygons in its own
/// coordinates: lines as they are, Bézier curves split into [`CURVE`] lines, an arc as the line
/// to its end (**inference**: an approximation). `None` if malformed or beyond `max` points.
pub fn svg_path(d: &str, max: usize) -> Option<Vec<Outline>> {
    const CURVE: u32 = 8;
    let mut toks = PathTokens {
        s: d.as_bytes(),
        at: 0,
    };
    let mut out: Vec<Outline> = Vec::new();
    let mut cur: Vec<(f64, f64)> = Vec::new();
    let (mut x, mut y) = (0.0f64, 0.0f64);
    let mut start = (0.0, 0.0);
    // The last control point, for S and T.
    let mut last_c: Option<(f64, f64)> = None;
    let mut last_q: Option<(f64, f64)> = None;
    let mut total = 0usize;
    let mut cmd = 0u8;
    let mut push = |cur: &mut Vec<(f64, f64)>, p: (f64, f64)| -> Option<()> {
        total += 1;
        (total <= max).then(|| cur.push(p))
    };
    let end = |cur: &mut Vec<(f64, f64)>, out: &mut Vec<Outline>, closed| {
        if cur.len() >= 2 {
            out.push((std::mem::take(cur), closed));
        }
        cur.clear();
    };
    loop {
        toks.space();
        let Some(c) = toks.peek() else { break };
        if c.is_ascii_alphabetic() {
            cmd = c;
            toks.at += 1;
            if matches!(cmd, b'Z' | b'z') {
                end(&mut cur, &mut out, true);
                (x, y) = start;
                continue;
            }
        } else if cmd == 0 {
            return None;
        }
        let rel = cmd.is_ascii_lowercase();
        let (ox, oy) = if rel { (x, y) } else { (0.0, 0.0) };
        match cmd.to_ascii_uppercase() {
            b'M' => {
                let (px, py) = (toks.num()? + ox, toks.num()? + oy);
                end(&mut cur, &mut out, false);
                (x, y) = (px, py);
                start = (x, y);
                push(&mut cur, (x, y))?;
                // Further pairs are lines.
                cmd = if rel { b'l' } else { b'L' };
                last_c = None;
                last_q = None;
            }
            b'L' => {
                (x, y) = (toks.num()? + ox, toks.num()? + oy);
                push(&mut cur, (x, y))?;
                last_c = None;
                last_q = None;
            }
            b'H' => {
                x = toks.num()? + ox;
                push(&mut cur, (x, y))?;
                last_c = None;
                last_q = None;
            }
            b'V' => {
                y = toks.num()? + oy;
                push(&mut cur, (x, y))?;
                last_c = None;
                last_q = None;
            }
            b'C' | b'S' => {
                let c1 = if cmd.eq_ignore_ascii_case(&b'C') {
                    (toks.num()? + ox, toks.num()? + oy)
                } else {
                    last_c.map_or((x, y), |(cx, cy)| (2.0 * x - cx, 2.0 * y - cy))
                };
                let c2 = (toks.num()? + ox, toks.num()? + oy);
                let p = (toks.num()? + ox, toks.num()? + oy);
                if cur.is_empty() {
                    push(&mut cur, (x, y))?;
                }
                for i in 1..=CURVE {
                    let t = f64::from(i) / f64::from(CURVE);
                    let u = 1.0 - t;
                    let bx = u * u * u * x
                        + 3.0 * u * u * t * c1.0
                        + 3.0 * u * t * t * c2.0
                        + t * t * t * p.0;
                    let by = u * u * u * y
                        + 3.0 * u * u * t * c1.1
                        + 3.0 * u * t * t * c2.1
                        + t * t * t * p.1;
                    push(&mut cur, (bx, by))?;
                }
                (x, y) = p;
                last_c = Some(c2);
                last_q = None;
            }
            b'Q' | b'T' => {
                let c = if cmd.eq_ignore_ascii_case(&b'Q') {
                    (toks.num()? + ox, toks.num()? + oy)
                } else {
                    last_q.map_or((x, y), |(cx, cy)| (2.0 * x - cx, 2.0 * y - cy))
                };
                let p = (toks.num()? + ox, toks.num()? + oy);
                if cur.is_empty() {
                    push(&mut cur, (x, y))?;
                }
                for i in 1..=CURVE {
                    let t = f64::from(i) / f64::from(CURVE);
                    let u = 1.0 - t;
                    let bx = u * u * x + 2.0 * u * t * c.0 + t * t * p.0;
                    let by = u * u * y + 2.0 * u * t * c.1 + t * t * p.1;
                    push(&mut cur, (bx, by))?;
                }
                (x, y) = p;
                last_q = Some(c);
                last_c = None;
            }
            b'A' => {
                // rx ry rotation large-arc sweep x y: drawn as the line to its end.
                for _ in 0..5 {
                    toks.num()?;
                }
                (x, y) = (toks.num()? + ox, toks.num()? + oy);
                push(&mut cur, (x, y))?;
                last_c = None;
                last_q = None;
            }
            _ => return None,
        }
    }
    end(&mut cur, &mut out, false);
    out.iter()
        .all(|(pts, _)| pts.iter().all(|(a, b)| a.is_finite() && b.is_finite()))
        .then_some(out)
}

struct PathTokens<'a> {
    s: &'a [u8],
    at: usize,
}

impl PathTokens<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.at).copied()
    }
    fn space(&mut self) {
        while self
            .peek()
            .is_some_and(|c| matches!(c, b' ' | b'\t' | b'\r' | b'\n' | b','))
        {
            self.at += 1;
        }
    }
    /// A number (an arc's flags may run together: "0 01 …" is read digit by digit there
    /// only by strict parsers; this reads them as numbers).
    fn num(&mut self) -> Option<f64> {
        self.space();
        let begin = self.at;
        let mut seen_dot = false;
        let mut seen_e = false;
        while let Some(c) = self.peek() {
            let ok = c.is_ascii_digit()
                || (c == b'.' && !seen_dot && !seen_e)
                || ((c == b'-' || c == b'+')
                    && (self.at == begin
                        || matches!(self.s.get(self.at.wrapping_sub(1)), Some(b'e' | b'E'))))
                || ((c == b'e' || c == b'E') && !seen_e && self.at > begin);
            if !ok {
                break;
            }
            seen_dot |= c == b'.';
            seen_e |= c == b'e' || c == b'E';
            self.at += 1;
        }
        let t = std::str::from_utf8(self.s.get(begin..self.at)?).ok()?;
        t.parse::<f64>().ok().filter(|v| v.is_finite())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn lengths_colours_and_transforms() {
        assert_eq!(length("2.5cm"), Some(2500));
        assert_eq!(length("1in"), Some(2540));
        assert_eq!(length("-72pt"), Some(-2540));
        assert_eq!(length("10"), None);
        assert_eq!(length("1e3mm"), Some(100_000));
        assert_eq!(length("1e99cm"), Some(MAX_LENGTH));
        assert_eq!(length("NaNcm"), None);
        assert_eq!(font_size("18pt").map(|v| v.round()), Some(180.0));
        assert_eq!(percent("45%"), Some(0.45));
        assert_eq!(colour("#1a2B3c"), Some(0x1a_2b3c));
        assert_eq!(colour("red"), None);
        let t = Affine::parse("rotate (0) translate(2cm 1cm)").unwrap();
        assert_eq!(t.point((0.0, 0.0)), Some((2000, 1000)));
        let r = Affine::parse("rotate(-1.5707963267949) translate(1cm 0cm)").unwrap();
        let p = r.point((100.0, 0.0)).unwrap();
        assert_eq!(p, (1000, 100));
        assert!(Affine::parse("frobnicate(1)").is_none());
        assert!(Affine::parse(&"scale(1) ".repeat(17)).is_none());
        assert_eq!(view_box("0 0 100 50"), Some((0.0, 0.0, 100.0, 50.0)));
        assert_eq!(view_box("0 0 0 50"), None);
        assert_eq!(points("0,0 10,5", 8).unwrap().len(), 2);
        assert!(points("0,0 10", 8).is_none());
        assert!(points(&"1,1 ".repeat(9), 8).is_none());
        let p = enhanced_path("M 0 0 L 21600 0 21600 21600 0 21600 Z N", 64).unwrap();
        assert_eq!(
            p,
            vec![(
                vec![
                    (0.0, 0.0),
                    (21600.0, 0.0),
                    (21600.0, 21600.0),
                    (0.0, 21600.0)
                ],
                true
            )]
        );
        assert!(enhanced_path("M ?f0 0 L 1 1", 64).is_none());
        assert!(enhanced_path("M 0 0 C 1 1 2 2 3 3", 64).is_none());
        let p = svg_path(
            "M10,10 h 80 v80 H10 z m 5 5 C 20 20 30 20 40 15 S 60 10 70 15",
            64,
        )
        .unwrap();
        assert_eq!(p.len(), 2);
        assert_eq!(
            p[0],
            (
                vec![(10.0, 10.0), (90.0, 10.0), (90.0, 90.0), (10.0, 90.0)],
                true
            )
        );
        assert!(!p[1].1 && p[1].0.len() == 17 && p[1].0[16] == (70.0, 15.0));
        assert!(svg_path("10 10", 64).is_none());
        assert!(svg_path("M 0 0 L 1", 64).is_none());
        assert!(svg_path(&"M 0 0 ".repeat(65), 64).is_none());
        assert_eq!(
            svg_path("M0 0 A 5 5 0 0 1 10 10", 8).unwrap()[0].0,
            vec![(0.0, 0.0), (10.0, 10.0)]
        );
    }
}
