//! A camera-free avatar (#249, second phase): a drawn head and shoulders in the colours and hair
//! the user chose, sent as ordinary video instead of the camera picture. The mouth opens with the
//! loudness of the own microphone (never while muted), the eyes blink now and then and the head
//! sways a little, so the others see that someone is there and talking. Original drawing of
//! CommSCraft (simple shapes), no third-party assets.
//!
//! Privacy by design: no camera is needed or opened for it; only the microphone's loudness (one
//! number) reaches the drawing. Inputs are bounded: the look's indices are taken modulo their
//! palettes, the picture size is checked by the caller.

use std::sync::atomic::{AtomicU32, Ordering};

use crate::Background;

/// Skin tones (RGB), from light to dark.
pub const SKIN: [u32; 6] = [0xF6D7C3, 0xEAC09F, 0xD19F7A, 0xA9744F, 0x7C4F31, 0x4E3121];
/// Hair colours.
pub const HAIR: [u32; 6] = [0x2B2420, 0x5A3A22, 0x9A6332, 0xD8B26A, 0xB24A2A, 0x9EA0A3];
/// Shirt colours.
pub const SHIRT: [u32; 6] = [0x2456B6, 0x2E7D5B, 0x8E3B7A, 0x3C3F44, 0xC0632B, 0xE7E2D9];
/// Background colours (a soft gradient towards white).
pub const BACKDROP: [u32; 5] = [0xDCE7F7, 0xE4F1E8, 0xF4E6EF, 0xE9E6DF, 0x3A4252];
/// Hair styles: short, long, bun, none.
pub const STYLES: usize = 4;

/// How the avatar looks: indices into the palettes above.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Look {
    /// Index into [`SKIN`].
    pub skin: u8,
    /// Index into [`HAIR`].
    pub hair: u8,
    /// The hair style, below [`STYLES`].
    pub style: u8,
    /// Index into [`SHIRT`].
    pub shirt: u8,
    /// Index into [`BACKDROP`].
    pub backdrop: u8,
}

impl Look {
    /// The look as kept in the settings: five numbers separated by commas.
    pub fn to_text(self) -> String {
        format!(
            "{},{},{},{},{}",
            self.skin, self.hair, self.style, self.shirt, self.backdrop
        )
    }

    /// The look from the settings; unknown or missing numbers keep the default.
    pub fn from_text(text: &str) -> Look {
        let mut n = text.split(',').map(|s| s.trim().parse::<u8>().unwrap_or(0));
        let mut next = || n.next().unwrap_or(0);
        Look {
            skin: next() % SKIN.len() as u8,
            hair: next() % HAIR.len() as u8,
            style: next() % STYLES as u8,
            shirt: next() % SHIRT.len() as u8,
            backdrop: next() % BACKDROP.len() as u8,
        }
    }
}

/// The own microphone's loudness for the mouth (0 … 1000), set by the call's audio thread.
static VOICE: AtomicU32 = AtomicU32::new(0);

/// The loudness of one microphone frame (16-bit samples); 0 while muted.
pub fn set_voice_level(samples: &[i16], muted: bool) {
    if muted || samples.is_empty() {
        VOICE.store(0, Ordering::Relaxed);
        return;
    }
    let sum: f64 = samples.iter().map(|s| f64::from(*s).powi(2)).sum();
    let rms = (sum / samples.len() as f64).sqrt();
    // About -50 dBFS is silence, -20 dBFS and louder fully open (design).
    let db = 20.0 * (rms.max(1.0) / 32768.0).log10();
    let open = ((db + 50.0) / 30.0).clamp(0.0, 1.0);
    VOICE.store((open * 1000.0) as u32, Ordering::Relaxed);
}

/// The mouth's opening now (0 … 1).
pub fn voice_level() -> f32 {
    VOICE.load(Ordering::Relaxed).min(1000) as f32 / 1000.0
}

fn rgb(c: u32) -> [f32; 3] {
    [
        ((c >> 16) & 0xFF) as f32,
        ((c >> 8) & 0xFF) as f32,
        (c & 0xFF) as f32,
    ]
}

fn pick(palette: &[u32], i: u8) -> [f32; 3] {
    rgb(palette.get(usize::from(i)).copied().unwrap_or(0x808080))
}

/// A canvas of RGB floats with anti-aliased ellipses and rounded rectangles.
struct Canvas {
    w: usize,
    h: usize,
    px: Vec<[f32; 3]>,
}

impl Canvas {
    fn blend(&mut self, x: usize, y: usize, c: [f32; 3], a: f32) {
        if let Some(p) = self.px.get_mut(y * self.w + x) {
            for (v, t) in p.iter_mut().zip(c) {
                *v += (t - *v) * a;
            }
        }
    }

    /// Fills the shape whose signed distance (pixels, negative inside) `d` gives, within a box.
    fn fill(&mut self, bx: [f32; 4], c: [f32; 3], d: impl Fn(f32, f32) -> f32) {
        let x0 = bx[0].max(0.0) as usize;
        let y0 = bx[1].max(0.0) as usize;
        let x1 = (bx[2].max(0.0) as usize + 1).min(self.w);
        let y1 = (bx[3].max(0.0) as usize + 1).min(self.h);
        for y in y0..y1 {
            for x in x0..x1 {
                let a = (0.5 - d(x as f32 + 0.5, y as f32 + 0.5)).clamp(0.0, 1.0);
                if a > 0.0 {
                    self.blend(x, y, c, a);
                }
            }
        }
    }

    fn ellipse(&mut self, cx: f32, cy: f32, rx: f32, ry: f32, c: [f32; 3]) {
        let (rx, ry) = (rx.max(0.5), ry.max(0.5));
        self.fill(
            [cx - rx - 1.0, cy - ry - 1.0, cx + rx + 1.0, cy + ry + 1.0],
            c,
            |x, y| {
                let (dx, dy) = ((x - cx) / rx, (y - cy) / ry);
                ((dx * dx + dy * dy).sqrt() - 1.0) * rx.min(ry)
            },
        );
    }

    fn rounded(&mut self, b: [f32; 4], r: f32, c: [f32; 3]) {
        let (cx, cy) = ((b[0] + b[2]) / 2.0, (b[1] + b[3]) / 2.0);
        let (hx, hy) = ((b[2] - b[0]) / 2.0 - r, (b[3] - b[1]) / 2.0 - r);
        self.fill(
            [b[0] - 1.0, b[1] - 1.0, b[2] + 1.0, b[3] + 1.0],
            c,
            |x, y| {
                let qx = ((x - cx).abs() - hx).max(0.0);
                let qy = ((y - cy).abs() - hy).max(0.0);
                (qx * qx + qy * qy).sqrt() - r
            },
        );
    }
}

/// The avatar as RGB at `width` × `height`, `t_ms` milliseconds into the call, with the mouth
/// open by `voice` (0 … 1).
pub fn render_rgb(look: Look, width: u32, height: u32, voice: f32, t_ms: u64) -> Background {
    let (w, h) = (width as usize, height as usize);
    let top = pick(&BACKDROP, look.backdrop);
    let mut cv = Canvas {
        w,
        h,
        px: Vec::with_capacity(w * h),
    };
    for y in 0..h {
        let f = y as f32 / h.max(1) as f32;
        let row = top.map(|v| v + (v * 0.82 - v) * f);
        cv.px.extend(std::iter::repeat_n(row, w));
    }
    let s = h as f32 / 480.0;
    let t = t_ms as f32 / 1000.0;
    // A slow sway, a little more while talking.
    let sway = (t * 0.9).sin() * 6.0 * s + (t * 7.0).sin() * 2.0 * s * voice;
    let cx = w as f32 / 2.0 + sway;
    let head_y = h as f32 * 0.42 + (t * 1.3).sin() * 2.0 * s;
    let (skin, hair, shirt) = (
        pick(&SKIN, look.skin),
        pick(&HAIR, look.hair),
        pick(&SHIRT, look.shirt),
    );
    let shade = |c: [f32; 3], f: f32| c.map(|v| v * f);
    // Long hair falls behind the shoulders.
    if look.style == 1 {
        cv.rounded(
            [
                cx - 118.0 * s,
                head_y - 60.0 * s,
                cx + 118.0 * s,
                head_y + 150.0 * s,
            ],
            70.0 * s,
            hair,
        );
    }
    // Shoulders and neck.
    cv.ellipse(
        w as f32 / 2.0 + sway * 0.4,
        h as f32 * 1.02,
        210.0 * s,
        150.0 * s,
        shirt,
    );
    cv.rounded(
        [
            cx - 34.0 * s,
            head_y + 60.0 * s,
            cx + 34.0 * s,
            head_y + 130.0 * s,
        ],
        16.0 * s,
        shade(skin, 0.9),
    );
    cv.ellipse(
        cx,
        head_y + 128.0 * s,
        46.0 * s,
        16.0 * s,
        shade(shirt, 0.8),
    );
    // The bun sits on top of the head.
    if look.style == 2 {
        cv.ellipse(cx, head_y - 112.0 * s, 38.0 * s, 32.0 * s, hair);
    }
    // Ears and head.
    cv.ellipse(
        cx - 86.0 * s,
        head_y + 6.0 * s,
        16.0 * s,
        24.0 * s,
        shade(skin, 0.93),
    );
    cv.ellipse(
        cx + 86.0 * s,
        head_y + 6.0 * s,
        16.0 * s,
        24.0 * s,
        shade(skin, 0.93),
    );
    cv.ellipse(cx, head_y, 88.0 * s, 104.0 * s, skin);
    // Hair over the forehead.
    if look.style != 3 {
        let hair_box = [
            cx - 92.0 * s,
            head_y - 110.0 * s,
            cx + 92.0 * s,
            head_y - 30.0 * s,
        ];
        let (hx, hy, rx, ry) = (cx, head_y - 52.0 * s, 92.0 * s, 62.0 * s);
        cv.fill(hair_box, hair, |x, y| {
            let (dx, dy) = ((x - hx) / rx, (y - hy) / ry);
            let outside = ((dx * dx + dy * dy).sqrt() - 1.0) * rx.min(ry);
            // Cut by a gentle curve over the forehead.
            let fringe = y - (head_y - 44.0 * s + ((x - hx) / rx).powi(2) * 30.0 * s);
            outside.max(fringe)
        });
    }
    // Eyes (closed for 150 ms every 4.2 s), brows.
    let blink = (t_ms % 4200) < 150;
    let eye = rgb(0x2A2A33);
    for side in [-1.0f32, 1.0] {
        let ex = cx + side * 32.0 * s;
        let ey = head_y - 4.0 * s;
        if blink {
            cv.rounded(
                [ex - 11.0 * s, ey - 1.5 * s, ex + 11.0 * s, ey + 1.5 * s],
                1.5 * s,
                eye,
            );
        } else {
            cv.ellipse(ex, ey, 8.5 * s, 10.0 * s, eye);
            cv.ellipse(ex + 2.5 * s, ey - 3.0 * s, 2.5 * s, 2.5 * s, [255.0; 3]);
        }
        cv.rounded(
            [ex - 15.0 * s, ey - 26.0 * s, ex + 15.0 * s, ey - 21.0 * s],
            2.5 * s,
            shade(hair, 0.85),
        );
    }
    // Cheeks, nose, mouth.
    // Soft cheeks: a third of the way from the skin to rose.
    let rose = rgb(0xE88F8A);
    let blush = [0, 1, 2].map(|k| {
        let (a, b) = (
            skin.get(k).copied().unwrap_or(0.0),
            rose.get(k).copied().unwrap_or(0.0),
        );
        a + (b - a) * 0.35
    });
    for side in [-1.0f32, 1.0] {
        cv.fill(
            [
                cx + side * 52.0 * s - 18.0 * s,
                head_y + 18.0 * s,
                cx + side * 52.0 * s + 18.0 * s,
                head_y + 42.0 * s,
            ],
            blush,
            |x, y| {
                let (dx, dy) = (
                    (x - (cx + side * 52.0 * s)) / (16.0 * s),
                    (y - (head_y + 30.0 * s)) / (10.0 * s),
                );
                // Soft: a third of the colour at most.
                ((dx * dx + dy * dy).sqrt() - 1.0) * 10.0 * s + 0.5 - 0.33
            },
        );
    }
    cv.ellipse(cx, head_y + 22.0 * s, 7.0 * s, 5.0 * s, shade(skin, 0.86));
    let mouth_y = head_y + 52.0 * s;
    let open = voice.clamp(0.0, 1.0);
    if open > 0.05 {
        cv.ellipse(
            cx,
            mouth_y,
            (20.0 + 6.0 * open) * s,
            (3.0 + 17.0 * open) * s,
            rgb(0x7A2E34),
        );
        cv.ellipse(
            cx,
            mouth_y + (2.0 + 9.0 * open) * s,
            11.0 * s,
            (2.0 + 5.0 * open) * s,
            rgb(0xD96A6E),
        );
    } else {
        // A closed smile: a thin arc.
        let (mx, rx, ry) = (cx, 22.0 * s, 10.0 * s);
        cv.fill(
            [
                mx - rx - 2.0,
                mouth_y - 4.0 * s,
                mx + rx + 2.0,
                mouth_y + ry + 4.0,
            ],
            rgb(0x8A3A3E),
            |x, y| {
                let (dx, dy) = ((x - mx) / rx, (y - (mouth_y - 2.0 * s)) / ry);
                let ring = ((dx * dx + dy * dy).sqrt() - 1.0).abs() * rx.min(ry) - 1.6 * s;
                ring.max(mouth_y + 1.0 * s - y)
            },
        );
    }
    let mut out = Vec::with_capacity(w * h * 3);
    for p in &cv.px {
        out.extend(p.map(|v| v.round().clamp(0.0, 255.0) as u8));
    }
    Background {
        width,
        height,
        rgb: out,
    }
}

/// The avatar as I420 (BT.601 limited range) at `width` × `height`.
pub fn render(look: Look, width: u32, height: u32, voice: f32, t_ms: u64) -> Vec<u8> {
    let bg = render_rgb(look, width, height, voice, t_ms);
    crate::i420_cover(&bg, width, height)
}
