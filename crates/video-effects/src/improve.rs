//! Camera picture improvements on the device (MCE-05, beyond Windows parity): automatic framing
//! keeps the person in the middle of the picture and a little larger (a crop of the camera
//! picture, eased so it never jumps), and the light correction brightens a dark picture towards
//! a normal exposure. Both use the person segmentation the background effects already run; the
//! others receive an ordinary picture, nothing new goes over the network.
//!
//! Bounded by design: the crop zooms in at most [`MAX_ZOOM`] times, the light at most
//! [`MAX_GAIN`] times; both follow slowly ([`EASE`]) so a person moving or a lamp switched on
//! does not make the picture pump.

use std::sync::Mutex;

use crate::{MASK_H, MASK_W};

/// The most the framing zooms in (design: the camera's picture stays sharp enough).
const MAX_ZOOM: f32 = 1.6;
/// The most the light correction brightens.
const MAX_GAIN: f32 = 1.7;
/// How much of the way to the new crop or gain is taken per picture.
const EASE: f32 = 0.08;
/// The luma a person's face should have (BT.601 limited range, design).
const TARGET_LUMA: f32 = 118.0;
/// A mask value from which a point counts as the person.
const PERSON: f32 = 0.5;

/// Which improvements are on: (framing, light).
static SETTING: Mutex<(bool, bool)> = Mutex::new((false, false));
/// The improvements the preview shows while the options are open (`None`: the calls' ones).
static PREVIEW: Mutex<Option<(bool, bool)>> = Mutex::new(None);

/// Sets the improvements of calls: framing the person and correcting the light.
pub fn set_improvements(framing: bool, light: bool) {
    if let Ok(mut g) = SETTING.lock() {
        *g = (framing, light);
    }
}

/// Sets the improvements of the preview (`None`: the calls' ones).
pub fn set_preview_improvements(v: Option<(bool, bool)>) {
    if let Ok(mut g) = PREVIEW.lock() {
        *g = v;
    }
}

/// The improvements for calls, or for the preview.
pub fn improvements(preview: bool) -> (bool, bool) {
    let calls = SETTING.lock().map(|g| *g).unwrap_or((false, false));
    if preview {
        PREVIEW.lock().ok().and_then(|g| *g).unwrap_or(calls)
    } else {
        calls
    }
}

/// A crop of the picture in fractions of its width and height: left, top, right, bottom.
pub type Crop = [f32; 4];

/// The whole picture.
pub const FULL: Crop = [0.0, 0.0, 1.0, 1.0];

/// The crop that frames the person of a mask: the person's box widened, the head in the upper
/// part, the picture's aspect kept, zoomed in at most [`MAX_ZOOM`]; the whole picture when no
/// person is seen.
pub fn crop_for(mask: &[f32]) -> Crop {
    let (mut x0, mut y0, mut x1, mut y1) = (MASK_W, MASK_H, 0usize, 0usize);
    let mut count = 0usize;
    for (i, m) in mask.iter().enumerate() {
        if *m >= PERSON {
            let (x, y) = (i % MASK_W, i / MASK_W);
            x0 = x0.min(x);
            x1 = x1.max(x);
            y0 = y0.min(y);
            y1 = y1.max(y);
            count += 1;
        }
    }
    // Too little of a person to frame (or none): the whole picture.
    if count < MASK_W * MASK_H / 50 || x1 <= x0 || y1 <= y0 {
        return FULL;
    }
    let (bx0, bx1) = (x0 as f32 / MASK_W as f32, (x1 + 1) as f32 / MASK_W as f32);
    let (by0, by1) = (y0 as f32 / MASK_H as f32, (y1 + 1) as f32 / MASK_H as f32);
    // The crop's size: the person's width with room on both sides, or the head and shoulders'
    // height, whichever needs more; never smaller than 1/MAX_ZOOM of the picture.
    let size = ((bx1 - bx0) * 1.6)
        .max((by1 - by0).min(0.7) * 1.3)
        .clamp(1.0 / MAX_ZOOM, 1.0);
    let cx = (bx0 + bx1) / 2.0;
    let left = (cx - size / 2.0).clamp(0.0, 1.0 - size);
    // The top of the head a little below the crop's top edge.
    let top = (by0 - 0.1 * size).clamp(0.0, 1.0 - size);
    [left, top, left + size, top + size]
}

/// One step of the way from `from` to `to`.
pub fn ease(from: Crop, to: Crop) -> Crop {
    let mut out = from;
    for (o, t) in out.iter_mut().zip(to) {
        *o += (t - *o) * EASE;
    }
    out
}

/// Scales the crop of an I420 picture up to the whole picture, in place (bilinear).
pub fn apply_crop(width: u32, height: u32, data: &mut [u8], crop: Crop) {
    if crop == FULL {
        return;
    }
    let (w, h) = (width as usize, height as usize);
    let src = data.to_vec();
    let planes = [
        (0usize, w, h),
        (w * h, w / 2, h / 2),
        (w * h + (w / 2) * (h / 2), w / 2, h / 2),
    ];
    for (offset, pw, ph) in planes {
        let at = |x: usize, y: usize| -> f32 {
            src.get(offset + y.min(ph.saturating_sub(1)) * pw + x.min(pw.saturating_sub(1)))
                .copied()
                .map_or(0.0, f32::from)
        };
        let (sx0, sy0) = (crop[0] * pw as f32, crop[1] * ph as f32);
        let (sw, sh) = (
            (crop[2] - crop[0]) * pw as f32,
            (crop[3] - crop[1]) * ph as f32,
        );
        for y in 0..ph {
            let fy = (sy0 + (y as f32 + 0.5) * sh / ph as f32 - 0.5).max(0.0);
            let (iy, ty) = (fy as usize, fy.fract());
            for x in 0..pw {
                let fx = (sx0 + (x as f32 + 0.5) * sw / pw as f32 - 0.5).max(0.0);
                let (ix, tx) = (fx as usize, fx.fract());
                let top = at(ix, iy) * (1.0 - tx) + at(ix + 1, iy) * tx;
                let bottom = at(ix, iy + 1) * (1.0 - tx) + at(ix + 1, iy + 1) * tx;
                if let Some(o) = data.get_mut(offset + y * pw + x) {
                    *o = (top * (1.0 - ty) + bottom * ty).round().clamp(0.0, 255.0) as u8;
                }
            }
        }
    }
}

/// The gain that brings the person's (or, without a mask, the whole picture's) mean luma to a
/// normal exposure: 1 for a picture bright enough, at most [`MAX_GAIN`].
pub fn gain_for(width: u32, height: u32, data: &[u8], mask: Option<&[f32]>) -> f32 {
    let (w, h) = (width as usize, height as usize);
    let (mut sum, mut n) = (0f64, 0u64);
    // Every fourth point in both directions is plenty for a mean.
    for y in (0..h).step_by(4) {
        for x in (0..w).step_by(4) {
            let person = mask.is_none_or(|m| {
                let (mx, my) = (x * MASK_W / w.max(1), y * MASK_H / h.max(1));
                m.get(my * MASK_W + mx).is_some_and(|v| *v >= PERSON)
            });
            if person {
                if let Some(v) = data.get(y * w + x) {
                    sum += f64::from(*v);
                    n += 1;
                }
            }
        }
    }
    if n == 0 {
        return 1.0;
    }
    let mean = (sum / n as f64) as f32;
    ((TARGET_LUMA - 16.0) / (mean - 16.0).max(1.0)).clamp(1.0, MAX_GAIN)
}

/// One step of the gain's way.
pub fn ease_gain(from: f32, to: f32) -> f32 {
    from + (to - from) * EASE
}

/// Brightens the luma of an I420 picture by `gain`, in place (colour stays).
pub fn brighten(width: u32, height: u32, data: &mut [u8], gain: f32) {
    if gain <= 1.001 {
        return;
    }
    let n = (width as usize) * (height as usize);
    let table: Vec<u8> = (0..=255u16)
        .map(|y| {
            let v = 16.0 + (f32::from(y) - 16.0).max(0.0) * gain;
            v.round().clamp(16.0, 235.0) as u8
        })
        .collect();
    for y in data.iter_mut().take(n) {
        if let Some(v) = table.get(usize::from(*y)) {
            *y = *v;
        }
    }
}
