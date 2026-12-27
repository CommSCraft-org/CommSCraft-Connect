//! Camera effects applied on the device before encoding (#249, beyond Windows parity): the
//! background blurred or replaced by a picture of the user's choice. The others receive an
//! ordinary H.264 stream; nothing new goes over the network.
//!
//! The person is told from the background by MediaPipe Selfie Segmentation, landscape model
//! (Google, Apache-2.0; ONNX conversion of onnx-community), run with tract (pure Rust). The
//! model sees the camera picture at 256 × 144 and returns, per point, how likely it belongs to
//! the person; the mask is smoothed over time and scaled up to the picture.
//!
//! Privacy by design: when an effect is on and the segmentation fails, the caller gets an error
//! and must not send the camera picture unchanged (`video_call` sends a neutral picture then).
//! Inputs are bounded: only I420 pictures of a sane size, background images up to 40 megapixels.

#![warn(missing_docs)]

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use tract_onnx::prelude::*;

pub mod avatar;
pub mod improve;

/// The model, bundled (462 338 bytes; `ATTRIBUTION.md`).
const MODEL: &[u8] = include_bytes!("../../../assets/models/selfie_segmentation_landscape.onnx");
/// The model's input size.
pub const MASK_W: usize = 256;
/// The model's input height.
pub const MASK_H: usize = 144;
/// The largest camera picture we process (design: up to 1920 × 1080).
const MAX_SIDE: u32 = 4096;
/// The largest background image we decode (pixels; design).
const MAX_BACKGROUND_PIXELS: u64 = 40_000_000;
/// How much of the previous mask stays (temporal smoothing against flicker; design).
const KEEP: f32 = 0.4;

/// What is done to the camera picture.
#[derive(Debug, Clone, Default, PartialEq)]
pub enum Effect {
    /// No effect.
    #[default]
    Off,
    /// The background blurred.
    Blur,
    /// The background replaced by this picture (I420 at the camera's size, scaled on first use).
    Replace(Arc<Background>),
    /// A drawn avatar instead of the camera picture (#249, second phase): no camera is used.
    Avatar(avatar::Look),
}

impl Effect {
    /// Whether an effect is chosen.
    pub fn is_on(&self) -> bool {
        !matches!(self, Effect::Off)
    }

    /// Whether the avatar replaces the camera.
    pub fn is_avatar(&self) -> bool {
        matches!(self, Effect::Avatar(_))
    }
}

/// A decoded background picture (RGB), scaled to the camera picture when used.
#[derive(Debug, PartialEq)]
pub struct Background {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// The pixels, three bytes each.
    pub rgb: Vec<u8>,
}

/// Why a picture could not be processed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Not an I420 picture of a sane size.
    Picture,
    /// The model could not be loaded or run.
    Model(String),
    /// The background image could not be read.
    Image(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Picture => write!(f, "unsupported picture"),
            Error::Model(e) => write!(f, "segmentation: {e}"),
            Error::Image(e) => write!(f, "background image: {e}"),
        }
    }
}

/// Reads a background image (PNG or JPEG) from a file the user chose.
pub fn load_background(path: &std::path::Path) -> Result<Background, Error> {
    let reader = image::ImageReader::open(path)
        .and_then(|r| r.with_guessed_format())
        .map_err(|e| Error::Image(e.to_string()))?;
    let (w, h) = reader
        .into_dimensions()
        .map_err(|e| Error::Image(e.to_string()))?;
    if w == 0 || h == 0 || u64::from(w) * u64::from(h) > MAX_BACKGROUND_PIXELS {
        return Err(Error::Image("too large".into()));
    }
    let img = image::ImageReader::open(path)
        .and_then(|r| r.with_guessed_format())
        .map_err(|e| Error::Image(e.to_string()))?
        .decode()
        .map_err(|e| Error::Image(e.to_string()))?
        .to_rgb8();
    Ok(Background {
        width: img.width(),
        height: img.height(),
        rgb: img.into_raw(),
    })
}

/// The effect for the calls of this process: the interfaces set it, every camera thread
/// follows it (also during a call).
static EFFECT: Mutex<Option<Effect>> = Mutex::new(None);
static GENERATION: AtomicU32 = AtomicU32::new(0);

/// Sets the effect of calls.
pub fn set_effect(e: Effect) {
    if let Ok(mut g) = EFFECT.lock() {
        *g = Some(e);
    }
    GENERATION.fetch_add(1, Ordering::Relaxed);
}

/// The effect of calls.
pub fn effect() -> Effect {
    EFFECT
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or_default()
}

/// The effect the camera preview shows while the options are open and not yet confirmed
/// (`None`: the preview shows the calls' effect). Calls never follow it (issue I-14).
static PREVIEW: Mutex<Option<Effect>> = Mutex::new(None);

/// Sets the effect of the preview (`None`: the calls' effect).
pub fn set_preview_effect(e: Option<Effect>) {
    if let Ok(mut g) = PREVIEW.lock() {
        *g = e;
    }
    GENERATION.fetch_add(1, Ordering::Relaxed);
}

/// The preview's effect: the one being chosen, else the calls' effect.
pub fn preview_effect() -> Effect {
    PREVIEW
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or_else(effect)
}

type Plan = Arc<TypedRunnableModel>;

/// The effects of one camera.
pub struct Effects {
    effect: Effect,
    generation: u32,
    follows: bool,
    /// Follows the preview's effect instead of the calls' one.
    preview: bool,
    plan: Option<Plan>,
    /// The smoothed mask (MASK_W × MASK_H, 0 background … 1 person).
    mask: Vec<f32>,
    /// The background scaled to the picture (I420), for `Replace`.
    scaled: Option<(u32, u32, Vec<u8>)>,
    /// When these effects began (the avatar's motion).
    started: std::time::Instant,
    /// The framing's crop and the light's gain as they ease along (MCE-05).
    crop: improve::Crop,
    gain: f32,
}

fn load_plan() -> Result<Plan, Error> {
    let m = |e: TractError| Error::Model(e.to_string());
    tract_onnx::onnx()
        .with_ignore_output_shapes(true)
        .with_ignore_value_info(true)
        .model_for_read(&mut std::io::Cursor::new(MODEL))
        .map_err(m)?
        .with_input_fact(0, f32::fact([1, 3, MASK_H, MASK_W]).into())
        .map_err(m)?
        .into_optimized()
        .map_err(m)?
        .into_runnable()
        .map_err(m)
}

impl Effects {
    /// The effects following the process's setting.
    pub fn new() -> Self {
        let mut e = Self::with(effect());
        e.follows = true;
        e
    }

    /// The effects of the camera preview: what is being chosen in the options, before it is
    /// confirmed (issue I-14).
    pub fn for_preview() -> Self {
        let mut e = Self::with(preview_effect());
        e.follows = true;
        e.preview = true;
        e
    }

    /// Fixed effects (tests).
    pub fn with(effect: Effect) -> Self {
        Effects {
            effect,
            generation: GENERATION.load(Ordering::Relaxed),
            follows: false,
            preview: false,
            plan: None,
            mask: Vec::new(),
            scaled: None,
            started: std::time::Instant::now(),
            crop: improve::FULL,
            gain: 1.0,
        }
    }

    /// The effect applied.
    pub fn effect(&self) -> &Effect {
        &self.effect
    }

    /// The effect now (following the setting), e.g. whether an avatar replaces the camera.
    pub fn current(&mut self) -> &Effect {
        self.follow();
        &self.effect
    }

    fn follow(&mut self) {
        let g = GENERATION.load(Ordering::Relaxed);
        if self.follows && g != self.generation {
            self.generation = g;
            let e = if self.preview {
                preview_effect()
            } else {
                effect()
            };
            if e != self.effect {
                self.effect = e;
                self.scaled = None;
            }
        }
    }

    /// Applies the effect to an I420 picture in place. `Ok(false)`: no effect is on, the
    /// picture is unchanged. An error with an effect on: the picture must not be sent.
    pub fn apply(&mut self, width: u32, height: u32, data: &mut [u8]) -> Result<bool, Error> {
        self.follow();
        // Framing and light (MCE-05) also without a background effect; not for the avatar.
        let (framing, light) = if self.effect.is_avatar() {
            (false, false)
        } else {
            improve::improvements(self.preview)
        };
        if !self.effect.is_on() && !framing && !light {
            self.crop = improve::FULL;
            self.gain = 1.0;
            return Ok(false);
        }
        let (w, h) = (width as usize, height as usize);
        if width < 16
            || height < 16
            || width > MAX_SIDE
            || height > MAX_SIDE
            || !width.is_multiple_of(2)
            || !height.is_multiple_of(2)
            || data.len() != w * h + 2 * (w / 2) * (h / 2)
        {
            return Err(Error::Picture);
        }
        if let Effect::Avatar(look) = self.effect {
            let t = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(0);
            let drawn = avatar::render(look, width, height, avatar::voice_level(), t);
            if drawn.len() != data.len() {
                return Err(Error::Picture);
            }
            data.copy_from_slice(&drawn);
            return Ok(true);
        }
        // The person's mask: needed for the background effects (a failure there means nothing is
        // sent, privacy by design) and for framing; the light uses it when there is one.
        let mask = if self.effect.is_on() || framing {
            let m = self
                .ensure_plan()
                .and_then(|()| self.segment(width, height, data));
            match m {
                Ok(m) => Some(m),
                Err(e) if self.effect.is_on() => return Err(e),
                Err(_) => None,
            }
        } else {
            None
        };
        if light {
            let target = improve::gain_for(width, height, data, mask.as_deref());
            self.gain = improve::ease_gain(self.gain, target);
            improve::brighten(width, height, data, self.gain);
        } else {
            self.gain = 1.0;
        }
        let Some(mask) = mask else {
            return Ok(light);
        };
        match self.effect.clone() {
            Effect::Off | Effect::Avatar(_) => {}
            Effect::Blur => blur_background(width, height, data, &mask),
            Effect::Replace(bg) => {
                if self
                    .scaled
                    .as_ref()
                    .is_none_or(|(sw, sh, _)| (*sw, *sh) != (width, height))
                {
                    self.scaled = Some((width, height, i420_cover(&bg, width, height)));
                }
                if let Some((_, _, b)) = &self.scaled {
                    blend(width, height, data, b, &mask);
                }
            }
        }
        if framing {
            self.crop = improve::ease(self.crop, improve::crop_for(&mask));
            improve::apply_crop(width, height, data, self.crop);
        } else {
            self.crop = improve::FULL;
        }
        Ok(true)
    }

    fn ensure_plan(&mut self) -> Result<(), Error> {
        if self.plan.is_none() {
            self.plan = Some(load_plan()?);
        }
        Ok(())
    }

    /// The person mask at the model's size, smoothed over time.
    fn segment(&mut self, width: u32, height: u32, data: &[u8]) -> Result<Vec<f32>, Error> {
        let input = model_input(width, height, data);
        let plan = self.plan.as_ref().ok_or(Error::Model("no model".into()))?;
        let out = plan
            .run(tvec!(input.into()))
            .map_err(|e| Error::Model(e.to_string()))?;
        let view = out
            .first()
            .ok_or(Error::Model("no output".into()))?
            .to_plain_array_view::<f32>()
            .map_err(|e| Error::Model(e.to_string()))?;
        let fresh: Vec<f32> = view.iter().map(|v| v.clamp(0.0, 1.0)).collect();
        if fresh.len() != MASK_W * MASK_H {
            return Err(Error::Model("unexpected output size".into()));
        }
        if self.mask.len() == fresh.len() {
            for (m, f) in self.mask.iter_mut().zip(&fresh) {
                *m = KEEP * *m + (1.0 - KEEP) * f;
            }
        } else {
            self.mask = fresh;
        }
        Ok(self.mask.clone())
    }
}

impl Default for Effects {
    fn default() -> Self {
        Self::new()
    }
}

/// BT.601 limited range YCbCr → RGB (0 … 1).
fn rgb_of(y: u8, u: u8, v: u8) -> [f32; 3] {
    let y = (f32::from(y) - 16.0) * 1.164;
    let (u, v) = (f32::from(u) - 128.0, f32::from(v) - 128.0);
    [
        (y + 1.596 * v) / 255.0,
        (y - 0.392 * u - 0.813 * v) / 255.0,
        (y + 2.017 * u) / 255.0,
    ]
    .map(|c| c.clamp(0.0, 1.0))
}

/// The model's input (1 × 3 × 144 × 256, RGB 0 … 1) sampled from the I420 picture.
fn model_input(width: u32, height: u32, data: &[u8]) -> Tensor {
    let (w, h) = (width as usize, height as usize);
    let (cw, ch) = (w / 2, h / 2);
    let (yp, rest) = data.split_at(w * h);
    let (up, vp) = rest.split_at(cw * ch);
    let mut t = vec![0f32; 3 * MASK_H * MASK_W];
    for my in 0..MASK_H {
        let sy = (my * h / MASK_H).min(h - 1);
        for mx in 0..MASK_W {
            let sx = (mx * w / MASK_W).min(w - 1);
            let y = yp.get(sy * w + sx).copied().unwrap_or(16);
            let c = (sy / 2).min(ch - 1) * cw + (sx / 2).min(cw - 1);
            let u = up.get(c).copied().unwrap_or(128);
            let v = vp.get(c).copied().unwrap_or(128);
            let rgb = rgb_of(y, u, v);
            for (k, value) in rgb.iter().enumerate() {
                if let Some(slot) = t.get_mut(k * MASK_H * MASK_W + my * MASK_W + mx) {
                    *slot = *value;
                }
            }
        }
    }
    tract_ndarray::Array4::from_shape_vec((1, 3, MASK_H, MASK_W), t)
        .map(Tensor::from)
        .unwrap_or_else(|_| {
            Tensor::from(tract_ndarray::Array4::<f32>::zeros((1, 3, MASK_H, MASK_W)))
        })
}

/// Per output position: the two source indices and the weight of the second.
type Axis = Vec<(usize, usize, f32)>;

/// A value as a byte, rounded to nearest: the same as `v.round().clamp(0.0, 255.0) as u8` for
/// every value (`as` saturates and maps NaN to 0), without a library call per pixel where the
/// processor has no rounding instruction in the baseline instruction set.
fn to_byte(v: f32) -> u8 {
    (v + 0.5) as u8
}

/// Bilinear sampling along one axis, worked out once per plane instead of per pixel: for each
/// of `n` output positions the two source indices and the weight of the second. `at` gives the
/// source position (clamped to `0..=last`) of an output index.
fn axis(n: usize, last: usize, at: impl Fn(usize) -> f32) -> Axis {
    (0..n)
        .map(|i| {
            let f = at(i).clamp(0.0, last as f32);
            let i0 = f as usize;
            (i0, (i0 + 1).min(last), f - i0 as f32)
        })
        .collect()
}

/// Where the mask is sampled for a plane of `pw` × `ph`: columns and rows.
fn mask_axes(pw: usize, ph: usize) -> (Axis, Axis) {
    (
        axis(pw, MASK_W - 1, |x| {
            (x as f32 + 0.5) * MASK_W as f32 / pw as f32 - 0.5
        }),
        axis(ph, MASK_H - 1, |y| {
            (y as f32 + 0.5) * MASK_H as f32 / ph as f32 - 0.5
        }),
    )
}

/// The three planes of an I420 picture: (offset, width, height).
fn planes(w: usize, h: usize) -> [(usize, usize, usize); 3] {
    let (cw, ch) = (w / 2, h / 2);
    [(0, w, h), (w * h, cw, ch), (w * h + cw * ch, cw, ch)]
}

/// A strong blur of one plane: shrunk by `f`, box-blurred, grown again (bilinear).
fn blurred_plane(src: &[u8], pw: usize, ph: usize, f: usize) -> Vec<u8> {
    let (sw, sh) = (pw.div_ceil(f).max(1), ph.div_ceil(f).max(1));
    // Shrink: the mean of each f × f block.
    let mut small = vec![0f32; sw * sh];
    let mut count = vec![0f32; sw * sh];
    for (y, line) in src.chunks_exact(pw).take(ph).enumerate() {
        let base = (y / f) * sw;
        let (Some(sums), Some(counts)) = (
            small.get_mut(base..base + sw),
            count.get_mut(base..base + sw),
        ) else {
            continue;
        };
        for (block, (s, c)) in line.chunks(f).zip(sums.iter_mut().zip(counts.iter_mut())) {
            *s += block.iter().map(|&v| f32::from(v)).sum::<f32>();
            *c += block.len() as f32;
        }
    }
    for (s, c) in small.iter_mut().zip(&count) {
        *s /= c.max(1.0);
    }
    // Box blur, radius 2, twice (close to a Gaussian).
    for _ in 0..2 {
        let copy = small.clone();
        for y in 0..sh {
            for x in 0..sw {
                let (mut sum, mut n) = (0.0, 0.0);
                for dy in -2i32..=2 {
                    for dx in -2i32..=2 {
                        let (xx, yy) = (x as i32 + dx, y as i32 + dy);
                        if xx >= 0 && yy >= 0 && (xx as usize) < sw && (yy as usize) < sh {
                            if let Some(v) = copy.get(yy as usize * sw + xx as usize) {
                                sum += v;
                                n += 1.0;
                            }
                        }
                    }
                }
                if let Some(s) = small.get_mut(y * sw + x) {
                    *s = sum / f32::max(n, 1.0);
                }
            }
        }
    }
    // Grow back (bilinear), the sampling worked out once per column and row.
    let mut out = vec![0u8; pw * ph];
    let cols = axis(pw, sw - 1, |x| (x as f32 + 0.5) / f as f32 - 0.5);
    let rows = axis(ph, sh - 1, |y| (y as f32 + 0.5) / f as f32 - 0.5);
    for (line, &(y0, y1, ay)) in out.chunks_exact_mut(pw).zip(&rows) {
        let (Some(r0), Some(r1)) = (
            small.get(y0 * sw..(y0 + 1) * sw),
            small.get(y1 * sw..(y1 + 1) * sw),
        ) else {
            continue;
        };
        for (o, &(x0, x1, ax)) in line.iter_mut().zip(&cols) {
            let g = |r: &[f32], x: usize| r.get(x).copied().unwrap_or(0.0);
            let v = (g(r0, x0) * (1.0 - ax) + g(r0, x1) * ax) * (1.0 - ay)
                + (g(r1, x0) * (1.0 - ax) + g(r1, x1) * ax) * ay;
            *o = to_byte(v);
        }
    }
    out
}

/// The background (where the mask says "not the person") blurred.
fn blur_background(width: u32, height: u32, data: &mut [u8], mask: &[f32]) {
    let (w, h) = (width as usize, height as usize);
    let mut back = vec![0u8; data.len()];
    for (k, (off, pw, ph)) in planes(w, h).into_iter().enumerate() {
        let f = if k == 0 { 16 } else { 8 };
        if let (Some(src), Some(dst)) = (
            data.get(off..off + pw * ph),
            back.get_mut(off..off + pw * ph),
        ) {
            dst.copy_from_slice(&blurred_plane(src, pw, ph, f));
        }
    }
    blend(width, height, data, &back, mask);
}

/// Keeps the person from `data` and takes the rest from `back` (both I420 of the same size).
fn blend(width: u32, height: u32, data: &mut [u8], back: &[u8], mask: &[f32]) {
    let (w, h) = (width as usize, height as usize);
    for (off, pw, ph) in planes(w, h) {
        let (Some(plane), Some(from)) = (
            data.get_mut(off..off + pw * ph),
            back.get(off..off + pw * ph),
        ) else {
            continue;
        };
        let (cols, rows) = mask_axes(pw, ph);
        for ((line, behind), &(y0, y1, ay)) in plane
            .chunks_exact_mut(pw)
            .zip(from.chunks_exact(pw))
            .zip(&rows)
        {
            let (Some(m0), Some(m1)) = (
                mask.get(y0 * MASK_W..(y0 + 1) * MASK_W),
                mask.get(y1 * MASK_W..(y1 + 1) * MASK_W),
            ) else {
                continue;
            };
            for ((d, b), &(x0, x1, ax)) in line.iter_mut().zip(behind).zip(&cols) {
                let g = |r: &[f32], x: usize| r.get(x).copied().unwrap_or(0.0);
                let top = g(m0, x0) * (1.0 - ax) + g(m0, x1) * ax;
                let bottom = g(m1, x0) * (1.0 - ax) + g(m1, x1) * ax;
                let m = top * (1.0 - ay) + bottom * ay;
                let v = f32::from(*d) * m + f32::from(*b) * (1.0 - m);
                *d = to_byte(v);
            }
        }
    }
}

/// A picture scaled to cover `width` × `height` (cut at the edges, aspect kept), as I420
/// (BT.601 limited range). Also the still picture of the diagnostic test camera.
pub fn i420_cover(bg: &Background, width: u32, height: u32) -> Vec<u8> {
    let (w, h) = (width as usize, height as usize);
    let (bw, bh) = (bg.width as usize, bg.height as usize);
    let scale = f32::max(w as f32 / bw.max(1) as f32, h as f32 / bh.max(1) as f32);
    let (ox, oy) = (
        (bw as f32 * scale - w as f32) / 2.0,
        (bh as f32 * scale - h as f32) / 2.0,
    );
    let px = |x: usize, y: usize| -> [f32; 3] {
        let sx = (((x as f32 + ox) / scale) as usize).min(bw.saturating_sub(1));
        let sy = (((y as f32 + oy) / scale) as usize).min(bh.saturating_sub(1));
        let i = (sy * bw + sx) * 3;
        [0, 1, 2].map(|k| bg.rgb.get(i + k).copied().map_or(0.0, f32::from))
    };
    let mut out = vec![0u8; w * h + 2 * (w / 2) * (h / 2)];
    for y in 0..h {
        for x in 0..w {
            let [r, g, b] = px(x, y);
            let luma = 16.0 + 0.257 * r + 0.504 * g + 0.098 * b;
            if let Some(o) = out.get_mut(y * w + x) {
                *o = luma.round().clamp(0.0, 255.0) as u8;
            }
        }
    }
    let (cw, ch) = (w / 2, h / 2);
    for y in 0..ch {
        for x in 0..cw {
            let [r, g, b] = px(2 * x, 2 * y);
            let u = 128.0 - 0.148 * r - 0.291 * g + 0.439 * b;
            let v = 128.0 + 0.439 * r - 0.368 * g - 0.071 * b;
            if let Some(o) = out.get_mut(w * h + y * cw + x) {
                *o = u.round().clamp(0.0, 255.0) as u8;
            }
            if let Some(o) = out.get_mut(w * h + cw * ch + y * cw + x) {
                *o = to_byte(v);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests;
