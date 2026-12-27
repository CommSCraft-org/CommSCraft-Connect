//! Pictures: decoded within bounds, scaled to what a slide shows and encoded again – PNG when
//! the picture is transparent somewhere, JPEG otherwise – so members decode only those two
//! formats in sizes the presenter chose, never the file's own (which may be any).
//!
//! **Inference (our choices):** a slide is shown at most 1920 pixels wide; pictures start at
//! that size and get smaller in steps (and JPEG's quality lower) until the slides fit.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::rc::Rc;

use commscraft_meeting_content::slides::{
    Format, Item, Picture, Rect, Slide, Source, MAX_PICTURES, MAX_SLIDE,
};
use image::{DynamicImage, ImageFormat, ImageReader, Limits};

use crate::{Error, Presentation, Raw};

/// Pixels per side of a picture in a presentation file.
pub const MAX_PIXELS: u32 = 8192;
/// Octets a decoder may allocate for one picture of a file.
const MAX_ALLOC: u64 = 512 * 1024 * 1024;
/// Pixels per side of a picture members decode.
pub const MAX_SHOWN: u32 = 4096;
/// Octets a member's decoder may allocate for one picture.
const MAX_SHOWN_ALLOC: u64 = 96 * 1024 * 1024;
/// Pixels of decoded pictures kept while the slides are fitted (beyond them a picture is
/// decoded again for each step): 64 Mi, at most 256 MiB as RGBA.
const MAX_KEPT_PIXELS: u64 = 64 * 1024 * 1024;
/// Width of a slide at the first step.
const WIDTH: f64 = 1920.0;
/// The steps: scale and JPEG quality.
const STEPS: [(f64, u8); 6] = [
    (1.0, 85),
    (0.75, 80),
    (0.5, 72),
    (0.35, 65),
    (0.25, 55),
    (0.15, 45),
];

fn format_of(data: &[u8]) -> Option<ImageFormat> {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(ImageFormat::Png)
    } else if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some(ImageFormat::Jpeg)
    } else {
        None
    }
}

fn decode_as(data: &[u8], f: ImageFormat, side: u32, alloc: u64) -> Option<DynamicImage> {
    let mut r = ImageReader::with_format(Cursor::new(data), f);
    let mut l = Limits::default();
    l.max_image_width = Some(side);
    l.max_image_height = Some(side);
    l.max_alloc = Some(alloc);
    r.limits(l);
    r.decode().ok()
}

/// Whether the data is a raster picture this crate re-encodes (PNG or JPEG); a vector picture
/// is not.
pub fn decodable(data: &[u8]) -> bool {
    format_of(data).is_some()
}

/// A member's picture decoded as RGBA within [`MAX_SHOWN`]: (width, height, pixels).
pub fn decode(format: Format, data: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    let f = match format {
        Format::Png => ImageFormat::Png,
        Format::Jpeg => ImageFormat::Jpeg,
    };
    let img = decode_as(data, f, MAX_SHOWN, MAX_SHOWN_ALLOC)?.into_rgba8();
    Some((img.width(), img.height(), img.into_raw()))
}

/// Encodes `img` to fit `w` × `h` pixels.
fn encode(img: &DynamicImage, w: u32, h: u32, quality: u8) -> Option<Picture> {
    let resized;
    let img = if img.width() > w || img.height() > h {
        resized = img.resize(w.max(1), h.max(1), image::imageops::FilterType::Triangle);
        &resized
    } else {
        img
    };
    // Only a picture with an alpha channel can be transparent somewhere.
    let rgba = img
        .color()
        .has_alpha()
        .then(|| img.to_rgba8())
        .filter(|rgba| rgba.pixels().any(|p| p.0[3] < 255));
    let mut out = Vec::new();
    if let Some(rgba) = rgba {
        use image::ImageEncoder;
        image::codecs::png::PngEncoder::new_with_quality(
            &mut out,
            image::codecs::png::CompressionType::Default,
            image::codecs::png::FilterType::Adaptive,
        )
        .write_image(
            rgba.as_raw(),
            rgba.width(),
            rgba.height(),
            image::ExtendedColorType::Rgba8,
        )
        .ok()?;
        Some(Picture {
            format: Format::Png,
            data: out,
        })
    } else {
        let rgb = img.to_rgb8();
        image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, quality)
            .encode_image(&rgb)
            .ok()?;
        Some(Picture {
            format: Format::Jpeg,
            data: out,
        })
    }
}

/// Pictures encoded so far: (data, width, height, quality) → picture.
type Cache = BTreeMap<(usize, u32, u32, u8), Option<Picture>>;

/// Decoded pictures by their data, within [`MAX_KEPT_PIXELS`] in all.
#[derive(Default)]
struct Decoded {
    kept: BTreeMap<usize, Option<Rc<DynamicImage>>>,
    pixels: u64,
}

impl Decoded {
    fn get(&mut self, raw: &Raw) -> Option<Rc<DynamicImage>> {
        let k = key(raw);
        if let Some(d) = self.kept.get(&k) {
            return d.clone();
        }
        let d = format_of(&raw.data)
            .and_then(|f| decode_as(&raw.data, f, MAX_PIXELS, MAX_ALLOC))
            .map(Rc::new);
        let n = d
            .as_ref()
            .map_or(0, |i| u64::from(i.width()) * u64::from(i.height()));
        if self.pixels.saturating_add(n) <= MAX_KEPT_PIXELS {
            self.pixels += n;
            self.kept.insert(k, d.clone());
        }
        d
    }
}

/// The slides and the pictures they share, ready to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deck {
    /// The slides.
    pub slides: Vec<Slide>,
    /// The pictures the slides share.
    pub pictures: Vec<Picture>,
}

fn key(raw: &Raw) -> usize {
    Rc::as_ptr(&raw.data).addr()
}

/// Pixels of a rectangle on a slide shown at `step`.
fn pixels(slide: &Slide, rect: &Rect, step: (f64, u8)) -> (u32, u32) {
    let scale = WIDTH * step.0 / f64::from(slide.width.max(1));
    let px = |v: u32| (f64::from(v) * scale).ceil().clamp(1.0, WIDTH) as u32;
    (px(rect.w), px(rect.h))
}

fn encoded(
    raw: &Raw,
    (w, h): (u32, u32),
    quality: u8,
    decoded: &mut Decoded,
    cache: &mut Cache,
) -> Option<Picture> {
    cache
        .entry((key(raw), w, h, quality))
        .or_insert_with(|| decoded.get(raw).and_then(|img| encode(&img, w, h, quality)))
        .clone()
}

/// What is sent: a slide or a shared picture, encoded at a step.
#[derive(Clone, Copy)]
enum Unit {
    Slide(usize),
    Shared(usize),
}

struct Fitter<'a> {
    p: &'a Presentation,
    /// Shared pictures: their data and the largest size each is shown at (at step 1).
    shared: Vec<(&'a Raw, Vec<(usize, Rect)>)>,
    /// Data → place among the shared pictures.
    place: BTreeMap<usize, u16>,
    decoded: Decoded,
    cache: Cache,
}

impl Fitter<'_> {
    fn slide(&mut self, i: usize, step: (f64, u8)) -> Option<Slide> {
        let page = self.p.pages.get(i)?;
        let mut slide = page.slide.clone();
        let mut dropped = std::collections::BTreeSet::new();
        for raw in &page.pictures {
            let Some(Item::Picture { rect, source }) = slide.items.get_mut(raw.item) else {
                continue;
            };
            if let Some(at) = self.place.get(&key(raw)) {
                *source = Source::Shared(*at);
                continue;
            }
            let size = pixels(&page.slide, rect, step);
            match encoded(raw, size, step.1, &mut self.decoded, &mut self.cache) {
                Some(e) => *source = Source::Inline(e),
                None => {
                    dropped.insert(raw.item);
                }
            }
        }
        // Pictures that did not decode are left out.
        let mut n = 0usize;
        slide.items.retain(|_| {
            n += 1;
            !dropped.contains(&(n - 1))
        });
        Some(slide)
    }

    fn shared(&mut self, j: usize, step: (f64, u8)) -> Option<Picture> {
        let (raw, uses) = self.shared.get(j)?;
        let mut size = (1, 1);
        for (page, rect) in uses {
            let slide = &self.p.pages.get(*page)?.slide;
            let (w, h) = pixels(slide, rect, step);
            size = (size.0.max(w), size.1.max(h));
        }
        encoded(raw, size, step.1, &mut self.decoded, &mut self.cache)
    }
}

use commscraft_meeting_content::wire::{picture_object_len, slide_object_len};

/// See [`Presentation::slides`].
pub(crate) fn fit(p: &Presentation, budget: usize) -> Result<Deck, (Error, usize)> {
    // A picture used more than once (a master's background, a logo) is shared.
    let mut uses: BTreeMap<usize, Vec<(usize, &Raw, Rect)>> = BTreeMap::new();
    for (i, page) in p.pages.iter().enumerate() {
        for raw in &page.pictures {
            if let Some(Item::Picture { rect, .. }) = page.slide.items.get(raw.item) {
                uses.entry(key(raw)).or_default().push((i, raw, *rect));
            }
        }
    }
    let mut f = Fitter {
        p,
        shared: Vec::new(),
        place: BTreeMap::new(),
        decoded: Decoded::default(),
        cache: Cache::new(),
    };
    for (k, u) in uses {
        if u.len() < 2 || f.shared.len() >= usize::from(MAX_PICTURES) {
            continue;
        }
        let Some((_, raw, _)) = u.first() else {
            continue;
        };
        // Only a picture that decodes is shared; one that does not is left out per slide.
        if f.decoded.get(raw).is_none() {
            continue;
        }
        let at = u16::try_from(f.shared.len()).unwrap_or(u16::MAX);
        f.place.insert(k, at);
        f.shared
            .push((raw, u.iter().map(|(i, _, r)| (*i, *r)).collect()));
    }
    let units: Vec<Unit> = (0..p.pages.len())
        .map(Unit::Slide)
        .chain((0..f.shared.len()).map(Unit::Shared))
        .collect();
    let mut steps = vec![0usize; units.len()];
    let mut slides: Vec<Option<Slide>> = vec![None; p.pages.len()];
    let mut pictures: Vec<Option<Picture>> = vec![None; f.shared.len()];
    let mut sizes = vec![0usize; units.len()];
    // Each unit encoded at `step`: its size, or `None` beyond the last step.
    let mut encode_unit =
        |f: &mut Fitter, u: usize, step: usize| -> Result<usize, (Error, usize)> {
            let Some(s) = STEPS.get(step) else {
                return Err((Error::TooLarge, u));
            };
            match units.get(u) {
                Some(Unit::Slide(i)) => {
                    let slide = f.slide(*i, *s).ok_or((Error::TooLarge, *i))?;
                    let n = slide_object_len(&slide);
                    if let Some(x) = slides.get_mut(*i) {
                        *x = Some(slide);
                    }
                    Ok(n)
                }
                Some(Unit::Shared(j)) => {
                    let pic = f.shared(*j, *s).ok_or((Error::TooLarge, u))?;
                    let n = picture_object_len(&pic);
                    if let Some(x) = pictures.get_mut(*j) {
                        *x = Some(pic);
                    }
                    Ok(n)
                }
                None => Err((Error::TooLarge, u)),
            }
        };
    // Each at the first step at which it fits on its own.
    for u in 0..units.len() {
        let mut step = 0;
        loop {
            let n = encode_unit(&mut f, u, step)?;
            if n <= MAX_SLIDE {
                if let (Some(x), Some(y)) = (steps.get_mut(u), sizes.get_mut(u)) {
                    *x = step;
                    *y = n;
                }
                break;
            }
            step += 1;
        }
    }
    // Then the largest smaller, step by step, until the whole fits.
    let has_pictures = |u: usize| match units.get(u) {
        Some(Unit::Slide(i)) => p
            .pages
            .get(*i)
            .is_some_and(|pg| pg.pictures.iter().any(|r| !f.place.contains_key(&key(r)))),
        Some(Unit::Shared(_)) => true,
        None => false,
    };
    let shrinkable: Vec<bool> = (0..units.len()).map(has_pictures).collect();
    while sizes.iter().sum::<usize>() > budget {
        let Some((u, _)) = sizes
            .iter()
            .enumerate()
            .filter(|(u, _)| {
                shrinkable.get(*u) == Some(&true)
                    && steps.get(*u).is_some_and(|s| s + 1 < STEPS.len())
            })
            .max_by_key(|(_, n)| **n)
        else {
            return Err((Error::TooLarge, p.pages.len()));
        };
        let step = steps.get(u).map_or(STEPS.len(), |s| s + 1);
        let n = encode_unit(&mut f, u, step)?;
        if let (Some(x), Some(y)) = (steps.get_mut(u), sizes.get_mut(u)) {
            *x = step;
            *y = n;
        }
    }
    Ok(Deck {
        slides: slides.into_iter().flatten().collect(),
        pictures: pictures.into_iter().flatten().collect(),
    })
}

#[cfg(test)]
pub(crate) fn tests_len(d: &Deck) -> usize {
    d.slides.iter().map(slide_object_len).sum::<usize>()
        + d.pictures.iter().map(picture_object_len).sum::<usize>()
}
