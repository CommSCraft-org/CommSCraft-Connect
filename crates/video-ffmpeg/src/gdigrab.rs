//! The screen on Windows: the whole desktop (every monitor) or one area of it (one monitor)
//! captured through FFmpeg's GDI input (`gdigrab`, libavdevice), turned at once into I420
//! pictures of the size the caller picks.
//!
//! Security by design: the only thing handed to FFmpeg is the fixed source `desktop` with a
//! frame rate in the bounds below and, for an area, its position and size as numbers; no window
//! title of the user's. A desktop or area beyond [`super::screen_size_ok`] is refused, not cut,
//! before it is scaled, and so is a target size beyond the encoder's; an area outside the
//! desktop is refused by FFmpeg. Capturing needs no `unsafe` here: FFmpeg reads the screen.
//!
//! The whole desktop is one picture: every monitor is shared; one monitor is its area of the
//! desktop (the user picks it before the share starts).
//!
//! Inference (open): GDI sees what the desktop window manager composes; protected content
//! (DRM video) is black, as with any GDI capture.

use super::{check_size, ff, from_frame, next_frame, open_device, screen_size_ok, Error, Picture};

/// Pictures a second the desktop is captured at, at least and at most (design).
const FPS: std::ops::RangeInclusive<u32> = 1..=30;

/// What a scaler was made for: the source's format and size, the target size.
type ScalerKey = (ff::format::Pixel, u32, u32, u32, u32);

/// The desktop opened through `gdigrab`.
pub struct ScreenGrab {
    input: ff::format::context::Input,
    stream: usize,
    decoder: ff::decoder::Video,
    /// The scaler and what it was made for.
    scaler: Option<(ff::software::scaling::Context, ScalerKey)>,
}

impl ScreenGrab {
    /// Opens the desktop at `fps` pictures a second, the pointer drawn in.
    pub fn open(fps: u32) -> Result<ScreenGrab, Error> {
        Self::open_with(fps, None)
    }

    /// As [`ScreenGrab::open`], or with `area` `(x, y, width, height)` only that area of the
    /// desktop (virtual desktop coordinates, in pixels; a monitor left of or above the main one
    /// has negative ones); an area beyond the screen bound is refused.
    pub fn open_with(fps: u32, area: Option<(i32, i32, u32, u32)>) -> Result<ScreenGrab, Error> {
        if !FPS.contains(&fps) {
            return Err(Error::BadParameter("fps"));
        }
        if area.is_some_and(|(_, _, w, h)| !screen_size_ok(w, h)) {
            return Err(Error::BadParameter("area"));
        }
        let mut opts = ff::Dictionary::new();
        opts.set("framerate", &fps.to_string());
        opts.set("draw_mouse", "1");
        if let Some((x, y, width, height)) = area {
            opts.set("offset_x", &x.to_string());
            opts.set("offset_y", &y.to_string());
            opts.set("video_size", &format!("{width}x{height}"));
        }
        let (input, stream, decoder) = open_device("gdigrab", "desktop", opts, Error::NoDisplay)?;
        Ok(ScreenGrab {
            input,
            stream,
            decoder,
            scaler: None,
        })
    }

    /// The next picture of the desktop (blocks until it is due), as I420 of the size `size`
    /// picks for the desktop's size; `size` picking none lets the picture go unscaled (`None`,
    /// one not wanted now).
    pub fn next_picture(
        &mut self,
        size: impl FnOnce(u32, u32) -> Option<(u32, u32)>,
    ) -> Result<Option<Picture>, Error> {
        let raw = next_frame(&mut self.input, self.stream, &mut self.decoder)?;
        let (width, height) = (raw.width(), raw.height());
        if !screen_size_ok(width, height) {
            return Err(Error::TooLarge);
        }
        let Some((to_w, to_h)) = size(width, height) else {
            return Ok(None);
        };
        check_size(to_w, to_h)?;
        let key = (raw.format(), width, height, to_w, to_h);
        if self.scaler.as_ref().is_none_or(|(_, k)| *k != key) {
            let c = ff::software::scaling::Context::get(
                raw.format(),
                width,
                height,
                ff::format::Pixel::YUV420P,
                to_w,
                to_h,
                ff::software::scaling::Flags::BILINEAR,
            )?;
            self.scaler = Some((c, key));
        }
        let mut yuv = ff::frame::Video::empty();
        if let Some((c, _)) = self.scaler.as_mut() {
            c.run(&raw, &mut yuv)?;
        }
        from_frame(&yuv).map(Some)
    }
}
