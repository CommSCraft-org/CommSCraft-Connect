//! The screen on Windows: the whole desktop (every monitor) captured through FFmpeg's GDI input
//! (`gdigrab`, libavdevice), turned at once into I420 pictures of the size the caller picks.
//!
//! Security by design: the only thing handed to FFmpeg is the fixed source `desktop` with a
//! frame rate in the bounds below; no window title of the user's. A desktop beyond
//! [`super::screen_size_ok`] is refused, not cut, before it is scaled, and so is a target
//! size beyond the encoder's. Capturing needs no `unsafe` here: FFmpeg reads the screen.
//!
//! The whole desktop is one picture: every monitor is shared (choosing one monitor or window is
//! open); the call side says so before it shares.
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
        if !FPS.contains(&fps) {
            return Err(Error::BadParameter("fps"));
        }
        let mut opts = ff::Dictionary::new();
        opts.set("framerate", &fps.to_string());
        opts.set("draw_mouse", "1");
        let (input, stream, decoder) = open_device("gdigrab", "desktop", opts, Error::NoDisplay)?;
        Ok(ScreenGrab {
            input,
            stream,
            decoder,
            scaler: None,
        })
    }

    /// The next picture of the desktop (blocks until it is due), as I420 of the size `size`
    /// picks for the desktop's size, with the desktop's size; `size` picking none lets the
    /// picture go unscaled (`None`, one not wanted now).
    pub fn next_picture(
        &mut self,
        size: impl FnOnce(u32, u32) -> Option<(u32, u32)>,
    ) -> Result<Option<((u32, u32), Picture)>, Error> {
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
        Ok(Some(((width, height), from_frame(&yuv)?)))
    }
}
