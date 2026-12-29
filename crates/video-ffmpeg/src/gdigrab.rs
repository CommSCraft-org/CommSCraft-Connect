//! The screen on Windows: the whole desktop (every monitor) captured through FFmpeg's GDI input
//! (`gdigrab`, libavdevice), delivering BGRA pictures with the pointer drawn in.
//!
//! Security by design: the only thing handed to FFmpeg is the fixed source `desktop` with a
//! frame rate in the bounds below; no window title of the user's. Each picture is bounded
//! ([`MAX_PIXELS`]) before it is copied, and its rows are copied tightly (no stride padding goes
//! on). Capturing needs no `unsafe` here: FFmpeg reads the screen.
//!
//! Inference (open): GDI sees what the desktop window manager composes; protected content
//! (DRM video) is black, as with any GDI capture.

#[cfg(windows)]
use super::ff;
use super::Error;

/// Pixels of one captured desktop at most (design: three 4K monitors; a picture beyond this is
/// refused, not cut).
pub const MAX_PIXELS: u64 = 3 * 3840 * 2160;
/// Pictures a second the desktop is captured at, at least and at most (design).
#[cfg(windows)]
const FPS: std::ops::RangeInclusive<u32> = 1..=30;

/// One captured desktop: BGRA, `stride` = `width` × 4.
pub struct ScreenPicture {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// Bytes per row (`width` × 4).
    pub stride: u32,
    /// The pixels, row after row, BGRA.
    pub data: Vec<u8>,
}

/// The desktop opened through `gdigrab`.
#[cfg(windows)]
pub struct ScreenGrab {
    input: ff::format::context::Input,
    stream: usize,
    decoder: ff::decoder::Video,
    scaler: Option<(ff::format::Pixel, u32, u32, ff::software::scaling::Context)>,
}

#[cfg(windows)]
impl ScreenGrab {
    /// Opens the desktop at `fps` pictures a second, the pointer drawn in.
    pub fn open(fps: u32) -> Result<ScreenGrab, Error> {
        if !FPS.contains(&fps) {
            return Err(Error::BadParameter("fps"));
        }
        let mut opts = ff::Dictionary::new();
        opts.set("framerate", &fps.to_string());
        opts.set("draw_mouse", "1");
        let format = ff::device::input::video()
            .find(|f| f.name() == "gdigrab")
            .ok_or_else(|| Error::NoDisplay("FFmpeg has no gdigrab input".into()))?;
        let input = match ff::format::open_with(&"desktop", &format, opts) {
            Ok(ff::format::context::Context::Input(i)) => i,
            Ok(_) => return Err(Error::NoDisplay("not an input".into())),
            Err(e) => return Err(Error::NoDisplay(e.to_string())),
        };
        let stream = input
            .streams()
            .best(ff::media::Type::Video)
            .ok_or(Error::NoDisplay("no video stream".into()))?;
        let index = stream.index();
        let decoder = ff::codec::context::Context::from_parameters(stream.parameters())?
            .decoder()
            .video()?;
        Ok(ScreenGrab {
            input,
            stream: index,
            decoder,
            scaler: None,
        })
    }

    /// The next picture of the desktop (blocks until it is due).
    pub fn next_picture(&mut self) -> Result<ScreenPicture, Error> {
        loop {
            let mut packet = ff::Packet::empty();
            packet.read(&mut self.input)?;
            if packet.stream() != self.stream {
                continue;
            }
            self.decoder.send_packet(&packet)?;
            let mut raw = ff::frame::Video::empty();
            if self.decoder.receive_frame(&mut raw).is_err() {
                continue;
            }
            let (width, height) = (raw.width(), raw.height());
            if !fits(width, height) {
                return Err(Error::TooLarge);
            }
            // GDI gives BGRA on a 32-bit desktop; anything else is converted.
            let bgra = if raw.format() == ff::format::Pixel::BGRA {
                raw
            } else {
                let format = raw.format();
                let scaler = match &mut self.scaler {
                    Some((f, w, h, s)) if *f == format && *w == width && *h == height => s,
                    _ => {
                        let s = ff::software::scaling::Context::get(
                            format,
                            width,
                            height,
                            ff::format::Pixel::BGRA,
                            width,
                            height,
                            ff::software::scaling::Flags::POINT,
                        )?;
                        &mut self.scaler.insert((format, width, height, s)).3
                    }
                };
                let mut out = ff::frame::Video::empty();
                scaler.run(&raw, &mut out)?;
                out
            };
            return tight(width, height, bgra.stride(0), bgra.data(0));
        }
    }
}

/// Whether a desktop of `width` × `height` may be captured ([`MAX_PIXELS`]).
pub(crate) fn fits(width: u32, height: u32) -> bool {
    width > 0 && height > 0 && u64::from(width) * u64::from(height) <= MAX_PIXELS
}

/// The rows of a picture (`stride` bytes apart in `data`) copied tightly, `width` × 4 bytes
/// each; `TooLarge` when `data` holds fewer rows than `height`.
pub(crate) fn tight(
    width: u32,
    height: u32,
    stride: usize,
    data: &[u8],
) -> Result<ScreenPicture, Error> {
    let row = width as usize * 4;
    if stride < row {
        return Err(Error::TooLarge);
    }
    let mut out = Vec::with_capacity(row * height as usize);
    for y in 0..height as usize {
        let start = y * stride;
        out.extend_from_slice(data.get(start..start + row).ok_or(Error::TooLarge)?);
    }
    Ok(ScreenPicture {
        width,
        height,
        stride: width * 4,
        data: out,
    })
}
