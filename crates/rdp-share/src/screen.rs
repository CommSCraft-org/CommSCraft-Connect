//! The shared screen as fast-path bitmap updates ([MS-RDPBCGR] 20250520 §2.2.9.1.2.1.2, TS_FP_UPDATE_BITMAP).
//!
//! The screen is cut into tiles of [`TILE`] × [`TILE`] pixels; only tiles that changed since the
//! last frame are sent. Each tile is a TS_BITMAP_DATA (§2.2.9.1.1.3.1.2.2) in the session's color
//! depth with the bottom row first, as the format wants: at 32 bits per pixel compressed as an
//! RDP 6.0 bitmap stream (planar codec, [MS-RDPEGDI] 20240423 §2.2.2.5.1), at 15, 16 and 24 bits
//! with interleaved RLE (module `rle`). The session's depth is the viewer's (highColorDepth, or 32
//! with RNS_UD_CS_WANT_32BPP_SESSION, [MS-RDPBCGR] v20260309 §2.2.1.3.2, pp. 50–51): the Windows
//! viewer asks for 16 bits and closed the session on 32-bit tiles (observed in the lab). A tile's bitmap width is a multiple of four
//! (§2.2.9.1.1.3.1.2.2 `width`: "MUST be a multiple of 4" for compressed bitmaps, inference from
//! the planar codec's row alignment); at the right edge the last column is repeated and the
//! destination rectangle keeps the real width, so the viewer clips it.
//!
//! Each fast-path update PDU stays below 16 374 bytes of data, so no update is fragmented.

use ironrdp_core::{Encode as _, WriteCursor};
use ironrdp_graphics::rdp6::{BgrAChannels, BitmapStreamEncoder, RgbAChannels};
use ironrdp_pdu::bitmap::{BitmapData, BitmapUpdateData, CompressedDataHeader, Compression};
use ironrdp_pdu::fast_path::{
    EncryptionFlags, FastPathHeader, FastPathUpdatePdu, Fragmentation, UpdateCode,
};
use ironrdp_pdu::geometry::InclusiveRectangle;

/// The tile size in pixels (design).
pub const TILE: u16 = 64;

/// Most data in one fast-path update PDU without fragmentation (design, as IronRDP's server:
/// the PDU's length field holds 15 bits, the headers take the rest).
const MAX_UPDATE_DATA: usize = 16_374;

/// The byte order of the four bytes of a pixel the capture delivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Blue, green, red, unused (PipeWire's BGRx).
    Bgrx,
    /// Red, green, blue, unused (PipeWire's RGBx).
    Rgbx,
}

/// The color depth of the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Depth {
    /// 5 bits each for red, green and blue.
    Bpp15,
    /// 5 bits red, 6 green, 5 blue.
    Bpp16,
    /// One byte each, blue first.
    Bpp24,
    /// One byte each, blue first, and an unused byte.
    Bpp32,
}

impl Depth {
    /// Bits per pixel.
    pub fn bits(self) -> u16 {
        match self {
            Depth::Bpp15 => 15,
            Depth::Bpp16 => 16,
            Depth::Bpp24 => 24,
            Depth::Bpp32 => 32,
        }
    }

    /// Bytes per pixel of a bitmap in this depth.
    fn bytes(self) -> u16 {
        match self {
            Depth::Bpp15 | Depth::Bpp16 => 2,
            Depth::Bpp24 => 3,
            Depth::Bpp32 => 4,
        }
    }

    /// A pixel of the capture (red, green, blue) in this depth.
    fn pack(self, r: u8, g: u8, b: u8) -> u32 {
        let (r, g, b) = (u32::from(r), u32::from(g), u32::from(b));
        match self {
            Depth::Bpp15 => ((r >> 3) << 10) | ((g >> 3) << 5) | (b >> 3),
            Depth::Bpp16 => ((r >> 3) << 11) | ((g >> 2) << 5) | (b >> 3),
            Depth::Bpp24 | Depth::Bpp32 => (r << 16) | (g << 8) | b,
        }
    }
}

/// Why a frame was not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    /// The frame's size differs from the session's screen.
    Size,
    /// The buffer is shorter than `stride × height` or the stride shorter than a row.
    Buffer,
    /// The planar encoder failed.
    Encode(String),
}

/// The screen as the viewer last got it.
pub(crate) struct Screen {
    width: u16,
    height: u16,
    depth: Depth,
    /// Compressed bitmaps go without their TS_CD_HEADER: the viewer announced
    /// NO_BITMAP_COMPRESSION_HDR ([MS-RDPBCGR] v20260309 §2.2.7.1.1 extraFlags; §2.2.9.1.1.3.1.2.2
    /// bitmapComprHdr).
    bare: bool,
    /// The last frame, `width × 4` bytes per row; empty before the first frame.
    last: Vec<u8>,
}

impl Screen {
    pub(crate) fn new(width: u16, height: u16) -> Self {
        Screen {
            width,
            height,
            depth: Depth::Bpp32,
            bare: false,
            last: Vec::new(),
        }
    }

    /// The session's color depth, once the viewer named it.
    pub(crate) fn set_depth(&mut self, depth: Depth) {
        self.depth = depth;
        self.last.clear();
    }

    /// Whether compressed bitmaps leave out their TS_CD_HEADER (the viewer's
    /// NO_BITMAP_COMPRESSION_HDR).
    pub(crate) fn set_bare(&mut self, bare: bool) {
        self.bare = bare;
        self.last.clear();
    }

    /// The next frame forces every tile out (after the viewer joined or asked for a refresh).
    pub(crate) fn invalidate(&mut self) {
        self.last.clear();
    }

    /// The fast-path update PDUs for a frame: the tiles that changed, all tiles the first time.
    pub(crate) fn frame(
        &mut self,
        pixels: &[u8],
        width: u16,
        height: u16,
        stride: usize,
        format: Format,
    ) -> Result<Vec<Vec<u8>>, FrameError> {
        if width != self.width || height != self.height {
            return Err(FrameError::Size);
        }
        let row = usize::from(width) * 4;
        let rows = usize::from(height);
        if stride < row || pixels.len() < stride.saturating_mul(rows.saturating_sub(1)) + row {
            return Err(FrameError::Buffer);
        }
        let first = self.last.is_empty();
        if first {
            self.last = vec![0; row * rows];
        }
        let mut tiles = Vec::new();
        for ty in (0..height).step_by(usize::from(TILE)) {
            for tx in (0..width).step_by(usize::from(TILE)) {
                let tw = TILE.min(width - tx);
                let th = TILE.min(height - ty);
                if first || self.changed(pixels, stride, tx, ty, tw, th) {
                    self.keep(pixels, stride, tx, ty, tw, th);
                    tiles.push(encode_tile(
                        pixels, stride, format, self.depth, self.bare, tx, ty, tw, th,
                    )?);
                }
            }
        }
        Ok(pack(tiles))
    }

    fn changed(&self, pixels: &[u8], stride: usize, x: u16, y: u16, w: u16, h: u16) -> bool {
        let row = usize::from(self.width) * 4;
        let (x, w) = (usize::from(x) * 4, usize::from(w) * 4);
        (usize::from(y)..usize::from(y) + usize::from(h)).any(|r| {
            pixels.get(r * stride + x..r * stride + x + w)
                != self.last.get(r * row + x..r * row + x + w)
        })
    }

    fn keep(&mut self, pixels: &[u8], stride: usize, x: u16, y: u16, w: u16, h: u16) {
        let row = usize::from(self.width) * 4;
        let (x, w) = (usize::from(x) * 4, usize::from(w) * 4);
        for r in usize::from(y)..usize::from(y) + usize::from(h) {
            if let (Some(dst), Some(src)) = (
                self.last.get_mut(r * row + x..r * row + x + w),
                pixels.get(r * stride + x..r * stride + x + w),
            ) {
                dst.copy_from_slice(src);
            }
        }
    }
}

/// One encoded tile: its TS_BITMAP_DATA.
struct Tile(Vec<u8>);

/// Encodes the tile at `x, y` of `w × h` pixels as TS_BITMAP_DATA: an RDP 6.0 bitmap stream at
/// 32 bits per pixel, an RLE bitmap stream otherwise.
#[allow(clippy::too_many_arguments)]
fn encode_tile(
    pixels: &[u8],
    stride: usize,
    format: Format,
    depth: Depth,
    bare: bool,
    x: u16,
    y: u16,
    w: u16,
    h: u16,
) -> Result<Tile, FrameError> {
    let bitmap_width = w.div_ceil(4) * 4;
    // The tile's pixels, bottom row first, each row padded with its last pixel.
    let mut src = Vec::with_capacity(usize::from(bitmap_width) * usize::from(h) * 4);
    for r in (usize::from(y)..usize::from(y) + usize::from(h)).rev() {
        let start = r * stride + usize::from(x) * 4;
        let line = pixels
            .get(start..start + usize::from(w) * 4)
            .ok_or(FrameError::Buffer)?;
        src.extend_from_slice(line);
        let last = line.get(line.len().saturating_sub(4)..).unwrap_or(&[0; 4]);
        for _ in w..bitmap_width {
            src.extend_from_slice(last);
        }
    }
    let body = if depth == Depth::Bpp32 {
        // A planar stream of a 64 × 64 tile is at most 3 planes × 4 096 bytes plus its header
        // (no alpha plane, [MS-RDPEGDI] §2.2.2.5.1); twice that leaves room.
        let mut body = vec![0; usize::from(bitmap_width) * usize::from(h) * 8 + 64];
        let mut encoder = BitmapStreamEncoder::new(usize::from(bitmap_width), usize::from(h));
        let px = src.as_chunks::<4>().0.iter().map(|p| p.as_slice());
        let len = match format {
            Format::Bgrx => encoder.encode_pixels_stream::<_, BgrAChannels>(px, &mut body, true),
            Format::Rgbx => encoder.encode_pixels_stream::<_, RgbAChannels>(px, &mut body, true),
        }
        .map_err(|e| FrameError::Encode(e.to_string()))?;
        body.truncate(len);
        body
    } else {
        let px: Vec<u32> = src
            .as_chunks::<4>()
            .0
            .iter()
            .map(|p| match format {
                Format::Bgrx => depth.pack(p[2], p[1], p[0]),
                Format::Rgbx => depth.pack(p[0], p[1], p[2]),
            })
            .collect();
        let mut body = Vec::with_capacity(px.len() * usize::from(depth.bytes()) + 16);
        crate::rle::encode(&px, usize::from(depth.bytes()), &mut body);
        body
    };
    let len = body.len();
    let body = body.as_slice();
    let data = BitmapData {
        rectangle: InclusiveRectangle {
            left: x,
            top: y,
            right: x + w - 1,
            bottom: y + h - 1,
        },
        width: bitmap_width,
        height: h,
        bits_per_pixel: depth.bits(),
        compression_flags: if bare {
            Compression::BITMAP_COMPRESSION | Compression::NO_BITMAP_COMPRESSION_HDR
        } else {
            Compression::BITMAP_COMPRESSION
        },
        compressed_data_header: if bare {
            None
        } else {
            Some(CompressedDataHeader {
                main_body_size: u16::try_from(len).map_err(|_| FrameError::Buffer)?,
                scan_width: bitmap_width,
                uncompressed_size: bitmap_width
                    .checked_mul(h)
                    .and_then(|p| p.checked_mul(depth.bytes()))
                    .ok_or(FrameError::Buffer)?,
            })
        },
        bitmap_data: body,
    };
    let mut out = vec![0; data.size()];
    let mut cursor = WriteCursor::new(&mut out);
    data.encode(&mut cursor)
        .map_err(|e| FrameError::Encode(e.to_string()))?;
    Ok(Tile(out))
}

/// Packs tiles into fast-path bitmap update PDUs of at most [`MAX_UPDATE_DATA`] bytes each.
fn pack(tiles: Vec<Tile>) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut group: Vec<Tile> = Vec::new();
    let mut size = 4;
    for tile in tiles {
        if !group.is_empty() && size + tile.0.len() > MAX_UPDATE_DATA {
            out.extend(update(std::mem::take(&mut group)));
            size = 4;
        }
        size += tile.0.len();
        group.push(tile);
    }
    if !group.is_empty() {
        out.extend(update(group));
    }
    out
}

/// One fast-path update PDU (§2.2.9.1.2) with TS_UPDATE_BITMAP_DATA of the tiles.
fn update(tiles: Vec<Tile>) -> Option<Vec<u8>> {
    let count = u16::try_from(tiles.len()).ok()?;
    let mut data = vec![0; 4];
    BitmapUpdateData::encode_header(count, &mut WriteCursor::new(&mut data)).ok()?;
    for t in tiles {
        data.extend(t.0);
    }
    let pdu = FastPathUpdatePdu {
        fragmentation: Fragmentation::Single,
        update_code: UpdateCode::Bitmap,
        compression_flags: None,
        compression_type: None,
        data: &data,
    };
    let header = FastPathHeader::new(EncryptionFlags::empty(), pdu.size());
    let mut out = vec![0; header.size() + pdu.size()];
    let mut cursor = WriteCursor::new(&mut out);
    header.encode(&mut cursor).ok()?;
    pdu.encode(&mut cursor).ok()?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironrdp_core::{decode_cursor, ReadCursor};

    /// The tiles of a 16-bit session ([MS-RDPBCGR] §2.2.1.3.2: the Windows viewer's depth) come
    /// out as RLE bitmaps of 16 bits per pixel that IronRDP decodes to the captured picture in
    /// RGB565, bottom row first, with the right edge's padding cut by the rectangle.
    #[test]
    fn a_sixteen_bit_session_gets_rle_tiles_of_the_picture() {
        rle_tiles(false);
    }

    /// A viewer with NO_BITMAP_COMPRESSION_HDR (a meeting's MCU) gets the same tiles without
    /// their TS_CD_HEADER (observed in the lab: with the header the MCU passed on no picture).
    #[test]
    fn the_compression_header_is_left_out_when_the_viewer_asks() {
        rle_tiles(true);
    }

    fn rle_tiles(bare: bool) {
        let (w, h) = (70u16, 10u16);
        let stride = usize::from(w) * 4 + 8;
        let mut px = vec![0u8; stride * usize::from(h)];
        for y in 0..usize::from(h) {
            for x in 0..usize::from(w) {
                let o = y * stride + x * 4;
                px[o..o + 4].copy_from_slice(&[(x * 3) as u8, (y * 20) as u8, 200, 0]);
            }
        }
        let mut screen = Screen::new(w, h);
        screen.set_depth(Depth::Bpp16);
        screen.set_bare(bare);
        let pdus = screen.frame(&px, w, h, stride, Format::Bgrx).unwrap();
        let mut seen = 0;
        for pdu in &pdus {
            let mut c = ReadCursor::new(pdu);
            let _header: FastPathHeader = decode_cursor(&mut c).unwrap();
            let update: FastPathUpdatePdu<'_> = decode_cursor(&mut c).unwrap();
            let bitmaps: BitmapUpdateData<'_> = ironrdp_core::decode(update.data).unwrap();
            for b in bitmaps.rectangles {
                assert_eq!(b.bits_per_pixel, 16);
                assert_eq!(b.compressed_data_header.is_none(), bare);
                assert_eq!(
                    b.compression_flags
                        .contains(Compression::NO_BITMAP_COMPRESSION_HDR),
                    bare
                );
                let mut out = Vec::new();
                ironrdp_graphics::rle::decompress_16_bpp(
                    b.bitmap_data,
                    &mut out,
                    usize::from(b.width),
                    usize::from(b.height),
                )
                .unwrap();
                let r = &b.rectangle;
                for y in r.top..=r.bottom {
                    for x in r.left..=r.right {
                        let row = usize::from(b.height) - 1 - usize::from(y - r.top);
                        let o = (row * usize::from(b.width) + usize::from(x - r.left)) * 2;
                        let got = u16::from_le_bytes([out[o], out[o + 1]]);
                        let want = Depth::Bpp16.pack(200, (y * 20) as u8, (x * 3) as u8);
                        assert_eq!(u32::from(got), want, "pixel {x},{y}");
                        seen += 1;
                    }
                }
            }
        }
        assert_eq!(seen, usize::from(w) * usize::from(h));
    }
}
