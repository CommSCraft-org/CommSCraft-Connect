//! Video adapter through the system's FFmpeg (function 28): camera capture over
//! V4L2 on Linux and DirectShow on Windows (libavdevice), the desktop through GDI on Windows, H.264 encoding for H.264 UC (libx264 in constrained baseline, no B frames,
//! SPS/PPS before every IDR, IDR on request) and H.264 decoding, all frames as planar YUV 4:2:0.
//!
//! The protocol side (RTP payload, PACSI, stream layout) is `commscraft-h264uc`; this crate only
//! turns pictures into Annex B access units and back.
//!
//! Security by design: decoder input is bounded (an access unit above [`MAX_ACCESS_UNIT`], the
//! limit of `commscraft-h264uc`, is refused before FFmpeg sees it); picture sizes are bounded –
//! the decoder refuses pictures above [`MAX_PIXELS`] before it allocates them; plane accesses are checked against the plane count, because the binding
//! panics on an out-of-range plane; every FFmpeg error is returned, never unwrapped.
//! A decoder on the GPU keeps these limits and moves to the CPU for good when input or driver keep
//! failing or the picture size keeps changing: a hostile stream cannot keep working on the driver.
//!
//! The GPU paths (VA-API, DMA-BUF surfaces for the window) are Linux only; elsewhere the CPU
//! encodes and decodes (`no_hw` stands in for `hw`).

#![warn(missing_docs)]

#[cfg(target_os = "linux")]
use std::os::fd::OwnedFd;

use ffmpeg_next as ff;

// The platform's part: VA-API on Linux, the stand-in without a GPU path elsewhere.
#[cfg(target_os = "linux")]
mod hw;
#[cfg(not(target_os = "linux"))]
mod no_hw;
#[cfg(not(target_os = "linux"))]
use no_hw as hw;
pub mod opus;
// Cameras on Windows (DirectShow); its name checks are tested everywhere.
#[cfg(any(windows, test))]
mod dshow;
// The desktop on Windows (GDI).
#[cfg(windows)]
mod gdigrab;
#[cfg(windows)]
pub use gdigrab::ScreenGrab;
pub use hw::set_device as set_vaapi_device;

/// Largest access unit handed to the decoder (as `commscraft-h264uc`).
pub const MAX_ACCESS_UNIT: usize = 2 * 1024 * 1024;
/// Largest picture accepted (design: 1920 × 1088).
pub const MAX_WIDTH: u32 = 1920;
/// See [`MAX_WIDTH`].
pub const MAX_HEIGHT: u32 = 1088;
/// Largest picture the decoder accepts, in pixels.
pub const MAX_PIXELS: u64 = MAX_WIDTH as u64 * MAX_HEIGHT as u64;

/// Why a codec or a window could not be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// FFmpeg reported an error (its message).
    Ffmpeg(String),
    /// No usable H.264 encoder in the system's FFmpeg.
    NoEncoder,
    /// No usable decoder in the system's FFmpeg.
    NoDecoder,
    /// No usable GPU encoder (VA-API device, surface pool or upload failed).
    NoHardware(String),
    /// No window for the picture (no XVideo, no X server).
    NoDisplay(String),
    /// The camera or its V4L2 input format is not available.
    NoCamera(String),
    /// A size or rate outside the supported range.
    BadParameter(&'static str),
    /// Input beyond a bound (an access unit, an audio payload).
    TooLarge,
}

impl From<ff::Error> for Error {
    fn from(e: ff::Error) -> Error {
        Error::Ffmpeg(e.to_string())
    }
}

/// Initialises FFmpeg once (codecs and devices).
pub fn init() -> Result<(), Error> {
    ff::init()?;
    ff::device::register_all();
    Ok(())
}

/// A picture in planar YUV 4:2:0 (I420): Y plane `width × height`, then U and V planes of
/// `(width/2) × (height/2)`, without padding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picture {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// The three planes.
    pub data: Vec<u8>,
}

impl Picture {
    /// The size of an I420 picture.
    pub fn i420_len(width: u32, height: u32) -> usize {
        let (w, h) = (width as usize, height as usize);
        w * h + 2 * (w / 2) * (h / 2)
    }

    /// A uniformly coloured picture (tests, placeholder before the camera starts).
    pub fn filled(width: u32, height: u32, y: u8, u: u8, v: u8) -> Picture {
        let (w, h) = (width as usize, height as usize);
        let mut data = vec![y; w * h];
        data.extend(std::iter::repeat_n(u, (w / 2) * (h / 2)));
        data.extend(std::iter::repeat_n(v, (w / 2) * (h / 2)));
        Picture {
            width,
            height,
            data,
        }
    }
}

fn check_size(width: u32, height: u32) -> Result<(), Error> {
    if width < 16
        || height < 16
        || width > MAX_WIDTH
        || height > MAX_HEIGHT
        || !width.is_multiple_of(2)
        || !height.is_multiple_of(2)
    {
        return Err(Error::BadParameter("picture size"));
    }
    Ok(())
}

/// Copies an I420 picture into an FFmpeg frame (row by row: the frame has a line stride).
fn to_frame(p: &Picture) -> Result<ff::frame::Video, Error> {
    check_size(p.width, p.height)?;
    if p.data.len() != Picture::i420_len(p.width, p.height) {
        return Err(Error::BadParameter("picture data"));
    }
    let mut f = ff::frame::Video::new(ff::format::Pixel::YUV420P, p.width, p.height);
    if f.planes() < 3 {
        return Err(Error::Ffmpeg("frame without three planes".into()));
    }
    let (w, h) = (p.width as usize, p.height as usize);
    let mut src = p.data.as_slice();
    for (plane, (pw, ph)) in [(w, h), (w / 2, h / 2), (w / 2, h / 2)]
        .into_iter()
        .enumerate()
    {
        let stride = f.stride(plane);
        let dst = f.data_mut(plane);
        for row in 0..ph {
            let (line, rest) = src
                .split_at_checked(pw)
                .ok_or(Error::BadParameter("picture data"))?;
            src = rest;
            dst.get_mut(row * stride..row * stride + pw)
                .ok_or(Error::Ffmpeg("frame smaller than the picture".into()))?
                .copy_from_slice(line);
        }
    }
    Ok(f)
}

/// Copies a YUV 4:2:0 FFmpeg frame into a packed picture.
fn from_frame(f: &ff::frame::Video) -> Result<Picture, Error> {
    if f.format() != ff::format::Pixel::YUV420P || f.planes() < 3 {
        return Err(Error::Ffmpeg("unexpected frame format".into()));
    }
    let (width, height) = (f.width(), f.height());
    check_size(width, height)?;
    let (w, h) = (width as usize, height as usize);
    let mut data = Vec::with_capacity(Picture::i420_len(width, height));
    for (plane, (pw, ph)) in [(w, h), (w / 2, h / 2), (w / 2, h / 2)]
        .into_iter()
        .enumerate()
    {
        let stride = f.stride(plane);
        let src = f.data(plane);
        for row in 0..ph {
            let line = src
                .get(row * stride..row * stride + pw)
                .ok_or(Error::Ffmpeg("frame smaller than its size".into()))?;
            data.extend_from_slice(line);
        }
    }
    Ok(Picture {
        width,
        height,
        data,
    })
}

/// Copies an NV12 frame (what a VA-API surface downloads to) into a packed I420 picture.
#[cfg(any(target_os = "linux", test))]
fn from_nv12(f: &ff::frame::Video) -> Result<Picture, Error> {
    if f.format() != ff::format::Pixel::NV12 || f.planes() < 2 {
        return Err(Error::Ffmpeg("unexpected frame format".into()));
    }
    let (width, height) = (f.width(), f.height());
    check_size(width, height)?;
    let (w, h) = (width as usize, height as usize);
    let mut data = Vec::with_capacity(Picture::i420_len(width, height));
    let (stride, src) = (f.stride(0), f.data(0));
    for row in 0..h {
        let line = src
            .get(row * stride..row * stride + w)
            .ok_or(Error::Ffmpeg("frame smaller than its size".into()))?;
        data.extend_from_slice(line);
    }
    let (stride, src) = (f.stride(1), f.data(1));
    for offset in [0, 1] {
        for row in 0..h / 2 {
            let line = src
                .get(row * stride..row * stride + w)
                .ok_or(Error::Ffmpeg("frame smaller than its size".into()))?;
            data.extend(line.iter().skip(offset).step_by(2));
        }
    }
    Ok(Picture {
        width,
        height,
        data,
    })
}

/// The video codecs of this adapter: H.264 (for H.264 UC and SfB) and the royalty-free VP9 and
/// AV1 between CommSCraft peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VideoCodec {
    /// H.264.
    H264,
    /// VP9.
    Vp9,
    /// AV1.
    Av1,
}

impl VideoCodec {
    /// The GPU encoder (VA-API).
    fn vaapi_encoder(self) -> &'static str {
        match self {
            VideoCodec::H264 => "h264_vaapi",
            VideoCodec::Vp9 => "vp9_vaapi",
            VideoCodec::Av1 => "av1_vaapi",
        }
    }

    /// The CPU encoders in our order (the fastest real-time one first).
    fn software_encoders(self) -> &'static [&'static str] {
        match self {
            // OpenH264 (BSD) where FFmpeg is built without GPL parts, as in the AppImage and on
            // Windows; Windows' own encoder through Media Foundation (only there) last: its
            // software encoder holds back four pictures whatever it is told (measured on the CI
            // runner: the first access unit after the fifth picture, also in its low-latency mode).
            VideoCodec::H264 => &["libx264", "libopenh264", "h264_mf"],
            VideoCodec::Vp9 => &["libvpx-vp9"],
            VideoCodec::Av1 => &["libsvtav1", "libaom-av1", "librav1e"],
        }
    }

    /// The decoders: FFmpeg's own (with its VA-API path) first, dav1d for AV1 on the CPU.
    fn decoders(self, hardware: bool) -> &'static [&'static str] {
        match (self, hardware) {
            (VideoCodec::H264, _) => &["h264"],
            (VideoCodec::Vp9, _) => &["vp9", "libvpx-vp9"],
            (VideoCodec::Av1, true) => &["av1", "libdav1d"],
            (VideoCodec::Av1, false) => &["libdav1d", "av1", "libaom-av1"],
        }
    }
}

impl VideoCodec {
    /// The name on a helper's command line.
    pub fn arg(self) -> &'static str {
        match self {
            VideoCodec::H264 => "h264",
            VideoCodec::Vp9 => "vp9",
            VideoCodec::Av1 => "av1",
        }
    }

    /// Back from [`VideoCodec::arg`]; anything else is H.264.
    pub fn from_arg(s: &str) -> VideoCodec {
        match s {
            "vp9" => VideoCodec::Vp9,
            "av1" => VideoCodec::Av1,
            _ => VideoCodec::H264,
        }
    }
}

/// Whether this FFmpeg can encode and decode the codec on the CPU (the GPU is tried first
/// where asked, and falls back to the CPU).
pub fn video_codec_available(codec: VideoCodec) -> bool {
    codec
        .software_encoders()
        .iter()
        .any(|n| ff::encoder::find_by_name(n).is_some())
        && codec
            .decoders(false)
            .iter()
            .any(|n| ff::decoder::find_by_name(n).is_some())
}

/// Whether a shared screen can go in AV1 with screen content tools: SVT-AV1 to encode and an
/// AV1 decoder (libaom and rav1e have no such tools in real time and overshoot their rate).
pub fn screen_av1_available() -> bool {
    ff::encoder::find_by_name("libsvtav1").is_some() && video_codec_available(VideoCodec::Av1)
}

/// Encoder settings for one H.264 UC layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncoderConfig {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// Frames per second (the frame rate table of MS-H264PF: 7.5 … 60; whole numbers here).
    pub fps: u32,
    /// Target bit rate in bits per second.
    pub bitrate: u32,
    /// Distance between IDR pictures in frames (besides those requested).
    pub idr_interval: u32,
    /// Try the GPU first (VA-API); without usable hardware libx264 is used.
    pub hardware: bool,
    /// Screen content (text, lines, flat areas): SVT-AV1 with its screen content tools
    /// (palette, intra block copy), on the CPU even when `hardware` (the GPU's AV1 encoders
    /// have no such tools).
    pub screen: bool,
}

/// Where video is encoded or decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// On the CPU (libx264, FFmpeg's H.264 decoder).
    Software,
    /// On the GPU through VA-API.
    Vaapi,
}

enum Path {
    Software,
    Vaapi {
        frames: hw::VaapiFrames,
        to_nv12: ff::software::scaling::Context,
    },
}

/// H.264 encoder (libx264 through FFmpeg): constrained baseline profile (PL-03: the CB bit
/// of the layer description), no B frames, zero latency, Annex B with SPS/PPS repeated before
/// every IDR so a receiver can start at any IDR.
pub struct Encoder {
    enc: ff::encoder::Video,
    codec: VideoCodec,
    config: EncoderConfig,
    pts: i64,
    path: Path,
}

impl Encoder {
    /// An H.264 encoder (H.264 UC).
    pub fn new(config: EncoderConfig) -> Result<Encoder, Error> {
        Encoder::for_codec(VideoCodec::H264, config)
    }

    /// An encoder of `codec`: the GPU first if asked, otherwise (or if that fails) the CPU –
    /// libvpx for VP9, SVT-AV1, libaom or rav1e for AV1, all set for real time without
    /// look-ahead or B frames; a picture marked I becomes a key frame.
    pub fn for_codec(codec: VideoCodec, config: EncoderConfig) -> Result<Encoder, Error> {
        check_size(config.width, config.height)?;
        if !(5..=60).contains(&config.fps)
            || !(32_000..=8_000_000).contains(&config.bitrate)
            || !(1..=600).contains(&config.idr_interval)
        {
            return Err(Error::BadParameter("encoder settings"));
        }
        // A screen in AV1 on the CPU when SVT-AV1 is there: its screen content tools beat the
        // GPU's encoder (without it the GPU first, as for the camera).
        let svt_screen = config.screen && codec == VideoCodec::Av1 && screen_av1_available();
        if config.hardware && !svt_screen {
            // The GPU if it works, otherwise the CPU – never no video.
            if let Ok(e) = Encoder::new_vaapi(codec, config) {
                return Ok(e);
            }
        }
        let mut last = Error::NoEncoder;
        for name in codec.software_encoders() {
            match Encoder::new_software(codec, name, config) {
                Ok(e) => return Ok(e),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// An encoder on the CPU, set for real time (no look-ahead, no B frames); H.264 in
    /// constrained baseline with SPS/PPS before every IDR in Annex B.
    fn new_software(
        codec: VideoCodec,
        name: &str,
        config: EncoderConfig,
    ) -> Result<Encoder, Error> {
        let ffc = ff::encoder::find_by_name(name).ok_or(Error::NoEncoder)?;
        let mut enc = ff::codec::context::Context::new_with_codec(ffc)
            .encoder()
            .video()?;
        enc.set_width(config.width);
        enc.set_height(config.height);
        enc.set_format(ff::format::Pixel::YUV420P);
        let fps = i32::try_from(config.fps).map_err(|_| Error::BadParameter("fps"))?;
        enc.set_time_base((1, fps));
        enc.set_frame_rate(Some((fps, 1)));
        enc.set_bit_rate(config.bitrate as usize);
        enc.set_max_b_frames(0);
        enc.set_gop(config.idr_interval);
        let mut opts = ff::Dictionary::new();
        match name {
            "libx264" => {
                opts.set("profile", "baseline");
                opts.set("preset", "veryfast");
                opts.set("tune", "zerolatency");
                // A requested I picture becomes an IDR (key frame requests of the receiver).
                opts.set("forced-idr", "1");
                opts.set("x264-params", "repeat-headers=1:annexb=1:aud=0");
            }
            "libopenh264" => {
                // OpenH264 writes Annex B with SPS/PPS before every IDR, and makes a requested
                // I picture an IDR, on its own. CAVLC without B frames is constrained baseline
                // (OpenH264 takes no profile number from FFmpeg). It keeps the bit rate only
                // when it may skip a picture, which a receiver shows as a short freeze.
                opts.set("rc_mode", "bitrate");
                opts.set("allow_skip_frames", "1");
                opts.set("coder", "cavlc");
            }
            "h264_mf" => {
                // Windows' H.264 encoder: baseline (FFmpeg asks for it unless another profile
                // is set), constant rate, the video conference scenario, low latency (one
                // access unit per picture; it still holds back a few pictures at the start,
                // four to six by machine, measured); a requested I picture becomes a key frame.
                opts.set("flags", "+low_delay");
                opts.set("rate_control", "cbr");
                opts.set("scenario", "video_conference");
            }
            "libvpx-vp9" => {
                opts.set("deadline", "realtime");
                opts.set("cpu-used", "8");
                opts.set("lag-in-frames", "0");
                opts.set("row-mt", "1");
                opts.set("error-resilient", "1");
            }
            "libsvtav1" => {
                // Low-delay prediction structure needs constant bit rate (SVT-AV1 refuses it
                // otherwise); no look-ahead then. A screen: preset 10 with the screen content
                // tools (`scm=1`): on 1080p text about a quarter of H.264's bit rate for a
                // better picture, still far above real time (measured, see the protocol
                // evidence).
                let (preset, params) = if config.screen {
                    ("10", "pred-struct=1:rc=2:scm=1")
                } else {
                    ("12", "pred-struct=1:rc=2")
                };
                opts.set("preset", preset);
                opts.set("svtav1-params", params);
            }
            "libaom-av1" => {
                opts.set("usage", "realtime");
                opts.set("cpu-used", "8");
                opts.set("lag-in-frames", "0");
                opts.set("row-mt", "1");
            }
            "librav1e" => {
                opts.set("speed", "10");
                opts.set("rav1e-params", "low_latency=true");
            }
            _ => {}
        }
        let enc = enc.open_as_with(ffc, opts)?;
        Ok(Encoder {
            enc,
            codec,
            config,
            pts: 0,
            path: Path::Software,
        })
    }

    /// The codec this encoder writes.
    pub fn codec(&self) -> VideoCodec {
        self.codec
    }

    /// `h264_vaapi` with a VA-API surface pool: constrained baseline, no B frames, the
    /// same rate and IDR settings as the software path; SPS/PPS come with every IDR.
    fn new_vaapi(codec_id: VideoCodec, config: EncoderConfig) -> Result<Encoder, Error> {
        let codec = ff::encoder::find_by_name(codec_id.vaapi_encoder()).ok_or(Error::NoEncoder)?;
        let frames = hw::VaapiFrames::new(config.width, config.height)?;
        let mut ctx = ff::codec::context::Context::new_with_codec(codec);
        frames.attach(&mut ctx)?;
        let mut enc = ctx.encoder().video()?;
        enc.set_width(config.width);
        enc.set_height(config.height);
        enc.set_format(ff::format::Pixel::VAAPI);
        let fps = i32::try_from(config.fps).map_err(|_| Error::BadParameter("fps"))?;
        enc.set_time_base((1, fps));
        enc.set_frame_rate(Some((fps, 1)));
        enc.set_bit_rate(config.bitrate as usize);
        enc.set_max_b_frames(0);
        enc.set_gop(config.idr_interval);
        let mut opts = ff::Dictionary::new();
        if codec_id == VideoCodec::H264 {
            opts.set("profile", "constrained_baseline");
            opts.set("aud", "0");
        }
        let enc = enc.open_as_with(codec, opts)?;
        let to_nv12 = ff::software::scaling::Context::get(
            ff::format::Pixel::YUV420P,
            config.width,
            config.height,
            ff::format::Pixel::NV12,
            config.width,
            config.height,
            ff::software::scaling::Flags::BILINEAR,
        )?;
        Ok(Encoder {
            enc,
            codec: codec_id,
            config,
            pts: 0,
            path: Path::Vaapi { frames, to_nv12 },
        })
    }

    /// Whether the GPU or the CPU encodes.
    pub fn backend(&self) -> Backend {
        match self.path {
            Path::Software => Backend::Software,
            Path::Vaapi { .. } => Backend::Vaapi,
        }
    }

    /// The settings the encoder was opened with.
    pub fn config(&self) -> EncoderConfig {
        self.config
    }

    /// Encodes one picture; `idr` forces an IDR picture (a key frame request). Returns the
    /// access units that are ready (zero latency: normally exactly one).
    pub fn encode(&mut self, picture: &Picture, idr: bool) -> Result<Vec<Vec<u8>>, Error> {
        if picture.width != self.config.width || picture.height != self.config.height {
            return Err(Error::BadParameter("picture size differs from the encoder"));
        }
        let mut frame = to_frame(picture)?;
        frame.set_pts(Some(self.pts));
        self.pts += 1;
        if let Path::Vaapi { frames, to_nv12 } = &mut self.path {
            let mut nv12 = ff::frame::Video::empty();
            to_nv12.run(&frame, &mut nv12)?;
            nv12.set_pts(frame.pts());
            frame = frames.upload(&nv12)?;
        }
        if idr {
            frame.set_kind(ff::picture::Type::I);
        }
        self.enc.send_frame(&frame)?;
        let mut out = Vec::new();
        let mut packet = ff::Packet::empty();
        while self.enc.receive_packet(&mut packet).is_ok() {
            if let Some(d) = packet.data() {
                out.push(d.to_vec());
            }
        }
        Ok(out)
    }
}

/// DRM format codes (drm_fourcc.h).
#[cfg(target_os = "linux")]
const DRM_NV12: u32 = u32::from_le_bytes(*b"NV12");
#[cfg(target_os = "linux")]
const DRM_R8: u32 = u32::from_le_bytes(*b"R8  ");
#[cfg(target_os = "linux")]
const DRM_GR88: u32 = u32::from_le_bytes(*b"GR88");

/// One plane of a [`DmaBuf`].
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct DmaBufPlane {
    /// The buffer.
    pub fd: OwnedFd,
    /// Where the plane starts (bytes).
    pub offset: u32,
    /// Bytes per row.
    pub stride: u32,
}

/// A decoded picture in GPU memory, for a window that shows it without copying.
#[cfg(target_os = "linux")]
pub struct DmaBuf {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// DRM format code.
    pub fourcc: u32,
    /// DRM format modifier.
    pub modifier: u64,
    /// The planes.
    pub planes: Vec<DmaBufPlane>,
    /// Keeps the surface from being reused while the picture is in use.
    _mapped: ff::frame::Video,
}

#[cfg(target_os = "linux")]
impl DmaBuf {
    fn new(
        width: u32,
        height: u32,
        fourcc: u32,
        modifier: u64,
        planes: Vec<DmaBufPlane>,
        mapped: ff::frame::Video,
    ) -> DmaBuf {
        DmaBuf {
            width,
            height,
            fourcc,
            modifier,
            planes,
            _mapped: mapped,
        }
    }
}

/// A decoded picture.
pub enum Decoded {
    /// In memory.
    Picture(Picture),
    /// In GPU memory.
    #[cfg(target_os = "linux")]
    Surface(DmaBuf),
}

impl Decoded {
    /// The picture in memory, if it is one.
    fn picture(self) -> Option<Picture> {
        match self {
            Decoded::Picture(p) => Some(p),
            #[cfg(target_os = "linux")]
            Decoded::Surface(_) => None,
        }
    }
}

/// Failed access units before a GPU decoder moves to the CPU (design: a stream that starts between
/// two IDR pictures or loses packets fails a few times without any hardware problem).
const MAX_GPU_ERRORS: u32 = 16;
/// Picture size changes before a GPU decoder moves to the CPU (design: each one rebuilds surfaces
/// in the driver; a call changes size now and then, not all the time).
const MAX_GPU_RESIZES: u32 = 32;

fn open_decoder(codec_id: VideoCodec, hardware: bool) -> Result<ff::decoder::Video, Error> {
    let mut last = Error::NoDecoder;
    for name in codec_id.decoders(hardware) {
        let Some(codec) = ff::decoder::find_by_name(name) else {
            continue;
        };
        match open_decoder_as(codec, hardware) {
            Ok(d) => return Ok(d),
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn open_decoder_as(codec: ff::Codec, hardware: bool) -> Result<ff::decoder::Video, Error> {
    // Issue #93: FFmpeg itself refuses pictures above our size before it allocates them
    // (AVCodecContext.max_pixels); the check of the decoded frame alone comes too late.
    let mut opts = ff::Dictionary::new();
    opts.set("max_pixels", &MAX_PIXELS.to_string());
    let mut ctx = ff::codec::context::Context::new_with_codec(codec);
    if hardware {
        hw::attach_decoder_device(&mut ctx)?;
        // Pictures on their way to the window keep their surfaces.
        opts.set("extra_hw_frames", "6");
    }
    Ok(ctx.decoder().open_as_with(codec, opts)?.video()?)
}

/// H.264 decoder (FFmpeg's own `h264` decoder, on the GPU through its VA-API path if wanted).
pub struct Decoder {
    dec: ff::decoder::Video,
    codec: VideoCodec,
    /// The context has a VA-API device.
    gpu: bool,
    backend: Backend,
    errors: u32,
    resizes: u32,
    size: Option<(u32, u32)>,
}

impl Decoder {
    /// A decoder on the CPU.
    pub fn new() -> Result<Decoder, Error> {
        Decoder::with_hardware(false)
    }

    /// A decoder on the GPU if `hardware` is set and a device works, otherwise on the CPU.
    pub fn with_hardware(hardware: bool) -> Result<Decoder, Error> {
        Decoder::for_codec(VideoCodec::H264, hardware)
    }

    /// A decoder of `codec` (frames as the RTP payload hands them on: H.264 Annex B access
    /// units, VP9 frames, AV1 temporal units), on the GPU if `hardware` and a device works.
    pub fn for_codec(codec: VideoCodec, hardware: bool) -> Result<Decoder, Error> {
        let (dec, gpu) = match open_decoder(codec, hardware) {
            Ok(dec) => (dec, hardware),
            Err(_) if hardware => (open_decoder(codec, false)?, false),
            Err(e) => return Err(e),
        };
        Ok(Decoder {
            dec,
            codec,
            gpu,
            backend: Backend::Software,
            errors: 0,
            resizes: 0,
            size: None,
        })
    }

    /// Where the last picture was decoded (FFmpeg also uses the CPU for a stream the device
    /// cannot decode).
    pub fn backend(&self) -> Backend {
        self.backend
    }

    /// Decodes one Annex B access unit; returns the pictures that became ready, in memory.
    /// Pictures in another pixel format than YUV 4:2:0 or above the size limit are refused.
    pub fn decode(&mut self, access_unit: &[u8]) -> Result<Vec<Picture>, Error> {
        let decoded = self.decode_as(access_unit, false)?;
        Ok(decoded.into_iter().filter_map(Decoded::picture).collect())
    }

    /// Like [`Decoder::decode`], but pictures on the GPU stay there where that works.
    pub fn decode_to_surfaces(&mut self, access_unit: &[u8]) -> Result<Vec<Decoded>, Error> {
        self.decode_as(access_unit, true)
    }

    fn decode_as(&mut self, access_unit: &[u8], surfaces: bool) -> Result<Vec<Decoded>, Error> {
        if access_unit.len() > MAX_ACCESS_UNIT {
            return Err(Error::TooLarge);
        }
        let result = self.decode_checked(access_unit, surfaces);
        if self.gpu {
            if result.is_err() {
                self.errors = self.errors.saturating_add(1);
            }
            if self.errors >= MAX_GPU_ERRORS || self.resizes >= MAX_GPU_RESIZES {
                self.use_cpu()?;
            }
        }
        result
    }

    /// The CPU from here on; it starts with the stream's next IDR picture.
    fn use_cpu(&mut self) -> Result<(), Error> {
        self.dec = open_decoder(self.codec, false)?;
        self.gpu = false;
        self.backend = Backend::Software;
        Ok(())
    }

    fn decode_checked(
        &mut self,
        access_unit: &[u8],
        surfaces: bool,
    ) -> Result<Vec<Decoded>, Error> {
        // Without a GPU path there are no surfaces to keep.
        #[cfg(not(target_os = "linux"))]
        let _ = surfaces;
        self.dec.send_packet(&ff::Packet::copy(access_unit))?;
        let mut out = Vec::new();
        let mut frame = ff::frame::Video::empty();
        while self.dec.receive_frame(&mut frame).is_ok() {
            let (width, height) = (frame.width(), frame.height());
            check_size(width, height)?;
            if self.size.is_some_and(|s| s != (width, height)) {
                self.resizes = self.resizes.saturating_add(1);
            }
            self.size = Some((width, height));
            #[cfg(target_os = "linux")]
            if frame.format() == ff::format::Pixel::VAAPI {
                self.backend = Backend::Vaapi;
                // A surface that cannot be mapped is still a picture, through the copy.
                let surface = surfaces.then(|| hw::map_dmabuf(&frame).ok()).flatten();
                out.push(match surface {
                    Some(s) => Decoded::Surface(s),
                    None => Decoded::Picture(from_nv12(&hw::download(&frame)?)?),
                });
                continue;
            }
            self.backend = Backend::Software;
            out.push(Decoded::Picture(from_frame(&frame)?));
        }
        Ok(out)
    }
}

/// A camera opened over V4L2 (Linux) or DirectShow (Windows) through libavdevice, delivering
/// I420 pictures.
pub struct Camera {
    /// Always `Some` until dropped (taken there, so that it is closed under the DirectShow lock).
    input: Option<ff::format::context::Input>,
    stream: usize,
    decoder: ff::decoder::Video,
    scaler: Option<ff::software::scaling::Context>,
    width: u32,
    height: u32,
}

impl Camera {
    /// Opens `device` (the `path` of a [`CameraDevice`]: `/dev/videoN` on Linux, the camera's
    /// name on Windows) with the given size and rate in its uncompressed YUYV format (no JPEG
    /// decoding of untrusted camera data needed).
    pub fn open(device: &str, width: u32, height: u32, fps: u32) -> Result<Camera, Error> {
        check_size(width, height)?;
        if !(5..=60).contains(&fps) {
            return Err(Error::BadParameter("fps"));
        }
        let mut opts = ff::Dictionary::new();
        opts.set("video_size", &format!("{width}x{height}"));
        opts.set("framerate", &fps.to_string());
        #[cfg(windows)]
        let (url, input_name) = dshow::input(device, &mut opts)?;
        #[cfg(not(windows))]
        let (url, input_name) = v4l2_input(device, &mut opts)?;
        #[cfg(windows)]
        let _one = dshow::open_guard()
            .ok_or_else(|| Error::NoCamera("another camera is still being opened".into()))?;
        let (input, index, decoder) = open_device(input_name, &url, opts, Error::NoCamera)?;
        Ok(Camera {
            input: Some(input),
            stream: index,
            decoder,
            scaler: None,
            width,
            height,
        })
    }

    /// The next picture from the camera (blocks until the device delivers one).
    pub fn next_picture(&mut self) -> Result<Picture, Error> {
        let input = self
            .input
            .as_mut()
            .ok_or_else(|| Error::NoCamera("closed".into()))?;
        let raw = next_frame(input, self.stream, &mut self.decoder)?;
        if raw.width() != self.width || raw.height() != self.height {
            return Err(Error::NoCamera(format!(
                "the camera delivers {}x{}",
                raw.width(),
                raw.height()
            )));
        }
        let scaler = match &mut self.scaler {
            Some(s) => s,
            None => self.scaler.insert(ff::software::scaling::Context::get(
                raw.format(),
                self.width,
                self.height,
                ff::format::Pixel::YUV420P,
                self.width,
                self.height,
                ff::software::scaling::Flags::BILINEAR,
            )?),
        };
        let mut yuv = ff::frame::Video::empty();
        scaler.run(&raw, &mut yuv)?;
        from_frame(&yuv)
    }
}

impl Drop for Camera {
    /// FFmpeg's DirectShow input is closed under the same lock as it is opened (closing tears
    /// down its COM objects); if the lock does not come in time it is closed anyway, so a drop
    /// never hangs.
    fn drop(&mut self) {
        #[cfg(windows)]
        let _one = dshow::open_guard();
        drop(self.input.take());
    }
}

/// Opens the libavdevice input `input_name` at `url` with `opts`: the input, its video
/// stream's index and that stream's decoder; `fail` names what could not be opened.
fn open_device(
    input_name: &str,
    url: &str,
    opts: ff::Dictionary,
    fail: fn(String) -> Error,
) -> Result<(ff::format::context::Input, usize, ff::decoder::Video), Error> {
    let format = ff::device::input::video()
        .find(|f| f.name() == input_name)
        .ok_or_else(|| fail(format!("FFmpeg has no {input_name} input")))?;
    let input = match ff::format::open_with(&url, &format, opts) {
        Ok(ff::format::context::Context::Input(i)) => i,
        Ok(_) => return Err(fail("not an input".into())),
        Err(e) => return Err(fail(e.to_string())),
    };
    let stream = input
        .streams()
        .best(ff::media::Type::Video)
        .ok_or_else(|| fail("no video stream".into()))?;
    let index = stream.index();
    let decoder = ff::codec::context::Context::from_parameters(stream.parameters())?
        .decoder()
        .video()?;
    Ok((input, index, decoder))
}

/// The next decoded picture of a device's video stream (blocks until it delivers one). Only
/// "more input needed" reads on; any other decoder error is returned, so a device whose data
/// the decoder never takes ends with an error instead of reading for ever.
fn next_frame(
    input: &mut ff::format::context::Input,
    stream: usize,
    decoder: &mut ff::decoder::Video,
) -> Result<ff::frame::Video, Error> {
    loop {
        let mut packet = ff::Packet::empty();
        packet.read(input)?;
        if packet.stream() != stream {
            continue;
        }
        decoder.send_packet(&packet)?;
        let mut raw = ff::frame::Video::empty();
        match decoder.receive_frame(&mut raw) {
            Ok(()) => return Ok(raw),
            Err(ff::Error::Other { errno }) if errno == ff::util::error::EAGAIN => {}
            Err(e) => return Err(e.into()),
        }
    }
}

/// Whether a screen picture of `width` × `height` may be taken (a shared screen or window, the
/// desktop on Windows): up to four times [`MAX_WIDTH`] × [`MAX_HEIGHT`] (7680 × 4352).
pub fn screen_size_ok(width: u32, height: u32) -> bool {
    width > 0 && height > 0 && width <= MAX_WIDTH * 4 && height <= MAX_HEIGHT * 4
}

/// The V4L2 input for `device` (`/dev/videoN`): its URL and FFmpeg's name of the input; the
/// camera is asked for YUYV through `opts`.
#[cfg(not(windows))]
fn v4l2_input(device: &str, opts: &mut ff::Dictionary) -> Result<(String, &'static str), Error> {
    if !device.starts_with("/dev/video") || device.contains("..") {
        return Err(Error::BadParameter("camera device"));
    }
    opts.set("input_format", "yuyv422");
    Ok((device.to_string(), "video4linux2,v4l2"))
}

/// Scales I420 pictures to another size (swscale), e.g. to what a video source request allows.
pub struct Scaler {
    ctx: ff::software::scaling::Context,
    to: (u32, u32),
}

impl Scaler {
    /// A scaler from size `from` to size `to` (width, height).
    pub fn new(from: (u32, u32), to: (u32, u32)) -> Result<Scaler, Error> {
        check_size(from.0, from.1)?;
        check_size(to.0, to.1)?;
        let ctx = ff::software::scaling::Context::get(
            ff::format::Pixel::YUV420P,
            from.0,
            from.1,
            ff::format::Pixel::YUV420P,
            to.0,
            to.1,
            ff::software::scaling::Flags::BILINEAR,
        )?;
        Ok(Scaler { ctx, to })
    }

    /// The picture at the target size.
    pub fn scale(&mut self, picture: &Picture) -> Result<Picture, Error> {
        let src = to_frame(picture)?;
        let mut dst = ff::frame::Video::new(ff::format::Pixel::YUV420P, self.to.0, self.to.1);
        self.ctx.run(&src, &mut dst)?;
        from_frame(&dst)
    }
}

/// The layout of a packed frame from PipeWire: 4-byte RGB (screen) or YUYV 4:2:2 (a camera
/// through the camera portal, 2 bytes per pixel).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rgb4 {
    /// B, G, R and an unused byte.
    Bgrx,
    /// R, G, B and an unused byte.
    Rgbx,
    /// B, G, R, alpha.
    Bgra,
    /// R, G, B, alpha.
    Rgba,
    /// YUYV 4:2:2.
    Yuyv,
}

impl Rgb4 {
    /// Bytes per pixel.
    pub fn bytes(self) -> usize {
        match self {
            Rgb4::Yuyv => 2,
            _ => 4,
        }
    }
}

/// Converts 4-byte RGB screen frames (PipeWire, function 43) to I420 of a given size (swscale);
/// the source size may change between frames (a window being resized).
pub struct RgbConverter {
    ctx: Option<(ff::software::scaling::Context, (u32, u32, Rgb4))>,
    to: (u32, u32),
}

impl RgbConverter {
    /// A converter to I420 of size `to` (width, height).
    pub fn new(to: (u32, u32)) -> Result<RgbConverter, Error> {
        check_size(to.0, to.1)?;
        Ok(RgbConverter { ctx: None, to })
    }

    /// One frame (`stride` bytes per row) as I420 of the target size.
    pub fn convert(
        &mut self,
        width: u32,
        height: u32,
        stride: u32,
        layout: Rgb4,
        data: &[u8],
    ) -> Result<Picture, Error> {
        if !screen_size_ok(width, height)
            || (stride as usize) < (width as usize) * layout.bytes()
            || data.len() < (stride as usize) * (height as usize)
            || (layout == Rgb4::Yuyv && !width.is_multiple_of(2))
        {
            return Err(Error::BadParameter("screen frame"));
        }
        let pixel = match layout {
            Rgb4::Bgrx => ff::format::Pixel::BGRZ,
            Rgb4::Rgbx => ff::format::Pixel::RGBZ,
            Rgb4::Bgra => ff::format::Pixel::BGRA,
            Rgb4::Rgba => ff::format::Pixel::RGBA,
            Rgb4::Yuyv => ff::format::Pixel::YUYV422,
        };
        let key = (width, height, layout);
        if self.ctx.as_ref().is_none_or(|(_, k)| *k != key) {
            let c = ff::software::scaling::Context::get(
                pixel,
                width,
                height,
                ff::format::Pixel::YUV420P,
                self.to.0,
                self.to.1,
                ff::software::scaling::Flags::BILINEAR,
            )?;
            self.ctx = Some((c, key));
        }
        let mut src = ff::frame::Video::new(pixel, width, height);
        let line = (width as usize) * layout.bytes();
        let dst_stride = src.stride(0);
        {
            let plane = src.data_mut(0);
            for row in 0..height as usize {
                let from = data
                    .get(row * stride as usize..row * stride as usize + line)
                    .ok_or(Error::BadParameter("screen frame"))?;
                plane
                    .get_mut(row * dst_stride..row * dst_stride + line)
                    .ok_or(Error::BadParameter("screen frame"))?
                    .copy_from_slice(from);
            }
        }
        let mut dst = ff::frame::Video::new(ff::format::Pixel::YUV420P, self.to.0, self.to.1);
        if let Some((c, _)) = self.ctx.as_mut() {
            c.run(&src, &mut dst)?;
        }
        from_frame(&dst)
    }
}

#[cfg(test)]
mod tests;

/// A camera of the computer: what opens it and the name its maker gave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CameraDevice {
    /// What [`Camera::open`] takes: `/dev/videoN` on Linux, the camera's name on Windows.
    pub path: String,
    /// The USB interface's name (as the Windows client shows it, e.g. "… RGB Camera"), else the
    /// product, else the V4L2 name.
    pub label: String,
}

/// Most cameras listed (design).
const MAX_CAMERAS: usize = 16;
/// Longest camera name shown (design).
const MAX_CAMERA_LABEL: usize = 80;

/// The cameras the kernel lists (`/sys/class/video4linux`), one entry per camera: only the
/// first node of a device (`index` 0) delivers pictures, the others carry metadata. Infrared
/// cameras (face recognition; grey pictures only, no YUYV) are left out – recognised by the word
/// "IR" or "Infrared" in the name (inference: the kernel names no kind). On Windows the cameras
/// Windows lists (`dshow`).
pub fn cameras() -> Vec<CameraDevice> {
    #[cfg(windows)]
    return dshow::cameras();
    #[cfg(not(windows))]
    cameras_in(std::path::Path::new("/sys/class/video4linux"))
}

/// Whether a camera's name says it is an infrared camera.
fn infrared(label: &str) -> bool {
    label
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|w| w == "IR" || w.eq_ignore_ascii_case("infrared"))
}

#[cfg(any(not(windows), test))]
fn cameras_in(root: &std::path::Path) -> Vec<CameraDevice> {
    let read = |p: std::path::PathBuf| -> Option<String> {
        let text = std::fs::read_to_string(p).ok()?;
        let clean: String = text
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_CAMERA_LABEL)
            .collect::<String>()
            .trim()
            .to_string();
        (!clean.is_empty()).then_some(clean)
    };
    let Ok(dir) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut out: Vec<(u32, CameraDevice)> = dir
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            let n: u32 = name.strip_prefix("video")?.parse().ok()?;
            let p = e.path();
            if read(p.join("index")).as_deref() != Some("0") {
                return None;
            }
            let label = read(p.join("device").join("interface"))
                .or_else(|| read(p.join("device").join("..").join("product")))
                .or_else(|| read(p.join("name")))?;
            if infrared(&label) {
                return None;
            }
            Some((
                n,
                CameraDevice {
                    path: format!("/dev/video{n}"),
                    label,
                },
            ))
        })
        .collect();
    out.sort_by_key(|(n, _)| *n);
    out.into_iter().map(|(_, c)| c).take(MAX_CAMERAS).collect()
}
