//! Opus (RFC 6716) through the system's FFmpeg: `libopus` for encoding, `libopus` or FFmpeg's
//! own decoder for decoding. Mono, 20 ms frames at 48 kHz (the device side of the client); the
//! RTP payload format (RFC 7587) is a frame as it is, so the packet is the payload.
//!
//! Security by design: payloads above [`MAX_PAYLOAD`] never reach the decoder (RFC 6716 §3.4,
//! R5: at most 1275 octets per frame, so 20 ms in one packet stays below it); decoded frames
//! are bounded to [`FRAME`] samples; sample buffers are read through the byte view after
//! checking the plane count and format, because the binding panics on a wrong plane or sample
//! type; every FFmpeg error is returned.

use ffmpeg_next as ff;

use crate::Error;

/// The only rate this adapter runs at (FFmpeg's Opus decoders always deliver 48 kHz).
pub const RATE: u32 = 48_000;
/// Samples in one 20 ms frame at [`RATE`].
pub const FRAME: usize = 960;
/// Largest payload handed to the decoder.
pub const MAX_PAYLOAD: usize = 1500;
/// Our sending bit rate (design: speech in full band; RFC 7587 §3.1.1 names 28–40 kbit/s for
/// full-band speech).
pub const BITRATE: usize = 32_000;

/// Whether the system's FFmpeg can code Opus (an encoder and a decoder).
pub fn available() -> bool {
    ff::encoder::find_by_name("libopus").is_some()
        && (ff::decoder::find_by_name("libopus").is_some()
            || ff::decoder::find_by_name("opus").is_some())
}

/// Opus encoder: 20 ms of mono samples → one Opus packet.
pub struct OpusEncoder {
    enc: ff::encoder::Audio,
    pts: i64,
}

impl OpusEncoder {
    /// An Opus encoder (libopus; `NoEncoder` without it).
    pub fn new() -> Result<OpusEncoder, Error> {
        let codec = ff::encoder::find_by_name("libopus").ok_or(Error::NoEncoder)?;
        let mut enc = ff::codec::context::Context::new_with_codec(codec)
            .encoder()
            .audio()?;
        enc.set_rate(RATE as i32);
        enc.set_format(ff::format::Sample::I16(ff::format::sample::Type::Packed));
        enc.set_channel_layout(ff::ChannelLayout::MONO);
        enc.set_time_base((1, RATE as i32));
        enc.set_bit_rate(BITRATE);
        let mut opts = ff::Dictionary::new();
        // Speech, 20 ms frames (our ptime), a constant rate: with a variable one the sizes of
        // the encrypted packets let an observer guess phrases (RFC 6562 §3, §5: CBR SHOULD be
        // used; RFC 7587 §3.1.2), here also the forwarding unit of an end-to-end meeting.
        opts.set("application", "voip");
        opts.set("frame_duration", "20");
        opts.set("vbr", "off");
        let enc = enc.open_as_with(codec, opts)?;
        if enc.frame_size() as usize != FRAME {
            return Err(Error::BadParameter("opus frame size"));
        }
        Ok(OpusEncoder { enc, pts: 0 })
    }

    /// One frame of [`FRAME`] samples → the packet (empty while the encoder still fills its
    /// look-ahead).
    pub fn encode(&mut self, pcm: &[i16]) -> Result<Vec<u8>, Error> {
        if pcm.len() != FRAME {
            return Err(Error::BadParameter("opus frame"));
        }
        let mut frame = ff::frame::Audio::new(
            ff::format::Sample::I16(ff::format::sample::Type::Packed),
            FRAME,
            ff::ChannelLayout::MONO,
        );
        frame.set_rate(RATE);
        frame.set_pts(Some(self.pts));
        self.pts += FRAME as i64;
        if frame.planes() < 1 {
            return Err(Error::BadParameter("opus frame"));
        }
        let bytes: Vec<u8> = pcm.iter().flat_map(|s| s.to_le_bytes()).collect();
        let dst = frame.data_mut(0);
        dst.get_mut(..bytes.len())
            .ok_or(Error::BadParameter("opus frame"))?
            .copy_from_slice(&bytes);
        self.enc.send_frame(&frame)?;
        let mut packet = ff::Packet::empty();
        match self.enc.receive_packet(&mut packet) {
            Ok(()) => Ok(packet.data().map(<[u8]>::to_vec).unwrap_or_default()),
            Err(ff::Error::Other { errno }) if errno == ff::util::error::EAGAIN => Ok(Vec::new()),
            Err(e) => Err(e.into()),
        }
    }
}

/// Opus decoder: one packet → 20 ms of mono samples at 48 kHz.
pub struct OpusDecoder {
    dec: ff::decoder::Audio,
}

impl OpusDecoder {
    /// An Opus decoder: libopus, else FFmpeg's own; `NoDecoder` without both.
    pub fn new() -> Result<OpusDecoder, Error> {
        let codec = ff::decoder::find_by_name("libopus")
            .or_else(|| ff::decoder::find_by_name("opus"))
            .ok_or(Error::NoDecoder)?;
        // Without a channel count the decoders deliver stereo (RFC 7587 §7: the rtpmap always
        // names two channels); `decode` takes the first channel.
        let dec = ff::codec::context::Context::new_with_codec(codec)
            .decoder()
            .audio()?;
        Ok(OpusDecoder { dec })
    }

    /// One packet → up to [`FRAME`] samples (mono, 48 kHz). A wrong or oversized packet is an
    /// error; the caller conceals the frame.
    pub fn decode(&mut self, payload: &[u8]) -> Result<Vec<i16>, Error> {
        if payload.is_empty() || payload.len() > MAX_PAYLOAD {
            return Err(Error::TooLarge);
        }
        let packet = ff::Packet::copy(payload);
        self.dec.send_packet(&packet)?;
        let mut frame = ff::frame::Audio::empty();
        let mut out = Vec::with_capacity(FRAME);
        while self.dec.receive_frame(&mut frame).is_ok() {
            if frame.rate() != RATE || frame.planes() < 1 {
                return Err(Error::BadParameter("opus output"));
            }
            let n = frame.samples().min(FRAME - out.len());
            let channels = usize::from(frame.channels()).max(1);
            let data = frame.data(0);
            let f32_sample = |c: &[u8; 4]| {
                let v = f32::from_le_bytes(*c);
                (v.clamp(-1.0, 1.0) * 32767.0) as i16
            };
            match frame.format() {
                // Interleaved: every `channels`-th sample is the first channel.
                ff::format::Sample::I16(ff::format::sample::Type::Packed) => out.extend(
                    data.as_chunks::<2>()
                        .0
                        .iter()
                        .step_by(channels)
                        .take(n)
                        .map(|c| i16::from_le_bytes(*c)),
                ),
                // Planar: plane 0 is the first channel.
                ff::format::Sample::F32(ff::format::sample::Type::Planar) => {
                    out.extend(data.as_chunks::<4>().0.iter().take(n).map(f32_sample));
                }
                ff::format::Sample::F32(ff::format::sample::Type::Packed) => out.extend(
                    data.as_chunks::<4>()
                        .0
                        .iter()
                        .step_by(channels)
                        .take(n)
                        .map(f32_sample),
                ),
                _ => return Err(Error::BadParameter("opus sample format")),
            }
            if out.len() >= FRAME {
                break;
            }
        }
        Ok(out)
    }
}
