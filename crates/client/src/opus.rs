//! Opus for calls (RFC 6716, RTP payload RFC 7587) through the system's FFmpeg: registered with
//! the media core once, if the FFmpeg has `libopus`. Offers then list Opus before the SfB
//! codecs; an SfB peer or server ignores it and answers with G.722 or G.711 as before.
//!
//! Diagnosis: `COMMSCRAFT_NO_OPUS=1` leaves Opus out (offers exactly as without it).

use std::sync::Once;

use commscraft_media as media;
use commscraft_video_ffmpeg as vf;

/// One coder object: the media core asks for one to encode and one to decode, so each side is
/// opened on first use only.
#[derive(Default)]
struct FfOpus {
    enc: Option<vf::opus::OpusEncoder>,
    dec: Option<vf::opus::OpusDecoder>,
    failed: bool,
}

impl media::AudioCodec for FfOpus {
    fn encode(&mut self, pcm: &[i16], out: &mut Vec<u8>) -> bool {
        if self.enc.is_none() && !self.failed {
            self.enc = vf::opus::OpusEncoder::new().ok();
            self.failed = self.enc.is_none();
        }
        match self.enc.as_mut().map(|e| e.encode(pcm)) {
            Some(Ok(p)) => {
                out.extend_from_slice(&p);
                true
            }
            _ => false,
        }
    }

    fn decode(&mut self, payload: &[u8], out: &mut Vec<i16>) -> bool {
        if self.dec.is_none() && !self.failed {
            self.dec = vf::opus::OpusDecoder::new().ok();
            self.failed = self.dec.is_none();
        }
        match self.dec.as_mut().map(|d| d.decode(payload)) {
            Some(Ok(s)) => {
                out.extend_from_slice(&s);
                true
            }
            _ => false,
        }
    }
}

fn new_coder(rate: u32) -> Result<Box<dyn media::AudioCodec>, String> {
    if rate != vf::opus::RATE {
        return Err(format!("Opus at {rate} Hz"));
    }
    Ok(Box::new(FfOpus::default()))
}

/// Registers Opus once, when the system's FFmpeg can code it and the diagnosis switch is off.
pub fn enable() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        if std::env::var_os("COMMSCRAFT_NO_OPUS").is_some() {
            return;
        }
        if vf::init().is_ok() && vf::opus::available() {
            media::register_opus(media::OpusProvider {
                sample_rate: vf::opus::RATE,
                new: new_coder,
            });
        }
    });
}
