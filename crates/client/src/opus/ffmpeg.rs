//! Opus through FFmpeg (Linux and Windows); the shared types and the documentation are in the
//! parent module.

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

#[cfg(test)]
mod tests {
    use super::*;

    /// Where FFmpeg has libopus (required in the CI with `COMMSCRAFT_REQUIRE_OPUS`, on Linux and
    /// Windows), `enable` registers Opus, and a call's coder carries 20 ms of speech there and
    /// back.
    #[test]
    fn opus_is_registered_where_ffmpeg_has_it() {
        let required = std::env::var_os("COMMSCRAFT_REQUIRE_OPUS").is_some();
        if std::env::var_os("COMMSCRAFT_NO_OPUS").is_some() {
            return;
        }
        enable();
        if !media::opus_available() {
            assert!(!required, "Opus is required here but not registered");
            return;
        }
        let mut coder = new_coder(vf::opus::RATE).unwrap();
        let samples = usize::try_from(vf::opus::RATE / 50).unwrap();
        let pcm: Vec<i16> = (0..samples).map(|i| ((i % 64) as i16 - 32) * 200).collect();
        let mut payload = Vec::new();
        assert!(coder.encode(&pcm, &mut payload) && !payload.is_empty());
        let mut out = Vec::new();
        assert!(coder.decode(&payload, &mut out));
        assert_eq!(out.len(), samples);
        assert!(new_coder(8_000).is_err());
    }
}
