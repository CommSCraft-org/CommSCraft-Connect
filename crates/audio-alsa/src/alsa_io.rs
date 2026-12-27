//! The Linux backend: ALSA (PipeWire through its ALSA plugin).

use alsa::pcm::{Access, Format, HwParams, PCM};
use alsa::{Direction, ValueOr};

use crate::{dev, Config, Error};

fn open(cfg: &Config, dir: Direction) -> Result<PCM, Error> {
    cfg.validate()?;
    let device = match dir {
        Direction::Capture => cfg.capture_name(),
        Direction::Playback => &cfg.device,
    };
    let pcm = PCM::new(device, dir, false).map_err(dev)?;
    {
        let hw = HwParams::any(&pcm).map_err(dev)?;
        hw.set_channels(1).map_err(dev)?;
        hw.set_rate(cfg.rate, ValueOr::Nearest).map_err(dev)?;
        hw.set_format(Format::s16()).map_err(dev)?;
        hw.set_access(Access::RWInterleaved).map_err(dev)?;
        let frame = cfg.frame_samples() as alsa::pcm::Frames;
        hw.set_period_size_near(frame, ValueOr::Nearest)
            .map_err(dev)?;
        hw.set_buffer_size_near(frame * 4).map_err(dev)?;
        pcm.hw_params(&hw).map_err(dev)?;
    }
    let got = pcm
        .hw_params_current()
        .and_then(|h| h.get_rate())
        .map_err(dev)?;
    if got != cfg.rate {
        return Err(Error::Rate {
            wanted: cfg.rate,
            got,
        });
    }
    Ok(pcm)
}

/// Microphone.
pub struct Capture {
    pcm: PCM,
    frame: usize,
}

impl Capture {
    /// Opens the capture device of `cfg` and starts it.
    pub fn open(cfg: &Config) -> Result<Self, Error> {
        let pcm = open(cfg, Direction::Capture)?;
        pcm.start().map_err(dev)?;
        Ok(Capture {
            pcm,
            frame: cfg.frame_samples(),
        })
    }

    /// Samples per frame read.
    pub fn frame_samples(&self) -> usize {
        self.frame
    }

    /// Blocks until one frame is read; `out` is resized to the frame. An overrun is recovered
    /// and the frame filled from the restarted stream.
    pub fn read_frame(&mut self, out: &mut Vec<i16>) -> Result<(), Error> {
        out.clear();
        out.resize(self.frame, 0);
        let io = self.pcm.io_i16().map_err(dev)?;
        let mut done = 0;
        let mut recoveries = 0;
        while done < self.frame {
            let Some(rest) = out.get_mut(done..) else {
                break;
            };
            match io.readi(rest) {
                Ok(n) => done += n,
                Err(e) if recoveries < 3 => {
                    recoveries += 1;
                    self.pcm.try_recover(e, true).map_err(dev)?;
                }
                Err(e) => return Err(dev(e)),
            }
        }
        Ok(())
    }
}

/// Speaker.
pub struct Playback {
    pcm: PCM,
    frame: usize,
}

impl Playback {
    /// Opens the playback device of `cfg`.
    pub fn open(cfg: &Config) -> Result<Self, Error> {
        Ok(Playback {
            pcm: open(cfg, Direction::Playback)?,
            frame: cfg.frame_samples(),
        })
    }

    /// Samples per frame written.
    pub fn frame_samples(&self) -> usize {
        self.frame
    }

    /// Blocks until `samples` are queued. An underrun is recovered.
    pub fn write(&mut self, samples: &[i16]) -> Result<(), Error> {
        let io = self.pcm.io_i16().map_err(dev)?;
        let mut done = 0;
        let mut recoveries = 0;
        while done < samples.len() {
            let Some(rest) = samples.get(done..) else {
                break;
            };
            match io.writei(rest) {
                Ok(n) => done += n,
                Err(e) if recoveries < 3 => {
                    recoveries += 1;
                    self.pcm.try_recover(e, true).map_err(dev)?;
                }
                Err(e) => return Err(dev(e)),
            }
        }
        Ok(())
    }

    /// Plays out what is queued. The device stays usable: `snd_pcm_drain` leaves the PCM in the
    /// SETUP state, where a further write fails with EBADFD that `snd_pcm_recover` cannot repair,
    /// so it is prepared again (ALSA library reference, PCM state machine: drain → SETUP,
    /// prepare → PREPARED).
    pub fn drain(&mut self) -> Result<(), Error> {
        self.pcm.drain().map_err(dev)?;
        self.pcm.prepare().map_err(dev)
    }
}
