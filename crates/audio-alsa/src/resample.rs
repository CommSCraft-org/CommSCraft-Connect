//! Sample-rate conversion for devices that do not run at the codec's rate (Windows shared-mode
//! audio runs at the mixer's rate, usually 48 kHz). A rational polyphase resampler: the ratio
//! `to/from` reduced to `up/down`, one windowed-sinc low-pass at the up-sampled rate cut at the
//! lower of the two Nyquist frequencies (so no aliasing either way), split into `up` phases
//! (standard multirate filtering, e.g. Crochiere/Rabiner, Multirate Digital Signal Processing,
//! 1983, §2.4; Blackman window, Harris 1978). The filter spans [`TAPS`] samples of the lower
//! rate, so its transition band is the same share of the lower Nyquist frequency whichever way
//! it converts. Bounded: the rates are checked, the filter holds `up · taps` coefficients.

/// The filter's length in samples of the lower rate.
pub const TAPS: u64 = 32;
/// The lowest and highest rate converted (device rates outside are refused).
const RATES: std::ops::RangeInclusive<u32> = 8000..=192_000;
/// At most this many coefficients (a ratio of odd rates, e.g. 191 999 Hz, is refused: the
/// usual 44.1/48 kHz ratios need about 14 000).
const MAX_FILTER: u64 = 1 << 16;
/// The cut-off as a share of the lower Nyquist frequency (a transition band below it).
const CUTOFF: f64 = 0.9;

pub struct Resampler {
    up: usize,
    down: usize,
    /// Coefficients per phase (the filter's length in input samples).
    taps: usize,
    /// Phase `p`'s coefficients at `p · taps ..`, oldest input sample first.
    filter: Vec<f32>,
    /// The last `taps - 1` input samples, then (while converting) the new ones: the filter
    /// slides over it as one window.
    samples: Vec<f32>,
    /// The next output's position in up-sampled input samples, from the current one.
    next: usize,
}

fn gcd(a: u64, b: u64) -> u64 {
    if b == 0 {
        a
    } else {
        gcd(b, a % b)
    }
}

impl Resampler {
    /// From `from` Hz to `to` Hz; `None` for a rate out of range.
    pub fn new(from: u32, to: u32) -> Option<Resampler> {
        if !RATES.contains(&from) || !RATES.contains(&to) {
            return None;
        }
        let g = gcd(u64::from(from), u64::from(to));
        let (up, down) = (u64::from(to) / g, u64::from(from) / g);
        // In input samples: TAPS of the lower rate (more when the input is the higher one).
        let taps = TAPS.checked_mul(down)?.div_ceil(up).max(TAPS);
        let len = up.checked_mul(taps).filter(|&n| n <= MAX_FILTER)?;
        let len = usize::try_from(len).ok()?;
        // Normalised to the up-sampled rate (1.0 = its Nyquist frequency).
        let fc = CUTOFF / up.max(down) as f64;
        let centre = (len as f64 - 1.0) / 2.0;
        let prototype: Vec<f64> = (0..len)
            .map(|n| {
                let x = n as f64 - centre;
                let sinc = if x == 0.0 {
                    fc
                } else {
                    (std::f64::consts::PI * fc * x).sin() / (std::f64::consts::PI * x)
                };
                let w = 2.0 * std::f64::consts::PI * n as f64 / (len as f64 - 1.0);
                let blackman = 0.42 - 0.5 * w.cos() + 0.08 * (2.0 * w).cos();
                sinc * blackman * up as f64
            })
            .collect();
        // Phase p takes prototype taps p, p + up, p + 2·up …: tap j weights the input sample j
        // back from the newest; stored oldest first, as the window lies.
        let (up, down, taps) = (
            usize::try_from(up).ok()?,
            usize::try_from(down).ok()?,
            usize::try_from(taps).ok()?,
        );
        let mut filter = Vec::with_capacity(len);
        for p in 0..up {
            for j in (0..taps).rev() {
                filter.push(*prototype.get(p + j * up)? as f32);
            }
        }
        Some(Resampler {
            up,
            down,
            taps,
            filter,
            samples: vec![0.0; taps - 1],
            next: 0,
        })
    }

    /// The samples `input` makes at the output rate (appended to `out`).
    pub fn process(&mut self, input: &[i16], out: &mut Vec<i16>) {
        let taps = self.taps;
        self.samples.extend(input.iter().map(|&s| f32::from(s)));
        // Input sample k is the newest of the window samples[k .. k + taps].
        for window in self.samples.windows(taps) {
            // One input sample is `up` up-sampled positions; every output `down` apart.
            while self.next < self.up {
                let start = self.next * taps;
                let coefs = self.filter.get(start..start + taps).unwrap_or(&[]);
                let y: f32 = coefs.iter().zip(window).map(|(h, x)| h * x).sum();
                out.push(y.round().clamp(f32::from(i16::MIN), f32::from(i16::MAX)) as i16);
                self.next += self.down;
            }
            self.next -= self.up;
        }
        // The last `taps - 1` stay for the next call.
        let used = self.samples.len().saturating_sub(taps - 1);
        self.samples.drain(..used);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tone(rate: u32, hz: f64, n: usize) -> Vec<i16> {
        (0..n)
            .map(|i| {
                (10000.0 * (2.0 * std::f64::consts::PI * hz * i as f64 / f64::from(rate)).sin())
                    as i16
            })
            .collect()
    }

    fn rms(s: &[i16]) -> f64 {
        (s.iter().map(|&x| f64::from(x).powi(2)).sum::<f64>() / s.len() as f64).sqrt()
    }

    /// The output comes at the new rate (as many samples as the ratio says), a tone in the pass
    /// band keeps its level, one above the new Nyquist frequency is filtered out, and the
    /// stream is the same however it is cut into chunks.
    #[test]
    fn rates_are_converted() {
        for (from, to) in [
            (48000, 16000),
            (16000, 48000),
            (48000, 8000),
            (44100, 16000),
            (44100, 48000),
            (48000, 44100),
            (16000, 16000),
        ] {
            let mut r = Resampler::new(from, to).unwrap();
            let input = tone(from, 1000.0, from as usize);
            let mut out = Vec::new();
            r.process(&input, &mut out);
            assert_eq!(out.len(), to as usize, "{from} → {to}");
            // After the filter's delay: the 1 kHz tone at its level (7071 RMS) within 2 %.
            let level = rms(out.get(to as usize / 10..).unwrap());
            assert!((level - 7071.0).abs() < 141.0, "{from} → {to}: {level}");
            let mut chunked = Vec::new();
            let mut r = Resampler::new(from, to).unwrap();
            for c in input.chunks(441) {
                r.process(c, &mut chunked);
            }
            assert_eq!(chunked, out, "{from} → {to}");
        }
        // 6 kHz into 8 kHz (Nyquist 4 kHz): gone, not folded down to 2 kHz.
        let mut r = Resampler::new(48000, 8000).unwrap();
        let mut out = Vec::new();
        r.process(&tone(48000, 6000.0, 48000), &mut out);
        assert!(rms(out.get(800..).unwrap()) < 100.0);
        // Loud input stays in range.
        let mut r = Resampler::new(8000, 48000).unwrap();
        let mut out = Vec::new();
        r.process(&[i16::MAX, i16::MIN].repeat(400), &mut out);
        assert_eq!(out.len(), 4800);
    }

    #[test]
    fn rates_out_of_range_are_refused() {
        assert!(Resampler::new(0, 16000).is_none());
        assert!(Resampler::new(48000, 4000).is_none());
        assert!(Resampler::new(384_000, 48000).is_none());
        assert!(Resampler::new(191_999, 8000).is_none());
        assert!(Resampler::new(44100, 8000).is_some());
    }
}
