//! Padding inside the encryption, so the server that forwards end-to-end media and content
//! does not learn their exact sizes (RFC 9420 §15.1; RFC 6562 §5: the RTP padding bit is not
//! encrypted, and a forwarding unit ends SRTP anyway, so the padding is inside SFrame).
//!
//! The format (**inference**, our own): the data, one octet `0x80`, then zeros up to the
//! padded size (the bit padding of ISO/IEC 7816-4), so the data is found again whatever it
//! ends with. The sizes:
//! - [`padme`]: Padmé (Nikitin et al., "Reducing Metadata Leakage from Encrypted Files and
//!   Communication with PURBs", PoPETs 2019(4), Algorithm 1): at most about 12 % more, and
//!   only O(log log L) bits of the length are left;
//! - [`bucket`]: a power of two from [`MIN_BUCKET`] on – only the length's order of
//!   magnitude is left, for content whose sizes tell more than video frames do.

/// The smallest padded size of [`bucket`].
pub const MIN_BUCKET: usize = 1024;

/// The marker after the data.
const MARK: u8 = 0x80;

/// Padmé: the padded size for `len` octets (`len` itself below 2).
pub fn padme(len: usize) -> usize {
    if len < 2 {
        return len;
    }
    // E = ⌊log2 L⌋, S = ⌊log2 E⌋ + 1, the low E − S bits cleared by rounding up.
    let e = len.ilog2();
    let s = e.ilog2() + 1;
    let mask = (1usize << e.saturating_sub(s)) - 1;
    len.checked_add(mask).map_or(len, |l| l & !mask)
}

/// The next power of two at or above `len`, at least [`MIN_BUCKET`] (`len` itself beyond the
/// largest power of two).
pub fn bucket(len: usize) -> usize {
    len.checked_next_power_of_two()
        .unwrap_or(len)
        .max(MIN_BUCKET)
}

/// `data` padded to `size` octets: `None` when it does not fit with its marker.
pub fn pad(data: &[u8], size: usize) -> Option<Vec<u8>> {
    if data.len() >= size {
        return None;
    }
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(data);
    out.push(MARK);
    out.resize(size, 0);
    Some(out)
}

/// The data of padded octets: `None` when there is no marker after the zeros.
pub fn unpad(padded: &[u8]) -> Option<&[u8]> {
    let end = padded.iter().rposition(|b| *b != 0)?;
    (padded.get(end) == Some(&MARK)).then(|| padded.get(..end))?
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn padme_matches_the_paper_and_stays_bounded() {
        // Examples recomputed from Algorithm 1.
        assert_eq!(padme(0), 0);
        assert_eq!(padme(1), 1);
        assert_eq!(padme(9), 10);
        assert_eq!(padme(1000), 1024);
        assert_eq!(padme(1025), 1088);
        assert_eq!(padme(20_000), 20_480);
        for len in 2..200_000usize {
            let p = padme(len);
            assert!(p >= len && p - len <= len / 8 + 1, "{len} → {p}");
        }
        assert_eq!(padme(usize::MAX), usize::MAX);
    }

    #[test]
    fn data_comes_back_whatever_it_ends_with() {
        for data in [
            &b""[..],
            b"\x00",
            b"\x80",
            b"ab\x80\x00\x00",
            &[0u8; 300][..],
        ] {
            for size in [data.len() + 1, data.len() + 7, bucket(data.len() + 1)] {
                let p = pad(data, size).unwrap();
                assert_eq!(p.len(), size);
                assert_eq!(unpad(&p), Some(data));
            }
        }
        assert!(pad(b"abc", 3).is_none());
        // No marker: refused.
        assert_eq!(unpad(b""), None);
        assert_eq!(unpad(&[0, 0, 0]), None);
        assert_eq!(unpad(b"ab\x7f\x00"), None);
        assert_eq!(bucket(1), MIN_BUCKET);
        assert_eq!(bucket(1025), 2048);
        assert_eq!(bucket(usize::MAX), usize::MAX);
    }
}
