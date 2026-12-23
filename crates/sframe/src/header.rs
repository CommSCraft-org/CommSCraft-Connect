//! The SFrame header (RFC 9605 §4.3): a config byte, then KID and CTR in their shortest form.
//!
//! The parser accepts only the encoding §4.3 prescribes: values 0–7 in the config byte, larger
//! values "with the minimum number of bytes required". Every header thus has one encoding, and a
//! frame cannot be rewritten into another header that authenticates the same way.

use crate::Error;

/// The longest header: the config byte and two 8-byte values.
pub const MAX_LEN: usize = 17;

/// The values of an SFrame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// The key ID.
    pub kid: u64,
    /// The counter.
    pub ctr: u64,
}

/// The config-byte bits of one value: `(extended flag, 3-bit field)` and its extra bytes.
fn split(v: u64) -> (u8, usize) {
    if v < 8 {
        (v as u8, 0)
    } else {
        let len = 8 - (v.leading_zeros() as usize / 8);
        (0b1000 | (len as u8 - 1), len)
    }
}

fn read(bits: u8, rest: &[u8]) -> Result<(u64, usize), Error> {
    if bits & 0b1000 == 0 {
        return Ok((u64::from(bits & 0b111), 0));
    }
    let len = usize::from(bits & 0b111) + 1;
    let bytes = rest.get(..len).ok_or(Error::Header)?;
    let v = bytes.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
    // Minimal: a leading zero byte or a value that fits the config byte is another encoding.
    if v < 8 || bytes.first() == Some(&0) {
        return Err(Error::Header);
    }
    Ok((v, len))
}

impl Header {
    /// Appends the encoded header to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        let (k, klen) = split(self.kid);
        let (c, clen) = split(self.ctr);
        out.push((k << 4) | c);
        out.extend_from_slice(self.kid.to_be_bytes().get(8 - klen..).unwrap_or_default());
        out.extend_from_slice(self.ctr.to_be_bytes().get(8 - clen..).unwrap_or_default());
    }

    /// The encoded length.
    pub fn len(&self) -> usize {
        1 + split(self.kid).1 + split(self.ctr).1
    }

    /// Never true: a header has at least its config byte.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Parses the header at the start of `data`; returns it and its length.
    pub fn parse(data: &[u8]) -> Result<(Self, usize), Error> {
        let (&config, rest) = data.split_first().ok_or(Error::Header)?;
        let (kid, klen) = read(config >> 4, rest)?;
        let (ctr, clen) = read(config & 0x0f, rest.get(klen..).ok_or(Error::Header)?)?;
        Ok((Self { kid, ctr }, 1 + klen + clen))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn the_published_header_vectors_are_met() {
        let text = include_str!("../tests/vectors/rfc9605-c1-headers.txt");
        let mut n = 0;
        for line in text.lines() {
            let mut f = line.split(' ');
            let kid = u64::from_str_radix(f.next().unwrap(), 16).unwrap();
            let ctr = u64::from_str_radix(f.next().unwrap(), 16).unwrap();
            let bytes = hex(f.next().unwrap());
            let h = Header { kid, ctr };
            let mut out = Vec::new();
            h.encode(&mut out);
            assert_eq!(out, bytes, "kid {kid:#x} ctr {ctr:#x}");
            assert_eq!(h.len(), bytes.len());
            assert_eq!(Header::parse(&bytes).unwrap(), (h, bytes.len()));
            // Every shorter prefix is refused.
            for cut in 0..bytes.len() {
                assert_eq!(Header::parse(&bytes[..cut]), Err(Error::Header));
            }
            n += 1;
        }
        assert_eq!(n, 289);
    }

    #[test]
    fn other_encodings_are_refused() {
        // KID 5 in an extra byte instead of the config byte.
        assert_eq!(Header::parse(&[0x80, 0x05]), Err(Error::Header));
        // CTR 0x10 with a leading zero byte.
        assert_eq!(Header::parse(&[0x09, 0x00, 0x10]), Err(Error::Header));
        // KID 0x0100 as three bytes.
        assert_eq!(Header::parse(&[0xa0, 0x00, 0x01, 0x00]), Err(Error::Header));
        // The minimal forms parse.
        assert_eq!(Header::parse(&[0x50]).unwrap().0, Header { kid: 5, ctr: 0 });
        assert_eq!(
            Header::parse(&[0x08, 0x10]).unwrap().0,
            Header { kid: 0, ctr: 0x10 }
        );
        // Trailing bytes are the ciphertext, not part of the header.
        assert_eq!(
            Header::parse(&[0x12, 0xff]).unwrap(),
            (Header { kid: 1, ctr: 2 }, 1)
        );
    }
}
