//! The Zip file of an OpenDocument package, read within bounds.
//!
//! **Documented:** an OpenDocument package is a Zip file whose entries are STORED or DEFLATED
//! (ODF 1.4 Part 2 §2.2.1 A); the Zip records (PKWARE APPNOTE 6.2.0 §V.A local file header,
//! §V.F central directory file header, §V.I end of central directory record), integers
//! little-endian. The central directory is authoritative: an entry's data is found from its
//! local header's offset there.
//!
//! **Inference (security):** only what an OpenDocument package needs is accepted – no Zip64,
//! no split archives, no encrypted entries, no other methods, no duplicate names; every
//! offset and size is checked against the file; an entry is inflated only up to the size the
//! directory names (and at most [`MAX_ENTRY`]), all entries together at most
//! [`MAX_INFLATED`], and its CRC-32 must match.

use std::cell::Cell;
use std::collections::BTreeMap;

use crate::Error;

/// Entries of one package.
pub const MAX_ENTRIES: usize = 4096;
/// Octets of one entry, inflated.
pub const MAX_ENTRY: usize = 32 * 1024 * 1024;
/// Octets of all entries read from one package, inflated.
pub const MAX_INFLATED: usize = 128 * 1024 * 1024;

const LOCAL: u32 = 0x0403_4b50;
const CENTRAL: u32 = 0x0201_4b50;
const END: u32 = 0x0605_4b50;
const STORED: u16 = 0;
const DEFLATED: u16 = 8;

#[derive(Debug, Clone, Copy)]
struct Entry {
    method: u16,
    crc: u32,
    compressed: usize,
    size: usize,
    local: usize,
}

/// A package's entries by name.
#[derive(Debug)]
pub struct Zip<'a> {
    data: &'a [u8],
    entries: BTreeMap<String, Entry>,
    /// The first entry in the file and whether it was stored without an extra field.
    first: Option<(String, bool)>,
    inflated: Cell<usize>,
}

fn u16_at(d: &[u8], at: usize) -> Result<u16, Error> {
    let b = d.get(at..at.checked_add(2).ok_or(Error::Malformed)?);
    let b: [u8; 2] = b
        .ok_or(Error::Malformed)?
        .try_into()
        .map_err(|_| Error::Malformed)?;
    Ok(u16::from_le_bytes(b))
}

fn u32_at(d: &[u8], at: usize) -> Result<u32, Error> {
    let b = d.get(at..at.checked_add(4).ok_or(Error::Malformed)?);
    let b: [u8; 4] = b
        .ok_or(Error::Malformed)?
        .try_into()
        .map_err(|_| Error::Malformed)?;
    Ok(u32::from_le_bytes(b))
}

fn size(v: u32) -> Result<usize, Error> {
    // 0xFFFFFFFF marks a Zip64 field (APPNOTE 6.2.0 §V.J "zip64"): not accepted.
    if v == u32::MAX {
        return Err(Error::Unsupported);
    }
    usize::try_from(v).map_err(|_| Error::Malformed)
}

fn range(d: &[u8], at: usize, n: usize) -> Result<&[u8], Error> {
    d.get(at..at.checked_add(n).ok_or(Error::Malformed)?)
        .ok_or(Error::Malformed)
}

impl<'a> Zip<'a> {
    /// Whether the data starts as a Zip file does (a local file header).
    pub fn looks_like(data: &[u8]) -> bool {
        data.starts_with(&LOCAL.to_le_bytes())
    }

    /// Reads the package's directory (the end record and the central directory).
    pub fn read(data: &'a [u8]) -> Result<Self, Error> {
        // The end record: 22 octets and a comment of at most 65535, searched from the end.
        let low = data.len().saturating_sub(22 + 0xFFFF);
        let end = (low..=data.len().saturating_sub(22))
            .rev()
            .find(|&at| u32_at(data, at).is_ok_and(|s| s == END))
            .ok_or(Error::Malformed)?;
        let disk = u16_at(data, end + 4)?;
        let cd_disk = u16_at(data, end + 6)?;
        let here = u16_at(data, end + 8)?;
        let total = u16_at(data, end + 10)?;
        if disk != 0 || cd_disk != 0 || here != total {
            return Err(Error::Unsupported);
        }
        if total == u16::MAX {
            return Err(Error::Unsupported);
        }
        let count = usize::from(total);
        if count > MAX_ENTRIES {
            return Err(Error::TooLarge);
        }
        let cd_size = size(u32_at(data, end + 12)?)?;
        let cd_at = size(u32_at(data, end + 16)?)?;
        let cd = range(data, cd_at, cd_size)?;
        if cd_at.saturating_add(cd_size) > end {
            return Err(Error::Malformed);
        }
        let mut entries = BTreeMap::new();
        let mut first: Option<(usize, String)> = None;
        let mut at = 0usize;
        for _ in 0..count {
            if u32_at(cd, at)? != CENTRAL {
                return Err(Error::Malformed);
            }
            let flags = u16_at(cd, at + 8)?;
            let method = u16_at(cd, at + 10)?;
            let crc = u32_at(cd, at + 16)?;
            let compressed = size(u32_at(cd, at + 20)?)?;
            let size_ = size(u32_at(cd, at + 24)?)?;
            let name_len = usize::from(u16_at(cd, at + 28)?);
            let extra = usize::from(u16_at(cd, at + 30)?);
            let comment = usize::from(u16_at(cd, at + 32)?);
            if u16_at(cd, at + 34)? != 0 {
                return Err(Error::Unsupported);
            }
            let local = size(u32_at(cd, at + 42)?)?;
            let name = range(cd, at + 46, name_len)?;
            // Bit 0: encrypted; bit 6: strong encryption; bit 13: the directory encrypted.
            if flags & (1 | 1 << 6 | 1 << 13) != 0 {
                return Err(Error::Encrypted);
            }
            if method != STORED && method != DEFLATED {
                return Err(Error::Unsupported);
            }
            if method == STORED && compressed != size_ {
                return Err(Error::Malformed);
            }
            let name = String::from_utf8_lossy(name).into_owned();
            if first.as_ref().is_none_or(|(l, _)| local < *l) {
                first = Some((local, name.clone()));
            }
            let entry = Entry {
                method,
                crc,
                compressed,
                size: size_,
                local,
            };
            if entries.insert(name, entry).is_some() {
                return Err(Error::Malformed);
            }
            at = at
                .checked_add(46 + name_len + extra + comment)
                .ok_or(Error::Malformed)?;
        }
        let first = match first {
            Some((local, name)) => {
                let extra = u16_at(data, local + 28)?;
                let stored = entries.get(&name).is_some_and(|e| e.method == STORED);
                Some((name, stored && extra == 0))
            }
            None => None,
        };
        Ok(Self {
            data,
            entries,
            first,
            inflated: Cell::new(0),
        })
    }

    /// The first entry's name, if it is stored without an extra field (as ODF 1.4 Part 2 §3.3
    /// asks of "mimetype").
    pub fn first_stored(&self) -> Option<&str> {
        self.first
            .as_ref()
            .filter(|(_, ok)| *ok)
            .map(|(n, _)| n.as_str())
    }

    /// Whether the package has an entry of that name.
    pub fn has(&self, name: &str) -> bool {
        self.entries.contains_key(name)
    }

    /// An entry's content; `None` if there is no such entry.
    pub fn file(&self, name: &str) -> Result<Option<Vec<u8>>, Error> {
        let Some(e) = self.entries.get(name).copied() else {
            return Ok(None);
        };
        if e.size > MAX_ENTRY {
            return Err(Error::TooLarge);
        }
        let total = self.inflated.get().saturating_add(e.size);
        if total > MAX_INFLATED {
            return Err(Error::TooLarge);
        }
        self.inflated.set(total);
        if u32_at(self.data, e.local)? != LOCAL {
            return Err(Error::Malformed);
        }
        let name_len = usize::from(u16_at(self.data, e.local + 26)?);
        let extra = usize::from(u16_at(self.data, e.local + 28)?);
        let start = e
            .local
            .checked_add(30 + name_len + extra)
            .ok_or(Error::Malformed)?;
        let raw = range(self.data, start, e.compressed)?;
        let out = if e.method == STORED {
            raw.to_vec()
        } else {
            let out = miniz_oxide::inflate::decompress_to_vec_with_limit(raw, e.size)
                .map_err(|_| Error::Malformed)?;
            if out.len() != e.size {
                return Err(Error::Malformed);
            }
            out
        };
        if crc32fast::hash(&out) != e.crc {
            return Err(Error::Malformed);
        }
        Ok(Some(out))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    /// A Zip file of the entries (name, data, deflate?) for the tests.
    pub(crate) fn zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (name, data, deflate) in entries {
            let packed = if *deflate {
                miniz_oxide::deflate::compress_to_vec(data, 6)
            } else {
                data.to_vec()
            };
            let crc = crc32fast::hash(data);
            let method: u16 = if *deflate { DEFLATED } else { STORED };
            let local = u32::try_from(out.len()).unwrap();
            let head = |sig: u32, v: &mut Vec<u8>| {
                v.extend_from_slice(&sig.to_le_bytes());
                if sig == CENTRAL {
                    v.extend_from_slice(&20u16.to_le_bytes());
                }
                v.extend_from_slice(&20u16.to_le_bytes());
                v.extend_from_slice(&0u16.to_le_bytes());
                v.extend_from_slice(&method.to_le_bytes());
                v.extend_from_slice(&[0; 4]);
                v.extend_from_slice(&crc.to_le_bytes());
                v.extend_from_slice(&u32::try_from(packed.len()).unwrap().to_le_bytes());
                v.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
                v.extend_from_slice(&u16::try_from(name.len()).unwrap().to_le_bytes());
                v.extend_from_slice(&0u16.to_le_bytes());
            };
            head(LOCAL, &mut out);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&packed);
            head(CENTRAL, &mut cd);
            cd.extend_from_slice(&[0; 10]);
            cd.extend_from_slice(&local.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let at = u32::try_from(out.len()).unwrap();
        let n = u16::try_from(entries.len()).unwrap();
        out.extend_from_slice(&cd);
        out.extend_from_slice(&END.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&n.to_le_bytes());
        out.extend_from_slice(&n.to_le_bytes());
        out.extend_from_slice(&u32::try_from(cd.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&at.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn entries_read_back_and_hostile_archives_are_refused() {
        let z = zip(&[
            (
                "mimetype",
                b"application/vnd.oasis.opendocument.presentation",
                false,
            ),
            ("content.xml", &b"<x/>".repeat(1000), true),
        ]);
        let r = Zip::read(&z).unwrap();
        assert_eq!(r.first_stored(), Some("mimetype"));
        assert_eq!(r.file("content.xml").unwrap().unwrap().len(), 4000);
        assert_eq!(r.file("missing").unwrap(), None);
        // Every truncation fails cleanly.
        for n in 0..z.len() {
            let _ = Zip::read(&z[..n]).and_then(|r| r.file("content.xml"));
        }
        // A wrong CRC.
        let mut bad = z.clone();
        let cd = bad.len() - 22 - (46 + 8) - (46 + 11);
        bad[cd + 46 + 8 + 16] ^= 1;
        assert!(Zip::read(&bad).unwrap().file("content.xml").is_err());
        // Encrypted, another method, duplicate names.
        let mut enc = z.clone();
        enc[cd + 8] = 1;
        assert_eq!(Zip::read(&enc).unwrap_err(), Error::Encrypted);
        let mut other = z.clone();
        other[cd + 10] = 12;
        assert_eq!(Zip::read(&other).unwrap_err(), Error::Unsupported);
        let dup = zip(&[("a", b"1", false), ("a", b"2", false)]);
        assert_eq!(Zip::read(&dup).unwrap_err(), Error::Malformed);
        // A size claimed larger than what inflates, and a bomb beyond the bound.
        let mut lie = z.clone();
        lie[cd + 46 + 8 + 24] = 0xff;
        assert!(Zip::read(&lie).unwrap().file("content.xml").is_err());
        let mut bomb = z;
        bomb[cd + 46 + 8 + 24..cd + 46 + 8 + 28].copy_from_slice(&0x7fff_0000u32.to_le_bytes());
        assert_eq!(
            Zip::read(&bomb).unwrap().file("content.xml").unwrap_err(),
            Error::TooLarge
        );
    }
}
