//! base64url without padding ([RFC 4648] §5, as JWS uses it, [RFC 7515] §2) and
//! `application/x-www-form-urlencoded` ([WHATWG URL] §5) – both small enough to keep here.
//!
//! [RFC 4648]: https://www.rfc-editor.org/rfc/rfc4648
//! [RFC 7515]: https://www.rfc-editor.org/rfc/rfc7515
//! [WHATWG URL]: https://url.spec.whatwg.org/#application/x-www-form-urlencoded

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64url without padding (RFC 4648 §5).
pub fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let chars = chunk.len() + 1;
        for i in 0..chars {
            let idx = ((n >> (18 - 6 * i)) & 63) as usize;
            if let Some(&c) = ALPHABET.get(idx) {
                out.push(char::from(c));
            }
        }
    }
    out
}

/// Decodes canonical base64url without padding; `None` for anything else.
pub fn decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 4 == 1 {
        return None;
    }
    let val = |c: u8| ALPHABET.iter().position(|&a| a == c).map(|p| p as u32);
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for chunk in s.as_bytes().chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            n |= val(c)? << (18 - 6 * i);
        }
        let bytes = n.to_be_bytes();
        let take = chunk.len() - 1;
        out.extend_from_slice(bytes.get(1..1 + take)?);
    }
    // Canonical: re-encoding gives the same text (no stray low bits).
    (encode(&out) == s).then_some(out)
}

/// Percent-encodes a form value: unreserved characters stay, space becomes `+`.
pub fn form_value(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'*' => {
                o.push(char::from(b))
            }
            b' ' => o.push('+'),
            b => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
}

/// A form body (or query) from pairs.
pub fn form(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", form_value(k), form_value(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Decodes a form value (`+` and `%XX`); `None` for broken escapes or invalid UTF-8. The value
/// may be an authorization code: the buffer is reserved once (never reallocated) and wiped
/// when decoding fails (issue #486).
pub fn form_decode(s: &str) -> Option<String> {
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(s.len()));
    let mut it = s.bytes();
    while let Some(b) = it.next() {
        match b {
            b'+' => out.push(b' '),
            b'%' => {
                let h = [it.next()?, it.next()?];
                let h = std::str::from_utf8(&h).ok()?;
                out.push(u8::from_str_radix(h, 16).ok()?);
            }
            b => out.push(b),
        }
    }
    match String::from_utf8(std::mem::take(&mut *out)) {
        Ok(v) => Some(v),
        Err(e) => {
            zeroize::Zeroize::zeroize(&mut e.into_bytes());
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4648 §10 test vectors (in the URL alphabet, without padding).
    #[test]
    fn rfc4648_vectors() {
        for (plain, enc) in [
            ("", ""),
            ("f", "Zg"),
            ("fo", "Zm8"),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg"),
            ("fooba", "Zm9vYmE"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(encode(plain.as_bytes()), enc);
            assert_eq!(decode(enc).as_deref(), Some(plain.as_bytes()));
        }
        assert_eq!(encode(&[0xfb, 0xff]), "-_8");
        assert_eq!(decode("Zg=="), None, "no padding");
        assert_eq!(decode("Zh"), None, "not canonical");
        assert_eq!(decode("Z"), None);
        assert_eq!(decode("Zm+v"), None, "standard alphabet");
    }

    #[test]
    fn form_round_trip() {
        let v = "a b&c=d/é";
        assert_eq!(form_value(v), "a+b%26c%3Dd%2F%C3%A9");
        assert_eq!(form_decode(&form_value(v)).as_deref(), Some(v));
        assert_eq!(form(&[("a", "1"), ("b c", "2")]), "a=1&b+c=2");
        assert_eq!(form_decode("%zz"), None);
        assert_eq!(form_decode("%4"), None);
        assert_eq!(form_decode("%ff"), None);
    }
}
