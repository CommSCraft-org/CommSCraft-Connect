//! JSON objects that carry secrets, read and written without stray copies (issue #486, SR-84).
//!
//! `serde_json::Value` keeps every string of a document in plain heap memory until it is
//! dropped, and the token endpoint's answer holds the access, refresh and ID tokens. Here only
//! the named fields of one object are read: each text goes once, straight from the input, into
//! zeroized memory; numbers and flags are kept as values; every other field (an `id_token`
//! included) is skipped without being copied. A field named twice is refused.
//!
//! Residual copies (documented, not avoidable here): a string with escapes passes through
//! serde_json's scratch buffer before it reaches us, and TLS and the HTTP layer have their own
//! buffers (see `docs/security.md`, SR-84).

use crate::Error;
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// One field's value.
#[derive(PartialEq, Eq)]
pub(crate) enum Field {
    Text(Zeroizing<String>),
    Uint(u64),
    Bool(bool),
    Null,
    /// A negative or fractional number, an array or an object.
    Other,
}

impl fmt::Debug for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(_) => f.write_str("Text(…)"),
            Self::Uint(n) => write!(f, "Uint({n})"),
            Self::Bool(b) => write!(f, "Bool({b})"),
            Self::Null => f.write_str("Null"),
            Self::Other => f.write_str("Other"),
        }
    }
}

/// The wanted fields of an object, in the order of `names`; `None` for a missing one.
pub(crate) struct Fields {
    values: Vec<Option<Field>>,
    names: &'static [&'static str],
}

impl Fields {
    pub fn get(&self, name: &str) -> Option<&Field> {
        let i = self.names.iter().position(|n| *n == name)?;
        self.values.get(i)?.as_ref()
    }

    /// Moves a field out (a token goes on without another copy).
    pub fn take(&mut self, name: &str) -> Option<Field> {
        let i = self.names.iter().position(|n| *n == name)?;
        self.values.get_mut(i)?.take()
    }

    /// The text of a field, if it is one.
    pub fn text(&self, name: &str) -> Option<&str> {
        match self.get(name) {
            Some(Field::Text(t)) => Some(t.as_str()),
            _ => None,
        }
    }

    pub fn uint(&self, name: &str) -> Option<u64> {
        match self.get(name) {
            Some(Field::Uint(n)) => Some(*n),
            _ => None,
        }
    }
}

/// Reads the fields `names` of the JSON object `body` (anything but one object is malformed).
pub(crate) fn fields(body: &[u8], names: &'static [&'static str]) -> Result<Fields, Error> {
    let mut de = serde_json::Deserializer::from_slice(body);
    let values = de::Deserializer::deserialize_map(&mut de, Object { names })
        .map_err(|_| Error::Malformed)?;
    de.end().map_err(|_| Error::Malformed)?;
    Ok(Fields { values, names })
}

struct Object {
    names: &'static [&'static str],
}

impl<'de> Visitor<'de> for Object {
    type Value = Vec<Option<Field>>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut values: Vec<Option<Field>> = self.names.iter().map(|_| None).collect();
        while let Some(i) = map.next_key_seed(Key { names: self.names })? {
            match i.and_then(|i| values.get_mut(i)) {
                Some(slot @ None) => *slot = Some(map.next_value::<Field>()?),
                Some(Some(_)) => return Err(de::Error::custom("a field given twice")),
                None => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(values)
    }
}

/// A key: the index of a wanted name, `None` for any other (never kept).
struct Key {
    names: &'static [&'static str],
}

impl<'de> DeserializeSeed<'de> for Key {
    type Value = Option<usize>;
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for Key {
    type Value = Option<usize>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a field name")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(self.names.iter().position(|n| *n == v))
    }
}

impl<'de> de::Deserialize<'de> for Field {
    fn deserialize<D: de::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(FieldVisitor)
    }
}

struct FieldVisitor;

impl<'de> Visitor<'de> for FieldVisitor {
    type Value = Field;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Field, E> {
        Ok(Field::Text(Zeroizing::new(v.to_owned())))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Field, E> {
        Ok(Field::Text(Zeroizing::new(v)))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Field, E> {
        Ok(Field::Uint(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Field, E> {
        Ok(u64::try_from(v).map_or(Field::Other, Field::Uint))
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Field, E> {
        Ok(Field::Other)
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Field, E> {
        Ok(Field::Bool(v))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Field, E> {
        Ok(Field::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Field, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(Field::Other)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Field, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(Field::Other)
    }
}

/// Writes a JSON object of text fields (and leading number fields) into zeroized memory that
/// is reserved up front, so it is never reallocated (a reallocation would leave a copy).
pub(crate) fn object(numbers: &[(&str, u64)], texts: &[(&str, &str)]) -> Zeroizing<String> {
    // Worst case: every octet escaped as \u00XX.
    let cap = 2
        + numbers.len() * 32
        + texts
            .iter()
            .map(|(k, v)| 6 * (k.len() + v.len()) + 8)
            .sum::<usize>();
    let mut out = Zeroizing::new(Vec::with_capacity(cap));
    out.push(b'{');
    let mut first = true;
    let mut sep = |out: &mut Vec<u8>| {
        if !first {
            out.push(b',');
        }
        first = false;
    };
    for (k, n) in numbers {
        sep(&mut out);
        let _ = serde_json::to_writer(&mut *out, k);
        out.push(b':');
        out.extend_from_slice(n.to_string().as_bytes());
    }
    for (k, v) in texts {
        sep(&mut out);
        let _ = serde_json::to_writer(&mut *out, k);
        out.push(b':');
        let _ = serde_json::to_writer(&mut *out, v);
    }
    out.push(b'}');
    let bytes = std::mem::take(&mut *out);
    match String::from_utf8(bytes) {
        Ok(s) => Zeroizing::new(s),
        Err(e) => {
            // Not reachable (JSON output is UTF-8); the octets are wiped all the same.
            e.into_bytes().zeroize();
            Zeroizing::new(String::new())
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const NAMES: &[&str] = &["a", "n", "b", "z"];

    /// SR-84: only the named fields are kept; texts, numbers, flags and null are told apart;
    /// a field given twice, trailing data or anything but an object is malformed.
    #[test]
    fn reads_the_named_fields_only() {
        let f = fields(
            br#"{"a":"x\"y","id_token":"secret.jwt","n":7,"b":true,"z":null,"o":{"k":[1,2]}}"#,
            NAMES,
        )
        .unwrap();
        assert_eq!(f.text("a"), Some("x\"y"));
        assert_eq!(f.uint("n"), Some(7));
        assert_eq!(f.get("b"), Some(&Field::Bool(true)));
        assert_eq!(f.get("z"), Some(&Field::Null));
        assert!(f.get("id_token").is_none() && f.get("o").is_none());
        let f = fields(br#"{"n":-1,"a":[1],"b":1.5}"#, NAMES).unwrap();
        assert_eq!(f.get("n"), Some(&Field::Other));
        assert_eq!(f.get("a"), Some(&Field::Other));
        assert_eq!(f.get("b"), Some(&Field::Other));
        assert!(f.get("z").is_none());
        for bad in [
            &br#"{"a":"1","a":"2"}"#[..],
            br#"{"a":"1"} x"#,
            br#"["a"]"#,
            br#""a""#,
            b"",
            br#"{"a":"1""#,
        ] {
            assert_eq!(fields(bad, NAMES).err(), Some(Error::Malformed));
        }
        // A duplicate of an unwanted field is skipped like any other.
        assert!(fields(br#"{"x":1,"x":2}"#, NAMES).is_ok());
        assert!(!format!("{:?}", Field::Text(Zeroizing::new("tok".into()))).contains("tok"));
    }

    /// SR-84: the writer escapes what JSON needs and reads back the same.
    #[test]
    fn writes_objects_that_read_back() {
        let s = object(&[("v", 1)], &[("k", "a\"b\\c\u{1}"), ("t", "é")]);
        let f = fields(s.as_bytes(), &["v", "k", "t"]).unwrap();
        assert_eq!(f.uint("v"), Some(1));
        assert_eq!(f.text("k"), Some("a\"b\\c\u{1}"));
        assert_eq!(f.text("t"), Some("é"));
        assert_eq!(object(&[], &[]).as_str(), "{}");
    }
}
