//! Token IDs back to text, as far as captions need it: the vocabulary of a Hugging Face
//! `tokenizer.json` (byte-level BPE, as GPT-2 and Whisper use it) read with bounds, and the
//! reverse of GPT-2's byte-to-character mapping (every byte is a printable character in the
//! vocabulary). Encoding text is not needed (we only decode what the model produces).

use crate::Error;
use std::collections::HashMap;

/// The most tokens read (Whisper has 51 865 or 51 866; design).
const MAX_TOKENS: usize = 200_000;

/// Whisper's vocabulary: token IDs to text (see the module header).
pub struct Vocabulary {
    tokens: Vec<Option<String>>,
    ids: HashMap<String, u32>,
    /// Added (special) tokens: never shown.
    special: Vec<u32>,
}

/// GPT-2's mapping: printable bytes stand for themselves, the others are shifted to 256 + n.
fn byte_of_char() -> HashMap<char, u8> {
    let mut printable: Vec<u8> = (b'!'..=b'~').collect();
    printable.extend(0xA1u8..=0xAC);
    printable.extend(0xAEu8..=0xFF);
    let mut map = HashMap::new();
    let mut extra = 0u32;
    for b in 0u8..=255 {
        let c = if printable.contains(&b) {
            char::from(b)
        } else {
            let c = char::from_u32(256 + extra).unwrap_or('\u{FFFD}');
            extra += 1;
            c
        };
        map.insert(c, b);
    }
    map
}

impl Vocabulary {
    /// Reads the vocabulary of a `tokenizer.json`, within bounds.
    pub fn from_json(json: &[u8]) -> Result<Self, Error> {
        let v: serde_json::Value =
            serde_json::from_slice(json).map_err(|e| Error::Model(format!("tokenizer: {e}")))?;
        let vocab = v
            .get("model")
            .and_then(|m| m.get("vocab"))
            .and_then(|m| m.as_object())
            .ok_or(Error::Model("tokenizer: no vocabulary".into()))?;
        let mut ids = HashMap::new();
        let mut max = 0usize;
        for (t, id) in vocab.iter().take(MAX_TOKENS) {
            if let Some(id) = id.as_u64().and_then(|i| u32::try_from(i).ok()) {
                max = max.max(id as usize);
                ids.insert(t.clone(), id);
            }
        }
        let mut special = Vec::new();
        if let Some(added) = v.get("added_tokens").and_then(|a| a.as_array()) {
            for a in added.iter().take(MAX_TOKENS) {
                if let (Some(id), Some(t)) = (
                    a.get("id")
                        .and_then(|i| i.as_u64())
                        .and_then(|i| u32::try_from(i).ok()),
                    a.get("content").and_then(|c| c.as_str()),
                ) {
                    max = max.max(id as usize);
                    ids.insert(t.to_string(), id);
                    special.push(id);
                }
            }
        }
        if max >= MAX_TOKENS {
            return Err(Error::Model("tokenizer: too many tokens".into()));
        }
        let mut tokens = vec![None; max + 1];
        for (t, &id) in &ids {
            if let Some(slot) = tokens.get_mut(id as usize) {
                *slot = Some(t.clone());
            }
        }
        Ok(Vocabulary {
            tokens,
            ids,
            special,
        })
    }

    /// The number of token IDs (the highest plus one).
    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    /// Whether there are no token IDs (never so after [`Vocabulary::from_json`], which keeps at
    /// least one slot).
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    /// The ID of a token, if the vocabulary has it.
    pub fn id(&self, token: &str) -> Option<u32> {
        self.ids.get(token).copied()
    }

    /// The IDs of the added (special) tokens.
    pub fn special_ids(&self) -> impl Iterator<Item = u32> + '_ {
        self.special.iter().copied()
    }

    /// The language tokens (`<|de|>`, `<|en|>`, …: two or three lower-case letters).
    pub fn language_ids(&self) -> impl Iterator<Item = u32> + '_ {
        self.special.iter().copied().filter(|&id| {
            self.tokens
                .get(id as usize)
                .and_then(|t| t.as_deref())
                .and_then(|t| t.strip_prefix("<|")?.strip_suffix("|>"))
                .is_some_and(|l| {
                    (2..=3).contains(&l.len()) && l.bytes().all(|b| b.is_ascii_lowercase())
                })
        })
    }

    /// The language code of a language token ("<|de|>" → "de").
    pub fn language_code(&self, id: u32) -> Option<String> {
        self.tokens
            .get(id as usize)?
            .as_deref()?
            .strip_prefix("<|")?
            .strip_suffix("|>")
            .filter(|l| (2..=3).contains(&l.len()) && l.bytes().all(|b| b.is_ascii_lowercase()))
            .map(str::to_string)
    }

    /// The text of `ids` (special tokens left out), whitespace trimmed.
    pub fn decode(&self, ids: &[u32]) -> String {
        let map = byte_of_char();
        let mut bytes = Vec::new();
        for &id in ids {
            if self.special.contains(&id) {
                continue;
            }
            if let Some(Some(t)) = self.tokens.get(id as usize) {
                bytes.extend(t.chars().filter_map(|c| map.get(&c).copied()));
            }
        }
        String::from_utf8_lossy(&bytes)
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>()
            .trim()
            .to_string()
    }
}
