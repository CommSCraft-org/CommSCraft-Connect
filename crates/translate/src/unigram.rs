//! A SentencePiece unigram tokenizer as far as OPUS-MT needs it, read from a Hugging Face
//! `tokenizer.json` (`"model": {"type": "Unigram", "vocab": [[piece, score], …]}`): text is
//! split at whitespace, each word gets the word-start mark "▁" (Metaspace), and is cut into the
//! pieces of the highest total score (Viterbi, as SentencePiece's unigram model does); a
//! character no piece covers becomes the unknown token. Decoding joins the pieces and turns
//! "▁" back into spaces.

use crate::Error;
use std::collections::HashMap;

/// The word-start mark of SentencePiece.
const MARK: char = '\u{2581}';
/// The most pieces read (OPUS-MT has about 58 000; design).
const MAX_PIECES: usize = 500_000;
/// The longest piece considered (characters; design).
const MAX_PIECE_CHARS: usize = 48;
/// The longest input encoded (characters; a caption is far shorter; design).
const MAX_TEXT: usize = 2000;

/// The SentencePiece unigram tokenizer (see the module header).
pub struct Unigram {
    pieces: HashMap<String, (u32, f64)>,
    by_id: Vec<String>,
    unk: u32,
    /// Added (special) tokens, never shown.
    special: Vec<u32>,
    unk_score: f64,
}

impl Unigram {
    /// Reads the tokenizer from a `tokenizer.json`, within bounds.
    pub fn from_json(json: &[u8]) -> Result<Self, Error> {
        let v: serde_json::Value =
            serde_json::from_slice(json).map_err(|e| Error::Model(format!("tokenizer: {e}")))?;
        let model = v
            .get("model")
            .ok_or(Error::Model("tokenizer: no model".into()))?;
        if model.get("type").and_then(|t| t.as_str()) != Some("Unigram") {
            return Err(Error::Model("tokenizer: not a unigram model".into()));
        }
        let vocab = model
            .get("vocab")
            .and_then(|v| v.as_array())
            .ok_or(Error::Model("tokenizer: no vocabulary".into()))?;
        if vocab.len() > MAX_PIECES {
            return Err(Error::Model("tokenizer: too many pieces".into()));
        }
        let mut pieces = HashMap::with_capacity(vocab.len());
        let mut by_id = Vec::with_capacity(vocab.len());
        let mut min = 0f64;
        for (id, entry) in (0u32..).zip(vocab) {
            let piece = entry.get(0).and_then(|p| p.as_str()).unwrap_or_default();
            let score = entry.get(1).and_then(|s| s.as_f64()).unwrap_or(f64::MIN);
            min = min.min(score);
            pieces.insert(piece.to_string(), (id, score));
            by_id.push(piece.to_string());
        }
        let unk = model
            .get("unk_id")
            .and_then(|u| u.as_u64())
            .and_then(|u| u32::try_from(u).ok())
            .unwrap_or(0);
        let special = v
            .get("added_tokens")
            .and_then(|a| a.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|t| t.get("id")?.as_u64().and_then(|i| u32::try_from(i).ok()))
                    .collect()
            })
            .unwrap_or_default();
        Ok(Unigram {
            pieces,
            by_id,
            unk,
            special,
            unk_score: min - 10.0,
        })
    }

    /// The number of pieces.
    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    /// Whether there is no piece.
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    /// The ID of a piece, if it exists.
    pub fn id(&self, piece: &str) -> Option<u32> {
        self.pieces.get(piece).map(|p| p.0)
    }

    /// The token IDs of `text` (without the end-of-sentence token).
    pub fn encode(&self, text: &str) -> Vec<u32> {
        let text: String = text
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_TEXT)
            .collect();
        let mut out = Vec::new();
        for word in text.split_whitespace() {
            let w: Vec<char> = std::iter::once(MARK).chain(word.chars()).collect();
            out.extend(self.viterbi(&w));
        }
        out
    }

    /// The best cut of one word into pieces.
    fn viterbi(&self, w: &[char]) -> Vec<u32> {
        let n = w.len();
        // best[i]: the best score of w[..i] and where its last piece starts, with its ID.
        let mut best: Vec<Option<(f64, usize, u32)>> = vec![None; n + 1];
        if let Some(b) = best.first_mut() {
            *b = Some((0.0, 0, self.unk));
        }
        for end in 1..=n {
            let mut top: Option<(f64, usize, u32)> = None;
            for start in end.saturating_sub(MAX_PIECE_CHARS)..end {
                let Some((before, _, _)) = best.get(start).copied().flatten() else {
                    continue;
                };
                let piece: String = w.get(start..end).unwrap_or_default().iter().collect();
                let (id, score) = match self.pieces.get(&piece) {
                    Some(&(id, s)) if !self.special.contains(&id) => (id, s),
                    // One character no piece covers: the unknown token, at a high cost.
                    _ if end - start == 1 => (self.unk, self.unk_score),
                    _ => continue,
                };
                let total = before + score;
                if top.is_none_or(|(t, _, _)| total > t) {
                    top = Some((total, start, id));
                }
            }
            if let Some(slot) = best.get_mut(end) {
                *slot = top;
            }
        }
        let mut ids = Vec::new();
        let mut at = n;
        while at > 0 {
            let Some((_, start, id)) = best.get(at).copied().flatten() else {
                break;
            };
            // Consecutive unknown characters become one unknown token (as SentencePiece).
            if !(id == self.unk && ids.last() == Some(&self.unk)) {
                ids.push(id);
            }
            at = start;
        }
        ids.reverse();
        ids
    }

    /// The text of `ids` (special tokens left out).
    pub fn decode(&self, ids: &[u32]) -> String {
        let mut s = String::new();
        for &id in ids {
            if self.special.contains(&id) {
                continue;
            }
            if let Some(p) = self.by_id.get(id as usize) {
                s.push_str(p);
            }
        }
        s.replace(MARK, " ")
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }
}
