//! Shared notes as lines of text: a note's paragraphs ([`Object::Paragraph`]) joined by line
//! breaks, and an edit turned into the writes of the paragraphs it changed (**inference**, our
//! own design). The edit is compared with the paragraphs the user started from, not with what
//! the note holds now: paragraphs others changed or added meanwhile are left alone, so they
//! keep their words; in the same paragraph the later write counts, as for every object.

use crate::{Board, Error, Object, ObjectId, Op, MAX_OBJECTS, MAX_TEXT};

/// A paragraph as an edit starts from it: ID, position, text.
pub type Paragraph = (ObjectId, u64, String);

/// Room between two new paragraphs' positions, so that many can be put between later.
const GAP: u64 = 1 << 32;
/// Where the first paragraph of an empty note goes: room before and after.
const FIRST: u64 = 1 << 62;

/// A note's paragraphs as an edit starts from them, in their order.
pub fn paragraphs(board: &Board, note: &ObjectId) -> Vec<Paragraph> {
    board
        .paragraphs(note)
        .into_iter()
        .map(|(id, pos, text)| (id, pos, text.to_string()))
        .collect()
}

/// The text of paragraphs: one line each.
pub fn text(paragraphs: &[Paragraph]) -> String {
    let lines: Vec<&str> = paragraphs.iter().map(|(_, _, t)| t.as_str()).collect();
    lines.join("\n")
}

/// Cells of the comparison table at most (old × new lines in the changed middle); beyond it,
/// the middle is compared line for line.
const MAX_CELLS: usize = 1 << 20;

/// Lines of `old` and `new` that stay: pairs of indices of a longest common subsequence.
fn common(old: &[Paragraph], new: &[&str]) -> Vec<(usize, usize)> {
    let (n, m) = (old.len(), new.len());
    if n == 0 || m == 0 || n.saturating_mul(m) > MAX_CELLS {
        return Vec::new();
    }
    // len[i][j]: the longest common subsequence of old[i..] and new[j..].
    let w = m + 1;
    let mut len = vec![0u32; (n + 1) * w];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            let v = if old.get(i).map(|o| o.2.as_str()) == new.get(j).copied() {
                len.get((i + 1) * w + j + 1).copied().unwrap_or(0) + 1
            } else {
                let down = len.get((i + 1) * w + j).copied().unwrap_or(0);
                let right = len.get(i * w + j + 1).copied().unwrap_or(0);
                down.max(right)
            };
            if let Some(c) = len.get_mut(i * w + j) {
                *c = v;
            }
        }
    }
    let mut pairs = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if old.get(i).map(|o| o.2.as_str()) == new.get(j).copied() {
            pairs.push((i, j));
            i += 1;
            j += 1;
        } else if len.get((i + 1) * w + j) >= len.get(i * w + j + 1) {
            i += 1;
        } else {
            j += 1;
        }
    }
    pairs
}

/// The writes that turn `base` (the paragraphs of `note` the edit started from) into `text`:
/// lines that stay keep their paragraph; between them, changed lines are set again in their
/// paragraph's place, removed ones deleted, new ones put between their neighbours with IDs from
/// `new_id`. The writes carry time 0 (the board stamps them).
pub fn edit(
    note: ObjectId,
    base: &[Paragraph],
    text: &str,
    new_id: &mut dyn FnMut() -> Option<ObjectId>,
) -> Result<Vec<Op>, Error> {
    let lines: Vec<&str> = if text.is_empty() {
        Vec::new()
    } else {
        text.split('\n').map(|l| l.trim_end_matches('\r')).collect()
    };
    if lines.len() > MAX_OBJECTS || lines.iter().any(|l| l.len() > MAX_TEXT) {
        return Err(Error::Full);
    }
    // The common start and end stay; in the middle, a longest common subsequence.
    let same = |b: &Paragraph, l: &&str| b.2 == *l;
    let start = base
        .iter()
        .zip(&lines)
        .take_while(|(b, l)| same(b, l))
        .count();
    let end = base
        .iter()
        .skip(start)
        .rev()
        .zip(lines.iter().skip(start).rev())
        .take_while(|(b, l)| same(b, l))
        .count();
    let (bn, ln) = (base.len() - end, lines.len() - end);
    let middle = common(
        base.get(start..bn).unwrap_or_default(),
        lines.get(start..ln).unwrap_or_default(),
    );
    // The kept lines as (base index, line index), with the end as a last stop.
    let mut stops: Vec<(usize, usize)> = (0..start).map(|i| (i, i)).collect();
    stops.extend(middle.iter().map(|(i, j)| (start + i, start + j)));
    stops.push((bn, ln));
    let mut ops = Vec::new();
    let mut from = (0usize, 0usize);
    let mut prev: Option<usize> = None;
    for (bi, li) in stops {
        let old = base.get(from.0..bi).unwrap_or_default();
        let new = lines.get(from.1..li).unwrap_or_default();
        let hi = base.get(bi).filter(|_| bi < base.len()).map(|b| b.1);
        gap(
            note,
            old,
            new,
            prev.and_then(|p| base.get(p)).map(|b| b.1),
            hi,
            new_id,
            &mut ops,
        )?;
        prev = Some(bi);
        from = (bi + 1, li + 1);
    }
    Ok(ops)
}

/// The writes for one changed stretch: `old` paragraphs became `new` lines, between the
/// positions `lo` and `hi` of the paragraphs kept around them (none: the note's start or end).
fn gap(
    note: ObjectId,
    old: &[Paragraph],
    new: &[&str],
    lo: Option<u64>,
    hi: Option<u64>,
    new_id: &mut dyn FnMut() -> Option<ObjectId>,
    ops: &mut Vec<Op>,
) -> Result<(), Error> {
    let paragraph = |pos: u64, text: &str| Object::Paragraph {
        note,
        pos,
        text: text.to_string(),
    };
    // Paragraph for paragraph: changed ones are set again where they are.
    for (b, l) in old.iter().zip(new) {
        if b.2 != *l {
            ops.push(Op::Set {
                id: b.0,
                time: 0,
                object: paragraph(b.1, l),
            });
        }
    }
    for b in old.iter().skip(new.len()) {
        ops.push(Op::Delete { id: b.0, time: 0 });
    }
    let added = new.get(old.len()..).unwrap_or_default();
    if added.is_empty() {
        return Ok(());
    }
    // After the last paragraph of this stretch that was set again, else after `lo`.
    let lo = old
        .get(new.len().min(old.len()).wrapping_sub(1))
        .map(|b| b.1)
        .or(lo);
    let n = u64::try_from(added.len()).map_err(|_| Error::Full)?;
    let span = n.saturating_add(1).saturating_mul(GAP);
    let (lo, hi) = match (lo, hi) {
        (Some(lo), Some(hi)) => (lo, hi),
        (Some(lo), None) => (lo, lo.saturating_add(span)),
        (None, Some(hi)) => (hi.saturating_sub(span), hi),
        (None, None) => (FIRST, FIRST.saturating_add(span)),
    };
    // No room left between two neighbours: next to each other (the IDs order them).
    let step = (hi.saturating_sub(lo) / n.saturating_add(1)).max(1);
    let mut pos = lo;
    for l in added {
        pos = pos.saturating_add(step);
        let id = new_id().ok_or(Error::Full)?;
        ops.push(Op::Set {
            id,
            time: 0,
            object: paragraph(pos, l),
        });
    }
    Ok(())
}
