//! The content of an end-to-end meeting at a CommSCraft Core: whiteboards, polls and shared
//! notes as
//! operations of `commscraft_meeting_content`, sent through the meeting's MLS group, shown
//! with the same views as the content of a Skype for Business meeting. What the user does
//! becomes operations to send; what the board holds after a change is compared with what
//! the view was told, and only the difference goes to the view.

use commscraft_meeting_content::{notes, Board, Error, Object, ObjectId, Op, Tool, PRESENTED};
use commscraft_ui::content::{
    ContentChange as Ch, ContentKind, Draw, NewContent, Poll, Shape, ShapeKind,
};
use std::collections::{BTreeMap, BTreeSet};

/// Shapes one erase removes at most (each is one message).
const MAX_ERASE: usize = 256;
/// Versions of a note kept, so an edit started from one of them is compared with it.
const NOTE_VERSIONS: usize = 16;

/// One content item as the view was told it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Shown {
    title: String,
    poll: Option<Poll>,
    shapes: BTreeSet<ObjectId>,
    /// A note's paragraphs.
    note: Option<Vec<notes::Paragraph>>,
}

/// The versions of a note the view was told, newest last: (version, paragraphs).
type Versions = std::collections::VecDeque<(u64, Vec<notes::Paragraph>)>;

/// The view's numbers of objects, and back; a number is never used twice.
#[derive(Debug)]
struct Numbers {
    of: BTreeMap<ObjectId, i64>,
    id: BTreeMap<i64, ObjectId>,
    next: i64,
}

impl Default for Numbers {
    fn default() -> Self {
        Self {
            of: BTreeMap::new(),
            id: BTreeMap::new(),
            next: 1,
        }
    }
}

impl Numbers {
    fn number(&mut self, id: ObjectId) -> i64 {
        if let Some(n) = self.of.get(&id) {
            return *n;
        }
        let n = self.next;
        self.next = self.next.saturating_add(1);
        self.of.insert(id, n);
        self.id.insert(n, id);
        n
    }
    fn of(&self, id: &ObjectId) -> Option<i64> {
        self.of.get(id).copied()
    }
    fn id(&self, n: i64) -> Option<&ObjectId> {
        self.id.get(&n)
    }
    /// Only the objects the board still holds keep their numbers (bounded by the board).
    fn keep(&mut self, live: &BTreeSet<ObjectId>) {
        self.of.retain(|id, _| live.contains(id));
        let of = &self.of;
        self.id.retain(|_, id| of.contains_key(id));
    }
}

#[derive(Debug)]
pub struct E2eeContent {
    board: Board,
    me: String,
    numbers: Numbers,
    shown: BTreeMap<ObjectId, Shown>,
    presented: i64,
    /// Per note, the versions the view was told (bounded).
    versions: BTreeMap<ObjectId, Versions>,
    /// The next version number (shared by all notes, so a number is never given twice).
    version: u64,
}

impl E2eeContent {
    /// The content of a meeting this member (`me`, its SIP address) is in: connected at once.
    pub fn new(me: &str) -> (Self, Vec<Ch>) {
        let c = Self {
            board: Board::new(),
            me: me.to_ascii_lowercase(),
            numbers: Numbers::default(),
            shown: BTreeMap::new(),
            presented: 0,
            versions: BTreeMap::new(),
            version: 0,
        };
        (c, vec![Ch::Connected])
    }

    fn local(&mut self, op: Op, sent: &mut Vec<Vec<u8>>) -> Result<(), Error> {
        let op = self.board.local(&self.me, op)?;
        sent.push(op.encode());
        Ok(())
    }

    /// New content, presented to everybody: the messages to send and the view's changes.
    pub fn create(
        &mut self,
        new: NewContent,
        id: ObjectId,
    ) -> Result<(Vec<Vec<u8>>, Vec<Ch>), Error> {
        let object = match new {
            NewContent::Whiteboard { title } => Object::Whiteboard { title, cleared: 0 },
            NewContent::Poll { question, choices } => Object::Poll {
                question,
                choices,
                open: true,
            },
            NewContent::Notes { title } => Object::Note {
                title,
                text: String::new(),
            },
        };
        let mut sent = Vec::new();
        self.local(
            Op::Set {
                id,
                time: 0,
                object,
            },
            &mut sent,
        )?;
        // Created and sent: if presenting it fails (a full board), it stays created.
        let _ = self.local(
            Op::Set {
                id: PRESENTED,
                time: 0,
                object: Object::Presented { content: id },
            },
            &mut sent,
        );
        Ok((sent, self.sync()))
    }

    /// What the user drew on whiteboard `content`; `id` the new shape's ID.
    pub fn draw(
        &mut self,
        content: i64,
        draw: Draw,
        id: ObjectId,
    ) -> Result<(Vec<Vec<u8>>, Vec<Ch>), Error> {
        let board = *self.numbers.id(content).ok_or(Error::Malformed)?;
        let Some(Object::Whiteboard { title, .. }) = self.board.get(&board).cloned() else {
            return Err(Error::Malformed);
        };
        let colour = |c: [u8; 3]| u32::from_be_bytes([0, c[0], c[1], c[2]]);
        let mut sent = Vec::new();
        match draw {
            Draw::Stroke {
                kind,
                points,
                color,
                width,
            } => {
                let tool = match kind {
                    ShapeKind::Highlighter => Tool::Highlighter,
                    ShapeKind::Line => Tool::Line,
                    _ => Tool::Pen,
                };
                let points = match (tool, points.first(), points.last()) {
                    (Tool::Line, Some(a), Some(b)) => vec![*a, *b],
                    _ => points,
                };
                let object = Object::Stroke {
                    board,
                    tool,
                    colour: colour(color),
                    width: u16::try_from(width.max(1)).unwrap_or(u16::MAX),
                    points,
                };
                self.local(
                    Op::Set {
                        id,
                        time: 0,
                        object,
                    },
                    &mut sent,
                )?;
            }
            Draw::Text { at, text, color } => {
                let object = Object::Text {
                    board,
                    at,
                    colour: colour(color),
                    size: 12,
                    text,
                };
                self.local(
                    Op::Set {
                        id,
                        time: 0,
                        object,
                    },
                    &mut sent,
                )?;
            }
            Draw::Erase(ids) => {
                for n in ids.into_iter().take(MAX_ERASE) {
                    if let Some(shape) = self.numbers.id(n).copied() {
                        // What was erased already is sent, whatever the rest does.
                        if self
                            .local(Op::Delete { id: shape, time: 0 }, &mut sent)
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            Draw::Clear => {
                let object = Object::Whiteboard {
                    title,
                    cleared: u64::MAX,
                };
                self.local(
                    Op::Set {
                        id: board,
                        time: 0,
                        object,
                    },
                    &mut sent,
                )?;
            }
        }
        Ok((sent, self.sync()))
    }

    /// The user's vote on poll `content`.
    pub fn vote(&mut self, content: i64, choice: i64) -> Result<(Vec<Vec<u8>>, Vec<Ch>), Error> {
        let poll = *self.numbers.id(content).ok_or(Error::Malformed)?;
        let choice = u8::try_from(choice).map_err(|_| Error::Malformed)?;
        let mut sent = Vec::new();
        self.local(
            Op::Vote {
                poll,
                time: 0,
                choice,
            },
            &mut sent,
        )?;
        Ok((sent, self.sync()))
    }

    /// The user's new text of note `content`, edited from the text at `version`: compared with
    /// that version (or the current one, if it is no longer kept), so others' changes to
    /// other paragraphs stay. `new_id` gives the new paragraphs' IDs.
    pub fn edit_note(
        &mut self,
        content: i64,
        version: u64,
        text: &str,
        new_id: &mut dyn FnMut() -> Option<ObjectId>,
    ) -> Result<(Vec<Vec<u8>>, Vec<Ch>), Error> {
        let note = *self.numbers.id(content).ok_or(Error::Malformed)?;
        if !matches!(self.board.get(&note), Some(Object::Note { .. })) {
            return Err(Error::Malformed);
        }
        let base = self
            .versions
            .get(&note)
            .and_then(|v| v.iter().find(|(n, _)| *n == version))
            .map(|(_, p)| p.clone())
            .unwrap_or_else(|| notes::paragraphs(&self.board, &note));
        let mut sent = Vec::new();
        for op in notes::edit(note, &base, text, new_id)? {
            self.local(op, &mut sent)?;
        }
        Ok((sent, self.sync()))
    }

    /// An operation from the member `from` (as MLS authenticated it); `welcomer`: `from` is
    /// the member whose commit added this one, the only one whose snapshot counts.
    pub fn receive(&mut self, from: &str, data: &[u8], welcomer: bool) -> Result<Vec<Ch>, Error> {
        let op = Op::decode(data)?;
        if welcomer {
            self.board.welcomed_by(&from.to_ascii_lowercase());
        }
        if self.board.apply(&from.to_ascii_lowercase(), &op)? {
            Ok(self.sync())
        } else {
            Ok(Vec::new())
        }
    }

    /// The whole content again, for a view that left it and comes back.
    pub fn replay(&mut self) -> Vec<Ch> {
        self.shown.clear();
        self.versions.clear();
        self.presented = 0;
        let mut out = vec![Ch::Connected];
        out.extend(self.sync());
        out
    }

    /// The whole board, for members who joined.
    pub fn snapshot(&self) -> Vec<Vec<u8>> {
        self.board.snapshot().iter().map(Op::encode).collect()
    }

    /// What changed since the view was last told: added, changed and removed items, shapes
    /// and polls, and what is presented. Only new shapes are built; the rest is compared by ID.
    fn sync(&mut self) -> Vec<Ch> {
        let mut now: BTreeMap<ObjectId, (ContentKind, Shown)> = BTreeMap::new();
        let mut presented = None;
        for e in self.board.entries() {
            match &e.object {
                Some(Object::Whiteboard { title, .. }) => {
                    let s = Shown {
                        title: title.clone(),
                        poll: None,
                        shapes: BTreeSet::new(),
                        note: None,
                    };
                    now.insert(e.id, (ContentKind::Whiteboard, s));
                }
                Some(Object::Note { title, .. }) => {
                    let s = Shown {
                        title: title.clone(),
                        poll: None,
                        shapes: BTreeSet::new(),
                        note: Some(notes::paragraphs(&self.board, &e.id)),
                    };
                    now.insert(e.id, (ContentKind::Notes, s));
                }
                Some(Object::Poll {
                    question,
                    choices,
                    open,
                }) => {
                    let poll = Poll {
                        question: question.clone(),
                        choices: choices.clone(),
                        results: self.board.tally(&e.id).into_iter().map(i64::from).collect(),
                        open: *open,
                        my_vote: self.board.vote_of(&e.id, &self.me).map(i64::from),
                    };
                    let s = Shown {
                        title: question.chars().take(60).collect(),
                        poll: Some(poll),
                        shapes: BTreeSet::new(),
                        note: None,
                    };
                    now.insert(e.id, (ContentKind::Poll, s));
                }
                Some(Object::Presented { content }) => presented = Some(*content),
                _ => {}
            }
        }
        let mut new_shapes: BTreeMap<ObjectId, Vec<Shape>> = BTreeMap::new();
        for e in self.board.entries() {
            let Some(o) = &e.object else { continue };
            let Some(b) = o.board() else { continue };
            let Some((_, s)) = now.get_mut(b) else {
                continue;
            };
            s.shapes.insert(e.id);
            if !self
                .shown
                .get(b)
                .is_some_and(|old| old.shapes.contains(&e.id))
            {
                let n = self.numbers.number(e.id);
                if let Some(shape) = shape(n, e.time, o) {
                    new_shapes.entry(*b).or_default().push(shape);
                }
            }
        }
        let mut out = Vec::new();
        let gone: Vec<ObjectId> = self
            .shown
            .keys()
            .filter(|k| !now.contains_key(*k))
            .copied()
            .collect();
        for id in gone {
            self.shown.remove(&id);
            self.versions.remove(&id);
            if let Some(n) = self.numbers.of(&id) {
                out.push(Ch::Removed(n));
            }
        }
        for (id, (kind, s)) in now {
            let n = self.numbers.number(id);
            let old = self.shown.remove(&id);
            if old.is_none() {
                out.push(Ch::Added { id: n, kind });
            }
            if old.as_ref().map(|o| &o.title) != Some(&s.title) {
                out.push(Ch::Title {
                    id: n,
                    title: s.title.clone(),
                });
            }
            if let Some(p) = &s.poll {
                let was = old.as_ref().and_then(|o| o.poll.as_ref());
                if was.map(|w| (&w.question, &w.choices)) != Some((&p.question, &p.choices)) {
                    out.push(Ch::PollQuestion {
                        id: n,
                        question: p.question.clone(),
                        choices: p.choices.clone(),
                    });
                }
                if was.map(|w| &w.results) != Some(&p.results) {
                    out.push(Ch::PollResults {
                        id: n,
                        results: p.results.clone(),
                    });
                }
                if was.map(|w| w.open) != Some(p.open) {
                    out.push(Ch::PollOpen {
                        id: n,
                        open: p.open,
                    });
                }
                if was.map(|w| w.my_vote) != Some(p.my_vote) {
                    out.push(Ch::Voted {
                        id: n,
                        choice: p.my_vote.unwrap_or(-1),
                    });
                }
            }
            let removed: Vec<i64> = old
                .as_ref()
                .map(|o| {
                    o.shapes
                        .difference(&s.shapes)
                        .filter_map(|x| self.numbers.of(x))
                        .collect()
                })
                .unwrap_or_default();
            if !removed.is_empty() {
                out.push(Ch::ShapesRemoved {
                    id: n,
                    ids: removed,
                    all: false,
                });
            }
            if let Some(p) = &s.note {
                if old.as_ref().and_then(|o| o.note.as_ref()) != Some(p) {
                    self.version = self.version.saturating_add(1);
                    let v = self.versions.entry(id).or_default();
                    v.push_back((self.version, p.clone()));
                    while v.len() > NOTE_VERSIONS {
                        v.pop_front();
                    }
                    out.push(Ch::NoteText {
                        id: n,
                        text: notes::text(p),
                        version: self.version,
                    });
                }
            }
            if let Some(list) = new_shapes.remove(&id) {
                out.push(Ch::Shapes {
                    id: n,
                    shapes: list,
                });
            }
            self.shown.insert(id, s);
        }
        let p = presented
            .filter(|c| self.shown.contains_key(c))
            .and_then(|c| self.numbers.of(&c))
            .unwrap_or(0);
        if p != self.presented {
            self.presented = p;
            out.push(Ch::Presented(p));
        }
        let live: BTreeSet<ObjectId> = self.board.entries().map(|e| e.id).collect();
        self.numbers.keep(&live);
        out
    }
}

/// A shape as the view draws it, `z` its time (later on top).
fn shape(n: i64, time: u64, o: &Object) -> Option<Shape> {
    let rgb = |c: u32| {
        let [_, r, g, b] = c.to_be_bytes();
        [r, g, b]
    };
    let z = i64::try_from(time).unwrap_or(i64::MAX);
    Some(match o {
        Object::Stroke {
            tool,
            colour,
            width,
            points,
            ..
        } => Shape {
            id: n,
            z,
            kind: match tool {
                Tool::Pen => ShapeKind::Pen,
                Tool::Highlighter => ShapeKind::Highlighter,
                Tool::Line => ShapeKind::Line,
            },
            at: points.first().copied().unwrap_or((0, 0)),
            points: points.clone(),
            color: rgb(*colour),
            width: i32::from(*width),
            text: String::new(),
            size: 0,
        },
        Object::Text {
            at,
            colour,
            size,
            text,
            ..
        } => Shape {
            id: n,
            z,
            kind: ShapeKind::Text,
            at: *at,
            points: Vec::new(),
            color: rgb(*colour),
            width: 1,
            text: text.clone(),
            size: i32::from(*size),
        },
        _ => return None,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const A: &str = "sip:alice@example.test";
    const B: &str = "sip:bob@example.test";

    fn stroke() -> Draw {
        Draw::Stroke {
            kind: ShapeKind::Pen,
            points: vec![(1, 2), (3, 4)],
            color: [255, 0, 0],
            width: 3,
        }
    }

    /// The latest note text the changes told.
    fn note_text(changes: &[Ch]) -> Option<(String, u64)> {
        changes.iter().rev().find_map(|c| match c {
            Ch::NoteText { text, version, .. } => Some((text.clone(), *version)),
            _ => None,
        })
    }

    /// Shared notes: alice and bob edit from the same version at the same time; both keep the
    /// other's paragraph, and a stale version still compares with the text it was.
    #[test]
    fn shared_notes_merge_edits_from_the_same_version() {
        let (mut a, _) = E2eeContent::new(A);
        let (mut b, _) = E2eeContent::new(B);
        let mut n = 10u8;
        let mut ids = move || {
            n += 1;
            Some([n; 16])
        };
        let (sent, changes) = a
            .create(
                NewContent::Notes {
                    title: "Notes".into(),
                },
                [1; 16],
            )
            .unwrap();
        assert!(changes.contains(&Ch::Added {
            id: 1,
            kind: ContentKind::Notes
        }));
        assert_eq!(note_text(&changes), Some((String::new(), 1)));
        for m in sent {
            b.receive(A, &m, false).unwrap();
        }
        let (sent, changes) = a.edit_note(1, 1, "one\ntwo\nthree", &mut ids).unwrap();
        let (text, v_a) = note_text(&changes).unwrap();
        assert_eq!(text, "one\ntwo\nthree");
        let mut v_b = 0;
        for m in sent {
            if let Some((_, v)) = note_text(&b.receive(A, &m, false).unwrap()) {
                v_b = v;
            }
        }
        let (to_b, _) = a.edit_note(1, v_a, "ONE\ntwo\nthree", &mut ids).unwrap();
        let (to_a, _) = b.edit_note(1, v_b, "one\ntwo\nTHREE", &mut ids).unwrap();
        let mut last_a = None;
        for m in to_a {
            last_a = note_text(&a.receive(B, &m, false).unwrap()).or(last_a);
        }
        let mut last_b = None;
        for m in to_b {
            last_b = note_text(&b.receive(A, &m, false).unwrap()).or(last_b);
        }
        assert_eq!(last_a.unwrap().0, "ONE\ntwo\nTHREE");
        assert_eq!(last_b.unwrap().0, "ONE\ntwo\nTHREE");
        // An edit from the old version v_a: only "two" changed against it, alice's "ONE" and
        // bob's "THREE" stay.
        let (_, changes) = a.edit_note(1, v_a, "one\n2\nthree", &mut ids).unwrap();
        assert_eq!(note_text(&changes).unwrap().0, "ONE\n2\nTHREE");
        // Not a note.
        assert!(a.edit_note(99, 0, "x", &mut ids).is_err());
    }

    /// Two members: what one does, the other's view shows the same way; a member who joins
    /// later gets it all from a snapshot.
    #[test]
    fn two_members_see_the_same_whiteboard_and_poll() {
        let (mut a, start) = E2eeContent::new(A);
        assert_eq!(start, vec![Ch::Connected]);
        let (mut b, _) = E2eeContent::new(B);
        let deliver = |from: &str, to: &mut E2eeContent, sent: Vec<Vec<u8>>| {
            let mut all = Vec::new();
            for m in sent {
                all.extend(to.receive(from, &m, false).unwrap());
            }
            all
        };
        let (sent, changes) = a
            .create(
                NewContent::Whiteboard {
                    title: "Plan".into(),
                },
                [1; 16],
            )
            .unwrap();
        assert_eq!(
            changes,
            vec![
                Ch::Added {
                    id: 1,
                    kind: ContentKind::Whiteboard
                },
                Ch::Title {
                    id: 1,
                    title: "Plan".into()
                },
                Ch::Presented(1),
            ]
        );
        let seen = deliver(A, &mut b, sent);
        assert!(seen.contains(&Ch::Presented(1)), "{seen:?}");
        let (sent, changes) = b.draw(1, stroke(), [2; 16]).unwrap();
        assert!(matches!(&changes[..], [Ch::Shapes { id: 1, shapes }] if shapes.len() == 1));
        let seen = deliver(B, &mut a, sent);
        let [Ch::Shapes { id: 1, shapes }] = &seen[..] else {
            panic!("{seen:?}")
        };
        assert_eq!(shapes[0].color, [255, 0, 0]);
        let shape = shapes[0].id;
        // A poll, a vote of bob's: alice sees the result, only bob sees his own vote.
        let (sent, _) = a
            .create(
                NewContent::Poll {
                    question: "Lunch?".into(),
                    choices: vec!["Yes".into(), "No".into()],
                },
                [3; 16],
            )
            .unwrap();
        deliver(A, &mut b, sent);
        let poll = b.numbers.of(&[3; 16]).unwrap();
        let (sent, changes) = b.vote(poll, 1).unwrap();
        assert!(changes.contains(&Ch::Voted {
            id: poll,
            choice: 1
        }));
        let seen = deliver(B, &mut a, sent);
        let poll_a = a.numbers.of(&[3; 16]).unwrap();
        assert_eq!(
            seen,
            vec![Ch::PollResults {
                id: poll_a,
                results: vec![0, 1]
            }]
        );
        // A late member: all of it from the snapshot.
        let (mut c, _) = E2eeContent::new("sip:carol@example.test");
        let mut seen = Vec::new();
        // Only from the member that added carol.
        for m in a.snapshot() {
            assert!(c.receive(B, &m, false).unwrap().is_empty());
        }
        for m in a.snapshot() {
            seen.extend(c.receive(A, &m, true).unwrap());
        }
        assert!(seen
            .iter()
            .any(|x| matches!(x, Ch::Shapes { shapes, .. } if shapes.len() == 1)));
        assert!(seen
            .iter()
            .any(|x| matches!(x, Ch::PollResults { results, .. } if results == &vec![0, 1])));
        // Alice erases bob's stroke, then clears: bob's view loses it once.
        let (sent, changes) = a.draw(1, Draw::Erase(vec![shape]), [0; 16]).unwrap();
        assert_eq!(
            changes,
            vec![Ch::ShapesRemoved {
                id: 1,
                ids: vec![shape],
                all: false
            }]
        );
        let seen = deliver(A, &mut b, sent);
        assert!(matches!(&seen[..], [Ch::ShapesRemoved { id: 1, .. }]));
        let (sent, _) = a.draw(1, Draw::Clear, [0; 16]).unwrap();
        assert!(deliver(A, &mut b, sent).is_empty());
        // Drawing on something that is no whiteboard, or voting on nothing, is refused.
        assert!(a.draw(poll_a, stroke(), [4; 16]).is_err());
        assert!(a.vote(99, 0).is_err());
        // Hostile data changes nothing.
        assert!(b.receive(A, &[0xff, 0], false).is_err());
    }
}
