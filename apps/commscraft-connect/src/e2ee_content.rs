//! The content of an end-to-end meeting at a CommSCraft Core: whiteboards, polls, shared
//! notes and presentations as operations of `commscraft_meeting_content`, sent through the
//! meeting's MLS group, shown
//! with the same views as the content of a Skype for Business meeting. What the user does
//! becomes operations to send; what the board holds after a change is compared with what
//! the view was told, and only the difference goes to the view.

use commscraft_meeting_content::slides as model;
use commscraft_meeting_content::{notes, Board, Error, Object, ObjectId, Op, Tool, PRESENTED};
use commscraft_ui::content::{
    ContentChange as Ch, ContentKind, Draw, NewContent, Poll, Shape, ShapeKind, MAX_NOTE,
};
use commscraft_ui::model::clean;
use commscraft_ui::slides as view;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Shapes one erase removes at most (each is one message).
const MAX_ERASE: usize = 256;
/// Versions of a note kept, so an edit started from one of them is compared with it.
const NOTE_VERSIONS: usize = 64;

/// One content item as the view was told it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Shown {
    title: String,
    poll: Option<Poll>,
    shapes: BTreeSet<ObjectId>,
    /// A presentation's slide count and the slide shown.
    deck: Option<(usize, usize)>,
}

/// A version of a note as the view was told it: the paragraphs with their texts as shown
/// (cleaned as the view cleans them, shared between versions), and their write times.
#[derive(Debug)]
struct NoteVersion {
    number: u64,
    paragraphs: Vec<notes::Paragraph<Arc<str>>>,
    times: Vec<u64>,
    /// Longer than the view shows: not edited from it.
    long: bool,
}

/// The versions of a note, newest last.
type Versions = std::collections::VecDeque<NoteVersion>;

/// The text of a version for the view: its lines, only as many as the view shows.
fn shown_text(v: &NoteVersion) -> String {
    let mut chars = 0usize;
    let lines: Vec<&str> = v
        .paragraphs
        .iter()
        .map(|p| p.2.as_ref())
        .take_while(|t| {
            chars = chars.saturating_add(t.chars().count() + 1);
            chars <= MAX_NOTE + 1
        })
        .collect();
    lines.join("\n")
}

/// A new version of a note from its paragraphs (ID, position, write time, text): texts of
/// paragraphs not written since `last` are shared with it, the others cleaned as the view
/// cleans them.
fn note_version(
    number: u64,
    last: Option<&NoteVersion>,
    p: &[(ObjectId, u64, u64, &str)],
) -> NoteVersion {
    let known: BTreeMap<(ObjectId, u64), &Arc<str>> = last
        .map(|l| {
            l.paragraphs
                .iter()
                .zip(&l.times)
                .map(|(a, t)| ((a.0, *t), &a.2))
                .collect()
        })
        .unwrap_or_default();
    let mut long = false;
    let mut chars = 0usize;
    let paragraphs = p
        .iter()
        .map(|(id, pos, time, text)| {
            let shown = match known.get(&(*id, *time)) {
                Some(t) => Arc::clone(t),
                None => Arc::from(clean(text, MAX_NOTE, false)),
            };
            chars = chars.saturating_add(shown.chars().count() + 1);
            long |= chars > MAX_NOTE;
            (*id, *pos, shown)
        })
        .collect();
    NoteVersion {
        number,
        paragraphs,
        times: p.iter().map(|(_, _, t, _)| *t).collect(),
        long,
    }
}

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
    /// Notes whose newest version the view has (all again after a replay).
    told: BTreeSet<ObjectId>,
    /// The next version number (shared by all notes, so a number is never given twice).
    version: u64,
    /// Slides as the view was told them: their write time and their presentation's pictures'
    /// version.
    slides_told: BTreeMap<ObjectId, (u64, u64)>,
    /// Presentations' shared pictures by (presentation, place): write time and picture.
    shared: BTreeMap<(ObjectId, u16), (u64, Arc<view::Encoded>)>,
    /// Per presentation, raised when one of its shared pictures changed.
    shared_version: BTreeMap<ObjectId, u64>,
    /// The notes of the presentations this member presented, kept here only.
    deck_notes: BTreeMap<ObjectId, Vec<Vec<String>>>,
    notes_told: BTreeSet<ObjectId>,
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
            told: BTreeSet::new(),
            version: 0,
            slides_told: BTreeMap::new(),
            shared: BTreeMap::new(),
            shared_version: BTreeMap::new(),
            deck_notes: BTreeMap::new(),
            notes_told: BTreeSet::new(),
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
            NewContent::Notes { title } => Object::Note { title, cleared: 0 },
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
    /// that version as the view showed it, so others' changes to other paragraphs stay and
    /// what the view cleaned is not written back. Refused when that version is no longer kept
    /// (comparing with another would undo others' changes) or the note is longer than the view
    /// shows. When a write is refused partway, what was applied is still sent, so the others
    /// see what this board shows. `new_id` gives the new paragraphs' IDs.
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
            .and_then(|v| v.iter().find(|n| n.number == version))
            .filter(|n| !n.long)
            .ok_or(Error::Full)?;
        let ops = notes::edit(note, &base.paragraphs, text, new_id)?;
        let mut sent = Vec::new();
        for op in ops {
            if let Err(e) = self.local(op, &mut sent) {
                if sent.is_empty() {
                    return Err(e);
                }
                break;
            }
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
        self.told.clear();
        self.slides_told.clear();
        self.notes_told.clear();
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
                        deck: None,
                    };
                    now.insert(e.id, (ContentKind::Whiteboard, s));
                }
                Some(Object::Note { title, .. }) => {
                    let s = Shown {
                        title: title.clone(),
                        poll: None,
                        shapes: BTreeSet::new(),
                        deck: None,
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
                        deck: None,
                    };
                    now.insert(e.id, (ContentKind::Poll, s));
                }
                Some(Object::Deck {
                    title, slides, at, ..
                }) => {
                    let s = Shown {
                        title: title.clone(),
                        poll: None,
                        shapes: BTreeSet::new(),
                        deck: Some((usize::from(*slides), usize::from(*at))),
                    };
                    now.insert(e.id, (ContentKind::Slides, s));
                }
                Some(Object::Presented { content }) => presented = Some(*content),
                _ => {}
            }
        }
        let mut new_shapes: BTreeMap<ObjectId, Vec<Shape>> = BTreeMap::new();
        // Every note's paragraphs, in the same pass.
        let mut paragraphs: BTreeMap<ObjectId, Vec<(ObjectId, u64, u64, &str)>> = now
            .iter()
            .filter(|(_, (k, _))| *k == ContentKind::Notes)
            .map(|(id, _)| (*id, Vec::new()))
            .collect();
        // Every presentation's slides, in the same pass; shared pictures that changed are
        // taken now, so the slides that show them are told again.
        let mut slides: BTreeMap<ObjectId, Vec<(ObjectId, u64, u16, &model::Slide)>> =
            BTreeMap::new();
        for e in self.board.entries() {
            let Some(o) = &e.object else { continue };
            if let Object::Paragraph { note, pos, text } = o {
                if let Some(list) = paragraphs.get_mut(note) {
                    list.push((e.id, *pos, e.time, text.as_str()));
                }
                continue;
            }
            match o {
                Object::Slide { deck, index, slide } => {
                    slides
                        .entry(*deck)
                        .or_default()
                        .push((e.id, e.time, *index, slide));
                    continue;
                }
                Object::Picture {
                    deck,
                    index,
                    picture,
                } => {
                    if self.shared.get(&(*deck, *index)).map(|p| p.0) != Some(e.time) {
                        let p = Arc::new(view::Encoded {
                            png: picture.format == model::Format::Png,
                            data: picture.data.clone(),
                        });
                        self.shared.insert((*deck, *index), (e.time, p));
                        let v = self.shared_version.entry(*deck).or_default();
                        *v = v.saturating_add(1);
                    }
                    continue;
                }
                _ => {}
            }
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
            self.told.remove(&id);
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
            if let Some(mut p) = paragraphs.remove(&id) {
                p.sort_by_key(|(id, pos, ..)| (*pos, *id));
                let v = self.versions.entry(id).or_default();
                // Unchanged when the same paragraphs are at the same places, written at the
                // same times: then nothing is copied.
                let same = v.back().is_some_and(|last| {
                    last.paragraphs.len() == p.len()
                        && last
                            .paragraphs
                            .iter()
                            .zip(&last.times)
                            .zip(&p)
                            .all(|((a, t), b)| a.0 == b.0 && a.1 == b.1 && *t == b.2)
                });
                if !same {
                    self.version = self.version.saturating_add(1);
                    v.push_back(note_version(self.version, v.back(), &p));
                    while v.len() > NOTE_VERSIONS {
                        v.pop_front();
                    }
                    self.told.remove(&id);
                }
                if let Some(last) = v.back().filter(|_| !self.told.contains(&id)) {
                    out.push(Ch::NoteText {
                        id: n,
                        text: shown_text(last),
                        version: last.number,
                    });
                    self.told.insert(id);
                }
            }
            if let Some(list) = new_shapes.remove(&id) {
                out.push(Ch::Shapes {
                    id: n,
                    shapes: list,
                });
            }
            if let Some((count, at)) = s.deck {
                if old.as_ref().and_then(|o| o.deck) != s.deck {
                    out.push(Ch::Deck { id: n, count, at });
                }
                let version = self.shared_version.get(&id).copied().unwrap_or(0);
                for (sid, time, index, slide) in slides.remove(&id).unwrap_or_default() {
                    if usize::from(index) >= count
                        || self.slides_told.get(&sid) == Some(&(time, version))
                    {
                        continue;
                    }
                    out.push(Ch::Slide {
                        id: n,
                        index: usize::from(index),
                        slide: Arc::new(slide_view(slide, id, &self.shared)),
                    });
                    self.slides_told.insert(sid, (time, version));
                }
                if let Some(notes) = self.deck_notes.get(&id) {
                    if self.notes_told.insert(id) {
                        out.push(Ch::SlideNotes {
                            id: n,
                            notes: notes.clone(),
                        });
                    }
                }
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
        self.slides_told.retain(|id, _| live.contains(id));
        let decks = &self.shown;
        self.shared.retain(|(d, _), _| decks.contains_key(d));
        self.shared_version.retain(|d, _| decks.contains_key(d));
        self.deck_notes.retain(|d, _| decks.contains_key(d));
        self.notes_told.retain(|d| decks.contains_key(d));
        self.numbers.keep(&live);
        out
    }

    /// A presentation, presented at once: its slides and shared pictures (encoded by
    /// `commscraft-odp`) and the presenter's notes, kept here only. When the content has no
    /// room for it, the other presentations go first; refused when it has none even then.
    pub fn present(
        &mut self,
        id: ObjectId,
        title: &str,
        slides: Vec<model::Slide>,
        pictures: Vec<model::Picture>,
        notes: Vec<Vec<String>>,
    ) -> Result<(Vec<Vec<u8>>, Vec<Ch>), Error> {
        let deck = model::deck_id(id);
        let ops = model::present(deck, title, slides, pictures);
        let needed: usize = ops
            .iter()
            .map(|op| match op {
                Op::Set { object, .. } => commscraft_meeting_content::wire::object_len(object),
                _ => 0,
            })
            .sum();
        let mut sent = Vec::new();
        if needed > self.board.room() {
            let others: Vec<ObjectId> = self
                .board
                .objects()
                .filter(|(_, o)| matches!(o, Object::Deck { .. }))
                .map(|(i, _)| *i)
                .collect();
            for d in others {
                self.local(Op::Delete { id: d, time: 0 }, &mut sent)?;
            }
            if needed > self.board.room() {
                // What was removed is sent all the same, so every member holds the same.
                return if sent.is_empty() {
                    Err(Error::Full)
                } else {
                    Ok((sent, self.sync()))
                };
            }
        }
        self.deck_notes.insert(deck, notes);
        for op in ops {
            if let Err(e) = self.local(op, &mut sent) {
                if sent.is_empty() {
                    return Err(e);
                }
                break;
            }
        }
        Ok((sent, self.sync()))
    }

    /// The slide of presentation `content` shown to everybody.
    pub fn show_slide(
        &mut self,
        content: i64,
        at: usize,
    ) -> Result<(Vec<Vec<u8>>, Vec<Ch>), Error> {
        let deck = *self.numbers.id(content).ok_or(Error::Malformed)?;
        let Some(Object::Deck {
            title,
            slides,
            cleared,
            ..
        }) = self.board.get(&deck).cloned()
        else {
            return Err(Error::Malformed);
        };
        let at = u16::try_from(at).map_err(|_| Error::Malformed)?;
        let mut sent = Vec::new();
        self.local(
            Op::Set {
                id: deck,
                time: 0,
                object: Object::Deck {
                    title,
                    slides,
                    at,
                    cleared,
                },
            },
            &mut sent,
        )?;
        Ok((sent, self.sync()))
    }
}

fn rgb(c: u32) -> [u8; 3] {
    let [_, r, g, b] = c.to_be_bytes();
    [r, g, b]
}

/// A slide as the view draws it; its pictures stay encoded until shown.
fn slide_view(
    s: &model::Slide,
    deck: ObjectId,
    shared: &BTreeMap<(ObjectId, u16), (u64, Arc<view::Encoded>)>,
) -> view::SlideView {
    let area = |r: &model::Rect| view::Area {
        x: r.x,
        y: r.y,
        w: r.w,
        h: r.h,
    };
    let items = s
        .items
        .iter()
        .map(|item| match item {
            model::Item::Shape {
                points,
                closed,
                fill,
                line,
            } => view::SlideItem::Shape {
                points: points.clone(),
                closed: *closed,
                fill: fill.map(rgb),
                line: line.map(|l| (rgb(l.colour), l.width)),
            },
            model::Item::Text {
                rect,
                valign,
                paragraphs,
            } => view::SlideItem::Text {
                area: area(rect),
                valign: match valign {
                    model::VAlign::Top => view::VAlign::Top,
                    model::VAlign::Middle => view::VAlign::Middle,
                    model::VAlign::Bottom => view::VAlign::Bottom,
                },
                lines: paragraphs
                    .iter()
                    .map(|p| view::TextLine {
                        align: match p.align {
                            model::Align::Start => view::Align::Start,
                            model::Align::Centre => view::Align::Centre,
                            model::Align::End => view::Align::End,
                            model::Align::Justify => view::Align::Justify,
                        },
                        level: p.level,
                        runs: p
                            .runs
                            .iter()
                            .map(|r| view::TextRun {
                                text: r.text.clone(),
                                size: r.size,
                                colour: rgb(r.colour),
                                bold: r.bold,
                                italic: r.italic,
                                underline: r.underline,
                            })
                            .collect(),
                    })
                    .collect(),
            },
            model::Item::Picture { rect, source } => view::SlideItem::Picture {
                area: area(rect),
                picture: match source {
                    model::Source::Inline(p) => Some(Arc::new(view::Encoded {
                        png: p.format == model::Format::Png,
                        data: p.data.clone(),
                    })),
                    model::Source::Shared(i) => shared.get(&(deck, *i)).map(|(_, p)| p.clone()),
                },
            },
        })
        .collect();
    view::SlideView {
        width: s.width,
        height: s.height,
        background: s.background.map(rgb),
        items,
    }
}

/// A slide's picture decoded for the view, within `commscraft-odp`'s bounds.
pub fn decode_picture(p: &view::Encoded) -> Option<view::Rgba> {
    let format = if p.png {
        model::Format::Png
    } else {
        model::Format::Jpeg
    };
    let (width, height, pixels) = commscraft_odp::picture::decode(format, &p.data)?;
    Some(view::Rgba {
        width,
        height,
        pixels,
    })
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
        // A version no longer kept is refused: comparing with another would undo others'.
        assert!(a.edit_note(1, 9999, "x", &mut ids).is_err());
        // After a replay the view gets the notes again, at their version.
        let again = a.replay();
        let (text, v) = note_text(&again).unwrap();
        assert_eq!(text, "ONE\n2\nTHREE");
        // What the view cleaned is not written back: bob writes a tab, alice changes another
        // line from the cleaned text she sees; bob's paragraph stays as he wrote it.
        let tabbed = b.board.local(
            B,
            Op::Set {
                id: [0x77; 16],
                time: 0,
                object: Object::Paragraph {
                    note: [1; 16],
                    pos: u64::MAX / 2,
                    text: "a\tb".into(),
                },
            },
        );
        let mut seen = None;
        if let Ok(op) = tabbed {
            seen = note_text(&a.receive(B, &op.encode(), false).unwrap());
        }
        let (shown, v2) = seen.unwrap();
        assert!(v2 > v);
        assert!(shown.ends_with("a b"), "{shown:?}");
        let edited = shown.replacen("ONE", "one!", 1);
        let (sent, _) = a.edit_note(1, v2, &edited, &mut ids).unwrap();
        assert_eq!(sent.len(), 1);
        let p: Vec<_> = notes::paragraphs(&a.board, &[1; 16]);
        assert!(p.iter().any(|(_, _, t)| t == "a\tb"));
    }

    /// Two members: what one does, the other's view shows the same way; a member who joins
    /// later gets it all from a snapshot.
    /// A presentation reaches the other member: its slides (a shared picture shown on both)
    /// and the slide shown, moved on by either; the notes stay with the presenter; a new one
    /// that does not fit beside it takes its place.
    #[test]
    fn two_members_see_the_same_presentation() {
        use commscraft_meeting_content::slides::*;
        let (mut a, _) = E2eeContent::new(A);
        let (mut b, _) = E2eeContent::new(B);
        let deliver = |from: &str, to: &mut E2eeContent, sent: Vec<Vec<u8>>| {
            let mut all = Vec::new();
            for m in sent {
                all.extend(to.receive(from, &m, false).unwrap());
            }
            all
        };
        let slide = |t: &str| Slide {
            width: 28000,
            height: 15750,
            background: Some(0xff_ffff),
            items: vec![
                Item::Picture {
                    rect: Rect::default(),
                    source: Source::Shared(0),
                },
                Item::Text {
                    rect: Rect {
                        x: 0,
                        y: 0,
                        w: 1000,
                        h: 1000,
                    },
                    valign: VAlign::Top,
                    paragraphs: vec![Paragraph {
                        align: Align::Start,
                        level: 0,
                        runs: vec![Run {
                            text: t.into(),
                            size: 240,
                            colour: 0,
                            bold: false,
                            italic: false,
                            underline: false,
                        }],
                    }],
                },
            ],
        };
        let png = {
            let mut out = Vec::new();
            image::DynamicImage::ImageRgba8(image::RgbaImage::new(2, 2))
                .write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png)
                .unwrap();
            out
        };
        let picture = Picture {
            format: Format::Png,
            data: png,
        };
        let jpeg = |n: usize| Picture {
            format: Format::Jpeg,
            data: [&[0xFF, 0xD8, 0xFF][..], &vec![0; n]].concat(),
        };
        let (sent, changes) = a
            .present(
                [9; 16],
                "Plan",
                vec![slide("One"), slide("Two")],
                vec![picture, jpeg(600 * 1024)],
                vec![vec!["say hi".into()], vec![]],
            )
            .unwrap();
        assert!(changes.contains(&Ch::Deck {
            id: 1,
            count: 2,
            at: 0
        }));
        assert!(changes.contains(&Ch::SlideNotes {
            id: 1,
            notes: vec![vec!["say hi".into()], vec![]]
        }));
        let seen = deliver(A, &mut b, sent);
        assert!(seen.contains(&Ch::Presented(1)), "{seen:?}");
        assert!(!seen.iter().any(|c| matches!(c, Ch::SlideNotes { .. })));
        let shown: Vec<&view::SlideView> = seen
            .iter()
            .filter_map(|c| match c {
                Ch::Slide { slide, .. } => Some(slide.as_ref()),
                _ => None,
            })
            .collect();
        assert_eq!(shown.len(), 2);
        assert_eq!(shown[1].lines(), ["Two"]);
        let Some(view::SlideItem::Picture {
            picture: Some(p), ..
        }) = shown[0].items.first()
        else {
            panic!("{:?}", shown[0])
        };
        let rgba = decode_picture(p).unwrap();
        assert_eq!((rgba.width, rgba.height, rgba.pixels.len()), (2, 2, 16));
        // Bob moves it on; Alice sees it.
        let (sent, _) = b.show_slide(1, 1).unwrap();
        let seen = deliver(B, &mut a, sent);
        assert_eq!(
            seen,
            vec![Ch::Deck {
                id: 1,
                count: 2,
                at: 1
            }]
        );
        assert!(b.show_slide(1, 2).is_err());
        // A presentation too large beside it takes its place.
        // 9 × 850 KiB: room for it only without the 600 KiB of the first.
        let pictures = vec![jpeg(850 * 1024); 9];
        let (sent, changes) = a
            .present([7; 16], "Big", vec![slide("x")], pictures, Vec::new())
            .unwrap();
        assert!(changes.contains(&Ch::Removed(1)), "{:?}", changes.first());
        deliver(A, &mut b, sent);
        assert!(!b
            .board
            .objects()
            .any(|(_, o)| matches!(o, Object::Deck { title, .. } if title == "Plan")));
    }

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
