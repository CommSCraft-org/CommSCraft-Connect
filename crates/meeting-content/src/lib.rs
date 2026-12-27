//! A meeting's content at a CommSCraft Core – whiteboard, polls and notes – as operations its
//! members send each other end to end (inside MLS application messages, RFC 9420 §6.3.1), and
//! merge without a server: the server forwards them unread and keeps nothing.
//!
//! Sans I/O. [`Board::local`] makes an operation of the own member and applies it;
//! [`Board::apply`] applies one that arrived. Who sent it is the MLS-authenticated member
//! (RFC 9420 §6.3.2), passed in by the caller, never read from the content.
//!
//! Merging (**inference**, our design): every object has an ID chosen by its creator and a
//! Lamport time (Lamport 1978); the write with the later time wins, ties go to the larger sender
//! address – so every member ends with the same board whatever order the operations came in.
//! A deletion is a write too (a tombstone), so a later re-creation of the same ID needs a later
//! time; beyond [`MAX_TOMBSTONES`] the oldest are forgotten, and a horizon drops writes of
//! objects up to their time. A poll is changed only by its creator; a vote counts once per
//! member (its latest), on a poll that is open, and one that comes before its poll waits for
//! it. A member who joins gets the board as [`Op::Snapshot`]s, taken only from the member
//! whose commit added it ([`Board::welcomed_by`]). Times are bounded ([`MAX_TIME`],
//! [`MAX_AHEAD`]), so no write can stop the clock.
//!
//! Strokes and texts belong to a whiteboard. Clearing a whiteboard raises its `cleared` time
//! (the larger one always wins, so it merges in any order): its strokes and texts up to that
//! time are removed for good, and any that arrive later are dropped – so a clear is one
//! message, and what it removed leaves no tombstones. Deleting a whiteboard is a clear at its
//! time (kept when the whiteboard is set again). Strokes and texts on anything that is no
//! whiteboard are kept hidden, so the board is the same whatever came first. A note's
//! paragraphs and a presentation's slides ([`slides`]) are parts of theirs in the same way.
//! What is presented to everybody is one object under [`PRESENTED`], written by anyone; a
//! presentation's slide shown is in the presentation, moved on by anyone.
//!
//! All members are equal here (**inference**): who may present or draw is not checked, as the
//! Core that knows the roles does not see the content.
//!
//! Bounds (every input is hostile): [`MAX_MESSAGE`] octets per encoded operation, at most
//! [`MAX_OBJECTS`] objects on a board, [`MAX_BOARD`] octets
//! in all, [`MAX_POINTS`] points per stroke, texts and choices as the constants say; a message
//! beyond them is refused whole.

#![warn(missing_docs)]

use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
mod tests;

/// Octets of one encoded operation (a snapshot included): below the delivery limit of the
/// focus (960 KiB for an MLS message) with room for the MLS framing.
pub const MAX_MESSAGE: usize = 900 * 1024;
/// Objects on one board (not deleted).
pub const MAX_OBJECTS: usize = 4096;
/// Deleted objects one board remembers.
pub const MAX_TOMBSTONES: usize = 16384;
/// The ID of what is presented to everybody ([`Object::Presented`]).
pub const PRESENTED: ObjectId = [0; 16];
/// Encoded octets of all objects on one board: what a member keeps at most.
pub const MAX_BOARD: usize = 8 * 1024 * 1024;
/// Points of one stroke.
pub const MAX_POINTS: usize = 4096;
/// Octets of a text object, a note's text.
pub const MAX_TEXT: usize = 16 * 1024;
/// Octets of a title, a question or a choice.
pub const MAX_LABEL: usize = 512;
/// Choices of one poll.
pub const MAX_CHOICES: usize = 16;
/// Votes one board keeps (and one snapshot carries).
pub const MAX_VOTES: usize = 32 * 64;
/// Octets of a member's address.
pub const MAX_URI: usize = 256;
/// The largest time: far beyond what members reach (a million operations a second for
/// years), so no write can stop the clock.
pub const MAX_TIME: u64 = 1 << 48;
/// How far a write's time may be past the board's clock.
pub const MAX_AHEAD: u64 = 1 << 20;

/// Why an operation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Not an operation, or beyond a bound.
    Malformed,
    /// The board is full ([`MAX_OBJECTS`], [`MAX_BOARD`]) or its clock at [`MAX_TIME`].
    Full,
}

/// An object's ID, chosen at random by its creator (128 bits: collisions do not happen).
pub type ObjectId = [u8; 16];

/// The drawing tool of a stroke.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    /// A pen.
    Pen,
    /// A highlighter.
    Highlighter,
    /// A straight line.
    Line,
}

/// An object of the meeting's content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Object {
    /// A whiteboard: anyone renames or clears it. Strokes and texts up to `cleared` are gone.
    Whiteboard {
        /// The title.
        title: String,
        /// See above.
        cleared: u64,
    },
    /// A stroke on a whiteboard; coordinates in the board's own units.
    Stroke {
        /// The whiteboard.
        board: ObjectId,
        /// The tool.
        tool: Tool,
        /// 0xRRGGBB.
        colour: u32,
        /// The line width.
        width: u16,
        /// The points.
        points: Vec<(i32, i32)>,
    },
    /// A text on a whiteboard.
    Text {
        /// The whiteboard.
        board: ObjectId,
        /// Where it starts.
        at: (i32, i32),
        /// 0xRRGGBB.
        colour: u32,
        /// The font size.
        size: u16,
        /// The text.
        text: String,
    },
    /// A poll: only its creator changes it.
    Poll {
        /// The question.
        question: String,
        /// The choices.
        choices: Vec<String>,
        /// Whether votes are taken.
        open: bool,
    },
    /// Shared notes: their text is in their paragraphs ([`Object::Paragraph`], see
    /// [`notes`]). Like a whiteboard's, their deletion is a clear: paragraphs up to `cleared`
    /// are gone in any order.
    Note {
        /// The title.
        title: String,
        /// See above.
        cleared: u64,
    },
    /// One paragraph of a note, in the order of `pos` (then of the ID): members change
    /// different paragraphs at the same time without losing each other's words.
    Paragraph {
        /// The note.
        note: ObjectId,
        /// See above.
        pos: u64,
        /// The text.
        text: String,
    },
    /// What is presented to everybody (under [`PRESENTED`]; [`PRESENTED`] itself: nothing).
    Presented {
        /// The object presented.
        content: ObjectId,
    },
    /// A presentation of `slides` slides ([`Object::Slide`]), shown at slide `at` (from 0):
    /// anyone moves it on. Like a whiteboard's, its deletion is a clear: slides up to `cleared`
    /// are gone in any order.
    Deck {
        /// The title.
        title: String,
        /// See above.
        slides: u16,
        /// See above.
        at: u16,
        /// See above.
        cleared: u64,
    },
    /// One slide of a presentation, its place `index` (from 0).
    Slide {
        /// The presentation.
        deck: ObjectId,
        /// See above.
        index: u16,
        /// The slide.
        slide: Box<slides::Slide>,
    },
    /// A picture a presentation's slides share, its place `index` (see
    /// [`slides::Source::Shared`]).
    Picture {
        /// The presentation.
        deck: ObjectId,
        /// See above.
        index: u16,
        /// The picture.
        picture: slides::Picture,
    },
}

impl Object {
    /// The whiteboard a stroke or text belongs to.
    pub fn board(&self) -> Option<&ObjectId> {
        match self {
            Object::Stroke { board, .. } | Object::Text { board, .. } => Some(board),
            _ => None,
        }
    }

    /// The object this one is part of: a stroke's or text's whiteboard, a paragraph's note, a
    /// slide's presentation.
    pub fn parent(&self) -> Option<&ObjectId> {
        match self {
            Object::Paragraph { note, .. } => Some(note),
            Object::Slide { deck, .. } | Object::Picture { deck, .. } => Some(deck),
            o => o.board(),
        }
    }

    /// Whether `self` may hold `part` (a whiteboard its strokes and texts, a note its
    /// paragraphs, a presentation its slides).
    fn holds(&self, part: &Object) -> bool {
        match part {
            Object::Paragraph { .. } => matches!(self, Object::Note { .. }),
            Object::Slide { .. } | Object::Picture { .. } => matches!(self, Object::Deck { .. }),
            _ => matches!(self, Object::Whiteboard { .. }),
        }
    }

    /// Whether this object holds parts (a whiteboard, a note or a presentation).
    fn container(&self) -> bool {
        self.cleared().is_some()
    }

    /// A container's clear time (whiteboards, notes and presentations).
    fn cleared(&self) -> Option<u64> {
        match self {
            Object::Whiteboard { cleared, .. }
            | Object::Note { cleared, .. }
            | Object::Deck { cleared, .. } => Some(*cleared),
            _ => None,
        }
    }

    fn cleared_mut(&mut self) -> Option<&mut u64> {
        match self {
            Object::Whiteboard { cleared, .. }
            | Object::Note { cleared, .. }
            | Object::Deck { cleared, .. } => Some(cleared),
            _ => None,
        }
    }
}

/// An operation on the board.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// Create or change an object.
    Set {
        /// The object.
        id: ObjectId,
        /// The write's time.
        time: u64,
        /// Its new state.
        object: Object,
    },
    /// Delete an object.
    Delete {
        /// The object.
        id: ObjectId,
        /// The write's time.
        time: u64,
    },
    /// Vote on a poll: the choice's position.
    Vote {
        /// The poll.
        poll: ObjectId,
        /// The vote's time.
        time: u64,
        /// See above.
        choice: u8,
    },
    /// The whole board for a member who joined: objects (with their creator and last
    /// writer) and votes.
    Snapshot(Box<Snapshot>),
}

/// The whole board, for a member who joined.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Snapshot {
    /// The time up to which the board forgot deletions (see [`MAX_TOMBSTONES`]).
    pub horizon: u64,
    /// The objects.
    pub objects: Vec<Entry>,
    /// The votes: poll, voter, time, choice.
    pub votes: Vec<(ObjectId, String, u64, u8)>,
}

impl Op {
    /// The time of a write or vote (a snapshot has none).
    fn time(&self) -> Option<u64> {
        match self {
            Op::Set { time, .. } | Op::Delete { time, .. } | Op::Vote { time, .. } => Some(*time),
            Op::Snapshot(_) => None,
        }
    }
}

/// An object as a board keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The object's ID.
    pub id: ObjectId,
    /// The member who created it.
    pub creator: String,
    /// The time of the last write.
    pub time: u64,
    /// The member who wrote last.
    pub writer: String,
    /// `None`: deleted.
    pub object: Option<Object>,
}

/// One member's view of the meeting's content.
#[derive(Debug, Default)]
pub struct Board {
    clock: u64,
    /// Encoded octets of the objects (see [`MAX_BOARD`]).
    octets: usize,
    /// Deleted objects kept, by (time, ID): the oldest is forgotten first.
    graves: BTreeSet<(u64, ObjectId)>,
    /// Deletions up to this time are forgotten: an object not on the board written up to it
    /// is dropped, as the deletion it may come after.
    horizon: u64,
    objects: BTreeMap<ObjectId, Entry>,
    /// (poll, voter) → (time, choice).
    votes: BTreeMap<(ObjectId, String), (u64, u8)>,
    /// Votes on polls not on the board yet, counted once the poll comes (bounded).
    early: BTreeMap<(ObjectId, String), (u64, u8)>,
    /// The member whose snapshot counts: the one whose commit added this member.
    welcomer: Option<String>,
}

impl Board {
    /// An empty board.
    pub fn new() -> Self {
        Self::default()
    }

    /// The member whose commit added this one (MLS names it): only its snapshot counts, as
    /// that member vouches for the others' writes and votes in it.
    pub fn welcomed_by(&mut self, member: &str) {
        self.welcomer = Some(member.to_ascii_lowercase());
    }

    /// Strokes and texts are shown on a whiteboard, paragraphs in a note (or one not seen
    /// yet); on anything else, or a deleted one, they stay hidden.
    fn shown(&self, o: &Object) -> bool {
        o.parent().is_none_or(|b| {
            self.objects
                .get(b)
                .is_none_or(|e| e.object.as_ref().is_some_and(|p| p.holds(o)))
        })
    }

    /// The paragraphs of a note shown, in their order: (ID, position, text).
    pub fn paragraphs(&self, note: &ObjectId) -> Vec<(ObjectId, u64, &str)> {
        let mut v: Vec<(ObjectId, u64, &str)> = self
            .entries()
            .filter_map(|e| match &e.object {
                Some(Object::Paragraph { note: n, pos, text }) if n == note => {
                    Some((e.id, *pos, text.as_str()))
                }
                _ => None,
            })
            .collect();
        v.sort_by_key(|a| (a.1, a.0));
        v
    }

    fn object(&self, id: &ObjectId) -> Option<&Object> {
        self.objects.get(id).and_then(|e| e.object.as_ref())
    }

    /// Encoded octets a board still takes before it is full ([`MAX_BOARD`]).
    pub fn room(&self) -> usize {
        MAX_BOARD.saturating_sub(self.octets)
    }

    /// The presentations to remove before `objects` new objects of `octets` octets fit: the
    /// oldest first, as few as needed; `None` when they do not fit even without any.
    pub fn room_for(&self, objects: usize, octets: usize) -> Option<Vec<ObjectId>> {
        let mut live = self.objects.len().saturating_sub(self.graves.len());
        let mut used = self.octets;
        let mut decks: Vec<&Entry> = self
            .objects
            .values()
            .filter(|e| matches!(e.object, Some(Object::Deck { .. })))
            .collect();
        decks.sort_by_key(|e| (e.time, e.id));
        let fits = |live: usize, used: usize| {
            live.saturating_add(objects) <= MAX_OBJECTS && used.saturating_add(octets) <= MAX_BOARD
        };
        let mut gone = Vec::new();
        for d in decks {
            if fits(live, used) {
                break;
            }
            // The presentation becomes a deletion; its parts go with it.
            let parts = self
                .objects
                .values()
                .filter(|e| e.object.as_ref().and_then(Object::parent) == Some(&d.id));
            for p in parts {
                live = live.saturating_sub(1);
                used = used.saturating_sub(size(p.object.as_ref()));
            }
            live = live.saturating_sub(1);
            used = used.saturating_sub(size(d.object.as_ref()));
            gone.push(d.id);
        }
        fits(live, used).then_some(gone)
    }

    /// The objects shown: not deleted, strokes and texts on a whiteboard.
    pub fn objects(&self) -> impl Iterator<Item = (&ObjectId, &Object)> {
        self.entries()
            .filter_map(|e| e.object.as_ref().map(|o| (&e.id, o)))
    }

    /// The objects shown, with their time and writers.
    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.objects
            .values()
            .filter(|e| e.object.as_ref().is_some_and(|o| self.shown(o)))
    }

    /// A member's vote on a poll.
    pub fn vote_of(&self, poll: &ObjectId, voter: &str) -> Option<u8> {
        self.votes.get(&(*poll, voter.to_string())).map(|(_, c)| *c)
    }

    /// An object shown.
    pub fn get(&self, id: &ObjectId) -> Option<&Object> {
        self.object(id).filter(|o| self.shown(o))
    }

    /// The votes per choice of a poll (each member's latest vote once).
    pub fn tally(&self, poll: &ObjectId) -> Vec<u32> {
        let n = match self.get(poll) {
            Some(Object::Poll { choices, .. }) => choices.len(),
            _ => return Vec::new(),
        };
        let mut t = vec![0u32; n];
        for (_, (_, choice)) in of_poll(&self.votes, poll) {
            if let Some(c) = t.get_mut(usize::from(*choice)) {
                *c = c.saturating_add(1);
            }
        }
        t
    }

    /// The next time for an own operation; none beyond [`MAX_TIME`].
    fn tick(&mut self) -> Result<u64, Error> {
        if self.clock >= MAX_TIME {
            return Err(Error::Full);
        }
        self.clock = self.clock.saturating_add(1);
        Ok(self.clock)
    }

    /// An own operation, `me` the own member's address: stamped with the next time, applied,
    /// and returned to be sent. A whiteboard set with `cleared: u64::MAX` is cleared now.
    pub fn local(&mut self, me: &str, op: Op) -> Result<Op, Error> {
        let time = self.tick()?;
        let op = match op {
            Op::Set { id, object, .. } => {
                let object = match object {
                    Object::Whiteboard { title, cleared } if cleared == u64::MAX => {
                        Object::Whiteboard {
                            title,
                            cleared: time,
                        }
                    }
                    o => o,
                };
                Op::Set { id, time, object }
            }
            Op::Delete { id, .. } => Op::Delete { id, time },
            Op::Vote { poll, choice, .. } => Op::Vote { poll, time, choice },
            Op::Snapshot(_) => return Err(Error::Malformed),
        };
        self.apply(me, &op)?;
        Ok(op)
    }

    /// An operation from `sender` (the MLS-authenticated member). Returns whether the board
    /// changed; an operation that loses to what the board has changes nothing. A time beyond
    /// [`MAX_TIME`] or more than [`MAX_AHEAD`] past the board's clock is refused; a snapshot
    /// counts only from the member named by [`Board::welcomed_by`].
    pub fn apply(&mut self, sender: &str, op: &Op) -> Result<bool, Error> {
        check_uri(sender)?;
        if let Some(time) = op.time() {
            if time > MAX_TIME || time > self.clock.saturating_add(MAX_AHEAD) {
                return Err(Error::Malformed);
            }
        }
        match op {
            Op::Set { id, time, object } => {
                check(*id, *time, object)?;
                self.see(*time);
                if self.forgotten(id, *time) {
                    return Ok(false);
                }
                self.write(*id, *time, sender, Some(object.clone()))
            }
            Op::Delete { id, time } => {
                self.see(*time);
                if self.forgotten(id, *time) {
                    return Ok(false);
                }
                self.write(*id, *time, sender, None)
            }
            Op::Vote { poll, time, choice } => {
                self.see(*time);
                Ok(self.vote(*poll, sender, *time, *choice, true))
            }
            Op::Snapshot(s) if self.welcomer.as_deref() == Some(sender) => self.merge(s),
            Op::Snapshot(_) => Ok(false),
        }
    }

    /// Lamport: the board's clock is past every time it saw.
    fn see(&mut self, time: u64) {
        self.clock = self.clock.max(time);
    }

    /// A write of an object the board does not hold, up to a forgotten deletion.
    fn forgotten(&self, id: &ObjectId, time: u64) -> bool {
        time <= self.horizon && !self.objects.contains_key(id)
    }

    /// The time up to which a whiteboard's strokes and texts (a note's paragraphs) are gone: its
    /// clear, or its deletion (a deleted whiteboard set again keeps it). It only grows.
    fn floor(&self, board: &ObjectId) -> u64 {
        match self.objects.get(board) {
            Some(Entry {
                object: Some(o), ..
            }) => o.cleared().unwrap_or(0),
            Some(Entry {
                object: None, time, ..
            }) => *time,
            _ => 0,
        }
    }

    fn write(
        &mut self,
        id: ObjectId,
        time: u64,
        writer: &str,
        object: Option<Object>,
    ) -> Result<bool, Error> {
        // A stroke, text or paragraph up to its whiteboard's clear or its container's deletion is
        // dropped: that time only grows, so this holds in any order.
        if let Some(b) = object.as_ref().and_then(Object::parent) {
            if time <= self.floor(b) {
                return Ok(false);
            }
        }
        let live = self.objects.len().saturating_sub(self.graves.len());
        let board = |o: Option<&Object>| o.is_some_and(Object::container);
        let was_board = board(self.object(&id));
        let was_poll = matches!(self.object(&id), Some(Object::Poll { .. }));
        let known = self.objects.contains_key(&id);
        let floor = self.floor(&id);
        match self.objects.get_mut(&id) {
            Some(e) => {
                // A poll belongs to its creator; nobody else changes or deletes it.
                let poll = matches!(e.object, Some(Object::Poll { .. }))
                    || matches!(object, Some(Object::Poll { .. }));
                if poll && e.creator != writer {
                    return Ok(false);
                }
                let wins = (time, writer) > (e.time, e.writer.as_str());
                // A whiteboard's or note's clear merges by the larger time whichever write
                // wins; its deletion is a clear at that time too.
                if let Some(old) = e.object.as_mut().and_then(Object::cleared_mut) {
                    let incoming = match &object {
                        Some(o) => o.cleared().unwrap_or(0),
                        None => time,
                    };
                    if !wins && incoming > *old {
                        *old = incoming;
                        self.purge(id);
                        return Ok(true);
                    }
                }
                if !wins {
                    return Ok(false);
                }
                let mut object = object;
                if let Some(cleared) = object.as_mut().and_then(Object::cleared_mut) {
                    *cleared = (*cleared).max(floor);
                }
                let octets = self
                    .octets
                    .saturating_sub(size(e.object.as_ref()))
                    .saturating_add(size(object.as_ref()));
                let live = live + usize::from(e.object.is_none()) - usize::from(object.is_none());
                if octets > MAX_BOARD || live > MAX_OBJECTS {
                    return Err(Error::Full);
                }
                self.octets = octets;
                if e.object.is_none() {
                    self.graves.remove(&(e.time, id));
                }
                if object.is_none() {
                    self.graves.insert((time, id));
                }
                e.time = time;
                e.writer = writer.to_string();
                e.object = object;
            }
            None => {
                let octets = self.octets.saturating_add(size(object.as_ref()));
                let live = live + usize::from(object.is_some());
                if octets > MAX_BOARD || live > MAX_OBJECTS {
                    return Err(Error::Full);
                }
                self.octets = octets;
                if object.is_none() {
                    self.graves.insert((time, id));
                }
                self.objects.insert(
                    id,
                    Entry {
                        id,
                        creator: writer.to_string(),
                        time,
                        writer: writer.to_string(),
                        object,
                    },
                );
            }
        }
        let is_board = board(self.object(&id));
        match self.object(&id) {
            // A deleted poll's votes go, and so do votes that waited for one never seen.
            None if was_poll => drop_poll(&mut self.votes, &id),
            None if !known => drop_poll(&mut self.early, &id),
            // Votes that came before the poll count now.
            Some(Object::Poll { .. }) if !known => {
                let keys: Vec<_> = of_poll(&self.early, &id).map(|(k, _)| k.clone()).collect();
                for k in keys {
                    if let Some((t, c)) = self.early.remove(&k) {
                        self.vote(k.0, &k.1, t, c, true);
                    }
                }
            }
            _ => {}
        }
        // What a whiteboard or note no longer holds goes: when it became one, or its floor
        // (clear, deletion) grew.
        if (was_board || is_board) && (!was_board || self.floor(&id) > floor) {
            self.purge(id);
        }
        self.forget();
        Ok(true)
    }

    /// Beyond [`MAX_TOMBSTONES`] the oldest deletions are forgotten; the horizon keeps what
    /// they deleted from coming back.
    fn forget(&mut self) {
        while self.graves.len() > MAX_TOMBSTONES {
            let Some((time, id)) = self.graves.pop_first() else {
                break;
            };
            self.objects.remove(&id);
            self.horizon = self.horizon.max(time);
        }
    }

    /// Removes for good the parts of `board` (a whiteboard's strokes and texts, a note's
    /// paragraphs) up to its floor.
    fn purge(&mut self, board: ObjectId) {
        let upto = self.floor(&board);
        if upto == 0 {
            return;
        }
        let gone: Vec<ObjectId> = self
            .objects
            .values()
            .filter(|e| {
                e.object.as_ref().and_then(Object::parent) == Some(&board) && e.time <= upto
            })
            .map(|e| e.id)
            .collect();
        for id in gone {
            if let Some(e) = self.objects.remove(&id) {
                self.octets = self.octets.saturating_sub(size(e.object.as_ref()));
            }
        }
    }

    /// A vote on a poll (open, for a new vote) for a choice it has; a new vote on a poll not
    /// on the board yet waits for it.
    fn vote(&mut self, poll: ObjectId, voter: &str, time: u64, choice: u8, new: bool) -> bool {
        let key = (poll, voter.to_string());
        match self.objects.get(&poll).map(|e| &e.object) {
            None if new => {
                match self.early.get(&key) {
                    Some((t, _)) if *t >= time => {}
                    None if self.early.len() >= MAX_VOTES => {}
                    _ => {
                        self.early.insert(key, (time, choice));
                    }
                }
                return false;
            }
            Some(Some(Object::Poll { choices, open, .. }))
                if usize::from(choice) < choices.len() && (*open || !new) => {}
            _ => return false,
        }
        match self.votes.get(&key) {
            Some((t, _)) if *t >= time => return false,
            None if self.votes.len() >= MAX_VOTES => return false,
            _ => {}
        }
        self.votes.insert(key, (time, choice));
        true
    }

    /// The whole board, for a member who joined: one or more snapshots, each within
    /// [`MAX_MESSAGE`] encoded and [`MAX_OBJECTS`] entries.
    pub fn snapshot(&self) -> Vec<Op> {
        // Room for the kind, the horizon and the two counts.
        const BUDGET: usize = MAX_MESSAGE - 17;
        let horizon = self.horizon;
        let mut out = Vec::new();
        let mut part = Snapshot::default();
        let mut used = 0usize;
        let mut flush = |part: &mut Snapshot, used: &mut usize| {
            if !part.objects.is_empty() || !part.votes.is_empty() {
                out.push(Op::Snapshot(Box::new(Snapshot {
                    horizon,
                    ..std::mem::take(part)
                })));
            }
            *used = 0;
        };
        for e in self.objects.values() {
            let n = 16 + 4 + e.creator.len() + 8 + 4 + e.writer.len() + 1 + size(e.object.as_ref());
            if used + n > BUDGET || part.objects.len() >= MAX_OBJECTS {
                flush(&mut part, &mut used);
            }
            part.objects.push(e.clone());
            used += n;
        }
        for ((p, v), (t, c)) in &self.votes {
            let n = 16 + 4 + v.len() + 8 + 1;
            if used + n > BUDGET || part.votes.len() >= MAX_VOTES {
                flush(&mut part, &mut used);
            }
            part.votes.push((*p, v.clone(), *t, *c));
            used += n;
        }
        flush(&mut part, &mut used);
        out
    }

    /// A snapshot merges as its writes would: each entry under its own writer and creator.
    /// **Inference:** the member who sends it (the one whose commit added this member)
    /// vouches for the others' writes and votes in it.
    fn merge(&mut self, s: &Snapshot) -> Result<bool, Error> {
        let mut changed = false;
        if s.horizon > MAX_TIME {
            return Err(Error::Malformed);
        }
        for e in &s.objects {
            if e.time > MAX_TIME {
                return Err(Error::Malformed);
            }
            if let Some(o) = &e.object {
                check(e.id, e.time, o)?;
            }
            check_uri(&e.creator)?;
            check_uri(&e.writer)?;
            self.see(e.time);
            let new = !self.objects.contains_key(&e.id);
            changed |= self.write(e.id, e.time, &e.writer, e.object.clone())?;
            // A new entry keeps the creator the snapshot names.
            if new {
                if let Some(x) = self.objects.get_mut(&e.id) {
                    x.creator.clone_from(&e.creator);
                }
            }
        }
        for (poll, voter, time, choice) in &s.votes {
            check_uri(voter)?;
            if *time > MAX_TIME {
                return Err(Error::Malformed);
            }
            self.see(*time);
            // Votes of a poll closed since count as they were cast.
            changed |= self.vote(*poll, voter, *time, *choice, false);
        }
        self.horizon = self.horizon.max(s.horizon);
        Ok(changed)
    }
}

/// The entries of one poll in a map keyed by (poll, voter).
fn of_poll<'a, V>(
    m: &'a BTreeMap<(ObjectId, String), V>,
    poll: &ObjectId,
) -> impl Iterator<Item = (&'a (ObjectId, String), &'a V)> {
    let poll = *poll;
    m.range((poll, String::new())..)
        .take_while(move |((p, _), _)| *p == poll)
}

/// Removes the entries of one poll.
fn drop_poll<V>(m: &mut BTreeMap<(ObjectId, String), V>, poll: &ObjectId) {
    let keys: Vec<_> = of_poll(m, poll).map(|(k, _)| k.clone()).collect();
    for k in keys {
        m.remove(&k);
    }
}

/// An object's encoded octets (0 for a deletion).
fn size(o: Option<&Object>) -> usize {
    o.map_or(0, wire::object_len)
}

fn check_uri(u: &str) -> Result<(), Error> {
    if u.is_empty() || u.len() > MAX_URI {
        return Err(Error::Malformed);
    }
    Ok(())
}

/// An object within the bounds, [`Object::Presented`] only under [`PRESENTED`] and nothing
/// else there, a whiteboard cleared no later than written (`time`).
fn check(id: ObjectId, time: u64, o: &Object) -> Result<(), Error> {
    let presented = matches!(o, Object::Presented { .. });
    if presented != (id == PRESENTED) {
        return Err(Error::Malformed);
    }
    let ok = match o {
        Object::Whiteboard { title, cleared } => title.len() <= MAX_LABEL && *cleared <= time,
        Object::Stroke { points, .. } => !points.is_empty() && points.len() <= MAX_POINTS,
        Object::Text { text, .. } => !text.is_empty() && text.len() <= MAX_TEXT,
        Object::Presented { .. } => true,
        Object::Poll {
            question, choices, ..
        } => {
            !question.is_empty()
                && question.len() <= MAX_LABEL
                && (2..=MAX_CHOICES).contains(&choices.len())
                && choices
                    .iter()
                    .all(|c| !c.is_empty() && c.len() <= MAX_LABEL)
        }
        Object::Note { title, cleared } => title.len() <= MAX_LABEL && *cleared <= time,
        Object::Deck {
            title,
            slides,
            at,
            cleared,
        } => {
            // A presentation's ID ends in 0 ([`slides::deck_id`]), so no part has it.
            id[13] == 0
                && title.len() <= MAX_LABEL
                && (1..=slides::MAX_SLIDES).contains(slides)
                && at < slides
                && *cleared <= time
        }
        // A part's ID is its presentation's and place's, so a place holds one part only.
        Object::Slide { deck, index, slide } => {
            id == slides::part_id(deck, slides::SLIDE, *index)
                && *index < slides::MAX_SLIDES
                && slide.check()
                && wire::object_len(o) <= slides::MAX_SLIDE
        }
        Object::Picture {
            deck,
            index,
            picture,
        } => {
            id == slides::part_id(deck, slides::PICTURE, *index)
                && *index < slides::MAX_PICTURES
                && picture.plausible()
                && wire::object_len(o) <= slides::MAX_SLIDE
        }
        // One line: a line break would make a second paragraph.
        Object::Paragraph { text, .. } => text.len() <= MAX_TEXT && !text.contains(['\n', '\r']),
    };
    if ok {
        Ok(())
    } else {
        Err(Error::Malformed)
    }
}

pub mod notes;
pub mod ops;
pub mod slides;
pub mod wire;
