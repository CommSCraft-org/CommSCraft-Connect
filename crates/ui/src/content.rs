//! The content of a meeting as the web conferencing server reports it (function 44): whiteboards,
//! slides, polls, notes and files, with what is presented and by whom. The adapter turns the
//! PSOM client's events into [`ContentChange`]s; this module keeps the state, cleaned and bounded.

use crate::model::{clean, label, MAX_TEXT};

/// Content items kept per meeting.
pub const MAX_CONTENT_ITEMS: usize = 200;
/// Choices of a poll kept (the server fills seven places).
pub const MAX_CHOICES: usize = 16;
/// Shapes kept per whiteboard (as the PSOM client keeps annotations).
pub const MAX_SHAPES: usize = 2048;
/// Points kept per shape.
pub const MAX_SHAPE_POINTS: usize = 4096;
/// Characters of shared notes kept (and edited).
pub const MAX_NOTE: usize = 256 * 1024;
/// The longest line of shared notes, in octets (a paragraph of `meeting-content`), and the
/// most lines.
pub const MAX_NOTE_LINE: usize = 16 * 1024;
pub const MAX_NOTE_LINES: usize = 4096;

/// What a whiteboard shape is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShapeKind {
    Pen,
    Highlighter,
    Line,
    Text,
    /// A drawing type or an image we do not draw in its own way (its points are drawn).
    Other,
}

/// A whiteboard shape in whiteboard units (the Windows client's pixels at 100 %).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shape {
    pub id: i64,
    pub z: i64,
    pub kind: ShapeKind,
    /// The top left corner (the text's position).
    pub at: (i32, i32),
    pub points: Vec<(i32, i32)>,
    pub color: [u8; 3],
    pub width: i32,
    pub text: String,
    /// The font size in points.
    pub size: i32,
}

impl Shape {
    /// Whether `p` is within `slack` of the shape (the eraser).
    pub fn hit(&self, p: (f32, f32), slack: f32) -> bool {
        let f = |q: (i32, i32)| (q.0 as f32, q.1 as f32);
        let (width, size, at) = (self.width as f32, self.size as f32, f(self.at));
        let near = |a: (f32, f32), b: (f32, f32)| {
            let (dx, dy) = (b.0 - a.0, b.1 - a.1);
            let len2 = dx * dx + dy * dy;
            let t = if len2 > 0.0 {
                (((p.0 - a.0) * dx + (p.1 - a.1) * dy) / len2).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let (cx, cy) = (a.0 + t * dx, a.1 + t * dy);
            ((p.0 - cx).powi(2) + (p.1 - cy).powi(2)).sqrt() <= slack + width / 2.0
        };
        match self.kind {
            ShapeKind::Text => {
                let w = self.text.chars().count() as f32 * size * 0.8;
                let h = size * 1.6;
                p.0 >= at.0 - slack
                    && p.0 <= at.0 + w.max(8.0) + slack
                    && p.1 >= at.1 - slack
                    && p.1 <= at.1 + h + slack
            }
            _ => match self.points.as_slice() {
                [] => false,
                [one] => near(f(*one), f(*one)),
                pts => pts
                    .iter()
                    .zip(pts.iter().skip(1))
                    .any(|(a, b)| near(f(*a), f(*b))),
            },
        }
    }
}

/// Content a presenter creates in a meeting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NewContent {
    Whiteboard {
        title: String,
    },
    Poll {
        question: String,
        choices: Vec<String>,
    },
    /// Shared notes (end-to-end meetings at a CommSCraft Core).
    Notes {
        title: String,
    },
}

/// Shared notes as shown: their lines and the version they are at (it grows with every change,
/// so an edit names the text it started from).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NoteView {
    pub text: String,
    pub version: u64,
    /// Edits of the user refused so far (the view keeps the user's text).
    pub refused: u64,
}

/// What the user draws on a whiteboard, in whiteboard units.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Draw {
    /// A pen or highlighter stroke, or a straight line (two points).
    Stroke {
        kind: ShapeKind,
        points: Vec<(i32, i32)>,
        color: [u8; 3],
        width: i32,
    },
    Text {
        at: (i32, i32),
        text: String,
        color: [u8; 3],
    },
    Erase(Vec<i64>),
    Clear,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MeetingContent {
    pub state: ContentState,
    pub items: Vec<ContentItem>,
    /// The content shown to everybody (0: none).
    pub presented: i64,
    pub presenter: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ContentState {
    #[default]
    Connecting,
    Connected,
    Ended(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentKind {
    Whiteboard,
    Slides,
    Poll,
    Notes,
    File,
    Other,
}

impl ContentKind {
    /// From the server's content type (`Content.Whiteboard`, `Content.Poll`, …).
    pub fn of(kind: &str) -> Self {
        let k = kind.trim_start_matches("Content.").to_ascii_lowercase();
        if k.contains("whiteboard") {
            Self::Whiteboard
        } else if k.contains("ppt") || k.contains("powerpoint") {
            Self::Slides
        } else if k.contains("poll") {
            Self::Poll
        } else if k.contains("onenote") || k.contains("notes") {
            Self::Notes
        } else if k.contains("file") {
            Self::File
        } else {
            Self::Other
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentItem {
    pub id: i64,
    pub kind: ContentKind,
    pub title: String,
    pub poll: Option<Poll>,
    /// Number of slides.
    pub slides: Option<usize>,
    /// Where the presentation is ("slide 3" or the server's words, cut short).
    pub slide_at: String,
    pub annotations: usize,
    /// The whiteboard's shapes (whiteboards only).
    pub shapes: Vec<Shape>,
    /// File name and size in bytes.
    pub file: Option<(String, i64)>,
    /// Shared notes (notes only).
    pub note: Option<NoteView>,
    /// A presentation of an end-to-end meeting, its slides drawn here (slides only).
    pub deck: Option<crate::slides::DeckView>,
}

impl ContentItem {
    /// Whether the stage draws it: a whiteboard, and shared notes and presentations of an
    /// end-to-end meeting (a Skype for Business meeting's are only listed).
    pub fn staged(&self) -> bool {
        match self.kind {
            ContentKind::Whiteboard => true,
            ContentKind::Notes => self.note.is_some(),
            ContentKind::Slides => self.deck.is_some(),
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Poll {
    pub question: String,
    /// The choices by their index; empty ones are no choice.
    pub choices: Vec<String>,
    pub results: Vec<i64>,
    pub open: bool,
    pub my_vote: Option<i64>,
}

/// What changed in a meeting's content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentChange {
    Connected,
    Added {
        id: i64,
        kind: ContentKind,
    },
    Removed(i64),
    Title {
        id: i64,
        title: String,
    },
    Presented(i64),
    Presenter(String),
    File {
        id: i64,
        name: String,
        size: i64,
    },
    PollQuestion {
        id: i64,
        question: String,
        choices: Vec<String>,
    },
    PollResults {
        id: i64,
        results: Vec<i64>,
    },
    PollOpen {
        id: i64,
        open: bool,
    },
    Voted {
        id: i64,
        choice: i64,
    },
    Annotations {
        id: i64,
        count: usize,
    },
    Slides {
        id: i64,
        count: usize,
    },
    SlideAt {
        id: i64,
        at: String,
    },
    /// Shapes added or changed (replaced by their id).
    Shapes {
        id: i64,
        shapes: Vec<Shape>,
    },
    /// Shapes removed; `all` clears the whiteboard.
    ShapesRemoved {
        id: i64,
        ids: Vec<i64>,
        all: bool,
    },
    /// The text of shared notes, at `version`.
    NoteText {
        id: i64,
        text: String,
        version: u64,
    },
    /// An edit of shared notes was refused (too long, or started from a text no longer kept).
    NoteRefused {
        id: i64,
    },
    /// A presentation of an end-to-end meeting: its slides and the one shown to everybody.
    Deck {
        id: i64,
        count: usize,
        at: usize,
    },
    /// One slide of a presentation, as it came or changed.
    Slide {
        id: i64,
        index: usize,
        slide: std::sync::Arc<crate::slides::SlideView>,
    },
    /// The presenter's own notes per slide (only at the presenter's client).
    SlideNotes {
        id: i64,
        notes: Vec<Vec<String>>,
    },
}

impl MeetingContent {
    fn item(&mut self, id: i64) -> Option<&mut ContentItem> {
        self.items.iter_mut().find(|i| i.id == id)
    }

    fn poll(&mut self, id: i64) -> Option<&mut Poll> {
        self.item(id)
            .map(|i| i.poll.get_or_insert_with(Poll::default))
    }

    /// Applies one change; text is cleaned and bounded, changes of unknown contents are ignored.
    pub fn apply(&mut self, c: ContentChange) {
        match c {
            ContentChange::Connected => self.state = ContentState::Connected,
            ContentChange::Added { id, kind } => {
                if self.item(id).is_none() && self.items.len() < MAX_CONTENT_ITEMS {
                    self.items.push(ContentItem {
                        id,
                        kind,
                        title: String::new(),
                        poll: None,
                        slides: None,
                        slide_at: String::new(),
                        annotations: 0,
                        shapes: Vec::new(),
                        file: None,
                        note: None,
                        deck: None,
                    });
                }
            }
            ContentChange::Removed(id) => {
                self.items.retain(|i| i.id != id);
                if self.presented == id {
                    self.presented = 0;
                }
            }
            ContentChange::Title { id, title } => {
                if let Some(i) = self.item(id) {
                    i.title = label(&title);
                }
            }
            ContentChange::Presented(id) => self.presented = id,
            ContentChange::Presenter(name) => self.presenter = label(&name),
            ContentChange::File { id, name, size } => {
                if let Some(i) = self.item(id) {
                    i.file = Some((label(&name), size.max(0)));
                }
            }
            ContentChange::PollQuestion {
                id,
                question,
                choices,
            } => {
                if let Some(p) = self.poll(id) {
                    p.question = clean(&question, MAX_TEXT, false);
                    p.choices = choices.iter().take(MAX_CHOICES).map(|c| label(c)).collect();
                }
            }
            ContentChange::PollResults { id, results } => {
                if let Some(p) = self.poll(id) {
                    p.results = results.into_iter().take(MAX_CHOICES).collect();
                }
            }
            ContentChange::PollOpen { id, open } => {
                if let Some(p) = self.poll(id) {
                    p.open = open;
                }
            }
            ContentChange::Voted { id, choice } => {
                if let Some(p) = self.poll(id) {
                    p.my_vote = (choice >= 0).then_some(choice);
                }
            }
            ContentChange::Annotations { id, count } => {
                if let Some(i) = self.item(id) {
                    i.annotations = count;
                }
            }
            ContentChange::Slides { id, count } => {
                if let Some(i) = self.item(id) {
                    i.slides = Some(count);
                }
            }
            ContentChange::SlideAt { id, at } => {
                if let Some(i) = self.item(id) {
                    i.slide_at = label(&at);
                }
            }
            ContentChange::Shapes { id, shapes } => {
                if let Some(i) = self.item(id) {
                    for mut sh in shapes {
                        sh.points.truncate(MAX_SHAPE_POINTS);
                        sh.text = clean(&sh.text, MAX_TEXT, true);
                        if let Some(old) = i.shapes.iter_mut().find(|o| o.id == sh.id) {
                            *old = sh;
                        } else if i.shapes.len() < MAX_SHAPES {
                            i.shapes.push(sh);
                        }
                    }
                    i.shapes.sort_by_key(|s| (s.z, s.id));
                }
            }
            ContentChange::ShapesRemoved { id, ids, all } => {
                if let Some(i) = self.item(id) {
                    if all {
                        i.shapes.clear();
                    } else {
                        i.shapes.retain(|s| !ids.contains(&s.id));
                    }
                }
            }
            ContentChange::NoteText { id, text, version } => {
                if let Some(i) = self.item(id) {
                    let refused = i.note.as_ref().map_or(0, |n| n.refused);
                    i.note = Some(NoteView {
                        text: clean(&text, MAX_NOTE, true),
                        version,
                        refused,
                    });
                }
            }
            ContentChange::NoteRefused { id } => {
                if let Some(n) = self.item(id).and_then(|i| i.note.as_mut()) {
                    n.refused = n.refused.saturating_add(1);
                }
            }
            ContentChange::Deck { id, count, at } => {
                if let Some(i) = self.item(id) {
                    let count = count.clamp(1, crate::slides::MAX_SLIDES);
                    let d = i.deck.get_or_insert_with(Default::default);
                    d.slides.resize(count, None);
                    d.at = at.min(count - 1);
                    i.slides = Some(count);
                    i.slide_at = format!("{}/{count}", d.at + 1);
                }
            }
            ContentChange::Slide { id, index, slide } => {
                if let Some(s) = self
                    .item(id)
                    .and_then(|i| i.deck.as_mut())
                    .and_then(|d| d.slides.get_mut(index))
                {
                    // Its texts cleaned of control and direction characters like any other.
                    let mut v = std::sync::Arc::unwrap_or_clone(slide);
                    for item in &mut v.items {
                        if let crate::slides::SlideItem::Text { lines, .. } = item {
                            for r in lines.iter_mut().flat_map(|l| l.runs.iter_mut()) {
                                r.text = clean(&r.text, MAX_TEXT, false);
                            }
                        }
                    }
                    *s = Some(std::sync::Arc::new(v));
                }
            }
            ContentChange::SlideNotes { id, notes } => {
                if let Some(d) = self.item(id).and_then(|i| i.deck.as_mut()) {
                    d.notes = notes
                        .into_iter()
                        .take(crate::slides::MAX_SLIDES)
                        .map(|n| {
                            n.iter()
                                .take(crate::slides::MAX_NOTE_LINES)
                                .map(|l| clean(l, MAX_TEXT, false))
                                .collect()
                        })
                        .collect();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_poll_is_built_from_its_changes_and_bounded() {
        let mut m = MeetingContent::default();
        m.apply(ContentChange::Connected);
        m.apply(ContentChange::Added {
            id: 7,
            kind: ContentKind::of("Content.Poll"),
        });
        // Changes of contents that were never added are ignored.
        m.apply(ContentChange::Title {
            id: 8,
            title: "x".into(),
        });
        m.apply(ContentChange::PollQuestion {
            id: 7,
            question: "Mittag?\u{202E}".into(),
            choices: (0..30).map(|i| format!("c{i}")).collect(),
        });
        m.apply(ContentChange::PollOpen { id: 7, open: true });
        m.apply(ContentChange::Voted { id: 7, choice: 1 });
        m.apply(ContentChange::PollResults {
            id: 7,
            results: vec![0, 1],
        });
        m.apply(ContentChange::Presented(7));
        assert_eq!(m.state, ContentState::Connected);
        assert_eq!(m.items.len(), 1);
        let p = m.items[0].poll.clone().unwrap();
        assert_eq!(p.question, "Mittag?");
        assert_eq!(p.choices.len(), MAX_CHOICES);
        assert!(p.open);
        assert_eq!(p.my_vote, Some(1));
        assert_eq!(p.results, vec![0, 1]);
        m.apply(ContentChange::Removed(7));
        assert!(m.items.is_empty());
        assert_eq!(m.presented, 0);
    }

    #[test]
    fn content_kinds() {
        assert_eq!(
            ContentKind::of("Content.Whiteboard"),
            ContentKind::Whiteboard
        );
        assert_eq!(ContentKind::of("Content.Ppt"), ContentKind::Slides);
        assert_eq!(ContentKind::of("Content.Poll"), ContentKind::Poll);
        assert_eq!(ContentKind::of("Content.NativeFileOnly"), ContentKind::File);
        assert_eq!(ContentKind::of("Content.Something"), ContentKind::Other);
    }

    #[test]
    fn whiteboard_shapes_are_replaced_removed_and_hit() {
        let shape = |id, z, text: &str| Shape {
            id,
            z,
            kind: if text.is_empty() {
                ShapeKind::Line
            } else {
                ShapeKind::Text
            },
            at: (10, 10),
            points: vec![(10, 10), (110, 10)],
            color: [0; 3],
            width: 2,
            text: text.into(),
            size: 12,
        };
        let mut m = MeetingContent::default();
        m.apply(ContentChange::Added {
            id: 1,
            kind: ContentKind::Whiteboard,
        });
        m.apply(ContentChange::Shapes {
            id: 1,
            shapes: vec![shape(5, 2, ""), shape(6, 1, "a\u{202E}b")],
        });
        // Ordered by z; the text is cleaned.
        assert_eq!(m.items[0].shapes[0].id, 6);
        assert_eq!(m.items[0].shapes[0].text, "ab");
        // Replaced by id.
        m.apply(ContentChange::Shapes {
            id: 1,
            shapes: vec![shape(5, 3, "neu")],
        });
        assert_eq!(m.items[0].shapes.len(), 2);
        assert_eq!(m.items[0].shapes[1].text, "neu");
        let line = shape(9, 0, "");
        assert!(line.hit((60.0, 13.0), 2.0));
        assert!(!line.hit((60.0, 30.0), 2.0));
        m.apply(ContentChange::ShapesRemoved {
            id: 1,
            ids: vec![6],
            all: false,
        });
        assert_eq!(m.items[0].shapes.len(), 1);
        m.apply(ContentChange::ShapesRemoved {
            id: 1,
            ids: Vec::new(),
            all: true,
        });
        assert!(m.items[0].shapes.is_empty());
    }
}
