//! The content of end-to-end meetings at a CommSCraft Core in the terminal: the same
//! commands as for a meeting's content server (`/newboard`, `/newpoll`, `/draw`, `/vote`),
//! shared notes (`/newnotes`, `/note`), presentations (`/present FILE.odp`, `/slide`), plus
//! `/board` to show it; objects are named by the first eight hex digits of their ID.

use commscraft_meeting_content::{notes, Board, Object, ObjectId, Op, Tool, PRESENTED};
use std::collections::BTreeMap;

/// The boards of the end-to-end meetings this member is in, by conversation.
#[derive(Debug, Default)]
pub struct Boards {
    boards: BTreeMap<u32, Board>,
}

fn short(id: &ObjectId) -> String {
    id.iter().take(4).map(|b| format!("{b:02x}")).collect()
}

fn point(s: &str) -> Option<(i32, i32)> {
    let (x, y) = s.split_once(',')?;
    Some((x.parse().ok()?, y.parse().ok()?))
}

impl Boards {
    pub fn start(&mut self, conversation: u32) -> bool {
        if self.boards.contains_key(&conversation) {
            return false;
        }
        self.boards.insert(conversation, Board::new());
        true
    }

    pub fn has(&self, conversation: u32) -> bool {
        self.boards.contains_key(&conversation)
    }

    pub fn end(&mut self, conversation: u32) {
        self.boards.remove(&conversation);
    }

    /// The object whose ID starts with `prefix` (hex); a presentation's slides and pictures,
    /// which share its ID's start, are not named.
    fn find(board: &Board, prefix: &str) -> Option<ObjectId> {
        let p = prefix.to_ascii_lowercase();
        let mut hits = board
            .objects()
            .filter(|(_, o)| !matches!(o, Object::Slide { .. } | Object::Picture { .. }))
            .map(|(id, _)| *id)
            .filter(|id| *id != PRESENTED && short(id).starts_with(&p) && !p.is_empty());
        let one = hits.next()?;
        hits.next().is_none().then_some(one)
    }

    /// A content command in an end-to-end meeting: the messages to send, or why not. `None`
    /// when the conversation is no end-to-end meeting (the content server takes it).
    pub fn command(
        &mut self,
        conversation: u32,
        me: &str,
        cmd: &str,
        arg: &str,
        id: ObjectId,
    ) -> Option<Result<Vec<Vec<u8>>, String>> {
        let board = self.boards.get_mut(&conversation)?;
        let me = me.to_ascii_lowercase();
        let mut w = arg.split_whitespace();
        let ops: Result<Vec<Op>, String> = match cmd {
            "/newboard" => {
                let title = if arg.trim().is_empty() {
                    "Whiteboard"
                } else {
                    arg.trim()
                };
                Ok(vec![
                    Op::Set {
                        id,
                        time: 0,
                        object: Object::Whiteboard {
                            title: title.into(),
                            cleared: 0,
                        },
                    },
                    Op::Set {
                        id: PRESENTED,
                        time: 0,
                        object: Object::Presented { content: id },
                    },
                ])
            }
            "/newpoll" => {
                let mut parts = arg.split('|').map(str::trim);
                let question = parts.next().unwrap_or("").to_string();
                let choices: Vec<String> =
                    parts.filter(|c| !c.is_empty()).map(String::from).collect();
                Ok(vec![Op::Set {
                    id,
                    time: 0,
                    object: Object::Poll {
                        question,
                        choices,
                        open: true,
                    },
                }])
            }
            "/draw" => {
                let target = w.next().and_then(|p| Self::find(board, p));
                let what = w.next().unwrap_or("");
                let rest: Vec<&str> = w.collect();
                match (target, what) {
                    (None, _) => Err("no such whiteboard (its first hex digits)".into()),
                    (Some(b), "pen" | "line" | "highlighter") => {
                        let tool = match what {
                            "pen" => Tool::Pen,
                            "line" => Tool::Line,
                            _ => Tool::Highlighter,
                        };
                        Ok(vec![Op::Set {
                            id,
                            time: 0,
                            object: Object::Stroke {
                                board: b,
                                tool,
                                colour: 0x00dc_1e1e,
                                width: 3,
                                points: rest.iter().filter_map(|p| point(p)).collect(),
                            },
                        }])
                    }
                    (Some(b), "text") => match rest.first().and_then(|p| point(p)) {
                        Some(at) => Ok(vec![Op::Set {
                            id,
                            time: 0,
                            object: Object::Text {
                                board: b,
                                at,
                                colour: 0x001e_50dc,
                                size: 12,
                                text: rest.get(1..).unwrap_or_default().join(" "),
                            },
                        }]),
                        None => Err("/draw BOARD text X,Y TEXT".into()),
                    },
                    (Some(_), "erase") => Ok(rest
                        .iter()
                        .filter_map(|p| Self::find(board, p))
                        .map(|id| Op::Delete { id, time: 0 })
                        .collect()),
                    (Some(b), "clear") => match board.get(&b) {
                        Some(Object::Whiteboard { title, .. }) => Ok(vec![Op::Set {
                            id: b,
                            time: 0,
                            object: Object::Whiteboard {
                                title: title.clone(),
                                cleared: u64::MAX,
                            },
                        }]),
                        _ => Err("not a whiteboard".into()),
                    },
                    _ => Err("/draw BOARD pen|line|highlighter X,Y X,Y … | text X,Y TEXT | erase ID … | clear".into()),
                }
            }
            "/newnotes" => {
                let title = if arg.trim().is_empty() {
                    "Notes"
                } else {
                    arg.trim()
                };
                Ok(vec![Op::Set {
                    id,
                    time: 0,
                    object: Object::Note {
                        title: title.into(),
                        cleared: 0,
                    },
                }])
            }
            // One line of the notes: set (a number past the end adds it), or removed when no
            // text follows.
            "/note" => {
                let mut parts = arg.trim().splitn(3, ' ');
                let note = parts.next().and_then(|p| Self::find(board, p));
                let line = parts.next().and_then(|n| n.parse::<usize>().ok());
                let text = parts.next().unwrap_or("").trim();
                match (note, line) {
                    (Some(n), Some(line)) if line > 0 => match board.get(&n) {
                        Some(Object::Note { .. }) => {
                            let base = notes::paragraphs(board, &n);
                            let mut lines: Vec<&str> =
                                base.iter().map(|(_, _, t)| t.as_str()).collect();
                            match (line <= lines.len(), text.is_empty()) {
                                (true, true) => {
                                    lines.remove(line - 1);
                                }
                                (true, false) => {
                                    if let Some(l) = lines.get_mut(line - 1) {
                                        *l = text;
                                    }
                                }
                                (false, false) => lines.push(text),
                                (false, true) => {}
                            }
                            let mut new = Some(id);
                            notes::edit(n, &base, &lines.join("\n"), &mut || new.take())
                                .map_err(|e| format!("refused ({e:?})"))
                        }
                        _ => Err("not shared notes".into()),
                    },
                    _ => Err("/note NOTES LINE [TEXT] (the notes' first hex digits, the line from 1; without text the line is removed)".into()),
                }
            }
            "/present" => present(board, arg.trim(), id),
            "/slide" => {
                let deck = w.next().and_then(|p| Self::find(board, p));
                let n = w.next().and_then(|n| n.parse::<u16>().ok());
                match (deck.map(|d| (d, board.get(&d))), n) {
                    (
                        Some((
                            d,
                            Some(Object::Deck {
                                title,
                                slides,
                                cleared,
                                ..
                            }),
                        )),
                        Some(n),
                    ) if (1..=*slides).contains(&n) => Ok(vec![Op::Set {
                        id: d,
                        time: 0,
                        object: Object::Deck {
                            title: title.clone(),
                            slides: *slides,
                            at: n - 1,
                            cleared: *cleared,
                        },
                    }]),
                    _ => {
                        Err("/slide PRESENTATION N (its first hex digits, the slide from 1)".into())
                    }
                }
            }
            "/vote" => {
                let poll = w.next().and_then(|p| Self::find(board, p));
                let choice = w.next().and_then(|c| c.parse::<u8>().ok());
                match (poll, choice) {
                    (Some(poll), Some(choice)) => Ok(vec![Op::Vote {
                        poll,
                        time: 0,
                        choice,
                    }]),
                    _ => Err(
                        "/vote POLL CHOICE (the poll's first hex digits, the choice from 0)".into(),
                    ),
                }
            }
            _ => return None,
        };
        // Applied one by one: what was applied is sent even when a later one is refused, so
        // the others see what this board shows.
        Some(ops.and_then(|ops| {
            let mut sent = Vec::new();
            for op in ops {
                match board.local(&me, op) {
                    Ok(op) => sent.push(op.encode()),
                    Err(e) if sent.is_empty() => return Err(format!("refused ({e:?})")),
                    Err(_) => break,
                }
            }
            Ok(sent)
        }))
    }

    /// Content from a member: what changed, as a line (none when nothing did).
    /// `welcomer`: `from` added this member, the only one whose snapshot counts.
    pub fn receive(
        &mut self,
        conversation: u32,
        from: &str,
        data: &[u8],
        welcomer: bool,
    ) -> Option<String> {
        let board = self.boards.get_mut(&conversation)?;
        if welcomer {
            board.welcomed_by(&from.to_ascii_lowercase());
        }
        let op = match Op::decode(data) {
            Ok(op) => op,
            Err(e) => return Some(format!("content from {from} refused ({e:?})")),
        };
        let what = match &op {
            Op::Set { id, object, .. } => format!("{} {}", kind(object), short(id)),
            Op::Delete { id, .. } => format!("deleted {}", short(id)),
            Op::Vote { poll, .. } => format!("a vote on {}", short(poll)),
            Op::Snapshot(s) => format!("the content so far ({} object(s))", s.objects.len()),
        };
        match board.apply(&from.to_ascii_lowercase(), &op) {
            Ok(true) => Some(format!("content from {from}: {what}")),
            Ok(false) => None,
            Err(e) => Some(format!("content from {from} refused ({e:?})")),
        }
    }

    /// The whole board, for members who joined.
    pub fn snapshot(&self, conversation: u32) -> Vec<Vec<u8>> {
        self.boards
            .get(&conversation)
            .map(|b| b.snapshot().iter().map(Op::encode).collect())
            .unwrap_or_default()
    }

    /// The board as lines: whiteboards with their strokes and texts, polls with their tally.
    pub fn show(&self, conversation: u32) -> Option<Vec<String>> {
        let board = self.boards.get(&conversation)?;
        let mut lines = Vec::new();
        let presented = match board.get(&PRESENTED) {
            Some(Object::Presented { content }) => Some(*content),
            _ => None,
        };
        for (id, o) in board.objects() {
            let mark = if Some(*id) == presented {
                " (presented)"
            } else {
                ""
            };
            match o {
                Object::Whiteboard { title, .. } => {
                    let shapes = board
                        .objects()
                        .filter(|(_, s)| s.board() == Some(id))
                        .count();
                    lines.push(format!(
                        "whiteboard {} \"{title}\": {shapes} shape(s){mark}",
                        short(id)
                    ));
                }
                Object::Poll {
                    question,
                    choices,
                    open,
                } => {
                    let tally = board.tally(id);
                    let results: Vec<String> = choices
                        .iter()
                        .zip(tally)
                        .enumerate()
                        .map(|(i, (c, n))| format!("{i} {c}: {n}"))
                        .collect();
                    lines.push(format!(
                        "poll {} \"{question}\" ({}){mark}: {}",
                        short(id),
                        if *open { "open" } else { "closed" },
                        results.join(", ")
                    ));
                }
                Object::Stroke {
                    board: b, points, ..
                } => {
                    lines.push(format!(
                        "  stroke {} on {}: {} point(s)",
                        short(id),
                        short(b),
                        points.len()
                    ));
                }
                Object::Text { board: b, text, .. } => {
                    lines.push(format!("  text {} on {}: {text}", short(id), short(b)));
                }
                Object::Note { title, .. } => {
                    lines.push(format!("notes {} \"{title}\"{mark}", short(id)));
                    for (i, (_, _, text)) in board.paragraphs(id).into_iter().enumerate() {
                        lines.push(format!("  {:>3} {text}", i + 1));
                    }
                }
                Object::Deck {
                    title, slides, at, ..
                } => {
                    lines.push(format!(
                        "presentation {} \"{title}\": slide {} of {slides}{mark}",
                        short(id),
                        at + 1
                    ));
                    let shown = commscraft_meeting_content::slides::part_id(id, 1, *at);
                    if let Some(Object::Slide { slide, .. }) = board.get(&shown) {
                        for l in slide.lines() {
                            lines.push(format!("  {l}"));
                        }
                    }
                }
                Object::Paragraph { .. }
                | Object::Presented { .. }
                | Object::Slide { .. }
                | Object::Picture { .. } => {}
            }
        }
        Some(lines)
    }
}

fn kind(o: &Object) -> &'static str {
    match o {
        Object::Whiteboard { .. } => "whiteboard",
        Object::Stroke { .. } => "stroke",
        Object::Text { .. } => "text",
        Object::Poll { .. } => "poll",
        Object::Note { .. } => "notes",
        Object::Paragraph { .. } => "a line of notes",
        Object::Presented { .. } => "presenting",
        Object::Deck { .. } => "presentation",
        Object::Slide { .. } => "a slide",
        Object::Picture { .. } => "a picture of a presentation",
    }
}

/// An OpenDocument presentation from a file, as the operations that present it.
fn present(board: &Board, path: &str, id: ObjectId) -> Result<Vec<Op>, String> {
    use std::io::Read;
    if path.is_empty() {
        return Err("/present FILE.odp (an OpenDocument presentation)".into());
    }
    let f = std::fs::File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let mut data = Vec::new();
    let max = u64::try_from(commscraft_odp::MAX_FILE).unwrap_or(u64::MAX);
    f.take(max + 1)
        .read_to_end(&mut data)
        .map_err(|e| format!("{path}: {e}"))?;
    let p = commscraft_odp::read(&data).map_err(|e| format!("{path}: {e}"))?;
    let title = if p.title.is_empty() {
        std::path::Path::new(path)
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default()
    } else {
        p.title.clone()
    };
    // Room for the operations' own framing.
    let budget = board.room().saturating_sub(64 * 1024);
    let deck = p
        .slides(budget)
        .map_err(|(e, _)| format!("{path}: {e} for the meeting's content"))?;
    let (items, pages) = p.left_out();
    if items > 0 || pages > 0 {
        eprintln!(
            "{path}: left out {items} elements that cannot be shown, {pages} slides beyond 256"
        );
    }
    Ok(commscraft_meeting_content::slides::present(
        commscraft_meeting_content::slides::deck_id(id),
        &title,
        deck.slides,
        deck.pictures,
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// A whiteboard, a stroke, a poll and a vote from the terminal reach another member and
    /// show there; unknown objects and bad arguments are refused with a hint.
    #[test]
    fn terminal_content_reaches_another_member() {
        let (a, b) = ("sip:alice@example.test", "sip:bob@example.test");
        let (mut x, mut y) = (Boards::default(), Boards::default());
        assert!(x.start(1) && y.start(1));
        assert!(x.command(2, a, "/newboard", "", [1; 16]).is_none());
        let mut send = |x: &mut Boards, cmd: &str, arg: &str, id| {
            for m in x.command(1, a, cmd, arg, id).unwrap().unwrap() {
                y.receive(1, a, &m, false);
            }
        };
        send(&mut x, "/newboard", "Plan", [0x11; 16]);
        send(&mut x, "/draw", "1111 pen 1,1 2,2", [0x22; 16]);
        send(&mut x, "/newpoll", "Lunch? | Yes | No", [0x33; 16]);
        let v = y
            .command(1, b, "/vote", "3333 1", [0; 16])
            .unwrap()
            .unwrap();
        x.receive(1, b, &v[0], false).unwrap();
        let shown = x.show(1).unwrap().join("\n");
        assert!(
            shown.contains("whiteboard 11111111 \"Plan\": 1 shape(s) (presented)"),
            "{shown}"
        );
        assert!(shown.contains("0 Yes: 0, 1 No: 1"), "{shown}");
        assert_eq!(x.show(1), y.show(1));
        assert!(x
            .command(1, a, "/draw", "9999 pen 1,1", [4; 16])
            .unwrap()
            .is_err());
        assert!(x.command(1, a, "/vote", "3333", [4; 16]).unwrap().is_err());
        assert!(x
            .command(1, a, "/newpoll", "only a question", [4; 16])
            .unwrap()
            .is_err());
        assert!(y.receive(1, a, &[0xff], false).unwrap().contains("refused"));
    }

    /// Shared notes from the terminal: lines added, changed and removed reach the other
    /// member in their order.
    #[test]
    fn terminal_notes_reach_another_member() {
        let a = "sip:alice@example.test";
        let (mut x, mut y) = (Boards::default(), Boards::default());
        assert!(x.start(1) && y.start(1));
        let mut send = |x: &mut Boards, arg: &str, cmd: &str, id| {
            for m in x.command(1, a, cmd, arg, id).unwrap().unwrap() {
                y.receive(1, a, &m, false);
            }
        };
        send(&mut x, "Minutes", "/newnotes", [0x44; 16]);
        send(&mut x, "4444 1 Agenda", "/note", [0x51; 16]);
        send(&mut x, "4444 9 Budget", "/note", [0x52; 16]);
        send(&mut x, "4444 9 AOB", "/note", [0x53; 16]);
        send(&mut x, "4444 1 Agenda (v2)", "/note", [0x54; 16]);
        send(&mut x, "4444 2", "/note", [0x55; 16]);
        let shown = x.show(1).unwrap().join("\n");
        assert!(
            shown.contains("notes 44444444 \"Minutes\"\n    1 Agenda (v2)\n    2 AOB"),
            "{shown}"
        );
        assert_eq!(x.show(1), y.show(1));
        assert!(x
            .command(1, a, "/note", "4444 0 x", [6; 16])
            .unwrap()
            .is_err());
    }

    /// A presentation from the terminal: its slides reach the other member, the slide shown
    /// moves on; a slide past the end and a file that is no presentation are refused.
    #[test]
    fn terminal_presentations_reach_another_member() {
        let a = "sip:alice@example.test";
        let (mut x, mut y) = (Boards::default(), Boards::default());
        assert!(x.start(1) && y.start(1));
        let ns = r#"xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0" xmlns:dc="http://purl.org/dc/elements/1.1/""#;
        let page = |t: &str| {
            format!(
                r#"<draw:page><draw:frame svg:x="1cm" svg:y="1cm" svg:width="20cm" svg:height="3cm"><draw:text-box><text:p>{t}</text:p></draw:text-box></draw:frame></draw:page>"#
            )
        };
        let doc = format!(
            "<office:document {ns}><office:meta><dc:title>Plan</dc:title></office:meta><office:body><office:presentation>{}{}</office:presentation></office:body></office:document>",
            page("First"),
            page("Second")
        );
        let dir = std::env::temp_dir();
        let path = dir.join(format!("commscraft-present-{}.fodp", std::process::id()));
        std::fs::write(&path, doc).unwrap();
        let mut send = |x: &mut Boards, cmd: &str, arg: &str, id| {
            for m in x.command(1, a, cmd, arg, id).unwrap().unwrap() {
                y.receive(1, a, &m, false);
            }
        };
        send(&mut x, "/present", path.to_str().unwrap(), [0x60; 16]);
        let shown = x.show(1).unwrap().join("\n");
        assert!(
            shown.contains("presentation 60606060 \"Plan\": slide 1 of 2 (presented)\n  First"),
            "{shown}"
        );
        send(&mut x, "/slide", "6060 2", [0; 16]);
        let shown = x.show(1).unwrap().join("\n");
        assert!(
            shown.contains("slide 2 of 2 (presented)\n  Second"),
            "{shown}"
        );
        assert_eq!(x.show(1), y.show(1));
        assert!(x
            .command(1, a, "/slide", "6060 3", [0; 16])
            .unwrap()
            .is_err());
        std::fs::write(&path, "not a presentation").unwrap();
        assert!(x
            .command(1, a, "/present", path.to_str().unwrap(), [0x61; 16])
            .unwrap()
            .is_err());
        std::fs::remove_file(&path).unwrap();
        assert!(x
            .command(1, a, "/present", "", [0x61; 16])
            .unwrap()
            .is_err());
    }
}
