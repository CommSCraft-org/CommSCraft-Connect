#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use super::*;

const A: &str = "sip:alice@example.test";
const B: &str = "sip:bob@example.test";
const C: &str = "sip:carol@example.test";

/// The whiteboard the tests draw on (not created: strokes on an unknown board are kept).
const WB: ObjectId = [0xee; 16];

fn id(n: u8) -> ObjectId {
    [n; 16]
}

fn stroke(x: i32) -> Object {
    Object::Stroke {
        board: WB,
        tool: Tool::Pen,
        colour: 0x00ff_0000,
        width: 3,
        points: vec![(x, 0), (x + 1, 2)],
    }
}

fn poll() -> Object {
    Object::Poll {
        question: "Lunch?".into(),
        choices: vec!["Yes".into(), "No".into()],
        open: true,
    }
}

fn set(n: u8, time: u64, object: Object) -> Op {
    Op::Set {
        id: id(n),
        time,
        object,
    }
}

/// Every order of the same operations ends with the same board.
#[test]
fn every_order_ends_the_same() {
    let ops = [
        (A, set(1, 1, stroke(1))),
        (B, set(1, 1, stroke(2))),
        (C, Op::Delete { id: id(1), time: 2 }),
        (B, set(1, 3, stroke(3))),
        (A, set(2, 1, poll())),
        (
            B,
            Op::Vote {
                poll: id(2),
                time: 2,
                choice: 0,
            },
        ),
        (
            C,
            Op::Vote {
                poll: id(2),
                time: 3,
                choice: 1,
            },
        ),
        (
            B,
            Op::Vote {
                poll: id(2),
                time: 4,
                choice: 1,
            },
        ),
    ];
    let mut boards = Vec::new();
    // All rotations and the reverse of each (the poll must come before its votes to count;
    // a vote that arrives first is lost, as the poll is not there yet).
    for r in 0..ops.len() {
        for rev in [false, true] {
            let mut order: Vec<_> = ops.iter().cycle().skip(r).take(ops.len()).collect();
            if rev {
                order.reverse();
            }
            let mut b = Board::new();
            // The poll first, as a member sees it before voting.
            b.apply(A, &ops[4].1).unwrap();
            for (s, op) in order {
                b.apply(s, op).unwrap();
            }
            let objects: Vec<_> = b.objects().map(|(i, o)| (*i, o.clone())).collect();
            boards.push((objects, b.tally(&id(2))));
        }
    }
    assert!(boards.windows(2).all(|w| w[0] == w[1]), "{boards:?}");
    let (objects, tally) = &boards[0];
    assert_eq!(objects[0], (id(1), stroke(3)));
    assert_eq!(tally, &vec![0, 2]);
}

/// A tie of times goes to the larger address; an older write changes nothing.
#[test]
fn ties_go_to_the_larger_address_and_old_writes_lose() {
    let mut b = Board::new();
    assert!(b.apply(B, &set(1, 5, stroke(1))).unwrap());
    assert!(!b.apply(A, &set(1, 5, stroke(2))).unwrap());
    assert!(b.apply(C, &set(1, 5, stroke(3))).unwrap());
    assert!(!b.apply(A, &set(1, 4, stroke(4))).unwrap());
    assert_eq!(b.get(&id(1)), Some(&stroke(3)));
}

/// A poll belongs to its creator: others neither change nor delete it, nor turn an object of
/// theirs into one under the same ID.
#[test]
fn a_poll_belongs_to_its_creator() {
    let mut b = Board::new();
    b.apply(A, &set(2, 1, poll())).unwrap();
    assert!(!b.apply(B, &Op::Delete { id: id(2), time: 9 }).unwrap());
    let mut closed = poll();
    if let Object::Poll { open, .. } = &mut closed {
        *open = false;
    }
    assert!(!b.apply(B, &set(2, 9, closed.clone())).unwrap());
    b.apply(C, &set(3, 1, stroke(1))).unwrap();
    assert!(!b.apply(B, &set(3, 9, poll())).unwrap());
    // The creator closes it: votes no longer count.
    assert!(b.apply(A, &set(2, 10, closed)).unwrap());
    assert!(!b
        .apply(
            B,
            &Op::Vote {
                poll: id(2),
                time: 11,
                choice: 0
            }
        )
        .unwrap());
    assert_eq!(b.tally(&id(2)), vec![0, 0]);
}

/// One vote per member (its latest); a choice beyond the poll's does not count.
#[test]
fn a_member_votes_once() {
    let mut b = Board::new();
    b.apply(A, &set(2, 1, poll())).unwrap();
    b.apply(
        B,
        &Op::Vote {
            poll: id(2),
            time: 2,
            choice: 0,
        },
    )
    .unwrap();
    b.apply(
        B,
        &Op::Vote {
            poll: id(2),
            time: 3,
            choice: 1,
        },
    )
    .unwrap();
    assert!(!b
        .apply(
            B,
            &Op::Vote {
                poll: id(2),
                time: 1,
                choice: 0
            }
        )
        .unwrap());
    assert!(!b
        .apply(
            C,
            &Op::Vote {
                poll: id(2),
                time: 4,
                choice: 2
            }
        )
        .unwrap());
    assert!(!b
        .apply(
            C,
            &Op::Vote {
                poll: id(9),
                time: 4,
                choice: 0
            }
        )
        .unwrap());
    assert_eq!(b.tally(&id(2)), vec![0, 1]);
}

/// Own operations take the next time past everything seen (Lamport).
#[test]
fn own_operations_come_after_what_was_seen() {
    let mut b = Board::new();
    b.apply(B, &set(1, 41, stroke(1))).unwrap();
    let op = b.local(A, set(1, 0, stroke(2))).unwrap();
    assert_eq!(op, set(1, 42, stroke(2)));
    assert_eq!(b.get(&id(1)), Some(&stroke(2)));
    assert_eq!(b.local(A, b.snapshot().remove(0)), Err(Error::Malformed));
}

/// A member who joins gets the same board from a snapshot, creators and votes included.
#[test]
fn a_snapshot_gives_the_same_board() {
    let mut a = Board::new();
    a.apply(A, &set(2, 1, poll())).unwrap();
    a.apply(B, &set(1, 2, stroke(1))).unwrap();
    a.apply(C, &Op::Delete { id: id(1), time: 3 }).unwrap();
    a.apply(
        B,
        &Op::Vote {
            poll: id(2),
            time: 4,
            choice: 1,
        },
    )
    .unwrap();
    let parts = a.snapshot();
    assert_eq!(parts.len(), 1);
    let mut j = Board::new();
    // Only the member whose commit added this one gives the board: anyone else's snapshot
    // changes nothing (it could claim others' writes and votes).
    j.welcomed_by(A);
    assert!(!j.apply(B, &parts[0]).unwrap());
    assert_eq!(j.objects().count(), 0);
    for p in &parts {
        let p = Op::decode(&p.encode()).unwrap();
        j.apply(A, &p).unwrap();
    }
    assert_eq!(j.objects().count(), 1);
    assert_eq!(j.tally(&id(2)), vec![0, 1]);
    // The poll's creator came with it: only alice changes it at the newcomer too.
    assert!(!j.apply(B, &Op::Delete { id: id(2), time: 9 }).unwrap());
    // A later own operation comes after every time seen (the refused deletion's 9 too).
    assert!(matches!(
        j.local(C, set(5, 0, stroke(5))).unwrap(),
        Op::Set { time: 10, .. }
    ));
}

/// A large board goes in several snapshots, each within the message bound.
#[test]
fn a_large_board_takes_several_snapshots() {
    let mut b = Board::new();
    let big = |x: i32| Object::Stroke {
        board: WB,
        tool: Tool::Line,
        colour: 0,
        width: 1,
        points: (0..MAX_POINTS as i32).map(|p| (x, p)).collect(),
    };
    for n in 1..=60u8 {
        b.apply(A, &set(n, 1, big(i32::from(n)))).unwrap();
    }
    let parts = b.snapshot();
    assert!(parts.len() > 1);
    let mut j = Board::new();
    j.welcomed_by(A);
    for p in &parts {
        let e = p.encode();
        assert!(e.len() <= MAX_MESSAGE);
        j.apply(A, &Op::decode(&e).unwrap()).unwrap();
    }
    assert_eq!(j.objects().count(), 60);
}

/// The board's bounds: objects, octets, and objects beyond their own bounds.
#[test]
fn the_board_stays_within_its_bounds() {
    let mut b = Board::new();
    for n in 0..MAX_OBJECTS {
        let mut i = [1u8; 16];
        i[..8].copy_from_slice(&(n as u64).to_be_bytes());
        b.apply(
            A,
            &Op::Set {
                id: i,
                time: 1,
                object: stroke(1),
            },
        )
        .unwrap();
    }
    assert_eq!(b.apply(A, &set(0xff, 1, stroke(1))), Err(Error::Full));
    // A deletion of a live object frees its place.
    let mut first = [1u8; 16];
    first[..8].copy_from_slice(&0u64.to_be_bytes());
    b.apply(A, &Op::Delete { id: first, time: 2 }).unwrap();
    b.apply(A, &set(0xff, 1, stroke(1))).unwrap();
    let mut b = Board::new();
    b.apply(
        A,
        &Op::Set {
            id: NOTE,
            time: 1,
            object: note(),
        },
    )
    .unwrap();
    let mut full = false;
    for n in 0..MAX_OBJECTS as u16 {
        let mut i = [1u8; 16];
        i[..2].copy_from_slice(&n.to_be_bytes());
        let op = Op::Set {
            id: i,
            time: 2,
            object: Object::Paragraph {
                note: NOTE,
                pos: u64::from(n),
                text: "x".repeat(MAX_TEXT),
            },
        };
        if b.apply(A, &op) == Err(Error::Full) {
            // Within the octets: about MAX_BOARD / MAX_TEXT paragraphs.
            assert!(usize::from(n) >= MAX_BOARD / (MAX_TEXT + 16) - 1);
            full = true;
            break;
        }
    }
    assert!(full);
    let bad = [
        Object::Stroke {
            board: WB,
            tool: Tool::Pen,
            colour: 0,
            width: 1,
            points: vec![],
        },
        Object::Text {
            board: WB,
            at: (0, 0),
            colour: 0,
            size: 1,
            text: String::new(),
        },
        Object::Poll {
            question: "q".into(),
            choices: vec!["only".into()],
            open: true,
        },
        Object::Note {
            title: "t".repeat(MAX_LABEL + 1),
            cleared: 0,
        },
    ];
    for o in bad {
        assert_eq!(Board::new().apply(A, &set(1, 1, o)), Err(Error::Malformed));
    }
    assert_eq!(
        Board::new().apply("", &set(1, 1, stroke(1))),
        Err(Error::Malformed)
    );
}

/// Every operation survives encoding; hostile encodings are refused before they allocate.
#[test]
fn operations_round_trip_and_hostile_ones_are_refused() {
    let ops = [
        set(1, 7, stroke(-5)),
        set(
            2,
            8,
            Object::Text {
                board: WB,
                at: (1, -1),
                colour: 0xabcdef,
                size: 12,
                text: "Grüße".into(),
            },
        ),
        set(3, 9, poll()),
        set(
            4,
            10,
            Object::Note {
                title: "notes".into(),
                cleared: 0,
            },
        ),
        Op::Delete {
            id: id(5),
            time: 11,
        },
        Op::Vote {
            poll: id(3),
            time: 12,
            choice: 1,
        },
    ];
    for op in &ops {
        assert_eq!(&Op::decode(&op.encode()).unwrap(), op);
        let e = op.encode();
        // Every truncation and an extra octet are refused.
        for n in 0..e.len() {
            assert!(Op::decode(&e[..n]).is_err());
        }
        let mut long = e.clone();
        long.push(0);
        assert!(Op::decode(&long).is_err());
    }
    // A count far beyond what is left: refused without allocating.
    let mut huge = vec![SNAPSHOT_KIND];
    huge.extend(u32::MAX.to_be_bytes());
    assert!(Op::decode(&huge).is_err());
    let mut points = set(1, 1, stroke(1)).encode();
    let at = 1 + 16 + 8 + 1 + 16 + 1 + 4 + 2;
    points[at..at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(Op::decode(&points).is_err());
    // Unknown kinds, tools and flags; invalid UTF-8; beyond the message bound.
    assert!(Op::decode(&[9]).is_err());
    let mut tool = set(1, 1, stroke(1)).encode();
    tool[1 + 16 + 8 + 1 + 16] = 7;
    assert!(Op::decode(&tool).is_err());
    let mut flag = set(3, 1, poll()).encode();
    *flag.last_mut().unwrap() = 2;
    assert!(Op::decode(&flag).is_err());
    let mut utf = set(
        4,
        1,
        Object::Note {
            title: "ab".into(),
            cleared: 0,
        },
    )
    .encode();
    utf[1 + 16 + 8 + 1 + 4] = 0xff;
    assert!(Op::decode(&utf).is_err());
    assert!(Op::decode(&vec![0u8; MAX_MESSAGE + 1]).is_err());
}

const SNAPSHOT_KIND: u8 = 4;

fn board(title: &str, cleared: u64) -> Object {
    Object::Whiteboard {
        title: title.into(),
        cleared,
    }
}

/// A clear removes the whiteboard's strokes up to its time for good, in any order, and drops
/// what comes later from before it; a later stroke stays.
#[test]
fn a_clear_removes_what_came_before_in_any_order() {
    let ops = [
        (A, set(0xee, 1, board("Plan", 0))),
        (B, set(1, 2, stroke(1))),
        (C, set(2, 3, stroke(2))),
        (A, set(0xee, 4, board("Plan", 4))),
        (B, set(3, 5, stroke(3))),
        // A rename that knew nothing of the clear: the clear still holds.
        (C, set(0xee, 6, board("Plan B", 0))),
    ];
    let mut seen = Vec::new();
    for r in 0..ops.len() {
        let mut b = Board::new();
        for (s, op) in ops.iter().cycle().skip(r).take(ops.len()) {
            b.apply(s, op).unwrap();
        }
        let objects: Vec<_> = b.objects().map(|(i, o)| (*i, o.clone())).collect();
        seen.push(objects);
    }
    assert!(seen.windows(2).all(|w| w[0] == w[1]), "{seen:?}");
    assert_eq!(seen[0], vec![(id(3), stroke(3)), (WB, board("Plan B", 4))]);
    // Cleared strokes leave nothing behind, not even a tombstone.
    let mut b = Board::new();
    for (s, op) in &ops {
        b.apply(s, op).unwrap();
    }
    assert_eq!(b.snapshot().len(), 1);
    let Op::Snapshot(snap) = &b.snapshot()[0] else {
        panic!()
    };
    assert_eq!(snap.objects.len(), 2);
    // An own clear takes the board's time.
    let op = b.local(A, set(0xee, 0, board("Plan B", u64::MAX))).unwrap();
    assert_eq!(op, set(0xee, 7, board("Plan B", 7)));
    assert_eq!(b.objects().count(), 1);
}

/// A deleted whiteboard takes its strokes and texts along, also older ones that come later.
#[test]
fn a_deleted_whiteboard_takes_its_strokes_along() {
    let mut b = Board::new();
    b.apply(A, &set(0xee, 1, board("Plan", 0))).unwrap();
    b.apply(B, &set(1, 2, stroke(1))).unwrap();
    b.apply(A, &Op::Delete { id: WB, time: 3 }).unwrap();
    // Older strokes stay gone; a later one is not shown on the deleted whiteboard.
    assert!(!b.apply(C, &set(3, 2, stroke(3))).unwrap());
    b.apply(C, &set(2, 9, stroke(2))).unwrap();
    assert_eq!(b.objects().count(), 0);
    // Something that is no whiteboard holds no strokes.
    b.apply(A, &set(5, 1, poll())).unwrap();
    let on_poll = Op::Set {
        id: id(6),
        time: 2,
        object: Object::Stroke {
            board: id(5),
            tool: Tool::Pen,
            colour: 0,
            width: 1,
            points: vec![(0, 0)],
        },
    };
    // Something that is no whiteboard shows no strokes (they are kept hidden, so the board
    // is the same whatever came first).
    b.apply(B, &on_poll).unwrap();
    assert_eq!(b.get(&id(6)), None);
    assert_eq!(b.objects().count(), 1);
}

/// A whiteboard deleted and set again keeps its deletion as a clear: what came before it
/// stays gone, whatever order the writes come in, and what came after shows.
#[test]
fn a_whiteboard_and_its_strokes_in_any_order() {
    let on = |x: i32| Object::Stroke {
        board: WB,
        tool: Tool::Pen,
        colour: 0,
        width: 1,
        points: vec![(x, x)],
    };
    let ops = [
        (A, set(0xee, 1, board("Plan", 0))),
        (B, set(1, 2, on(1))),
        (C, Op::Delete { id: WB, time: 3 }),
        (A, set(0xee, 4, board("Plan again", 0))),
        (B, set(2, 5, on(2))),
        (C, set(3, 2, on(3))),
    ];
    let mut seen = Vec::new();
    let mut order: Vec<usize> = (0..ops.len()).collect();
    // Every order (Heap's algorithm).
    let mut c = vec![0usize; ops.len()];
    let mut run = |order: &[usize]| {
        let mut b = Board::new();
        for &i in order {
            b.apply(ops[i].0, &ops[i].1).unwrap();
        }
        let objects: Vec<_> = b.objects().map(|(i, o)| (*i, o.clone())).collect();
        seen.push(objects);
    };
    run(&order);
    let mut i = 0;
    while i < ops.len() {
        if c[i] < i {
            if i % 2 == 0 {
                order.swap(0, i);
            } else {
                order.swap(c[i], i);
            }
            run(&order);
            c[i] += 1;
            i = 0;
        } else {
            c[i] = 0;
            i += 1;
        }
    }
    assert_eq!(seen.len(), 720);
    assert!(seen.windows(2).all(|w| w[0] == w[1]), "{:?}", seen[0]);
    assert_eq!(seen[0], vec![(id(2), on(2)), (WB, board("Plan again", 3))]);
}

/// A vote that comes before its poll counts once the poll is there.
#[test]
fn a_vote_before_its_poll_counts_once_the_poll_comes() {
    let mut b = Board::new();
    let vote = Op::Vote {
        poll: id(2),
        time: 2,
        choice: 1,
    };
    assert!(!b.apply(B, &vote).unwrap());
    assert_eq!(b.tally(&id(2)), Vec::<u32>::new());
    b.apply(A, &set(2, 1, poll())).unwrap();
    assert_eq!(b.tally(&id(2)), vec![0, 1]);
    assert_eq!(b.vote_of(&id(2), B), Some(1));
}

/// Times are bounded: none past the largest or far past the board's clock, and no whiteboard
/// cleared after it was written – so no write can stop the board's clock or a whiteboard.
#[test]
fn times_far_ahead_are_refused() {
    let mut b = Board::new();
    assert_eq!(
        b.apply(A, &set(1, u64::MAX, stroke(1))),
        Err(Error::Malformed)
    );
    assert_eq!(
        b.apply(A, &set(1, MAX_AHEAD + 1, stroke(1))),
        Err(Error::Malformed)
    );
    assert!(b.apply(A, &set(1, MAX_AHEAD, stroke(1))).unwrap());
    assert_eq!(
        b.apply(A, &set(0xee, 5, board("Plan", 6))),
        Err(Error::Malformed)
    );
    assert_eq!(
        b.apply(A, &set(0xee, 5, board("Plan", u64::MAX))),
        Err(Error::Malformed)
    );
    let mut snap = Snapshot::default();
    snap.objects.push(Entry {
        id: id(3),
        creator: A.into(),
        time: MAX_TIME + 1,
        writer: A.into(),
        object: Some(stroke(3)),
    });
    b.welcomed_by(A);
    assert_eq!(
        b.apply(A, &Op::Snapshot(Box::new(snap))),
        Err(Error::Malformed)
    );
    // The own clock stops at the largest time instead of running over.
    let mut c = Board::new();
    c.clock = MAX_TIME;
    assert_eq!(c.local(A, set(1, 0, stroke(1))), Err(Error::Full));
}

/// What is presented is one object under its own ID; nothing else goes there, and it goes
/// nowhere else. A deleted poll's votes go with it.
#[test]
fn the_presented_content_has_its_own_place() {
    let mut b = Board::new();
    let present = |content| Object::Presented { content };
    assert!(b
        .apply(
            A,
            &Op::Set {
                id: PRESENTED,
                time: 1,
                object: present(WB)
            }
        )
        .unwrap());
    assert!(b
        .apply(
            B,
            &Op::Set {
                id: PRESENTED,
                time: 2,
                object: present(id(2))
            }
        )
        .unwrap());
    assert_eq!(b.get(&PRESENTED), Some(&present(id(2))));
    assert_eq!(
        b.apply(
            A,
            &Op::Set {
                id: PRESENTED,
                time: 3,
                object: poll()
            }
        ),
        Err(Error::Malformed)
    );
    assert_eq!(
        b.apply(
            A,
            &Op::Set {
                id: id(1),
                time: 3,
                object: present(WB)
            }
        ),
        Err(Error::Malformed)
    );
    b.apply(A, &set(2, 4, poll())).unwrap();
    b.apply(
        B,
        &Op::Vote {
            poll: id(2),
            time: 5,
            choice: 0,
        },
    )
    .unwrap();
    b.apply(A, &Op::Delete { id: id(2), time: 6 }).unwrap();
    let Op::Snapshot(snap) = &b.snapshot()[0] else {
        panic!()
    };
    assert!(snap.votes.is_empty());
}

/// Deletions are bounded on their own: beyond the bound the oldest is forgotten, and what it
/// deleted does not come back – also at a member who joins later.
#[test]
fn old_deletions_are_forgotten() {
    let mut b = Board::new();
    let at = |n: usize| {
        let mut i = [2u8; 16];
        i[..8].copy_from_slice(&(n as u64).to_be_bytes());
        i
    };
    for n in 0..=MAX_TOMBSTONES {
        let time = n as u64 + 1;
        assert!(b.apply(A, &Op::Delete { id: at(n), time }).unwrap());
    }
    assert_eq!(b.graves.len(), MAX_TOMBSTONES);
    assert_eq!(b.horizon, 1);
    // The forgotten deletion's object written at its old time stays gone.
    assert!(!b.apply(B, &set(9, 1, stroke(1))).unwrap());
    let old = Op::Set {
        id: at(0),
        time: 1,
        object: stroke(1),
    };
    assert!(!b.apply(B, &old).unwrap());
    // Live objects still fit next to the deletions, and later writes count.
    assert!(b.apply(A, &set(1, 2, stroke(1))).unwrap());
    let mut j = Board::new();
    j.welcomed_by(A);
    for p in b.snapshot() {
        j.apply(A, &Op::decode(&p.encode()).unwrap()).unwrap();
    }
    assert_eq!(j.horizon, 1);
    assert!(!j.apply(B, &old).unwrap());
    assert_eq!(j.objects().count(), 1);
}

/// A poll closed after the votes keeps them, also at a member who joins later.
#[test]
fn a_closed_poll_keeps_its_votes_in_a_snapshot() {
    let mut b = Board::new();
    b.apply(A, &set(2, 1, poll())).unwrap();
    b.apply(
        B,
        &Op::Vote {
            poll: id(2),
            time: 2,
            choice: 1,
        },
    )
    .unwrap();
    let mut closed = poll();
    if let Object::Poll { open, .. } = &mut closed {
        *open = false;
    }
    b.apply(A, &set(2, 3, closed)).unwrap();
    assert_eq!(b.tally(&id(2)), vec![0, 1]);
    let mut j = Board::new();
    j.welcomed_by(C);
    for p in b.snapshot() {
        j.apply(C, &p).unwrap();
    }
    assert_eq!(j.tally(&id(2)), vec![0, 1]);
    // A new vote on the closed poll still does not count.
    assert!(!j
        .apply(
            C,
            &Op::Vote {
                poll: id(2),
                time: 4,
                choice: 0
            }
        )
        .unwrap());
}

const NOTE: ObjectId = [0xab; 16];

fn note() -> Object {
    Object::Note {
        title: "Minutes".into(),
        cleared: 0,
    }
}

fn para(pos: u64, text: &str) -> Object {
    Object::Paragraph {
        note: NOTE,
        pos,
        text: text.into(),
    }
}

fn lines(b: &Board) -> Vec<String> {
    b.paragraphs(&NOTE)
        .into_iter()
        .map(|(_, _, t)| t.to_string())
        .collect()
}

/// Two members change different paragraphs of a note at the same time: in any order every
/// member ends with both changes, in the paragraphs' order.
#[test]
fn notes_merge_changes_of_different_paragraphs() {
    let base = [
        (
            A,
            Op::Set {
                id: NOTE,
                time: 1,
                object: note(),
            },
        ),
        (A, set(1, 2, para(1 << 32, "Agenda"))),
        (A, set(2, 2, para(2 << 32, "Budget"))),
    ];
    let ops = [
        // Bob rewrites the first paragraph, Carol adds one between, Alice deletes the second.
        (B, set(1, 3, para(1 << 32, "Agenda, revised"))),
        (C, set(3, 3, para(3 << 31, "Staffing"))),
        (A, Op::Delete { id: id(2), time: 3 }),
    ];
    let mut seen = None;
    for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0], [2, 0, 1]] {
        let mut b = Board::new();
        for (who, op) in &base {
            b.apply(who, op).unwrap();
        }
        for i in order {
            let (who, op) = &ops[i];
            b.apply(who, op).unwrap();
        }
        let l = lines(&b);
        assert_eq!(l, ["Agenda, revised", "Staffing"]);
        if let Some(s) = &seen {
            assert_eq!(&l, s);
        }
        seen = Some(l);
    }
}

/// A deleted note takes its paragraphs along, also those that arrive later with an older time;
/// paragraphs only belong to notes and strokes only to whiteboards.
#[test]
fn a_deleted_note_takes_its_paragraphs_along() {
    let mut b = Board::new();
    b.apply(
        A,
        &Op::Set {
            id: NOTE,
            time: 1,
            object: note(),
        },
    )
    .unwrap();
    b.apply(A, &set(1, 2, para(1, "one"))).unwrap();
    b.apply(B, &Op::Delete { id: NOTE, time: 3 }).unwrap();
    assert!(b.paragraphs(&NOTE).is_empty());
    assert_eq!(b.apply(C, &set(2, 2, para(2, "late"))), Ok(false));
    assert!(b.get(&id(1)).is_none());
    // A paragraph naming a whiteboard and a stroke naming a note stay hidden.
    let mut b = Board::new();
    b.apply(
        A,
        &Op::Set {
            id: NOTE,
            time: 1,
            object: note(),
        },
    )
    .unwrap();
    b.apply(
        A,
        &Op::Set {
            id: WB,
            time: 1,
            object: board("wb", 0),
        },
    )
    .unwrap();
    let wrong = Object::Paragraph {
        note: WB,
        pos: 1,
        text: "x".into(),
    };
    b.apply(A, &set(5, 2, wrong)).unwrap();
    let on_note = Object::Stroke {
        board: NOTE,
        tool: Tool::Pen,
        colour: 0,
        width: 1,
        points: vec![(0, 0)],
    };
    b.apply(A, &set(6, 2, on_note)).unwrap();
    assert!(b.objects().all(|(i, _)| *i != id(5) && *i != id(6)));
}

/// A paragraph is one line within the text bound, and round-trips on the wire.
#[test]
fn paragraphs_are_single_bounded_lines() {
    let mut b = Board::new();
    for bad in ["two\nlines", "carriage\rreturn"] {
        assert_eq!(b.apply(A, &set(1, 1, para(1, bad))), Err(Error::Malformed));
    }
    let long = "x".repeat(MAX_TEXT + 1);
    assert_eq!(
        b.apply(A, &set(1, 1, para(1, &long))),
        Err(Error::Malformed)
    );
    let op = set(1, 1, para(7, "ok"));
    assert_eq!(Op::decode(&op.encode()), Ok(op));
    b.apply(A, &set(2, 1, para(1, ""))).unwrap();
    assert_eq!(lines(&b), [""]);
}

/// Applies the writes of an edit on `b` as member `who`; the operations as sent.
fn edit_on(
    b: &mut Board,
    who: &str,
    base: &[notes::Paragraph],
    text: &str,
    next: &mut u8,
) -> Vec<Op> {
    let mut new_id = || {
        *next += 1;
        Some(id(*next))
    };
    notes::edit(NOTE, base, text, &mut new_id)
        .unwrap()
        .into_iter()
        .map(|op| b.local(who, op).unwrap())
        .collect()
}

/// Two members edit the same notes from the same text at the same time: each one's changes to
/// different paragraphs survive on both sides; new lines keep their place.
#[test]
fn concurrent_note_edits_keep_both() {
    let mut a = Board::new();
    a.apply(
        A,
        &Op::Set {
            id: NOTE,
            time: 1,
            object: note(),
        },
    )
    .unwrap();
    let mut next = 100;
    let first = edit_on(&mut a, A, &[], "Agenda\nBudget\nStaffing", &mut next);
    let mut b = Board::new();
    b.apply(
        A,
        &Op::Set {
            id: NOTE,
            time: 1,
            object: note(),
        },
    )
    .unwrap();
    for op in &first {
        b.apply(A, op).unwrap();
    }
    assert_eq!(
        notes::text(&notes::paragraphs(&b, &NOTE)),
        "Agenda\nBudget\nStaffing"
    );
    let base = notes::paragraphs(&a, &NOTE);
    // Alice changes the first line and adds one at the end; Bob deletes the middle one and
    // adds one at the start – both from the same text.
    let from_a = edit_on(
        &mut a,
        A,
        &base,
        "Agenda (v2)\nBudget\nStaffing\nAOB",
        &mut next,
    );
    let from_b = edit_on(&mut b, B, &base, "Welcome\nAgenda\nStaffing", &mut next);
    for op in &from_b {
        a.apply(B, op).unwrap();
    }
    for op in &from_a {
        b.apply(A, op).unwrap();
    }
    let want = "Welcome\nAgenda (v2)\nStaffing\nAOB";
    assert_eq!(notes::text(&notes::paragraphs(&a, &NOTE)), want);
    assert_eq!(notes::text(&notes::paragraphs(&b, &NOTE)), want);
    // An unchanged text writes nothing; emptying the notes deletes every paragraph.
    let now = notes::paragraphs(&a, &NOTE);
    assert!(edit_on(&mut a, A, &now, want, &mut next).is_empty());
    let gone = edit_on(&mut a, A, &now, "", &mut next);
    assert_eq!(gone.len(), 4);
    assert!(notes::paragraphs(&a, &NOTE).is_empty());
}

/// Lines put again and again at the same place keep their order (positions are halved, then
/// laid next to each other), and an edit beyond the bounds is refused before anything is sent.
#[test]
fn note_positions_stay_ordered() {
    let mut a = Board::new();
    a.apply(
        A,
        &Op::Set {
            id: NOTE,
            time: 1,
            object: note(),
        },
    )
    .unwrap();
    let mut next = 0;
    let mut want = vec!["end".to_string()];
    edit_on(&mut a, A, &[], "end", &mut next);
    for i in 0..80 {
        let base = notes::paragraphs(&a, &NOTE);
        want.insert(0, format!("p{i}"));
        edit_on(&mut a, A, &base, &want.join("\n"), &mut next);
        if next > 200 {
            break;
        }
    }
    assert_eq!(notes::text(&notes::paragraphs(&a, &NOTE)), want.join("\n"));
    // Again and again right after the first line: the room halves until there is none, then
    // the note is numbered again; the order stays the one written.
    let mut b = Board::new();
    b.apply(
        A,
        &Op::Set {
            id: NOTE,
            time: 1,
            object: note(),
        },
    )
    .unwrap();
    let mut next = 0;
    let mut want = vec!["A".to_string(), "Z".to_string()];
    edit_on(&mut b, A, &[], &want.join("\n"), &mut next);
    for i in 0..120 {
        let base = notes::paragraphs(&b, &NOTE);
        want.insert(1, format!("n{i}"));
        edit_on(&mut b, A, &base, &want.join("\n"), &mut next);
        assert_eq!(
            notes::text(&notes::paragraphs(&b, &NOTE)),
            want.join("\n"),
            "after {i}"
        );
    }
    let long = "x".repeat(MAX_TEXT + 1);
    assert_eq!(
        notes::edit::<String>(NOTE, &[], &long, &mut || Some(id(1))),
        Err(Error::Full)
    );
}

/// Notes deleted and set again keep the deletion as a clear, like a whiteboard: paragraphs
/// from before it stay gone in every order of the writes, the ones after it show.
#[test]
fn a_note_deleted_and_set_again_in_any_order() {
    let titled = |title: &str, cleared: u64| Object::Note {
        title: title.into(),
        cleared,
    };
    let ops = [
        (A, set(0xab, 1, titled("Minutes", 0))),
        (B, set(1, 2, para(1, "before"))),
        (C, Op::Delete { id: NOTE, time: 3 }),
        (A, set(0xab, 4, titled("Minutes again", 0))),
        (B, set(2, 5, para(2, "after"))),
        (C, set(3, 2, para(3, "late"))),
    ];
    let mut seen = Vec::new();
    let mut order: Vec<usize> = (0..ops.len()).collect();
    let mut c = vec![0usize; ops.len()];
    let mut run = |order: &[usize]| {
        let mut b = Board::new();
        for &i in order {
            b.apply(ops[i].0, &ops[i].1).unwrap();
        }
        let objects: Vec<_> = b.objects().map(|(i, o)| (*i, o.clone())).collect();
        seen.push(objects);
    };
    run(&order);
    let mut i = 0;
    while i < ops.len() {
        if c[i] < i {
            if i % 2 == 0 {
                order.swap(0, i);
            } else {
                order.swap(c[i], i);
            }
            run(&order);
            c[i] += 1;
            i = 0;
        } else {
            c[i] = 0;
            i += 1;
        }
    }
    assert_eq!(seen.len(), 720);
    assert!(seen.windows(2).all(|w| w[0] == w[1]), "{:?}", seen[0]);
    assert_eq!(
        seen[0],
        vec![
            (id(2), para(2, "after")),
            (NOTE, titled("Minutes again", 3))
        ]
    );
}

const DECK: ObjectId = slides::deck_id([0xdd; 16]);

/// An operation that sets `o` at its own ID: a presentation's part at its place.
fn put(time: u64, o: Object) -> Op {
    let id = match &o {
        Object::Slide { deck, index, .. } => slides::part_id(deck, slides::SLIDE, *index),
        Object::Picture { deck, index, .. } => slides::part_id(deck, slides::PICTURE, *index),
        Object::Deck { .. } => DECK,
        _ => id(1),
    };
    Op::Set {
        id,
        time,
        object: o,
    }
}

fn deck(slides: u16, at: u16) -> Object {
    Object::Deck {
        title: "Plan".into(),
        slides,
        at,
        cleared: 0,
    }
}

fn a_slide(index: u16, title: &str) -> Object {
    use slides::*;
    Object::Slide {
        deck: DECK,
        index,
        slide: Box::new(Slide {
            width: 28000,
            height: 15750,
            background: Some(0xff_ffff),
            items: vec![
                Item::Shape {
                    points: vec![(0, 0), (100, 0), (100, 100)],
                    closed: true,
                    fill: Some(0x33_6699),
                    line: Some(Line {
                        colour: 0,
                        width: 0,
                    }),
                },
                Item::Text {
                    rect: Rect {
                        x: 1000,
                        y: 1000,
                        w: 20000,
                        h: 3000,
                    },
                    valign: VAlign::Middle,
                    paragraphs: vec![
                        Paragraph {
                            align: Align::Centre,
                            level: 0,
                            runs: vec![Run {
                                text: title.into(),
                                size: 440,
                                colour: 0,
                                bold: true,
                                italic: false,
                                underline: true,
                            }],
                        },
                        Paragraph {
                            align: Align::Start,
                            level: 2,
                            runs: vec![Run {
                                text: "point".into(),
                                size: 240,
                                colour: 0x80_8080,
                                bold: false,
                                italic: true,
                                underline: false,
                            }],
                        },
                    ],
                },
                Item::Picture {
                    rect: Rect::default(),
                    source: Source::Inline(Picture {
                        format: Format::Png,
                        data: b"\x89PNG\r\n\x1a\nrest".to_vec(),
                    }),
                },
                Item::Picture {
                    rect: Rect::default(),
                    source: Source::Shared(3),
                },
            ],
        }),
    }
}

/// A presentation's slides round-trip on the wire; hostile ones are refused whole.
#[test]
fn slides_round_trip_and_hostile_ones_are_refused() {
    for o in [deck(3, 2), a_slide(0, "Hello")] {
        let op = put(1, o);
        assert_eq!(Op::decode(&op.encode()), Ok(op));
    }
    let Object::Slide { slide, .. } = a_slide(1, "x") else {
        panic!("not a slide")
    };
    assert_eq!(slide.lines(), ["x", "  • point"]);
    let mut b = Board::new();
    // Beyond its own bounds: no slides, at past the end, too many slides.
    for bad in [deck(0, 0), deck(2, 2), deck(slides::MAX_SLIDES + 1, 0)] {
        assert_eq!(b.apply(A, &put(1, bad)), Err(Error::Malformed));
    }
    // A part at another place's ID, a presentation at a part's.
    for (id, o) in [
        (slides::part_id(&DECK, slides::SLIDE, 1), a_slide(0, "x")),
        (slides::part_id(&DECK, slides::PICTURE, 0), a_slide(0, "x")),
        (slides::part_id(&DECK, slides::SLIDE, 0), deck(1, 0)),
    ] {
        let op = Op::Set {
            id,
            time: 1,
            object: o,
        };
        assert_eq!(b.apply(A, &op), Err(Error::Malformed));
    }
    let with = |f: &dyn Fn(&mut slides::Slide)| {
        let Object::Slide {
            deck,
            index,
            mut slide,
        } = a_slide(0, "t")
        else {
            panic!("not a picture")
        };
        f(&mut slide);
        Object::Slide { deck, index, slide }
    };
    use slides::*;
    let bad = [
        with(&|s| s.width = 0),
        with(&|s| s.background = Some(0x100_0000)),
        with(&|s| s.items = vec![s.items[0].clone(); MAX_ITEMS + 1]),
        with(&|s| {
            if let Item::Shape { points, .. } = &mut s.items[0] {
                points.truncate(1);
            }
        }),
        with(&|s| {
            if let Item::Text { paragraphs, .. } = &mut s.items[1] {
                paragraphs[0].runs[0].text = "two\nlines".into();
            }
        }),
        with(&|s| {
            if let Item::Text { paragraphs, .. } = &mut s.items[1] {
                paragraphs[0].runs[0].size = 0;
            }
        }),
        with(&|s| {
            if let Item::Text { paragraphs, .. } = &mut s.items[1] {
                paragraphs[0].level = MAX_LEVEL + 1;
            }
        }),
        with(&|s| {
            if let Item::Picture {
                source: Source::Inline(picture),
                ..
            } = &mut s.items[2]
            {
                picture.format = Format::Jpeg;
            }
        }),
        with(&|s| {
            if let Item::Text { rect, .. } = &mut s.items[1] {
                rect.x = MAX_LENGTH + 1;
            }
        }),
        with(&|s| {
            if let Item::Picture {
                source: Source::Inline(picture),
                ..
            } = &mut s.items[2]
            {
                picture.data.resize(MAX_SLIDE, 0);
            }
        }),
    ];
    let mut bad = bad.to_vec();
    bad.push(with(&|s| {
        s.items[3] = Item::Picture {
            rect: Rect::default(),
            source: Source::Shared(MAX_PICTURES),
        }
    }));
    let shared = |format, data: &[u8]| Object::Picture {
        deck: DECK,
        index: 0,
        picture: Picture {
            format,
            data: data.to_vec(),
        },
    };
    bad.push(shared(Format::Jpeg, b"\x89PNG\r\n\x1a\n"));
    let good = put(1, shared(Format::Jpeg, &[0xFF, 0xD8, 0xFF, 0xE0]));
    assert_eq!(Op::decode(&good.encode()), Ok(good));
    for (i, o) in bad.into_iter().enumerate() {
        assert_eq!(b.apply(A, &put(1, o)), Err(Error::Malformed), "{i}");
    }
    // Truncated, or with an unknown item kind, it does not decode.
    let enc = put(1, a_slide(0, "t")).encode();
    for n in 1..enc.len() {
        assert!(Op::decode(&enc[..n]).is_err());
    }
    let mut odd = enc.clone();
    // The first item's kind follows kind, ID, time, object kind, deck, index, size, fill.
    odd[1 + 16 + 8 + 1 + 16 + 2 + 8 + 5 + 4] = 9;
    assert_eq!(Op::decode(&odd), Err(Error::Malformed));
}

/// Slides belong to their presentation: on anything else hidden, gone with its deletion in
/// any order, and the slide shown moves on by anyone.
#[test]
fn a_presentation_and_its_slides_in_any_order() {
    let ops = [
        (
            A,
            Op::Set {
                id: DECK,
                time: 1,
                object: deck(2, 0),
            },
        ),
        (A, put(2, a_slide(0, "one"))),
        (A, put(2, a_slide(1, "two"))),
        (
            B,
            Op::Set {
                id: DECK,
                time: 3,
                object: deck(2, 1),
            },
        ),
        (C, Op::Delete { id: DECK, time: 4 }),
        (
            A,
            Op::Set {
                id: DECK,
                time: 5,
                object: deck(1, 0),
            },
        ),
        (A, put(6, a_slide(0, "again"))),
    ];
    let mut seen = Vec::new();
    let mut order: Vec<usize> = (0..ops.len()).collect();
    let mut c = vec![0usize; ops.len()];
    let mut run = |order: &[usize]| {
        let mut b = Board::new();
        for &i in order {
            b.apply(ops[i].0, &ops[i].1).unwrap();
        }
        let objects: Vec<_> = b.objects().map(|(i, o)| (*i, o.clone())).collect();
        seen.push(objects);
    };
    run(&order);
    let mut i = 0;
    while i < ops.len() {
        if c[i] < i {
            if i % 2 == 0 {
                order.swap(0, i);
            } else {
                order.swap(c[i], i);
            }
            run(&order);
            c[i] += 1;
            i = 0;
        } else {
            c[i] = 0;
            i += 1;
        }
    }
    assert_eq!(seen.len(), 5040);
    assert!(seen.windows(2).all(|w| w[0] == w[1]), "{:?}", seen[0]);
    let mut kept = deck(1, 0);
    if let Object::Deck { cleared, .. } = &mut kept {
        *cleared = 4;
    }
    let first = slides::part_id(&DECK, slides::SLIDE, 0);
    let mut want = vec![(first, a_slide(0, "again")), (DECK, kept)];
    want.sort_by_key(|w| w.0);
    assert_eq!(seen[0], want);
    // A whole presentation applied as presented; its parts have IDs of their own.
    let mut b = Board::new();
    let room = b.room();
    let deck = slides::deck_id([0x77; 16]);
    let Object::Slide { slide, .. } = a_slide(0, "x") else {
        panic!("not a slide")
    };
    let pic = slides::Picture {
        format: slides::Format::Jpeg,
        data: vec![0xFF, 0xD8, 0xFF, 0],
    };
    let ops = slides::present(deck, "Plan", vec![*slide.clone(), *slide], vec![pic]);
    assert_eq!(ops.len(), 5);
    let mut ids = BTreeSet::new();
    for op in ops {
        let op = b.local(A, op).unwrap();
        if let Op::Set { id, .. } = op {
            assert!(ids.insert(id));
        }
    }
    assert!(b.room() < room);
    assert!(matches!(b.get(&PRESENTED), Some(Object::Presented { content }) if *content == deck));
    assert!(matches!(
        b.get(&slides::part_id(&deck, 1, 1)),
        Some(Object::Slide { index: 1, .. })
    ));
    // A slide naming a whiteboard stays hidden.
    let mut b = Board::new();
    b.apply(
        A,
        &Op::Set {
            id: DECK,
            time: 1,
            object: board("wb", 0),
        },
    )
    .unwrap();
    b.apply(A, &put(2, a_slide(0, "x"))).unwrap();
    assert!(b.get(&slides::part_id(&DECK, slides::SLIDE, 0)).is_none());
}

/// A presentation is put on a board only where it fits: the oldest presentations make room
/// first, as few as needed, and one that does not fit even alone is refused before anything;
/// its parts' lengths are known without building them.
#[test]
fn a_presentation_makes_room_or_is_refused() {
    use slides::*;
    let Object::Slide { slide, .. } = a_slide(0, "x") else {
        panic!("not a slide")
    };
    let pic = |n: usize| Picture {
        format: Format::Jpeg,
        data: [&[0xFF, 0xD8, 0xFF][..], &vec![0; n]].concat(),
    };
    let p = pic(10);
    let deck = deck_id([0x55; 16]);
    let part = Object::Picture {
        deck,
        index: 0,
        picture: p.clone(),
    };
    assert_eq!(wire::picture_object_len(&p), wire::object_len(&part));
    let whole = Object::Slide {
        deck,
        index: 0,
        slide: slide.clone(),
    };
    assert_eq!(wire::slide_object_len(&slide), wire::object_len(&whole));
    let mut b = Board::new();
    let put_deck = |b: &mut Board, seed: u8, n: usize, count: usize| {
        let pictures = vec![pic(n); count];
        let ops = present_on(b, deck_id([seed; 16]), "d", vec![*slide.clone()], pictures)?;
        for op in ops {
            b.local(A, op)?;
        }
        Ok::<_, Error>(())
    };
    // Three of about 3 MiB (four pictures each): the third needs the first's room.
    let big = 760 * 1024;
    for seed in [1, 2] {
        put_deck(&mut b, seed, big, 4).unwrap();
    }
    assert_eq!(b.room_for(6, 4 * big), Some(vec![deck_id([1; 16])]));
    put_deck(&mut b, 3, big, 4).unwrap();
    let decks: Vec<ObjectId> = b
        .objects()
        .filter(|(_, o)| matches!(o, Object::Deck { .. }))
        .map(|(i, _)| *i)
        .collect();
    assert_eq!(decks.len(), 2);
    assert!(!decks.contains(&deck_id([1; 16])));
    // Beyond the board even alone: refused, nothing removed; a small one fits beside them.
    assert_eq!(b.room_for(1, MAX_BOARD + 1), None);
    assert_eq!(put_deck(&mut b, 4, 512 * 1024, 1), Ok(()));
    assert_eq!(
        b.objects()
            .filter(|(_, o)| matches!(o, Object::Deck { .. }))
            .count(),
        3
    );
    // The slide shown moves only within the presentation.
    let d = deck_id([4; 16]);
    assert!(show(&b, &d, 0).is_some());
    assert!(show(&b, &d, 1).is_none());
    assert!(show(&b, &id(9), 0).is_none());
}

/// What both clients do: new content is presented; a refused operation after an applied one
/// still sends the applied one; a member's message is taken once, a snapshot only from the
/// welcomer; clearing only a whiteboard.
#[test]
fn both_clients_send_and_take_the_same_operations() {
    use crate::ops;
    let mut a = Board::new();
    let mut b = Board::new();
    let board = [1; 16];
    let sent = a
        .send(
            A,
            ops::create(
                board,
                Object::Whiteboard {
                    title: "Plan".into(),
                    cleared: 0,
                },
            ),
        )
        .unwrap();
    assert_eq!(sent.len(), 2);
    for m in &sent {
        assert!(b.receive(A, m).unwrap().1);
        assert!(!b.receive(A, m).unwrap().1, "taken once");
    }
    assert_eq!(
        b.get(&PRESENTED),
        Some(&Object::Presented { content: board })
    );
    // Applied, then refused: the applied one is sent; refused first: an error.
    // A snapshot is never an own operation.
    let bad = Op::Snapshot(Box::default());
    let clear = ops::clear(&a, board).unwrap();
    assert_eq!(a.send(A, [clear, bad.clone()]).unwrap().len(), 1);
    assert!(a.send(A, [bad]).is_err());
    assert!(ops::clear(&a, PRESENTED).is_err());
    // A late member takes the snapshot only from its welcomer.
    let mut c = Board::new();
    for m in a.snapshot_messages() {
        assert!(!c.receive(B, &m).unwrap().1);
    }
    c.welcomed_by(A);
    for m in a.snapshot_messages() {
        c.receive(A, &m).unwrap();
    }
    assert!(matches!(c.get(&board), Some(Object::Whiteboard { .. })));
    assert!(b.receive(A, &[0xff]).is_err());
}
