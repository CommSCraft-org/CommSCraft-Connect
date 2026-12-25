//! End-to-end meeting content: hostile operations decoded and applied to a board – one that
//! already holds content – under a sender the first byte picks; whatever decodes
//! must encode back to the same operation, and a board's snapshot must give the same board.
//! The board starts with a whiteboard, a stroke on it and a poll.
#![no_main]
use commscraft_meeting_content::{Board, Object, Op, Tool};
use libfuzzer_sys::fuzz_target;

const SENDERS: [&str; 3] = [
    "sip:a@example.test",
    "sip:b@example.test",
    "sip:c@example.test",
];

fuzz_target!(|data: &[u8]| {
    let Some((first, rest)) = data.split_first() else {
        return;
    };
    let sender = SENDERS
        .get(usize::from(*first) % SENDERS.len())
        .copied()
        .unwrap_or("sip:a@example.test");
    let mut board = Board::new();
    let _ = board.apply(
        "sip:a@example.test",
        &Op::Set {
            id: [1; 16],
            time: 1,
            object: Object::Poll {
                question: "q".into(),
                choices: vec!["y".into(), "n".into()],
                open: true,
            },
        },
    );
    let _ = board.apply(
        "sip:a@example.test",
        &Op::Set {
            id: [3; 16],
            time: 1,
            object: Object::Whiteboard {
                title: "w".into(),
                cleared: 0,
            },
        },
    );
    let _ = board.apply(
        "sip:b@example.test",
        &Op::Set {
            id: [2; 16],
            time: 2,
            object: Object::Stroke {
                board: [3; 16],
                tool: Tool::Pen,
                colour: 0,
                width: 1,
                points: vec![(0, 0)],
            },
        },
    );
    // The input may hold several operations, each a u32 length and its octets.
    let mut r = rest;
    while let Some((len, tail)) = r.split_at_checked(4) {
        let n = u32::from_be_bytes([len[0], len[1], len[2], len[3]]) as usize;
        let Some((one, tail)) = tail.split_at_checked(n.min(tail.len())) else {
            break;
        };
        r = tail;
        if let Ok(op) = Op::decode(one) {
            assert_eq!(Op::decode(&op.encode()).as_ref(), Ok(&op));
            let _ = board.apply(sender, &op);
        }
    }
    let mut copy = Board::new();
    copy.welcomed_by(sender);
    for part in board.snapshot() {
        let decoded = Op::decode(&part.encode()).expect("a snapshot decodes");
        copy.apply(sender, &decoded).expect("a snapshot applies");
    }
    let a: Vec<_> = board.objects().collect();
    let b: Vec<_> = copy.objects().collect();
    assert_eq!(a, b);
    assert_eq!(board.tally(&[1; 16]), copy.tally(&[1; 16]));
});
