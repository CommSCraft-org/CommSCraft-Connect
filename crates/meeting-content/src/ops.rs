//! What every member's client does with the content (**inference**, our own design): new
//! content, presented to everybody; a whiteboard cleared; own operations sent one by one;
//! a member's operation taken; the whole board for a member who joined. The desktop and the
//! terminal client both use it, so both write the same operations.

use crate::slides::{self, Picture, Slide};
use crate::{Board, Error, Object, ObjectId, Op, PRESENTED};

/// New content `object` under `id`, presented to everybody.
pub fn create(id: ObjectId, object: Object) -> Vec<Op> {
    vec![
        Op::Set {
            id,
            time: 0,
            object,
        },
        Op::Set {
            id: PRESENTED,
            time: 0,
            object: Object::Presented { content: id },
        },
    ]
}

/// Whiteboard `id` cleared now (refused when it is no whiteboard).
pub fn clear(board: &Board, id: ObjectId) -> Result<Op, Error> {
    match board.get(&id) {
        Some(Object::Whiteboard { title, .. }) => Ok(Op::Set {
            id,
            time: 0,
            object: Object::Whiteboard {
                title: title.clone(),
                cleared: u64::MAX,
            },
        }),
        _ => Err(Error::Malformed),
    }
}

/// A presentation `deck` (see [`slides::deck_id`]) with its slides and shared pictures, sent and
/// presented: the messages, and whether it went whole. The oldest presentations make room
/// first ([`slides::present_on`]); refused before anything is sent when it does not fit even
/// without them. A part refused on the way removes the presentation again (that sent too), so
/// every member holds the same.
pub fn present(
    board: &mut Board,
    me: &str,
    deck: ObjectId,
    title: &str,
    slides: Vec<Slide>,
    pictures: Vec<Picture>,
) -> Result<(Vec<Vec<u8>>, bool), Error> {
    let ops = slides::present_on(board, deck, title, slides, pictures)?;
    let count = ops.len();
    let mut sent = board.send(me, ops).map_err(|_| Error::Full)?;
    let whole = sent.len() == count;
    if !whole && board.get(&deck).is_some() {
        // What was applied is sent even when the removal is refused too, so the members
        // still hold what this board holds.
        if let Ok(m) = board.send(me, [Op::Delete { id: deck, time: 0 }]) {
            sent.extend(m);
        }
    }
    Ok((sent, whole))
}

impl Board {
    /// Own operations, `me` the own member's address, applied one by one: the messages to
    /// send. What was applied is sent even when a later one is refused, so the others see
    /// what this board shows; refused only when the first one is.
    pub fn send(
        &mut self,
        me: &str,
        ops: impl IntoIterator<Item = Op>,
    ) -> Result<Vec<Vec<u8>>, Error> {
        let me = me.to_ascii_lowercase();
        let mut sent = Vec::new();
        for op in ops {
            match self.local(&me, op) {
                Ok(op) => sent.push(op.encode()),
                Err(e) if sent.is_empty() => return Err(e),
                Err(_) => break,
            }
        }
        Ok(sent)
    }

    /// A message from the member `from` (as MLS authenticated it): the operation, and whether
    /// the board changed.
    pub fn receive(&mut self, from: &str, data: &[u8]) -> Result<(Op, bool), Error> {
        let op = Op::decode(data)?;
        let changed = self.apply(&from.to_ascii_lowercase(), &op)?;
        Ok((op, changed))
    }

    /// The whole board as messages, for members who joined.
    pub fn snapshot_messages(&self) -> Vec<Vec<u8>> {
        self.snapshot().iter().map(Op::encode).collect()
    }
}
