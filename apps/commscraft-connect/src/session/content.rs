//! Meeting content (whiteboard, slides, polls) and its end-to-end variant.

use super::*;

impl Session {
    pub(super) fn stop_content(&mut self, conversation: u32) {
        self.content_ready.remove(&conversation);
        self.pending_content.remove(&conversation);
        if let Some((h, _)) = self.content.remove(&conversation) {
            let _ = h.tx.send(meeting_content::ToContent::Stop);
        }
    }

    /// The view's changes of an end-to-end meeting's content.
    pub(super) fn e2ee_changes(
        &self,
        session: u32,
        changes: Vec<commscraft_ui::content::ContentChange>,
        out: &Out,
    ) {
        for change in changes {
            out.event(AppEvent::Content { session, change });
        }
    }

    /// A user's action on an end-to-end meeting's content: its messages to the group, its
    /// changes to the view; refused (beyond a bound, no such content) with a notice.
    pub(super) fn e2ee_done(
        &mut self,
        session: u32,
        done: Option<(Vec<Vec<u8>>, Vec<commscraft_ui::content::ContentChange>)>,
        t: u64,
        out: &Out,
    ) -> Vec<Output> {
        let Some((sent, changes)) = done else {
            out.notice(NoticeKind::Warning, "the meeting content did not take this");
            return Vec::new();
        };
        self.e2ee_changes(session, changes, out);
        let mut outputs = Vec::new();
        for data in sent {
            outputs.extend(self.engine.command(
                C::E2eeSend {
                    conversation: session,
                    data,
                    to: Vec::new(),
                },
                t,
            ));
        }
        outputs
    }

    /// What the meeting content reports, as changes for the interface.
    pub(super) fn content_event(&mut self, c: meeting_content::FromContent, out: &Out) {
        use commscraft_psom::client::Event as P;
        use commscraft_ui::content::{ContentChange as Ch, ContentKind};
        let (session, e) = match c {
            meeting_content::FromContent::Line(..) => return,
            meeting_content::FromContent::Ended(session, reason) => {
                self.content.remove(&session);
                out.event(AppEvent::ContentEnded { session, reason });
                return;
            }
            meeting_content::FromContent::Event(session, e) => (session, *e),
        };
        let Some((_, users)) = self.content.get_mut(&session) else {
            return;
        };
        let change = match e {
            P::Connected => Ch::Connected,
            P::UsersAdded(list) => {
                for (id, uri, name) in list {
                    if users.len() < 2000 {
                        users.insert(id, if name.is_empty() { uri } else { name });
                    }
                }
                return;
            }
            P::UsersRemoved(ids) => {
                for id in ids {
                    users.remove(&id);
                }
                return;
            }
            P::ContentAdded { content, kind } => Ch::Added {
                id: content,
                kind: ContentKind::of(&kind),
            },
            P::ContentRemoved(id) => Ch::Removed(id),
            P::Title { content, title } => Ch::Title { id: content, title },
            P::ActiveContent(id) => Ch::Presented(id),
            P::ActivePresenter(0) => Ch::Presenter(String::new()),
            P::ActivePresenter(u) => {
                Ch::Presenter(users.get(&u).cloned().unwrap_or_else(|| u.to_string()))
            }
            P::FileInfo {
                content,
                name,
                size,
            } => Ch::File {
                id: content,
                name,
                size,
            },
            P::PollQuestion {
                content,
                question,
                choices,
            } => Ch::PollQuestion {
                id: content,
                question,
                choices,
            },
            P::PollResults { content, results } => Ch::PollResults {
                id: content,
                results,
            },
            P::PollOpen { content, open } => Ch::PollOpen { id: content, open },
            P::PollLocalVote { content, choice } => Ch::Voted {
                id: content,
                choice,
            },
            P::Annotations { content, count } => Ch::Annotations { id: content, count },
            P::AnnotationsAdded {
                content,
                added: list,
            }
            | P::AnnotationsUpdated {
                content,
                updated: list,
            } => Ch::Shapes {
                id: content,
                shapes: list.iter().filter_map(ui_shape).collect(),
            },
            P::AnnotationsRemoved { content, ids, all } => Ch::ShapesRemoved {
                id: content,
                ids,
                all,
            },
            P::ContentCreated { .. } => return,
            P::CreationFailed { why, .. } => {
                out.notice(NoticeKind::Warning, format!("content not created: {why}"));
                return;
            }
            P::AnnotationRefused { what, .. } => {
                out.notice(
                    NoticeKind::Warning,
                    format!("the whiteboard did not take the drawing ({what})"),
                );
                return;
            }
            P::Slides { content, count } => Ch::Slides {
                id: content,
                count: usize::try_from(count).unwrap_or(0),
            },
            P::SlideLocation { content, location } => Ch::SlideAt {
                id: content,
                at: slide_of(&location),
            },
            // Ready: content waiting for the connection is created now.
            P::Ready => {
                self.content_ready.insert(session);
                if let (Some(list), Some((h, _))) = (
                    self.pending_content.remove(&session),
                    self.content.get(&session),
                ) {
                    for c in list {
                        let _ = h.tx.send(meeting_content::ToContent::Create(c));
                    }
                }
                return;
            }
            P::Owner { .. }
            | P::Presented { .. }
            | P::UrlBase(_)
            | P::PollResultsVisible { .. }
            | P::NotesTitles { .. }
            | P::Closed(_) => return,
        };
        out.event(AppEvent::Content { session, change });
    }
}

/// A whiteboard annotation as the interface draws it.
fn ui_shape(a: &commscraft_psom::client::Annotation) -> Option<commscraft_ui::content::Shape> {
    use commscraft_psom::annotation::{Shape, ShapeKind as K};
    use commscraft_ui::content::ShapeKind as U;
    let s = Shape::of(a)?;
    Some(commscraft_ui::content::Shape {
        id: s.id,
        z: s.z,
        kind: match s.kind {
            K::Pen => U::Pen,
            K::Highlighter => U::Highlighter,
            K::Line => U::Line,
            K::Text => U::Text,
            K::OtherDrawing(_) | K::Image => U::Other,
        },
        at: (s.x, s.y),
        points: s.points,
        color: s.color,
        width: s.thickness,
        text: s.text,
        size: s.font_size,
    })
}
