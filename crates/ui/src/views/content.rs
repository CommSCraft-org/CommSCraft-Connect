//! The content of a meeting in the details of its group conversation (function 44): what is
//! presented and by whom, whiteboards, slides, notes, files and polls with voting.

use crate::app::{CommsUi, UiIntent};
use crate::content::{ContentItem, ContentKind, ContentState, MeetingContent};
use crate::model::{ConvKey, Gate};
use crate::theme::{self, Palette};
use crate::widgets;
use egui::{Color32, RichText, Ui};

fn kind_word(app: &CommsUi, k: ContentKind) -> &'static str {
    let t = app.t;
    match k {
        ContentKind::Whiteboard => t.content_whiteboard,
        ContentKind::Slides => t.content_slides,
        ContentKind::Poll => t.content_poll,
        ContentKind::Notes => t.content_notes,
        ContentKind::File => t.content_file,
        ContentKind::Other => t.content_other,
    }
}

/// The block in the details panel.
pub fn block(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, key: ConvKey) {
    let t = app.t;
    widgets::rule(ui, pal);
    ui.add_space(10.0);
    ui.label(
        RichText::new(t.content_title)
            .family(crate::theme::bold())
            .color(pal.ink),
    );
    let content = app.state.conversation(key).and_then(|c| c.content.clone());
    let gate = app.state.capabilities.meeting_content.clone();
    match content {
        None => {
            if let Some(r) = widgets::gated(ui, t.content_show, &gate, t, pal, |ui, l, en| {
                ui.add_enabled(en, egui::Button::new(l))
            }) {
                if r.on_hover_text(t.content_show_tip).clicked() {
                    app.emit(UiIntent::JoinContent { key });
                }
            }
        }
        Some(m) => shown(app, ui, pal, key, &m, gate.usable()),
    }
    ui.add_space(14.0);
}

fn shown(
    app: &mut CommsUi,
    ui: &mut Ui,
    pal: &Palette,
    key: ConvKey,
    m: &MeetingContent,
    usable: bool,
) {
    let t = app.t;
    let small = |s: String| {
        RichText::new(s)
            .size(theme::text::SMALL + 0.5)
            .color(pal.muted)
    };
    match &m.state {
        ContentState::Connecting => {
            ui.label(small(t.content_connecting.to_string()));
            return;
        }
        ContentState::Ended(why) => {
            ui.label(small(format!("{}: {why}", t.content_ended)));
            if usable && ui.button(t.content_show).clicked() {
                app.emit(UiIntent::JoinContent { key });
            }
            return;
        }
        ContentState::Connected => {}
    }
    if !m.presenter.is_empty() {
        ui.label(small(format!("{}: {}", t.content_presenter, m.presenter)));
    }
    if m.items.is_empty() {
        ui.label(small(t.content_none.to_string()));
    }
    for item in m.items.iter().take(50) {
        ui.add_space(6.0);
        entry(app, ui, pal, key, item, m.presented == item.id, usable);
    }
    ui.add_space(6.0);
    // Slides of a Skype for Business meeting are not drawn (an end-to-end meeting's are).
    if m.items
        .iter()
        .any(|i| i.kind == ContentKind::Slides && i.deck.is_none())
    {
        ui.label(small(t.content_not_drawn.to_string()));
    }
    if ui.button(t.content_leave).clicked() {
        app.emit(UiIntent::LeaveContent { key });
    }
}

fn entry(
    app: &mut CommsUi,
    ui: &mut Ui,
    pal: &Palette,
    key: ConvKey,
    item: &ContentItem,
    presented: bool,
    usable: bool,
) {
    let t = app.t;
    let kind = kind_word(app, item.kind);
    let title = if item.title.is_empty() {
        kind.to_string()
    } else {
        format!("{kind}: {}", item.title)
    };
    ui.horizontal_wrapped(|ui| {
        widgets::ellipsis(ui, RichText::new(title).color(pal.ink));
        if presented {
            ui.label(
                RichText::new(t.content_presented)
                    .size(theme::text::SMALL)
                    .color(pal.success_text),
            );
        }
    });
    let mut facts = Vec::new();
    if let Some(n) = item.slides {
        facts.push(format!("{n} {}", t.content_slide_count));
    }
    if !item.slide_at.is_empty() {
        facts.push(item.slide_at.clone());
    }
    if item.annotations > 0 || item.kind == ContentKind::Whiteboard {
        facts.push(format!(
            "{} {}",
            item.annotations,
            if item.annotations == 1 {
                t.content_annotation
            } else {
                t.content_annotations
            }
        ));
    }
    let show = match item.kind {
        ContentKind::Whiteboard => Some(t.board_show),
        ContentKind::Notes if item.note.is_some() => Some(t.notes_show),
        ContentKind::Slides if item.deck.is_some() => Some(t.slides_show),
        _ => None,
    };
    if let Some(label) = show {
        let shown = on_stage(app, key).map(|s| s.0) == Some(item.id);
        if !shown && ui.button(label).clicked() {
            app.board_open.insert(key, item.id);
            app.board_closed.remove(&key);
        }
    }
    if let Some((name, size)) = &item.file {
        facts.push(format!("{name} ({})", crate::format::bytes(*size)));
    }
    if !facts.is_empty() {
        ui.label(
            RichText::new(facts.join(" · "))
                .size(theme::text::SMALL)
                .color(pal.muted),
        );
    }
    let Some(p) = &item.poll else {
        return;
    };
    if !p.question.is_empty() {
        ui.label(RichText::new(&p.question).color(pal.ink));
    }
    ui.label(
        RichText::new(if p.open {
            t.content_poll_open
        } else {
            t.content_poll_closed
        })
        .size(theme::text::SMALL)
        .color(pal.muted),
    );
    let gate = if usable {
        Gate::Available
    } else {
        app.state.capabilities.meeting_content.clone()
    };
    for (i, choice) in p.choices.iter().enumerate() {
        if choice.is_empty() {
            continue;
        }
        let index = i as i64;
        let count = p.results.get(i).copied().unwrap_or(0);
        let mine = p.my_vote == Some(index);
        let label = if mine {
            format!("{choice} · {count} · {}", t.content_your_vote)
        } else {
            format!("{choice} · {count}")
        };
        if let Some(r) = widgets::gated(ui, &label, &gate, t, pal, |ui, l, en| {
            ui.add_enabled(en && p.open, egui::Button::new(l).selected(mine))
        }) {
            if r.clicked() {
                app.emit(UiIntent::Vote {
                    key,
                    content: item.id,
                    choice: index,
                });
            }
        }
    }
}

/// What the conversation's stage shows of the meeting's content: a whiteboard (one the user
/// opened, else the presented one), else the presented poll, unless the user closed it.
pub fn on_stage(app: &CommsUi, key: ConvKey) -> Option<(i64, ContentKind)> {
    let staged = |i: &ContentItem| {
        i.kind == ContentKind::Whiteboard
            || (i.kind == ContentKind::Notes && i.note.is_some())
            || (i.kind == ContentKind::Slides && i.deck.is_some())
    };
    if let Some(i) = opened(app, key, staged) {
        return Some((i.id, i.kind));
    }
    let m = app.state.conversation(key)?.content.as_ref()?;
    let poll = m
        .items
        .iter()
        .any(|i| i.id == m.presented && i.kind == ContentKind::Poll && i.poll.is_some());
    (poll && !app.board_closed.contains(&key)).then_some((m.presented, ContentKind::Poll))
}

/// Content of kind `fits` on the stage: the one the user opened, else the presented one unless
/// the user closed it.
pub fn opened(
    app: &CommsUi,
    key: ConvKey,
    fits: impl Fn(&ContentItem) -> bool,
) -> Option<&ContentItem> {
    let m = app.state.conversation(key)?.content.as_ref()?;
    let find = |id: i64| m.items.iter().find(|i| i.id == id && fits(i));
    if let Some(i) = app.board_open.get(&key).and_then(|id| find(*id)) {
        return Some(i);
    }
    (!app.board_closed.contains(&key))
        .then(|| find(m.presented))
        .flatten()
}

/// The stage's content: the whiteboard with its tools or the poll.
pub fn stage(
    app: &mut CommsUi,
    ui: &mut Ui,
    pal: &Palette,
    key: ConvKey,
    shown: (i64, ContentKind),
) {
    match shown.1 {
        ContentKind::Whiteboard => crate::views::whiteboard::stage(app, ui, pal, key, shown.0),
        ContentKind::Notes => notes_stage(app, ui, pal, key, shown.0),
        ContentKind::Slides => crate::views::slides::stage(app, ui, pal, key, shown.0),
        _ => poll_stage(app, ui, key, shown.0),
    }
}

/// Shared notes on the stage: the text to edit, applied as a whole (each paragraph merged on
/// its own with what others changed meanwhile), or discarded.
fn notes_stage(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, key: ConvKey, content: i64) {
    let t = app.t;
    let Some(item) = app
        .state
        .conversation(key)
        .and_then(|c| c.content.as_ref())
        .and_then(|m| m.items.iter().find(|i| i.id == content))
    else {
        return;
    };
    let Some(note) = &item.note else {
        return;
    };
    // The draft is the note's text until the user types; untouched, it follows the note.
    let draft = app
        .note_drafts
        .entry((key, content))
        .or_insert_with(|| crate::app::NoteDraft {
            base: note.version,
            text: note.text.clone(),
            edited: false,
            sent: None,
            too_long: false,
        });
    // Applied: done once the note changed; refused: the user's text stays.
    match draft.sent {
        Some((_, refused)) if note.refused != refused => draft.sent = None,
        Some((version, _)) if note.version != version => {
            draft.edited = false;
            draft.sent = None;
        }
        _ => {}
    }
    if !draft.edited && draft.base != note.version {
        draft.base = note.version;
        draft.text.clone_from(&note.text);
    }
    let rect = egui::Rect::from_min_size(
        ui.max_rect().min,
        ui.max_rect().size().max(egui::vec2(420.0, 300.0)),
    );
    ui.painter().rect_filled(rect, 0.0, pal.surface);
    let mut area = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect.shrink2(egui::vec2(18.0, 14.0)))
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    let ui_n = &mut area;
    ui_n.label(
        RichText::new(if item.title.is_empty() {
            t.content_start_notes
        } else {
            item.title.as_str()
        })
        .size(theme::text::HEADING)
        .color(pal.ink),
    );
    ui_n.label(
        RichText::new(t.notes_hint)
            .size(theme::text::SMALL)
            .color(pal.muted),
    );
    ui_n.add_space(6.0);
    let edited = egui::ScrollArea::vertical()
        .max_height((rect.height() - 120.0).max(120.0))
        .show(ui_n, |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut draft.text)
                    .char_limit(crate::content::MAX_NOTE)
                    .desired_width(f32::INFINITY)
                    .desired_rows(12),
            )
            .changed()
        })
        .inner;
    if edited {
        draft.edited = true;
        draft.too_long = draft.text.split('\n').count() > crate::content::MAX_NOTE_LINES
            || draft
                .text
                .split('\n')
                .any(|l| l.len() > crate::content::MAX_NOTE_LINE);
    }
    let pending = draft.edited && draft.sent.is_none();
    let can_apply = pending && !draft.too_long;
    for (show, text) in [
        (pending && draft.base != note.version, t.notes_changed),
        (pending && draft.too_long, t.notes_too_long),
    ] {
        if show {
            ui_n.label(
                RichText::new(text)
                    .size(theme::text::SMALL)
                    .color(pal.warning),
            );
        }
    }
    let mut apply = false;
    let mut discard = false;
    let mut close = false;
    ui_n.horizontal(|ui| {
        apply = ui
            .add_enabled(can_apply, egui::Button::new(t.notes_apply))
            .clicked();
        discard = ui
            .add_enabled(pending, egui::Button::new(t.notes_discard))
            .clicked();
        close = ui.small_button(t.board_close).clicked();
    });
    ui.advance_cursor_after_rect(rect);
    let (version, refused) = (note.version, note.refused);
    if apply {
        if let Some(d) = app.note_drafts.get_mut(&(key, content)) {
            d.sent = Some((version, refused));
            let (base, text) = (d.base, d.text.clone());
            app.emit(UiIntent::EditNote {
                key,
                content,
                version: base,
                text,
            });
        }
    }
    if discard {
        app.note_drafts.remove(&(key, content));
    }
    if close {
        app.board_open.remove(&key);
        app.board_closed.insert(key);
    }
}

/// A presented poll on the stage, as the Windows client shows it: the question, each choice with
/// its share of the votes, "I don't want to vote" and whether voting is open.
fn poll_stage(app: &mut CommsUi, ui: &mut Ui, key: ConvKey, content: i64) {
    let t = app.t;
    let Some(p) = app
        .state
        .conversation(key)
        .and_then(|c| c.content.as_ref())
        .and_then(|m| m.items.iter().find(|i| i.id == content))
        .and_then(|i| i.poll.clone())
    else {
        return;
    };
    // At least room for the question and the bars (an embedded window grows to it).
    let rect = egui::Rect::from_min_size(
        ui.max_rect().min,
        ui.max_rect().size().max(egui::vec2(420.0, 300.0)),
    );
    ui.painter().rect_filled(rect, 0.0, Color32::WHITE);
    let ink = Color32::from_gray(40);
    let muted = Color32::from_gray(110);
    let accent = Color32::from_rgb(30, 110, 190);
    let mut area = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect.shrink2(egui::vec2(26.0, 22.0)))
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    let ui_p = &mut area;
    ui_p.label(
        RichText::new(&p.question)
            .size(theme::text::HEADING + 4.0)
            .color(accent),
    );
    ui_p.add_space(14.0);
    let total: i64 = p.results.iter().copied().filter(|n| *n > 0).sum();
    let width = ui_p.available_width();
    for (i, choice) in p.choices.iter().enumerate() {
        if choice.is_empty() {
            continue;
        }
        let index = i as i64;
        let count = p.results.get(i).copied().unwrap_or(0).max(0);
        let share = if total > 0 {
            count.saturating_mul(100) / total
        } else {
            0
        };
        let mine = p.my_vote == Some(index);
        ui_p.horizontal(|ui| {
            let r = ui.add_enabled(
                p.open,
                egui::RadioButton::new(mine, RichText::new(choice).color(ink)),
            );
            if r.clicked() && !mine {
                app.emit(UiIntent::Vote {
                    key,
                    content,
                    choice: index,
                });
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(RichText::new(format!("{share} %")).color(ink).strong());
            });
        });
        // The share as a bar, the votes below it at the right.
        let (bar, _) = ui_p.allocate_exact_size(egui::vec2(width, 4.0), egui::Sense::hover());
        let bar = bar.with_min_x(bar.left() + 16.0);
        ui_p.painter()
            .rect_filled(bar, 1.0, Color32::from_gray(200));
        let filled = bar.with_max_x(bar.left() + bar.width() * share as f32 / 100.0);
        ui_p.painter().rect_filled(filled, 1.0, accent);
        ui_p.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
            ui.label(
                RichText::new(count.to_string())
                    .size(theme::text::SMALL)
                    .color(muted),
            );
        });
        ui_p.add_space(8.0);
    }
    ui_p.separator();
    // Not voting is where everybody starts (the vote cannot be taken back here).
    ui_p.add_enabled(
        false,
        egui::RadioButton::new(
            p.my_vote.is_none(),
            RichText::new(t.poll_no_vote).color(ink),
        ),
    );
    // The poll's state at the bottom of the stage, as in the Windows client.
    ui_p.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(if p.open {
                    t.content_poll_open
                } else {
                    t.content_poll_closed
                })
                .size(theme::text::SMALL)
                .color(muted),
            );
            ui.label(
                RichText::new(format!("| {}: {total}", t.poll_responses))
                    .size(theme::text::SMALL)
                    .color(muted),
            );
            if ui.small_button(t.board_close).clicked() {
                app.board_closed.insert(key);
            }
        });
    });
    ui.advance_cursor_after_rect(rect);
}
