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
    ui.label(small(t.content_not_drawn.to_string()));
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
    if item.kind == ContentKind::Whiteboard
        && crate::views::whiteboard::board_of(app, key) != Some(item.id)
        && ui.button(t.board_show).clicked()
    {
        app.board_open.insert(key, item.id);
        app.board_closed.remove(&key);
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
    if let Some(id) = crate::views::whiteboard::board_of(app, key) {
        return Some((id, ContentKind::Whiteboard));
    }
    let m = app.state.conversation(key)?.content.as_ref()?;
    let poll = m
        .items
        .iter()
        .any(|i| i.id == m.presented && i.kind == ContentKind::Poll && i.poll.is_some());
    (poll && !app.board_closed.contains(&key)).then_some((m.presented, ContentKind::Poll))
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
        _ => poll_stage(app, ui, key, shown.0),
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
