//! Windows of their own: a conversation (chat, participants, meeting content, the bar at the
//! bottom), a call (state, video, controls), the notifications of incoming calls, invitations and
//! messages, the contact card and the about box.

use crate::app::{AddressFor, CommsUi, NewChat, ShareAsk, ShareKind, UiIntent, Win};
use crate::model::{
    Call, CallKind, CallState, ConfCommand, ConvKey, ConvState, Conversation, Gate, MeetingAccess,
    MeetingE2ee, Participant, Presenters, VideoState,
};
use crate::theme::{self, Palette};
use crate::views::icons::{self, Icon};
use crate::widgets;
use egui::{Align, Frame, Layout, Margin, RichText, Ui, ViewportBuilder, ViewportId};

/// The viewport of a window (for screenshots of a window of its own).
pub fn viewport_of(w: Win) -> ViewportId {
    match w {
        Win::Conv(k) => ViewportId::from_hash_of(("conv", k.0)),
        Win::Call(id) => ViewportId::from_hash_of(("call", id)),
        Win::Options => ViewportId::from_hash_of("options"),
        Win::About => ViewportId::from_hash_of("about"),
        Win::Card => ViewportId::from_hash_of("card"),
    }
}

/// A window of its own; embedded (tests, systems without separate windows) an egui window
/// beside the main window. Returns whether the user closed it.
pub(crate) fn window(
    ctx: &egui::Context,
    id: ViewportId,
    builder: ViewportBuilder,
    title: &str,
    size: [f32; 2],
    pos: [f32; 2],
    add: impl FnOnce(&mut Ui),
) -> bool {
    if ctx.embed_viewports() {
        let mut open = true;
        egui::Window::new(title)
            .id(egui::Id::unique(id))
            .default_pos(pos)
            .default_size(size)
            .collapsible(false)
            .open(&mut open)
            .show(ctx, add);
        return !open;
    }
    let mut add = Some(add);
    ctx.show_viewport_immediate(id, builder, |ui, _class| {
        if let Some(f) = add.take() {
            f(ui);
        }
        crate::widgets::focus_ring(ui);
        ui.ctx().input(|i| i.viewport().close_requested())
    })
}

/// Shows every open window; a window the user closed is dropped.
pub fn show_all(app: &mut CommsUi, ctx: &egui::Context, pal: &Palette) {
    let wins = app.windows.clone();
    // As in the Windows client: the open conversations as tabs of one window (an option).
    let convs: Vec<ConvKey> = wins
        .iter()
        .filter_map(|w| match w {
            Win::Conv(k) if app.state.conversation(*k).is_some() => Some(*k),
            _ => None,
        })
        .collect();
    app.windows
        .retain(|w| !matches!(w, Win::Conv(k) if app.state.conversation(*k).is_none()));
    // The modern layout shows conversations, calls, the card and the options in its panels.
    let modern = app.prefs.modern_layout;
    let tabbed = app.prefs.tabbed_conversations && !convs.is_empty() && !modern;
    // Conversation windows held back for a moment so that they open anew in front (Wayland).
    let now = ctx.input(|i| i.time);
    let hold = match app.raise_conversations_at {
        // The activation may come before the request to open the conversation: held for the
        // whole time either way.
        Some(t) if now < t => {
            ctx.request_repaint_after(std::time::Duration::from_millis(50));
            true
        }
        Some(_) => {
            app.raise_conversations_at = None;
            false
        }
        None => false,
    };
    // Where the main window is (known on desktops that tell; not under Wayland).
    let main_rect = ctx.input(|i| i.viewport().outer_rect);
    if !wins.contains(&Win::Card) {
        app.card_dock = None;
    }
    if tabbed && !hold {
        tabbed_window(app, ctx, pal, &convs);
    }
    for (i, w) in wins.into_iter().enumerate() {
        if (tabbed || hold) && matches!(w, Win::Conv(_)) {
            continue;
        }
        if modern && !matches!(w, Win::About) {
            continue;
        }
        let (id, title, size) = match w {
            Win::Conv(k) => {
                let Some(c) = app.state.conversation(k) else {
                    app.windows.retain(|x| *x != w);
                    continue;
                };
                let title = window_title(app, c);
                (
                    ViewportId::from_hash_of(("conv", k.0)),
                    title,
                    [620.0, 560.0],
                )
            }
            Win::Call(id) => {
                let Some(c) = app.state.calls.iter().find(|c| c.id == id) else {
                    app.windows.retain(|x| *x != w);
                    continue;
                };
                (
                    ViewportId::from_hash_of(("call", id)),
                    app.state.name_of(&c.peer),
                    [460.0, 420.0],
                )
            }
            Win::Options => (
                ViewportId::from_hash_of("options"),
                app.t.options_title.to_string(),
                [760.0, 560.0],
            ),
            Win::About => (
                ViewportId::from_hash_of("about"),
                app.t.about.to_string(),
                [360.0, 220.0],
            ),
            Win::Card => (
                ViewportId::from_hash_of("card"),
                app.t.contact_card.to_string(),
                [360.0, 300.0],
            ),
        };
        let builder = ViewportBuilder::default()
            .with_title(format!("{title} – CommSCraft"))
            .with_inner_size(size)
            .with_min_inner_size([320.0, 220.0])
            .with_app_id("commscraft-connect");
        let builder = if app.prefs.always_on_top {
            builder.with_window_level(egui::WindowLevel::AlwaysOnTop)
        } else {
            builder
        };
        // The contact card docks to the right of the main window, as in the Windows client.
        let builder = match (w, main_rect) {
            (Win::Card, Some(r)) => {
                let at = r.right_top() + egui::vec2(4.0, 0.0);
                if app.card_dock.is_some_and(|p| p.distance(at) > 1.0) {
                    ctx.send_viewport_cmd_to(id, egui::ViewportCommand::OuterPosition(at));
                }
                app.card_dock = Some(at);
                builder
                    .with_position(at)
                    .with_inner_size([360.0, r.height().clamp(300.0, 900.0)])
            }
            _ => builder,
        };
        let focus = app.focus_window == Some(w);
        let pos = [440.0 + 24.0 * i as f32, 10.0 + 24.0 * i as f32];
        let closed = window(ctx, id, builder, &title, size, pos, |ui| {
            theme::apply(ui.ctx(), pal);
            if focus {
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Focus);
            }
            if app.screenshot.as_ref().is_some_and(|(x, _)| *x == w) {
                if let Some((_, cb)) = app.screenshot.take() {
                    ui.ctx()
                        .send_viewport_cmd(egui::ViewportCommand::Screenshot(cb));
                }
            }
            match w {
                Win::Conv(k) => conversation(app, ui, pal, k),
                Win::Call(id) => call(app, ui, pal, id),
                Win::Options => crate::views::options::show(app, ui, pal),
                Win::About => about(app, ui, pal),
                Win::Card => card(app, ui, pal),
            }
        });
        if focus {
            app.focus_window = None;
        }
        if closed {
            app.close_window(w);
        }
    }
    notifications(app, ctx, pal);
    control_requests(app, ctx, pal);
    share_confirm(app, ctx, pal);
}

/// A conversation window's title: a group conversation by its size ("Unterhaltung (2
/// Teilnehmer)", as the Windows client), else the other person.
fn window_title(app: &CommsUi, c: &Conversation) -> String {
    if !c.is_group() {
        return c.title.clone();
    }
    let n = c.participants.iter().filter(|p| !p.waiting).count();
    // We count ourselves before the roster says so.
    let me = app.state.me.uri.as_str();
    let n = n + usize::from(!c.participants.iter().any(|p| p.uri == me));
    app.t.conversation_title(n.max(2))
}

/// The conversations as tabs of one window: the list on the left (from two on), the chosen one
/// on the right; closing the window with several tabs asks which to close.
fn tabbed_window(app: &mut CommsUi, ctx: &egui::Context, pal: &Palette, convs: &[ConvKey]) {
    let t = app.t;
    if let Some(Win::Conv(k)) = app.focus_window {
        if convs.contains(&k) {
            app.selected_conv = Some(k);
        }
    }
    let Some(&last) = convs.last() else {
        return;
    };
    let current = app
        .selected_conv
        .filter(|k| convs.contains(k))
        .unwrap_or(last);
    app.selected_conv = Some(current);
    let title = app
        .state
        .conversation(current)
        .map(|c| window_title(app, c))
        .unwrap_or_default();
    let focus = matches!(app.focus_window, Some(Win::Conv(_)));
    let size = [if convs.len() > 1 { 820.0 } else { 620.0 }, 560.0];
    let builder = ViewportBuilder::default()
        .with_title(format!("{title} – CommSCraft"))
        .with_inner_size(size)
        .with_min_inner_size([320.0, 220.0])
        .with_app_id("commscraft-connect");
    let builder = if app.prefs.always_on_top {
        builder.with_window_level(egui::WindowLevel::AlwaysOnTop)
    } else {
        builder
    };
    let several = convs.len() > 1;
    let ask = several && !app.prefs.always_close_all_tabs;
    let closed = window(
        ctx,
        ViewportId::from_hash_of("conversations"),
        builder,
        &title,
        size,
        [440.0, 10.0],
        |ui| {
            theme::apply(ui.ctx(), pal);
            if focus {
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Focus);
            }
            if app
                .screenshot
                .as_ref()
                .is_some_and(|(x, _)| matches!(x, Win::Conv(_)))
            {
                if let Some((_, cb)) = app.screenshot.take() {
                    ui.ctx()
                        .send_viewport_cmd(egui::ViewportCommand::Screenshot(cb));
                }
            }
            if ask && ui.ctx().input(|i| i.viewport().close_requested()) {
                ui.ctx()
                    .send_viewport_cmd(egui::ViewportCommand::CancelClose);
                app.close_tabs_question = true;
            }
            if several {
                egui::Panel::left("conv-tabs")
                    .exact_size(210.0)
                    .resizable(false)
                    .frame(Frame::new().fill(pal.surface).inner_margin(Margin::same(4)))
                    .show(ui, |ui| tab_list(app, ui, pal, convs, current));
            }
            conversation(app, ui, pal, current);
            if app.close_tabs_question {
                close_tabs_dialog(app, ui, current, convs);
            }
        },
    );
    if focus {
        app.focus_window = None;
    }
    if closed {
        if ask {
            app.close_tabs_question = true;
        } else {
            for k in convs {
                app.close_window(Win::Conv(*k));
            }
        }
    }
    let _ = t;
}

/// The tab list: picture, name, the last message, the unread count, a close button.
fn tab_list(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, convs: &[ConvKey], current: ConvKey) {
    let t = app.t;
    let unread_any = convs
        .iter()
        .any(|k| app.state.conversation(*k).is_some_and(|c| c.unread > 0));
    egui::Panel::bottom("conv-tabs-foot")
        .frame(Frame::new().fill(if unread_any {
            pal.warning.gamma_multiply(0.35)
        } else {
            pal.surface
        }))
        .show(ui, |ui| {
            if unread_any {
                ui.label(
                    RichText::new(t.unread_upper)
                        .size(theme::text::SMALL)
                        .color(pal.ink),
                );
            }
        });
    egui::ScrollArea::vertical().show(ui, |ui| {
        for &k in convs {
            let Some(c) = app.state.conversation(k).cloned() else {
                continue;
            };
            let selected = k == current;
            let (rect, resp) = ui
                .allocate_exact_size(egui::vec2(ui.available_width(), 48.0), egui::Sense::click());
            if selected {
                ui.painter().rect_filled(rect, 0.0, pal.primary_soft);
            } else if resp.hovered() {
                ui.painter().rect_filled(rect, 0.0, pal.surface_subtle);
            }
            let mut child = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(rect.shrink2(egui::vec2(6.0, 6.0)))
                    .layout(egui::Layout::left_to_right(egui::Align::Center)),
            );
            app.avatar(&mut child, c.peer.as_deref(), &c.title, 30.0, None, pal);
            let preview = c
                .last_text()
                .map(|m| m.text.lines().next().unwrap_or("").to_string())
                .unwrap_or_default();
            child.vertical(|ui| {
                ui.set_width((ui.available_width() - 30.0).max(40.0));
                let name = RichText::new(&c.title).color(pal.ink);
                widgets::ellipsis(
                    ui,
                    if c.unread > 0 {
                        name.family(theme::bold())
                    } else {
                        name
                    },
                );
                if !preview.is_empty() {
                    crate::views::chats::emoticon_line(
                        app,
                        ui,
                        &preview,
                        theme::text::SMALL,
                        pal.muted,
                    );
                }
            });
            child.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if (selected || resp.hovered())
                    && crate::views::icons::button(
                        ui,
                        Icon::Close,
                        t.close_tab,
                        18.0,
                        false,
                        true,
                        pal.muted,
                        pal.primary,
                    )
                    .on_hover_text(t.close_tab)
                    .clicked()
                {
                    app.close_window(Win::Conv(k));
                } else if c.unread > 0 {
                    let (r, _) =
                        ui.allocate_exact_size(egui::vec2(18.0, 18.0), egui::Sense::hover());
                    ui.painter().circle_filled(r.center(), 9.0, pal.error);
                    ui.painter().text(
                        r.center(),
                        egui::Align2::CENTER_CENTER,
                        c.unread.min(99).to_string(),
                        egui::FontId::proportional(11.0),
                        pal.on_primary,
                    );
                }
            });
            let title = c.title.clone();
            resp.widget_info(|| {
                egui::WidgetInfo::selected(egui::Role::Tab, true, selected, &title)
            });
            if resp.clicked() {
                app.selected_conv = Some(k);
            }
        }
    });
}

/// "Close all tabs or the current one?", with "always close all tabs".
fn close_tabs_dialog(app: &mut CommsUi, ui: &mut Ui, current: ConvKey, convs: &[ConvKey]) {
    let t = app.t;
    egui::Modal::new(egui::Id::unique("close-tabs")).show(ui.ctx(), |ui| {
        ui.set_width(380.0);
        ui.label(RichText::new(t.close_tabs_question).size(theme::text::HEADING));
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button(t.close_all_tabs).clicked() {
                for k in convs {
                    app.close_window(Win::Conv(*k));
                }
                app.close_tabs_question = false;
                app.emit(UiIntent::PrefsChanged);
            }
            if ui.button(t.close_current_tab).clicked() {
                app.close_window(Win::Conv(current));
                app.close_tabs_question = false;
                app.emit(UiIntent::PrefsChanged);
            }
        });
        ui.separator();
        ui.checkbox(
            &mut app.prefs.always_close_all_tabs,
            t.always_close_all_tabs,
        );
    });
}

fn bar_button(
    ui: &mut Ui,
    t: &crate::text::Texts,
    pal: &Palette,
    icon: Icon,
    label: &str,
    gate: &Gate,
    active: bool,
) -> egui::Response {
    let r = icons::button(
        ui,
        icon,
        label,
        44.0,
        active,
        gate.usable(),
        pal.muted,
        pal.primary,
    );
    match gate {
        Gate::Unavailable(why) => r.on_hover_text(format!("{label} – {}", t.reason(*why))),
        Gate::Preview => r.on_hover_text(format!("{label} – {}", t.preview_hint)),
        Gate::Available => r.on_hover_text(label),
    }
}

pub(crate) fn conversation(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, key: ConvKey) {
    let Some(c) = app.state.conversation(key).cloned() else {
        return;
    };
    if let Some(m) = app.state.conversation_mut(key) {
        m.unread = 0;
    }
    start_picker(app, ui, pal, key);
    // The poll dialog over its conversation window, not over the main window.
    if app.poll_dialog.as_ref().is_some_and(|p| p.0 == key) {
        poll_dialog(app, &ui.ctx().clone());
    }
    // A call: as in the Windows client the IM is a pane left of the stage, hidden at first
    // unless the conversation already has messages; hidden, the stage fills the window.
    let active = app
        .state
        .calls
        .iter()
        .find(|cl| {
            cl.state != CallState::Incoming && app.state.conversation_of_call(cl) == Some(key)
        })
        .cloned();
    if let Some(call) = &active {
        if app.im_call_seen.insert(call.id) && c.messages.is_empty() {
            app.im_hidden.insert(key);
        }
        // As the Windows client: the window grows by the pane (the IM or the participants) when
        // it opens and shrinks again when it closes (embedded windows keep their size).
        let shown = !app.im_hidden.contains(&key) || app.participants_open.contains(&key);
        if shown != app.im_widened.contains(&key) && !ui.ctx().embed_viewports() {
            // The window's own size (egui reports no inner rectangle for these viewports).
            let r = ui.ctx().content_rect();
            let w = if shown {
                r.width() + IM_PANE_WIDTH
            } else {
                (r.width() - IM_PANE_WIDTH).max(340.0)
            };
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(w, r.height())));
            if shown {
                app.im_widened.insert(key);
            } else {
                app.im_widened.remove(&key);
            }
        }
    }
    // The call ended: the window goes back to its chat size.
    if active.is_none() && app.im_widened.remove(&key) && !ui.ctx().embed_viewports() {
        let r = ui.ctx().content_rect();
        let w = (r.width() - IM_PANE_WIDTH).max(340.0);
        ui.ctx()
            .send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(w, r.height())));
    }
    // The stage hidden (Present → Hide stage): the IM with a strip to show the stage again.
    if active.is_some() && app.stage_hidden.contains(&key) {
        Frame::new()
            .fill(STAGE)
            .inner_margin(Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if ui.button(app.t.show_stage).clicked() {
                        app.stage_hidden.remove(&key);
                    }
                });
            });
        conv_bar(app, ui, pal, key, &c);
        sharing_banner(app, ui, pal, key, &c);
        e2ee_banner(app, ui, pal, key, &c);
        file_cards(app, ui, pal, key, &c);
        side_panel(app, ui, pal, key, &c);
        crate::views::chats::conversation_body(app, ui, pal, key);
        return;
    }
    if active.is_none() {
        // A new call starts with its stage and without a pinned tile.
        app.stage_hidden.remove(&key);
        app.gallery_pin.remove(&key);
    }
    if app.im_hidden.contains(&key) {
        if let Some(call) = app
            .state
            .calls
            .iter()
            .find(|cl| {
                cl.state != CallState::Incoming && app.state.conversation_of_call(cl) == Some(key)
            })
            .cloned()
        {
            // The participants take the pane at the left, as in the Windows client.
            side_panel(app, ui, pal, key, &c);
            egui::CentralPanel::default()
                .frame(Frame::new().fill(STAGE).inner_margin(Margin::same(10)))
                .show(ui, |ui| stage_or_board(app, ui, pal, key, &call, &c.title));
            return;
        }
    }
    if let Some(call) = active {
        // The left pane shows the participants or the IM (one at a time, as in the Windows
        // client).
        if app.participants_open.contains(&key) {
            side_panel(app, ui, pal, key, &c);
            egui::CentralPanel::default()
                .frame(Frame::new().fill(STAGE).inner_margin(Margin::same(10)))
                .show(ui, |ui| stage_or_board(app, ui, pal, key, &call, &c.title));
            return;
        }
        side_panel(app, ui, pal, key, &c);
        let width = IM_PANE_WIDTH.min(ui.available_width() * 0.5);
        egui::Panel::left(("conv-im", key.0))
            .resizable(true)
            .default_size(width)
            .frame(Frame::new().fill(pal.surface))
            .show(ui, |ui| {
                im_pane_head(app, ui, pal, key);
                conv_bar(app, ui, pal, key, &c);
                sharing_banner(app, ui, pal, key, &c);
                e2ee_banner(app, ui, pal, key, &c);
                file_cards(app, ui, pal, key, &c);
                crate::views::chats::conversation_im(app, ui, pal, key);
            });
        egui::CentralPanel::default()
            .frame(Frame::new().fill(STAGE).inner_margin(Margin::same(10)))
            .show(ui, |ui| stage_or_board(app, ui, pal, key, &call, &c.title));
        return;
    }
    // A whiteboard or poll is shown: the IM becomes a pane left of it, as in the Windows client.
    if let Some(shown) = crate::views::content::on_stage(app, key) {
        side_panel(app, ui, pal, key, &c);
        let width = IM_PANE_WIDTH.min(ui.available_width() * 0.4);
        egui::Panel::left(("conv-im", key.0))
            .resizable(true)
            .default_size(width)
            .frame(Frame::new().fill(pal.surface))
            .show(ui, |ui| {
                conv_bar(app, ui, pal, key, &c);
                sharing_banner(app, ui, pal, key, &c);
                e2ee_banner(app, ui, pal, key, &c);
                file_cards(app, ui, pal, key, &c);
                crate::views::chats::conversation_im(app, ui, pal, key);
            });
        egui::CentralPanel::default()
            .frame(Frame::new().fill(STAGE).inner_margin(Margin::same(10)))
            .show(ui, |ui| {
                crate::views::content::stage(app, ui, pal, key, shown)
            });
        return;
    }
    // We wait in the meeting's lobby: the stage says so, as in the Windows client.
    let me = app.state.me.uri.clone();
    if c.is_group() && c.participants.iter().any(|p| p.uri == me && p.waiting) {
        egui::CentralPanel::default()
            .frame(Frame::new().fill(STAGE).inner_margin(Margin::same(10)))
            .show(ui, |ui| lobby_stage(app, ui, key));
        return;
    }
    conv_bar(app, ui, pal, key, &c);
    sharing_banner(app, ui, pal, key, &c);
    e2ee_banner(app, ui, pal, key, &c);
    file_cards(app, ui, pal, key, &c);
    side_panel(app, ui, pal, key, &c);
    crate::views::chats::conversation_body(app, ui, pal, key);
}

/// The stage while we wait in a meeting's lobby (CB-23): what happens, and leaving.
fn lobby_stage(app: &mut CommsUi, ui: &mut Ui, key: ConvKey) {
    let t = app.t;
    let light = egui::Color32::from_gray(235);
    ui.vertical_centered(|ui| {
        ui.add_space((ui.available_height() / 2.0 - 60.0).max(0.0));
        ui.label(
            RichText::new(t.lobby_wait_title)
                .size(theme::text::HEADING)
                .color(light),
        );
        ui.add_space(6.0);
        ui.label(RichText::new(t.lobby_wait_text).color(light));
        ui.add_space(16.0);
        if ui.button(t.lobby_leave).clicked() {
            app.emit(UiIntent::EndConversation { key });
        }
    });
}

/// The call's stage, or with a whiteboard shown the whiteboard above a smaller stage.
fn stage_or_board(
    app: &mut CommsUi,
    ui: &mut Ui,
    pal: &Palette,
    key: ConvKey,
    call: &Call,
    title: &str,
) {
    let board = crate::views::content::on_stage(app, key);
    // As the Windows client: the window grows to the content's size once it is shown
    // (embedded windows keep their size).
    match board {
        Some(_) if !ui.ctx().embed_viewports() && app.board_grown.insert(key) => {
            let r = ui.ctx().content_rect();
            let size = egui::vec2(
                r.width().max(BOARD_WINDOW.x),
                r.height().max(BOARD_WINDOW.y),
            );
            if size != r.size() {
                ui.ctx()
                    .send_viewport_cmd(egui::ViewportCommand::InnerSize(size));
            }
        }
        None => {
            app.board_grown.remove(&key);
        }
        _ => {}
    }
    stage(app, ui, pal, call, title, board.map(|b| (key, b)));
}

/// The conversation window's size with a whiteboard (about the Windows client's).
const BOARD_WINDOW: egui::Vec2 = egui::vec2(980.0, 660.0);

/// The IM pane's width beside a call's stage (design: as wide as the Windows client's).
const IM_PANE_WIDTH: f32 = 320.0;

/// The head of the IM pane in a call: its title and a button that hides it.
fn im_pane_head(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, key: ConvKey) {
    let t = app.t;
    egui::Panel::top(("conv-im-head", key.0))
        .frame(Frame::new().inner_margin(Margin::symmetric(12, 8)))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(t.conversation_heading)
                        .family(theme::bold())
                        .size(theme::text::SMALL)
                        .color(pal.muted),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let resp = crate::views::icons::button(
                        ui,
                        Icon::Close,
                        t.im_pane,
                        22.0,
                        false,
                        true,
                        pal.muted,
                        pal.primary,
                    );
                    if resp.on_hover_text(t.im_pane).clicked() {
                        app.im_hidden.insert(key);
                    }
                });
            });
        });
}

/// The bar of a conversation: participants, recording, video, call, present, more.
fn conv_bar(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, key: ConvKey, c: &Conversation) {
    let t = app.t;
    let caps = app.state.capabilities.clone();
    let idle = app.state.active_call().is_none();
    // The bar at the bottom, below the composer.
    egui::Panel::bottom(("conv-bar", key.0))
        .frame(
            Frame::new()
                .fill(pal.surface_subtle)
                .inner_margin(Margin::symmetric(10, 6)),
        )
        .show(ui, |ui| {
            // As in the Windows client: outlined round buttons at the sides (participants,
            // more), the filled blue ones for video, call and present in the middle.
            ui.horizontal(|ui| {
                let x0 = ui.cursor().min.x;
                let full = ui.available_width();
                let open = app.participants_open.contains(&key);
                if icons::round(
                    ui,
                    Icon::People,
                    t.participants,
                    40.0,
                    pal.primary,
                    open,
                    true,
                )
                .clicked()
                {
                    if open {
                        app.participants_open.remove(&key);
                    } else {
                        app.participants_open.insert(key);
                    }
                }
                // Someone records the meeting ([MS-CONFBAS] client-recording in the roster).
                let recorders: Vec<String> = c
                    .participants
                    .iter()
                    .filter(|p| p.recording)
                    .map(|p| p.name.clone())
                    .collect();
                if !recorders.is_empty() {
                    ui.add_space(8.0);
                    ui.label(RichText::new(format!("● {}", t.being_recorded)).color(pal.error))
                        .on_hover_text(recorders.join(", "));
                }
                let peer = c.peer.clone();
                // A person: a call; a meeting (group conversation): join its audio or video.
                let meeting = peer.is_none() && c.is_group() && c.state == ConvState::Open;
                let video_gate = if (peer.is_some() || meeting) && idle {
                    caps.video_call.clone()
                } else {
                    Gate::Unavailable(crate::model::Reason::NotImplemented)
                };
                let vlabel = if meeting {
                    t.join_meeting_video
                } else {
                    t.video_call
                };
                let call_gate = if (peer.is_some() || meeting) && idle {
                    caps.audio_call.clone()
                } else {
                    Gate::Unavailable(crate::model::Reason::NotImplemented)
                };
                let label = if meeting {
                    t.join_meeting_audio
                } else {
                    t.call
                };
                // The three in the middle of the bar.
                let used = ui.cursor().min.x - x0;
                let middle = 3.0 * 40.0 + 2.0 * ui.spacing().item_spacing.x;
                ui.add_space(((full - middle) / 2.0 - used).max(8.0));
                let reason = |g: &Gate| match g {
                    Gate::Unavailable(r) => Some(t.reason(*r).to_string()),
                    _ => None,
                };
                let v = icons::round(
                    ui,
                    Icon::Camera,
                    vlabel,
                    40.0,
                    pal.primary,
                    true,
                    video_gate.usable(),
                );
                let v = match reason(&video_gate) {
                    Some(why) => v.on_disabled_hover_text(why),
                    None => v,
                };
                if v.clicked() {
                    match &peer {
                        Some(p) => app.call(p, true),
                        None => app.emit(UiIntent::JoinMeetingVideo { key }),
                    }
                }
                let a = icons::round(
                    ui,
                    Icon::Phone,
                    label,
                    40.0,
                    pal.primary,
                    true,
                    call_gate.usable(),
                );
                let a = match reason(&call_gate) {
                    Some(why) => a.on_disabled_hover_text(why),
                    None => a,
                };
                if a.clicked() {
                    match &peer {
                        Some(p) => app.call(p, false),
                        None if app.prefs.meeting_audio_ask => app.meeting_audio = Some(key),
                        None => app.emit(UiIntent::JoinMeetingAudio { key }),
                    }
                }
                let present =
                    icons::round(ui, Icon::Screen, t.present, 40.0, pal.primary, true, true);
                egui::Popup::menu(&present).show(|ui| present_menu(app, ui, key));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let more = icons::round(
                        ui,
                        Icon::More,
                        t.more_options,
                        40.0,
                        pal.primary,
                        false,
                        true,
                    );
                    egui::Popup::menu(&more).show(|ui| more_menu(app, ui, key));
                });
            });
        });
}

/// Someone shares in the meeting: say so and offer to view it.
fn sharing_banner(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, key: ConvKey, c: &Conversation) {
    let t = app.t;
    if let (Some(sharer), true) = (c.sharer.clone(), c.is_group() && c.state == ConvState::Open) {
        egui::Panel::top(("conv-sharing", key.0))
            .frame(
                Frame::new()
                    .fill(pal.primary_soft)
                    .inner_margin(Margin::symmetric(10, 6)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    widgets::ellipsis(
                        ui,
                        RichText::new(format!("{sharer} {}", t.shares_screen)).color(pal.ink),
                    );
                    if ui.button(t.view_shared).clicked() {
                        app.emit(UiIntent::ViewMeetingScreen { key });
                    }
                });
            });
    }
}

/// A meeting at a CommSCraft Core with end-to-end encryption (SR-103): its state, the safety
/// numbers to compare, and a changed key as a warning the user accepts after comparing.
fn e2ee_banner(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, key: ConvKey, c: &Conversation) {
    let t = app.t;
    let Some(state) = c
        .e2ee
        .clone()
        .filter(|_| c.is_group() && c.state == ConvState::Open)
    else {
        return;
    };
    let (text, color, fill) = match &state {
        MeetingE2ee::Encrypted { .. } => (t.e2ee_on, pal.success_text, pal.surface_subtle),
        MeetingE2ee::Joining => (t.e2ee_joining, pal.muted, pal.surface_subtle),
        MeetingE2ee::Full => (t.e2ee_full, pal.warning, pal.surface_subtle),
        MeetingE2ee::Failed => (t.e2ee_failed, pal.error, pal.surface_subtle),
    };
    egui::Panel::top(("conv-e2ee", key.0))
        .frame(
            Frame::new()
                .fill(fill)
                .inner_margin(Margin::symmetric(10, 6)),
        )
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                widgets::ellipsis(ui, RichText::new(text).color(color));
            });
            let MeetingE2ee::Encrypted { members } = &state else {
                return;
            };
            let changed = members.iter().any(|m| m.key_changed);
            egui::CollapsingHeader::new(t.e2ee_numbers)
                .id_salt(("conv-e2ee-numbers", key.0))
                .default_open(changed)
                .show(ui, |ui| {
                    ui.label(RichText::new(t.e2ee_numbers_tip).color(pal.muted));
                    for m in members.iter().filter(|m| !m.safety_number.is_empty()) {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(&m.uri).color(pal.ink));
                            ui.label(RichText::new(&m.safety_number).monospace().color(pal.ink));
                        });
                        if m.key_changed {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(t.e2ee_changed).color(pal.warning));
                                if ui.button(t.e2ee_accept).clicked() {
                                    app.emit(UiIntent::AcceptE2eeKey {
                                        key,
                                        uri: m.uri.clone(),
                                    });
                                }
                            });
                        }
                    }
                });
        });
}

/// A size for people (the file sizes are far below `i64::MAX`).
fn size_text(n: u64) -> String {
    crate::format::bytes(i64::try_from(n).unwrap_or(i64::MAX))
}

/// The files of a 1:1 conversation: an offer with Accept/Decline, a running transfer with its
/// progress and Cancel, the result (the newest few).
fn file_cards(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, key: ConvKey, c: &Conversation) {
    let Some(peer) = c.peer.clone() else {
        return;
    };
    let t = app.t;
    let files: Vec<crate::model::FileTransfer> = app
        .state
        .files
        .iter()
        .filter(|f| f.peer == peer)
        .rev()
        .take(3)
        .cloned()
        .collect();
    if files.is_empty() {
        return;
    }
    egui::Panel::top(("conv-files", key.0))
        .frame(
            Frame::new()
                .fill(pal.primary_soft)
                .inner_margin(Margin::symmetric(10, 6)),
        )
        .show(ui, |ui| {
            for f in files.iter().rev() {
                use crate::model::FileState as S;
                ui.horizontal(|ui| {
                    let who = if f.incoming {
                        format!("{} {}: ", app.state.name_of(&f.peer), t.file_offered)
                    } else {
                        String::new()
                    };
                    widgets::ellipsis(
                        ui,
                        RichText::new(format!("{who}{} ({})", f.name, size_text(f.size)))
                            .color(pal.ink),
                    );
                });
                ui.horizontal(|ui| match &f.state {
                    S::Offered => {
                        if ui.button(t.file_accept).clicked() {
                            app.emit(UiIntent::FileDecision {
                                id: f.id,
                                accept: true,
                            });
                        }
                        if ui.button(t.file_decline).clicked() {
                            app.emit(UiIntent::FileDecision {
                                id: f.id,
                                accept: false,
                            });
                        }
                    }
                    S::Waiting | S::Running => {
                        if f.state == S::Waiting {
                            ui.label(RichText::new(t.file_waiting).color(pal.muted));
                        } else {
                            let part = if f.size == 0 {
                                1.0
                            } else {
                                (f.done as f64 / f.size as f64) as f32
                            };
                            ui.add(
                                egui::ProgressBar::new(part)
                                    .desired_width(180.0)
                                    .text(format!("{} / {}", size_text(f.done), size_text(f.size))),
                            );
                        }
                        if ui.button(t.file_cancel).clicked() {
                            app.emit(UiIntent::FileDecision {
                                id: f.id,
                                accept: false,
                            });
                        }
                    }
                    S::Saved(_) => {
                        ui.label(RichText::new(t.file_saved).color(pal.muted));
                        if ui.button(t.file_open_folder).clicked() {
                            app.emit(UiIntent::OpenDownloads);
                        }
                    }
                    S::Sent => {
                        ui.label(RichText::new(t.file_sent).color(pal.muted));
                    }
                    S::Cancelled => {
                        ui.label(RichText::new(t.file_cancelled).color(pal.muted));
                    }
                    S::Failed(why) => {
                        ui.label(RichText::new(t.file_failed).color(pal.muted))
                            .on_hover_text(why);
                    }
                });
            }
        });
}

/// Participants and meeting content at the right.
fn side_panel(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, key: ConvKey, c: &Conversation) {
    let t = app.t;
    if app.participants_open.contains(&key) || app.content_pane.contains(&key) {
        egui::Panel::left(("conv-side", key.0))
            .resizable(true)
            .default_size(IM_PANE_WIDTH)
            .frame(
                Frame::new()
                    .fill(pal.surface)
                    .inner_margin(Margin::same(10)),
            )
            .show(ui, |ui| {
                // As at the bottom of the Windows client's list: "Invite more people" and
                // "Participant actions".
                if app.participants_open.contains(&key) {
                    egui::Panel::bottom(("conv-side-actions", key.0))
                        .frame(Frame::new().inner_margin(Margin::symmetric(0, 8)))
                        .show_separator_line(false)
                        .show(ui, |ui| participant_actions(app, ui, key, c));
                }
                egui::ScrollArea::vertical().show(ui, |ui| {
                    if app.participants_open.contains(&key) {
                        // As in the Windows client: "PARTICIPANTS" with a close button.
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(t.participants.to_uppercase())
                                    .family(theme::bold())
                                    .size(theme::text::SMALL)
                                    .color(pal.muted),
                            );
                            ui.add_space((ui.available_width() - 22.0).max(0.0));
                            if icons::button(
                                ui,
                                Icon::Close,
                                t.close,
                                20.0,
                                false,
                                true,
                                pal.muted,
                                pal.primary,
                            )
                            .on_hover_text(t.close)
                            .clicked()
                            {
                                app.participants_open.remove(&key);
                            }
                        });
                        if c.participants.is_empty() {
                            let who = c
                                .peer
                                .clone()
                                .map(|p| app.state.name_of(&p))
                                .unwrap_or_default();
                            ui.label(
                                RichText::new(format!("{who}\n{}", app.state.me.name))
                                    .color(pal.ink),
                            );
                        }
                        let me = app.state.me.uri.clone();
                        // Presenters manage the meeting (the focus checks it again).
                        let presenter = c.participants.iter().any(|p| p.uri == me && p.presenter);
                        let waiting: Vec<_> = c
                            .participants
                            .iter()
                            .filter(|p| p.waiting)
                            .cloned()
                            .collect();
                        if presenter && !waiting.is_empty() {
                            ui.label(
                                RichText::new(format!("{} ({})", t.lobby, waiting.len()))
                                    .size(theme::text::SMALL)
                                    .color(pal.muted),
                            );
                            for p in waiting.iter().take(100) {
                                let name = if p.name.is_empty() {
                                    app.state.name_of(&p.uri)
                                } else {
                                    p.name.clone()
                                };
                                ui.horizontal(|ui| {
                                    widgets::ellipsis(ui, RichText::new(&name).color(pal.ink));
                                    if ui.small_button(t.admit).clicked() {
                                        app.emit(UiIntent::ConferenceCommand {
                                            key,
                                            command: ConfCommand::Admit(vec![p.uri.clone()]),
                                        });
                                    }
                                    if ui.small_button(t.deny).clicked() {
                                        app.emit(UiIntent::ConferenceCommand {
                                            key,
                                            command: ConfCommand::Deny(p.uri.clone()),
                                        });
                                    }
                                });
                            }
                            if waiting.len() > 1 && ui.small_button(t.admit_all).clicked() {
                                app.emit(UiIntent::ConferenceCommand {
                                    key,
                                    command: ConfCommand::Admit(Vec::new()),
                                });
                            }
                            ui.separator();
                        }
                        // As in the Windows client: presenters and attendees, each with
                        // what they take part in (IM, audio, video, sharing).
                        let shown: Vec<Participant> = c
                            .participants
                            .iter()
                            .filter(|p| !p.waiting)
                            .take(100)
                            .cloned()
                            .collect();
                        let groups = [(t.presenters, true), (t.attendees, false)];
                        for (heading, role) in groups {
                            // Sorted by name, as in the Windows client.
                            let mut members: Vec<&Participant> = shown
                                .iter()
                                .filter(|p| p.presenter == role || !c.is_group() && role)
                                .collect();
                            members.sort_by_cached_key(|p| {
                                if p.name.is_empty() {
                                    app.state.name_of(&p.uri)
                                } else {
                                    p.name.clone()
                                }
                                .to_lowercase()
                            });
                            if members.is_empty() {
                                continue;
                            }
                            if c.is_group() {
                                ui.label(
                                    RichText::new(format!("{heading} ({})", members.len()))
                                        .size(theme::text::SMALL)
                                        .color(pal.muted),
                                );
                            }
                            for p in members {
                                participant_row(app, ui, pal, key, p, presenter && p.uri != me);
                            }
                        }
                        ui.add_space(10.0);
                    }
                    // The meeting's content when shown without the participants (the Windows
                    // client keeps it out of the participants pane; "Present" opens it).
                    let roster = app.participants_open.contains(&key);
                    if !roster && app.content_pane.contains(&key) {
                        // "Manage content", with a close button as the participants have.
                        ui.horizontal(|ui| {
                            ui.add_space((ui.available_width() - 22.0).max(0.0));
                            if icons::button(
                                ui,
                                Icon::Close,
                                t.close,
                                20.0,
                                false,
                                true,
                                pal.muted,
                                pal.primary,
                            )
                            .on_hover_text(t.close)
                            .clicked()
                            {
                                app.content_pane.remove(&key);
                            }
                        });
                        if c.is_group() && c.state == ConvState::Open {
                            crate::views::content::block(app, ui, pal, key);
                        }
                    }
                });
            });
    }
}

/// The foot of the participants pane: "Invite more people" and, in a meeting, "Participant
/// actions" (the audience muted or not, the meeting locked or not – for presenters), as the
/// Windows client's buttons below its list.
fn participant_actions(app: &mut CommsUi, ui: &mut Ui, key: ConvKey, c: &Conversation) {
    let t = app.t;
    let me = app.state.me.uri.clone();
    let presenter = c.participants.iter().any(|p| p.uri == me && p.presenter);
    ui.horizontal_wrapped(|ui| {
        // Whole words on the buttons: the second goes below when the pane is narrow.
        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
        let gate = app.state.capabilities.group_chat.clone();
        if ui
            .add_enabled(gate.usable(), egui::Button::new(t.invite_more))
            .clicked()
        {
            app.new_chat = Some(crate::app::NewChat {
                text: String::new(),
                purpose: crate::app::AddressFor::Invite(key),
            });
        }
        if c.is_group() && c.state == ConvState::Open {
            ui.add_enabled_ui(presenter, |ui| {
                ui.menu_button(t.participant_actions, |ui| {
                    for (label, command) in [
                        (t.mute_audience, ConfCommand::MuteAudience(true)),
                        (t.unmute_audience, ConfCommand::MuteAudience(false)),
                        (t.lock_meeting, ConfCommand::Lock(true)),
                        (t.unlock_meeting, ConfCommand::Lock(false)),
                    ] {
                        if ui.button(label).clicked() {
                            app.emit(UiIntent::ConferenceCommand { key, command });
                            ui.close();
                        }
                    }
                });
            });
        }
    });
}

/// One participant: a dot in the presence colour, the name (with its menu on a right click;
/// the presenter's commands in it when we present) and the symbols of what they take part in.
fn participant_row(
    app: &mut CommsUi,
    ui: &mut Ui,
    pal: &Palette,
    key: ConvKey,
    p: &Participant,
    manage: bool,
) {
    let t = app.t;
    let name = if p.name.is_empty() {
        app.state.name_of(&p.uri)
    } else {
        p.name.clone()
    };
    ui.horizontal(|ui| {
        // As in the Windows client: a dot in the presence colour before the name (the word on
        // hovering it, never the colour alone).
        let presence = if p.uri == app.state.me.uri {
            Some(app.state.me.presence)
        } else {
            app.state.contacts.get(&p.uri).map(|k| k.presence)
        };
        let (dot, resp) = ui.allocate_exact_size(egui::vec2(12.0, 16.0), egui::Sense::hover());
        let colour = presence.map_or(pal.quiet, |pr| widgets::presence_colour(pr, pal));
        ui.painter().circle_filled(dot.center(), 4.5, colour);
        if let Some(pr) = presence {
            resp.on_hover_text(t.presence(pr));
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            for (icon, on, label, struck) in [
                (Icon::Screen, p.sharing, t.sharing_mark, false),
                (Icon::Camera, p.video, t.video_mark, false),
                (
                    Icon::Mic,
                    p.muted.is_some(),
                    t.audio_mark,
                    p.muted == Some(true),
                ),
                (Icon::Chat, p.in_chat, t.im_mark, false),
            ] {
                let (rect, resp) =
                    ui.allocate_exact_size(egui::vec2(16.0, 16.0), egui::Sense::hover());
                let colour = if on { pal.primary } else { pal.border };
                icons::draw(ui.painter(), rect, icon, colour);
                if struck {
                    ui.painter().line_segment(
                        [rect.left_top(), rect.right_bottom()],
                        egui::Stroke::new(1.5, colour),
                    );
                }
                resp.on_hover_text(label);
            }
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                let r = ui.add(
                    egui::Label::new(RichText::new(&name).color(pal.ink))
                        .truncate()
                        .sense(egui::Sense::click()),
                );
                r.context_menu(|ui| participant_menu(app, ui, key, p, manage));
            });
        });
    });
}

/// Who skips the lobby, who becomes a presenter, phone callers, announcements – as the Windows
/// client's meeting options.
pub fn meeting_options_dialog(app: &mut CommsUi, ctx: &egui::Context) {
    let t = app.t;
    let Some((key, mut v)) = app.meeting_options.take() else {
        return;
    };
    let mut keep = true;
    egui::Modal::new(egui::Id::unique("meeting-options")).show(ctx, |ui| {
        ui.set_width(380.0);
        ui.label(RichText::new(t.meeting_options).size(theme::text::HEADING));
        ui.add_space(6.0);
        ui.label(t.meeting_access);
        for (a, label) in [
            (MeetingAccess::Invited, t.access_invited),
            (MeetingAccess::Organisation, t.access_organisation),
            (MeetingAccess::Anyone, t.access_anyone),
        ] {
            ui.radio_value(&mut v.access, a, label);
        }
        ui.checkbox(&mut v.announcements, t.announce_entries);
        ui.add_space(6.0);
        ui.label(t.who_presents);
        for (pr, label) in [
            (Presenters::Nobody, t.presenters_organizer),
            (Presenters::Organisation, t.access_organisation),
            (Presenters::Everyone, t.presenters_everyone),
        ] {
            ui.radio_value(&mut v.presenters, pr, label);
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button(t.ok).clicked() {
                let old = app.state.conversation(key).and_then(|c| c.meeting);
                app.emit(UiIntent::ConferenceCommand {
                    key,
                    command: ConfCommand::Options {
                        access: v.access,
                        presenters: v.presenters,
                        phone_bypass: v.phone_bypass,
                    },
                });
                if old.map(|o| o.announcements) != Some(v.announcements) {
                    app.emit(UiIntent::ConferenceCommand {
                        key,
                        command: ConfCommand::Announcements(v.announcements),
                    });
                }
                keep = false;
            }
            if ui.button(t.cancel).clicked() {
                keep = false;
            }
        });
    });
    if keep {
        app.meeting_options = Some((key, v));
    }
}

/// The meeting's link and organizer, as the Windows client's *Meeting Entry Info*. The organizer
/// is the address part of the focus URI (inference: the form of all [MS-CONFBAS] examples,
/// `sip:organizer;gruu;opaque=app:conf:focus:id:…`).
pub fn entry_info_dialog(app: &mut CommsUi, ctx: &egui::Context) {
    let t = app.t;
    let Some(key) = app.entry_info else {
        return;
    };
    let Some(focus) = app.state.conversation(key).and_then(|c| c.focus.clone()) else {
        app.entry_info = None;
        return;
    };
    let organizer_uri = focus.split(';').next().unwrap_or("").to_string();
    let organizer = app.state.name_of(&organizer_uri);
    let meeting = app
        .state
        .meetings
        .iter()
        .find(|m| m.focus.eq_ignore_ascii_case(&focus))
        .cloned();
    let link = meeting.as_ref().and_then(|m| m.join_url.clone());
    let mut open = true;
    egui::Modal::new(egui::Id::unique("entry-info")).show(ctx, |ui| {
        ui.set_width(420.0);
        ui.label(RichText::new(t.meeting_entry_info).size(theme::text::HEADING));
        ui.add_space(6.0);
        let shown_link = link.clone().unwrap_or_else(|| focus.clone());
        ui.label(RichText::new(t.meeting_link_label).strong());
        ui.add(egui::Label::new(&shown_link).wrap());
        ui.add_space(4.0);
        ui.label(RichText::new(t.organizer).strong());
        ui.label(&organizer);
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button(t.copy_all_info).clicked() {
                let info = format!(
                    "{}: {shown_link}\n{}: {organizer}",
                    t.meeting_link_label, t.organizer
                );
                ui.ctx().copy_text(info);
            }
            if ui.button(t.close).clicked() {
                open = false;
            }
        });
    });
    if !open {
        app.entry_info = None;
    }
}

/// How to join a meeting's audio, as the Windows client's *Join Meeting Audio*: the computer's
/// audio, the meeting calls a phone number, or no audio; *Don't ask again*.
pub fn meeting_audio_dialog(app: &mut CommsUi, ctx: &egui::Context) {
    let t = app.t;
    let Some(key) = app.meeting_audio else {
        return;
    };
    let id = egui::Id::unique("meeting-audio-choice");
    let mut choice: u8 = ctx.data(|d| d.get_temp(id)).unwrap_or(0);
    let mut done = None;
    egui::Modal::new(egui::Id::unique("meeting-audio")).show(ctx, |ui| {
        ui.set_width(380.0);
        ui.label(RichText::new(t.join_meeting_audio_title).size(theme::text::HEADING));
        ui.add_space(6.0);
        ui.radio_value(&mut choice, 0, t.audio_computer);
        ui.radio_value(&mut choice, 2, t.audio_none);
        ui.add_space(4.0);
        let mut never = !app.prefs.meeting_audio_ask;
        if ui.checkbox(&mut never, t.dont_ask_again).changed() {
            app.prefs.meeting_audio_ask = !never;
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button(t.ok).clicked() {
                done = Some(choice);
            }
            if ui.button(t.cancel).clicked() {
                done = Some(2);
            }
        });
    });
    ctx.data_mut(|d| d.insert_temp(id, choice));
    if let Some(c) = done {
        if c == 0 {
            app.emit(UiIntent::JoinMeetingAudio { key });
        }
        // Not asking any more: the choice made now is what happens next time.
        if !app.prefs.meeting_audio_ask {
            app.prefs.meeting_audio_join = c == 0;
        }
        app.emit(UiIntent::PrefsChanged);
        app.meeting_audio = None;
    }
}

/// A new poll: the question and up to seven choices, as the Windows client's poll dialog.
fn poll_dialog(app: &mut CommsUi, ctx: &egui::Context) {
    let t = app.t;
    let Some((key, mut question, mut choices)) = app.poll_dialog.take() else {
        return;
    };
    let mut done = None;
    egui::Modal::new(egui::Id::unique("new-poll")).show(ctx, |ui| {
        ui.set_width(380.0);
        ui.label(RichText::new(t.poll_new).size(theme::text::HEADING));
        ui.add_space(6.0);
        let q = ui.label(t.poll_question);
        ui.add(
            egui::TextEdit::singleline(&mut question)
                .char_limit(200)
                .desired_width(340.0),
        )
        .labelled_by(q.id);
        ui.add_space(4.0);
        ui.label(t.poll_choices);
        for (i, c) in choices.iter_mut().enumerate() {
            ui.horizontal(|ui| {
                let l = ui.label(format!("{} {}", t.poll_choice, i + 1));
                ui.add(
                    egui::TextEdit::singleline(c)
                        .char_limit(100)
                        .desired_width(260.0),
                )
                .labelled_by(l.id);
            });
        }
        if choices.len() < 7 && ui.small_button(t.poll_add_choice).clicked() {
            choices.push(String::new());
        }
        ui.add_space(8.0);
        let filled = choices.iter().filter(|c| !c.trim().is_empty()).count();
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    !question.trim().is_empty() && filled >= 2,
                    egui::Button::new(t.ok),
                )
                .clicked()
            {
                done = Some(true);
            }
            if ui.button(t.cancel).clicked() {
                done = Some(false);
            }
        });
    });
    match done {
        Some(true) => {
            if let Some(c) = app.state.conversation_mut(key) {
                if c.content.is_none() {
                    c.content = Some(crate::content::MeetingContent::default());
                }
            }
            app.emit(UiIntent::CreateContent {
                key,
                content: crate::content::NewContent::Poll {
                    question: question.trim().to_string(),
                    choices: choices
                        .into_iter()
                        .map(|c| c.trim().to_string())
                        .filter(|c| !c.is_empty())
                        .collect(),
                },
            });
        }
        Some(false) => {}
        None => app.poll_dialog = Some((key, question, choices)),
    }
}

/// "This ends the meeting for everyone. Continue?", as the Windows client asks.
pub fn end_meeting_dialog(app: &mut CommsUi, ctx: &egui::Context) {
    let t = app.t;
    let Some(key) = app.end_meeting else {
        return;
    };
    let mut done = false;
    egui::Modal::new(egui::Id::unique("end-meeting")).show(ctx, |ui| {
        ui.set_width(340.0);
        ui.label(RichText::new(t.end_meeting).size(theme::text::HEADING));
        ui.add_space(6.0);
        ui.label(t.end_meeting_question);
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button(t.ok).clicked() {
                app.emit(UiIntent::ConferenceCommand {
                    key,
                    command: ConfCommand::End,
                });
                done = true;
            }
            if ui.button(t.cancel).clicked() {
                done = true;
            }
        });
    });
    if done {
        app.end_meeting = None;
    }
}

/// Present: sharing the own screen or a window with the other person (1:1; the desktop's
/// dialog picks it); slides, whiteboards and polls are not built.
fn present_menu(app: &mut CommsUi, ui: &mut Ui, key: ConvKey) {
    let t = app.t;
    let can_share = app.can_share_screen(key);
    // A file to the other person (1:1, as the Windows client's paper clip).
    let one_peer = app
        .state
        .conversation(key)
        .is_some_and(|c| c.peer.is_some() && c.room.is_none())
        && app.state.capabilities.file_transfer.usable();
    let is_group = app.state.conversation(key).is_some_and(|c| c.is_group());
    // A meeting that takes a single application: a window only, never the desktop ([MS-CONFAS]
    // v20250520 §3.3.5.7.3); the desktop entries say why they are off.
    let window_only = app
        .state
        .conversation(key)
        .is_some_and(|c| c.is_group() && c.share_window_only);
    let entry = |ui: &mut Ui, label: &str, windows: bool| {
        let desktop_off = window_only && !windows;
        let r = ui.add_enabled(can_share && !desktop_off, egui::Button::new(label));
        if desktop_off {
            r.on_disabled_hover_text(t.share_window_only).clicked()
        } else {
            r.clicked()
        }
    };
    for (label, windows) in [(t.share_desktop, false), (t.share_window, true)] {
        if entry(ui, label, windows) {
            app.emit(UiIntent::ShareScreen {
                key,
                windows,
                control: false,
            });
            ui.close();
        }
    }
    // The screen over RDP, so a viewer may get control of mouse and keyboard (1:1: the Windows
    // client switches to RDP when control is given, here it is chosen up front; in a meeting
    // the share goes over RDP to its MCU). A window, too: the desktop's dialog then lists
    // the windows, and the viewer's input reaches only that window.
    for (label, windows) in [
        (t.share_with_control, false),
        (t.share_window_with_control, true),
    ] {
        if entry(ui, label, windows) {
            app.emit(UiIntent::ShareScreen {
                key,
                windows,
                control: true,
            });
            ui.close();
        }
    }
    // A file to the other person, after the sharing as the Windows client's "Add attachments";
    // in a meeting the Windows client offers no file here (its attachments are meeting content).
    if !is_group {
        ui.separator();
        if ui
            .add_enabled(one_peer, egui::Button::new(t.file_send))
            .clicked()
        {
            app.emit(UiIntent::SendFile { key });
            ui.close();
        }
    }
    // As the Windows client: "More …" asks what to start (a whiteboard or a poll), "Manage
    // content" opens the meeting's content.
    let in_meeting = app
        .state
        .conversation(key)
        .is_some_and(|c| c.is_group() && c.session.is_some());
    let gate = app.state.capabilities.meeting_content.clone();
    if is_group {
        ui.separator();
        if ui
            .add_enabled(
                in_meeting && gate.usable(),
                egui::Button::new(t.content_more),
            )
            .clicked()
        {
            app.start_picker = Some(key);
            ui.close();
        }
        ui.separator();
        // With the number of items, as the Windows client's "Manage content (1)".
        let items = app
            .state
            .conversation(key)
            .and_then(|c| c.content.as_ref())
            .map_or(0, |m| m.items.len());
        let manage = if items > 0 {
            format!("{} ({items})", t.content_manage)
        } else {
            t.content_manage.to_string()
        };
        if ui
            .add_enabled(gate.usable(), egui::Button::new(manage))
            .on_hover_text(t.content_show_tip)
            .clicked()
        {
            if app
                .state
                .conversation(key)
                .is_some_and(|c| c.content.is_none())
            {
                app.emit(UiIntent::JoinContent { key });
            }
            app.content_pane.insert(key);
            ui.close();
        }
    }
    // In a meeting's call: hide the stage (only the IM stays), or show it again.
    let in_call = is_group
        && app.state.calls.iter().any(|cl| {
            cl.state != CallState::Incoming && app.state.conversation_of_call(cl) == Some(key)
        });
    if in_call {
        let hidden = app.stage_hidden.contains(&key);
        if ui
            .button(if hidden { t.show_stage } else { t.hide_stage })
            .clicked()
        {
            if hidden {
                app.stage_hidden.remove(&key);
            } else {
                app.stage_hidden.insert(key);
                app.im_hidden.remove(&key);
            }
            ui.close();
        }
    }
}

/// New content in the meeting, shown at once (`intent` starts it): a whiteboard (MS-PSOM
/// §3.2.4.1.4) or, in an end-to-end meeting, shared notes or a presentation.
fn start_content(app: &mut CommsUi, key: ConvKey, intent: UiIntent) {
    if let Some(c) = app.state.conversation_mut(key) {
        if c.content.is_none() {
            c.content = Some(crate::content::MeetingContent::default());
        }
    }
    app.board_closed.remove(&key);
    app.emit(intent);
}

fn new_content(app: &mut CommsUi, key: ConvKey, content: crate::content::NewContent) {
    start_content(app, key, UiIntent::CreateContent { key, content });
}

/// "What would you like to start?": a whiteboard or a poll, as the Windows client's choice
/// over the stage.
fn start_picker(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, key: ConvKey) {
    if app.start_picker != Some(key) {
        return;
    }
    let t = app.t;
    let light = egui::Color32::from_gray(235);
    let modal = egui::Modal::new(egui::Id::unique(("start-picker", key.0)))
        .frame(
            Frame::new()
                .fill(egui::Color32::from_gray(48))
                .inner_margin(Margin::same(20)),
        )
        .show(ui.ctx(), |ui| {
            ui.label(
                RichText::new(t.content_start_what)
                    .size(theme::text::HEADING)
                    .color(light),
            );
            ui.add_space(14.0);
            // Shared notes only in an end-to-end meeting (its own content through the MLS group;
            // a Skype for Business meeting's notes live in OneNote).
            let e2ee = app.state.conversation(key).is_some_and(|c| {
                matches!(c.e2ee, Some(crate::model::MeetingE2ee::Encrypted { .. }))
            });
            ui.horizontal(|ui| {
                use crate::content::NewContent;
                let board: fn(&mut CommsUi, ConvKey) = |app, key| {
                    let title = app.t.content_whiteboard.to_string();
                    new_content(app, key, NewContent::Whiteboard { title });
                };
                let poll: fn(&mut CommsUi, ConvKey) = |app, key| {
                    app.poll_dialog = Some((key, String::new(), vec![String::new(); 3]));
                };
                let notes: fn(&mut CommsUi, ConvKey) = |app, key| {
                    let title = app.t.content_start_notes.to_string();
                    new_content(app, key, NewContent::Notes { title });
                };
                let presentation: fn(&mut CommsUi, ConvKey) = |app, key| {
                    start_content(app, key, UiIntent::SharePresentation { key });
                };
                let mut choices =
                    vec![(t.content_start_board, board), (t.content_start_poll, poll)];
                if e2ee {
                    choices.push((t.content_start_notes, notes));
                    choices.push((t.content_start_presentation, presentation));
                }
                for (label, start) in choices {
                    let b = egui::Button::new(RichText::new(label).color(light))
                        .min_size(egui::vec2(120.0, 90.0))
                        .fill(egui::Color32::from_gray(64));
                    if ui.add(b).clicked() {
                        app.start_picker = None;
                        start(app, key);
                    }
                }
            });
            ui.add_space(8.0);
            if ui.button(t.close).clicked() {
                app.start_picker = None;
            }
        });
    if modal.should_close() {
        app.start_picker = None;
    }
    let _ = pal;
}

/// A participant's menu in the Windows client's order: the meeting commands (mute, remove, the
/// role), then the IM and the contact card for anyone but ourselves.
/// A participant's menu, as the Windows client's: the presenter's commands (when we present),
/// pin to the gallery (in a meeting call), then the IM and the contact card.
fn participant_menu(app: &mut CommsUi, ui: &mut Ui, key: ConvKey, p: &Participant, manage: bool) {
    let t = app.t;
    let user = p.uri.clone();
    let mine = p.uri == app.state.me.uri;
    // A forwarded participant's volume, for ourselves only (not a Windows client function: a
    // CommSCraft Core's forwarding unit).
    if let (Some(volume), false) = (p.volume, mine) {
        let mut v = volume;
        let r = ui.add(
            egui::Slider::new(&mut v, 0..=200)
                .suffix(" %")
                .text(t.participant_volume),
        );
        if r.drag_stopped() || (r.changed() && !r.dragged()) {
            app.emit(UiIntent::ParticipantVolume {
                key,
                user: user.clone(),
                percent: v,
            });
        }
        ui.separator();
    }
    if manage {
        let mut cmd = |ui: &mut Ui, label: &str, command: ConfCommand| {
            if ui.button(label).clicked() {
                app.emit(UiIntent::ConferenceCommand { key, command });
                ui.close();
            }
        };
        match p.muted {
            Some(true) => cmd(
                ui,
                t.unmute_user,
                ConfCommand::MuteUser {
                    user: user.clone(),
                    mute: false,
                },
            ),
            Some(false) => cmd(
                ui,
                t.mute_user,
                ConfCommand::MuteUser {
                    user: user.clone(),
                    mute: true,
                },
            ),
            None => {}
        }
        cmd(ui, t.remove_from_meeting, ConfCommand::Remove(user.clone()));
        if p.presenter {
            cmd(
                ui,
                t.make_attendee,
                ConfCommand::Role {
                    user: user.clone(),
                    presenter: false,
                },
            );
        } else {
            cmd(
                ui,
                t.make_presenter,
                ConfCommand::Role {
                    user: user.clone(),
                    presenter: true,
                },
            );
        }
    }
    // Pin to Gallery: only others have a large tile, and only while the meeting's call runs.
    let in_call = app.state.conversation(key).is_some_and(|c| {
        c.is_group()
            && app.state.calls.iter().any(|call| {
                call.conference.is_some() && app.state.conversation_of_call(call) == Some(key)
            })
    });
    if in_call && !mine {
        let pinned = app.gallery_pin.get(&key) == Some(&p.uri);
        let label = if pinned {
            t.unpin_from_gallery
        } else {
            t.pin_to_gallery
        };
        if ui.button(label).clicked() {
            if pinned {
                app.gallery_pin.remove(&key);
            } else {
                app.gallery_pin.insert(key, p.uri.clone());
            }
            ui.close();
        }
    }
    if manage || in_call && !mine {
        ui.separator();
    }
    if !mine
        && ui
            .add_enabled(
                app.state.capabilities.chat.usable(),
                egui::Button::new(t.send_im),
            )
            .clicked()
    {
        app.chat_with(&p.uri);
        ui.close();
    }
    if ui.button(t.contact_card).clicked() {
        app.open_card(&p.uri);
        ui.close();
    }
}

fn more_menu(app: &mut CommsUi, ui: &mut Ui, key: ConvKey) {
    let t = app.t;
    let Some(c) = app.state.conversation(key).cloned() else {
        return;
    };
    // As the Windows client's "more" menu: recordings, IM text size, font, high priority, help.
    if ui.button(t.manage_recordings).clicked() {
        app.emit(UiIntent::OpenRecordings);
        ui.close();
    }
    ui.menu_button(t.im_text_size, |ui| {
        for (label, size) in [
            (t.size_small, 13.0),
            (t.size_medium, 15.0),
            (t.size_large, 18.0),
        ] {
            if ui
                .radio((app.prefs.chat_text_size - size).abs() < 0.5, label)
                .clicked()
            {
                app.prefs.chat_text_size = size;
                app.emit(UiIntent::PrefsChanged);
                ui.close();
            }
        }
    });
    if ui.button(t.change_font_dots).clicked() {
        app.open_options(crate::views::options::IM);
        ui.close();
    }
    // High priority, as the red "!" beside the message field (not in chat rooms).
    if !c.is_room() {
        let urgent = c.urgent;
        let r = ui.add(egui::Button::selectable(
            urgent,
            egui::RichText::new(format!("!  {}", t.high_priority)),
        ));
        if r.clicked() {
            if let Some(c) = app.state.conversation_mut(key) {
                c.urgent = !urgent;
            }
            app.emit(UiIntent::SetUrgent {
                key,
                urgent: !urgent,
            });
            ui.close();
        }
    }
    // The meeting: its entry info, and a presenter's options and ending (as the Windows client).
    if c.is_group() && c.focus.is_some() {
        ui.separator();
    }
    if c.is_group() && c.focus.is_some() && ui.button(t.meeting_entry_info).clicked() {
        app.entry_info = Some(key);
        ui.close();
    }
    // A presenter's meeting commands.
    let me = app.state.me.uri.clone();
    if c.is_group()
        && c.state == ConvState::Open
        && c.participants.iter().any(|p| p.uri == me && p.presenter)
    {
        if ui.button(t.meeting_options_dots).clicked() {
            let v = c.meeting.unwrap_or_default();
            app.meeting_options = Some((key, v));
            ui.close();
        }
        if ui.button(t.end_meeting_dots).clicked() {
            app.end_meeting = Some(key);
            ui.close();
        }
    }
    // Ours beyond the Windows client's menu: transcript, captions, invite, favourite,
    // recording.
    ui.separator();
    // A transcript only with everyone's consent (asked in the chat).
    let call_here = app
        .state
        .calls
        .iter()
        .find(|call| app.state.conversation_of_call(call) == Some(key))
        .map(|c| c.id);
    if let Some(call) = call_here {
        let running = app.state.transcripts.get(&call).is_some_and(|s| {
            matches!(
                s,
                crate::model::TranscriptStatus::Asking(_)
                    | crate::model::TranscriptStatus::Recording
                    | crate::model::TranscriptStatus::Paused(_)
            )
        });
        let mut on = running;
        if ui.checkbox(&mut on, t.transcript_toggle).changed() {
            app.emit(UiIntent::Transcript { call, on });
            ui.close();
        }
    }
    // Live captions of a call (MCE-04): computed on this device, nothing is sent or kept.
    if app
        .state
        .calls
        .iter()
        .any(|call| app.state.conversation_of_call(call) == Some(key))
    {
        let mut on = app.prefs.captions;
        if ui.checkbox(&mut on, t.captions_toggle).changed() {
            app.prefs.captions = on;
            app.emit(UiIntent::PrefsChanged);
            ui.close();
        }
        if app.prefs.captions {
            for (v, label) in [
                (0u8, t.captions_translate_off),
                (1, t.captions_translate_en),
                (2, t.captions_translate_de),
            ] {
                if ui.radio(app.prefs.captions_translate == v, label).clicked() {
                    app.prefs.captions_translate = v;
                    app.emit(UiIntent::PrefsChanged);
                    ui.close();
                }
            }
        }
        ui.separator();
    }
    let can_invite = c.is_group() && c.state == ConvState::Open;
    if can_invite
        && ui
            .add_enabled(
                app.state.capabilities.group_chat.usable(),
                egui::Button::new(t.invite),
            )
            .clicked()
    {
        app.new_chat = Some(NewChat {
            text: String::new(),
            purpose: AddressFor::Invite(key),
        });
        app.focus_main();
        ui.close();
    }
    if let Some(id) = app.favorite_id(key) {
        let fav = app.prefs.favorites.contains(&id);
        if ui
            .button(if fav { t.unfavorite } else { t.favorite })
            .clicked()
        {
            app.toggle_favorite(id);
            ui.close();
        }
    }
    // Recording the meeting (its audio, on this computer; the others see that we record).
    if c.is_group() && c.focus.is_some() && c.state == ConvState::Open {
        let me = app.state.me.uri.clone();
        let recording = c.participants.iter().any(|p| p.uri == me && p.recording);
        let label = if recording {
            t.stop_recording
        } else {
            t.start_recording
        };
        if ui.button(label).on_hover_text(t.recording_tip).clicked() {
            app.emit(UiIntent::ConferenceCommand {
                key,
                command: ConfCommand::Record(!recording),
            });
            ui.close();
        }
    }
    ui.separator();
    if ui.button(t.menu_help).clicked() {
        app.open_window(crate::app::Win::About);
        ui.close();
    }
    ui.separator();
    if !c.is_room()
        && matches!(c.state, ConvState::Open | ConvState::Opening)
        && ui.button(t.end_conversation).clicked()
    {
        app.emit(UiIntent::EndConversation { key });
        ui.close();
    }
}

pub(crate) fn call(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, id: u32) {
    let t = app.t;
    let Some(call) = app.state.calls.iter().find(|c| c.id == id).cloned() else {
        return;
    };
    let caps = app.state.capabilities.clone();
    let connected = matches!(call.state, CallState::Connected { .. });
    // The audio of a meeting is named like its conversation.
    let name = match call.conference.and_then(|k| app.state.conversation(k)) {
        Some(c) => c.title.clone(),
        None => app.state.name_of(&call.peer),
    };
    egui::CentralPanel::default()
        .frame(
            Frame::new()
                .fill(pal.navigation_bg)
                .inner_margin(Margin::same(16)),
        )
        .show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(10.0);
                app.avatar(ui, Some(call.peer.as_str()), &name, 96.0, None, pal);
                ui.label(
                    RichText::new(&name)
                        .size(theme::text::HEADING)
                        .family(theme::bold())
                        .color(pal.ink),
                );
                let state = if call.kind == CallKind::Screen && call.state == CallState::Incoming {
                    t.screen_offered.to_string()
                } else {
                    crate::views::calls::state_text(app, call.state, call.held, call.kind)
                };
                ui.label(RichText::new(state).color(if connected && !call.held {
                    pal.success_text
                } else {
                    pal.muted
                }));
                let video = match &call.video {
                    VideoState::None => None,
                    VideoState::Starting => Some(t.video_starting.to_string()),
                    VideoState::Window => Some(t.video_window.to_string()),
                    VideoState::Failed(why) => Some(format!("{}: {why}", t.video_failed)),
                };
                if let Some(v) = video {
                    ui.label(RichText::new(v).size(theme::text::SMALL).color(pal.muted));
                }
                if call.demo {
                    ui.label(
                        RichText::new(t.demo_call)
                            .size(theme::text::SMALL)
                            .color(pal.muted),
                    );
                }
                ui.add_space(16.0);
                if call.state == CallState::Incoming {
                    incoming_buttons(app, ui, pal, &call);
                } else {
                    controls(app, ui, pal, &call, connected, &caps);
                }
            });
        });
}

/// Control of a screen shared with us over RDP ([MS-RDPEMC]): ask for it and give it back
/// with the button at the picture's top right; while we have it, mouse and keyboard over the
/// picture go to the sharer (the keyboard once the picture has the focus).
fn remote_control(
    app: &mut CommsUi,
    ui: &mut Ui,
    pal: &Palette,
    call: u32,
    state: crate::model::RemoteControl,
    shown: egui::Rect,
) {
    use crate::model::RemoteControl as Rc;
    let t = app.t;
    if state == Rc::Granted {
        let id = egui::Id::unique(("remote-screen", call));
        let r = ui.interact(shown, id, egui::Sense::click());
        if r.clicked() || r.secondary_clicked() {
            r.request_focus();
        }
        let keys = r.has_focus();
        if keys {
            // Tab, arrows and Escape go to the sharer, not to egui's focus navigation.
            ui.memory_mut(|m| {
                m.set_focus_lock_filter(
                    id,
                    egui::EventFilter {
                        tab: true,
                        horizontal_arrows: true,
                        vertical_arrows: true,
                        escape: true,
                    },
                )
            });
        }
        let events = ui.input(|i| i.events.clone());
        let mut input = crate::remote_input::collect(&events, shown, keys, &mut app.remote_held);
        if !keys {
            input.extend(crate::remote_input::release(&mut app.remote_held));
        }
        if !input.is_empty() {
            app.emit(UiIntent::RemoteInput { call, input });
        }
        ui.painter().rect_stroke(
            shown,
            egui::CornerRadius::ZERO,
            egui::Stroke::new(2.0, pal.primary),
            egui::StrokeKind::Outside,
        );
        ui.painter().text(
            shown.left_top() + egui::vec2(10.0, 10.0),
            egui::Align2::LEFT_TOP,
            t.remote_hint,
            egui::FontId::proportional(13.0),
            egui::Color32::WHITE,
        );
    }
    let label = match state {
        Rc::Offered => t.remote_ask,
        Rc::Asked => t.remote_asked,
        Rc::Granted => t.remote_give_back,
    };
    let size = egui::vec2(170.0, 28.0);
    let at = egui::Rect::from_min_size(shown.right_top() + egui::vec2(-size.x - 10.0, 10.0), size);
    let b = ui.put(
        at,
        egui::Button::new(label).sense(if state == Rc::Asked {
            egui::Sense::hover()
        } else {
            egui::Sense::click()
        }),
    );
    if b.clicked() {
        match state {
            Rc::Offered => app.emit(UiIntent::RemoteControl { call, on: true }),
            Rc::Granted => {
                let input = crate::remote_input::release(&mut app.remote_held);
                if !input.is_empty() {
                    app.emit(UiIntent::RemoteInput { call, input });
                }
                app.emit(UiIntent::RemoteControl { call, on: false });
            }
            Rc::Asked => {}
        }
    }
}

/// The dark stage of a call in its conversation window.
const STAGE: egui::Color32 = egui::Color32::from_rgb(0x16, 0x18, 0x1c);

/// The texture of a call's latest received picture.
fn video_texture(app: &CommsUi, ui: &Ui, call: u32) -> Option<egui::TextureHandle> {
    video_texture_in(app, ui.ctx(), call)
}

/// [`video_texture`] with the context alone (a painter's).
fn video_texture_in(app: &CommsUi, ctx: &egui::Context, call: u32) -> Option<egui::TextureHandle> {
    let f = app.state.video.get(&call)?;
    let mut cache = app.video_textures.borrow_mut();
    if let Some((seq, tex)) = cache.get_mut(&call) {
        if *seq != f.seq {
            tex.set(
                egui::ColorImage::from_rgba_unmultiplied(
                    [f.width as usize, f.height as usize],
                    &f.rgba,
                ),
                egui::TextureOptions::LINEAR,
            );
            *seq = f.seq;
        }
        return Some(tex.clone());
    }
    let tex = ctx.load_texture(
        format!("video-{call}"),
        egui::ColorImage::from_rgba_unmultiplied([f.width as usize, f.height as usize], &f.rgba),
        egui::TextureOptions::LINEAR,
    );
    cache.insert(call, (f.seq, tex.clone()));
    Some(tex)
}

/// The stage: the received video (or the peer's picture), name, state and the call controls.
/// Where the call's transcript stands, at the top of the stage (always visible while it runs).
fn transcript_badge(app: &CommsUi, ui: &mut Ui, call: &Call, rect: egui::Rect) {
    use crate::model::TranscriptStatus as T;
    let t = app.t;
    let Some(s) = app.state.transcripts.get(&call.id) else {
        return;
    };
    let text = match s {
        T::Asking(m) => format!("{} {}", t.transcript_asking, m.join(", ")),
        T::Recording => t.transcript_recording.to_string(),
        T::Paused(m) => format!("{} {}", t.transcript_paused, m.join(", ")),
        T::Declined(by) => format!("{} {by}", t.transcript_declined),
        T::Stopped(by) => format!("{} {by}", t.transcript_stopped),
        T::Saved(p) => format!("{} {p}", t.transcript_saved),
        T::Failed(e) => format!("{} {e}", t.transcript_failed),
    };
    let width = (rect.width() - 24.0).max(60.0);
    let band = egui::Rect::from_min_size(rect.min + egui::vec2(12.0, 8.0), egui::vec2(width, 26.0));
    let colour = match s {
        T::Recording => egui::Color32::from_rgba_unmultiplied(160, 20, 20, 210),
        _ => egui::Color32::from_black_alpha(170),
    };
    ui.painter()
        .rect_filled(band, egui::CornerRadius::same(6), colour);
    ui.put(
        band.shrink2(egui::vec2(8.0, 4.0)),
        egui::Label::new(
            RichText::new(text)
                .size(theme::text::SMALL)
                .color(egui::Color32::WHITE),
        )
        .truncate(),
    );
}

/// The captions over the lower part of the stage (MCE-04): the last lines on a dark band, and
/// that captions are on (also while nothing was said yet) or why they are not available.
fn captions_overlay(app: &CommsUi, ui: &mut Ui, call: &Call, rect: egui::Rect) {
    if !app.prefs.captions {
        return;
    }
    let t = app.t;
    let (head, lines): (&str, Vec<String>) = match app.state.captions.get(&call.id) {
        Some(Ok(l)) if !l.is_empty() => (t.captions_on, l.iter().cloned().collect()),
        Some(Err(e)) => (t.captions_unavailable, vec![e.clone()]),
        _ => (t.captions_waiting, Vec::new()),
    };
    let width = (rect.width() - 24.0).max(60.0);
    let mut job = egui::text::LayoutJob::default();
    job.wrap.max_width = width - 16.0;
    job.append(
        head,
        0.0,
        egui::TextFormat {
            font_id: egui::FontId::proportional(theme::text::SMALL),
            color: egui::Color32::from_gray(210),
            ..Default::default()
        },
    );
    for l in &lines {
        job.append(
            &format!("\n{l}"),
            0.0,
            egui::TextFormat {
                font_id: egui::FontId::proportional(theme::text::BODY + 1.0),
                color: egui::Color32::WHITE,
                ..Default::default()
            },
        );
    }
    let galley = ui.painter().layout_job(job);
    let h = galley.size().y + 12.0;
    let band = egui::Rect::from_min_size(
        egui::pos2(rect.left() + 12.0, rect.bottom() - h - 8.0),
        egui::vec2(width, h),
    );
    ui.painter().rect_filled(
        band,
        egui::CornerRadius::same(6),
        egui::Color32::from_black_alpha(170),
    );
    ui.put(band.shrink2(egui::vec2(8.0, 6.0)), egui::Label::new(galley));
}

/// The quality as three bars (good: three, fair: two, poor: one) and its figures and hints when
/// clicked (MCE-03; measured locally).
fn quality_badge(
    app: &CommsUi,
    ui: &mut Ui,
    pal: &Palette,
    q: &crate::model::CallQuality,
    off: egui::Color32,
) {
    use crate::model::{QualityHint as H, QualityLevel as L};
    let t = app.t;
    let (word, bars, colour) = match q.level {
        L::Good => (t.quality_good, 3, pal.success),
        L::Fair => (t.quality_fair, 2, pal.warning),
        L::Poor => (t.quality_poor, 1, pal.error),
    };
    let label = format!("{}: {word}", t.quality_title);
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(22.0, 18.0), egui::Sense::click());
    let p = ui.painter();
    for i in 0..3u8 {
        let h = 6.0 + 5.0 * f32::from(i);
        let x = rect.left() + 2.0 + 7.0 * f32::from(i);
        let bar = egui::Rect::from_min_max(
            egui::pos2(x, rect.bottom() - h),
            egui::pos2(x + 4.5, rect.bottom()),
        );
        let c = if i < bars {
            colour
        } else {
            off.gamma_multiply(0.35)
        };
        p.rect_filled(bar, egui::CornerRadius::same(1), c);
    }
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, &label));
    let resp = resp.on_hover_text(&label);
    let hint = |h: &H| match h {
        H::Loss => t.hint_loss,
        H::Jitter => t.hint_jitter,
        H::Delay => t.hint_delay,
        H::NoAudio => t.hint_no_audio,
        H::TcpRelay => t.hint_tcp_relay,
        H::Unencrypted => t.hint_unencrypted,
    };
    let pct = |v: Option<u32>| {
        v.map_or("–".to_string(), |p| {
            format!("{:.1} %", f64::from(p) / 10_000.0)
        })
    };
    let ms = |v: Option<u32>| v.map_or("–".to_string(), |m| format!("{m} ms"));
    egui::Popup::menu(&resp)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .show(|ui| {
            ui.set_min_width(300.0);
            ui.label(
                RichText::new(&label)
                    .family(crate::theme::bold())
                    .color(pal.ink),
            );
            for h in &q.hints {
                ui.label(RichText::new(hint(h)).color(pal.ink));
            }
            ui.add_space(4.0);
            let path = format!(
                "{}, {}, {}",
                if q.relayed {
                    t.quality_relay
                } else {
                    t.quality_direct
                },
                if q.tcp { "TCP" } else { "UDP" },
                if q.encrypted {
                    t.quality_encrypted
                } else {
                    t.quality_unencrypted
                }
            );
            let rows = [
                (
                    t.quality_loss,
                    format!("{} / {}", pct(q.loss_in_ppm), pct(q.loss_out_ppm)),
                ),
                (
                    t.quality_jitter,
                    format!("{} / {}", ms(q.jitter_in_ms), ms(q.jitter_out_ms)),
                ),
                (t.quality_rtt, ms(q.rtt_ms)),
                (
                    t.quality_codec,
                    format!("{} · {} kHz", q.codec, q.sample_rate / 1000),
                ),
                (t.quality_path, path),
                (
                    t.quality_protection,
                    // SR-97: the DTLS key exchange group sits beside the transform.
                    match (q.encrypted, q.cipher.as_deref(), q.keying) {
                        (false, ..) => t.quality_unencrypted.to_string(),
                        (true, c, k) => {
                            let how = match k {
                                crate::model::Keying::ThroughServer => Some(t.keying_server),
                                crate::model::Keying::Signalled => Some(t.keying_signalled),
                                crate::model::Keying::BetweenDevices => Some(t.keying_devices),
                                crate::model::Keying::Unknown => None,
                            };
                            [c, q.key_exchange.as_deref(), how]
                                .into_iter()
                                .flatten()
                                .collect::<Vec<_>>()
                                .join(" · ")
                        }
                    },
                ),
                (
                    t.quality_packets,
                    format!("{} / {} / {}", q.received, q.concealed, q.recovered),
                ),
            ];
            egui::Grid::new("call-quality")
                .num_columns(2)
                .show(ui, |ui| {
                    for (k, v) in rows {
                        ui.label(RichText::new(k).size(theme::text::SMALL).color(pal.muted));
                        ui.label(RichText::new(v).color(pal.ink));
                        ui.end_row();
                    }
                });
            ui.add_space(4.0);
            ui.label(
                RichText::new(t.quality_local)
                    .size(theme::text::SMALL)
                    .color(pal.muted),
            );
        });
}

fn stage(
    app: &mut CommsUi,
    ui: &mut Ui,
    pal: &Palette,
    call: &Call,
    title: &str,
    board: Option<(ConvKey, (i64, crate::content::ContentKind))>,
) {
    let t = app.t;
    let caps = app.state.capabilities.clone();
    let connected = matches!(call.state, CallState::Connected { .. });
    let name = if call.conference.is_some() {
        title.to_string()
    } else {
        app.state.name_of(&call.peer)
    };
    let light = egui::Color32::from_gray(235);
    // As in the Windows client: a running call shows only its length; held, ringing and the
    // like are said in words. The whole state stays the label's name and tooltip.
    let full = crate::views::calls::state_text(app, call.state, call.held, call.kind);
    let state = match call.state {
        CallState::Connected { since } if !call.held => {
            crate::format::duration(app.now.saturating_sub(since))
        }
        _ => full.clone(),
    };
    // As in the Windows client: the participants at the left; the connection quality, the
    // call's length and the add-people button at the right; the name is on the picture.
    let key = app.state.conversation_of_call(call);
    let count = key
        .and_then(|k| app.state.conversation(k))
        .map_or(2, |c| c.participants.len().max(2));
    ui.horizontal(|ui| {
        let open = key.is_some_and(|k| app.participants_open.contains(&k));
        if icons::round(
            ui,
            Icon::People,
            t.participants,
            34.0,
            light,
            open,
            key.is_some(),
        )
        .clicked()
        {
            if let Some(k) = key {
                if open {
                    app.participants_open.remove(&k);
                } else {
                    app.participants_open.insert(k);
                }
            }
        }
        ui.label(
            RichText::new(t.participants_count(count))
                .size(theme::text::HEADING - 2.0)
                .color(light),
        );
        // Our screen over RDP: the sharing bar, where the viewer has its control button.
        if let Some(sc) = app.state.share_control.get(&call.id).copied() {
            ui.add_space(10.0);
            share_bar(app, ui, pal, call, sc);
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let gate = app.state.capabilities.group_chat.clone();
            let add = icons::round(
                ui,
                Icon::AddPerson,
                t.invite,
                34.0,
                light,
                false,
                gate.usable() && key.is_some(),
            );
            if add.clicked() {
                if let Some(k) = key {
                    app.new_chat = Some(crate::app::NewChat {
                        text: String::new(),
                        purpose: crate::app::AddressFor::Invite(k),
                    });
                }
            }
            ui.add_space(8.0);
            // Cut short when the window is narrow, never over the participants.
            let shown = ui.add(
                egui::Label::new(RichText::new(&state).size(theme::text::SMALL).color(light))
                    .truncate(),
            );
            shown.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, true, full.as_str()));
            shown.on_hover_text(&full);
            // The connection quality left of the length, as the Windows client's bars.
            if let Some(q) = app.state.call_quality.get(&call.id).cloned() {
                ui.add_space(6.0);
                quality_badge(app, ui, pal, &q, light);
            }
        });
    });
    let controls_h = 46.0;
    let area = egui::vec2(
        ui.available_width(),
        (ui.available_height() - controls_h).max(80.0),
    );
    let (rect, _) = ui.allocate_exact_size(area, egui::Sense::hover());
    captions_overlay(app, ui, call, rect);
    transcript_badge(app, ui, call, rect);
    // A whiteboard (its tools at the right) or a poll takes the stage, the participants small at
    // the bottom right, as in the Windows client.
    if let Some((key, shown)) = board {
        let mut child = ui.new_child(egui::UiBuilder::new().max_rect(rect));
        crate::views::content::stage(app, &mut child, pal, key, shown);
        let tools = if shown.1 == crate::content::ContentKind::Whiteboard {
            crate::views::whiteboard::TOOLS_WIDTH
        } else {
            0.0
        };
        let canvas = rect.with_max_x(rect.right() - tools);
        let small = egui::Rect::from_min_max(
            egui::pos2(
                canvas.right() - canvas.width() * 0.32,
                canvas.bottom() - canvas.height() * 0.28,
            ),
            canvas.right_bottom() - egui::vec2(8.0, 8.0),
        );
        if call.conference.is_some() {
            meeting_gallery(app, ui, call, small);
        }
        ui.horizontal_centered(|ui| stage_controls(app, ui, pal, call, connected, &caps));
        return;
    }
    match video_texture(app, ui, call.id) {
        Some(tex) => {
            // The picture as large as fits, aspect kept, centred.
            let size = tex.resolution_vec2();
            let scale = (rect.width() / size.x).min(rect.height() / size.y);
            let shown = egui::Rect::from_center_size(rect.center(), size * scale);
            ui.painter().image(
                tex.id(),
                shown,
                egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                egui::Color32::WHITE,
            );
            ui.painter().text(
                shown.left_bottom() + egui::vec2(10.0, -10.0),
                egui::Align2::LEFT_BOTTOM,
                &name,
                egui::FontId::proportional(15.0),
                light,
            );
            if let Some(rc) = app.state.remote_control.get(&call.id).copied() {
                remote_control(app, ui, pal, call.id, rc, shown);
            }
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(66));
        }

        // A meeting with others in it: their tiles and ours, as the Windows client's gallery.
        None if call.conference.is_some() && meeting_gallery(app, ui, call, rect) => {}
        None => {
            let mut child = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(rect)
                    .layout(egui::Layout::top_down(egui::Align::Center)),
            );
            child.add_space((rect.height() / 2.0 - 70.0).max(0.0));
            // A meeting nobody else has joined yet: say so, as the Windows client does.
            let me = app.state.me.uri.clone();
            let alone = call.conference.is_some()
                && app
                    .state
                    .conversation_of_call(call)
                    .and_then(|k| app.state.conversation(k))
                    .is_some_and(|c| !c.participants.iter().any(|p| p.uri != me && !p.waiting));
            if alone {
                child.label(
                    RichText::new(t.alone_in_meeting)
                        .size(theme::text::NAME)
                        .color(light),
                );
                child.add_space(10.0);
            }
            app.avatar(&mut child, Some(call.peer.as_str()), &name, 96.0, None, pal);
            child.label(RichText::new(&name).size(theme::text::HEADING).color(light));
            let note = match &call.video {
                VideoState::Starting => Some(t.video_starting.to_string()),
                VideoState::Failed(why) => Some(format!("{}: {why}", t.video_failed)),
                _ => None,
            };
            if let Some(n) = note {
                child.label(RichText::new(n).size(theme::text::SMALL).color(light));
            }
        }
    }
    // The self view: our own camera picture in the lower right corner, as in the Windows client.
    if let Some(tex) = video_texture(app, ui, call.id | crate::model::SELF_VIEW) {
        let size = tex.resolution_vec2();
        let w = (rect.width() * 0.22).clamp(80.0, 240.0);
        let shown_size = egui::vec2(w, w * size.y / size.x.max(1.0));
        let shown = egui::Rect::from_min_size(
            rect.right_bottom() - shown_size - egui::vec2(10.0, 10.0),
            shown_size,
        );
        ui.painter().image(
            tex.id(),
            shown,
            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
            egui::Color32::WHITE,
        );
        ui.painter().rect_stroke(
            shown,
            0.0,
            egui::Stroke::new(1.0, light),
            egui::StrokeKind::Outside,
        );
        // Said clearly when the avatar goes out instead of the camera (#249).
        if app.prefs.video_effect == 3 {
            let at = shown.left_top() + egui::vec2(4.0, 4.0);
            let galley = ui.painter().layout_no_wrap(
                app.t.avatar_sent.to_string(),
                egui::FontId::proportional(theme::text::SMALL),
                egui::Color32::WHITE,
            );
            let back = egui::Rect::from_min_size(at, galley.size() + egui::vec2(8.0, 2.0));
            ui.painter()
                .rect_filled(back, 3.0, egui::Color32::from_black_alpha(160));
            ui.painter()
                .galley(at + egui::vec2(4.0, 1.0), galley, egui::Color32::WHITE);
        }
    }
    ui.horizontal_centered(|ui| stage_controls(app, ui, pal, call, connected, &caps));
}

/// Most tiles of others on a meeting's stage; the roster names the rest.
const GALLERY_MAX: usize = 4;

/// A meeting's gallery, as the Windows client's: every other participant (lobby excepted) as a
/// square tile – the photo, or the person's outline on their colour –, the name on a dark band
/// at the bottom and the audio state at the top left (a handset struck through when not in the
/// audio, a microphone struck through when muted); our own tile smaller at the right, bottom
/// aligned. The pinned participant comes first; a right click on a tile opens the participant's
/// menu. False when nobody else is in the meeting (the stage then says so).
fn meeting_gallery(app: &mut CommsUi, ui: &Ui, call: &Call, rect: egui::Rect) -> bool {
    let me = app.state.me.uri.clone();
    let Some(key) = app.state.conversation_of_call(call) else {
        return false;
    };
    let Some(c) = app.state.conversation(key).cloned() else {
        return false;
    };
    let pinned = app.gallery_pin.get(&key).cloned();
    let name_of = |p: &Participant| {
        if p.name.is_empty() {
            app.state.name_of(&p.uri)
        } else {
            p.name.clone()
        }
    };
    let mut others: Vec<(String, Participant)> = c
        .participants
        .iter()
        .filter(|p| p.uri != me && !p.waiting)
        .map(|p| (name_of(p), p.clone()))
        .collect();
    if others.is_empty() {
        return false;
    }
    others.sort_by_key(|(n, p)| (pinned.as_deref() != Some(p.uri.as_str()), n.to_lowercase()));
    others.truncate(GALLERY_MAX);
    let presenter = c.participants.iter().any(|p| p.uri == me && p.presenter);
    let ours = c.participants.iter().find(|p| p.uri == me).cloned();
    let n = others.len() as f32;
    let gap = 16.0;
    // The large tiles side by side, ours at half their size beside them.
    let side = ((rect.width() - gap * n) / (n + 0.5))
        .min(rect.height() * 0.75)
        .clamp(48.0, 260.0);
    let small = side * 0.5;
    let total = side * n + gap * (n - 1.0) + gap + small;
    let left = rect.center().x - total / 2.0;
    let top = rect.center().y - side / 2.0;
    let painter = ui.painter().with_clip_rect(rect);
    for (i, (name, p)) in others.iter().enumerate() {
        let at = egui::pos2(left + (side + gap) * i as f32, top);
        let tile = egui::Rect::from_min_size(at, egui::vec2(side, side));
        // A forwarding unit's further slot showing this participant: their video in the tile.
        let view = app
            .state
            .video_slots
            .get(&call.id)
            .and_then(|v| v.iter().find(|(_, u)| *u == p.uri))
            .map(|(k, _)| call.id | crate::model::slot_view(*k));
        gallery_tile(app, &painter, tile, &p.uri, name, p.muted, view);
        tile_menu(app, ui, key, tile.intersect(rect), p, presenter);
    }
    let at = egui::pos2(left + (side + gap) * n, top + side - small);
    let tile = egui::Rect::from_min_size(at, egui::vec2(small, small));
    let me_name = app.state.me.name.clone();
    gallery_tile(
        app,
        &painter,
        tile,
        &me,
        &me_name,
        ours.as_ref().and_then(|p| p.muted).or(Some(false)),
        None,
    );
    if let Some(p) = &ours {
        tile_menu(app, ui, key, tile.intersect(rect), p, false);
    }
    true
}

/// The participant's menu on a right click on their gallery tile, as in the roster.
fn tile_menu(
    app: &mut CommsUi,
    ui: &Ui,
    key: ConvKey,
    tile: egui::Rect,
    p: &Participant,
    manage: bool,
) {
    if !tile.is_positive() {
        return;
    }
    let id = ui.scope_id().with(("gallery-tile", p.uri.as_str()));
    ui.interact(tile, id, egui::Sense::click())
        .context_menu(|ui| participant_menu(app, ui, key, p, manage));
}

/// One tile of the gallery (see [`meeting_gallery`]).
fn gallery_tile(
    app: &CommsUi,
    painter: &egui::Painter,
    tile: egui::Rect,
    uri: &str,
    name: &str,
    muted: Option<bool>,
    video: Option<u32>,
) {
    let white = egui::Color32::WHITE;
    let painter = painter.with_clip_rect(tile.intersect(painter.clip_rect()));
    let picture = video.and_then(|v| video_texture_in(app, painter.ctx(), v));
    match (picture, app.photo_texture(painter.ctx(), uri)) {
        // The participant's video, filling the square tile (the middle of a wider picture).
        (Some(tex), _) => {
            let [w, h] = tex.resolution();
            let (w, h) = (w.max(1) as f32, h.max(1) as f32);
            let (u, v) = if w >= h {
                let d = (1.0 - h / w) / 2.0;
                ((d, 1.0 - d), (0.0, 1.0))
            } else {
                let d = (1.0 - w / h) / 2.0;
                ((0.0, 1.0), (d, 1.0 - d))
            };
            painter.image(
                tex.id(),
                tile,
                egui::Rect::from_min_max(egui::pos2(u.0, v.0), egui::pos2(u.1, v.1)),
                white,
            );
        }
        (None, Some(tex)) => {
            painter.image(
                tex.id(),
                tile,
                egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                white,
            );
        }
        (None, None) => {
            // As the Windows client: a dark tile with the person in a circle (our colours).
            painter.rect_filled(tile, 0.0, egui::Color32::from_gray(30));
            let (bg, fg) = crate::widgets::avatar_colours(name);
            let (c, d) = (tile.center(), tile.width());
            let r = d * 0.25;
            painter.circle_filled(c, r, bg);
            painter.circle_filled(c - egui::vec2(0.0, r * 0.3), r * 0.36, fg);
            painter.add(egui::Shape::ellipse_filled(
                c + egui::vec2(0.0, r * 0.48),
                egui::vec2(r * 0.6, r * 0.3),
                fg,
            ));
        }
    }
    // The name at the bottom left, as the Windows client (a shadow keeps it legible on a
    // picture).
    let size = (tile.height() * 0.075).clamp(11.0, 18.0);
    let galley = painter.layout(
        name.to_string(),
        egui::FontId::proportional(size),
        white,
        tile.width() - 20.0,
    );
    let at = egui::pos2(tile.left() + 10.0, tile.bottom() - 10.0 - galley.size().y);
    painter.galley(
        at + egui::vec2(1.0, 1.0),
        galley.clone(),
        egui::Color32::BLACK,
    );
    painter.galley(at, galley, white);
    // The audio state at the top left.
    let mark = (tile.width() * 0.12).clamp(12.0, 24.0);
    let r = egui::Rect::from_min_size(
        tile.left_top() + egui::vec2(6.0, 6.0),
        egui::vec2(mark, mark),
    );
    let struck = |p: &egui::Painter| {
        p.line_segment(
            [r.left_top(), r.right_bottom()],
            egui::Stroke::new(1.5, white),
        );
    };
    match muted {
        None => icons::draw(&painter, r, Icon::HangUp, white),
        Some(true) => {
            icons::draw(&painter, r, Icon::Mic, white);
            struck(&painter);
        }
        Some(false) => {}
    }
}

/// Our screen shared over RDP: who is in control and the "Give control" menu, as the Windows
/// client's sharing bar ("Currently sharing · NAME – In Control", "Give Control": "Take Back
/// Control", "Give Control Automatically", the attendees).
fn share_bar(
    app: &mut CommsUi,
    ui: &mut Ui,
    pal: &Palette,
    call: &Call,
    sc: crate::model::ShareControl,
) {
    let t = app.t;
    let name = app.state.name_of(&call.peer);
    {
        // The button first; who is in control after it, cut short so that the call's state
        // and the invite button at the right keep their place (the state already says that
        // we present).
        let menu = ui.button(t.give_control);
        if sc.granted {
            ui.scope(|ui| {
                ui.set_max_width(220.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("{name} {}", t.in_control))
                            .color(egui::Color32::from_gray(225)),
                    )
                    .truncate(),
                );
            });
        }
        egui::Popup::menu(&menu).show(|ui| {
            if ui
                .add_enabled(sc.granted, egui::Button::new(t.take_back_control))
                .clicked()
            {
                app.emit(UiIntent::GiveControl {
                    call: call.id,
                    on: false,
                });
                ui.close();
            }
            let mut automatic = sc.automatic;
            if ui
                .checkbox(&mut automatic, t.give_control_automatically)
                .changed()
            {
                app.emit(UiIntent::AutoControl {
                    call: call.id,
                    on: automatic,
                });
            }
            ui.separator();
            ui.label(RichText::new(t.control_attendees).color(pal.muted));
            if ui
                .add(egui::Button::selectable(sc.granted, name.as_str()))
                .clicked()
                && !sc.granted
            {
                app.emit(UiIntent::GiveControl {
                    call: call.id,
                    on: true,
                });
                ui.close();
            }
        });
    }
}

/// The viewer's request for control of our screen, in a window of its own (never a dialog in
/// the main window): "NAME asks for control … Yes / No", as the Windows client's sharing bar
/// asks ("NAME – Give control? Yes No").
fn control_requests(app: &mut CommsUi, ctx: &egui::Context, pal: &Palette) {
    let t = app.t;
    let asking: Vec<(u32, String)> = app
        .state
        .share_control
        .iter()
        .filter(|(_, sc)| sc.requested && !sc.granted)
        .filter_map(|(id, _)| app.state.calls.iter().find(|c| c.id == *id))
        .map(|c| (c.id, app.state.name_of(&c.peer)))
        .collect();
    for (id, name) in asking {
        let question = YesNo {
            id: ViewportId::from_hash_of(("control-request", id)),
            title: t.control_request_title,
            size: [380.0, 150.0],
            max: [900.0, 200.0],
            yes: t.control_yes,
            no: t.control_no,
        };
        let answer = yes_no_window(ctx, pal, question, |ui| {
            ui.label(RichText::new(&name).family(theme::bold()).color(pal.ink));
            ui.label(RichText::new(t.control_request).color(pal.ink));
        });
        if let Some(yes) = answer {
            if let Some(sc) = app.state.share_control.get_mut(&id) {
                sc.requested = false;
            }
            app.emit(UiIntent::AnswerControl { call: id, yes });
        }
    }
}

/// The window that asks what to share before anything is captured (Windows, SR-112): the whole
/// desktop, each monitor, the windows of other programs; what the picked entry shows, "Share",
/// "Cancel"; closing it shares nothing.
fn share_confirm(app: &mut CommsUi, ctx: &egui::Context, pal: &Palette) {
    let Some(key) = app.share_confirm.as_ref().map(|a| a.key) else {
        return;
    };
    // The question holds only while the conversation can still be shared (signed in, the peer
    // or the meeting still there); otherwise it goes and nothing is shared.
    let Some(to) = app
        .state
        .conversation(key)
        .filter(|_| app.can_share_screen(key))
        .map(|c| window_title(app, c))
    else {
        app.answer_share_confirm(false);
        return;
    };
    let t = app.t;
    let question = YesNo {
        id: ViewportId::from_hash_of(("share-confirm", key.0)),
        title: t.share_confirm_title,
        size: [480.0, 420.0],
        max: [900.0, 800.0],
        yes: t.share_confirm_yes,
        no: t.share_confirm_no,
    };
    let Some(ask) = app.share_confirm.as_mut() else {
        return;
    };
    if let Some(yes) = yes_no_window(ctx, pal, question, |ui| {
        ui.label(
            RichText::new(format!("{} {to}", t.share_confirm_to))
                .family(theme::bold())
                .color(pal.ink),
        );
        ui.add_space(4.0);
        egui::ScrollArea::vertical()
            .max_height(ui.available_height() - 90.0)
            .auto_shrink([false, true])
            .show(ui, |ui| share_choices(ui, t, pal, ask));
        ui.add_space(4.0);
        let what = match ask.picked.and_then(|i| ask.choices.get(i)).map(|c| &c.kind) {
            Some(ShareKind::Desktop) => t.share_confirm,
            Some(ShareKind::Monitor { .. }) => t.share_confirm_monitor,
            Some(ShareKind::Window) => t.share_confirm_window,
            None => t.share_pick_none,
        };
        ui.label(RichText::new(what).color(pal.ink));
    }) {
        app.answer_share_confirm(yes);
    }
}

/// The picker's entries, under their headings: the desktop, the monitors, the windows.
fn share_choices(ui: &mut Ui, t: &crate::text::Texts, pal: &Palette, ask: &mut ShareAsk) {
    let mut heading = None;
    let mut monitor = 0;
    for (i, c) in ask.choices.iter().enumerate() {
        let (group, label) = match &c.kind {
            ShareKind::Desktop => (None, t.share_pick_desktop.to_string()),
            ShareKind::Monitor {
                width,
                height,
                primary,
            } => {
                monitor += 1;
                let mut l = format!("{} {monitor} · {width} × {height}", t.share_pick_monitor);
                for part in [
                    (!c.name.is_empty()).then_some(c.name.as_str()),
                    primary.then_some(t.share_pick_main),
                ]
                .into_iter()
                .flatten()
                {
                    l.push_str(" · ");
                    l.push_str(part);
                }
                (Some(t.share_pick_monitors), l)
            }
            ShareKind::Window => {
                // The program only where the title does not name it already.
                let named = c.program.is_empty()
                    || c.name.to_lowercase().contains(&c.program.to_lowercase());
                let label = if named {
                    c.name.clone()
                } else {
                    format!("{} – {}", c.name, c.program)
                };
                (Some(t.share_pick_windows), label)
            }
        };
        if let Some(g) = group.filter(|g| heading != Some(*g)) {
            heading = Some(g);
            ui.add_space(6.0);
            ui.label(RichText::new(g).family(theme::bold()).color(pal.muted));
        }
        ui.radio_value(&mut ask.picked, Some(i), label);
    }
}

/// A question in a window of its own, always on top.
struct YesNo {
    id: ViewportId,
    title: &'static str,
    size: [f32; 2],
    max: [f32; 2],
    yes: &'static str,
    no: &'static str,
}

/// Shows the question with its body and the two buttons; the answer, closing the window being
/// a no (as the Windows client's "No"), `None` while it waits.
fn yes_no_window(
    ctx: &egui::Context,
    pal: &Palette,
    q: YesNo,
    body: impl FnOnce(&mut Ui),
) -> Option<bool> {
    let builder = ViewportBuilder::default()
        .with_title(q.title)
        .with_inner_size(q.size)
        .with_window_level(egui::WindowLevel::AlwaysOnTop)
        .with_app_id("commscraft-connect");
    let mut answer = None;
    let closed = window(ctx, q.id, builder, q.title, q.size, q.max, |ui| {
        theme::apply(ui.ctx(), pal);
        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(pal.surface)
                    .inner_margin(Margin::same(12)),
            )
            .show(ui, |ui| {
                body(ui);
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if widgets::primary(ui, q.yes, true, pal).clicked() {
                        answer = Some(true);
                    }
                    if ui.button(q.no).clicked() {
                        answer = Some(false);
                    }
                });
            });
    });
    answer.or(closed.then_some(false))
}

/// A round button of the stage: filled circle, white symbol; `None` colour: the theme's.
fn round_button(
    ui: &mut Ui,
    icon: Icon,
    label: &str,
    fill: egui::Color32,
    enabled: bool,
    struck: bool,
) -> egui::Response {
    let size = egui::vec2(40.0, 40.0);
    let (rect, resp) = ui.allocate_exact_size(
        size,
        if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    let fill = if !enabled {
        fill.gamma_multiply(0.35)
    } else if resp.hovered() {
        fill.gamma_multiply(1.15)
    } else {
        fill
    };
    ui.painter().circle_filled(rect.center(), 20.0, fill);
    icons::draw(ui.painter(), rect.shrink(11.0), icon, egui::Color32::WHITE);
    if struck {
        ui.painter().line_segment(
            [
                rect.left_top() + egui::vec2(11.0, 11.0),
                rect.right_bottom() - egui::vec2(11.0, 11.0),
            ],
            egui::Stroke::new(2.0, egui::Color32::WHITE),
        );
    }
    let label = label.to_string();
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, &label));
    resp.on_hover_text(label)
}

/// The call controls menu of the stage: hold, transfer (a person, or another call's party),
/// dial pad – submenus, as nested pop-ups would close each other.
fn call_menu(
    app: &mut CommsUi,
    ui: &mut Ui,
    call: &Call,
    connected: bool,
    caps: &crate::model::Capabilities,
) {
    let t = app.t;
    let person = call.conference.is_none();
    if person
        && ui
            .add_enabled(
                connected && caps.hold.usable(),
                egui::Button::new(if call.held { t.resume } else { t.hold }),
            )
            .clicked()
    {
        app.emit(UiIntent::Hold {
            id: call.id,
            hold: !call.held,
        });
        ui.close();
    }
    if person {
        let others: Vec<(u32, String)> = app
            .state
            .calls
            .iter()
            .filter(|o| {
                o.id != call.id
                    && o.conference.is_none()
                    && matches!(o.state, CallState::Connected { .. })
            })
            .map(|o| (o.id, app.state.name_of(&o.peer)))
            .collect();
        ui.add_enabled_ui(connected && caps.transfer.usable(), |ui| {
            ui.menu_button(t.transfer, |ui| {
                if ui.button(t.transfer_to_person).clicked() {
                    app.new_chat = Some(NewChat {
                        text: String::new(),
                        purpose: AddressFor::Transfer(call.id),
                    });
                    app.focus_main();
                    ui.close();
                }
                for (target, name) in &others {
                    if ui
                        .button(format!("{} {name}", t.transfer_to_call))
                        .clicked()
                    {
                        app.emit(UiIntent::TransferToCall {
                            id: call.id,
                            target: *target,
                        });
                        ui.close();
                    }
                }
            });
        });
    }
    ui.add_enabled_ui(connected, |ui| {
        ui.menu_button(t.dial_pad, |ui| {
            egui::Grid::new(("dtmf-menu", call.id)).show(ui, |ui| {
                for row in [
                    ["1", "2", "3"],
                    ["4", "5", "6"],
                    ["7", "8", "9"],
                    ["*", "0", "#"],
                ] {
                    for k in row {
                        if ui.add_sized([40.0, 32.0], egui::Button::new(k)).clicked() {
                            app.emit(UiIntent::Dtmf {
                                id: call.id,
                                digits: k.to_string(),
                            });
                        }
                    }
                    ui.end_row();
                }
            });
        });
    });
}

/// The stage's buttons as in the Windows client: IM, microphone, hang up (red), and the call
/// controls (hold, transfer, dial pad).
fn stage_controls(
    app: &mut CommsUi,
    ui: &mut Ui,
    pal: &Palette,
    call: &Call,
    connected: bool,
    caps: &crate::model::Capabilities,
) {
    let t = app.t;
    let blue = pal.primary;
    let red = egui::Color32::from_rgb(0xd9, 0x2b, 0x2b);
    let light = egui::Color32::from_gray(225);
    let key = app.state.conversation_of_call(call);
    // As in the Windows client: the chat button outlined at the left; video, microphone,
    // present (blue) and hang up (red) in the middle; call controls and more outlined at the
    // right.
    let x0 = ui.cursor().min.x;
    let full = ui.available_width();
    ui.add_space(4.0);
    if let Some(key) = key {
        let hidden = app.im_hidden.contains(&key);
        if icons::round(ui, Icon::Chat, t.im_pane, 40.0, light, !hidden, true).clicked() {
            if hidden {
                app.im_hidden.remove(&key);
            } else {
                app.im_hidden.insert(key);
            }
        }
    }
    let screen = call.kind.is_screen();
    let middle_count = if screen { 1.0 } else { 4.0 };
    let middle = middle_count * 40.0 + (middle_count - 1.0) * ui.spacing().item_spacing.x;
    let used = ui.cursor().min.x - x0;
    ui.add_space(((full - middle) / 2.0 - used).max(8.0));
    if !screen {
        // As in the Windows client: video into a 1:1 audio call, or back to audio only (a
        // meeting's video is joined with the meeting).
        let video = call.kind == CallKind::Video && !matches!(call.video, VideoState::Failed(_));
        let one_to_one = call.conference.is_none();
        let cam = icons::round(
            ui,
            Icon::Camera,
            if video { t.stop_video } else { t.add_video },
            40.0,
            blue,
            true,
            connected && one_to_one && app.state.capabilities.video_call.usable(),
        )
        .on_disabled_hover_text(t.reason(crate::model::Reason::NotImplemented));
        if cam.clicked() {
            app.emit(UiIntent::CallVideo {
                id: call.id,
                on: !video,
            });
        }
        if round_button(
            ui,
            Icon::Mic,
            if call.muted { t.unmute } else { t.mute },
            blue,
            connected,
            call.muted,
        )
        .clicked()
        {
            app.emit(UiIntent::Mute {
                id: call.id,
                muted: !call.muted,
            });
        }
        let present = icons::round(ui, Icon::Screen, t.present, 40.0, blue, true, key.is_some());
        if let Some(key) = key {
            egui::Popup::menu(&present).show(|ui| present_menu(app, ui, key));
        }
    }
    let hang = match call.kind {
        CallKind::Screen => t.stop_viewing,
        CallKind::Sharing => t.stop_presenting,
        _ => t.hang_up,
    };
    if round_button(ui, Icon::HangUp, hang, red, true, false).clicked() {
        app.emit(UiIntent::HangUp { id: call.id });
    }
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        ui.add_space(4.0);
        if let Some(key) = key {
            let more = icons::round(ui, Icon::More, t.more_options, 40.0, light, false, true);
            egui::Popup::menu(&more).show(|ui| more_menu(app, ui, key));
        }
        if !screen {
            let b = icons::round(
                ui,
                Icon::Phone,
                t.call_controls,
                40.0,
                light,
                false,
                connected,
            );
            egui::Popup::menu(&b).show(|ui| call_menu(app, ui, call, connected, caps));
        }
    });
}

fn incoming_buttons(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, call: &Call) {
    let t = app.t;
    let caps = app.state.capabilities.clone();
    ui.horizontal(|ui| {
        if call.kind == CallKind::Screen {
            if ui
                .add_enabled(caps.video_call.usable(), egui::Button::new(t.view_screen))
                .clicked()
            {
                app.emit(UiIntent::ViewScreen { id: call.id });
            }
        } else {
            if widgets::primary(ui, t.answer, caps.audio_call.usable(), pal).clicked() {
                app.emit(UiIntent::AnswerCall { id: call.id });
            }
            if call.offers_video
                && ui
                    .add_enabled(caps.video_call.usable(), egui::Button::new(t.answer_video))
                    .clicked()
            {
                app.emit(UiIntent::AnswerVideo { id: call.id });
            }
        }
        if widgets::danger(ui, t.decline, pal).clicked() {
            app.emit(UiIntent::HangUp { id: call.id });
        }
    });
}

fn controls(
    app: &mut CommsUi,
    ui: &mut Ui,
    pal: &Palette,
    call: &Call,
    connected: bool,
    caps: &crate::model::Capabilities,
) {
    let t = app.t;
    ui.horizontal(|ui| {
        if !call.kind.is_screen() {
            if ui
                .add_enabled(
                    connected,
                    egui::Button::new(if call.muted { t.unmute } else { t.mute })
                        .selected(call.muted),
                )
                .clicked()
            {
                app.emit(UiIntent::Mute {
                    id: call.id,
                    muted: !call.muted,
                });
            }
            // Holding and transferring belong to calls with a person, not to a meeting's audio.
            let person = call.conference.is_none();
            if person
                && ui
                    .add_enabled(
                        connected && caps.hold.usable(),
                        egui::Button::new(if call.held { t.resume } else { t.hold })
                            .selected(call.held),
                    )
                    .clicked()
            {
                app.emit(UiIntent::Hold {
                    id: call.id,
                    hold: !call.held,
                });
            }
            if person {
                // To a person (unattended), or to the party of another call (attended: the
                // consultation call is replaced).
                let others: Vec<(u32, String)> = app
                    .state
                    .calls
                    .iter()
                    .filter(|o| {
                        o.id != call.id
                            && o.conference.is_none()
                            && matches!(o.state, CallState::Connected { .. })
                    })
                    .map(|o| (o.id, app.state.name_of(&o.peer)))
                    .collect();
                let b = ui.add_enabled(
                    connected && caps.transfer.usable(),
                    egui::Button::new(t.transfer),
                );
                egui::Popup::menu(&b).show(|ui| {
                    if ui.button(t.transfer_to_person).clicked() {
                        app.new_chat = Some(NewChat {
                            text: String::new(),
                            purpose: AddressFor::Transfer(call.id),
                        });
                        app.focus_main();
                        ui.close();
                    }
                    for (target, name) in &others {
                        if ui
                            .button(format!("{} {name}", t.transfer_to_call))
                            .clicked()
                        {
                            app.emit(UiIntent::TransferToCall {
                                id: call.id,
                                target: *target,
                            });
                            ui.close();
                        }
                    }
                });
            }
            let pad = ui.add_enabled(connected, egui::Button::new(t.dial_pad));
            egui::Popup::menu(&pad).show(|ui| {
                egui::Grid::new(("dtmf", call.id)).show(ui, |ui| {
                    for row in [
                        ["1", "2", "3"],
                        ["4", "5", "6"],
                        ["7", "8", "9"],
                        ["*", "0", "#"],
                    ] {
                        for k in row {
                            if ui.add_sized([40.0, 32.0], egui::Button::new(k)).clicked() {
                                app.emit(UiIntent::Dtmf {
                                    id: call.id,
                                    digits: k.to_string(),
                                });
                            }
                        }
                        ui.end_row();
                    }
                });
            });
        }
    });
    // The call window has its own hang-up button; the stage's menu does not need one.
    if app.state.conversation_of_call(call).is_none() {
        ui.add_space(12.0);
        let label = match call.kind {
            CallKind::Screen => t.stop_viewing,
            CallKind::Sharing => t.stop_presenting,
            _ => t.hang_up,
        };
        if widgets::danger(ui, label, pal).clicked() {
            app.emit(UiIntent::HangUp { id: call.id });
        }
    }
}

/// Incoming calls, invitations and new messages, stacked in one small window.
fn notifications(app: &mut CommsUi, ctx: &egui::Context, pal: &Palette) {
    if app.system_notifications {
        return;
    }
    let t = app.t;
    let quiet = app.quiet_for_messages();
    let calls: Vec<Call> = app
        .state
        .calls
        .iter()
        .filter(|c| c.state == CallState::Incoming)
        .cloned()
        .collect();
    let invitations = app.state.invitations.clone();
    let messages: Vec<(ConvKey, String, String)> = app
        .state
        .conversations
        .iter()
        .filter(|c| {
            !quiet
                && c.unread > 0
                && !app.windows.contains(&Win::Conv(c.key))
                && !app.toasts_seen.contains(&(c.key, c.messages.len()))
        })
        .map(|c| {
            (
                c.key,
                c.title.clone(),
                c.last_text().map(|m| m.text.clone()).unwrap_or_default(),
            )
        })
        .collect();
    if calls.is_empty() && invitations.is_empty() && messages.is_empty() {
        return;
    }
    let builder = ViewportBuilder::default()
        .with_title(t.notifications.to_string())
        .with_inner_size([
            340.0,
            60.0 + 90.0 * (calls.len() + invitations.len() + messages.len()).min(4) as f32,
        ])
        .with_window_level(egui::WindowLevel::AlwaysOnTop)
        .with_app_id("commscraft-connect");
    let title = t.notifications.to_string();
    window(
        ctx,
        ViewportId::from_hash_of("notify"),
        builder,
        &title,
        [340.0, 300.0],
        [1000.0, 520.0],
        |ui| {
            theme::apply(ui.ctx(), pal);
            egui::CentralPanel::default()
                .frame(
                    Frame::new()
                        .fill(pal.surface)
                        .inner_margin(Margin::same(10)),
                )
                .show(ui, |ui| {
                    for c in &calls {
                        let name = app.state.name_of(&c.peer);
                        let what = match c.kind {
                            CallKind::Screen => t.screen_offered,
                            _ if c.offers_video => t.incoming_video_call,
                            _ => t.incoming_call,
                        };
                        ui.label(RichText::new(&name).family(theme::bold()).color(pal.ink));
                        ui.label(RichText::new(what).color(pal.muted));
                        // RE-72 / AE-38: meant for someone else, or a delegate calling for
                        // someone.
                        if let Some(a) = &c.acting_for {
                            let text = format!("{} {}", t.call_acting_for, app.state.name_of(a));
                            ui.label(RichText::new(text).color(pal.muted));
                        } else if let Some(m) = &c.meant_for {
                            let text = format!("{} {}", t.call_meant_for, app.state.name_of(m));
                            ui.label(RichText::new(text).color(pal.muted));
                        }
                        incoming_buttons(app, ui, pal, c);
                        ui.separator();
                    }
                    for (i, inv) in invitations.iter().enumerate() {
                        ui.label(
                            RichText::new(app.state.name_of(&inv.from))
                                .family(theme::bold())
                                .color(pal.ink),
                        );
                        ui.label(RichText::new(t.invites_to_meeting).color(pal.muted));
                        ui.horizontal(|ui| {
                            if widgets::primary(ui, t.join, true, pal).clicked() {
                                app.emit(UiIntent::AcceptInvitation { index: i });
                            }
                            if ui.button(t.decline).clicked() {
                                app.emit(UiIntent::DeclineInvitation { index: i });
                            }
                        });
                        ui.separator();
                    }
                    for (k, title, text) in &messages {
                        ui.label(RichText::new(title).family(theme::bold()).color(pal.ink));
                        widgets::ellipsis(ui, RichText::new(text).color(pal.muted));
                        ui.horizontal(|ui| {
                            if widgets::primary(ui, t.open, true, pal).clicked() {
                                app.select_conversation(*k);
                            }
                            if ui.button(t.ignore).clicked() {
                                let n = app.state.conversation(*k).map_or(0, |c| c.messages.len());
                                app.toasts_seen.insert((*k, n));
                            }
                        });
                        ui.separator();
                    }
                });
        },
    );
}

fn about(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    egui::CentralPanel::default()
        .frame(
            Frame::new()
                .fill(pal.surface)
                .inner_margin(Margin::same(16)),
        )
        .show(ui, |ui| {
            ui.label(
                RichText::new("CommSCraft Connect")
                    .size(theme::text::HEADING)
                    .family(theme::bold())
                    .color(pal.ink),
            );
            ui.label(format!("{} {}", app.t.version, env!("CARGO_PKG_VERSION")));
            ui.label(RichText::new(app.t.about_body).color(pal.muted));
        });
}

/// The contact card as in the Windows client: picture, name and state, buttons for IM, call,
/// video and e-mail, then the sections Contact, Organisation and Membership; *More* holds the
/// rest of the contact menu. It sits beside the main window (where the desktop lets windows be
/// placed).
pub(crate) fn card(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    let Some(uri) = app.card.clone() else {
        return;
    };
    card_of(app, ui, pal, uri);
}

/// The contact card of `uri` (the card window, and the modern layout's panels).
pub(crate) fn card_of(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, uri: String) {
    let t = app.t;
    let c = app.state.contacts.get(&uri).cloned();
    let caps = app.state.capabilities.clone();
    let idle = app.state.active_call().is_none();
    egui::CentralPanel::default()
        .frame(
            Frame::new()
                .fill(pal.surface)
                .inner_margin(Margin::same(16)),
        )
        .show(ui, |ui| {
            let name = c
                .as_ref()
                .map_or_else(|| app.state.name_of(&uri), |c| c.display_name().to_string());
            let address = uri.trim_start_matches("sip:").to_string();
            ui.horizontal(|ui| {
                app.avatar(
                    ui,
                    Some(uri.as_str()),
                    &name,
                    64.0,
                    c.as_ref().map(|c| c.presence),
                    pal,
                );
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(&name)
                            .size(theme::text::NAME + 2.0)
                            .family(theme::bold())
                            .color(pal.ink),
                    );
                    if let Some(c) = &c {
                        // Under the name as in the Windows client: the function; the status
                        // follows under "Contact".
                        if !c.title.is_empty() {
                            ui.label(RichText::new(&c.title).color(pal.muted));
                        }
                        if let Some(l) = app.state.location_of(&c.uri) {
                            ui.label(RichText::new(l).size(theme::text::SMALL).color(pal.muted));
                        }
                        if !c.note.is_empty() {
                            ui.label(RichText::new(&c.note).italics().color(pal.muted));
                        }
                    }
                });
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if bar_button(ui, t, pal, Icon::Chat, t.send_im, &caps.chat, false).clicked() {
                    app.chat_with(&uri);
                }
                let call_gate = if idle {
                    caps.audio_call.clone()
                } else {
                    Gate::Unavailable(crate::model::Reason::NotImplemented)
                };
                if bar_button(ui, t, pal, Icon::Phone, t.call, &call_gate, false).clicked() {
                    app.call(&uri, false);
                }
                let video_gate = if idle {
                    caps.video_call.clone()
                } else {
                    Gate::Unavailable(crate::model::Reason::NotImplemented)
                };
                if bar_button(ui, t, pal, Icon::Camera, t.video_call, &video_gate, false).clicked()
                {
                    app.call(&uri, true);
                }
                // The sign-in address doubles as the mail address, as the Windows client uses it.
                let mail = address.clone();
                if icons::button(
                    ui,
                    Icon::Mail,
                    t.send_email,
                    30.0,
                    false,
                    true,
                    pal.muted,
                    pal.primary,
                )
                .on_hover_text(t.send_email)
                .clicked()
                {
                    app.emit(UiIntent::SendEmail { address: mail });
                }
                let more = bar_button(
                    ui,
                    t,
                    pal,
                    Icon::More,
                    t.more_options,
                    &Gate::Available,
                    false,
                );
                egui::Popup::menu(&more)
                    .show(|ui| crate::views::main_window::contact_menu(app, ui, &uri));
            });
            ui.separator();
            // A section as in the Windows client: its heading always, its rows, or a note that
            // there is nothing (`empty`); without a heading nothing is shown for no rows.
            let section = |ui: &mut Ui, title: &str, rows: &[(&str, &str)], empty: &str| {
                let none = rows.iter().all(|(_, v)| v.is_empty());
                if none && title.is_empty() {
                    return;
                }
                ui.add_space(4.0);
                if !title.is_empty() {
                    ui.label(
                        RichText::new(title)
                            .size(theme::text::NAME + 1.0)
                            .color(pal.ink),
                    );
                }
                if none {
                    ui.label(RichText::new(empty).color(pal.muted));
                }
                for (label, v) in rows.iter().filter(|(_, v)| !v.is_empty()) {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(*label).color(pal.muted));
                        ui.add(egui::Label::new(RichText::new(*v).color(pal.ink)).wrap());
                    });
                }
            };
            let (title, department, company, phone, group) =
                c.as_ref().map_or_else(Default::default, |c| {
                    (
                        c.title.clone(),
                        c.department.clone(),
                        c.company.clone(),
                        c.phone.clone(),
                        c.group.clone(),
                    )
                });
            // The status with its length where the Windows client shows one ("Offline (1 hour)").
            let state = c
                .as_ref()
                .map(|c| {
                    let since = app
                        .state
                        .last_active
                        .get(&c.uri.to_ascii_lowercase())
                        .copied();
                    t.presence_since(c.presence, since, app.now)
                })
                .unwrap_or_default();
            // As in the Windows client: "Contact" with the status (its symbol) and the e-mail
            // address as a link, then the further details.
            ui.add_space(6.0);
            ui.label(
                RichText::new(t.card_contact)
                    .size(theme::text::NAME + 1.0)
                    .color(pal.ink),
            );
            if let Some(k) = &c {
                ui.horizontal(|ui| {
                    let (r, _) =
                        ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
                    crate::views::main_window::status_symbol(ui, r, k.presence, pal);
                    ui.label(RichText::new(&state).color(pal.ink));
                });
                {
                    ui.horizontal(|ui| {
                        let (r, _) =
                            ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
                        icons::draw(ui.painter(), r, Icon::Mail, pal.muted);
                        if ui
                            .add(
                                egui::Button::new(RichText::new(&address).color(pal.primary))
                                    .frame(false),
                            )
                            .clicked()
                        {
                            app.emit(UiIntent::SendEmail {
                                address: address.clone(),
                            });
                        }
                    });
                }
            }
            section(ui, "", &[(t.phone_label, &phone)], "");
            ui.separator();
            section(
                ui,
                t.card_organisation,
                &[
                    (t.function, &title),
                    (t.department, &department),
                    (t.company, &company),
                ],
                t.card_no_organisation,
            );
            ui.separator();
            section(
                ui,
                t.card_membership,
                &[(t.card_group, &group)],
                t.card_no_groups,
            );
        });
}
