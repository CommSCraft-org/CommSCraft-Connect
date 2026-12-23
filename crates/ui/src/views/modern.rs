//! The modern layout ("Modernes Layout", the owner's UI package v2), chosen in the options next
//! to the default window structure of the Windows client. One window: a top bar (brand, search,
//! profile with status, location, note and the main menu), a rail on the left (chats, contacts,
//! calls, meetings, chat rooms where the server offers them, settings at the bottom), a list
//! panel, the main panel and a context panel on the right, and the status bar.
//!
//! It draws the same building blocks as the default interface, so every function is reachable
//! in both: what opens a window there (a conversation, a call, the contact card, the options)
//! is shown in the main panel here ([`CommsUi::open_window`] routes it). Telephony stays hidden,
//! as in the default interface; there is no alarm or escalation feature.

use crate::app::{CommsUi, RailLabels, UiIntent, Win};
use crate::model::{CallDirection, Connection, View};
use crate::theme::{self, size, Palette};
use crate::views::icons::{self, Icon};
use crate::views::{conv_window, main_window, meetings, shell};
use crate::widgets;
use egui::{Align, CornerRadius, Frame, Layout, Margin, RichText, Sense, Stroke, Ui, Vec2};

/// Draws the modern layout (signed in).
pub fn show(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    shell::statusbar(app, ui, pal);
    topbar(app, ui, pal);
    rail(app, ui, pal);
    list_panel(app, ui, pal);
    if context_visible(app) {
        context_panel(app, ui, pal);
    }
    main_panel(app, ui, pal);
}

/// The context panel: beside a 1:1 conversation the other person's card (a group conversation
/// shows its participants itself); only in a wide enough window, and it can be hidden by hand.
fn context_visible(app: &CommsUi) -> bool {
    app.prefs.context_open
        && app.window_width >= size::CONTEXT_MIN_WINDOW
        && context_peer(app).is_some()
}

/// The person of the open 1:1 conversation, while the chats are shown.
fn context_peer(app: &CommsUi) -> Option<String> {
    if app.view != View::Chats {
        return None;
    }
    app.selected_conv
        .and_then(|k| app.state.conversation(k))
        .and_then(|c| c.peer.clone())
}

fn topbar(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    egui::Panel::top("modern-top")
        .exact_size(size::TOPBAR)
        .frame(
            Frame::new()
                .fill(pal.surface)
                .inner_margin(Margin::symmetric(20, 10))
                .stroke(Stroke::new(1.0, pal.border)),
        )
        .show(ui, |ui| {
            ui.horizontal_centered(|ui| {
                brand(app, ui, pal);
                let w = ui.available_width();
                let search_w = (w - 360.0).clamp(240.0, 560.0);
                ui.add_space(((w - search_w) / 2.0 - 220.0).max(16.0));
                search_box(app, ui, pal, search_w);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    profile(app, ui, pal);
                });
            });
        });
}

fn brand(app: &CommsUi, ui: &mut Ui, pal: &Palette) {
    match &app.logo {
        Some(tex) => {
            ui.add(egui::Image::new((tex.id(), Vec2::splat(38.0))).alt_text("CommSCraft Connect"));
        }
        None => {
            let (r, _) = ui.allocate_exact_size(Vec2::splat(38.0), Sense::hover());
            ui.painter()
                .rect_filled(r, CornerRadius::same(9), pal.primary_soft);
        }
    }
    ui.vertical(|ui| {
        ui.add_space(2.0);
        ui.label(
            RichText::new("CommSCraft Connect")
                .size(20.0)
                .family(theme::bold())
                .color(pal.ink),
        );
        ui.label(
            RichText::new(app.t.tagline)
                .size(10.0)
                .color(pal.muted)
                .family(theme::bold()),
        );
    });
}

/// The central search: people in the contact list and the directory (the contacts view shows
/// the results with their source), as the default interface's search field.
fn search_box(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, width: f32) {
    Frame::new()
        .fill(pal.surface_subtle)
        .stroke(Stroke::new(1.0, pal.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(10, 4))
        .show(ui, |ui| {
            ui.set_width(width);
            ui.horizontal(|ui| {
                let (rect, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                icons::draw(ui.painter(), rect, Icon::Search, pal.muted);
                let before = app.search.clone();
                let edit = egui::TextEdit::singleline(&mut app.search)
                    .hint_text(app.t.find_someone)
                    .frame(Frame::NONE)
                    .char_limit(128)
                    .desired_width(width - 90.0);
                let r = ui.add(edit);
                if app.focus_search {
                    r.request_focus();
                    app.focus_search = false;
                }
                r.widget_info(|| {
                    egui::WidgetInfo::labeled(egui::Role::TextInput, true, app.t.field_search)
                });
                app.nav.region(r.rect.expand(4.0), r.id);
                // Typing searches people: the results are in the contacts view. Where the search
                // started is kept for Escape.
                if before.is_empty() && !app.search.is_empty() {
                    app.search_return = (app.view != View::Contacts).then_some(app.view);
                }
                if app.search != before && !app.search.is_empty() {
                    app.set_view(View::Contacts);
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(app.t.search_shortcut)
                            .size(theme::text::SMALL)
                            .color(pal.muted),
                    );
                });
            });
        });
}

/// The own picture, name and status; a click opens the status, location, note and main menu.
fn profile(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    let t = app.t;
    let name = if app.state.me.name.is_empty() {
        app.state.me.uri.trim_start_matches("sip:").to_string()
    } else {
        app.state.me.name.clone()
    };
    let presence = app.state.me.presence;
    let online = app.state.connection.is_online() || app.demo;
    let r = ui
        .scope(|ui| {
            let uri = app.state.me.uri.clone();
            app.avatar(
                ui,
                Some(uri.as_str()),
                &name,
                38.0,
                online.then_some(presence),
                pal,
            )
        })
        .response
        .interact(Sense::click())
        .on_hover_text(t.main_menu);
    ui.vertical(|ui| {
        ui.add_space(4.0);
        ui.with_layout(Layout::top_down(Align::Max), |ui| {
            ui.label(RichText::new(&name).family(theme::bold()).color(pal.ink));
            ui.label(
                RichText::new(t.connection_short(&app.state.connection, app.demo))
                    .size(theme::text::SMALL)
                    .color(pal.muted),
            );
        });
    });
    egui::Popup::menu(&r).show(|ui| {
        ui.set_min_width(300.0);
        // The personal note, as on the default interface's coloured band.
        Frame::new()
            .fill(pal.primary)
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::symmetric(10, 8))
            .show(ui, |ui| main_window::note_band(app, ui, pal));
        ui.add_space(4.0);
        ui.menu_button(t.my_status, |ui| main_window::status_menu(app, ui));
        ui.menu_button(t.opt_location, |ui| {
            main_window::location_menu(app, ui, pal)
        });
        ui.separator();
        main_window::main_menu(app, ui);
    });
}

/// Keeps a column width the user dragged (stored once the pointer is let go, so neither the
/// drag nor a narrow window writes the preferences each frame).
fn keep_width(app: &mut CommsUi, ui: &Ui, width: f32, list: bool) {
    let (stored, default, range) = if list {
        (app.prefs.list_width, size::LIST, crate::app::LIST_WIDTH)
    } else {
        (
            app.prefs.context_width,
            size::CONTEXT,
            crate::app::CONTEXT_WIDTH,
        )
    };
    let released = ui.input(|i| i.pointer.any_released());
    if !released || (width - stored.unwrap_or(default)).abs() < 1.0 {
        return;
    }
    let width = Some(width.clamp(*range.start(), *range.end()).round());
    if list {
        app.prefs.list_width = width;
    } else {
        app.prefs.context_width = width;
    }
    app.emit(UiIntent::PrefsChanged);
}

/// The rail: the views, settings at the bottom. Badges count what waits (unread messages and
/// missed calls, invitations).
fn rail(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    let t = app.t;
    let width = if app.prefs.rail_labels == RailLabels::Icons {
        size::RAIL_ICONS
    } else {
        size::RAIL
    };
    egui::Panel::left("modern-rail")
        .exact_size(width)
        .resizable(false)
        .frame(
            Frame::new()
                .fill(pal.navigation_bg)
                .inner_margin(Margin::symmetric(6, 12))
                .stroke(Stroke::new(1.0, pal.border)),
        )
        .show(ui, |ui| {
            let missed = app
                .state
                .call_history
                .iter()
                .filter(|r| r.direction == CallDirection::Missed)
                .count();
            let rooms = app.state.capabilities.persistent_chat.usable();
            if !rooms && app.view == View::Rooms {
                app.set_view(View::Chats);
            }
            ui.vertical_centered(|ui| {
                let mut items = vec![
                    (
                        View::Chats,
                        Icon::Chat,
                        t.rail_chats,
                        app.state.unread_total(),
                    ),
                    (View::Contacts, Icon::Person, t.tab_contacts, 0),
                    (View::Calls, Icon::Clock, t.calls_view, missed),
                    (
                        View::Meetings,
                        Icon::Calendar,
                        t.tab_meetings,
                        app.state.invitations.len(),
                    ),
                ];
                if rooms {
                    items.push((View::Rooms, Icon::People, t.filter_rooms, 0));
                }
                for (view, icon, label, badge) in items {
                    rail_item(app, ui, pal, view, icon, label, badge);
                }
            });
            ui.with_layout(Layout::bottom_up(Align::Center), |ui| {
                rail_item(app, ui, pal, View::Settings, Icon::Gear, t.options_title, 0);
            });
        });
}

#[allow(clippy::too_many_arguments)]
fn rail_item(
    app: &mut CommsUi,
    ui: &mut Ui,
    pal: &Palette,
    view: View,
    icon: Icon,
    label: &str,
    badge: usize,
) {
    let chosen = app.view == view;
    let mode = app.prefs.rail_labels;
    let item = match mode {
        RailLabels::Icons => Vec2::new(56.0, 50.0),
        RailLabels::IconsText => Vec2::new(80.0, 62.0),
        RailLabels::Text => Vec2::new(80.0, 36.0),
    };
    let (rect, r) = ui.allocate_exact_size(item, Sense::click());
    if chosen {
        ui.painter().rect_filled(
            rect,
            CornerRadius::same(theme::size::RADIUS),
            pal.primary_soft,
        );
    } else if r.hovered() {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(theme::size::RADIUS), pal.surface);
    }
    let colour = if chosen { pal.primary } else { pal.muted };
    let text_colour = if chosen { pal.primary } else { pal.ink };
    // Icons only: the icon in the middle; with names: the icon above the name; names only: the
    // name in the middle (a little larger).
    let icon_rect = match mode {
        RailLabels::Icons => egui::Rect::from_center_size(rect.center(), Vec2::splat(26.0)),
        RailLabels::IconsText => {
            egui::Rect::from_center_size(rect.center() - Vec2::new(0.0, 9.0), Vec2::splat(24.0))
        }
        // No icon; the badge goes to the item's upper right corner.
        RailLabels::Text => egui::Rect::from_center_size(
            rect.right_top() + Vec2::new(-14.0, 12.0),
            Vec2::splat(12.0),
        ),
    };
    if mode != RailLabels::Text {
        icons::draw(ui.painter(), icon_rect, icon, colour);
    }
    match mode {
        RailLabels::Icons => {}
        RailLabels::IconsText => {
            ui.painter().text(
                rect.center() + Vec2::new(0.0, 16.0),
                egui::Align2::CENTER_CENTER,
                label,
                egui::FontId::proportional(theme::text::SMALL),
                text_colour,
            );
        }
        RailLabels::Text => {
            ui.painter().text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                label,
                egui::FontId::proportional(theme::text::BODY),
                text_colour,
            );
        }
    }
    if badge > 0 {
        let at = icon_rect.right_top() + Vec2::new(2.0, 2.0);
        ui.painter().circle_filled(at, 8.0, pal.error);
        ui.painter().text(
            at,
            egui::Align2::CENTER_CENTER,
            badge.min(99).to_string(),
            egui::FontId::proportional(10.0),
            pal.on_primary,
        );
    }
    let r = r.on_hover_text(label);
    if chosen {
        app.nav.region(ui.clip_rect(), r.id);
    }
    r.widget_info(|| egui::WidgetInfo::selected(egui::Role::Button, true, chosen, label));
    if r.clicked() {
        if view == View::Settings {
            app.open_window(Win::Options);
        } else {
            app.set_view(view);
        }
    }
    ui.add_space(4.0);
}

/// The second column: what the chosen view lists (the default interface's tab contents).
fn list_panel(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    // The settings and the meetings (with their buttons and calendar) take the wide main panel.
    if matches!(app.view, View::Settings | View::Meetings) {
        return;
    }
    let t = app.t;
    let shown = egui::Panel::left(("modern-list", app.columns_reset))
        .default_size(app.prefs.list_width.unwrap_or(size::LIST))
        .size_range(crate::app::LIST_WIDTH)
        .resizable(true)
        .frame(
            Frame::new()
                .fill(pal.surface)
                .inner_margin(Margin::symmetric(10, 10))
                .stroke(Stroke::new(1.0, pal.border)),
        )
        .show(ui, |ui| {
            // The device and call settings of the default interface's footer.
            main_window::footer(app, ui, pal);
            let title = match app.view {
                View::Chats => t.tab_conversations,
                View::Contacts => t.tab_contacts,
                View::Calls => t.calls_view,
                View::Meetings => t.tab_meetings,
                View::Rooms => t.filter_rooms,
                View::Settings => t.options_title,
            };
            ui.label(
                RichText::new(title)
                    .size(theme::text::PANEL_TITLE)
                    .family(theme::bold())
                    .color(pal.ink),
            );
            ui.add_space(6.0);
            main_window::alert(app, ui, pal);
            match app.view {
                View::Chats => main_window::conversations(app, ui, pal),
                View::Contacts => main_window::contacts(app, ui, pal),
                View::Calls => call_list(app, ui, pal),
                View::Meetings => {}
                View::Rooms => main_window::rooms(app, ui, pal),
                View::Settings => {}
            }
        });
    keep_width(app, ui, shown.response.rect.width(), true);
}

/// The calls of the call history, newest first (calls to contacts only: no telephony).
fn call_list(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    let records: Vec<_> = app.state.call_history.iter().rev().cloned().collect();
    if records.is_empty() {
        ui.label(RichText::new(app.t.no_calls).color(pal.muted));
        return;
    }
    egui::ScrollArea::vertical()
        .id_salt("modern-calls")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            app.nav.begin_list("calls");
            for r in &records {
                main_window::call_row(app, ui, pal, r);
            }
            app.nav.end_list();
        });
}

/// The right column: the card of the person in the open 1:1 conversation.
fn context_panel(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    let Some(peer) = context_peer(app) else {
        return;
    };
    let shown = egui::Panel::right(("modern-context", app.columns_reset))
        .default_size(app.prefs.context_width.unwrap_or(size::CONTEXT))
        .size_range(crate::app::CONTEXT_WIDTH)
        .resizable(true)
        .frame(
            Frame::new()
                .fill(pal.surface)
                .stroke(Stroke::new(1.0, pal.border)),
        )
        .show(ui, |ui| {
            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                if icons::button(
                    ui,
                    Icon::Close,
                    app.t.hide_context,
                    18.0,
                    false,
                    true,
                    pal.muted,
                    pal.primary,
                )
                .on_hover_text(app.t.hide_context)
                .clicked()
                {
                    app.prefs.context_open = false;
                    app.emit(UiIntent::PrefsChanged);
                }
            });
            conv_window::card_of(app, ui, pal, peer);
        });
    keep_width(app, ui, shown.response.rect.width(), false);
}

/// The main panel: the chosen conversation (with its call), the settings, or what to do next.
fn main_panel(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    let t = app.t;
    egui::CentralPanel::default()
        .frame(Frame::new().fill(pal.surface_subtle))
        .show(ui, |ui| {
            if app.view == View::Settings {
                if !app.windows.contains(&Win::Options) {
                    app.windows.push(Win::Options);
                }
                crate::views::options::show(app, ui, pal);
                return;
            }
            if app.view == View::Meetings {
                Frame::new()
                    .inner_margin(Margin::symmetric(24, 16))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(t.tab_meetings)
                                .size(theme::text::PANEL_TITLE)
                                .family(theme::bold())
                                .color(pal.ink),
                        );
                        ui.add_space(8.0);
                        main_window::alert(app, ui, pal);
                        meetings::list(app, ui, pal);
                    });
                return;
            }
            // The chosen contact's card (one click in the list).
            if app.view == View::Contacts && app.card.is_some() {
                conv_window::card(app, ui, pal);
                return;
            }
            let conv = app
                .selected_conv
                .filter(|k| app.state.conversation(*k).is_some());
            match conv {
                Some(key) if app.view != View::Contacts || app.card.is_none() => {
                    conversation_head(app, ui, pal, key);
                    conv_window::conversation(app, ui, pal, key);
                }
                _ => {
                    // A call without a conversation (as the default interface's call window).
                    let call = app.windows.iter().find_map(|w| match w {
                        Win::Call(id) => Some(*id),
                        _ => None,
                    });
                    if let Some(id) = call {
                        conv_window::call(app, ui, pal, id);
                        return;
                    }
                    empty_state(app, ui, pal, t.modern_empty);
                }
            }
        });
}

/// The open conversation's title row: the other open conversations as tabs, closing.
fn conversation_head(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, key: crate::model::ConvKey) {
    let open: Vec<crate::model::ConvKey> = app
        .windows
        .iter()
        .filter_map(|w| match w {
            Win::Conv(k) if app.state.conversation(*k).is_some() => Some(*k),
            _ => None,
        })
        .collect();
    egui::Panel::top("modern-conv-head")
        .frame(
            Frame::new()
                .fill(pal.surface)
                .inner_margin(Margin::symmetric(12, 6))
                .stroke(Stroke::new(1.0, pal.border)),
        )
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                egui::ScrollArea::horizontal()
                    .id_salt("modern-open-convs")
                    .max_width(ui.available_width() - 40.0)
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            for k in &open {
                                let Some(c) = app.state.conversation(*k) else {
                                    continue;
                                };
                                let label = if c.unread > 0 {
                                    format!("{} ({})", c.title, c.unread)
                                } else {
                                    c.title.clone()
                                };
                                if ui.selectable_label(*k == key, label).clicked() {
                                    app.select_conversation(*k);
                                }
                            }
                        });
                    });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if icons::button(
                        ui,
                        Icon::Close,
                        app.t.close,
                        18.0,
                        false,
                        true,
                        pal.muted,
                        pal.primary,
                    )
                    .on_hover_text(app.t.close)
                    .clicked()
                    {
                        app.close_window(Win::Conv(key));
                    }
                });
            });
        });
}

fn empty_state(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, text: &str) {
    ui.vertical_centered(|ui| {
        ui.add_space(ui.available_height() / 3.0);
        ui.label(
            RichText::new(text)
                .size(theme::text::PANEL_TITLE)
                .color(pal.muted),
        );
        ui.add_space(12.0);
        if app.state.capabilities.chat.usable()
            && widgets::primary(ui, app.t.new_conversation, true, pal).clicked()
        {
            app.new_chat = Some(crate::app::NewChat::default());
        }
        if matches!(app.state.connection, Connection::Disconnected(_)) {
            ui.label(RichText::new(app.t.status_disconnected).color(pal.warning));
        }
    });
}
