//! The main window: a narrow window with the user's presence on top, four tabs (contacts,
//! conversations, phone, meetings), the options menu and a footer. Conversations open in windows
//! of their own ([`crate::views::conv_window`]).

use crate::app::{CommsUi, ContactsView, ConvFilter, MainTab, UiIntent};
use crate::model::{CallDirection, Connection, Contact, ConvKey, NoticeKind, Presence};
use crate::theme::{self, Palette};
use crate::views::icons::{self, Icon};
use crate::widgets;
use egui::{Align, CornerRadius, Frame, Layout, Margin, RichText, Sense, Stroke, Ui, Vec2};

/// The presences a user can choose (the session publishes them).
/// Conversations pinned at most (MCE-06).
pub const MAX_PINNED: usize = 50;

pub const CHOOSABLE: [Presence; 7] = [
    Presence::Available,
    Presence::Busy,
    Presence::DoNotDisturb,
    Presence::BeRightBack,
    Presence::OffWork,
    Presence::Away,
    Presence::Offline,
];

pub fn show(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    footer(app, ui, pal);
    // As in the Windows client: the personal note on a coloured band at the top, the own
    // picture, name, status below it, the tabs on a white row with the chosen one as a tile.
    egui::Panel::top("main-note")
        .frame(
            Frame::new()
                .fill(pal.primary)
                .inner_margin(Margin::symmetric(12, 10)),
        )
        .show(ui, |ui| note_band(app, ui, pal));
    egui::Panel::top("main-head")
        .frame(
            Frame::new()
                .fill(pal.surface_subtle)
                .inner_margin(Margin::symmetric(10, 8)),
        )
        .show(ui, |ui| header(app, ui, pal));
    egui::Panel::top("main-tabs")
        .frame(
            Frame::new()
                .fill(pal.surface)
                .inner_margin(Margin::symmetric(0, 0))
                .stroke(Stroke::new(1.0, pal.border)),
        )
        .show(ui, |ui| tabs(app, ui, pal));
    alert(app, ui, pal);
    egui::CentralPanel::default()
        .frame(
            Frame::new()
                .fill(pal.surface)
                .inner_margin(Margin::symmetric(8, 6)),
        )
        .show(ui, |ui| match app.tab {
            MainTab::Contacts => contacts(app, ui, pal),
            MainTab::Conversations => conversations(app, ui, pal),
            MainTab::Meetings => crate::views::meetings::list(app, ui, pal),
            MainTab::Rooms => rooms(app, ui, pal),
        });
}

/// The personal note on the coloured band: published when the field is left; a note set
/// elsewhere comes into the field.
pub(crate) fn note_band(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    let t = app.t;
    // The personal note: published when the field is left or Enter is pressed; a note set
    // elsewhere (another endpoint, the last session) comes into the field.
    if app.state.me.note != app.seen_note {
        app.seen_note = app.state.me.note.clone();
        app.note = app.seen_note.clone();
        app.published_note = app.seen_note.clone();
    }
    ui.horizontal(|ui| {
        let edit = egui::TextEdit::singleline(&mut app.note)
            .hint_text(RichText::new(t.note_hint).color(pal.on_primary.gamma_multiply(0.8)))
            .text_color(pal.on_primary)
            .char_limit(512)
            .frame(Frame::NONE)
            .desired_width(ui.available_width());
        let usable = app.state.capabilities.presence.usable();
        let r = ui.add_enabled(usable, edit);
        // Screen readers name the field like its hint.
        r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::TextInput, usable, t.note_hint));
        app.nav.region(ui.clip_rect(), r.id);
        if r.lost_focus() && app.note != app.published_note {
            app.published_note = app.note.clone();
            app.emit(UiIntent::SetNote(app.note.trim().to_string()));
        }
    });
}

fn header(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    let t = app.t;
    let online = app.state.connection.is_online() || app.demo;
    ui.horizontal(|ui| {
        let name = if app.state.me.name.is_empty() {
            app.state.me.uri.trim_start_matches("sip:").to_string()
        } else {
            app.state.me.name.clone()
        };
        let presence = app.state.me.presence;
        let me = app.state.me.uri.clone();
        app.avatar(
            ui,
            Some(me.as_str()),
            &name,
            44.0,
            online.then_some(presence),
            pal,
        );
        ui.vertical(|ui| {
            // Name, status and location close together, as in the Windows client (I-26).
            ui.spacing_mut().item_spacing.y = 1.0;
            ui.label(
                RichText::new(&name)
                    .size(theme::text::NAME + 1.0)
                    .color(pal.ink),
            );
            let r = icons::menu_text(
                ui,
                RichText::new(t.presence(presence)).color(pal.ink),
                pal.muted,
            );
            let r = r.on_hover_text(t.change_status);
            app.nav.region(ui.clip_rect(), r.id);
            egui::Popup::menu(&r).show(|ui| status_menu(app, ui));
            // The location below the status, as in the Windows client ("Set Your Location").
            location_menu(app, ui, pal);
            // The connection only while it is not simply signed in (problems go to the
            // footer's warnings).
            if app.demo || !matches!(app.state.connection, Connection::Connected) {
                ui.label(
                    RichText::new(t.connection_short(&app.state.connection, app.demo))
                        .size(theme::text::SMALL)
                        .color(pal.muted),
                );
            }
        });
    });
}

/// The location menu: the location set (or "Set your location"), a field for a new one, the
/// last ones used and "clear".
pub(crate) fn location_menu(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    let t = app.t;
    let usable = app.state.capabilities.presence.usable() || app.demo;
    let shown = if app.prefs.location.is_empty() {
        t.set_location.to_string()
    } else {
        app.prefs.location.clone()
    };
    let r = icons::menu_text(
        ui,
        RichText::new(shown)
            .size(theme::text::SMALL)
            .color(pal.muted),
        pal.muted,
    )
    .on_hover_text(t.set_location);
    let id = r.id.with("location-field");
    egui::Popup::menu(&r)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .show(|ui| {
            ui.set_min_width(240.0);
            let mut text: String = ui
                .data_mut(|d| d.get_temp(id))
                .unwrap_or_else(|| app.prefs.location.clone());
            let field = ui.add_enabled(
                usable,
                egui::TextEdit::singleline(&mut text)
                    .hint_text(t.set_location)
                    .char_limit(256)
                    .desired_width(240.0),
            );
            let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let mut chosen: Option<String> = None;
            if enter {
                chosen = Some(text.trim().to_string());
            }
            for l in app.prefs.recent_locations.clone() {
                let on = l == app.prefs.location;
                if ui
                    .add_enabled(usable, egui::Button::selectable(on, l.as_str()))
                    .clicked()
                {
                    chosen = Some(l);
                }
            }
            if !app.prefs.location.is_empty()
                && ui
                    .add_enabled(usable, egui::Button::new(t.clear_location))
                    .clicked()
            {
                chosen = Some(String::new());
            }
            ui.separator();
            // As in the Windows client's menu: whether the others see it.
            let mut show = app.prefs.show_location;
            if ui
                .add_enabled(usable, egui::Checkbox::new(&mut show, t.show_location))
                .changed()
            {
                app.emit(UiIntent::ShowLocation(show));
            }
            match chosen {
                Some(l) => {
                    ui.data_mut(|d| d.remove::<String>(id));
                    app.emit(UiIntent::SetLocation(l));
                    ui.close();
                }
                None => {
                    ui.data_mut(|d| d.insert_temp(id, text));
                }
            }
        });
}

/// The status menu: the presences, reset, sign out and quit.
pub fn status_menu(app: &mut CommsUi, ui: &mut Ui) {
    let t = app.t;
    ui.set_min_width(200.0);
    let usable = app.state.capabilities.presence.usable();
    let pal = app.palette();
    for p in CHOOSABLE {
        let selected = app.state.me.presence == p;
        // As in the Windows client: the status symbol in its colour before each entry.
        let clicked = ui
            .horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::splat(14.0), Sense::hover());
                status_symbol(ui, r, p, &pal);
                ui.add_enabled(
                    usable,
                    egui::Button::selectable(
                        selected,
                        match p {
                            Presence::Away => t.appear_away,
                            Presence::Offline => t.appear_offline,
                            _ => t.presence(p),
                        },
                    ),
                )
                .clicked()
            })
            .inner;
        if clicked {
            app.emit(UiIntent::SetPresence(p));
            // As in the Windows client a choice closes the menu.
            ui.close();
        }
    }
    // The entries without a symbol start where the status names do, as in the Windows client.
    let indented = |ui: &mut Ui, enabled: bool, text: &str| {
        ui.horizontal(|ui| {
            ui.add_space(14.0 + ui.spacing().item_spacing.x);
            ui.add_enabled(enabled, egui::Button::new(text)).clicked()
        })
        .inner
    };
    // Back to the state the server works out from activity and calendar.
    if indented(ui, usable, t.reset_status) {
        app.emit(UiIntent::ResetStatus);
        ui.close();
    }
    ui.separator();
    if indented(ui, true, t.sign_out) {
        app.emit(UiIntent::SignOut);
    }
    if indented(ui, true, t.quit) {
        app.emit(UiIntent::Quit);
    }
}

/// A status symbol as the Windows client draws them: a filled circle in the status colour;
/// available with a check, do not disturb with a bar, away and be right back with a clock hand.
pub(crate) fn status_symbol(ui: &Ui, rect: egui::Rect, p: Presence, pal: &Palette) {
    let c = rect.center();
    let r = rect.width().min(rect.height()) / 2.0 - 0.5;
    let painter = ui.painter();
    painter.circle_filled(c, r, widgets::presence_colour(p, pal));
    let white = Stroke::new(1.6, pal.on_primary);
    match p {
        Presence::Available => {
            painter.line_segment(
                [
                    c + Vec2::new(-r * 0.45, 0.0),
                    c + Vec2::new(-r * 0.1, r * 0.4),
                ],
                white,
            );
            painter.line_segment(
                [
                    c + Vec2::new(-r * 0.1, r * 0.4),
                    c + Vec2::new(r * 0.5, -r * 0.35),
                ],
                white,
            );
        }
        Presence::DoNotDisturb => {
            painter.line_segment(
                [c + Vec2::new(-r * 0.5, 0.0), c + Vec2::new(r * 0.5, 0.0)],
                white,
            );
        }
        Presence::Away | Presence::BeRightBack | Presence::OffWork | Presence::Inactive => {
            painter.line_segment([c, c + Vec2::new(0.0, -r * 0.55)], white);
            painter.line_segment([c, c + Vec2::new(r * 0.4, r * 0.2)], white);
        }
        _ => {}
    }
}

fn tabs(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    let t = app.t;
    let missed = app
        .state
        .call_history
        .iter()
        .filter(|r| r.direction == CallDirection::Missed)
        .count()
        + app.state.unread_total();
    ui.horizontal(|ui| {
        for (tab, icon, label, badge) in [
            // The number of new people who added the user, as the Windows client shows it.
            (
                MainTab::Contacts,
                Icon::Person,
                t.tab_contacts,
                app.state.subscribers.len(),
            ),
            (
                MainTab::Conversations,
                Icon::Clock,
                t.tab_conversations,
                missed,
            ),
            (
                MainTab::Meetings,
                Icon::Calendar,
                t.tab_meetings,
                app.state.invitations.len(),
            ),
        ] {
            let chosen = app.tab == tab;
            let r = tab_tile(ui, pal, chosen, |ui| {
                icons::button(
                    ui,
                    icon,
                    label,
                    44.0,
                    false,
                    true,
                    if chosen { pal.primary } else { pal.muted },
                    pal.primary,
                )
            })
            .on_hover_text(label);
            if chosen {
                app.nav.region(ui.clip_rect(), r.id);
            }
            if badge > 0 {
                let c = r.rect.right_top() + Vec2::new(-8.0, 8.0);
                ui.painter().circle_filled(c, 8.0, pal.error);
                ui.painter().text(
                    c,
                    egui::Align2::CENTER_CENTER,
                    badge.min(99).to_string(),
                    egui::FontId::proportional(9.5),
                    pal.on_primary,
                );
            }
            if r.clicked() {
                app.tab = tab;
            }
        }
        // Chat rooms: a tab of their own where the server offers persistent chat.
        let rooms = app.state.capabilities.persistent_chat.clone();
        if rooms.usable() {
            let chosen = app.tab == MainTab::Rooms;
            let r = tab_tile(ui, pal, chosen, |ui| {
                icons::button(
                    ui,
                    Icon::Chat,
                    t.filter_rooms,
                    44.0,
                    false,
                    true,
                    if chosen { pal.primary } else { pal.muted },
                    pal.primary,
                )
            })
            .on_hover_text(t.filter_rooms);
            if r.clicked() {
                app.tab = MainTab::Rooms;
            }
        } else if app.tab == MainTab::Rooms {
            app.tab = MainTab::Contacts;
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let menu = icons::button(
                ui,
                Icon::ChevronDown,
                t.main_menu,
                22.0,
                false,
                true,
                pal.muted,
                pal.primary,
            )
            .on_hover_text(t.main_menu);
            egui::Popup::menu(&menu).show(|ui| main_menu(app, ui));
            let gear = icons::button(
                ui,
                Icon::Gear,
                t.options,
                34.0,
                false,
                true,
                pal.muted,
                pal.primary,
            )
            .on_hover_text(t.options);
            if gear.clicked() {
                app.open_options(0);
            }
        });
    });
}

/// The main menu: file, meeting, tools, help.
pub fn main_menu(app: &mut CommsUi, ui: &mut Ui) {
    let t = app.t;
    ui.set_min_width(200.0);
    ui.menu_button(t.menu_file, |ui| {
        if ui.button(t.sign_out).clicked() {
            app.emit(UiIntent::SignOut);
        }
        ui.menu_button(t.my_status, |ui| status_menu(app, ui));
        if ui.button(t.view_history).clicked() {
            app.tab = MainTab::Conversations;
            ui.close();
        }
        ui.separator();
        if ui.button(t.close_window).clicked() {
            app.emit(UiIntent::Minimize);
        }
        if ui.button(t.quit).clicked() {
            app.emit(UiIntent::Quit);
        }
    });
    let meet = app.state.capabilities.group_chat.clone();
    if ui
        .add_enabled(meet.usable(), egui::Button::new(t.meet_now))
        .clicked()
    {
        app.emit(UiIntent::StartGroup { invite: Vec::new() });
        ui.close();
    }
    ui.menu_button(t.menu_tools, |ui| {
        let mut top = app.prefs.always_on_top;
        if ui.checkbox(&mut top, t.always_on_top).changed() {
            app.prefs.always_on_top = top;
            app.emit(UiIntent::PrefsChanged);
        }
        ui.separator();
        if ui.button(t.audio_device_settings).clicked() {
            app.open_options(crate::views::options::AUDIO);
            ui.close();
        }
        if ui.button(t.video_device_settings).clicked() {
            app.open_options(crate::views::options::VIDEO);
            ui.close();
        }
        if ui.button(t.options).clicked() {
            app.open_options(0);
            ui.close();
        }
    });
    ui.menu_button(t.menu_help, |ui| {
        if ui.button(t.about).clicked() {
            app.open_window(crate::app::Win::About);
            ui.close();
        }
    });
}

/// The newest warning or error, until the user closes it.
pub(crate) fn alert(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    let Some(n) = app
        .state
        .notices
        .iter()
        .rev()
        .find(|n| n.kind != NoticeKind::Info)
        .filter(|n| n.at > app.dismissed_alert)
        .cloned()
    else {
        return;
    };
    egui::Panel::top("main-alert")
        .frame(
            Frame::new()
                .fill(pal.surface.lerp_to_gamma(pal.warning, 0.2))
                .inner_margin(Margin::symmetric(10, 6)),
        )
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let w = ui.available_width() - 28.0;
                ui.allocate_ui(Vec2::new(w, 0.0), |ui| {
                    ui.label(
                        RichText::new(&n.text)
                            .size(theme::text::SMALL)
                            .color(pal.ink),
                    );
                });
                if crate::views::icons::button(
                    ui,
                    crate::views::icons::Icon::Close,
                    app.t.close_alert,
                    18.0,
                    false,
                    true,
                    pal.muted,
                    pal.primary,
                )
                .on_hover_text(app.t.close_alert)
                .clicked()
                {
                    app.dismissed_alert = n.at;
                }
            });
        });
}

/// How long the footer shows the newest notice, in seconds.
const NOTICE_SHOWN: u64 = 60;

pub(crate) fn footer(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    let t = app.t;
    egui::Panel::bottom("main-foot")
        .exact_size(30.0)
        .frame(
            Frame::new()
                .fill(pal.surface_subtle)
                .inner_margin(Margin::symmetric(10, 4))
                .stroke(Stroke::new(1.0, pal.border)),
        )
        .show(ui, |ui| {
            ui.horizontal_centered(|ui| {
                let r = icons::button(
                    ui,
                    Icon::Speaker,
                    t.audio_device_settings,
                    22.0,
                    false,
                    true,
                    pal.muted,
                    pal.primary,
                )
                .on_hover_text(t.audio_device_settings);
                // As the Windows client's device button: the speaker and microphone to choose at
                // once (for CommSCraft only), and the audio settings (I-26).
                egui::Popup::menu(&r).show(|ui| {
                    ui.set_min_width(260.0);
                    ui.label(RichText::new(t.select_primary_device).family(theme::bold()));
                    let devices = app.audio_devices.clone();
                    let mut changed = false;
                    for (label, capture) in [(t.opt_speaker, false), (t.opt_microphone, true)] {
                        ui.label(
                            RichText::new(label)
                                .size(theme::text::SMALL)
                                .color(pal.muted),
                        );
                        let value = if capture {
                            &mut app.prefs.mic_device
                        } else {
                            &mut app.prefs.audio_device
                        };
                        changed |= ui
                            .selectable_value(value, String::new(), t.audio_default)
                            .clicked();
                        for d in devices
                            .iter()
                            .filter(|d| if capture { d.capture } else { d.playback })
                        {
                            changed |= ui
                                .selectable_value(value, d.name.clone(), &d.label)
                                .clicked();
                        }
                        ui.separator();
                    }
                    if changed {
                        app.emit(UiIntent::PrefsChanged);
                    }
                    if ui.button(t.audio_device_settings).clicked() {
                        app.open_options(crate::views::options::AUDIO);
                        ui.close();
                    }
                });
                // The state of the connection, in words, where it is not simply connected.
                let state = if app.demo {
                    Some((pal.warning, t.status_demo.to_string()))
                } else {
                    match &app.state.connection {
                        Connection::Degraded(why) => {
                            Some((pal.warning, format!("{} – {why}", t.status_degraded)))
                        }
                        Connection::Disconnected(why) => {
                            Some((pal.error, format!("{} – {why}", t.status_disconnected)))
                        }
                        Connection::Reconnecting { why, in_secs, .. } => {
                            Some((pal.warning, t.reconnecting_status(why, *in_secs)))
                        }
                        _ => None,
                    }
                };
                if let Some((c, text)) = state {
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
                    ui.painter().circle_filled(r.center(), 4.0, c);
                    widgets::ellipsis(
                        ui,
                        RichText::new(text).size(theme::text::SMALL).color(pal.ink),
                    );
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if matches!(app.state.connection, Connection::Disconnected(_))
                        && !app.demo
                        && ui.small_button(t.sign_in_again).clicked()
                    {
                        app.emit(UiIntent::SignOut);
                    }
                    // As in the Windows client: a warnings button at the right, while there are
                    // notices, that lists them; the newest shows next to it for a minute.
                    if app.state.notices.is_empty() {
                        return;
                    }
                    let warn = icons::button(
                        ui,
                        Icon::Warning,
                        t.notices_title,
                        22.0,
                        false,
                        true,
                        if app.state.notices.is_empty() {
                            pal.muted
                        } else {
                            pal.ink
                        },
                        pal.primary,
                    )
                    .on_hover_text(t.notices_title);
                    egui::Popup::menu(&warn).show(|ui| {
                        if app.state.notices.is_empty() {
                            ui.label(RichText::new(t.no_notices).color(pal.muted));
                        }
                        for n in app.state.notices.iter().rev().take(12) {
                            ui.label(
                                RichText::new(&n.text)
                                    .size(theme::text::SMALL)
                                    .color(pal.ink),
                            );
                        }
                    });
                    let recent = app
                        .state
                        .notices
                        .back()
                        .filter(|n| app.now.saturating_sub(n.at) <= NOTICE_SHOWN);
                    if let Some(n) = recent {
                        widgets::ellipsis(
                            ui,
                            RichText::new(&n.text)
                                .size(theme::text::SMALL)
                                .color(pal.muted),
                        );
                    }
                });
            });
        });
}

fn search_field(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, hint: &str) {
    Frame::new()
        .stroke(Stroke::new(1.0, pal.border))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let edit = egui::TextEdit::singleline(&mut app.search)
                    .hint_text(hint)
                    .frame(Frame::NONE)
                    .char_limit(128)
                    .desired_width(ui.available_width() - 24.0);
                let r = ui.add(edit);
                if app.focus_search {
                    r.request_focus();
                    app.focus_search = false;
                }
                r.widget_info(|| {
                    egui::WidgetInfo::labeled(egui::Role::TextInput, true, app.t.field_search)
                });
                app.nav.region(r.rect.expand(4.0), r.id);
                let (rect, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                icons::draw(ui.painter(), rect, Icon::Search, pal.muted);
            });
        });
}

/// The Windows client's selection mark: a light tile behind the chosen tab, no underline.
fn tab_tile(
    ui: &mut Ui,
    pal: &Palette,
    chosen: bool,
    add: impl FnOnce(&mut Ui) -> egui::Response,
) -> egui::Response {
    let under = ui.painter().add(egui::Shape::Noop);
    let r = add(ui);
    if chosen {
        let tile = r.rect.expand2(Vec2::new(14.0, 6.0));
        ui.painter().set(
            under,
            egui::Shape::rect_filled(tile, 0.0, pal.surface_subtle),
        );
    }
    r
}

/// View tabs (GROUPS, STATUS, …): upper-case words, the chosen one on a tile.
pub(crate) fn sub_tabs<T: Copy + PartialEq>(
    ui: &mut Ui,
    pal: &Palette,
    current: &mut T,
    items: &[(T, &str)],
) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 14.0;
        for (v, label) in items {
            let selected = *current == *v;
            let text = RichText::new(label.to_uppercase())
                .size(theme::text::SMALL)
                .color(pal.ink);
            let r = tab_tile(ui, pal, selected, |ui| {
                ui.add(egui::Button::new(text).frame(false))
            });
            if r.clicked() {
                *current = *v;
            }
        }
    });
}

pub(crate) fn contacts(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    let t = app.t;
    // As in the Windows client: the search across the whole width, the add button at the right
    // of the view tabs.
    if !app.prefs.modern_layout {
        search_field(app, ui, pal, t.find_someone);
    }
    ui.add_space(4.0);
    if !app.search.trim().is_empty() {
        if app.prefs.modern_layout {
            egui::ScrollArea::vertical()
                .id_salt("search")
                .auto_shrink([false, false])
                .show(ui, |ui| crate::views::search::results(app, ui, pal));
        } else {
            crate::views::search::people(app, ui, pal);
        }
        return;
    }
    let mut view = app.contacts_view;
    ui.horizontal(|ui| {
        sub_tabs(
            ui,
            pal,
            &mut view,
            &[
                (ContactsView::Groups, t.contacts_groups),
                (ContactsView::Status, t.contacts_status),
                (ContactsView::Relationships, t.contacts_relationships),
                (ContactsView::New, t.contacts_new),
            ],
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            add_contact_button(app, ui, pal);
        });
    });
    app.contacts_view = view;
    ui.add_space(4.0);
    let mut all: Vec<Contact> = app.state.contacts.values().cloned().collect();
    // Alphabetically as in an address book (issue #224): case and accents do not decide.
    let by_name = |a: &Contact, b: &Contact| {
        crate::format::sort_key(a.display_name())
            .cmp(&crate::format::sort_key(b.display_name()))
            .then_with(|| a.uri.cmp(&b.uri))
    };
    if app.prefs.sort_by_availability {
        all.sort_by(|a, b| a.presence.cmp(&b.presence).then_with(|| by_name(a, b)));
    } else {
        all.sort_by(by_name);
    }
    // The note under an empty group, in the views that group by a property (status, relationship).
    let mut empty_hint: std::collections::BTreeMap<String, &str> = Default::default();
    let groups: Vec<(String, Vec<Contact>)> = match app.contacts_view {
        ContactsView::Groups => {
            let mut out: Vec<(String, Vec<Contact>)> = Vec::new();
            // The people whose calls the user manages come first, as in the Windows client
            // (I-26); a contact among them shows its contact-list entry.
            if !app.state.delegators.is_empty() {
                let bosses: Vec<Contact> = app
                    .state
                    .delegators
                    .iter()
                    .map(|d| {
                        all.iter()
                            .find(|c| c.uri.eq_ignore_ascii_case(&d.uri))
                            .cloned()
                            .unwrap_or_else(|| d.clone())
                    })
                    .collect();
                out.push((t.delegators.to_string(), bosses));
            }
            if app.prefs.favorites_group {
                let favs: Vec<Contact> = all
                    .iter()
                    .filter(|c| app.prefs.favorites.contains(&c.uri) || c.pinned)
                    .cloned()
                    .collect();
                out.push((t.favorites.to_string(), favs));
            }
            let mut by_group: std::collections::BTreeMap<String, Vec<Contact>> = Default::default();
            let away = |p: Presence| {
                matches!(
                    p,
                    Presence::Away
                        | Presence::BeRightBack
                        | Presence::Inactive
                        | Presence::OffWork
                        | Presence::Offline
                        | Presence::Unknown
                )
            };
            let mut absent = Vec::new();
            // "Other contacts" are those in no group of their own, as in the Windows client
            // (I-26); a contact in a named group is not listed there again.
            let mut others = Vec::new();
            for c in &all {
                if app.prefs.away_group && away(c.presence) {
                    absent.push(c.clone());
                    continue;
                }
                let mut named: Vec<&String> = std::iter::once(&c.group)
                    .chain(c.more_groups.iter())
                    .filter(|g| !g.is_empty())
                    .collect();
                named.dedup();
                if named.is_empty() {
                    others.push(c.clone());
                }
                for g in named {
                    let list = by_group.entry(g.clone()).or_default();
                    if !list.iter().any(|k| k.uri == c.uri) {
                        list.push(c.clone());
                    }
                }
            }
            // Empty groups of the server are shown too, with a note (as the Windows client).
            for g in &app.state.groups {
                if !by_group.contains_key(g) {
                    empty_hint.insert(g.clone(), t.group_empty_hint);
                    by_group.insert(g.clone(), Vec::new());
                }
            }
            if !others.is_empty() {
                out.push((t.other_contacts.to_string(), others));
            }
            // The owner's rule: favorites and other contacts stay on top, all other groups follow
            // alphabetically – the distribution groups by their names among them (case and
            // accents do not decide, as for contacts). Character by character: unit names nest
            // ("LA1" holds "LA11"), so "LA11" follows "LA1".
            let mut named: Vec<(String, Vec<Contact>)> = by_group.into_iter().collect();
            for g in &app.state.distribution {
                named.push((format!("{DIST}{}", g.email), Vec::new()));
            }
            let shown = |n: &str| match n.strip_prefix(DIST) {
                Some(email) => app
                    .state
                    .distribution
                    .iter()
                    .find(|g| g.email == email)
                    .map_or_else(|| email.to_string(), |g| g.name.clone()),
                None => n.to_string(),
            };
            named.sort_by(|(a, _), (b, _)| {
                crate::format::sort_key(&shown(a))
                    .cmp(&crate::format::sort_key(&shown(b)))
                    .then_with(|| a.cmp(b))
            });
            // The user's own order (dragged, issue #243) before the server's.
            crate::order::apply(&mut named, &app.prefs.group_order, |(n, _)| n.as_str());
            out.extend(named);
            if app.prefs.away_group {
                out.push((t.status_away_offline.to_string(), absent));
            }
            // The contacts in the user's own order (sorting by status leaves it to the status).
            if !app.prefs.sort_by_availability {
                for (name, members) in &mut out {
                    if let Some(order) = app.prefs.contact_order.get(name.as_str()) {
                        crate::order::apply(members, order, |c| c.uri.as_str());
                    }
                }
            }
            out
        }
        ContactsView::Status => {
            // As the Windows client groups them (observed in the lab): online (signed in and
            // not away – available, busy, in a call, do not disturb), away, unknown and
            // unavailable (signed out).
            // (heading, note when empty, who belongs there)
            type StatusGroup<'a> = (&'a str, &'a str, fn(Presence) -> bool);
            let groups: [StatusGroup; 4] = [
                (t.status_group_online, t.status_none_online, |p| {
                    matches!(
                        p,
                        Presence::Available
                            | Presence::Busy
                            | Presence::InACall
                            | Presence::DoNotDisturb
                    )
                }),
                (t.status_group_away, t.status_none_away, |p| {
                    matches!(
                        p,
                        Presence::Away
                            | Presence::BeRightBack
                            | Presence::Inactive
                            | Presence::OffWork
                    )
                }),
                (t.status_group_unknown, t.status_none_unknown, |p| {
                    p == Presence::Unknown
                }),
                (t.status_group_unavailable, t.status_none_unavailable, |p| {
                    p == Presence::Offline
                }),
            ];
            let mut out: Vec<(String, Vec<Contact>)> = Vec::new();
            for (label, none, f) in groups {
                empty_hint.insert(label.to_string(), none);
                out.push((
                    label.to_string(),
                    all.iter().filter(|c| f(c.presence)).cloned().collect(),
                ));
            }
            out
        }
        ContactsView::New => {
            subscribers(app, ui, pal);
            return;
        }
        ContactsView::Relationships => {
            // The five access levels in the Windows client's order, each with the contacts the
            // user put there; contacts without a set relationship are not listed (as observed).
            use crate::model::Relation as R;
            let mut out: Vec<(String, Vec<Contact>)> = Vec::new();
            for (r, label) in [
                (R::Family, t.rel_family),
                (R::Workgroup, t.rel_workgroup),
                (R::Colleagues, t.rel_colleagues),
                (R::External, t.rel_external),
                (R::Blocked, t.rel_blocked),
            ] {
                empty_hint.insert(label.to_string(), t.rel_none);
                out.push((
                    label.to_string(),
                    all.iter()
                        .filter(|c| {
                            app.state.relations.get(&crate::model::relation_key(&c.uri)) == Some(&r)
                        })
                        .cloned()
                        .collect(),
                ));
            }
            out
        }
    };
    egui::ScrollArea::vertical()
        .id_salt("contacts")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            app.nav.begin_list("contacts");
            if all.is_empty() && app.state.distribution.is_empty() {
                ui.label(RichText::new(t.no_contacts).color(pal.muted));
            }
            // Groups and contacts can be dragged in the group view (issue #243): a group before
            // another, a contact before another of its group, or onto another group (moved
            // there on the server, as in the Windows client).
            let grouped = app.contacts_view == ContactsView::Groups;
            let fixed = [
                t.delegators.to_string(),
                t.favorites.to_string(),
                t.status_away_offline.to_string(),
                t.other_contacts.to_string(),
            ];
            let shown_groups: Vec<String> = groups
                .iter()
                .map(|(n, _)| n.clone())
                .filter(|n| !fixed.contains(n) && !n.starts_with(DIST))
                .collect();
            let mut placed = std::collections::BTreeSet::new();
            for (name, members) in groups {
                // A distribution group at its place in the server's order.
                if let Some(email) = name.strip_prefix(DIST) {
                    if let Some(g) = app.state.distribution.iter().find(|g| g.email == email) {
                        let g = g.clone();
                        placed.insert(g.email.clone());
                        dist_group(app, ui, pal, &g);
                    }
                    continue;
                }
                let open = !app.prefs.collapsed.contains(&name);
                // A hairline over each group heading, as the Windows client separates them.
                let top = ui.cursor().min.y;
                ui.painter()
                    .hline(ui.max_rect().x_range(), top, Stroke::new(1.0, pal.border));
                ui.add_space(2.0);
                // The Windows client counts the members of the own groups only, not of the
                // favourites, the status and the relationship sections.
                let head = if grouped && name != t.favorites {
                    format!("{} ({})", name.to_uppercase(), members.len())
                } else {
                    name.to_uppercase()
                };
                let movable = grouped && !fixed.contains(&name);
                let row_key = format!("g:{name}");
                let base = if movable {
                    Sense::click_and_drag()
                } else {
                    Sense::click()
                };
                let sense = app.nav.sense(&row_key, base);
                let header = ui
                    .horizontal(|ui| {
                        let (rect, _) = ui.allocate_exact_size(Vec2::splat(12.0), Sense::hover());
                        group_triangle(ui, rect, open, pal);
                        ui.add(
                            egui::Button::new(
                                RichText::new(head).size(theme::text::SMALL).color(pal.ink),
                            )
                            .frame(false)
                            .sense(sense),
                        )
                    })
                    .inner;
                app.nav.row(ui, &row_key, &header);
                if header.clicked() || toggled_by_arrow(ui, &header, open) {
                    if open {
                        app.prefs.collapsed.insert(name.clone());
                    } else {
                        app.prefs.collapsed.remove(&name);
                    }
                    app.emit(UiIntent::PrefsChanged);
                }
                if movable && header.drag_started() {
                    header.dnd_set_drag_payload(Dragged::Group(name.clone()));
                }
                if grouped && header.dnd_hover_payload::<Dragged>().is_some() {
                    drop_line(ui, header.rect, pal);
                }
                if let Some(d) = header.dnd_release_payload::<Dragged>() {
                    match &*d {
                        Dragged::Group(g) if movable && *g != name => {
                            app.prefs.group_order = crate::order::moved(
                                &app.prefs.group_order,
                                &shown_groups,
                                g,
                                Some(&name),
                                crate::order::MAX_GROUPS,
                            );
                            app.emit(UiIntent::PrefsChanged);
                        }
                        Dragged::Contact { uri, group }
                            if *group != name && app.state.groups.contains(&name) =>
                        {
                            app.emit(UiIntent::MoveContact {
                                uri: uri.clone(),
                                group: name.clone(),
                            });
                        }
                        // Onto its own group's heading: to the top of the group.
                        Dragged::Contact { uri, group } if *group == name => {
                            let uris: Vec<String> = members.iter().map(|c| c.uri.clone()).collect();
                            let old = app
                                .prefs
                                .contact_order
                                .get(&name)
                                .cloned()
                                .unwrap_or_default();
                            let first = uris.first().cloned();
                            let new = crate::order::moved(
                                &old,
                                &uris,
                                uri,
                                first.as_deref(),
                                crate::order::MAX_CONTACTS,
                            );
                            app.prefs.contact_order.insert(name.clone(), new);
                            app.emit(UiIntent::PrefsChanged);
                        }
                        _ => {}
                    }
                }
                if app.state.groups.contains(&name) {
                    group_menu(app, &header, &name, members.is_empty());
                }
                if open && members.is_empty() {
                    if let Some(hint) = empty_hint.get(&name) {
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            ui.add_space(20.0);
                            ui.label(RichText::new(*hint).color(pal.muted));
                        });
                        ui.add_space(4.0);
                    }
                }
                if open {
                    let uris: Vec<String> = members.iter().map(|c| c.uri.clone()).collect();
                    for c in members {
                        let row = contact_row(app, ui, pal, &c);
                        if !grouped {
                            continue;
                        }
                        if row.drag_started() {
                            row.dnd_set_drag_payload(Dragged::Contact {
                                uri: c.uri.clone(),
                                group: name.clone(),
                            });
                        }
                        if row.dnd_hover_payload::<Dragged>().is_some() {
                            drop_line(ui, row.rect, pal);
                        }
                        let Some(d) = row.dnd_release_payload::<Dragged>() else {
                            continue;
                        };
                        match &*d {
                            Dragged::Contact { uri, group } if *group == name && *uri != c.uri => {
                                let old = app
                                    .prefs
                                    .contact_order
                                    .get(&name)
                                    .cloned()
                                    .unwrap_or_default();
                                let total: usize = app
                                    .prefs
                                    .contact_order
                                    .iter()
                                    .filter(|(g, _)| **g != name)
                                    .map(|(_, v)| v.len())
                                    .sum();
                                let room = crate::order::MAX_CONTACTS.saturating_sub(total);
                                let new = crate::order::moved(&old, &uris, uri, Some(&c.uri), room);
                                app.prefs.contact_order.insert(name.clone(), new);
                                app.emit(UiIntent::PrefsChanged);
                            }
                            Dragged::Contact { uri, group }
                                if *group != name && app.state.groups.contains(&name) =>
                            {
                                app.emit(UiIntent::MoveContact {
                                    uri: uri.clone(),
                                    group: name.clone(),
                                });
                            }
                            _ => {}
                        }
                    }
                }
                ui.add_space(4.0);
            }
            if app.contacts_view == ContactsView::Groups {
                for g in app.state.distribution.clone() {
                    if !placed.contains(&g.email) {
                        dist_group(app, ui, pal, &g);
                    }
                }
            }
            app.nav.end_list();
        });
}

/// The add button of the contact list and its menu, as the Windows client's: someone in the
/// organisation (through the search), someone outside it (by address), a new group, the display
/// options.
fn add_contact_button(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    let t = app.t;
    let can_edit = app.state.capabilities.presence.usable();
    let add = icons::button(
        ui,
        Icon::AddPerson,
        t.add_contact,
        30.0,
        false,
        can_edit,
        pal.muted,
        pal.primary,
    )
    .on_hover_text(t.add_contact);
    // As the Windows client's add menu: someone in the organisation (found through the
    // search, added from its result), someone outside it (by address), a new group, the
    // display options of the contact list.
    egui::Popup::menu(&add).show(|ui| {
        if ui
            .add_enabled(can_edit, egui::Button::new(t.add_in_organisation))
            .clicked()
        {
            app.focus_search = true;
            app.tab = crate::app::MainTab::Contacts;
            ui.close();
        }
        ui.add_enabled_ui(can_edit, |ui| {
            ui.menu_button(t.add_outside_organisation, |ui| {
                if ui.button(t.add_by_address).clicked() {
                    app.new_chat = Some(crate::app::NewChat {
                        text: String::new(),
                        purpose: crate::app::AddressFor::AddContact,
                    });
                    ui.close();
                }
            });
        });
        if ui
            .add_enabled(can_edit, egui::Button::new(t.new_group_dots))
            .clicked()
        {
            app.group_dialog = Some((None, String::new()));
            ui.close();
        }
        ui.separator();
        if ui.button(t.display_options).clicked() {
            app.options_page = 2;
            app.open_window(crate::app::Win::Options);
            ui.close();
        }
    });
}

/// The row of a contact known by address (from the contact list or a search).
pub fn contact_row_of(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, uri: &str) {
    let c = app.state.contacts.get(uri).cloned().or_else(|| {
        app.state
            .search_results
            .iter()
            .find(|c| c.uri == uri)
            .cloned()
    });
    if let Some(c) = c {
        contact_row(app, ui, pal, &c);
    }
}

fn contact_row(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, c: &Contact) -> egui::Response {
    contact_row_with(app, ui, pal, c, contact_menu)
}

/// A contact row with the given context menu.
fn contact_row_with(
    app: &mut CommsUi,
    ui: &mut Ui,
    pal: &Palette,
    c: &Contact,
    menu: fn(&mut CommsUi, &mut Ui, &str),
) -> egui::Response {
    let t = app.t;
    let two_lines = !app.prefs.compact_contacts;
    // Rows and photos a little larger, as the Windows client's (I-26).
    let h = if two_lines { 56.0 } else { 28.0 };
    let row_key = format!("c:{}", c.uri);
    let sense = app.nav.sense(&row_key, Sense::click_and_drag());
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), h), sense);
    app.nav.row(ui, &row_key, &resp);
    if resp.hovered() {
        ui.painter().rect_filled(rect, 4.0, pal.surface_subtle);
    }
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect.shrink2(Vec2::new(4.0, 2.0)))
            .layout(Layout::left_to_right(Align::Center)),
    );
    // The texts are not selectable, so a click or right-click on the name reaches the row (its
    // menu and the double-click open anywhere on it, as in the Windows client).
    child.style_mut().interaction.selectable_labels = false;
    app.avatar(
        &mut child,
        Some(c.uri.as_str()),
        c.display_name(),
        if two_lines { 46.0 } else { 20.0 },
        Some(c.presence),
        pal,
    );
    // As in the Windows client (I-26): the name followed by " – status" and, below it, the note
    // (an out-of-office note after a magenta dot) or else the location.
    child.add_space(6.0);
    let key = c.uri.to_ascii_lowercase();
    let line = if c.note.trim().is_empty() {
        app.state.locations.get(&key).cloned().unwrap_or_default()
    } else {
        c.note.clone()
    };
    child.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        // Without a second line the name stands in the middle of the row.
        if two_lines && line.is_empty() {
            ui.add_space(((h - 4.0 - theme::text::NAME * 1.4) / 2.0 - 2.0).max(0.0));
        }
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            ui.label(
                RichText::new(c.display_name())
                    .size(theme::text::NAME)
                    .color(pal.ink),
            );
            if two_lines {
                // With the time since the contact went offline, away or inactive (I-16).
                let mut status = t.presence_since(
                    c.presence,
                    app.state.last_active.get(&key).copied(),
                    app.now,
                );
                // " – Mobile" or " – Video capable" after the status, as the Windows client
                // shows them; neither for someone signed out or unknown.
                if !matches!(c.presence, Presence::Offline | Presence::Unknown) {
                    if app.state.mobile.contains(&key) {
                        status = format!("{status} – {}", t.status_mobile);
                    } else if app.state.video_capable.contains(&key) {
                        status = format!("{status} – {}", t.status_video);
                    }
                }
                widgets::ellipsis(
                    ui,
                    RichText::new(format!(" – {status}"))
                        .size(theme::text::SMALL)
                        .color(pal.muted),
                );
            }
        });
        if two_lines && !line.is_empty() {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                if !c.note.trim().is_empty() && app.state.oof_notes.contains(&key) {
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                    ui.painter().circle_filled(r.center(), 3.0, pal.oof);
                }
                // The first line of the note (a long note in full on hover).
                let first = line.lines().next().unwrap_or_default().to_string();
                let shown = widgets::ellipsis(
                    ui,
                    RichText::new(first).size(theme::text::SMALL).color(pal.ink),
                );
                if line.contains('\n') || shown.hovered() {
                    shown.on_hover_text(line.as_str());
                }
            });
        }
    });
    let info = format!("{}, {}", c.display_name(), t.presence(c.presence));
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, &info));
    if resp.double_clicked() {
        app.chat_with(&c.uri);
    } else if resp.clicked() && app.prefs.modern_layout {
        // The modern layout shows the chosen contact's card beside the list.
        app.open_card(&c.uri);
    }
    resp.context_menu(|ui| menu(app, ui, &c.uri));
    resp
}

/// The open/closed mark of a contact group as in the Windows client: a filled corner
/// triangle when open, an outlined one pointing right when closed.
fn group_triangle(ui: &Ui, rect: egui::Rect, open: bool, pal: &Palette) {
    let c = rect.center();
    let r = 4.5;
    let p = ui.painter();
    if open {
        p.add(egui::Shape::convex_polygon(
            vec![
                c + Vec2::new(r, -r),
                c + Vec2::new(r, r),
                c + Vec2::new(-r, r),
            ],
            pal.ink,
            Stroke::NONE,
        ));
    } else {
        p.add(egui::Shape::closed_line(
            vec![
                c + Vec2::new(-r * 0.6, -r),
                c + Vec2::new(r * 0.8, 0.0),
                c + Vec2::new(-r * 0.6, r),
            ],
            Stroke::new(1.2, pal.ink),
        ));
    }
}

/// What is dragged in the contact list (issue #243).
#[derive(Clone, Debug)]
enum Dragged {
    Group(String),
    Contact { uri: String, group: String },
}

/// A thin line where a dragged entry would go (above `rect`).
fn drop_line(ui: &Ui, rect: egui::Rect, pal: &Palette) {
    ui.painter().line_segment(
        [rect.left_top(), rect.right_top()],
        egui::Stroke::new(2.0, pal.primary),
    );
}

/// As in a tree: Left closes the focused group header, Right opens it.
fn toggled_by_arrow(ui: &Ui, header: &egui::Response, open: bool) -> bool {
    let key = if open {
        egui::Key::ArrowLeft
    } else {
        egui::Key::ArrowRight
    };

    header.has_focus() && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, key))
}

/// The distribution groups of the contact list; a group's members are asked for from the
/// address book the first time it is open.
/// The marker of a distribution group among the groups of the group view (a group name never
/// holds control characters: names are cleaned).
const DIST: &str = "\u{1}dg:";

/// A distribution group of the contact list with its members (expanded when opened).
fn dist_group(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, g: &crate::model::DistGroup) {
    let t = app.t;
    {
        let top = ui.cursor().min.y;
        ui.painter()
            .hline(ui.max_rect().x_range(), top, Stroke::new(1.0, pal.border));
        ui.add_space(2.0);
        let key = format!("dg:{}", g.email);
        let open = !app.prefs.collapsed.contains(&key);
        let sense = app.nav.sense(&key, Sense::click());
        // As in the Windows client: the name and the group mark, no count, and its own menu.
        let header = ui
            .horizontal(|ui| {
                let (rect, _) = ui.allocate_exact_size(Vec2::splat(12.0), Sense::hover());
                group_triangle(ui, rect, open, pal);
                let r = ui
                    .add(
                        egui::Button::new(
                            RichText::new(g.name.to_uppercase())
                                .size(theme::text::SMALL)
                                .color(pal.ink),
                        )
                        .frame(false)
                        .sense(sense),
                    )
                    .on_hover_text(format!("{} · {}", t.distribution_group, g.email));
                let (rect, _) = ui.allocate_exact_size(Vec2::splat(14.0), Sense::hover());
                icons::draw(ui.painter(), rect, Icon::People, pal.muted);
                r
            })
            .inner;
        header.context_menu(|ui| dist_group_menu(app, ui, g));
        app.nav.row(ui, &key, &header);
        let clicked = header.clicked() || toggled_by_arrow(ui, &header, open);
        if clicked {
            if open {
                app.prefs.collapsed.insert(key.clone());
            } else {
                app.prefs.collapsed.remove(&key);
            }
            app.emit(UiIntent::PrefsChanged);
        }
        if open {
            if g.members.is_none()
                && g.error.is_none()
                && app.expanded_groups.insert(g.email.clone())
            {
                app.emit(UiIntent::ExpandGroup {
                    email: g.email.clone(),
                });
            }
            match (&g.members, &g.error) {
                (_, Some(e)) => {
                    ui.label(
                        RichText::new(format!("{} ({e})", t.dg_failed))
                            .size(theme::text::SMALL)
                            .color(pal.error),
                    );
                }
                (None, None) => {
                    ui.label(
                        RichText::new(t.dg_loading)
                            .size(theme::text::SMALL)
                            .color(pal.muted),
                    );
                }
                (Some(m), None) => {
                    if m.is_empty() {
                        ui.label(
                            RichText::new(t.dg_empty)
                                .size(theme::text::SMALL)
                                .color(pal.muted),
                        );
                    }
                    // Alphabetically like the contacts (issue #224).
                    let mut sorted: Vec<Contact> = m
                        .iter()
                        .map(|c| {
                            // A member known in the contact list shows its presence there.
                            app.state
                                .contacts
                                .values()
                                .find(|k| k.uri.eq_ignore_ascii_case(&c.uri))
                                .cloned()
                                .unwrap_or_else(|| c.clone())
                        })
                        .collect();
                    sorted.sort_by(|a, b| {
                        crate::format::sort_key(a.display_name())
                            .cmp(&crate::format::sort_key(b.display_name()))
                    });
                    for c in &sorted {
                        contact_row(app, ui, pal, c);
                    }
                    if g.partial {
                        ui.label(
                            RichText::new(t.dg_partial)
                                .size(theme::text::SMALL)
                                .color(pal.muted),
                        );
                    }
                }
            }
        }
        ui.add_space(4.0);
    }
}

/// The menu of a distribution group, as in the Windows client: a group conversation with its
/// members, an e-mail to its address, copying it, its earlier conversations, taking it off the
/// contact list and a new group.
fn dist_group_menu(app: &mut CommsUi, ui: &mut Ui, g: &crate::model::DistGroup) {
    let t = app.t;
    // Everyone or no one: only a fully listed group small enough to invite at once (the engine
    // would cut off the rest without a word).
    let invite: Option<Vec<String>> = g.members.as_ref().filter(|_| !g.partial).map(|m| {
        m.iter()
            .map(|c| c.uri.clone())
            .filter(|u| !u.eq_ignore_ascii_case(&app.state.me.uri))
            .collect()
    });
    let fits = invite
        .as_ref()
        .is_some_and(|i| !i.is_empty() && i.len() <= crate::model::MAX_GROUP_INVITE);
    let why = if invite.is_none() {
        t.dg_im_not_loaded
    } else {
        t.dg_im_too_many
    };
    if ui
        .add_enabled(
            fits && app.state.capabilities.chat.usable(),
            egui::Button::new(t.send_im),
        )
        .on_disabled_hover_text(why)
        .clicked()
    {
        if let Some(invite) = invite {
            app.emit(UiIntent::StartGroup { invite });
        }
        ui.close();
    }
    if ui.button(t.send_email).clicked() {
        app.emit(UiIntent::SendEmail {
            address: g.email.clone(),
        });
        ui.close();
    }
    ui.separator();
    if ui.button(t.copy).clicked() {
        ui.ctx().copy_text(format!("{} <{}>", g.name, g.email));
        ui.close();
    }
    ui.separator();
    if ui.button(t.find_previous).clicked() {
        find_previous(app, &g.name);
        ui.close();
    }
    ui.separator();
    if ui
        .add_enabled(
            app.state.capabilities.presence.usable(),
            egui::Button::new(t.dg_remove),
        )
        .clicked()
    {
        app.emit(UiIntent::RemoveDistributionGroup {
            email: g.email.clone(),
        });
        ui.close();
    }
    if ui.button(t.new_group).clicked() {
        app.group_dialog = Some((None, String::new()));
        ui.close();
    }
}

/// "Find previous conversations": the modern layout's search covers the conversations; the
/// classic layout limits its conversations tab to the person or group, as it has no search
/// there (as in the Windows client).
fn find_previous(app: &mut CommsUi, name: &str) {
    if app.prefs.modern_layout {
        app.search = name.chars().take(128).collect();
    } else {
        app.search.clear();
        app.previous_with = name.chars().take(128).collect();
    }
    app.tab = crate::app::MainTab::Conversations;
    app.conv_filter = crate::app::ConvFilter::All;
    if app.state.history.is_none() && app.state.connection.is_online() {
        app.emit(UiIntent::LoadHistory);
    }
}

/// Renaming and deleting a group of the contact list (only an empty one can be deleted).
fn group_menu(app: &mut CommsUi, header: &egui::Response, name: &str, empty: bool) {
    let t = app.t;
    header.context_menu(|ui| {
        // As the Windows client: a new group, then this group's renaming and deleting.
        if ui.button(t.new_group).clicked() {
            app.group_dialog = Some((None, String::new()));
            ui.close();
        }
        ui.separator();
        if ui.button(t.rename_group).clicked() {
            app.group_dialog = Some((Some(name.to_string()), name.to_string()));
            ui.close();
        }
        if ui
            .add_enabled(empty, egui::Button::new(t.delete_group))
            .on_disabled_hover_text(t.delete_group_not_empty)
            .clicked()
        {
            app.emit(UiIntent::DeleteGroup {
                name: name.to_string(),
            });
            ui.close();
        }
    });
}

/// People who added the user: add them, or let them be.
fn subscribers(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    let t = app.t;
    // As in the Windows client: a note on what the view lists, then each person as a contact
    // row with the status; adding, clearing and blocking are in the row's menu.
    ui.add(
        egui::Label::new(
            RichText::new(t.new_about)
                .size(theme::text::SMALL)
                .color(pal.ink),
        )
        .wrap(),
    );
    ui.add_space(8.0);
    let list = app.state.subscribers.clone();
    if list.is_empty() {
        ui.label(RichText::new(t.no_new_subscribers).color(pal.muted));
    }
    egui::ScrollArea::vertical()
        .id_salt("subscribers")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for s in list {
                let row = subscriber_contact(&app.state, &s);
                let bare = s.uri.strip_prefix("sip:").unwrap_or(&s.uri).to_string();
                contact_row_with(app, ui, pal, &row, subscriber_menu).on_hover_text(bare);
            }
        });
}

/// The domain of a SIP address, lower case (empty without one).
fn domain_of(uri: &str) -> String {
    uri.rsplit_once('@')
        .map(|(_, d)| d.to_ascii_lowercase())
        .unwrap_or_default()
}

/// The row shown for someone who added the user. The name comes from the contact list or the
/// contact card if known, else from the request; for an address outside the own domain the
/// address stands next to the name, as such a name is chosen by the other side and could
/// copy a colleague's (security: no spoofed identity on a request).
pub(crate) fn subscriber_contact(
    state: &crate::model::AppState,
    s: &crate::model::Subscriber,
) -> Contact {
    let bare = s.uri.strip_prefix("sip:").unwrap_or(&s.uri);
    let known = state.name_of(&s.uri);
    let name = if known != bare && known != s.uri {
        known
    } else if !s.name.trim().is_empty() {
        s.name.clone()
    } else {
        bare.to_string()
    };
    let foreign = domain_of(&s.uri) != domain_of(&state.me.uri);
    let shown = if foreign && name != bare {
        format!("{name} ({bare})")
    } else {
        name
    };
    let mut c = state
        .contacts
        .get(&s.uri)
        .cloned()
        .unwrap_or_else(|| Contact::new(&s.uri, &shown, crate::model::Source::Directory));
    c.name = shown;
    if !state.contacts.contains_key(&s.uri) {
        c.presence = s.presence;
    }
    c
}

/// The menu of a row in the "New" view: the contact menu, then clearing the request and
/// blocking the person, as in the Windows client.
fn subscriber_menu(app: &mut CommsUi, ui: &mut Ui, uri: &str) {
    let t = app.t;
    let before = app.state.contacts.contains_key(uri);
    let added = |app: &CommsUi| {
        app.intents
            .iter()
            .any(|i| matches!(i, UiIntent::AddContact { uri: u, .. } if u == uri))
    };
    let had = added(app);
    contact_menu(app, ui, uri);
    // Added to the contacts from the menu: the request is answered.
    if !before && !had && added(app) {
        clear_request(app, uri);
    }
    ui.separator();
    if ui.button(t.clear_request).clicked() {
        clear_request(app, uri);
        ui.close();
    }
    let can_edit = app.state.capabilities.presence.usable();
    if ui
        .add_enabled(can_edit, egui::Button::new(t.block_contact))
        .on_hover_text(t.rel_blocked_about)
        .clicked()
    {
        app.emit(UiIntent::SetRelation {
            uri: uri.to_string(),
            relation: Some(crate::model::Relation::Blocked),
        });
        clear_request(app, uri);
        ui.close();
    }
}

/// Tells the server the request was seen and takes it off the list.
fn clear_request(app: &mut CommsUi, uri: &str) {
    app.emit(UiIntent::AcknowledgeSubscriber {
        uri: uri.to_string(),
    });
    app.state.subscribers.retain(|x| x.uri != uri);
}

/// The name of a new group, or the new name of a group.
pub fn group_dialog(app: &mut CommsUi, ctx: &egui::Context) {
    let t = app.t;
    let Some((old, mut text)) = app.group_dialog.take() else {
        return;
    };
    let mut keep = true;
    egui::Modal::new(egui::Id::unique("group-dialog")).show(ctx, |ui| {
        ui.label(
            RichText::new(if old.is_some() {
                t.rename_group
            } else {
                t.new_group
            })
            .family(theme::bold()),
        );
        let r = ui.add(
            egui::TextEdit::singleline(&mut text)
                .char_limit(64)
                .desired_width(260.0),
        );
        r.widget_info(|| {
            egui::WidgetInfo::labeled(egui::Role::TextInput, true, t.field_group_name)
        });
        r.request_focus();
        ui.horizontal(|ui| {
            let ok = !text.trim().is_empty() && !text.chars().any(char::is_control);
            if ui.add_enabled(ok, egui::Button::new(t.ok)).clicked() {
                let name = text.trim().to_string();
                match &old {
                    Some(o) => app.emit(UiIntent::RenameGroup {
                        name: o.clone(),
                        to: name,
                    }),
                    None => app.emit(UiIntent::AddGroup { name }),
                }
                keep = false;
            }
            if ui.button(t.cancel).clicked() {
                keep = false;
            }
        });
    });
    if keep {
        app.group_dialog = Some((old, text));
    }
}

/// What can be done with a contact (also from search results).
/// "Add to contacts" with the groups to choose from (when the contact list can be changed).
fn add_contact_menu(app: &mut CommsUi, ui: &mut Ui, uri: &str) {
    let t = app.t;
    let groups = app.state.groups.clone();
    ui.add_enabled_ui(app.state.capabilities.presence.usable(), |ui| {
        ui.menu_button(t.add_to_contacts, |ui| {
            let name = app.state.known_name(uri);
            if ui.button(t.other_contacts).clicked() {
                app.emit(UiIntent::AddContact {
                    uri: uri.to_string(),
                    name: name.clone(),
                    group: None,
                });
                ui.close();
            }
            for g in &groups {
                if ui.button(g).clicked() {
                    app.emit(UiIntent::AddContact {
                        uri: uri.to_string(),
                        name: name.clone(),
                        group: Some(g.clone()),
                    });
                    ui.close();
                }
            }
        });
    });
}

/// The context menu of a contact, in the Windows client's order: reaching the person (IM, call,
/// video call, e-mail, meeting), copy, earlier conversations, favourites and groups, then status
/// alerts, the relationship and the card.
pub fn contact_menu(app: &mut CommsUi, ui: &mut Ui, uri: &str) {
    let t = app.t;
    let caps = app.state.capabilities.clone();
    let name = app.state.name_of(uri);
    let address = uri.strip_prefix("sip:").unwrap_or(uri).to_string();
    if ui
        .add_enabled(caps.chat.usable(), egui::Button::new(t.send_im))
        .clicked()
    {
        app.chat_with(uri);
        ui.close();
    }
    let idle = app.state.active_call().is_none();
    if ui
        .add_enabled(caps.audio_call.usable() && idle, egui::Button::new(t.call))
        .clicked()
    {
        app.call(uri, false);
        ui.close();
    }
    // AE-38: someone whose calls the user manages – a call on their behalf.
    if app
        .state
        .delegators
        .iter()
        .any(|d| d.uri.eq_ignore_ascii_case(uri))
    {
        let label = format!("{} {} …", t.call_on_behalf, name);
        if ui
            .add_enabled(caps.audio_call.usable() && idle, egui::Button::new(label))
            .clicked()
        {
            app.on_behalf_of = Some(uri.to_string());
            app.new_chat = Some(crate::app::NewChat {
                text: String::new(),
                purpose: crate::app::AddressFor::OnBehalf,
            });
            ui.close();
        }
    }
    if ui
        .add_enabled(
            caps.video_call.usable() && idle,
            egui::Button::new(t.video_call),
        )
        .clicked()
    {
        app.call(uri, true);
        ui.close();
    }
    if ui.button(t.send_email).clicked() {
        app.emit(UiIntent::SendEmail {
            address: address.clone(),
        });
        ui.close();
    }
    // The Windows client opens an Outlook invitation; here the new meeting form opens, named
    // after the person (the link is then passed on with "Copy link").
    if ui
        .add_enabled(
            caps.meetings.usable(),
            egui::Button::new(t.schedule_meeting_with),
        )
        .clicked()
    {
        app.set_view(crate::model::View::Meetings);
        app.meeting_dialog = Some(crate::app::MeetingDialog {
            change: None,
            subject: t.meeting_with(&name),
            minutes: 60,
            access: crate::model::MeetingAccess::Organisation,
        });
        ui.close();
    }
    ui.separator();
    if ui.button(t.copy).clicked() {
        ui.ctx().copy_text(format!("{name} <{address}>"));
        ui.close();
    }
    ui.separator();
    if ui.button(t.find_previous).clicked() {
        find_previous(app, &name);
        ui.close();
    }
    ui.separator();
    let fav = app.prefs.favorites.contains(uri);
    if ui
        .button(if fav { t.unfavorite } else { t.favorite })
        .clicked()
    {
        app.toggle_favorite(uri.to_string());
        ui.close();
    }
    let can_edit = app.state.capabilities.presence.usable();
    let groups = app.state.groups.clone();
    if app.state.contacts.contains_key(uri) {
        ui.add_enabled_ui(can_edit, |ui| {
            let (current, more) = app
                .state
                .contacts
                .get(uri)
                .map(|c| (c.group.clone(), c.more_groups.clone()))
                .unwrap_or_default();
            ui.menu_button(t.copy_to_group, |ui| {
                for g in groups
                    .iter()
                    .filter(|g| **g != current && !more.contains(g))
                {
                    if ui.button(g).clicked() {
                        app.emit(UiIntent::CopyContact {
                            uri: uri.to_string(),
                            group: g.clone(),
                        });
                        ui.close();
                    }
                }
            });
            ui.menu_button(t.move_to_group, |ui| {
                for g in &groups {
                    if ui.button(g).clicked() {
                        app.emit(UiIntent::MoveContact {
                            uri: uri.to_string(),
                            group: g.clone(),
                        });
                        ui.close();
                    }
                }
            });
            if ui.button(t.remove_contact).clicked() {
                app.emit(UiIntent::RemoveContact {
                    uri: uri.to_string(),
                });
                ui.close();
            }
        });
    } else {
        add_contact_menu(app, ui, uri);
    }
    ui.separator();
    let tagged = app.prefs.status_alerts.contains(uri);
    if ui
        .add(egui::Button::new(t.status_alert).selected(tagged))
        .clicked()
    {
        if tagged {
            app.prefs.status_alerts.remove(uri);
        } else {
            app.prefs.status_alerts.insert(uri.to_string());
        }
        app.emit(UiIntent::PrefsChanged);
        ui.close();
    }
    ui.add_enabled_ui(can_edit, |ui| {
        ui.menu_button(t.relationship, |ui| {
            use crate::model::Relation as R;
            for (r, label, about) in [
                (Some(R::Family), t.rel_family, t.rel_family_about),
                (Some(R::Workgroup), t.rel_workgroup, t.rel_workgroup_about),
                (
                    Some(R::Colleagues),
                    t.rel_colleagues,
                    t.rel_colleagues_about,
                ),
                (Some(R::External), t.rel_external, t.rel_external_about),
                (Some(R::Blocked), t.rel_blocked, t.rel_blocked_about),
                (None, t.rel_auto, t.rel_auto_about),
            ] {
                if ui.button(label).on_hover_text(about).clicked() {
                    app.emit(UiIntent::SetRelation {
                        uri: uri.to_string(),
                        relation: r,
                    });
                    ui.close();
                }
            }
        });
    });
    if ui.button(t.contact_card).clicked() {
        app.open_card(uri);
        ui.close();
    }
}

pub(crate) fn conversations(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    let t = app.t;
    // As in the Windows client: no search here, the view tabs, the list, a link to the history.
    let mut f = app.conv_filter;
    sub_tabs(
        ui,
        pal,
        &mut f,
        &[
            (ConvFilter::All, t.filter_all),
            (ConvFilter::Missed, t.filter_missed),
            (ConvFilter::Calls, t.filter_calls),
        ],
    );
    app.conv_filter = f;
    // Limited to one person from the contact menu: said above the list, with a way back.
    let needle = app.previous_with.trim().to_lowercase();
    if !needle.is_empty() {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!("{} {}", t.previous_with, app.previous_with))
                    .size(theme::text::SMALL)
                    .color(pal.ink),
            );
            if ui.small_button(t.previous_all).clicked() {
                app.previous_with.clear();
            }
        });
    }
    egui::ScrollArea::vertical()
        .id_salt("conversations")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            app.nav.begin_list("conversations");
            // As in the Windows client: conversations and calls in one list, newest first
            // (pinned conversations before them, MCE-06); "missed" holds unread conversations
            // and missed calls, "calls" the calls. The alternative layout's chat list shows
            // calls only in those two views (or while there is no conversation).
            enum Row {
                Conv(ConvKey),
                Call(usize),
            }
            let filter = app.conv_filter;
            let mut rows: Vec<((bool, u64), Row)> = Vec::new();
            if filter != ConvFilter::Calls {
                rows.extend(
                    app.state
                        .conversations
                        .iter()
                        .filter(|c| filter == ConvFilter::All || c.unread > 0)
                        .filter(|c| needle.is_empty() || c.title.to_lowercase().contains(&needle))
                        .map(|c| {
                            let pinned = c
                                .pin_id()
                                .is_some_and(|p| app.prefs.pinned_chats.contains(&p));
                            ((pinned, c.last_activity), Row::Conv(c.key))
                        }),
                );
            }
            let calls = !app.prefs.modern_layout
                || filter != ConvFilter::All
                || app.state.conversations.is_empty();
            for (i, r) in app.state.call_history.iter().enumerate() {
                if !calls {
                    break;
                }
                if filter == ConvFilter::Missed && r.direction != CallDirection::Missed {
                    continue;
                }
                if !needle.is_empty()
                    && !app.state.name_of(&r.peer).to_lowercase().contains(&needle)
                {
                    continue;
                }
                rows.push(((false, r.at), Row::Call(i)));
            }
            rows.sort_by_key(|r| std::cmp::Reverse(r.0));
            let any = !rows.is_empty();
            for (_, row) in rows {
                match row {
                    Row::Conv(k) => conversation_row(app, ui, pal, k),
                    Row::Call(i) => {
                        if let Some(r) = app.state.call_history.get(i).cloned() {
                            call_row(app, ui, pal, &r);
                        }
                    }
                }
            }
            if !any {
                ui.label(RichText::new(t.no_conversations_yet).color(pal.muted));
            }
            if app.conv_filter == ConvFilter::All {
                history_section(app, ui, pal, &needle);
            }
            app.nav.end_list();
        });
}

/// Earlier conversations from the Conversation History folder in Exchange.
fn history_section(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, needle: &str) {
    let t = app.t;
    ui.add_space(10.0);
    ui.horizontal(|ui| {
        widgets::section(ui, t.history_exchange, pal);
        let usable = app.state.connection.is_online();
        if ui
            .add_enabled(usable, egui::Button::new(t.load).small())
            .clicked()
        {
            app.emit(UiIntent::LoadHistory);
        }
    });
    match app.state.history.clone() {
        None => {}
        Some(Err(e)) => {
            ui.label(RichText::new(format!("{}: {e}", t.history_failed)).color(pal.muted));
        }
        Some(Ok(list)) if list.is_empty() => {
            ui.label(RichText::new(t.history_empty).color(pal.muted));
        }
        Some(Ok(list)) => {
            for e in list.iter().filter(|e| {
                needle.is_empty()
                    || e.subject.to_lowercase().contains(needle)
                    || e.with.to_lowercase().contains(needle)
            }) {
                let when =
                    e.at.map(|a| crate::format::date(a, app.utc_offset))
                        .unwrap_or_default();
                let title = if e.with.is_empty() {
                    &e.subject
                } else {
                    &e.with
                };
                let r = ui.add(
                    egui::Button::new(RichText::new(format!("{title}  ·  {when}")).color(pal.ink))
                        .frame(false),
                );
                if r.clicked() {
                    app.state.history_open = Some((e.id.clone(), None));
                    app.emit(UiIntent::OpenHistory { id: e.id.clone() });
                }
            }
        }
    }
}

/// The text of a history entry, read-only.
pub fn history_reader(app: &mut CommsUi, ctx: &egui::Context) {
    let t = app.t;
    let Some((_, text)) = app.state.history_open.clone() else {
        return;
    };
    let mut keep = true;
    // As wide as fits the window (the main window can be narrow).
    let width = (ctx.content_rect().width() - 60.0).clamp(200.0, 460.0);
    egui::Modal::new(egui::Id::unique("history-reader")).show(ctx, |ui| {
        ui.set_width(width);
        ui.label(RichText::new(t.history_exchange).family(theme::bold()));
        egui::ScrollArea::vertical()
            .max_height(380.0)
            .show(ui, |ui| match &text {
                None => {
                    ui.label(t.loading);
                }
                Some(Err(e)) => {
                    ui.label(format!("{}: {e}", t.history_failed));
                }
                Some(Ok(body)) => {
                    ui.add(egui::Label::new(body.as_str()).wrap().selectable(true));
                }
            });
        if ui.button(t.close).clicked() {
            keep = false;
        }
    });
    if !keep {
        app.state.history_open = None;
    }
}

/// A call of the history as a row like a conversation: picture, name (red when missed), the
/// kind of call and its length, the time at the right; a double click calls back.
pub(crate) fn call_row(
    app: &mut CommsUi,
    ui: &mut Ui,
    pal: &Palette,
    r: &crate::model::CallRecord,
) {
    let t = app.t;
    let name = app.state.name_of(&r.peer);
    let row_key = format!("r:{}:{}", r.peer, r.at);
    let sense = app.nav.sense(&row_key, Sense::click());
    let dense = app.prefs.dense_lists;
    let height = if dense { 40.0 } else { 50.0 };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), height), sense);
    app.nav.row(ui, &row_key, &resp);
    if resp.hovered() {
        ui.painter().rect_filled(rect, 0.0, pal.surface_subtle);
    }
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect.shrink2(Vec2::new(4.0, 2.0)))
            .layout(Layout::left_to_right(Align::Center)),
    );
    let presence = app.state.contacts.get(&r.peer).map(|k| k.presence);
    app.avatar(
        &mut child,
        Some(r.peer.as_str()),
        &name,
        if dense { 30.0 } else { 40.0 },
        presence,
        pal,
    );
    child.add_space(6.0);
    let missed = r.direction == CallDirection::Missed;
    let time = when(app, r.at);
    child.with_layout(Layout::right_to_left(Align::Center), |ui| {
        ui.label(
            RichText::new(&time)
                .size(theme::text::SMALL)
                .color(pal.muted),
        );
        ui.with_layout(Layout::top_down(Align::Min), |ui| {
            ui.add_space(if dense { 1.0 } else { 6.0 });
            widgets::ellipsis(
                ui,
                RichText::new(&name)
                    .size(theme::text::NAME)
                    .color(if missed { pal.error } else { pal.ink }),
            );
            let sub = if r.seconds > 0 {
                format!(
                    "{} · {}",
                    t.call_direction(r.direction),
                    crate::format::duration(r.seconds)
                )
            } else {
                t.call_direction(r.direction).to_string()
            };
            widgets::ellipsis(
                ui,
                RichText::new(sub).size(theme::text::SMALL).color(pal.muted),
            );
        });
    });
    let info = format!("{name}, {}, {time}", t.call_direction(r.direction));
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, &info));
    if resp.double_clicked() {
        app.chat_with(&r.peer);
    }
    resp.context_menu(|ui| contact_menu(app, ui, &r.peer));
}

/// The time of an entry as the lists show it: the time of day today, the date before.
fn when(app: &CommsUi, at: u64) -> String {
    if crate::format::day(at, app.utc_offset) == crate::format::day(app.now, app.utc_offset) {
        crate::format::clock(at, app.utc_offset)
    } else {
        crate::format::date(at, app.utc_offset)
    }
}

/// A small red count, as the Windows client marks unread messages in its lists.
fn count_badge(ui: &mut Ui, pal: &Palette, n: usize) {
    let text = if n > 99 {
        "99+".to_string()
    } else {
        n.to_string()
    };
    let galley = ui.painter().layout_no_wrap(
        text,
        egui::FontId::proportional(theme::text::SMALL),
        pal.on_primary,
    );
    let size = Vec2::new((galley.size().x + 8.0).max(16.0), 16.0);
    let (r, _) = ui.allocate_exact_size(size, Sense::hover());
    ui.painter().rect_filled(r, 8.0, pal.error);
    ui.painter()
        .galley(r.center() - galley.size() / 2.0, galley, pal.on_primary);
}

/// The menu of a conversation as in the Windows client: earlier conversations, continue,
/// delete; favourites, contact list and card for a conversation with one person; pinning.
fn conversation_menu(
    app: &mut CommsUi,
    ui: &mut Ui,
    key: ConvKey,
    pin: Option<&String>,
    pinned: bool,
) {
    let t = app.t;
    let Some((title, peer, room)) = app
        .state
        .conversation(key)
        .map(|c| (c.title.clone(), c.peer.clone(), c.room.is_some()))
    else {
        return;
    };
    if !room {
        if ui.button(t.find_previous).clicked() {
            find_previous(app, &title);
            ui.close();
        }
        ui.separator();
    }
    if ui.button(t.continue_conversation).clicked() {
        app.select_conversation(key);
        ui.close();
    }
    if !room {
        let r = ui
            .add_enabled(
                app.state.deletable(key),
                egui::Button::new(t.delete_conversation),
            )
            .on_hover_text(t.delete_conversation_tip)
            .on_disabled_hover_text(t.delete_conversation_busy);
        if r.clicked() {
            app.delete_conversation(key);
            ui.close();
        }
    }
    if let Some(pin) = pin {
        let label = if pinned { t.unpin_chat } else { t.pin_chat };
        if ui.button(label).clicked() {
            if pinned {
                app.prefs.pinned_chats.remove(pin);
            } else if app.prefs.pinned_chats.len() < MAX_PINNED {
                app.prefs.pinned_chats.insert(pin.clone());
            }
            app.emit(UiIntent::PrefsChanged);
            ui.close();
        }
    }
    let Some(uri) = peer else {
        return;
    };
    ui.separator();
    let fav = app.prefs.favorites.contains(&uri);
    if ui
        .button(if fav { t.unfavorite } else { t.favorite })
        .clicked()
    {
        app.toggle_favorite(uri.clone());
        ui.close();
    }
    if !app.state.contacts.contains_key(&uri) {
        add_contact_menu(app, ui, &uri);
    }
    ui.separator();
    if ui.button(t.contact_card).clicked() {
        app.open_card(&uri);
        ui.close();
    }
}

fn conversation_row(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, key: ConvKey) {
    let Some(c) = app.state.conversation(key).cloned() else {
        return;
    };
    let row_key = format!("v:{}", key.0);
    let sense = app.nav.sense(&row_key, Sense::click());
    // Compact lists: the same two lines, a smaller picture and less space.
    let dense = app.prefs.dense_lists;
    let height = if dense { 38.0 } else { 46.0 };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), height), sense);
    app.nav.row(ui, &row_key, &resp);
    if resp.hovered() {
        ui.painter().rect_filled(rect, 4.0, pal.surface_subtle);
    }
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect.shrink2(Vec2::new(4.0, 2.0)))
            .layout(Layout::left_to_right(Align::Center)),
    );
    let presence = c
        .peer
        .as_ref()
        .and_then(|p| app.state.contacts.get(p))
        .map(|k| k.presence);
    let picture = if dense { 28.0 } else { 34.0 };
    app.avatar(
        &mut child,
        c.peer.as_deref(),
        &c.title,
        picture,
        presence,
        pal,
    );
    child.add_space(4.0);
    let pin = c.pin_id();
    let pinned = pin
        .as_ref()
        .is_some_and(|p| app.prefs.pinned_chats.contains(p));
    // At the right as in the Windows client: the date (the time today), the unread count.
    let stamp = (c.last_activity > 0).then(|| when(app, c.last_activity));
    child.with_layout(Layout::right_to_left(Align::Center), |ui| {
        if let Some(stamp) = &stamp {
            ui.label(
                RichText::new(stamp)
                    .size(theme::text::SMALL)
                    .color(pal.muted),
            );
        }
        if c.unread > 0 {
            count_badge(ui, pal, c.unread);
        }
        if pinned {
            // A small pin: head and needle.
            let (r, _) = ui.allocate_exact_size(Vec2::new(10.0, 18.0), Sense::hover());
            let at = egui::pos2(r.center().x, r.top() + 4.0);
            ui.painter().circle_filled(at, 4.0, pal.primary);
            ui.painter().line_segment(
                [at + Vec2::new(0.0, 3.0), at + Vec2::new(0.0, 10.0)],
                Stroke::new(1.6, pal.primary),
            );
        }
        ui.with_layout(Layout::top_down(Align::Min), |ui| {
            ui.add_space(if dense { 0.0 } else { 4.0 });
            let title = if c.unread > 0 {
                RichText::new(&c.title).family(theme::bold()).color(pal.ink)
            } else {
                RichText::new(&c.title).color(pal.ink)
            };
            widgets::ellipsis(ui, title);
            let last = c.last_text().map(|m| m.text.clone()).unwrap_or_default();
            crate::views::chats::emoticon_line(app, ui, &last, theme::text::SMALL, pal.muted);
        });
    });
    let info = if pinned {
        format!(
            "{}, {}, {}",
            c.title,
            app.t.pinned,
            app.t.unread_count(c.unread)
        )
    } else {
        format!("{}, {}", c.title, app.t.unread_count(c.unread))
    };
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, &info));
    resp.context_menu(|ui| conversation_menu(app, ui, key, pin.as_ref(), pinned));
    if resp.clicked() || resp.double_clicked() {
        app.select_conversation(key);
    }
}

pub(crate) fn rooms(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    let t = app.t;
    if ui
        .button(t.load_rooms)
        .on_hover_text(t.load_rooms_tip)
        .clicked()
    {
        app.emit(UiIntent::LoadRooms);
    }
    ui.add_space(6.0);
    let mut keys: Vec<(String, ConvKey)> = app
        .state
        .conversations
        .iter()
        .filter(|c| c.is_room())
        .map(|c| (c.title.to_lowercase(), c.key))
        .collect();
    keys.sort();
    egui::ScrollArea::vertical()
        .id_salt("rooms")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            app.nav.begin_list("rooms");
            if keys.is_empty() {
                ui.label(RichText::new(t.no_rooms).color(pal.muted));
            }
            for (_, k) in keys {
                conversation_row(app, ui, pal, k);
            }
            app.nav.end_list();
        });
}
