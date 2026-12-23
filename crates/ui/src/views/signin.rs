//! The sign-in screen (or the demo start). The password is handed over once and cleared, also
//! from the text field's undo memory.

use crate::app::{CommsUi, SignIn, UiIntent};
use crate::model::Connection;
use crate::theme::{self, Palette};
use crate::views::chats::normalise_address;
use crate::widgets;
use egui::{RichText, Ui, Vec2};

pub fn show(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    let t = app.t;
    let busy = app.state.connection == Connection::Connecting;
    egui::CentralPanel::no_frame().show(ui, |ui| {
        egui::Frame::new().fill(pal.surface_subtle).show(ui, |ui| {
            ui.set_min_size(ui.available_size());
            ui.vertical_centered(|ui| {
                ui.add_space((ui.available_height() / 2.0 - 260.0).max(20.0));
                ui.allocate_ui(Vec2::new(440.0, 10.0), |ui| {
                    widgets::card(ui, pal, |ui| {
                        ui.set_width(408.0);
                        ui.label(
                            RichText::new(t.sign_in_title)
                                .size(theme::text::HEADING)
                                .family(crate::theme::bold())
                                .color(pal.ink),
                        );
                        ui.label(RichText::new(t.sign_in_body).color(pal.muted));
                        ui.add_space(10.0);
                        let pw_id = fields(app, ui, pal, busy);
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            button(app, ui, pal, busy, pw_id);
                            if !busy
                                && widgets::secondary(ui, t.start_demo, true, pal)
                                    .on_hover_text(t.start_demo_tip)
                                    .clicked()
                            {
                                app.sign_in.password.clear();
                                egui::text_edit::TextEditState::default().store(ui.ctx(), pw_id);
                                app.emit(UiIntent::StartDemo);
                            }
                        });
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(t.sign_in_note)
                                .size(theme::text::SMALL)
                                .color(pal.muted),
                        );
                    });
                });
            });
        });
    });
}

/// The sign-in fields: the address and the password (with "keep it"), everything else under
/// "Advanced" – used by the sign-in screen and the setup assistant (I-20). Returns the
/// password field's ID (its undo memory is cleared on sign-in).
pub(crate) fn fields(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, busy: bool) -> egui::Id {
    let t = app.t;
    let f = &mut app.sign_in;
    field(
        ui,
        pal,
        t.sign_in_address,
        &mut f.address,
        "name@firma.example",
        busy,
    );
    let pw_id = password_field(ui, pal, t.sign_in_password, &mut f.password, busy);
    ui.checkbox(&mut f.remember, t.sign_in_remember)
        .on_hover_text(t.sign_in_remember_tip);
    if app.stored_password_for.is_some()
        && app.stored_password_for.as_deref() == normalise_address(&app.sign_in.address).as_deref()
    {
        ui.label(
            RichText::new(t.sign_in_password_stored)
                .size(theme::text::SMALL)
                .color(pal.muted),
        );
    }
    // Only when address and password are not enough: another Windows user name, the server,
    // Kerberos, TLS-DSK, compression.
    let advanced = !app.sign_in.user.is_empty()
        || !app.sign_in.domain.is_empty()
        || !app.sign_in.server.is_empty();
    egui::CollapsingHeader::new(t.sign_in_advanced)
        .id_salt("sign-in-advanced")
        .default_open(advanced)
        .show(ui, |ui| {
            let f = &mut app.sign_in;
            field(
                ui,
                pal,
                t.sign_in_user,
                &mut f.user,
                t.sign_in_user_hint,
                busy,
            );
            field(
                ui,
                pal,
                t.sign_in_domain,
                &mut f.domain,
                t.sign_in_domain_hint,
                busy,
            );
            field(
                ui,
                pal,
                t.sign_in_server,
                &mut f.server,
                t.sign_in_server_hint,
                busy,
            );
            ui.checkbox(&mut f.browser, t.sign_in_browser)
                .on_hover_text(t.sign_in_browser_tip);
            ui.checkbox(&mut f.kerberos, t.sign_in_kerberos)
                .on_hover_text(t.sign_in_kerberos_tip);
            ui.checkbox(&mut f.tls_dsk, t.sign_in_tls_dsk)
                .on_hover_text(t.sign_in_tls_dsk_tip);
            ui.checkbox(&mut f.compression, t.sign_in_compression)
                .on_hover_text(t.sign_in_compression_tip);
        });
    if let Connection::Failed(why) = &app.state.connection {
        ui.add_space(4.0);
        ui.label(RichText::new(format!("{}: {why}", t.status_failed)).color(pal.error));
    }
    pw_id
}

/// The sign-in button (and Enter): hands the form over once; the password is cleared.
pub(crate) fn button(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, busy: bool, pw_id: egui::Id) {
    let t = app.t;
    let address_ok = normalise_address(&app.sign_in.address).is_some();
    let ok = !busy
        && address_ok
        // A password, or a way without one: the browser (identity provider), the stored
        // certificate (TLS-DSK) or the system's Kerberos ticket.
        && (!app.sign_in.password.is_empty()
            || app.sign_in.browser
            || app.sign_in.tls_dsk
            || app.sign_in.kerberos
            || app.stored_password_for.as_deref()
                == normalise_address(&app.sign_in.address).as_deref());
    let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
    let label = if busy { t.signing_in } else { t.sign_in };
    if (widgets::primary(ui, label, ok, pal).clicked() || (enter && ok)) && ok {
        let mut form = std::mem::take(&mut app.sign_in);
        form.address = normalise_address(&form.address).unwrap_or_default();
        // Keep the non-secret fields for the next attempt.
        app.sign_in = SignIn {
            address: form.address.clone(),
            user: form.user.clone(),
            domain: form.domain.clone(),
            password: String::new(),
            server: form.server.clone(),
            kerberos: form.kerberos,
            tls_dsk: form.tls_dsk,
            remember: form.remember,
            browser: form.browser,
            compression: form.compression,
        };
        egui::text_edit::TextEditState::default().store(ui.ctx(), pw_id);
        app.emit(UiIntent::SignIn(form));
    }
}

/// A text field with its caption (never a secret: the password has [`password_field`]).
fn field(
    ui: &mut Ui,
    pal: &Palette,
    label: &str,
    value: &mut String,
    hint: &str,
    busy: bool,
) -> egui::Id {
    ui.label(RichText::new(label).size(theme::text::SMALL).color(pal.ink));
    let r = ui.add_enabled(
        !busy,
        egui::TextEdit::singleline(value)
            .hint_text(hint)
            .char_limit(256)
            .desired_width(f32::INFINITY),
    );
    let name = label.to_string();
    r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::TextInput, !busy, &name));
    ui.add_space(4.0);
    r.id
}

/// The password field: shown as dots, without a hint.
fn password_field(
    ui: &mut Ui,
    pal: &Palette,
    label: &str,
    value: &mut String,
    busy: bool,
) -> egui::Id {
    ui.label(RichText::new(label).size(theme::text::SMALL).color(pal.ink));
    let r = ui.add_enabled(
        !busy,
        egui::TextEdit::singleline(value)
            .password(true)
            .char_limit(256)
            .desired_width(f32::INFINITY),
    );
    let name = label.to_string();
    r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::TextInput, !busy, &name));
    ui.add_space(4.0);
    r.id
}

/// The trust question of discovery: a server outside the SIP domain, named over verified
/// HTTPS. Only an explicit yes trusts it (and remembers the domain); closing means no.
/// A window of its own (the owner's rule: approvals are real windows, not overlays of the main
/// window), in front with the focus; one window per question.
pub fn trust_dialog(app: &mut CommsUi, ctx: &egui::Context, pal: &Palette) {
    let Some(q) = app.state.trust_question.clone() else {
        return;
    };
    let t = app.t;
    let mut answer = None;
    let title = if q.password_grant {
        t.grant_title
    } else {
        t.trust_title
    };
    let id = egui::ViewportId::from_hash_of(("trust", &q.host, q.password_grant));
    let builder = egui::ViewportBuilder::default()
        .with_title(format!("{title} – CommSCraft"))
        .with_inner_size([520.0, 260.0])
        .with_min_inner_size([400.0, 200.0])
        .with_resizable(true)
        .with_active(true)
        .with_app_id("commscraft-connect");
    let closed = crate::views::conv_window::window(
        ctx,
        id,
        builder,
        title,
        [520.0, 260.0],
        [120.0, 120.0],
        |ui| {
            theme::apply(ui.ctx(), pal);
            egui::CentralPanel::default().show(ui, |ui| trust_body(ui, &q, t, pal, &mut answer));
        },
    );
    if closed && answer.is_none() {
        answer = Some(false);
    }
    if let Some(a) = answer {
        app.state.trust_question = None;
        app.emit(UiIntent::AnswerTrust(a));
    }
}

/// The question's text and the two answers.
fn trust_body(
    ui: &mut egui::Ui,
    q: &crate::model::TrustQuestion,
    t: &'static crate::text::Texts,
    pal: &Palette,
    answer: &mut Option<bool>,
) {
    {
        ui.label(
            RichText::new(if q.password_grant {
                t.grant_title
            } else {
                t.trust_title
            })
            .size(theme::text::PANEL_TITLE)
            .family(crate::theme::bold())
            .color(pal.ink),
        );
        ui.add_space(6.0);
        ui.add(
            egui::Label::new(
                RichText::new(if q.password_grant {
                    t.grant_body(&q.host)
                } else if q.from_provisioning {
                    t.trust_body_provisioning(&q.host, &q.user_domain, t.trust_service_address_book)
                } else if q.from_presence {
                    t.trust_body_presence(&q.host, &q.user_domain, &q.domain)
                } else {
                    t.trust_body(&q.host, &q.user_domain, &q.named_by, &q.domain)
                })
                .color(pal.ink),
            )
            .wrap(),
        );
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            let no = if q.password_grant {
                t.grant_no
            } else {
                t.trust_no
            };
            if widgets::secondary(ui, no, true, pal).clicked() {
                *answer = Some(false);
            }
            let yes = if q.password_grant {
                t.grant_yes.to_string()
            } else {
                t.trust_yes(&q.domain)
            };
            if widgets::primary(ui, &yes, true, pal).clicked() {
                *answer = Some(true);
            }
        });
    }
}
