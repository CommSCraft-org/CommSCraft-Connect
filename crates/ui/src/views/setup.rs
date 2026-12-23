//! The setup assistant (owner decision of 2026-11-30; I-20): a window of its own at the first
//! start and after a release with new model revisions. It takes the sign-in (address and
//! password, "Advanced" when that is not enough) and lists the features that compute on this
//! device, each with what it does, its size, licence and source; it downloads only what the
//! user chose and confirmed, shows the progress, and can be cancelled (the partial files stay
//! for later).

use crate::app::{CommsUi, UiIntent};
use crate::model::{Connection, ModelFunction, ModelStatus};
use crate::theme::{self, Palette};
use egui::RichText;

/// "1,5 GB" / "1.5 GB" from bytes.
pub fn size_text(bytes: u64, german: bool) -> String {
    let gb = bytes as f64 / 1e9;
    let s = if gb >= 1.0 {
        format!("{gb:.1} GB")
    } else {
        format!("{:.0} MB", bytes as f64 / 1e6)
    };
    if german {
        s.replace('.', ",")
    } else {
        s
    }
}

/// The setup assistant as a window of its own (I-20): the sign-in (address and password,
/// "Advanced" when that is not enough) and the features that compute on this device. Shown at
/// the first start and after a release with new model revisions, signed in or not.
pub fn window(app: &mut CommsUi, ctx: &egui::Context, pal: &Palette) {
    if !app.setup_open {
        return;
    }
    let t = app.t;
    let id = egui::ViewportId::from_hash_of("setup");
    let builder = egui::ViewportBuilder::default()
        .with_title(format!("{} – CommSCraft", t.setup_title))
        .with_inner_size([520.0, 640.0])
        .with_min_inner_size([360.0, 420.0])
        .with_app_id("commscraft-connect");
    let mut close = false;
    let closed = crate::views::conv_window::window(
        ctx,
        id,
        builder,
        t.setup_title,
        [520.0, 640.0],
        [60.0, 40.0],
        |ui| {
            theme::apply(ui.ctx(), pal);
            // The buttons stay at the bottom; the content above scrolls.
            egui::Panel::bottom("setup-buttons")
                .frame(egui::Frame::new().inner_margin(egui::Margin::symmetric(12, 10)))
                .show(ui, |ui| {
                    close = actions(app, ui);
                });
            egui::CentralPanel::default().show(ui, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| body(app, ui, pal));
            });
        },
    );
    if close || closed {
        app.setup_open = false;
        app.emit(UiIntent::SetupSeen);
    }
}

/// The assistant's content above the buttons.
fn body(app: &mut CommsUi, ui: &mut egui::Ui, pal: &Palette) {
    let t = app.t;
    let german = t.setup_install.starts_with("Herunter");
    ui.label(
        RichText::new(t.setup_title)
            .size(theme::text::HEADING)
            .family(theme::bold())
            .color(pal.ink),
    );
    ui.label(RichText::new(t.setup_intro).color(pal.muted));
    ui.add_space(10.0);

    // 1. The sign-in, unless signed in already.
    section(ui, pal, t.setup_sign_in);
    let signed_in = matches!(app.state.connection, Connection::Connected) || app.demo;
    if signed_in {
        let me = if app.state.me.name.is_empty() {
            app.state.me.uri.trim_start_matches("sip:").to_string()
        } else {
            app.state.me.name.clone()
        };
        ui.label(RichText::new(format!("{} {me}", t.setup_signed_in)).color(pal.ink));
    } else {
        let busy = app.state.connection == Connection::Connecting;
        let pw_id = crate::views::signin::fields(app, ui, pal, busy);
        ui.add_space(6.0);
        crate::views::signin::button(app, ui, pal, busy, pw_id);
    }
    ui.add_space(14.0);

    // 2. The local features, each with what it does and its size.
    section(ui, pal, t.setup_features);
    ui.label(
        RichText::new(t.setup_local)
            .size(theme::text::SMALL)
            .color(pal.muted),
    );
    ui.add_space(4.0);
    let models = app.state.models.clone();
    let running = models
        .iter()
        .any(|m| matches!(m.status, ModelStatus::Downloading { .. }));
    for m in &models {
        let (what, desc) = match m.function {
            ModelFunction::Captions => (t.setup_captions, t.setup_captions_desc),
            ModelFunction::TranslationDeEn => {
                (t.setup_translation_de_en, t.setup_translation_de_en_desc)
            }
            ModelFunction::TranslationEnDe => {
                (t.setup_translation_en_de, t.setup_translation_en_de_desc)
            }
        };
        let state = match &m.status {
            ModelStatus::Missing => String::new(),
            ModelStatus::Outdated => t.setup_outdated.to_string(),
            ModelStatus::Current => t.setup_current.to_string(),
            ModelStatus::Downloading { .. } => String::new(),
            ModelStatus::Failed(e) => format!("{}: {e}", t.setup_failed),
        };
        ui.group(|ui| {
            ui.set_width(ui.available_width());
            let mut on = app.setup_choice.contains(&m.name) || m.status == ModelStatus::Current;
            let pickable = !running && m.status != ModelStatus::Current;
            let label = format!("{what} ({})", size_text(m.size, german));
            if ui
                .add_enabled(pickable, egui::Checkbox::new(&mut on, label))
                .changed()
            {
                if on {
                    app.setup_choice.insert(m.name.clone());
                } else {
                    app.setup_choice.remove(&m.name);
                }
            }
            ui.add(egui::Label::new(RichText::new(desc).color(pal.ink)).wrap());
            ui.horizontal(|ui| {
                if !state.is_empty() {
                    ui.label(
                        RichText::new(&state)
                            .size(theme::text::SMALL)
                            .color(pal.muted),
                    );
                }
                ui.label(
                    RichText::new(t.setup_details)
                        .size(theme::text::SMALL)
                        .color(pal.muted)
                        .underline(),
                )
                .on_hover_text(format!(
                    "{}: {}\n{}: {}",
                    t.setup_licence, m.licence, t.setup_source, m.source
                ));
                if matches!(m.status, ModelStatus::Current | ModelStatus::Outdated)
                    && !running
                    && ui.small_button(t.setup_remove).clicked()
                {
                    app.emit(UiIntent::RemoveModel(m.name.clone()));
                }
            });
            if let ModelStatus::Downloading { file, done, total } = &m.status {
                let f = if *total > 0 {
                    *done as f32 / *total as f32
                } else {
                    0.0
                };
                ui.add(egui::ProgressBar::new(f).show_percentage().text(format!(
                    "{file} – {} / {}",
                    size_text(*done, german),
                    size_text(*total, german)
                )));
            }
        });
    }
    ui.add_space(6.0);
    ui.label(
        RichText::new(t.setup_later_hint)
            .size(theme::text::SMALL)
            .color(pal.muted),
    );
}

/// Install or cancel, and later/close; `true` when the user is done with the assistant.
fn actions(app: &mut CommsUi, ui: &mut egui::Ui) -> bool {
    let t = app.t;
    let models = app.state.models.clone();
    let running = models
        .iter()
        .any(|m| matches!(m.status, ModelStatus::Downloading { .. }));
    let mut done = false;
    ui.horizontal(|ui| {
        if running {
            if ui.button(t.setup_cancel).clicked() {
                app.emit(UiIntent::CancelModels);
            }
        } else {
            let chosen: Vec<String> = models
                .iter()
                .filter(|m| app.setup_choice.contains(&m.name))
                .filter(|m| m.status != ModelStatus::Current)
                .map(|m| m.name.clone())
                .collect();
            if ui
                .add_enabled(!chosen.is_empty(), egui::Button::new(t.setup_install))
                .clicked()
            {
                app.emit(UiIntent::InstallModels(chosen));
            }
            let all = models.iter().all(|m| m.status == ModelStatus::Current);
            if ui
                .button(if all { t.setup_close } else { t.setup_later })
                .clicked()
            {
                done = true;
            }
        }
    });
    done
}

fn section(ui: &mut egui::Ui, pal: &Palette, title: &str) {
    ui.label(
        RichText::new(title)
            .size(theme::text::PANEL_TITLE)
            .family(theme::bold())
            .color(pal.ink),
    );
    ui.add_space(4.0);
}
