//! The options window: a list of areas on the left, the area's settings on the right, OK and
//! Cancel. Settings that work change the local preferences; what the client cannot do yet is
//! shown disabled with the reason, never as if it had an effect.

use crate::app::{CommsUi, Prefs, UiIntent};
use crate::model::{Gate, Reason};
use crate::text::{Lang, Texts};
use crate::theme::{self, Palette};
use egui::{Frame, Margin, RichText, Ui};

/// The IM page (font, emoticons, spelling).
pub const IM: usize = 6;
pub const AUDIO: usize = 8;
pub const VIDEO: usize = 9;
/// Call forwarding (to contacts only).
pub const FORWARDING: usize = 10;

fn areas(t: &Texts) -> [&'static str; 15] {
    [
        t.opt_general,
        t.opt_personal,
        t.opt_contacts,
        t.opt_status,
        t.opt_picture,
        t.opt_alerts,
        t.opt_im,
        t.opt_sounds,
        t.opt_audio,
        t.opt_video,
        t.opt_forwarding,
        t.opt_files,
        t.opt_recording,
        t.opt_meetings,
        t.opt_diagnostics,
    ]
}

pub fn show(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    let t = app.t;
    // The settings are edited on a copy; OK keeps them, Cancel drops them.
    if app.prefs_draft.is_none() {
        app.prefs_draft = Some(app.prefs.clone());
    }
    if app.forwarding_draft.is_none() {
        app.forwarding_draft = app.state.forwarding.clone();
    }
    egui::Panel::bottom("opt-buttons")
        .frame(
            Frame::new()
                .fill(pal.surface_subtle)
                .inner_margin(Margin::same(10)),
        )
        .show(ui, |ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                // As in the Windows client: OK · Cancel · Help.
                if ui.button(t.menu_help).clicked() {
                    app.open_window(crate::app::Win::About);
                }
                if ui.button(t.cancel).clicked() {
                    app.prefs_draft = None;
                    app.close_window(crate::app::Win::Options);
                }
                if ui.button(t.ok).clicked() {
                    if let Some(f) = app.forwarding_draft.take() {
                        if app.state.forwarding.as_ref() != Some(&f) {
                            app.emit(UiIntent::SetForwarding(f));
                        }
                    }
                    if let Some(p) = app.prefs_draft.take() {
                        let lang_changed = p.lang != app.prefs.lang;
                        // Reset widths: new panel ids, so egui forgets the dragged ones.
                        if (p.list_width, p.context_width)
                            != (app.prefs.list_width, app.prefs.context_width)
                        {
                            app.columns_reset = app.columns_reset.wrapping_add(1);
                        }
                        app.prefs = p;
                        if lang_changed {
                            app.t = app.prefs.lang.texts();
                        }
                        app.emit(UiIntent::PrefsChanged);
                    }
                    app.close_window(crate::app::Win::Options);
                }
            });
        });
    egui::Panel::left("opt-areas")
        .exact_size(190.0)
        .frame(Frame::new().fill(pal.surface).inner_margin(Margin::same(8)))
        .show(ui, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("opt-area-list")
                .show(ui, |ui| {
                    // The chosen area filled in the accent colour with white text, as in the
                    // Windows client's list.
                    for (i, a) in areas(t).iter().enumerate() {
                        let on = app.options_page == i;
                        let text = egui::RichText::new(*a).color(if on {
                            pal.on_primary
                        } else {
                            pal.ink
                        });
                        let b = egui::Button::new(text)
                            .fill(if on {
                                pal.primary
                            } else {
                                egui::Color32::TRANSPARENT
                            })
                            .stroke(egui::Stroke::NONE)
                            .corner_radius(2)
                            .min_size(egui::vec2(ui.available_width(), 24.0));
                        let r = ui.add(b);
                        r.widget_info(|| egui::WidgetInfo::selected(egui::Role::Tab, true, on, *a));
                        if r.clicked() {
                            app.options_page = i;
                        }
                    }
                });
        });
    egui::CentralPanel::default()
        .frame(
            Frame::new()
                .fill(pal.surface)
                .inner_margin(Margin::same(14)),
        )
        .show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                let page = app.options_page;
                let me = app.state.me.uri.clone();
                let caps = app.state.capabilities.clone();
                let devices = app.audio_devices.clone();
                let cameras = app.cameras.clone();
                let preview = app.camera_preview.clone();
                let Some(mut p) = app.prefs_draft.take() else {
                    return;
                };
                page_ui(
                    t,
                    ui,
                    pal,
                    page,
                    &mut p,
                    &me,
                    &caps,
                    &devices,
                    &cameras,
                    preview.as_ref(),
                );
                app.prefs_draft = Some(p);
                if page == 14 {
                    crate::views::diagnostics::show(app, ui, pal);
                }
                if page == 8 {
                    audio_test(app, ui, pal);
                    if let Some(p) = app.prefs_draft.as_mut() {
                        voice_options(t, ui, pal, p);
                    }
                    // The local models (captions …) and the setup assistant.
                    let german = t.setup_install.starts_with("Herunter");
                    let models = app.state.models.clone();
                    let mut open = false;
                    group(ui, pal, t.opt_models, |ui| {
                        for m in &models {
                            let state = match &m.status {
                                crate::model::ModelStatus::Current => t.setup_current,
                                crate::model::ModelStatus::Outdated => t.setup_outdated,
                                crate::model::ModelStatus::Downloading { .. } => "…",
                                crate::model::ModelStatus::Failed(_) => t.setup_failed,
                                crate::model::ModelStatus::Missing => t.setup_missing,
                            };
                            let what = match m.function {
                                crate::model::ModelFunction::Captions => t.setup_captions,
                                crate::model::ModelFunction::TranslationDeEn => {
                                    t.setup_translation_de_en
                                }
                                crate::model::ModelFunction::TranslationEnDe => {
                                    t.setup_translation_en_de
                                }
                            };
                            ui.label(format!(
                                "{what} ({}): {state}",
                                crate::views::setup::size_text(m.size, german)
                            ));
                        }
                        open = ui.button(t.opt_models_manage).clicked();
                    });
                    if open {
                        app.open_setup();
                    }
                }
                if page == 9 {
                    video_background(app, ui, pal);
                    openh264(app, ui, pal);
                }
                if page == FORWARDING {
                    forwarding(app, ui, pal);
                }
                if page == 11 && ui.button(t.file_open_folder).clicked() {
                    app.emit(UiIntent::OpenDownloads);
                }
                if page == 12 && ui.button(t.manage_recordings).clicked() {
                    app.emit(UiIntent::OpenRecordings);
                }
                if page == 1 {
                    group(ui, pal, t.opt_keyring, |ui| {
                        if app.stored_password_for.is_some() {
                            if ui.button(t.opt_forget_password).clicked() {
                                app.emit(UiIntent::ForgetPassword);
                            }
                        } else {
                            note(ui, pal, t.opt_no_password_stored);
                        }
                    });
                }
            });
        });
}

/// A contact picker: the contacts with a SIP address (and the current choice), by name.
fn contact_choice(
    ui: &mut Ui,
    id: &str,
    contacts: &[(String, String)],
    value: &mut Option<String>,
    none: Option<&str>,
    label: egui::Id,
) {
    let shown = match value {
        Some(v) => contacts
            .iter()
            .find(|(u, _)| u.eq_ignore_ascii_case(v))
            .map(|(_, n)| n.clone())
            .unwrap_or_else(|| v.strip_prefix("sip:").unwrap_or(v).to_string()),
        None => none.unwrap_or("–").to_string(),
    };
    egui::ComboBox::from_id_salt(id)
        .selected_text(shown)
        .width(260.0)
        .show_ui(ui, |ui| {
            if let Some(n) = none {
                ui.selectable_value(value, None, n);
            }
            for (uri, name) in contacts {
                ui.selectable_value(value, Some(uri.clone()), name);
            }
        })
        .response
        .labelled_by(label);
}

/// Options › Call forwarding ([MS-SIPRE] §3.9.5.1; RE-50, RE-51): forward at once or when
/// unanswered, ring a contact at the same time, only within the working hours. The targets are
/// Skype for Business contacts only (no phone numbers: telephony is no goal).
fn forwarding(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    let t = app.t;
    let mut contacts: Vec<(String, String)> = app
        .state
        .contacts
        .values()
        .filter(|c| c.uri.starts_with("sip:"))
        .map(|c| (c.uri.clone(), c.display_name().to_string()))
        .collect();
    contacts.sort_by_key(|(_, n)| n.to_lowercase());
    contacts.dedup_by(|a, b| a.0.eq_ignore_ascii_case(&b.0));
    let Some(f) = app.forwarding_draft.as_mut() else {
        group(ui, pal, t.opt_forwarding, |ui| note(ui, pal, t.fwd_unknown));
        return;
    };
    let first = contacts.first().map(|(u, _)| u.clone());
    group(ui, pal, t.opt_forwarding, |ui| {
        // The mode as the Windows client shows it: off, forward at once, ring at the same time.
        let mut mode = if f.immediate && f.forward_to.is_some() {
            1u8
        } else if f.simultaneous_ring.is_some() {
            2
        } else {
            0
        };
        let before = mode;
        ui.radio_value(&mut mode, 0, t.fwd_off);
        ui.horizontal(|ui| {
            let r = ui.add_enabled_ui(first.is_some() || mode == 1, |ui| {
                ui.radio_value(&mut mode, 1, t.fwd_immediate)
            });
            if mode == 1 {
                let label = r.inner.id;
                contact_choice(ui, "fwd-to", &contacts, &mut f.forward_to, None, label);
            }
        });
        ui.horizontal(|ui| {
            let r = ui.add_enabled_ui(first.is_some() || mode == 2, |ui| {
                ui.radio_value(&mut mode, 2, t.fwd_simring)
            });
            if mode == 2 {
                let label = r.inner.id;
                contact_choice(
                    ui,
                    "fwd-simring",
                    &contacts,
                    &mut f.simultaneous_ring,
                    None,
                    label,
                );
            }
        });
        if mode != before {
            match mode {
                1 => {
                    f.immediate = true;
                    f.simultaneous_ring = None;
                    if f.forward_to.is_none() {
                        f.forward_to = first.clone();
                    }
                }
                2 => {
                    f.immediate = false;
                    f.forward_to = None;
                    if f.simultaneous_ring.is_none() {
                        f.simultaneous_ring = first.clone();
                    }
                }
                _ => {
                    // "Off" after forwarding at once: that target does not stay behind as the
                    // target of unanswered calls.
                    if before == 1 {
                        f.forward_to = None;
                    }
                    f.immediate = false;
                    f.simultaneous_ring = None;
                }
            }
        }
        // Unanswered calls: to a contact after the ringing time (not when forwarded at once).
        if mode != 1 {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let label = ui.label(t.fwd_unanswered).id;
                contact_choice(
                    ui,
                    "fwd-unanswered",
                    &contacts,
                    &mut f.forward_to,
                    Some(t.fwd_nobody),
                    label,
                );
            });
            if f.forward_to.is_some() {
                let mut secs = f.ring_seconds.unwrap_or(20).clamp(5, 60);
                ui.horizontal(|ui| {
                    ui.add(egui::Slider::new(&mut secs, 5..=60).text(t.fwd_after));
                });
                f.ring_seconds = Some(secs);
            }
        }
        ui.add_space(6.0);
        ui.label(t.fwd_applies);
        ui.radio_value(&mut f.work_hours, false, t.fwd_always);
        ui.radio_value(&mut f.work_hours, true, t.fwd_work_hours);
        if f.work_hours && app.state.working_hours_known == Some(false) {
            note(ui, pal, t.fwd_no_work_hours);
        }
        ui.add_space(6.0);
        note(ui, pal, t.fwd_contacts_only);
    });
    let delegates = app.state.delegates.clone();
    let mut delegate_change: Option<(String, bool)> = None;
    let name_of = |uri: &str| {
        contacts
            .iter()
            .find(|(u, _)| u.eq_ignore_ascii_case(uri))
            .map(|(_, n)| n.clone())
            .unwrap_or_else(|| uri.strip_prefix("sip:").unwrap_or(uri).to_string())
    };
    // RE-71: the team call group – members from the contacts, kept with OK.
    group(ui, pal, t.fwd_team, |ui| {
        let mut remove = None;
        for (i, m) in f.team.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(name_of(m));
                if ui.small_button(t.fwd_remove).clicked() {
                    remove = Some(i);
                }
            });
        }
        if let Some(i) = remove {
            f.team.remove(i);
        }
        let candidates: Vec<(String, String)> = contacts
            .iter()
            .filter(|(u, _)| !f.team.iter().any(|m| m.eq_ignore_ascii_case(u)))
            .cloned()
            .collect();
        if f.team.len() < crate::model::MAX_ROUTING_LIST && !candidates.is_empty() {
            // Its own id: both lists have an "Add" menu.
            ui.push_id("team-add", |ui| {
                ui.menu_button(t.fwd_add, |ui| {
                    for (uri, name) in &candidates {
                        if ui.button(name).clicked() {
                            f.team.push(uri.clone());
                            ui.close();
                        }
                    }
                })
            });
        }
    });
    // PR-21: the delegates – changed on the server at once, as the Windows client does.
    group(ui, pal, t.fwd_delegates, |ui| {
        for d in &delegates {
            ui.horizontal(|ui| {
                ui.label(name_of(d));
                if ui.small_button(t.fwd_remove).clicked() {
                    delegate_change = Some((d.clone(), false));
                }
            });
        }
        let candidates: Vec<(String, String)> = contacts
            .iter()
            .filter(|(u, _)| !delegates.iter().any(|d| d.eq_ignore_ascii_case(u)))
            .cloned()
            .collect();
        if delegates.len() < crate::model::MAX_ROUTING_LIST && !candidates.is_empty() {
            ui.push_id("delegates-add", |ui| {
                ui.menu_button(t.fwd_add, |ui| {
                    for (uri, name) in &candidates {
                        if ui.button(name).clicked() {
                            delegate_change = Some((uri.clone(), true));
                            ui.close();
                        }
                    }
                })
            });
        }
        note(ui, pal, t.fwd_delegates_now);
        // Who else rings (team or delegates, not both: [MS-SIPRE] §3.9.5.1.2, p. 59).
        ui.add_space(6.0);
        let mut who = if f.team_ring {
            1u8
        } else if f.delegate_ring {
            2
        } else {
            0
        };
        ui.radio_value(&mut who, 0, t.fwd_none_ring);
        ui.add_enabled_ui(!f.team.is_empty() || who == 1, |ui| {
            ui.radio_value(&mut who, 1, t.fwd_team_ring)
        });
        ui.add_enabled_ui(!delegates.is_empty() || who == 2, |ui| {
            ui.radio_value(&mut who, 2, t.fwd_delegate_ring)
        });
        f.team_ring = who == 1 && !f.team.is_empty();
        f.delegate_ring = who == 2 && !delegates.is_empty();
        if f.delegate_ring {
            ui.checkbox(&mut f.skip_primary, t.fwd_only_delegates);
        } else {
            f.skip_primary = false;
        }
        if f.team_ring || f.delegate_ring {
            let mut secs = f.user_seconds.unwrap_or(10).clamp(0, 60);
            ui.add(egui::Slider::new(&mut secs, 0..=60).text(t.fwd_ring_after));
            f.user_seconds = Some(secs);
        }
    });
    if let Some((uri, add)) = delegate_change {
        app.emit(UiIntent::SetDelegate { uri, add });
    }
}

fn group(ui: &mut Ui, pal: &Palette, title: &str, add: impl FnOnce(&mut Ui)) {
    Frame::new()
        .stroke(egui::Stroke::new(1.0, pal.border))
        .corner_radius(4)
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(title).family(theme::bold()).color(pal.ink));
            ui.add_space(4.0);
            add(ui);
        });
    ui.add_space(10.0);
}

fn note(ui: &mut Ui, pal: &Palette, text: &str) {
    ui.label(
        RichText::new(text)
            .size(theme::text::SMALL)
            .color(pal.muted),
    );
}

/// The avatar's look (#249): colour swatches for skin, hair, top and background, and the hair
/// style.
fn avatar_look(t: &Texts, ui: &mut Ui, pal: &Palette, look: &mut [u8; 5]) {
    use crate::theme::avatar;
    let swatches = |ui: &mut Ui, label: &str, colours: &[u32], value: &mut u8| {
        ui.horizontal(|ui| {
            ui.add_space(24.0);
            ui.add_sized([110.0, 20.0], egui::Label::new(label));
            for (i, c) in (0u8..).zip(colours) {
                let chosen = *value == i;
                let (r, resp) =
                    ui.allocate_exact_size(egui::vec2(24.0, 24.0), egui::Sense::click());
                ui.painter()
                    .circle_filled(r.center(), 10.0, avatar::colour(*c));
                ui.painter().circle_stroke(
                    r.center(),
                    11.5,
                    egui::Stroke::new(
                        if chosen { 2.5 } else { 1.0 },
                        if chosen { pal.primary } else { pal.border },
                    ),
                );
                resp.widget_info(|| {
                    egui::WidgetInfo::selected(
                        egui::Role::RadioButton,
                        true,
                        chosen,
                        format!("{label} {}", i + 1),
                    )
                });
                if resp.clicked() {
                    *value = i;
                }
            }
        });
    };
    let [skin, hair, style, shirt, backdrop] = look;
    swatches(ui, t.opt_avatar_skin, &avatar::SKIN, skin);
    swatches(ui, t.opt_avatar_hair, &avatar::HAIR, hair);
    ui.horizontal(|ui| {
        ui.add_space(24.0);
        ui.add_sized([110.0, 20.0], egui::Label::new(t.opt_avatar_style));
        let names = [
            t.opt_avatar_short,
            t.opt_avatar_long,
            t.opt_avatar_bun,
            t.opt_avatar_bald,
        ];
        for (i, name) in (0u8..).zip(names) {
            ui.radio_value(style, i, name);
        }
    });
    swatches(ui, t.opt_avatar_shirt, &avatar::SHIRT, shirt);
    swatches(ui, t.opt_avatar_backdrop, &avatar::BACKDROP, backdrop);
    note(ui, pal, t.opt_avatar_body);
}

/// The camera's background (#249, local): as it is, blurred, or replaced by a picture.
/// Cisco's OpenH264 in the AppImage: its state and the download (with the notice Cisco's
/// licence asks for).
fn openh264(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    use crate::model::OpenH264Status as S;
    let t = app.t;
    let Some(status) = app.state.openh264.clone() else {
        return;
    };
    let mut install = false;
    group(ui, pal, t.opt_openh264, |ui| {
        let state = match &status {
            S::Missing => t.openh264_missing.to_string(),
            S::Downloading { done, total } => format!(
                "{} {} %",
                t.openh264_downloading,
                done.saturating_mul(100) / (*total).max(1)
            ),
            S::Installed => t.openh264_installed.to_string(),
            S::Active => t.openh264_active.to_string(),
            S::Failed(e) => format!("{}: {e}", t.openh264_failed),
        };
        ui.label(state);
        if matches!(status, S::Missing | S::Failed(_)) {
            install = ui.button(t.openh264_install).clicked();
        }
        note(ui, pal, t.opt_openh264_body);
        note(
            ui,
            pal,
            "OpenH264 Video Codec provided by Cisco Systems, Inc.",
        );
    });
    if install {
        app.state.openh264 = Some(S::Downloading { done: 0, total: 1 });
        app.emit(UiIntent::InstallOpenH264);
    }
}

fn video_background(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    let t = app.t;
    let mut choose = false;
    let Some(p) = app.prefs_draft.as_mut() else {
        return;
    };
    group(ui, pal, t.opt_background, |ui| {
        ui.radio_value(&mut p.video_effect, 0, t.opt_background_off);
        ui.radio_value(&mut p.video_effect, 1, t.opt_background_blur);
        ui.radio_value(&mut p.video_effect, 2, t.opt_background_replace);
        ui.radio_value(&mut p.video_effect, 3, t.opt_avatar);
        if p.video_effect == 3 {
            avatar_look(t, ui, pal, &mut p.avatar);
        }
        if p.video_effect == 2 {
            ui.horizontal(|ui| {
                ui.add_space(24.0);
                let name = std::path::Path::new(&p.video_background)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .filter(|_| !p.video_background.is_empty())
                    .unwrap_or_else(|| t.opt_background_none.to_string());
                ui.label(RichText::new(name).color(pal.muted));
                choose = ui.button(t.opt_background_choose).clicked();
            });
        }
        note(ui, pal, t.opt_background_body);
    });
    // Framing and light (MCE-05, local).
    group(ui, pal, t.opt_improve, |ui| {
        ui.checkbox(&mut p.auto_framing, t.opt_framing);
        ui.checkbox(&mut p.light_fix, t.opt_light);
        note(ui, pal, t.opt_improve_body);
    });
    // The data saver (MCE-03, local).
    group(ui, pal, t.cmd_data_saver, |ui| {
        ui.checkbox(&mut p.data_saver, t.opt_data_saver);
        note(ui, pal, t.opt_data_saver_body);
    });
    if choose {
        app.emit(UiIntent::ChooseBackground);
    }
}

/// The voice enhancement of the microphone (MCE-01, local), below the device test.
fn voice_options(t: &Texts, ui: &mut Ui, pal: &Palette, p: &mut crate::app::Prefs) {
    group(ui, pal, t.opt_voice, |ui| {
        ui.checkbox(&mut p.echo_cancellation, t.opt_echo);
        let levels = [
            t.opt_noise_off,
            t.opt_noise_low,
            t.opt_noise_moderate,
            t.opt_noise_high,
        ];
        ui.horizontal(|ui| {
            let name = ui.label(t.opt_noise);
            let current = levels
                .get(usize::from(p.noise_suppression))
                .copied()
                .unwrap_or(t.opt_noise_off);
            egui::ComboBox::from_id_salt("noise-suppression")
                .selected_text(current)
                .show_ui(ui, |ui| {
                    for (n, l) in (0u8..).zip(levels) {
                        ui.selectable_value(&mut p.noise_suppression, n, l);
                    }
                })
                .response
                .labelled_by(name.id);
        });
        ui.checkbox(&mut p.auto_gain, t.opt_gain);
        note(ui, pal, t.opt_voice_body);
    });
    group(ui, pal, t.opt_keys, |ui| {
        ui.checkbox(&mut p.push_to_talk, t.opt_push_to_talk);
        // Windows has no desktop dialog for them: the fixed shortcuts are named.
        let (label, body) = if cfg!(windows) {
            (t.opt_global_shortcuts_win, t.opt_keys_body_win)
        } else {
            (t.opt_global_shortcuts, t.opt_keys_body)
        };
        ui.checkbox(&mut p.global_shortcuts, label);
        note(ui, pal, body);
    });
}

/// Test tone and microphone level for the chosen devices, before the settings are kept.
fn audio_test(app: &mut CommsUi, ui: &mut Ui, pal: &Palette) {
    let t = app.t;
    let (speaker, mic) = app
        .prefs_draft
        .as_ref()
        .map(|p| (p.audio_device.clone(), p.mic_device.clone()))
        .unwrap_or_default();
    group(ui, pal, t.opt_audio_levels, |ui| {
        ui.horizontal(|ui| {
            if ui.button(t.test_speaker).clicked() {
                app.emit(UiIntent::TestSpeaker { device: speaker });
            }
            let testing = app.state.mic_level.is_some();
            if ui
                .add_enabled(!testing, egui::Button::new(t.test_microphone))
                .clicked()
            {
                app.emit(UiIntent::TestMicrophone { device: mic });
            }
        });
        if let Some(level) = app.state.mic_level {
            ui.horizontal(|ui| {
                ui.label(t.mic_level);
                ui.add(
                    egui::ProgressBar::new(f32::from(level) / 100.0)
                        .desired_width(220.0)
                        .fill(pal.primary),
                );
            });
        }
        note(ui, pal, t.audio_test_body);
    });
}

#[allow(clippy::too_many_arguments)]
fn page_ui(
    t: &Texts,
    ui: &mut Ui,
    pal: &Palette,
    page: usize,
    p: &mut Prefs,
    me: &str,
    caps: &crate::model::Capabilities,
    devices: &[crate::app::AudioDevice],
    cameras: &[(String, String)],
    preview: Option<&egui::TextureHandle>,
) {
    match page {
        0 => {
            group(ui, pal, t.opt_conversation_window, |ui| {
                ui.checkbox(&mut p.reopen_conversations, t.opt_reopen_conversations);
            });
            group(ui, pal, t.opt_layout, |ui| {
                ui.radio_value(&mut p.modern_layout, false, t.opt_layout_windows);
                ui.radio_value(&mut p.modern_layout, true, t.opt_layout_modern);
                note(ui, pal, t.opt_layout_body);
            });
            group(ui, pal, t.opt_theme, |ui| {
                use crate::theme::Choice;
                ui.radio_value(&mut p.theme, Choice::Light, t.opt_theme_light);
                ui.radio_value(&mut p.theme, Choice::Dark, t.opt_theme_dark);
                ui.radio_value(&mut p.theme, Choice::System, t.opt_theme_system);
            });
            group(ui, pal, t.opt_rail, |ui| {
                use crate::app::RailLabels;
                ui.radio_value(&mut p.rail_labels, RailLabels::Icons, t.opt_rail_icons);
                ui.radio_value(
                    &mut p.rail_labels,
                    RailLabels::IconsText,
                    t.opt_rail_icons_text,
                );
                ui.radio_value(&mut p.rail_labels, RailLabels::Text, t.opt_rail_text);
                ui.checkbox(&mut p.dense_lists, t.opt_dense_lists);
                let custom = p.list_width.is_some() || p.context_width.is_some();
                if ui
                    .add_enabled(custom, egui::Button::new(t.opt_reset_columns))
                    .clicked()
                {
                    p.list_width = None;
                    p.context_width = None;
                }
            });
            group(ui, pal, t.opt_language, |ui| {
                ui.radio_value(&mut p.lang, Lang::De, "Deutsch");
                ui.radio_value(&mut p.lang, Lang::En, "English");
            });
            group(ui, pal, t.opt_app_window, |ui| {
                ui.checkbox(&mut p.always_on_top, t.always_on_top);
                ui.checkbox(&mut p.high_contrast, t.high_contrast);
                ui.horizontal(|ui| {
                    ui.label(t.scale);
                    ui.add(egui::Slider::new(&mut p.scale, 1.0..=2.0).step_by(0.25))
                        .widget_info(|| {
                            egui::WidgetInfo::labeled(egui::Role::Slider, true, t.scale)
                        });
                });
            });
            group(ui, pal, t.opt_logging, |ui| {
                note(ui, pal, t.opt_logging_body)
            });
        }
        1 => {
            group(ui, pal, t.opt_account, |ui| {
                ui.label(format!(
                    "{}: {}",
                    t.sign_in_address,
                    me.trim_start_matches("sip:")
                ));
                ui.checkbox(&mut p.autostart, t.opt_autostart);
                ui.checkbox(&mut p.close_to_tray, t.opt_close_to_tray);
                ui.checkbox(&mut p.auto_sign_in, t.opt_auto_sign_in);
            });
            group(ui, pal, t.opt_exchange, |ui| {
                note(ui, pal, t.opt_exchange_body)
            });
            group(ui, pal, t.opt_pictures, |ui| {
                ui.checkbox(&mut p.show_pictures, t.opt_show_pictures);
            });
        }
        2 => {
            group(ui, pal, t.opt_contacts_display, |ui| {
                ui.radio_value(&mut p.compact_contacts, false, t.opt_two_lines);
                ui.radio_value(&mut p.compact_contacts, true, t.opt_one_line);
            });
            group(ui, pal, t.opt_contacts_order, |ui| {
                ui.radio_value(&mut p.sort_by_availability, false, t.opt_by_name);
                ui.radio_value(&mut p.sort_by_availability, true, t.opt_by_availability);
            });
            group(ui, pal, t.opt_contacts_show, |ui| {
                ui.checkbox(&mut p.away_group, t.opt_away_group);
                ui.checkbox(&mut p.favorites_group, t.opt_favorites_group);
            });
        }
        3 => group(ui, pal, t.opt_status, |ui| {
            // The status automation: inactive, then away (0 minutes: that step is off).
            ui.horizontal(|ui| {
                ui.label(t.opt_inactive_after);
                ui.add(
                    egui::DragValue::new(&mut p.inactive_minutes)
                        .range(0..=360)
                        .suffix(" min"),
                );
            });
            ui.horizontal(|ui| {
                ui.label(t.opt_away_after);
                ui.add(
                    egui::DragValue::new(&mut p.away_minutes)
                        .range(0..=360)
                        .suffix(" min"),
                );
            });
            ui.checkbox(&mut p.dnd_while_sharing, t.opt_dnd_sharing);
            note(ui, pal, t.opt_status_body);
        }),
        4 => group(ui, pal, t.opt_picture, |ui| {
            ui.radio_value(&mut p.show_my_picture, true, t.opt_show_my_picture);
            ui.radio_value(&mut p.show_my_picture, false, t.opt_hide_my_picture);
            note(ui, pal, t.opt_picture_body);
        }),
        5 => {
            group(ui, pal, t.opt_alerts_general, |ui| {
                ui.checkbox(&mut p.message_alerts, t.opt_message_alerts);
            });
            group(ui, pal, t.opt_alerts_dnd, |ui| {
                ui.checkbox(&mut p.quiet_when_dnd, t.opt_quiet_dnd);
            });
            group(ui, pal, t.opt_alerts_strangers, |ui| {
                ui.checkbox(&mut p.block_strangers, t.opt_block_strangers);
                note(ui, pal, t.opt_block_strangers_body);
            });
        }
        6 => group(ui, pal, t.opt_im, |ui| {
            ui.horizontal(|ui| {
                ui.label(t.opt_text_size);
                ui.add(egui::Slider::new(&mut p.chat_text_size, 12.0..=20.0).step_by(1.0))
                    .widget_info(|| {
                        egui::WidgetInfo::labeled(egui::Role::Slider, true, t.opt_text_size)
                    });
            });
            ui.label(RichText::new(t.opt_im_font).family(crate::theme::bold()))
                .on_hover_text(t.opt_im_font_tip);
            ui.horizontal(|ui| {
                ui.checkbox(&mut p.im_bold, t.opt_im_bold);
                ui.checkbox(&mut p.im_italic, t.opt_im_italic);
                ui.checkbox(&mut p.im_underline, t.opt_im_underline);
            });
            ui.horizontal(|ui| {
                ui.label(t.opt_im_color);
                let mut c = p.im_color.unwrap_or([0, 0, 0]);
                if ui.color_edit_button_srgb(&mut c).changed() {
                    p.im_color = (c != [0, 0, 0]).then_some(c);
                }
                if p.im_color.is_some() && ui.button(t.opt_im_color_default).clicked() {
                    p.im_color = None;
                }
            });
            // The server's policy, when it sets one, decides; this is the user's choice.
            ui.checkbox(&mut p.save_history, t.opt_save_history);
            ui.checkbox(&mut p.tabbed_conversations, t.opt_tabbed);
            ui.checkbox(&mut p.spell_check, t.opt_spelling);
            ui.checkbox(&mut p.show_emoticons, t.opt_emoticons);
        }),
        7 => group(ui, pal, t.opt_sounds, |ui| {
            ui.checkbox(&mut p.sounds, t.opt_play_sounds);
            ui.add_enabled_ui(p.sounds, |ui| {
                ui.checkbox(&mut p.quiet_sounds_busy, t.opt_quiet_busy);
            });
            note(ui, pal, t.opt_sounds_body);
        }),
        8 => group(ui, pal, t.opt_audio, |ui| {
            note(ui, pal, t.audio_devices_body);
            // Speaker, microphone and ringer as on the Windows client's audio device page:
            // each the system's default or one device by the name the desktop shows; the
            // choice applies to CommSCraft only (the system's defaults stay).
            let pick = |ui: &mut Ui, label: &str, value: &mut String, capture: bool, id: &str| {
                let current = if value.is_empty() {
                    t.audio_default.to_string()
                } else {
                    devices
                        .iter()
                        .find(|d| d.name == *value)
                        .map_or(value.clone(), |d| d.label.clone())
                };
                let name = ui.label(label);
                egui::ComboBox::from_id_salt(id)
                    .selected_text(current)
                    .width(360.0)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(value, String::new(), t.audio_default);
                        for d in devices
                            .iter()
                            .filter(|d| if capture { d.capture } else { d.playback })
                        {
                            ui.selectable_value(value, d.name.clone(), &d.label);
                        }
                    })
                    .response
                    .labelled_by(name.id);
                ui.end_row();
            };
            egui::Grid::new("audio-devices")
                .num_columns(2)
                .spacing([12.0, 8.0])
                .show(ui, |ui| {
                    pick(ui, t.opt_speaker, &mut p.audio_device, false, "speaker");
                    pick(ui, t.opt_microphone, &mut p.mic_device, true, "microphone");
                    pick(ui, t.opt_ringer, &mut p.ring_device, false, "ringer");
                });
            note(ui, pal, t.audio_next_call);
        }),
        9 => group(ui, pal, t.opt_video, |ui| {
            // The camera by the name its maker gave it, as on the Windows client's video page.
            let current = if p.camera.is_empty() {
                cameras
                    .first()
                    .map_or(t.camera_none.to_string(), |(_, l)| l.clone())
            } else {
                cameras
                    .iter()
                    .find(|(path, _)| *path == p.camera)
                    .map_or(p.camera.clone(), |(_, l)| l.clone())
            };
            let name = ui.label(t.opt_camera);
            egui::ComboBox::from_id_salt("camera")
                .selected_text(current)
                .width(360.0)
                .show_ui(ui, |ui| {
                    for (path, label) in cameras {
                        ui.selectable_value(&mut p.camera, path.clone(), label);
                    }
                })
                .response
                .labelled_by(name.id);
            if cameras.is_empty() && p.video_effect != 3 {
                note(ui, pal, t.camera_none);
            } else if let Some(tex) = preview {
                // The live picture below the choice, as on the Windows client's video page.
                ui.add_space(6.0);
                let size = tex.resolution_vec2();
                let scale = (320.0 / size.x.max(1.0)).min(1.0);
                ui.add(egui::Image::new((tex.id(), size * scale)))
                    .widget_info(|| {
                        egui::WidgetInfo::labeled(egui::Role::Image, true, t.camera_preview)
                    });
            }
            note(ui, pal, t.opt_camera_body);
            if !caps.video_call.usable() {
                note(
                    ui,
                    pal,
                    t.reason(match &caps.video_call {
                        Gate::Unavailable(r) => *r,
                        _ => Reason::NotConnected,
                    }),
                );
            }
        }),
        // Call forwarding needs the contacts and the server's state: drawn by `forwarding`.
        FORWARDING => {}
        11 => group(ui, pal, t.opt_files, |ui| note(ui, pal, t.opt_files_body)),
        12 => group(ui, pal, t.opt_recording, |ui| {
            note(ui, pal, t.opt_recording_body)
        }),
        13 => group(ui, pal, t.opt_meetings, |ui| {
            ui.checkbox(&mut p.meeting_participants, t.opt_meeting_participants);
            ui.add_space(4.0);
            ui.label(t.opt_meeting_audio);
            let mut how = match (p.meeting_audio_ask, p.meeting_audio_join) {
                (true, _) => 0u8,
                (false, true) => 1,
                (false, false) => 2,
            };
            ui.radio_value(&mut how, 0, t.opt_meeting_audio_ask);
            ui.radio_value(&mut how, 1, t.audio_computer);
            ui.radio_value(&mut how, 2, t.audio_none);
            p.meeting_audio_ask = how == 0;
            if how != 0 {
                p.meeting_audio_join = how == 1;
            }
        }),
        // The diagnostics are drawn by `diagnostics::show`.
        _ => {}
    }
}
