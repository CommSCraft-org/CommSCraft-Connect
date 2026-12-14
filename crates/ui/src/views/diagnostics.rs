//! The diagnostics overview (Options → Diagnostics): each part judged on its own – the
//! connection, the services the server offers, the devices – from what the client actually
//! knows. A signed-in connection says nothing about media or Exchange; nothing here guesses a
//! cause, nothing is fetched, sent or repaired from here.

use crate::app::CommsUi;
use crate::model::{Connection, Gate};
use crate::text::Texts;
use crate::theme::Palette;
use egui::{RichText, Sense, Ui, Vec2};

/// The state of one part. Unknown, not checked, unavailable and disturbed are different
/// things and are never merged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    Ok,
    Checking,
    Degraded,
    Disturbed,
    Unavailable,
    NotChecked,
}

/// One line of the overview: the part, its state, what was observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub part: &'static str,
    pub health: Health,
    pub detail: String,
}

fn word(t: &Texts, h: Health) -> &'static str {
    match h {
        Health::Ok => t.diag_ok,
        Health::Checking => t.diag_checking,
        Health::Degraded => t.diag_degraded,
        Health::Disturbed => t.diag_disturbed,
        Health::Unavailable => t.diag_unavailable,
        Health::NotChecked => t.diag_not_checked,
    }
}

/// What was observed, or "cause unknown" where nothing was said.
fn observed(t: &Texts, why: &str) -> String {
    if why.trim().is_empty() {
        t.diag_cause_unknown.to_string()
    } else {
        why.to_string()
    }
}

fn connection(t: &Texts, c: &Connection) -> Line {
    let (health, detail) = match c {
        Connection::Connected => (Health::Ok, t.diag_signed_in.to_string()),
        Connection::Demo => (Health::NotChecked, t.diag_demo.to_string()),
        Connection::SignedOut => (Health::NotChecked, t.diag_signed_out.to_string()),
        Connection::Connecting => (Health::Checking, t.diag_connecting.to_string()),
        Connection::Degraded(why) => (Health::Degraded, observed(t, why)),
        Connection::Reconnecting { why, in_secs, .. } => (
            Health::Disturbed,
            format!("{} – {}", observed(t, why), t.diag_retry_in(*in_secs)),
        ),
        Connection::Disconnected(why) | Connection::Failed(why) => {
            (Health::Disturbed, observed(t, why))
        }
    };
    Line {
        part: t.diag_connection,
        health,
        detail,
    }
}

fn service(t: &Texts, part: &'static str, g: &Gate, online: bool) -> Line {
    let (health, detail) = match g {
        Gate::Available if online => (Health::Ok, t.diag_offered.to_string()),
        // Offered by the code, but without a connection nothing was checked.
        Gate::Available => (Health::NotChecked, t.diag_signed_out.to_string()),
        Gate::Preview => (Health::NotChecked, t.diag_demo.to_string()),
        Gate::Unavailable(r) => (Health::Unavailable, t.reason(*r).to_string()),
    };
    Line {
        part,
        health,
        detail,
    }
}

fn devices(t: &Texts, part: &'static str, count: usize) -> Line {
    let (health, detail) = if count == 0 {
        (Health::Unavailable, t.diag_no_device.to_string())
    } else {
        (Health::Ok, t.diag_devices(count))
    };
    Line {
        part,
        health,
        detail,
    }
}

/// The lines of the overview, from the client's current state.
pub fn lines(app: &CommsUi) -> Vec<Line> {
    let t = app.t;
    let s = &app.state;
    let online = s.connection.is_online();
    let c = &s.capabilities;
    let mut out = vec![connection(t, &s.connection)];
    for (part, gate) in [
        (t.diag_presence, &c.presence),
        (t.diag_chat, &c.chat),
        (t.diag_directory, &c.directory_search),
        (t.diag_calls, &c.audio_call),
        (t.diag_video, &c.video_call),
        (t.diag_meetings, &c.meetings),
        (t.diag_meeting_content, &c.meeting_content),
        (t.diag_rooms, &c.persistent_chat),
        (t.diag_history, &c.history_search),
        (t.diag_offline_im, &c.offline_im),
        (t.diag_files, &c.file_transfer),
    ] {
        out.push(service(t, part, gate, online));
    }
    let speakers = app.audio_devices.iter().filter(|d| d.playback).count();
    let microphones = app.audio_devices.iter().filter(|d| d.capture).count();
    out.push(devices(t, t.diag_speakers, speakers));
    out.push(devices(t, t.diag_microphones, microphones));
    out.push(devices(t, t.diag_cameras, app.cameras.len()));
    out
}

/// The overview as a table: a mark and a word for the state (never colour alone), the part,
/// what was observed.
pub fn show(app: &CommsUi, ui: &mut Ui, pal: &Palette) {
    let t = app.t;
    ui.label(RichText::new(t.diag_intro).color(pal.muted));
    ui.add_space(8.0);
    egui::Grid::new("diagnostics")
        .num_columns(3)
        .spacing(Vec2::new(14.0, 8.0))
        .striped(true)
        .show(ui, |ui| {
            for line in lines(app) {
                ui.label(line.part);
                ui.horizontal(|ui| {
                    let colour = match line.health {
                        Health::Ok => pal.success,
                        Health::Degraded | Health::Checking => pal.warning,
                        Health::Disturbed => pal.error,
                        Health::Unavailable | Health::NotChecked => pal.quiet,
                    };
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
                    ui.painter().circle_filled(r.center(), 4.5, colour);
                    ui.label(RichText::new(word(t, line.health)).color(pal.ink));
                });
                ui.label(RichText::new(&line.detail).color(pal.muted));
                ui.end_row();
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Reason;
    use crate::text::Lang;

    #[test]
    fn the_states_stay_apart_and_no_cause_is_invented() {
        let t = Lang::En.texts();
        assert_eq!(connection(t, &Connection::Connected).health, Health::Ok);
        assert_eq!(
            connection(t, &Connection::SignedOut).health,
            Health::NotChecked
        );
        let lost = connection(t, &Connection::Failed(String::new()));
        assert_eq!(lost.health, Health::Disturbed);
        assert_eq!(lost.detail, t.diag_cause_unknown, "no guessed cause");
        let reported = connection(t, &Connection::Failed("401".into()));
        assert_eq!(reported.detail, "401", "only what was observed");
        // A service offered by the code is not "working" while signed out.
        let s = service(t, t.diag_video, &Gate::Available, false);
        assert_eq!(s.health, Health::NotChecked);
        let off = service(
            t,
            t.diag_video,
            &Gate::Unavailable(Reason::ServerDisabled),
            true,
        );
        assert_eq!(off.health, Health::Unavailable);
        assert_eq!(off.detail, t.reason(Reason::ServerDisabled));
        assert_eq!(devices(t, t.diag_cameras, 0).health, Health::Unavailable);
        assert_eq!(devices(t, t.diag_cameras, 2).health, Health::Ok);
    }
}
