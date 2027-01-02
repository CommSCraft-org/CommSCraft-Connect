//! CommSCraft desktop client: the egui window around `commscraft-ui`.
//!
//! Without arguments it shows the sign-in and then works through the session engine (a worker
//! thread, `session.rs`). `commscraft-connect --demo` shows the interface with made-up data and never
//! opens a network connection. `--screenshot FILE` saves the first settled frame as PNG and
//! quits (used for the documentation screenshots). `--commands FILE` follows a file of test
//! commands (`script.rs`) that trigger the same actions as the interface.

// A window program on Windows: no console window opens beside it.
#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

mod appearance;
#[cfg_attr(windows, path = "autostart_win.rs")]
mod autostart;
mod desktop;
mod e2ee_content;
mod emoticon_images;
mod fonts;
// The global shortcuts: the desktop portal on Linux, the system's hot keys on Windows, none yet
// elsewhere.
#[cfg_attr(windows, path = "global_keys_win.rs")]
#[cfg_attr(not(any(target_os = "linux", windows)), path = "global_keys_none.rs")]
mod global_keys;
mod idle;
mod notify;
mod oidc_signin;
mod photos;
mod prefs;
mod script;
mod session;
mod spell;
mod tray;
#[cfg_attr(windows, path = "vault_win.rs")]
#[cfg_attr(not(any(target_os = "linux", windows)), path = "vault_none.rs")]
mod vault;

use commscraft_ui::app::{CommsUi, UiIntent};
use commscraft_ui::demo;
use commscraft_ui::model::{AppEvent, Connection, NoticeKind, View};
use commscraft_ui::text::Lang;
use eframe::egui;
use oidc_signin::Credentials as _;
use session::{ContactChange, ToWorker};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The unchanged brand icon (assets/branding, see BRAND-POLICY.md).
const ICON: &[u8] = include_bytes!("../../../assets/branding/CommSCraft-icon-128.png");

const USAGE: &str =
    "usage: commscraft-connect [--demo] [--lang de|en] [--view chats|contacts|calls|meetings|rooms|settings]
                  [--layout windows|modern]
                  [--size WIDTHxHEIGHT] [--screenshot FILE.png] [--screenshot-after SECONDS]
                  [--ca-file PEM] [--commands FILE] [--embed-windows]
                  [--sign-in sip:ADDRESS [--user USER] [--domain DOMAIN] [--server HOST:PORT] [--kerberos] [--tls-dsk] [--compression] [--remember] [--browser]]
                  [--sign-in-url-file FILE]
  --ca-file    adds an enterprise CA to the system trust store (never replaces the checks)
  --sign-in    signs in at start; the password is the first line of standard input (none with
               --browser: the sign-in at the server's identity provider in the browser)
  --sign-in-url-file  scripted tests: the identity provider's sign-in address is written to FILE
               (new, 0600) instead of being opened in the browser
  --commands   follows FILE for test commands (see the documentation in docs/ui/README.md)";

struct Args {
    demo: bool,
    /// Windows of their own drawn inside the main window (screenshots of everything).
    embed_windows: bool,
    lang: Option<Lang>,
    view: View,
    /// `--layout`: the modern layout (true) or the window structure (false); else the kept one.
    layout: Option<bool>,
    size: (f32, f32),
    /// `--size` was given (else the size kept from the last run is used).
    size_given: bool,
    screenshot: Option<PathBuf>,
    screenshot_after: u64,
    ca_file: Option<PathBuf>,
    sign_in: Option<commscraft_ui::app::SignIn>,
    commands: Option<PathBuf>,
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        demo: false,
        embed_windows: false,
        lang: None,
        view: View::Contacts,
        layout: None,
        size: (420.0, 760.0),
        size_given: false,
        screenshot: None,
        screenshot_after: 0,
        ca_file: None,
        sign_in: None,
        commands: None,
    };
    let mut form = commscraft_ui::app::SignIn::default();
    let mut scripted = false;
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--demo" => a.demo = true,
            "--embed-windows" => a.embed_windows = true,
            "--lang" => {
                a.lang = Some(match it.next().as_deref() {
                    Some("de") => Lang::De,
                    Some("en") => Lang::En,
                    _ => return Err(USAGE.into()),
                })
            }
            "--view" => {
                a.view = match it.next().as_deref() {
                    Some("chats") => View::Chats,
                    Some("contacts") => View::Contacts,
                    Some("calls") => View::Calls,
                    Some("meetings") => View::Meetings,
                    Some("settings") => View::Settings,
                    Some("rooms") => View::Rooms,
                    _ => return Err(USAGE.into()),
                }
            }
            "--layout" => {
                a.layout = Some(match it.next().as_deref() {
                    Some("modern") => true,
                    Some("windows") => false,
                    _ => return Err(USAGE.into()),
                })
            }
            "--size" => {
                let v = it.next().ok_or(USAGE)?;
                let (w, h) = v.split_once('x').ok_or(USAGE)?;
                let w: f32 = w.parse().map_err(|_| USAGE)?;
                let h: f32 = h.parse().map_err(|_| USAGE)?;
                if !(640.0..=7680.0).contains(&w) || !(480.0..=4320.0).contains(&h) {
                    return Err("window size out of range".into());
                }
                a.size = (w, h);
                a.size_given = true;
            }
            "--screenshot" => a.screenshot = Some(PathBuf::from(it.next().ok_or(USAGE)?)),
            "--screenshot-after" => {
                a.screenshot_after = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .filter(|v| *v <= 600)
                    .ok_or(USAGE)?
            }
            "--ca-file" => a.ca_file = Some(PathBuf::from(it.next().ok_or(USAGE)?)),
            "--commands" => a.commands = Some(PathBuf::from(it.next().ok_or(USAGE)?)),
            "--sign-in" => {
                scripted = true;
                form.address = it.next().ok_or(USAGE)?;
            }
            "--user" => form.user = it.next().ok_or(USAGE)?,
            "--domain" => form.domain = it.next().ok_or(USAGE)?,
            "--server" => form.server = it.next().ok_or(USAGE)?,
            "--kerberos" => form.kerberos = true,
            "--tls-dsk" => form.tls_dsk = true,
            "--compression" => form.compression = true,
            "--remember" => form.remember = true,
            "--browser" => form.browser = true,
            "--sign-in-url-file" => {
                desktop::sign_in_url_file(PathBuf::from(it.next().ok_or(USAGE)?))
            }
            "-h" | "--help" => return Err(USAGE.into()),
            other => return Err(format!("unknown argument {other}\n{USAGE}")),
        }
    }
    if scripted {
        form.address = commscraft_ui::normalise_address(&form.address)
            .ok_or("--sign-in: not a SIP address")?;
        let mut line = String::new();
        if !form.browser {
            std::io::stdin()
                .read_line(&mut line)
                .map_err(|e| e.to_string())?;
        }
        form.password = line.trim_end_matches(['\r', '\n']).to_string();
        line.clear();
        // An empty line: the keyring's password (with --remember, for the last address).
        if form.password.is_empty() && !form.remember && !form.browser {
            return Err("--sign-in: no password on standard input".into());
        }
        a.sign_in = Some(form);
    }
    Ok(a)
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The language from LC_ALL, LC_MESSAGES or LANG.
/// The sign-in to start with: the last address, when its password is in the keyring, automatic
/// sign-in is on and the start is not a demo or screenshot run (the keyring's password is filled
/// in when the intent is handled).
fn auto_sign_in_form(ui: &CommsUi, quiet: bool) -> Option<commscraft_ui::app::SignIn> {
    let account = ui.stored_password_for.as_deref()?;
    (!quiet && ui.prefs.auto_sign_in && !account.is_empty()).then(|| commscraft_ui::app::SignIn {
        address: account.to_string(),
        remember: true,
        browser: ui.sign_in_browser(),
        ..Default::default()
    })
}

fn system_lang() -> Lang {
    for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(v) = std::env::var(var) {
            if !v.is_empty() {
                return Lang::from_locale(&v);
            }
        }
    }
    Lang::En
}

/// The local UTC offset in seconds: on Linux from `date +%z` (no time zone database in the
/// program), on Windows from the system's time zone (`jiff`).
#[cfg(windows)]
fn utc_offset() -> i64 {
    jiff::tz::TimeZone::try_system()
        .map(|tz| i64::from(tz.to_offset(jiff::Timestamp::now()).seconds()))
        .unwrap_or(0)
}

#[cfg(not(windows))]
fn utc_offset() -> i64 {
    let out = std::process::Command::new("date").arg("+%z").output();
    let Ok(out) = out else { return 0 };
    parse_offset(String::from_utf8_lossy(&out.stdout).trim()).unwrap_or(0)
}

#[cfg_attr(windows, allow(dead_code))]
fn parse_offset(v: &str) -> Option<i64> {
    let (sign, rest) = match v.as_bytes().first()? {
        b'+' => (1, v.get(1..)?),
        b'-' => (-1, v.get(1..)?),
        _ => return None,
    };
    if rest.len() != 4 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let h: i64 = rest.get(..2)?.parse().ok()?;
    let m: i64 = rest.get(2..)?.parse().ok()?;
    (h <= 14 && m < 60).then_some(sign * (h * 3600 + m * 60))
}

/// RGBA pixels of a PNG (bounded: the brand icon is 128 × 128).
/// The coloured emoticon pictures (Noto Color Emoji) decoded for the interface.
fn emoticon_pictures() -> Vec<(String, egui::ColorImage)> {
    emoticon_images::IMAGES
        .iter()
        .filter_map(|(emoji, png)| {
            let (w, h, rgba) = decode_png(png)?;
            let size = [usize::try_from(w).ok()?, usize::try_from(h).ok()?];
            Some((
                emoji.to_string(),
                egui::ColorImage::from_rgba_unmultiplied(size, &rgba),
            ))
        })
        .collect()
}

fn decode_png(bytes: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    let mut dec = png::Decoder::new(std::io::Cursor::new(bytes));
    dec.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = dec.read_info().ok()?;
    let (w, h) = (reader.info().width, reader.info().height);
    if w > 1024 || h > 1024 {
        return None;
    }
    let mut buf = vec![0u8; reader.output_buffer_size()?];
    let frame = reader.next_frame(&mut buf).ok()?;
    let data = buf.get(..frame.buffer_size())?.to_vec();
    let rgba = match frame.color_type {
        png::ColorType::Rgba => data,
        png::ColorType::Rgb => data
            .as_chunks::<3>()
            .0
            .iter()
            .flat_map(|[r, g, b]| [*r, *g, *b, 255])
            .collect(),
        _ => return None,
    };
    Some((w, h, rgba))
}

fn save_png(path: &std::path::Path, image: &egui::ColorImage) -> Result<(), String> {
    let file = std::fs::File::create(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let w = u32::try_from(image.width()).map_err(|e| e.to_string())?;
    let h = u32::try_from(image.height()).map_err(|e| e.to_string())?;
    let mut enc = png::Encoder::new(std::io::BufWriter::new(file), w, h);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    let mut writer = enc.write_header().map_err(|e| e.to_string())?;
    let bytes: Vec<u8> = image.pixels().iter().flat_map(|c| c.to_array()).collect();
    writer.write_image_data(&bytes).map_err(|e| e.to_string())
}

/// What the thread of the notification area icon shares with the app.
#[derive(Clone, Default)]
struct TrayControl {
    /// The signed-in worker's command queue (status changes go there directly).
    worker: std::sync::Arc<std::sync::Mutex<Option<std::sync::mpsc::SyncSender<ToWorker>>>>,
    /// "Notifications off", read by the worker's notifications.
    muted: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The window's context while there is a window (to wake it).
    ctx: std::sync::Arc<std::sync::Mutex<Option<egui::Context>>>,
    open: std::sync::Arc<std::sync::atomic::AtomicBool>,
    quit: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

/// Carries out the icon's menu in a thread of its own: a covered or closed window draws no
/// frames (Wayland), so the status, the notifications switch and quitting must not wait for
/// one. Opening and quitting wake the window or the background loop; quitting that finds
/// neither ticking signs out and ends the process after three seconds.
fn spawn_tray_actions(rx: std::sync::mpsc::Receiver<tray::TrayEvent>, c: TrayControl) {
    use std::sync::atomic::Ordering;
    let wake = |c: &TrayControl| {
        if let Some(ctx) = c.ctx.lock().ok().and_then(|g| g.clone()) {
            ctx.request_repaint();
        }
    };
    let _ = std::thread::Builder::new()
        .name("tray-actions".into())
        .spawn(move || {
            for e in rx {
                match e {
                    tray::TrayEvent::Presence(p) => {
                        if let Some(tx) = c.worker.lock().ok().and_then(|g| g.clone()) {
                            let _ = tx.try_send(ToWorker::SetPresence(p));
                        }
                    }
                    tray::TrayEvent::Mute(m) => c.muted.store(m, Ordering::Relaxed),
                    tray::TrayEvent::Open => {
                        c.open.store(true, Ordering::Relaxed);
                        wake(&c);
                    }
                    tray::TrayEvent::Quit => {
                        c.quit.store(true, Ordering::Relaxed);
                        wake(&c);
                        std::thread::sleep(Duration::from_secs(3));
                        if let Some(tx) = c.worker.lock().ok().and_then(|g| g.clone()) {
                            let _ = tx.try_send(ToWorker::SignOut);
                            std::thread::sleep(Duration::from_millis(1500));
                        }
                        std::process::exit(0);
                    }
                }
            }
        });
}

pub(crate) struct DesktopApp {
    pub(crate) ui: CommsUi,
    /// The main window's size changed and is not saved yet (since when); `None` also in demo
    /// and screenshot runs, which keep nothing.
    size_changed: Option<std::time::Instant>,
    keeps_size: bool,
    lang: Lang,
    /// Screenshots to take, each with "close the window afterwards".
    /// Screenshots to take: file, close afterwards, the window (`None`: the main window).
    pub(crate) shots: std::collections::VecDeque<(PathBuf, bool, Option<commscraft_ui::app::Win>)>,
    /// When the pending screenshot was asked for (given up after a while).
    pub(crate) shot_since: Option<Instant>,
    commands: Option<std::sync::mpsc::Receiver<String>>,
    pub(crate) close_at: Option<std::time::Instant>,
    frames: u32,
    shot_rx: Option<std::sync::mpsc::Receiver<std::sync::Arc<egui::ColorImage>>>,
    /// Results of the audio device tests.
    audio_test: (
        std::sync::mpsc::Sender<AppEvent>,
        std::sync::mpsc::Receiver<AppEvent>,
    ),
    /// The calls' transcripts (consent of all, owner decisions of 2026-12-01).
    transcripts: std::collections::BTreeMap<u32, Transcript>,
    /// Stops the running model downloads (setup assistant).
    model_cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// The background picture the file chooser returned (#249).
    background_pick: (
        std::sync::mpsc::Sender<PathBuf>,
        std::sync::mpsc::Receiver<PathBuf>,
    ),
    worker: Option<session::Worker>,
    worker_done: bool,
    /// The password to keep in the keyring once the sign-in succeeded (the user asked for it).
    pending_store: Option<(String, zeroize::Zeroizing<String>)>,
    /// The user's choice to remember the identity provider sign-in of the running session,
    /// shared with its worker (SR-84): "forget" turns it off there too.
    retention: Option<oidc_signin::Retention>,
    pub(crate) ctx: Option<egui::Context>,
    ca: Option<Vec<u8>>,
    started: std::time::Instant,
    screenshot_after: u64,
    /// The desktop session's idle time (status automation).
    idle: Option<idle::Idle>,
    /// The desktop's colour scheme (asked once "as the system" is chosen).
    appearance: Option<appearance::Appearance>,
    /// The desktop's global shortcuts while the user wants them (MCE-06).
    global_keys: Option<global_keys::GlobalKeys>,
    /// The sound devices as read again every few seconds (plugged in or out; MCE-05).
    devices_rx: Option<std::sync::mpsc::Receiver<Vec<commscraft_ui::app::AudioDevice>>>,
    /// The machine activity last handed to the session.
    machine: commscraft_presence::MachineActivity,
    /// A test script's idle time in place of the desktop's (`idle SECONDS`).
    pub(crate) idle_override: Option<u64>,
    /// The desktop's notification service, asked for once (`None` inside: none there); not
    /// used for demos and screenshots. The session worker shows the notifications.
    notifier: Option<Option<std::sync::Arc<notify::Notifier>>>,
    /// The sources offered in the share picker, in its order (Windows, SR-112).
    share_sources: Vec<Picked>,
    /// The share picked from `share_sources` goes over RDP with control (Windows).
    share_control: bool,
    /// What the worker needs to know about the interface for them.
    notes_ui: notify::UiState,
    /// The dictionary being built for this language (spell checking).
    spell_rx: Option<
        std::sync::mpsc::Receiver<Option<std::sync::Arc<dyn commscraft_ui::spell::Speller>>>,
    >,
    spell_lang: Option<Lang>,
    /// The notification area icon, asked for once (`None` inside: no host); not for demos and
    /// screenshots.
    tray: Option<Option<tray::Tray>>,
    /// What the icon shows now.
    tray_shown: Option<tray::Shown>,
    /// The main window was closed into the notification area: the session goes on.
    background: bool,
    /// The Camera portal was asked (once, when the window first had the focus: GNOME shows its
    /// access dialog only for the focused program).
    camera_asked: bool,
    /// The camera's live picture while the options' video page is open: (device, stream).
    preview: Option<(String, commscraft_client::video_call::Preview)>,
    /// The effect and picture the preview was last given from the open options (I-14).
    preview_effect: Option<PreviewKey>,
    /// In the background: something wants the window back (the icon, a notification, a call).
    wants_window: bool,
    /// Quit chosen in the icon's menu.
    quit: bool,
    /// Shared with the thread that carries out the icon's menu.
    tray_control: TrayControl,
}

impl DesktopApp {
    /// Desktop notifications (shown by the session worker): the interface tells it that it is
    /// seen and whether message notifications are quiet; without a notification service the
    /// interface keeps its own notification window.
    fn notes_tick(&mut self) {
        self.notes_tick_seen(true);
    }

    /// The options' video page shows the chosen camera live (as the Windows client does): the
    /// preview runs while the page is open and starts anew when another camera is chosen.
    fn preview_tick(&mut self, ctx: &egui::Context) {
        // The preview shows the effect being chosen at once, before OK (I-14); calls follow
        // only the confirmed preferences.
        let draft = self.ui.prefs_draft().map(|d| {
            (
                d.video_effect,
                d.video_background.clone(),
                d.avatar,
                (d.auto_framing, d.light_fix),
            )
        });
        if draft != self.preview_effect {
            commscraft_video_effects::improve::set_preview_improvements(
                draft.as_ref().map(|d| d.3),
            );
            commscraft_video_effects::set_preview_effect(self.ui.prefs_draft().map(effect_of));
            self.preview_effect = draft;
        }
        let wanted = self.ui.camera_preview_wanted().map(|d| {
            if d.trim().is_empty() {
                desktop::default_camera()
            } else {
                d.trim().to_string()
            }
        });
        match (&wanted, &self.preview) {
            (Some(d), Some((current, _))) if d == current => {}
            (Some(d), _) => {
                self.preview = Some((d.clone(), commscraft_client::video_call::start_preview(d)));
            }
            (None, Some(_)) => {
                self.preview = None;
                self.ui.camera_preview = None;
            }
            (None, None) => {}
        }
        let Some((_, p)) = &self.preview else {
            return;
        };
        if let Ok(e) = p.failed.try_recv() {
            if std::env::var_os("COMMSCRAFT_VERBOSE").is_some() {
                eprintln!("camera preview: {e}");
            }
        }
        if let Some((w, h, rgba)) = p.frames.try_iter().last() {
            let img = egui::ColorImage::from_rgba_unmultiplied(
                [
                    usize::try_from(w).unwrap_or(0),
                    usize::try_from(h).unwrap_or(0),
                ],
                &rgba,
            );
            match &mut self.ui.camera_preview {
                Some(t) => t.set(img, egui::TextureOptions::LINEAR),
                None => {
                    self.ui.camera_preview =
                        Some(ctx.load_texture("camera-preview", img, egui::TextureOptions::LINEAR));
                }
            }
        }
        ctx.request_repaint_after(std::time::Duration::from_millis(66));
    }

    /// A click on one of our notifications hands an activation token (Desktop Notifications
    /// Specification 1.2); the notification thread brings the main window to the front with it
    /// at once (xdg-activation on Wayland). Here the conversation windows then open anew in
    /// front of it.
    fn activate_from_notification(&mut self, ctx: &egui::Context, frame: &eframe::Frame) {
        #[cfg(not(target_os = "linux"))]
        let _ = frame;
        #[cfg(target_os = "linux")]
        commscraft_wayland_activation::global().track(frame);
        let Some(Some(n)) = &self.notifier else {
            return;
        };
        if n.take_activated() {
            // Windows: a click on a toast lets the program come to the front; the window
            // itself is brought there here (on Linux the activation token did it).
            #[cfg(windows)]
            {
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            }
            self.ui.raise_conversations_at = Some(ctx.input(|i| i.time) + 0.3);
            ctx.request_repaint();
        }
    }

    /// As [`Self::notes_tick`]; `seen` false in the background (no window, notifications shown).
    fn notes_tick_seen(&mut self, seen: bool) {
        use std::sync::atomic::Ordering;
        let available = self
            .notifier
            .get_or_insert_with(|| notify::Notifier::start().map(std::sync::Arc::new))
            .as_ref()
            .is_some_and(|n| n.shows());
        self.ui.system_notifications = available;
        if seen {
            self.notes_ui
                .last_frame_ms
                .store(notify::now_ms(), Ordering::Relaxed);
        }
        self.notes_ui
            .messages_quiet
            .store(self.ui.quiet_for_messages(), Ordering::Relaxed);
    }

    /// Spell checking: the dictionary of the interface's language, built in the background;
    /// again when the language changes.
    fn spell_tick(&mut self) {
        if !self.ui.prefs.spell_check {
            return;
        }
        let lang = self.ui.prefs.lang;
        if self.spell_lang != Some(lang) {
            self.spell_lang = Some(lang);
            self.ui.speller = None;
            self.spell_rx = Some(spell::start(lang));
        }
        if let Some(Ok(d)) = self.spell_rx.as_ref().map(|r| r.try_recv()) {
            self.ui.speller = d;
            self.spell_rx = None;
        }
    }

    /// The status automation: idle time against the user's limits; a change goes to the
    /// session, which publishes the machine state again.
    fn idle_tick(&mut self) {
        if self.worker.is_none() {
            self.machine = commscraft_presence::MachineActivity::Active;
            return;
        }
        let idle = self.idle.get_or_insert_with(idle::Idle::start);
        let a = idle::activity(
            self.idle_override.or(idle.seconds()),
            self.ui.prefs.inactive_minutes,
            self.ui.prefs.away_minutes,
        );
        if a != self.machine
            && self
                .worker
                .as_ref()
                .is_some_and(|w| w.send(ToWorker::MachineActivity(a)))
        {
            self.machine = a;
        }
    }

    /// The global shortcuts: bound while the user wants them, their events to the interface.
    fn keys_tick(&mut self) {
        let want = self.ui.prefs.global_shortcuts && self.shots.is_empty();
        if want && self.global_keys.is_none() {
            let t = self.ui.t;
            self.global_keys = Some(global_keys::GlobalKeys::start(
                t.key_mute,
                t.key_talk,
                self.repaint(),
            ));
        } else if !want && self.global_keys.take().is_some() {
            // A push-to-talk key held while the shortcuts go counts as released (its release
            // would never be reported), so the microphone does not stay open.
            self.ui.global_key(commscraft_ui::GlobalKey::TalkUp);
        }
        let keys = self
            .global_keys
            .as_ref()
            .map(|g| g.take())
            .unwrap_or_default();
        for k in keys {
            self.ui.global_key(k);
        }
    }

    /// Devices plugged in or out: the list in the interface; a running call leaves a chosen
    /// device that is gone for the default one and comes back to it when it is there again.
    fn devices_tick(&mut self) {
        if self.ui.demo || !self.shots.is_empty() {
            return;
        }
        if self.devices_rx.is_none() {
            self.devices_rx = Some(desktop::watch_sound_devices(self.repaint()));
        }
        let Some(list) = self.devices_rx.as_ref().and_then(|rx| rx.try_iter().last()) else {
            return;
        };
        if list == self.ui.audio_devices {
            return;
        }
        self.ui.audio_devices = list;
        let p = &self.ui.prefs;
        let (audio_device, mic_device) = (
            present(&p.audio_device, &self.ui.audio_devices),
            present(&p.mic_device, &self.ui.audio_devices),
        );
        if let Some(w) = &self.worker {
            w.send(ToWorker::AudioDevices {
                audio_device,
                mic_device,
            });
        }
    }

    fn start_demo(&mut self) {
        demo::start(&mut self.ui, now());
    }

    /// Asks the window to draw again, from another thread.
    fn repaint(&self) -> desktop::Repaint {
        let ctx = self.ctx.clone();
        std::sync::Arc::new(move || {
            if let Some(c) = &ctx {
                c.request_repaint();
            }
        })
    }

    pub(crate) fn handle(&mut self, intent: UiIntent) {
        // What concerns the main window itself.
        let root = |c: egui::ViewportCommand| {
            if let Some(ctx) = &self.ctx {
                ctx.send_viewport_cmd_to(egui::ViewportId::ROOT, c);
            }
        };
        match intent {
            UiIntent::Minimize => return root(egui::ViewportCommand::Minimized(true)),
            UiIntent::FocusMain => return root(egui::ViewportCommand::Focus),
            UiIntent::OpenRecordings => {
                desktop::open_recordings();
                return;
            }
            UiIntent::OpenDownloads => {
                desktop::open_downloads();
                return;
            }
            UiIntent::SendFile { key } if !self.ui.demo => {
                self.send_file(key);
                return;
            }
            UiIntent::SharePresentation { key } if !self.ui.demo => {
                self.share_presentation(key);
                return;
            }
            UiIntent::Transcript { call, on } => {
                if on {
                    self.transcript_ask(call);
                } else if let Some(change) = self
                    .transcripts
                    .get_mut(&call)
                    .and_then(|t| t.consent.end())
                {
                    self.transcript_change(call, change);
                }
                return;
            }
            UiIntent::InstallModels(names) => {
                if self.model_cancel.is_some() {
                    return;
                }
                let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                self.model_cancel = Some(cancel.clone());
                let (tx, repaint) = (self.audio_test.0.clone(), self.repaint());
                std::thread::spawn(move || install_models(&names, &cancel, &tx, &repaint));
                return;
            }
            UiIntent::InstallOpenH264 => {
                let (tx, repaint) = (self.audio_test.0.clone(), self.repaint());
                std::thread::spawn(move || install_openh264(&tx, &repaint));
                return;
            }
            UiIntent::CancelModels => {
                if let Some(c) = &self.model_cancel {
                    c.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                return;
            }
            UiIntent::RemoveModel(name) => {
                use commscraft_client::models;
                if let (Some(root), Some(m)) = (models::root(), models::model(&name)) {
                    if let Err(e) = models::remove_in(&root, m) {
                        eprintln!("model not removed: {e}");
                    }
                }
                self.ui.apply(AppEvent::Models(model_infos()));
                return;
            }
            UiIntent::SetupSeen => {
                self.ui.prefs.models_seen = commscraft_client::models::MANIFEST_VERSION;
                if let Err(e) = prefs::save(&self.ui.prefs) {
                    eprintln!("preferences not saved: {e}");
                }
                return;
            }
            UiIntent::ChooseBackground => {
                // The portal's dialog blocks: in a thread of its own.
                let (tx, title) = (
                    self.background_pick.0.clone(),
                    self.ui.t.opt_background_choose,
                );
                let notices = self.audio_test.0.clone();
                let repaint = self.repaint();
                std::thread::spawn(move || {
                    match desktop::choose(desktop::Choose::Picture, title) {
                        Ok(Some(p)) => {
                            let _ = tx.send(p);
                        }
                        Ok(None) => return,
                        Err(e) => {
                            let _ = notices.send(AppEvent::Notice(NoticeKind::Warning, e, now()));
                        }
                    }
                    repaint();
                });
                return;
            }
            UiIntent::SendEmail { address } => {
                desktop::send_email(&address);
                return;
            }
            UiIntent::TestSpeaker { device } => {
                desktop::test_speaker(device, self.audio_test.0.clone(), self.repaint());
                return;
            }
            UiIntent::TestMicrophone { device } => {
                desktop::test_microphone(device, self.audio_test.0.clone(), self.repaint());
                return;
            }
            UiIntent::Quit => {
                // Closing the window signs out (the worker sees the window go).
                return root(egui::ViewportCommand::Close);
            }
            _ => {}
        }
        if self.ui.demo {
            match intent {
                UiIntent::SignOut => self.reset(),
                // The demo never writes the user's preferences.
                UiIntent::PrefsChanged => {}
                i => {
                    // A joined demo meeting comes as the session would report it (nothing is
                    // sent), so its window, stage and participants are shown.
                    let events = demo::meeting_events(&self.ui.state, &i, now(), self.lang);
                    demo::handle(&mut self.ui.state, &i, now(), self.lang);
                    for e in events {
                        self.ui.apply(e);
                    }
                    demo::mark(&mut self.ui.state);
                }
            }
            return;
        }
        if let UiIntent::StartDemo = intent {
            self.start_demo();
            return;
        }
        if let UiIntent::SignIn(mut form) = intent {
            // The keyring's password when the field stayed empty.
            if form.password.is_empty()
                && !form.browser
                && self.ui.stored_password_for.as_deref() == Some(form.address.as_str())
            {
                match vault::load(&form.address) {
                    Some(pw) => form.password = pw.to_string(),
                    None => self.ui.state.apply(AppEvent::Notice(
                        NoticeKind::Warning,
                        "the keyring gave no password".into(),
                        now(),
                    )),
                }
            }
            self.pending_store = (form.remember && !form.browser && !form.password.is_empty())
                .then(|| {
                    (
                        form.address.clone(),
                        zeroize::Zeroizing::new(form.password.clone()),
                    )
                });
            self.ui.prefs.last_address = form.address.clone();
            let ctx = self.ctx.clone();
            let repaint: Box<dyn Fn() + Send> = Box::new(move || {
                if let Some(c) = &ctx {
                    c.request_repaint();
                }
            });
            self.notes_tick();
            let notes = self.notifier.clone().flatten().map(|n| {
                notify::WorkerNotes::new(n, self.notes_ui.clone(), self.ui.prefs.lang.texts())
            });
            let retention = oidc_signin::Retention::keyring(form.remember);
            self.retention = Some(retention.clone());
            self.worker = Some(session::Worker::start(
                form,
                retention,
                self.ca.clone(),
                repaint,
                notes,
            ));
            // The worker starts with the defaults: the user's settings at once.
            let p = &self.ui.prefs;
            if let Some(w) = &self.worker {
                w.send(ToWorker::Settings {
                    camera: p.camera.trim().to_string(),
                    sounds: p.sounds,
                    quiet_busy: p.quiet_sounds_busy,
                    save_history: p.save_history,
                    audio_device: present(&p.audio_device, &self.ui.audio_devices),
                    mic_device: present(&p.mic_device, &self.ui.audio_devices),
                    ring_device: p.ring_device.clone(),
                    location: if p.show_location {
                        p.location.clone()
                    } else {
                        String::new()
                    },
                    block_strangers: p.block_strangers,
                    show_my_picture: p.show_my_picture,
                    message_style: commscraft_im::html::Style {
                        bold: p.im_bold,
                        italic: p.im_italic,
                        underline: p.im_underline,
                        color: p.im_color,
                    },
                });
            }
            return;
        }
        if matches!(
            intent,
            UiIntent::StartGroup { .. }
                | UiIntent::JoinMeeting { .. }
                | UiIntent::AcceptInvitation { .. }
        ) {
            self.ui.expect_group();
        }
        let state = &mut self.ui.state;
        let session_of = |k| state.conversation(k).and_then(|c| c.session);
        let cmd = match intent {
            UiIntent::SetPresence(p) => Some(ToWorker::SetPresence(p)),
            UiIntent::SetLocation(location) => {
                // Kept with the preferences; the last ones used offered again.
                let p = &mut self.ui.prefs;
                p.location = location.clone();
                if !location.is_empty() {
                    p.recent_locations.retain(|l| l != &location);
                    p.recent_locations.insert(0, location.clone());
                    p.recent_locations.truncate(prefs::MAX_RECENT_LOCATIONS);
                }
                if let Err(e) = prefs::save(&self.ui.prefs) {
                    eprintln!("preferences not saved: {e}");
                }
                // Published only while the others may see it.
                Some(ToWorker::SetLocation(if self.ui.prefs.show_location {
                    location
                } else {
                    String::new()
                }))
            }
            UiIntent::ShowLocation(show) => {
                self.ui.prefs.show_location = show;
                if let Err(e) = prefs::save(&self.ui.prefs) {
                    eprintln!("preferences not saved: {e}");
                }
                Some(ToWorker::SetLocation(if show {
                    self.ui.prefs.location.clone()
                } else {
                    String::new()
                }))
            }
            UiIntent::ShareScreen {
                key,
                windows,
                control,
            } => {
                // SR-112: on Windows the user picks the desktop, a monitor or a window in a
                // window of its own, and nothing is shared before that; with control only the
                // main monitor is offered (a window with control is refused with the reason by
                // `rdp_capture`).
                #[cfg(windows)]
                {
                    // CS-11: a meeting that takes a single application gets a window only.
                    let window_only = self
                        .ui
                        .state
                        .conversation(key)
                        .is_some_and(|c| c.is_group() && c.share_window_only);
                    if !control || !(windows || window_only) {
                        use commscraft_client::screen::Source;
                        let main = commscraft_client::screen::main_monitor();
                        let choices: Vec<_> = commscraft_client::screen::choices()
                            .into_iter()
                            .filter(|c| match &c.source {
                                _ if control => main.as_ref() == Some(&c.source),
                                Source::Window { .. } => true,
                                Source::Desktop | Source::Monitor { .. } => !window_only,
                            })
                            .collect();
                        // Nothing to offer (no main monitor found): the share below says why.
                        if !choices.is_empty() {
                            let shown = choices.iter().map(share_choice).collect();
                            // Kept only for a question that is asked: the answer's index is
                            // into it.
                            if self.ui.confirm_desktop_share(key, shown, windows) {
                                self.share_sources =
                                    choices.into_iter().map(|c| c.source).collect();
                                self.share_control = control;
                            }
                            return;
                        }
                    }
                }
                self.share_screen(key, windows, control, None);
                return;
            }
            UiIntent::ShareDesktopConfirmed { key, choice } => {
                let picked = std::mem::take(&mut self.share_sources)
                    .into_iter()
                    .nth(choice);
                let control = std::mem::take(&mut self.share_control);
                if picked.is_some() {
                    self.share_screen(key, false, control, picked);
                }
                return;
            }
            UiIntent::AnswerControl { call, yes } => Some(ToWorker::AnswerControl { call, yes }),
            UiIntent::GiveControl { call, on } => Some(ToWorker::GiveControl { call, on }),
            UiIntent::AutoControl { call, on } => Some(ToWorker::AutoControl { call, on }),
            UiIntent::FileDecision { id, accept } => Some(ToWorker::FileDecision { id, accept }),
            UiIntent::ResetStatus => Some(ToWorker::ResetStatus),
            UiIntent::SetForwarding(f) => Some(ToWorker::SetForwarding(f)),
            UiIntent::SetDelegate { uri, add } => Some(ToWorker::SetDelegate { uri, add }),
            UiIntent::CallOnBehalf { peer, boss } => Some(ToWorker::CallOnBehalf { peer, boss }),
            UiIntent::SetNote(n) => Some(ToWorker::SetNote(n)),
            UiIntent::StartConversation { key, peer } => {
                Some(ToWorker::StartConversation { key, peer })
            }
            UiIntent::SetUrgent { key, urgent } => Some(ToWorker::SetUrgent {
                key,
                session: session_of(key),
                urgent,
            }),
            UiIntent::SendMessage { key, text } => Some(ToWorker::SendText {
                key,
                session: session_of(key),
                text,
            }),
            UiIntent::Typing { key, typing } => Some(ToWorker::Typing {
                key,
                session: session_of(key),
                typing,
            }),
            UiIntent::EndConversation { key } => Some(ToWorker::EndConversation {
                key,
                session: session_of(key),
            }),
            UiIntent::StartGroup { invite } => Some(ToWorker::StartGroup { invite }),
            UiIntent::InviteToGroup { key, peer } => {
                session_of(key).map(|session| ToWorker::InviteToGroup { session, peer })
            }
            UiIntent::JoinMeeting { focus } => Some(ToWorker::JoinConference { focus }),
            UiIntent::JoinMeetingLink { link } => Some(ToWorker::JoinMeetingLink(link)),
            UiIntent::RateCall { id, stars } => Some(ToWorker::RateCall { id, stars }),
            UiIntent::LoadHistory => Some(ToWorker::LoadHistory),
            UiIntent::OpenHistory { id } => Some(ToWorker::OpenHistory { id }),
            UiIntent::TransferToCall { id, target } => {
                Some(ToWorker::TransferToCall { id, target })
            }
            UiIntent::JoinMeetingAudio { key } => {
                session_of(key).map(|session| ToWorker::JoinMeetingAudio { session })
            }
            UiIntent::JoinMeetingVideo { key } => {
                session_of(key).map(|session| ToWorker::JoinMeetingVideo { session })
            }
            UiIntent::AcceptE2eeKey { key, uri } => {
                session_of(key).map(|session| ToWorker::AcceptE2eeKey { session, uri })
            }
            UiIntent::ViewMeetingScreen { key } => {
                session_of(key).map(|session| ToWorker::ViewMeetingScreen { session })
            }
            UiIntent::ScheduleMeeting {
                subject,
                minutes,
                access,
                join,
            } => Some(ToWorker::ScheduleMeeting {
                subject,
                minutes,
                access,
                join,
            }),
            UiIntent::ChangeMeeting {
                conference_id,
                subject,
                minutes,
                access,
            } => Some(ToWorker::ChangeMeeting {
                conference_id,
                subject,
                minutes,
                access,
            }),
            UiIntent::CancelMeeting { conference_id } => {
                Some(ToWorker::CancelMeeting { conference_id })
            }
            UiIntent::ConferenceCommand { key, command } => {
                session_of(key).map(|session| ToWorker::ConferenceCommand { session, command })
            }
            UiIntent::ParticipantVolume { key, user, percent } => {
                session_of(key).map(|session| ToWorker::ParticipantVolume {
                    session,
                    user,
                    percent,
                })
            }
            UiIntent::JoinContent { key } => {
                session_of(key).map(|session| ToWorker::JoinContent { session })
            }
            UiIntent::LeaveContent { key } => {
                session_of(key).map(|session| ToWorker::LeaveContent { session })
            }
            UiIntent::Vote {
                key,
                content,
                choice,
            } => session_of(key).map(|session| ToWorker::Vote {
                session,
                content,
                choice,
            }),
            UiIntent::CreateContent { key, content } => {
                session_of(key).map(|session| ToWorker::CreateContent { session, content })
            }
            UiIntent::Draw { key, content, draw } => {
                session_of(key).map(|session| ToWorker::Draw {
                    session,
                    content,
                    draw,
                })
            }
            UiIntent::PresentSlide { key, content, at } => {
                session_of(key).map(|session| ToWorker::PresentSlide {
                    session,
                    content,
                    at,
                })
            }
            UiIntent::EditNote {
                key,
                content,
                version,
                text,
            } => session_of(key).map(|session| ToWorker::EditNote {
                session,
                content,
                version,
                text,
            }),
            UiIntent::AcceptInvitation { index } => {
                if index < state.invitations.len() {
                    let inv = state.invitations.remove(index);
                    Some(ToWorker::JoinConference { focus: inv.focus })
                } else {
                    None
                }
            }
            UiIntent::DeclineInvitation { index } => {
                if index < state.invitations.len() {
                    state.invitations.remove(index);
                }
                None
            }
            UiIntent::RefreshMeetings => Some(ToWorker::RefreshMeetings),
            UiIntent::CreateStaticMeeting => Some(ToWorker::CreateStaticMeeting),
            UiIntent::RemoteControl { call, on } => Some(ToWorker::RemoteControl { call, on }),
            UiIntent::RemoteInput { call, input } => Some(ToWorker::RemoteInput {
                call,
                input: input.into_iter().map(remote_input).collect(),
            }),
            UiIntent::CallUser { peer } => Some(ToWorker::CallUser { peer }),
            UiIntent::Transfer { id, peer } => Some(ToWorker::Transfer { id, peer }),
            UiIntent::VideoCall { peer } => Some(ToWorker::VideoCall { peer }),
            UiIntent::AnswerVideo { id } => Some(ToWorker::AnswerVideo { id }),
            UiIntent::ViewScreen { id } => Some(ToWorker::ViewScreen { id }),
            UiIntent::LoadRooms => Some(ToWorker::LoadRooms),
            UiIntent::SendToRoom { room, text } => Some(ToWorker::SendToRoom { room, text }),
            UiIntent::AnswerCall { id } => Some(ToWorker::AnswerCall { id }),
            UiIntent::HangUp { id } => Some(ToWorker::HangUp { id }),
            UiIntent::Hold { id, hold } => Some(ToWorker::Hold { id, hold }),
            UiIntent::Mute { id, muted } => Some(ToWorker::Mute { id, muted }),
            UiIntent::CallVideo { id, on } => Some(ToWorker::CallVideo { id, on }),
            UiIntent::SignOut => {
                if self.worker.is_none() {
                    self.reset();
                    return;
                }
                Some(ToWorker::SignOut)
            }
            UiIntent::SearchDirectory { text } => Some(ToWorker::Search { text }),
            UiIntent::PrefsChanged => {
                if let Err(e) = prefs::save(&self.ui.prefs) {
                    eprintln!("preferences not saved: {e}");
                }
                apply_voice(&self.ui.prefs);
                apply_video_effect(&self.ui.prefs);
                commscraft_client::captions::set_enabled(self.ui.prefs.captions);
                commscraft_client::captions::set_translation(translate_to(&self.ui.prefs));
                if self.ui.prefs.autostart != autostart::autostart_enabled() {
                    if let Err(e) = autostart::set_autostart(self.ui.prefs.autostart) {
                        eprintln!("autostart not changed: {e}");
                        self.ui.prefs.autostart = autostart::autostart_enabled();
                    }
                }
                self.lang = self.ui.prefs.lang;
                let p = &self.ui.prefs;
                Some(ToWorker::Settings {
                    camera: p.camera.trim().to_string(),
                    sounds: p.sounds,
                    quiet_busy: p.quiet_sounds_busy,
                    save_history: p.save_history,
                    audio_device: present(&p.audio_device, &self.ui.audio_devices),
                    mic_device: present(&p.mic_device, &self.ui.audio_devices),
                    ring_device: p.ring_device.clone(),
                    location: if p.show_location {
                        p.location.clone()
                    } else {
                        String::new()
                    },
                    block_strangers: p.block_strangers,
                    show_my_picture: p.show_my_picture,
                    message_style: commscraft_im::html::Style {
                        bold: p.im_bold,
                        italic: p.im_italic,
                        underline: p.im_underline,
                        color: p.im_color,
                    },
                })
            }
            UiIntent::Dtmf { id, digits } => Some(ToWorker::Dtmf { id, digits }),
            UiIntent::ExpandGroup { email } => Some(ToWorker::ExpandGroup { email }),
            UiIntent::AddContact { uri, name, group } => {
                Some(ToWorker::Contacts(ContactChange::Add { uri, name, group }))
            }
            UiIntent::RemoveContact { uri } => {
                Some(ToWorker::Contacts(ContactChange::Remove { uri }))
            }
            UiIntent::MoveContact { uri, group } => {
                Some(ToWorker::Contacts(ContactChange::Move { uri, group }))
            }
            UiIntent::CopyContact { uri, group } => {
                Some(ToWorker::Contacts(ContactChange::Copy { uri, group }))
            }
            UiIntent::AddGroup { name } => {
                Some(ToWorker::Contacts(ContactChange::AddGroup { name }))
            }
            UiIntent::RenameGroup { name, to } => {
                Some(ToWorker::Contacts(ContactChange::RenameGroup { name, to }))
            }
            UiIntent::DeleteGroup { name } => {
                Some(ToWorker::Contacts(ContactChange::DeleteGroup { name }))
            }
            UiIntent::RemoveDistributionGroup { email } => {
                Some(ToWorker::Contacts(ContactChange::RemoveDistribution {
                    email,
                }))
            }
            UiIntent::SetRelation { uri, relation } => {
                Some(ToWorker::Contacts(ContactChange::Relation {
                    uri,
                    relation,
                }))
            }
            UiIntent::AcknowledgeSubscriber { uri } => {
                Some(ToWorker::Contacts(ContactChange::Acknowledge { uri }))
            }
            UiIntent::AnswerTrust(yes) => Some(ToWorker::AnswerTrust(yes)),
            UiIntent::ForgetPassword => {
                self.forget_credentials();
                None
            }
            UiIntent::Quit
            | UiIntent::Minimize
            | UiIntent::OpenRecordings
            | UiIntent::OpenDownloads
            | UiIntent::SendFile { .. }
            | UiIntent::SharePresentation { .. }
            | UiIntent::ChooseBackground
            | UiIntent::Transcript { .. }
            | UiIntent::InstallModels(_)
            | UiIntent::InstallOpenH264
            | UiIntent::CancelModels
            | UiIntent::RemoveModel(_)
            | UiIntent::SetupSeen
            | UiIntent::FocusMain
            | UiIntent::SendEmail { .. }
            | UiIntent::TestSpeaker { .. }
            | UiIntent::TestMicrophone { .. } => None,
            UiIntent::StartDemo | UiIntent::SignIn(_) => None,
        };
        if let Some(c) = cmd {
            let sent = self.worker.as_ref().is_some_and(|w| w.send(c));
            if !sent {
                self.ui.state.apply(AppEvent::Notice(
                    NoticeKind::Error,
                    "the session is not running or busy – the action was not sent".into(),
                    now(),
                ));
            }
        }
    }

    /// Back to the sign-in screen with an empty state (nothing of the last session stays).
    fn reset(&mut self) {
        let logo = self.ui.logo.take();
        let view = self.ui.view();
        let kept = if self.ui.demo {
            prefs::load()
        } else {
            self.ui.prefs.clone()
        };
        self.ui = CommsUi::new(self.lang, self.ui.utc_offset);
        self.ui.logo = logo;
        self.ui.prefs = kept;
        self.ui.audio_devices = desktop::sound_devices();
        self.ui.cameras = desktop::cameras();
        self.ui.set_emoticon_images(emoticon_pictures());
        self.ui.picture_decoder = Some(e2ee_content::decode_picture);
        self.ui.set_view(view);
        self.worker = None;
    }

    /// "Remove the stored sign-in data" (SR-84): the password and the identity provider sign-in
    /// leave the keyring, a password still waiting for the sign-in is dropped, and the running
    /// session stores nothing more; the user sees what happened.
    fn forget_credentials(&mut self) {
        let Some(account) = self.ui.stored_password_for.take() else {
            return;
        };
        self.pending_store = None;
        let mut failed = vault::has(&account)
            .then(|| vault::forget(&account).err())
            .flatten();
        let oidc = match self
            .retention
            .as_ref()
            .filter(|_| self.ui.prefs.last_address == account)
        {
            Some(r) => r.forget(&account),
            None => oidc_signin::Keyring.forget(&account),
        };
        failed = failed.or(oidc.err());
        self.ui.set_sign_in_remember(false);
        let t = self.ui.t;
        let notice = match failed {
            None => (NoticeKind::Info, t.opt_forgotten.to_string()),
            Some(e) => {
                // Still there: the button stays, so the user can try again.
                self.ui.stored_password_for = Some(account);
                (
                    NoticeKind::Warning,
                    format!("{} ({e})", t.opt_forget_failed),
                )
            }
        };
        self.ui
            .state
            .apply(AppEvent::Notice(notice.0, notice.1, now()));
    }

    /// After a successful sign-in: keep the password if asked, remember the address.
    fn after_sign_in(&mut self) {
        if let Some((account, pw)) = self.pending_store.take() {
            match vault::store(&account, &pw) {
                Ok(()) => self.ui.stored_password_for = Some(account),
                Err(e) => self.ui.state.apply(AppEvent::Notice(
                    NoticeKind::Warning,
                    format!("the password could not be kept in the keyring ({e})"),
                    now(),
                )),
            }
        }
        // The first browser sign-in with "remember": the worker kept it before the sign-in
        // ended; the window shows it as stored, so it can be removed (SR-84).
        let address = self.ui.prefs.last_address.clone();
        if self.ui.stored_password_for.is_none()
            && self.retention.as_ref().is_some_and(|r| r.remembers())
            && vault::has_oidc(&address)
        {
            self.ui.stored_password_for = Some(address);
            let t = self.ui.t;
            self.ui.state.apply(AppEvent::Notice(
                NoticeKind::Info,
                t.sign_in_kept.to_string(),
                now(),
            ));
        }
        if let Err(e) = prefs::save(&self.ui.prefs) {
            eprintln!("preferences not saved: {e}");
        }
    }

    /// Sending a file to the conversation's peer: the desktop's file chooser runs in a thread of
    /// its own (it waits for the user), then the path goes to the worker.
    fn send_file(&mut self, key: commscraft_ui::model::ConvKey) {
        let Some(peer) = self.ui.state.conversation(key).and_then(|c| c.peer.clone()) else {
            return;
        };
        let Some(tx) = self.worker.as_ref().map(|w| w.sender()) else {
            return;
        };
        let notices = self.audio_test.0.clone();
        let (title, failed) = (self.ui.t.file_choose, self.ui.t.file_not_sent);
        let _ = std::thread::Builder::new()
            .name("file-portal".into())
            .spawn(move || {
                let sent = match desktop::choose(desktop::Choose::File, title) {
                    Ok(Some(path)) => tx
                        .try_send(ToWorker::SendFile { to: peer, path })
                        .map_err(|e| e.to_string()),
                    Ok(None) => Ok(()),
                    Err(e) => Err(e),
                };
                if let Err(e) = sent {
                    let _ = notices.send(AppEvent::Notice(
                        NoticeKind::Warning,
                        format!("{failed}: {e}"),
                        now(),
                    ));
                }
            });
    }

    /// Presenting an OpenDocument presentation in an end-to-end meeting: the desktop's file
    /// chooser and the reading and encoding (which may take seconds) run in a thread of their
    /// own, then the slides go to the worker. The file is read at most `MAX_FILE` long.
    fn share_presentation(&mut self, key: commscraft_ui::model::ConvKey) {
        let Some(session) = self.ui.state.conversation(key).and_then(|c| c.session) else {
            return;
        };
        let Some(tx) = self.worker.as_ref().map(|w| w.sender()) else {
            return;
        };
        let notices = self.audio_test.0.clone();
        let repaint = self.repaint();
        let t = self.ui.t;
        let (title, failed) = (t.presentation_choose, t.presentation_not_shared);
        let left = [t.presentation_left_out, t.presentation_pages_left_out];
        let _ = std::thread::Builder::new()
            .name("presentation".into())
            .spawn(move || {
                let notice = |kind, text| {
                    let _ = notices.send(AppEvent::Notice(kind, text, now()));
                };
                let path = match desktop::choose(desktop::Choose::Presentation, title) {
                    Ok(Some(p)) => p,
                    Ok(None) => return,
                    Err(e) => {
                        notice(NoticeKind::Warning, format!("{failed}: {e}"));
                        repaint();
                        return;
                    }
                };
                let sent = read_presentation(&path, session).and_then(|(m, counts)| {
                    tx.send(m).map_err(|e| e.to_string())?;
                    Ok(counts)
                });
                match sent {
                    Ok(counts) => {
                        for (n, label) in [counts.0, counts.1].into_iter().zip(left) {
                            if n > 0 {
                                notice(NoticeKind::Info, format!("{label}: {n}"));
                            }
                        }
                    }
                    Err(e) => notice(NoticeKind::Warning, format!("{failed}: {e}")),
                }
                repaint();
            });
    }

    /// Sharing the own screen with the conversation's peer: the desktop's dialog runs in a
    /// thread of its own (it waits for the user), then the capture goes to the worker. With
    /// `control` the screen goes over RDP (in a meeting to its MCU): the RemoteDesktop portal's
    /// one dialog picks it and allows keyboard and pointer, which a viewer gets only once given
    /// control.
    fn share_screen(
        &mut self,
        key: commscraft_ui::model::ConvKey,
        windows: bool,
        control: bool,
        picked: Option<Picked>,
    ) {
        // A peer (1:1), or a meeting's conversation (its application sharing MCU).
        let Some(c) = self.ui.state.conversation(key) else {
            return;
        };
        let (peer, conference) = match (&c.peer, c.session) {
            (Some(p), _) => (p.clone(), None),
            (None, Some(s)) if c.is_group() => (String::new(), Some(s)),
            _ => return,
        };
        // CS-11: a meeting that takes a single application gets a window, never the desktop
        // ([MS-CONFAS] v20250520 §3.3.5.7.3): the desktop's dialog offers windows only.
        let window = conference.is_some() && c.share_window_only;
        // On Windows the share is a window when the user picked one in the share picker.
        #[cfg(windows)]
        let window = window
            || matches!(
                picked,
                Some(commscraft_client::screen::Source::Window { .. })
            );
        let Some(tx) = self.worker.as_ref().map(|w| w.sender()) else {
            return;
        };
        let notices = self.audio_test.0.clone();
        let failed = self.ui.t.share_failed;
        let repaint = self.ctx.clone();
        let _ = std::thread::Builder::new()
            .name("share-portal".into())
            .spawn(move || {
                if control {
                    let result = rdp_capture(windows, window, picked).and_then(|capture| {
                        let capture = session::ScreenCapture(capture);
                        match conference {
                            Some(conversation) => tx.try_send(ToWorker::ShareConferenceRdp {
                                conversation,
                                capture,
                                window,
                            }),
                            None => tx.try_send(ToWorker::ShareRdp { to: peer, capture }),
                        }
                        .map_err(|e| e.to_string())
                    });
                    if let Err(e) = result {
                        let _ = notices.send(AppEvent::Notice(
                            NoticeKind::Warning,
                            format!("{failed}: {e}"),
                            now(),
                        ));
                        if let Some(c) = repaint {
                            c.request_repaint();
                        }
                    }
                    return;
                }
                let result = screen_capture(windows, window, picked).and_then(|capture| {
                    tx.try_send(ToWorker::ShareScreen {
                        to: peer,
                        conference,
                        capture: session::ScreenCapture(capture),
                        window,
                    })
                    .map_err(|e| e.to_string())
                });
                if let Err(e) = result {
                    let _ = notices.send(AppEvent::Notice(
                        NoticeKind::Warning,
                        format!("{failed}: {e}"),
                        now(),
                    ));
                    if let Some(c) = repaint {
                        c.request_repaint();
                    }
                }
            });
    }

    /// The notification area icon: started once, kept in line with the own status, its
    /// choices carried out.
    fn tray_tick(&mut self, ctx: Option<&egui::Context>) {
        let t = self.ui.t;
        let signed_in = self.worker.is_some()
            && matches!(
                self.ui.state.connection,
                Connection::Connected | Connection::Degraded(_)
            );
        let presence = self.ui.state.me.presence;
        let shown = tray::Shown {
            presence,
            muted: self
                .tray_control
                .muted
                .load(std::sync::atomic::Ordering::Relaxed),
            signed_in,
            open: t.tray_open.to_string(),
            statuses: tray::STATUSES
                .iter()
                .map(|p| t.presence(*p).to_string())
                .collect(),
            mute: t.tray_mute.to_string(),
            quit: t.tray_quit.to_string(),
            status_text: if signed_in {
                t.presence(presence).to_string()
            } else {
                t.presence(commscraft_ui::model::Presence::Offline)
                    .to_string()
            },
        };
        let started = self
            .tray
            .get_or_insert_with(|| tray::Tray::start(shown.clone(), decode_png(ICON)));
        let Some(tray) = started.as_mut() else {
            return;
        };
        if self.tray_shown.as_ref() != Some(&shown) {
            tray.show(shown.clone());
            self.tray_shown = Some(shown);
        }
        tray.refresh();
        if let Some(rx) = tray.take_events() {
            spawn_tray_actions(rx, self.tray_control.clone());
        }
        use std::sync::atomic::Ordering;
        if let Ok(mut w) = self.tray_control.worker.lock() {
            *w = self.worker.as_ref().map(|w| w.sender());
        }
        if self.tray_control.open.swap(false, Ordering::Relaxed) {
            match ctx {
                Some(c) => {
                    // On Windows the window may be hidden behind the icon.
                    #[cfg(windows)]
                    self.unhide(c);
                    c.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    c.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                None => self.wants_window = true,
            }
        }
        if self.tray_control.quit.load(Ordering::Relaxed) && !self.quit {
            self.quit = true;
            if let Some(c) = ctx {
                c.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
    }

    /// Shows the window hidden behind the icon again (Windows).
    #[cfg(windows)]
    fn unhide(&mut self, ctx: &egui::Context) {
        self.background = false;
        self.wants_window = false;
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
    }

    /// The window is gone: no context, and the textures of its painter are dropped.
    fn detach(&mut self) {
        self.ctx = None;
        if let Ok(mut c) = self.tray_control.ctx.lock() {
            *c = None;
        }
        self.ui.forget_textures();
    }

    /// A new window: its context (the textures are loaded again on the first frame).
    fn reattach(&mut self, ctx: &egui::Context) {
        self.ctx = Some(ctx.clone());
        if let Ok(mut c) = self.tray_control.ctx.lock() {
            *c = Some(ctx.clone());
        }
        self.ui.forget_textures();
    }

    /// Quitting: signs out (at most three seconds) so the server sees us go at once.
    fn shutdown(&mut self) {
        let Some(w) = &self.worker else { return };
        if !w.send(ToWorker::SignOut) {
            return;
        }
        let until = Instant::now() + Duration::from_secs(3);
        while self.worker.is_some() && Instant::now() < until {
            self.pump_session();
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Whether closing the main window keeps CommSCraft running in the notification area.
    fn closes_to_tray(&self) -> bool {
        !self.quit
            && self.ui.prefs.close_to_tray
            && self.tray.as_ref().is_some_and(|t| t.is_some())
            && self.shots.is_empty()
            && self.close_at.is_none()
    }

    /// One step without a window: the session's events, notifications, the icon.
    fn background_tick(&mut self) {
        self.background_step(None);
    }

    /// One step while the window is hidden behind the icon (Windows): eframe runs only the
    /// logic then. As in the background on Linux, plus: what the notification window would
    /// show brings the window back, since there are no system notifications here yet.
    #[cfg(windows)]
    fn hidden_tick(&mut self, ctx: &egui::Context) {
        if !self.background {
            return;
        }
        self.background_step(Some(ctx));
        if !self.ui.system_notifications && self.ui.wants_attention(true) {
            self.wants_window = true;
        }
        if self.background && self.wants_window {
            self.unhide(ctx);
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }
        ctx.request_repaint_after(Duration::from_millis(200));
    }

    /// The steps of [`Self::background_tick`]; `ctx`: the hidden window's (Windows).
    fn background_step(&mut self, ctx: Option<&egui::Context>) {
        self.pump_session();
        self.notes_tick_seen(false);
        self.idle_tick();
        self.keys_tick();
        self.devices_tick();
        self.tray_tick(ctx);
        if self.worker_done {
            self.worker_done = false;
            self.worker = None;
        }
    }

    fn pump_session(&mut self) {
        let Some(w) = &self.worker else { return };
        let mut ended = false;
        for e in w.events(512) {
            if let AppEvent::Connection(c) = &e {
                ended = matches!(c, Connection::SignedOut);
                if matches!(c, Connection::Failed(_) | Connection::Disconnected(_)) {
                    // The worker has stopped; a new sign-in starts a new one.
                    self.worker_done = true;
                }
            }
            if matches!(e, AppEvent::Connection(Connection::Failed(_))) {
                self.pending_store = None;
            }
            if self.background
                && matches!(
                    e,
                    AppEvent::OpenSession { .. } | AppEvent::CallStarted { incoming: true, .. }
                )
            {
                self.wants_window = true;
            }
            let signed_in = matches!(e, AppEvent::SignedIn(_));
            self.transcript_event(&e);
            self.ui.apply(e);
            if signed_in {
                self.after_sign_in();
            }
        }
        if ended {
            self.reset();
        }
    }
}

impl DesktopApp {
    /// Notes the main window's size and whether it is maximised, and saves them once they
    /// stayed the same for two seconds (a drag does not write the file on every frame; issues
    /// I-13, I-25). The size is the viewport's: egui's `inner_rect` needs the window's position,
    /// which a Wayland client is never told (winit: `inner_position` is not supported there).
    /// The position itself cannot be kept under Wayland for that reason; the compositor places
    /// the window.
    fn keep_window_size(&mut self, ctx: &egui::Context) {
        if !self.keeps_size {
            return;
        }
        let (r, maximized, minimized) = ctx.input(|i| {
            (
                i.viewport_rect(),
                i.viewport().maximized,
                i.viewport().minimized,
            )
        });
        if minimized == Some(true) || r.width() <= 0.0 || r.height() <= 0.0 {
            return;
        }
        let maximized = maximized == Some(true);
        if maximized != self.ui.prefs.window_maximized {
            self.ui.prefs.window_maximized = maximized;
            self.size_changed = Some(std::time::Instant::now());
        }
        // A maximised window keeps the size it had before, for when it is restored.
        let now = [r.width().round(), r.height().round()];
        if !maximized
            && prefs::window_size(&format!("{}x{}", now[0], now[1])).is_some()
            && self.ui.prefs.window_size != Some(now)
        {
            self.ui.prefs.window_size = Some(now);
            self.size_changed = Some(std::time::Instant::now());
        }
        if self
            .size_changed
            .is_some_and(|t| t.elapsed() >= std::time::Duration::from_secs(2))
        {
            self.size_changed = None;
            if let Err(e) = prefs::save(&self.ui.prefs) {
                eprintln!("preferences: {e}");
            }
        } else if self.size_changed.is_some() {
            ctx.request_repaint_after(std::time::Duration::from_secs(2));
        }
    }
}

impl eframe::App for DesktopApp {
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        // Hidden behind the icon (Windows): nothing is drawn, so the conversation and call
        // windows go with the main window (and come back with it); `hidden_tick` runs the
        // session.
        #[cfg(windows)]
        if self.background {
            return;
        }
        let ctx = ui.ctx().clone();
        self.keep_window_size(&ctx);
        if !self.transcripts.is_empty() {
            self.transcript_poll_fallback();
            ctx.request_repaint_after(std::time::Duration::from_secs(1));
        }
        while let Ok(p) = self.background_pick.1.try_recv() {
            // Into the open options (applied with OK), else at once.
            let path = p.to_string_lossy().to_string();
            if !self.ui.background_chosen(&path) {
                self.ui.prefs.video_background = path;
                self.ui.prefs.video_effect = 2;
                self.handle(UiIntent::PrefsChanged);
            }
        }
        while let Ok(e) = self.audio_test.1.try_recv() {
            if matches!(e, AppEvent::ModelsDone) {
                self.model_cancel = None;
            }
            if std::env::var_os("COMMSCRAFT_VERBOSE").is_some() {
                if let AppEvent::MicLevel(l) = &e {
                    eprintln!("microphone level {l:?}");
                }
            }
            self.ui.apply(e);
        }
        if self.ui.logo.is_none() {
            if let Some((w, h, rgba)) = decode_png(ICON) {
                let img = egui::ColorImage::from_rgba_unmultiplied(
                    [
                        usize::try_from(w).unwrap_or(0),
                        usize::try_from(h).unwrap_or(0),
                    ],
                    &rgba,
                );
                self.ui.logo =
                    Some(ctx.load_texture("brand-icon", img, egui::TextureOptions::LINEAR));
            }
        }
        if self.ctx.is_none() {
            self.ctx = Some(ctx.clone());
        }
        self.pump_session();
        self.activate_from_notification(&ctx, frame);
        self.preview_tick(&ctx);
        if !self.camera_asked && ctx.input(|i| i.viewport().focused == Some(true)) {
            self.camera_asked = true;
            desktop::request_camera_access(self.audio_test.0.clone(), self.repaint());
        }
        let seen = self
            .ui
            .seen_session(&ctx)
            .map_or(notify::NO_SESSION, u64::from);
        self.notes_ui
            .seen_session
            .store(seen, std::sync::atomic::Ordering::Relaxed);
        self.notes_tick();
        self.spell_tick();
        self.idle_tick();
        self.keys_tick();
        self.devices_tick();
        self.tray_tick(Some(&ctx));
        if ctx.input(|i| i.viewport().close_requested()) && self.closes_to_tray() {
            // The window goes; main() keeps the session running behind the icon. On Windows it
            // is hidden instead: the icon's window is served by the message loop that runs
            // with the window, which main() would end.
            #[cfg(windows)]
            {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            }
            self.background = true;
        }
        if self.worker_done {
            self.worker_done = false;
            self.worker = None;
        }
        if self.ui.prefs.theme == commscraft_ui::theme::Choice::System {
            let a = self
                .appearance
                .get_or_insert_with(appearance::Appearance::start);
            self.ui.desktop_dark = a.dark();
        }
        let intents = self.ui.show(ui, now());
        for i in intents {
            self.handle(i);
        }
        // Call timers and typing timeouts are shown in seconds.
        ctx.request_repaint_after(Duration::from_millis(500));
        self.frames += 1;
        if let Some(rx) = &self.commands {
            let lines: Vec<String> = rx.try_iter().take(16).collect();
            for l in lines {
                script::run(self, &l);
            }
        }
        if self
            .close_at
            .is_some_and(|t| t.elapsed() >= Duration::from_secs(5))
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        let due = self.frames >= 6 && self.started.elapsed().as_secs() >= self.screenshot_after;
        if due && self.shot_rx.is_none() && !self.shots.is_empty() {
            let (tx, rx) = std::sync::mpsc::channel();
            self.shot_rx = Some(rx);
            let repaint = ctx.clone();
            let cb = egui::ScreenshotCallback::new(move |image| {
                let _ = tx.send(image);
                repaint.request_repaint();
            });
            self.shot_since = Some(Instant::now());
            match self.shots.front().and_then(|s| s.2) {
                // A window of its own takes it in its own frame.
                Some(w) => self.ui.screenshot = Some((w, cb)),
                None => ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(cb)),
            }
        }
        if self
            .shot_since
            .is_some_and(|t| t.elapsed() > Duration::from_secs(8))
            && self.shot_rx.is_some()
        {
            self.shot_rx = None;
            self.shot_since = None;
            self.ui.screenshot = None;
            if let Some((path, _, _)) = self.shots.pop_front() {
                eprintln!("screenshot: no picture for {}", path.display());
            }
        }
        let shot = self.shot_rx.as_ref().and_then(|rx| rx.try_recv().ok());
        if let Some(image) = shot {
            self.shot_rx = None;
            if let Some((path, close, _)) = self.shots.pop_front() {
                match save_png(&path, &image) {
                    Ok(()) => println!("saved {}", path.display()),
                    Err(e) => eprintln!("screenshot: {e}"),
                }
                if close {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }
        if !self.shots.is_empty() || self.commands.is_some() {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }
}

/// Ends the program at start with this message: on standard error, and on Windows also in a
/// message box when there is no standard error (a window program started from Explorer has no
/// console, so the message would otherwise be lost).
fn fatal(message: &str, code: i32) -> ! {
    eprintln!("{message}");
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        if std::io::stderr().as_raw_handle().is_null() {
            let _ = rfd::MessageDialog::new()
                .set_level(rfd::MessageLevel::Error)
                .set_title("CommSCraft Connect")
                .set_description(message)
                .set_buttons(rfd::MessageButtons::Ok)
                .show();
        }
    }
    std::process::exit(code)
}

fn main() {
    // The sandboxed video window process (function 28, function 43) runs from this binary.
    if std::env::args().nth(1).as_deref() == Some(commscraft_client::video_window::COMMAND) {
        std::process::exit(commscraft_client::video_window::helper_main(
            std::env::args().skip(2),
        ));
    }
    // The sandboxed process of the local models (captions, translation).
    #[cfg(target_os = "linux")]
    if std::env::args().nth(1).as_deref() == Some(commscraft_client::infer::COMMAND) {
        std::process::exit(commscraft_client::infer::helper_main());
    }
    // Wayland only (owner decision of 2026-12-03): X11 is not supported.
    #[cfg(target_os = "linux")]
    if std::env::var_os("WAYLAND_DISPLAY").is_none_or(|d| d.is_empty()) {
        eprintln!(
            "commscraft-connect: CommSCraft needs a Wayland session (WAYLAND_DISPLAY is not set)"
        );
        std::process::exit(1);
    }
    // Received video is shown in the conversation window, as in the Windows client (the decoder
    // stays in its sandboxed process and hands the pictures back).
    commscraft_client::video_window::set_embedded(true);
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => fatal(&e, 2),
    };
    // The command line, then the language chosen in the options, then the system's.
    let lang = args
        .lang
        .or_else(|| {
            (args.screenshot.is_none() && !args.demo)
                .then(prefs::saved_lang)
                .flatten()
        })
        .unwrap_or_else(system_lang);
    let ca = match &args.ca_file {
        Some(p) => match std::fs::read(p) {
            Ok(b) => Some(b),
            Err(e) => fatal(&format!("commscraft-connect: {}: {e}", p.display()), 2),
        },
        None => None,
    };
    let offset = utc_offset();
    let fonts = match fonts::system_fonts() {
        Ok(f) => f,
        Err(e) => fatal(&format!("commscraft-connect: {e}"), 1),
    };
    // The size the window had when it was last changed (issue I-13), unless one is given or
    // the run takes screenshots.
    let restore = !args.size_given && args.screenshot.is_none() && !args.demo;
    let saved = restore.then(prefs::load);
    // Without a kept size the modern layout starts wide enough for its columns.
    let modern = args
        .layout
        .or(saved.as_ref().map(|p| p.modern_layout))
        .unwrap_or(false);
    let first = if modern && !args.size_given {
        [
            commscraft_ui::app::MODERN_SIZE.x,
            commscraft_ui::app::MODERN_SIZE.y,
        ]
    } else {
        [args.size.0, args.size.1]
    };
    let size = saved.as_ref().and_then(|p| p.window_size).unwrap_or(first);
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("CommSCraft Connect")
        .with_app_id("commscraft-connect")
        .with_inner_size(size)
        .with_min_inner_size([340.0, 480.0]);
    if saved.as_ref().is_some_and(|p| p.window_maximized) {
        viewport = viewport.with_maximized(true);
    }
    if let Some((w, h, rgba)) = decode_png(ICON) {
        viewport = viewport.with_icon(egui::IconData {
            rgba,
            width: w,
            height: h,
        });
    }
    if args.screenshot.is_some() {
        viewport = viewport.with_resizable(false);
    }
    let options = eframe::NativeOptions {
        viewport,
        // The renderer follows the build: Direct3D 12 through wgpu on Windows (with WARP when
        // there is no graphics driver), OpenGL elsewhere (EGL on Wayland).
        ..Default::default()
    };
    let embed = args.embed_windows;
    let ctx_for = |cc: &eframe::CreationContext<'_>| {
        cc.egui_ctx.set_fonts(fonts.clone());
        if embed {
            cc.egui_ctx.set_embed_viewports(true);
        }
    };
    // The app outlives its window: closed into the notification area, the session goes on and
    // the window opens again from the icon, a notification or an incoming call.
    let shared: std::rc::Rc<std::cell::RefCell<Option<DesktopApp>>> =
        std::rc::Rc::new(std::cell::RefCell::new(None));
    let mut first = Some(move |cc: &eframe::CreationContext<'_>| -> DesktopApp {
        let mut ui = CommsUi::new(lang, offset);
        ui.audio_devices = desktop::sound_devices();
        ui.cameras = desktop::cameras();
        if std::env::var_os("COMMSCRAFT_VERBOSE").is_some() {
            for d in &ui.audio_devices {
                let what = match (d.playback, d.capture) {
                    (true, true) => "playback, capture",
                    (true, false) => "playback",
                    _ => "capture",
                };
                eprintln!("audio device: {} ({what}) – {}", d.label, d.name);
            }
        }
        ui.set_emoticon_images(emoticon_pictures());
        ui.picture_decoder = Some(e2ee_content::decode_picture);
        ui.set_view(args.view);
        // Screenshots use the defaults, not the user's preferences.
        if args.screenshot.is_none() && !args.demo {
            ui.prefs = prefs::load();
            apply_voice(&ui.prefs);
            apply_video_effect(&ui.prefs);
            commscraft_client::captions::set_enabled(ui.prefs.captions);
            commscraft_client::captions::set_translation(translate_to(&ui.prefs));
            // The setup assistant: at the first start and when this release brings new models.
            let infos = model_infos();
            let update = infos
                .iter()
                .any(|m| m.status == commscraft_ui::model::ModelStatus::Outdated);
            ui.apply(AppEvent::Models(infos));
            if let Some(s) = openh264_status() {
                ui.apply(AppEvent::OpenH264(s));
            }
            if ui.prefs.models_seen < commscraft_client::models::MANIFEST_VERSION || update {
                ui.open_setup();
            }
            // The last sign-in address, and whether the keyring holds its password.
            let last = ui.prefs.last_address.clone();
            if !last.is_empty() {
                ui.set_sign_in_address(last.trim_start_matches("sip:"));
                if vault::has_oidc(&last) {
                    ui.set_sign_in_remember(true);
                    ui.set_sign_in_browser(true);
                    ui.stored_password_for = Some(last);
                } else if vault::has(&last) {
                    ui.set_sign_in_remember(true);
                    ui.stored_password_for = Some(last);
                }
            }
        }
        if let Some(modern) = args.layout {
            ui.prefs.modern_layout = modern;
        }
        ui.prefs.lang = lang;
        let quiet_desktop = args.demo || args.screenshot.is_some();
        let tray_control = TrayControl::default();
        let mut app = DesktopApp {
            ui,
            lang,
            shots: args
                .screenshot
                .map(|p| (p, true, None))
                .into_iter()
                .collect(),
            commands: args.commands.map(script::follow),
            close_at: None,
            frames: 0,
            shot_rx: None,
            audio_test: std::sync::mpsc::channel(),
            background_pick: std::sync::mpsc::channel(),
            model_cancel: None,
            transcripts: std::collections::BTreeMap::new(),
            camera_asked: false,
            preview: None,
            preview_effect: None,
            shot_since: None,
            worker: None,
            worker_done: false,
            pending_store: None,
            retention: None,
            ctx: Some(cc.egui_ctx.clone()),
            ca,
            started: std::time::Instant::now(),
            screenshot_after: args.screenshot_after,
            idle: None,
            appearance: None,
            global_keys: None,
            devices_rx: None,
            machine: commscraft_presence::MachineActivity::Active,
            idle_override: None,
            notifier: quiet_desktop.then_some(None),
            share_sources: Vec::new(),
            share_control: false,
            spell_rx: None,
            spell_lang: None,
            tray: quiet_desktop.then_some(None),
            tray_shown: None,
            background: false,
            wants_window: false,
            quit: false,
            size_changed: None,
            keeps_size: !quiet_desktop,
            tray_control: tray_control.clone(),
            notes_ui: notify::UiState {
                last_frame_ms: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
                seen_session: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(
                    notify::NO_SESSION,
                )),
                messages_quiet: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                muted: tray_control.muted.clone(),
            },
        };
        if let Ok(mut c) = tray_control.ctx.lock() {
            *c = Some(cc.egui_ctx.clone());
        }
        if args.demo {
            app.start_demo();
        } else if let Some(form) = args.sign_in {
            app.handle(UiIntent::SignIn(form));
        } else if let Some(form) = auto_sign_in_form(&app.ui, quiet_desktop) {
            // The keyring holds the last address's password: sign in at once (a failure
            // shows the sign-in page with its reason).
            app.handle(UiIntent::SignIn(form));
        }
        app
    });
    loop {
        let (sh, make) = (shared.clone(), first.take());
        // A window opened again from the notification area gets the size it last had.
        let mut opts = options.clone();
        if let Some(prefs) = shared
            .borrow()
            .as_ref()
            .filter(|a| a.keeps_size)
            .map(|a| (a.ui.prefs.window_size, a.ui.prefs.window_maximized))
        {
            if let Some(size) = prefs.0 {
                opts.viewport = opts.viewport.with_inner_size(size);
            }
            opts.viewport = opts.viewport.with_maximized(prefs.1);
        }
        let result = eframe::run_native(
            "CommSCraft Connect",
            opts,
            Box::new(move |cc| {
                ctx_for(cc);
                let mut slot = sh.borrow_mut();
                match (slot.as_mut(), make) {
                    (Some(app), _) => app.reattach(&cc.egui_ctx),
                    (None, Some(make)) => *slot = Some(make(cc)),
                    (None, None) => {}
                }
                drop(slot);
                Ok(Box::new(Shell(sh)))
            }),
        );
        if let Err(e) = result {
            fatal(&format!("commscraft-connect: {e}"), 1);
        }
        let mut slot = shared.borrow_mut();
        let Some(app) = slot.as_mut() else { break };
        // On Windows the window hides behind the icon instead of closing; its end is the end
        // (the icon's window needs the message loop that ended with it).
        if !app.background || app.quit || cfg!(windows) {
            break;
        }
        app.detach();
        while !app.quit && !app.wants_window {
            app.background_tick();
            std::thread::sleep(Duration::from_millis(200));
        }
        if app.quit {
            break;
        }
        app.background = false;
        app.wants_window = false;
    }
    // Quitting signs out as closing the window always did.
    let mut slot = shared.borrow_mut();
    if let Some(app) = slot.as_mut() {
        app.shutdown();
    }
}

/// The window's view of the app that outlives it.
struct Shell(std::rc::Rc<std::cell::RefCell<Option<DesktopApp>>>);

impl eframe::App for Shell {
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        if let Some(app) = self.0.borrow_mut().as_mut() {
            eframe::App::ui(app, ui, frame);
        }
    }

    /// Hidden behind the icon (Windows), eframe runs only this: the session goes on.
    #[cfg(windows)]
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Some(app) = self.0.borrow_mut().as_mut() {
            app.hidden_tick(ctx);
        }
    }

    /// The window goes (closed into the notification area, or the end): no activation may use
    /// its surface any more.
    #[cfg(not(windows))]
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.window_gone();
    }

    #[cfg(windows)]
    fn on_exit(&mut self) {
        self.window_gone();
    }
}

impl Shell {
    fn window_gone(&mut self) {
        #[cfg(target_os = "linux")]
        commscraft_wayland_activation::global().forget();
        // A size changed just before closing is kept too.
        if let Some(app) = self.0.borrow_mut().as_mut() {
            if app.size_changed.take().is_some() {
                if let Err(e) = prefs::save(&app.ui.prefs) {
                    eprintln!("preferences: {e}");
                }
            }
        }
    }
}

/// A name for the transcript: an address without "sip:" when no display name is known.
fn plain_name(s: &str) -> String {
    s.strip_prefix("sip:").unwrap_or(s).to_string()
}

/// A call's transcript: whom it belongs to, the consent, the file once it runs.
struct Transcript {
    key: commscraft_ui::model::ConvKey,
    consent: commscraft_client::transcript::Consent,
    writer: Option<commscraft_client::transcript::Writer>,
    /// The captions were off before (switched off again when it ends).
    captions_were_off: bool,
    /// In a meeting: the poll that asks for the consent (the request's random tag, and the
    /// poll's ID once the meeting content reports it; I-23), and when it was asked for.
    poll: Option<(String, Option<i64>)>,
    poll_asked: std::time::Instant,
}

impl DesktopApp {
    /// The other participants of a call's conversation (addresses).
    fn transcript_others(&self, key: commscraft_ui::model::ConvKey) -> Vec<String> {
        let me = self.ui.state.me.uri.to_ascii_lowercase();
        let Some(c) = self.ui.state.conversation(key) else {
            return Vec::new();
        };
        let mut others: Vec<String> = c
            .participants
            .iter()
            .map(|p| p.uri.clone())
            .filter(|u| u.to_ascii_lowercase() != me)
            .collect();
        if others.is_empty() {
            others.extend(c.peer.clone());
        }
        others
    }

    fn names(&self, uris: &std::collections::BTreeSet<String>) -> Vec<String> {
        uris.iter()
            .map(|u| {
                if commscraft_client::transcript::identified(u) {
                    self.ui.state.name_of(&format!("sip:{u}"))
                } else if u.is_empty() {
                    // A participant without an address (they can never agree; issue #481).
                    "?".to_string()
                } else {
                    u.clone()
                }
            })
            .collect()
    }

    /// Asks everyone in the call's chat; captions are switched on for it.
    fn transcript_ask(&mut self, call: u32) {
        use commscraft_client::transcript::{request_text, Consent};
        if self
            .transcripts
            .get(&call)
            .is_some_and(|t| !t.consent.over())
        {
            return;
        }
        let Some(key) = self
            .ui
            .state
            .calls
            .iter()
            .find(|c| c.id == call)
            .and_then(|c| self.ui.state.conversation_of_call(c))
        else {
            return;
        };
        let others = self.transcript_others(key);
        if others.is_empty() {
            return;
        }
        let me = self.ui.state.name_of(&self.ui.state.me.uri.clone());
        // The request's random tag: it finds the poll again (issue #381) and every chat consent
        // carries it (issue #481); without randomness nothing is asked.
        let Some(tag) = commscraft_client::transcript::request_tag() else {
            return;
        };
        // In a meeting a poll asks everyone (I-23); a two-party call has no polls, there the
        // chat asks.
        let meeting = self
            .ui
            .state
            .conversation(key)
            .is_some_and(|c| c.focus.is_some());
        let poll = if meeting {
            use commscraft_client::transcript::{poll_choices, poll_note, poll_question};
            let question = poll_question(&me, &tag);
            self.handle(UiIntent::CreateContent {
                key,
                content: commscraft_ui::content::NewContent::Poll {
                    question: question.clone(),
                    choices: poll_choices(),
                },
            });
            self.handle(UiIntent::SendMessage {
                key,
                text: poll_note(&me),
            });
            Some((tag.clone(), None))
        } else {
            self.handle(UiIntent::SendMessage {
                key,
                text: request_text(&me, &tag),
            });
            None
        };
        let consent = Consent::new(&tag, others.iter().map(String::as_str));
        let captions_were_off = !commscraft_client::captions::enabled();
        commscraft_client::captions::set_enabled(true);
        self.transcripts.insert(
            call,
            Transcript {
                key,
                consent,
                writer: None,
                captions_were_off,
                poll,
                poll_asked: std::time::Instant::now(),
            },
        );
        self.transcript_status(call);
    }

    /// A meeting without web conferencing has no polls: when the consent poll has not appeared
    /// after a while, the chat asks instead (its answers count anyway; I-23).
    fn transcript_poll_fallback(&mut self) {
        let late: Vec<(u32, commscraft_ui::model::ConvKey, String)> = self
            .transcripts
            .iter()
            .filter(|(_, t)| {
                !t.consent.over()
                    && matches!(t.poll, Some((_, None)))
                    && t.poll_asked.elapsed() >= std::time::Duration::from_secs(15)
            })
            .map(|(c, t)| (*c, t.key, t.consent.tag().to_string()))
            .collect();
        for (call, key, tag) in late {
            if let Some(t) = self.transcripts.get_mut(&call) {
                t.poll = None;
            }
            let me = self.ui.state.name_of(&self.ui.state.me.uri.clone());
            self.handle(UiIntent::SendMessage {
                key,
                text: commscraft_client::transcript::request_text(&me, &tag),
            });
        }
    }

    /// The interface's view of a transcript.
    fn transcript_status(&mut self, call: u32) {
        use commscraft_client::transcript::State;
        use commscraft_ui::model::TranscriptStatus as T;
        let Some(t) = self.transcripts.get(&call) else {
            return;
        };
        let status = match t.consent.state() {
            State::Asking { missing } => T::Asking(self.names(missing)),
            State::Recording => T::Recording,
            State::Paused { missing } => T::Paused(self.names(missing)),
            State::Declined { by } => T::Declined(self.ui.state.name_of(&format!("sip:{by}"))),
            State::Stopped { by } => T::Stopped(self.ui.state.name_of(&format!("sip:{by}"))),
            State::Ended => return,
        };
        self.ui.apply(AppEvent::Transcript { id: call, status });
    }

    /// Acts on a change of consent: start, pause or end the file, tell the chat.
    fn transcript_change(&mut self, call: u32, change: commscraft_client::transcript::Change) {
        use commscraft_client::transcript::{self as tr, Change};
        let Some(t) = self.transcripts.get_mut(&call) else {
            return;
        };
        let key = t.key;
        match change {
            Change::Start => {
                if t.writer.is_none() {
                    let title = self
                        .ui
                        .state
                        .conversation(key)
                        .map(|c| plain_name(&c.title))
                        .unwrap_or_default();
                    match tr::folder()
                        .ok_or_else(|| std::io::Error::other("no home folder"))
                        .and_then(|d| {
                            tr::Writer::create(&d, &title, self.ui.now, self.ui.utc_offset)
                        }) {
                        Ok(w) => t.writer = Some(w),
                        Err(e) => {
                            self.ui.apply(AppEvent::Transcript {
                                id: call,
                                status: commscraft_ui::model::TranscriptStatus::Failed(
                                    e.to_string(),
                                ),
                            });
                            return;
                        }
                    }
                }
                commscraft_client::captions::set_own(true);
                self.handle(UiIntent::SendMessage {
                    key,
                    text: tr::started_text().to_string(),
                });
                self.transcript_status(call);
            }
            Change::Pause => {
                commscraft_client::captions::set_own(false);
                self.transcript_status(call);
            }
            Change::End { discard } => {
                commscraft_client::captions::set_own(false);
                let writer = t.writer.take();
                if t.captions_were_off && !self.ui.prefs.captions {
                    commscraft_client::captions::set_enabled(false);
                }
                let saved = writer.map(|w| w.finish(discard));
                // "Discarded" only once the file is gone (issue #384).
                let text = match (&saved, discard) {
                    (Some(Err(_)), true) => tr::discard_failed_text(),
                    (_, true) => tr::discarded_text(),
                    (_, false) => tr::ended_text(),
                };
                self.handle(UiIntent::SendMessage {
                    key,
                    text: text.to_string(),
                });
                match saved {
                    Some(Ok(Some(path))) => self.ui.apply(AppEvent::Transcript {
                        id: call,
                        status: commscraft_ui::model::TranscriptStatus::Saved(
                            path.display().to_string(),
                        ),
                    }),
                    Some(Err(e)) => self.ui.apply(AppEvent::Transcript {
                        id: call,
                        status: commscraft_ui::model::TranscriptStatus::Failed(e.to_string()),
                    }),
                    _ => self.transcript_status(call),
                }
            }
        }
    }

    /// Chat answers, participants and captions for the running transcripts.
    fn transcript_event(&mut self, e: &AppEvent) {
        if self.transcripts.is_empty() {
            return;
        }
        let mut changes = Vec::new();
        let mut failed: Vec<(u32, std::io::Error)> = Vec::new();
        match e {
            AppEvent::Text {
                session,
                sender,
                text,
                ..
            } => {
                let key = self.ui.state.key_of_session(*session);
                // The sender the server reported; only a two-party conversation has one
                // possible sender, the peer. In a meeting a message without a sender is nobody's
                // answer (issue #481).
                let from = sender.clone().or_else(|| {
                    key.and_then(|k| self.ui.state.conversation(k))
                        .filter(|c| c.focus.is_none())
                        .and_then(|c| c.peer.clone())
                });
                for (call, t) in self.transcripts.iter_mut() {
                    if Some(t.key) == key {
                        if let Some(c) = from.as_deref().and_then(|f| t.consent.on_message(f, text))
                        {
                            changes.push((*call, c));
                        }
                    }
                }
            }
            AppEvent::Participants { session, .. } => {
                if let Some(key) = self.ui.state.key_of_session(*session) {
                    let calls: Vec<u32> = self
                        .transcripts
                        .iter()
                        .filter(|(_, t)| t.key == key)
                        .map(|(c, _)| *c)
                        .collect();
                    // The participants as the event names them (applied right after).
                    if let AppEvent::Participants { participants, .. } = e {
                        let me = self.ui.state.me.uri.to_ascii_lowercase();
                        let others: Vec<String> = participants
                            .iter()
                            .map(|p| p.uri.clone())
                            .filter(|u| u.to_ascii_lowercase() != me)
                            .collect();
                        for call in calls {
                            if let Some(t) = self.transcripts.get_mut(&call) {
                                if let Some(c) =
                                    t.consent.on_participants(others.iter().map(String::as_str))
                                {
                                    changes.push((call, c));
                                }
                            }
                        }
                    }
                }
            }
            // The consent poll of a meeting: its ID when it appears, then its counts (I-23).
            AppEvent::Content { session, change } => {
                use commscraft_ui::content::ContentChange as Ch;
                let key = self.ui.state.key_of_session(*session);
                for (call, t) in self.transcripts.iter_mut() {
                    if Some(t.key) != key {
                        continue;
                    }
                    let Some((tag, id)) = t.poll.as_mut() else {
                        continue;
                    };
                    match change {
                        // Our poll is the first whose question starts with this request's tag
                        // (the server may change spacing).
                        Ch::PollQuestion {
                            id: p, question: q, ..
                        } if id.is_none() && commscraft_client::transcript::is_our_poll(q, tag) => {
                            *id = Some(*p)
                        }
                        Ch::PollResults { id: p, results } if *id == Some(*p) => {
                            let count = |i: usize| {
                                results
                                    .get(i)
                                    .and_then(|n| usize::try_from(*n).ok())
                                    .unwrap_or(0)
                            };
                            // Our own "yes" is nobody else's consent (issue #380).
                            let own_yes = key
                                .and_then(|k| self.ui.state.conversation(k))
                                .and_then(|c| c.content.as_ref())
                                .and_then(|m| m.items.iter().find(|i| i.id == *p))
                                .and_then(|i| i.poll.as_ref())
                                .is_some_and(|poll| poll.my_vote == Some(0));
                            if let Some(c) = t.consent.on_poll(count(0), count(1), own_yes) {
                                changes.push((*call, c));
                            }
                        }
                        _ => {}
                    }
                }
            }
            AppEvent::Caption { id, text } | AppEvent::OwnCaption { id, text } => {
                let own = matches!(e, AppEvent::OwnCaption { .. });
                let speaker = if own {
                    "ich".to_string()
                } else {
                    self.ui
                        .state
                        .calls
                        .iter()
                        .find(|c| c.id == *id)
                        .map(|c| {
                            if c.conference.is_some() {
                                "Teilnehmer".to_string()
                            } else {
                                plain_name(&self.ui.state.name_of(&c.peer))
                            }
                        })
                        .unwrap_or_default()
                };
                let (now, off) = (self.ui.now, self.ui.utc_offset);
                if let Some(t) = self.transcripts.get_mut(id) {
                    if t.consent.recording() {
                        if let Some(w) = t.writer.as_mut() {
                            // The caption without its translation line.
                            let line = text.split("\n» ").next().unwrap_or(text);
                            // A write that fails (or the size limit) ends the transcript, said
                            // in the chat and the window (issue #385).
                            if let Err(err) = w.line(now, off, &speaker, line) {
                                if t.consent.end().is_some() {
                                    failed.push((*id, err));
                                }
                            }
                        }
                    }
                }
            }
            AppEvent::CallEnded { id, .. } => {
                if let Some(c) = self.transcripts.get_mut(id).and_then(|t| t.consent.end()) {
                    changes.push((*id, c));
                }
            }
            _ => {}
        }
        for (call, c) in changes {
            self.transcript_change(call, c);
        }
        for (call, err) in failed {
            self.transcript_failed(call, &err);
        }
        self.transcripts
            .retain(|_, t| !t.consent.over() || t.writer.is_some());
    }

    /// Writing failed: the transcript ends, what was written stays; the chat and the window say
    /// so (issue #385).
    fn transcript_failed(&mut self, call: u32, err: &std::io::Error) {
        use commscraft_client::transcript as tr;
        let Some(t) = self.transcripts.get_mut(&call) else {
            return;
        };
        let key = t.key;
        commscraft_client::captions::set_own(false);
        let writer = t.writer.take();
        if t.captions_were_off && !self.ui.prefs.captions {
            commscraft_client::captions::set_enabled(false);
        }
        let kept = writer.and_then(|w| w.finish(false).ok().flatten());
        self.handle(UiIntent::SendMessage {
            key,
            text: tr::failed_text().to_string(),
        });
        let why = match kept {
            Some(path) => format!("{err} ({})", path.display()),
            None => err.to_string(),
        };
        self.ui.apply(AppEvent::Transcript {
            id: call,
            status: commscraft_ui::model::TranscriptStatus::Failed(why),
        });
    }
}

/// The language the captions are translated into, from the preferences.
fn translate_to(p: &commscraft_ui::app::Prefs) -> Option<&'static str> {
    match p.captions_translate {
        1 => Some("en"),
        2 => Some("de"),
        _ => None,
    }
}

/// The local models of this release and where they stand, for the interface.
fn model_infos() -> Vec<commscraft_ui::model::ModelInfo> {
    use commscraft_client::models::{self, Function, Status};
    use commscraft_ui::model::{ModelFunction, ModelInfo, ModelStatus};
    models::MODELS
        .iter()
        .map(|m| ModelInfo {
            name: m.name.to_string(),
            function: match m.function {
                Function::Captions => ModelFunction::Captions,
                Function::TranslationDeEn => ModelFunction::TranslationDeEn,
                Function::TranslationEnDe => ModelFunction::TranslationEnDe,
            },
            size: m.size(),
            licence: m.licence.to_string(),
            source: m.source_url(),
            status: match models::status(m) {
                Status::Missing => ModelStatus::Missing,
                Status::Outdated => ModelStatus::Outdated,
                Status::Current => ModelStatus::Current,
            },
        })
        .collect()
}

/// Where Cisco's OpenH264 stands – only in the AppImage (elsewhere the system's FFmpeg encodes).
fn openh264_status() -> Option<commscraft_ui::model::OpenH264Status> {
    use commscraft_client::openh264::{self, Status};
    use commscraft_ui::model::OpenH264Status as S;
    if !openh264::in_appimage() {
        return None;
    }
    Some(match openh264::status()? {
        Status::Missing => S::Missing,
        Status::Installed => S::Installed,
        Status::Active => S::Active,
    })
}

/// Downloads and checks Cisco's OpenH264 (a thread of its own); progress about every half second.
fn install_openh264(tx: &std::sync::mpsc::Sender<AppEvent>, repaint: &desktop::Repaint) {
    use commscraft_client::openh264;
    use commscraft_ui::model::OpenH264Status as S;
    let send = |s: S| {
        let _ = tx.send(AppEvent::OpenH264(s));
        repaint();
    };
    let (Some(dir), Some(b)) = (openh264::dir(), openh264::binary()) else {
        send(S::Failed("no data directory".into()));
        return;
    };
    let tls = match commscraft_net::TlsClient::new(None) {
        Ok(t) => t,
        Err(e) => return send(S::Failed(e.to_string())),
    };
    let ua = format!("CommSCraft/{}", env!("CARGO_PKG_VERSION"));
    let mut last = std::time::Instant::now();
    let r = openh264::install_in(&tls, &dir, b, &ua, &mut |done, total| {
        if last.elapsed() >= std::time::Duration::from_millis(500) {
            last = std::time::Instant::now();
            send(S::Downloading { done, total });
        }
        true
    });
    send(match r {
        Ok(()) => S::Installed,
        Err(e) => S::Failed(e.to_string()),
    });
}

/// Downloads, checks and installs the chosen models (a thread of its own); progress about
/// every half second.
fn install_models(
    names: &[String],
    cancel: &std::sync::atomic::AtomicBool,
    tx: &std::sync::mpsc::Sender<AppEvent>,
    repaint: &desktop::Repaint,
) {
    use commscraft_client::models;
    use commscraft_ui::model::ModelStatus;
    let send = |name: &str, status: ModelStatus| {
        let _ = tx.send(AppEvent::ModelStatus {
            name: name.to_string(),
            status,
        });
        repaint();
    };
    let tls = match commscraft_net::TlsClient::new(None) {
        Ok(t) => t,
        Err(e) => {
            for n in names {
                send(n, ModelStatus::Failed(e.to_string()));
            }
            return;
        }
    };
    let Some(root) = models::root() else {
        return;
    };
    let ua = format!("CommSCraft/{}", env!("CARGO_PKG_VERSION"));
    for name in names {
        let Some(m) = models::model(name) else {
            continue;
        };
        let mut last = std::time::Instant::now() - std::time::Duration::from_secs(1);
        let r = models::install_in(&tls, &root, m, &ua, &mut |file, done, total| {
            if last.elapsed() >= std::time::Duration::from_millis(500) {
                last = std::time::Instant::now();
                send(
                    name,
                    ModelStatus::Downloading {
                        file: file.to_string(),
                        done,
                        total,
                    },
                );
            }
            !cancel.load(std::sync::atomic::Ordering::Relaxed)
        });
        match r {
            Ok(()) => send(name, ModelStatus::Current),
            Err(commscraft_net::download::DownloadError::Cancelled) => {
                send(
                    name,
                    match models::status(m) {
                        models::Status::Outdated => ModelStatus::Outdated,
                        _ => ModelStatus::Missing,
                    },
                );
                break;
            }
            Err(e) => send(name, ModelStatus::Failed(e.to_string())),
        }
    }
    let _ = tx.send(AppEvent::ModelsDone);
    repaint();
}

/// The camera's background from the preferences (#249); running calls and the preview follow.
/// A picture that cannot be read falls back to blurring – the background stays hidden.
fn apply_video_effect(p: &commscraft_ui::app::Prefs) {
    commscraft_video_effects::set_effect(effect_of(p));
    commscraft_client::video_call::set_data_saver(p.data_saver);
    commscraft_video_effects::improve::set_improvements(p.auto_framing, p.light_fix);
}

/// The camera effect the preferences ask for.
fn effect_of(p: &commscraft_ui::app::Prefs) -> commscraft_video_effects::Effect {
    use commscraft_video_effects::{load_background, Effect};
    match p.video_effect {
        0 => Effect::Off,
        1 => Effect::Blur,
        3 => {
            let [skin, hair, style, shirt, backdrop] = p.avatar;
            Effect::Avatar(commscraft_video_effects::avatar::Look {
                skin,
                hair,
                style,
                shirt,
                backdrop,
            })
        }
        _ if p.video_background.is_empty() => Effect::Blur,
        _ => match load_background(std::path::Path::new(&p.video_background)) {
            Ok(b) => Effect::Replace(std::sync::Arc::new(b)),
            Err(e) => {
                eprintln!("background picture not used ({e}): blurring instead");
                Effect::Blur
            }
        },
    }
}

/// The voice processing of the microphone from the preferences (MCE-01); running calls follow.
fn apply_voice(p: &commscraft_ui::app::Prefs) {
    use commscraft_client::voice::{set_settings, NoiseLevel, VoiceSettings};
    set_settings(VoiceSettings {
        echo_cancellation: p.echo_cancellation,
        noise: match p.noise_suppression {
            0 => NoiseLevel::Off,
            1 => NoiseLevel::Low,
            2 => NoiseLevel::Moderate,
            _ => NoiseLevel::High,
        },
        gain_control: p.auto_gain,
    });
}

/// What the camera preview shows from the open options: effect, background picture, avatar,
/// (framing, light).
type PreviewKey = (u8, String, [u8; 5], (bool, bool));

/// A chosen sound device while the desktop offers it, else the default (empty); an empty list
/// (not known) keeps the choice.
fn present(chosen: &str, devices: &[commscraft_ui::app::AudioDevice]) -> String {
    if chosen.is_empty() || devices.is_empty() || devices.iter().any(|d| d.name == chosen) {
        chosen.to_string()
    } else {
        String::new()
    }
}

/// Input for a shared screen from the interface to the RDP viewer.
fn remote_input(e: commscraft_ui::model::RemoteInput) -> commscraft_client::rdp_call::RemoteInput {
    use commscraft_client::rdp_call::Button as B;
    use commscraft_client::rdp_call::RemoteInput as R;
    use commscraft_ui::model::{RemoteButton, RemoteInput as U};
    let f = |v: u16| f32::from(v) / f32::from(u16::MAX);
    let button = |b| match b {
        RemoteButton::Left => B::Left,
        RemoteButton::Right => B::Right,
        RemoteButton::Middle => B::Middle,
    };
    match e {
        U::Move { x, y } => R::Move { x: f(x), y: f(y) },
        U::Button {
            x,
            y,
            button: b,
            down,
        } => R::Button {
            x: f(x),
            y: f(y),
            button: button(b),
            down,
        },
        U::Wheel { x, y, delta } => R::Wheel {
            x: f(x),
            y: f(y),
            delta,
        },
        U::Key {
            scancode,
            extended,
            down,
        } => R::Key {
            scancode,
            extended,
            down,
        },
        U::Unicode { unit, down } => R::Unicode { unit, down },
    }
}

/// What the user picked in the share picker: a source on Windows (SR-112); elsewhere the
/// desktop's own dialog picks it.
#[cfg(windows)]
type Picked = commscraft_client::screen::Source;
#[cfg(not(windows))]
type Picked = ();

/// A source as the share picker shows it.
#[cfg(windows)]
fn share_choice(c: &commscraft_client::screen::Choice) -> commscraft_ui::ShareChoice {
    use commscraft_client::screen::Source;
    use commscraft_ui::ShareKind;
    commscraft_ui::ShareChoice {
        kind: match c.source {
            Source::Desktop => ShareKind::Desktop,
            Source::Monitor { width, height, .. } => ShareKind::Monitor {
                width,
                height,
                primary: c.primary,
            },
            Source::Window { .. } => ShareKind::Window,
        },
        name: c.name.clone(),
        program: c.program.clone(),
    }
}

/// What the desktop's dialog offers: a screen, or with `windows` a screen or a window; with
/// `window_only` (a meeting that takes a single application, CS-11) a window only.
#[cfg(target_os = "linux")]
fn pick(windows: bool, window_only: bool) -> commscraft_screen_capture::Pick {
    use commscraft_screen_capture::Pick;
    match (window_only, windows) {
        (true, _) => Pick::Window,
        (false, true) => Pick::ScreenOrWindow,
        (false, false) => Pick::Screen,
    }
}

/// The capture for a share as video: the ScreenCast portal on Linux (what [`pick`] allows,
/// the user picks it in the desktop's dialog); on Windows what the user picked in the share
/// picker (SR-112), a window only with `window_only` (CS-11).
fn screen_capture(
    windows: bool,
    window_only: bool,
    picked: Option<Picked>,
) -> Result<commscraft_client::screen::Capture, String> {
    #[cfg(target_os = "linux")]
    {
        let _ = picked;
        commscraft_screen_capture::start_portal(pick(windows, window_only))
            .map_err(|e| e.to_string())
    }
    #[cfg(windows)]
    {
        use commscraft_client::screen::Source;
        let _ = windows;
        let picked = picked.ok_or("nothing was picked to share")?;
        if window_only && !matches!(picked, Source::Window { .. }) {
            return Err("this meeting takes a single window only".into());
        }
        commscraft_client::screen::start_source(picked)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = picked;
        if windows || window_only {
            return commscraft_client::screen::start_window(false);
        }
        commscraft_client::screen::start(false)
    }
}

/// The capture for a share the viewer may control on Windows: the main monitor the user
/// confirmed in the share picker (SR-112); a window is refused with the reason.
#[cfg(windows)]
fn rdp_capture(
    windows: bool,
    window_only: bool,
    picked: Option<Picked>,
) -> Result<commscraft_client::screen::Capture, String> {
    if windows || window_only {
        return commscraft_client::screen::start_window(true);
    }
    commscraft_client::screen::start_control(
        picked.ok_or("no main monitor was found to share with control")?,
    )
}

/// Sharing with control (RDP) is not available on macOS yet.
#[cfg(not(any(target_os = "linux", windows)))]
fn rdp_capture(
    _: bool,
    window_only: bool,
    _: Option<Picked>,
) -> Result<commscraft_client::screen::Capture, String> {
    if window_only {
        return commscraft_client::screen::start_window(true);
    }
    commscraft_client::screen::start(true)
}

/// The capture for a share the viewer may control: the RemoteDesktop portal (one dialog for the
/// screen and for keyboard and pointer). A PipeWire node in `COMMSCRAFT_SCREEN_NODE` skips the
/// dialog (tests with a video test source; no input then, the viewer only watches), as in the
/// command line client.
#[cfg(target_os = "linux")]
fn rdp_capture(
    windows: bool,
    window_only: bool,
    _: Option<Picked>,
) -> Result<commscraft_client::screen::Capture, String> {
    match std::env::var("COMMSCRAFT_SCREEN_NODE")
        .ok()
        .and_then(|n| n.trim().parse::<u32>().ok())
    {
        Some(node) => {
            commscraft_screen_capture::start(commscraft_screen_capture::Source::Node(node))
        }
        None => commscraft_screen_capture::start_remote_portal(pick(windows, window_only)),
    }
    .map_err(|e| e.to_string())
}

/// Reads an OpenDocument presentation and encodes its slides within what one presentation
/// takes ([`commscraft_meeting_content::slides::MAX_DECK`]), as the worker's message, with
/// the elements and slides left out (the worker makes room for it, or refuses it).
fn read_presentation(
    path: &std::path::Path,
    session: u32,
) -> Result<(ToWorker, (usize, usize)), String> {
    let p = commscraft_odp::read_file(path)?;
    let deck = p
        .slides(commscraft_meeting_content::slides::MAX_DECK)
        .map_err(|(e, _)| e.to_string())?;
    let notes = p.pages.iter().map(|pg| pg.notes.clone()).collect();
    let message = ToWorker::Present {
        session,
        title: p.title.clone(),
        slides: deck.slides,
        pictures: deck.pictures,
        notes,
    };
    Ok((message, p.left_out()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_sign_in_only_with_a_stored_password() {
        let mut ui = CommsUi::new(Lang::En, 0);
        assert!(auto_sign_in_form(&ui, false).is_none());
        ui.stored_password_for = Some("sip:mara@beispiel.invalid".into());
        let form = auto_sign_in_form(&ui, false);
        assert_eq!(
            form.as_ref().map(|f| f.address.as_str()),
            Some("sip:mara@beispiel.invalid")
        );
        assert!(form.is_some_and(|f| f.remember && f.password.is_empty()));
        // Not in demo or screenshot runs, and not when switched off.
        assert!(auto_sign_in_form(&ui, true).is_none());
        ui.prefs.auto_sign_in = false;
        assert!(auto_sign_in_form(&ui, false).is_none());
    }

    #[test]
    fn utc_offsets() {
        assert_eq!(parse_offset("+0100"), Some(3600));
        assert_eq!(parse_offset("-0530"), Some(-19_800));
        assert_eq!(parse_offset("0100"), None);
        assert_eq!(parse_offset("+01"), None);
        assert_eq!(parse_offset("+2500"), None);
    }

    #[test]
    fn the_brand_icon_decodes() {
        let (w, h, rgba) = decode_png(ICON).unwrap();
        assert_eq!((w, h), (128, 128));
        assert_eq!(rgba.len(), 128 * 128 * 4);
    }

    #[test]
    fn a_device_that_is_gone_means_the_default() {
        use commscraft_ui::app::AudioDevice;
        let d = |name: &str| AudioDevice {
            name: name.into(),
            label: name.into(),
            playback: true,
            capture: false,
        };
        let list = [d("pipewire:NODE=headset")];
        assert_eq!(
            super::present("pipewire:NODE=headset", &list),
            "pipewire:NODE=headset"
        );
        assert_eq!(super::present("pipewire:NODE=usb", &list), "");
        assert_eq!(super::present("", &list), "");
        // An empty list (not known) keeps the choice.
        assert_eq!(
            super::present("pipewire:NODE=usb", &[]),
            "pipewire:NODE=usb"
        );
    }

    /// The avatar's colour swatches in the options are the drawing's colours (#249).
    #[test]
    fn avatar_palettes_agree() {
        use commscraft_ui::theme::avatar as ui;
        use commscraft_video_effects::avatar as drawn;
        assert_eq!(ui::SKIN, drawn::SKIN);
        assert_eq!(ui::HAIR, drawn::HAIR);
        assert_eq!(ui::SHIRT, drawn::SHIRT);
        assert_eq!(ui::BACKDROP, drawn::BACKDROP);
        assert_eq!(ui::STYLES, drawn::STYLES);
    }
}
