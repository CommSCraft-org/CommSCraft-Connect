//! The desktop's own places: starting with the session (XDG Autostart: a desktop entry in
//! `$XDG_CONFIG_HOME/autostart`, Desktop Application Autostart Specification 0.5; on Windows a
//! value under the user's `…\CurrentVersion\Run` key) and the
//! sound devices: PipeWire's, by the names the desktop shows (`audio-devices`), else those ALSA
//! names (`/proc/asound/pcm`).
//!
//! Security by design: the autostart entry is written only when the user turns it on, with
//! the path of this program quoted per the Desktop Entry Specification (1.5, "The Exec key");
//! a path that cannot be quoted safely is refused (on Windows the path in double quotes, so
//! no part of it is taken for another program; a path with a quote or a control character is
//! refused). The device list is bounded and only
//! numbers from it become device names.

use commscraft_ui::app::AudioDevice;
use commscraft_ui::model::{AppEvent, NoticeKind};
use std::path::PathBuf;

/// Most sound devices listed (design).
#[cfg(target_os = "linux")]
const MAX_DEVICES: usize = 64;

/// The XDG autostart entry.
#[cfg(not(windows))]
fn autostart_file() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("autostart").join("commscraft.desktop"))
}

/// Whether CommSCraft starts with the desktop session.
#[cfg(not(windows))]
pub fn autostart_enabled() -> bool {
    autostart_file().is_some_and(|p| p.is_file())
}

/// The user's Run key (the user's own, writable by the user alone) and the value naming us.
#[cfg(windows)]
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
const RUN_VALUE: &str = "CommSCraft Connect";

/// Whether CommSCraft starts when the user logs on (a value under the Run key).
#[cfg(windows)]
pub fn autostart_enabled() -> bool {
    run_value_set(RUN_VALUE)
}

#[cfg(windows)]
fn run_value_set(name: &str) -> bool {
    windows_registry::CURRENT_USER
        .open(RUN_KEY)
        .and_then(|k| k.get_string(name))
        .is_ok_and(|v| !v.is_empty())
}

/// Turns starting at logon on or off: this program's path in double quotes under the Run key.
#[cfg(windows)]
pub fn set_autostart(on: bool) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    set_run_value(RUN_VALUE, on, &exe.to_string_lossy())
}

#[cfg(windows)]
fn set_run_value(name: &str, on: bool, exe: &str) -> Result<(), String> {
    let key = windows_registry::CURRENT_USER
        .create(RUN_KEY)
        .map_err(|e| e.to_string())?;
    if !on {
        // Removing a value that is not there is fine (ERROR_FILE_NOT_FOUND).
        return match key.remove_value(name) {
            Err(e) if e.code().0 != 0x8007_0002_u32 as i32 => Err(e.to_string()),
            _ => Ok(()),
        };
    }
    if exe.is_empty() || exe.chars().any(|c| c == '"' || c.is_control()) {
        return Err("the program's path cannot be quoted".into());
    }
    key.set_string(name, format!("\"{exe}\""))
        .map_err(|e| e.to_string())
}

/// Quotes a path for the Exec key: double quotes, with `"`, `` ` ``, `$` and `\` escaped; a
/// path with control characters or a `%` (field codes) is refused.
#[cfg(not(windows))]
fn exec_quoted(path: &str) -> Option<String> {
    if path.chars().any(|c| c.is_control() || c == '%') {
        return None;
    }
    let mut q = String::from("\"");
    for c in path.chars() {
        if matches!(c, '"' | '`' | '$' | '\\') {
            q.push('\\');
        }
        q.push(c);
    }
    q.push('"');
    Some(q)
}

/// The desktop entry that starts this program.
#[cfg(not(windows))]
fn entry(exe: &str) -> Option<String> {
    Some(format!(
        "[Desktop Entry]\nType=Application\nName=CommSCraft\nComment=Skype for Business client\nExec={}\nTerminal=false\nX-GNOME-Autostart-enabled=true\n",
        exec_quoted(exe)?
    ))
}

/// Turns starting with the session on or off.
#[cfg(not(windows))]
pub fn set_autostart(on: bool) -> Result<(), String> {
    let file = autostart_file().ok_or("no configuration directory")?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    // In its own AppImage the `.AppImage` file: the running binary lies in a mount that goes
    // away when the program ends.
    let program = commscraft_client::openh264::appimage().unwrap_or(exe);
    set_autostart_at(&file, on, &program.to_string_lossy())
}

#[cfg(not(windows))]
fn set_autostart_at(file: &std::path::Path, on: bool, exe: &str) -> Result<(), String> {
    if !on {
        return match std::fs::remove_file(file) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
            _ => Ok(()),
        };
    }
    let text = entry(exe).ok_or("the program's path cannot be quoted")?;
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    // A new file renamed into place, never written through a symbolic link (issue #387).
    commscraft_client::setup::replace_private(file, text.as_bytes()).map_err(|e| e.to_string())
}

/// The sound devices read again every [`DEVICES_EVERY`] seconds in a thread of its own; a
/// changed list goes through the channel (the thread ends with its receiver). On Windows the
/// list does not change yet (none is listed), so nothing is watched.
#[cfg(not(target_os = "linux"))]
pub fn watch_sound_devices(_: Repaint) -> std::sync::mpsc::Receiver<Vec<AudioDevice>> {
    std::sync::mpsc::channel().1
}

#[cfg(target_os = "linux")]
pub fn watch_sound_devices(repaint: Repaint) -> std::sync::mpsc::Receiver<Vec<AudioDevice>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let _ = std::thread::Builder::new()
        .name("sound-devices".into())
        .spawn(move || {
            let mut last = sound_devices();
            loop {
                std::thread::sleep(std::time::Duration::from_secs(DEVICES_EVERY));
                let now = sound_devices();
                if now != last {
                    if tx.send(now.clone()).is_err() {
                        break;
                    }
                    repaint();
                    last = now;
                }
            }
        });
    rx
}

/// Seconds between two readings of the sound devices.
#[cfg(target_os = "linux")]
const DEVICES_EVERY: u64 = 5;

/// What the desktop's file chooser gave: a file, or `Ok(None)` when the user cancelled.
pub type Chosen = Result<Option<PathBuf>, String>;

/// What is to be chosen.
#[derive(Clone, Copy)]
pub enum Choose {
    Picture,
    File,
    Presentation,
}

/// A file chosen in the desktop's dialog with this title: the portal on Linux, the system's
/// file dialog on Windows (`rfd`: the shell's Common Item Dialog, in the calling thread), with
/// equivalent filters (MIME types there, extensions here); elsewhere there is no chooser
/// yet, which the caller shows as a notice.
///
/// One chooser at a time: a second request while one is open is refused with a notice (the
/// dialogs run in threads of their own and have no owner window, so two could otherwise be
/// open at once). On Windows a dialog that fails cannot be told from one the user cancelled
/// (`rfd`'s blocking call answers `None` for both); both end quietly.
pub fn choose(kind: Choose, title: &str) -> Chosen {
    static OPEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    use std::sync::atomic::Ordering;
    if OPEN.swap(true, Ordering::AcqRel) {
        return Err("a file dialog is already open".into());
    }
    let chosen = choose_now(kind, title);
    OPEN.store(false, Ordering::Release);
    chosen
}

fn choose_now(kind: Choose, title: &str) -> Chosen {
    #[cfg(target_os = "linux")]
    {
        use commscraft_screen_capture as portal;
        Ok(match kind {
            Choose::Picture => portal::choose_picture(title),
            Choose::File => portal::choose_file(title),
            Choose::Presentation => portal::choose_presentation(title),
        })
    }
    #[cfg(windows)]
    {
        let dialog = rfd::FileDialog::new().set_title(title);
        Ok(match kind {
            Choose::Picture => dialog.add_filter("PNG/JPEG", &["png", "jpg", "jpeg"]),
            Choose::File => dialog,
            // ODF 1.4 Part 2 §3.3: `.odp`, `.otp`; a flat `.fodp`.
            Choose::Presentation => dialog.add_filter("OpenDocument", &["odp", "otp", "fodp"]),
        }
        .pick_file())
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (kind, title);
        Err("choosing a file is not available on this platform yet".into())
    }
}

/// The sound devices by name: none listed on Windows yet (the system's default devices are
/// used).
#[cfg(not(target_os = "linux"))]
pub fn sound_devices() -> Vec<AudioDevice> {
    Vec::new()
}

/// The sound devices for the options: PipeWire's devices by the names the desktop shows, each
/// reached as `pipewire:NODE=…` (only CommSCraft's stream goes there); without PipeWire the
/// devices ALSA names.
#[cfg(target_os = "linux")]
pub fn sound_devices() -> Vec<AudioDevice> {
    use commscraft_audio_devices::Kind;
    match commscraft_audio_devices::list() {
        Ok(list) if !list.is_empty() => list
            .into_iter()
            .map(|d| AudioDevice {
                name: d.alsa_name(),
                label: d.label.clone(),
                playback: d.kind == Kind::Playback,
                capture: d.kind == Kind::Capture,
            })
            .collect(),
        _ => {
            let text = std::fs::read_to_string("/proc/asound/pcm").unwrap_or_default();
            parse_pcm(&text)
                .into_iter()
                .map(|(name, label)| AudioDevice {
                    playback: label.contains("playback"),
                    capture: label.contains("capture"),
                    name,
                    label,
                })
                .collect()
        }
    }
}

/// `CC-DD: id : name : playback 1 : capture 1` lines → `plughw:C,D`. `plughw` converts the
/// sample rate.
#[cfg(target_os = "linux")]
fn parse_pcm(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| {
            let (nums, rest) = l.split_once(':')?;
            let (card, dev) = nums.trim().split_once('-')?;
            let card: u32 = card.parse().ok()?;
            let dev: u32 = dev.parse().ok()?;
            let fields: Vec<&str> = rest.split(" : ").map(str::trim).collect();
            let name = fields.get(1).or(fields.first())?;
            let mut kinds = Vec::new();
            if fields.iter().any(|f| f.starts_with("capture")) {
                kinds.push("capture");
            }
            if fields.iter().any(|f| f.starts_with("playback")) {
                kinds.push("playback");
            }
            let name: String = name.chars().filter(|c| !c.is_control()).take(64).collect();
            Some((
                format!("plughw:{card},{dev}"),
                format!("{name} ({})", kinds.join(", ")),
            ))
        })
        .take(MAX_DEVICES)
        .collect()
}

/// The test tone: 440 Hz for 0.8 s at 16 kHz, a quarter of full scale, with a short fade in and
/// out so it does not click.
fn test_tone() -> Vec<i16> {
    const RATE: f32 = 16_000.0;
    let n = (RATE * 0.8) as usize;
    let fade = 800.0;
    (0..n)
        .map(|i| {
            let x = i as f32;
            let env = (x / fade).min((n as f32 - x) / fade).clamp(0.0, 1.0);
            let s = (2.0 * std::f32::consts::PI * 440.0 * x / RATE).sin();
            (s * env * 8192.0) as i16
        })
        .collect()
}

fn test_config(device: &str, mic: &str) -> commscraft_audio_alsa::Config {
    let cfg = commscraft_audio_alsa::Config {
        device: if device.is_empty() {
            "default".into()
        } else {
            device.into()
        },
        capture_device: mic.into(),
        ..Default::default()
    };
    if cfg.validate().is_ok() {
        cfg
    } else {
        commscraft_audio_alsa::Config::default()
    }
}

/// Plays the test tone on the speaker in a thread of its own; a failure comes back as a notice.
pub fn test_speaker(device: String, tx: std::sync::mpsc::Sender<AppEvent>, repaint: Repaint) {
    let _ = std::thread::Builder::new()
        .name("speaker-test".into())
        .spawn(move || {
            let cfg = test_config(&device, "");
            let played = commscraft_audio_alsa::Playback::open(&cfg).and_then(|mut p| {
                let frame = p.frame_samples().max(1);
                for chunk in test_tone().chunks(frame) {
                    let mut f = chunk.to_vec();
                    f.resize(frame, 0);
                    p.write(&f)?;
                }
                Ok(())
            });
            if let Err(e) = played {
                let _ = tx.send(AppEvent::Notice(
                    NoticeKind::Warning,
                    format!("speaker test: {e:?}"),
                    unix_now(),
                ));
                repaint();
            }
        });
}

/// The level of a frame, 0–100: its peak in dB below full scale, −60 dBFS (and quieter) to 0.
fn level(frame: &[i16]) -> u8 {
    let peak = frame.iter().map(|s| s.unsigned_abs()).max().unwrap_or(0);
    if peak == 0 {
        return 0;
    }
    let db = 20.0 * (f32::from(peak) / 32_768.0).log10();
    ((db + 60.0) / 60.0 * 100.0).clamp(0.0, 100.0) as u8
}

/// Listens to the microphone for five seconds and reports its level ten times a second; nothing
/// is kept or sent.
pub fn test_microphone(device: String, tx: std::sync::mpsc::Sender<AppEvent>, repaint: Repaint) {
    let _ = std::thread::Builder::new()
        .name("microphone-test".into())
        .spawn(move || {
            let cfg = test_config("default", &device);
            let _ = tx.send(AppEvent::MicLevel(Some(0)));
            let result = commscraft_audio_alsa::Capture::open(&cfg).and_then(|mut c| {
                let mut frame = Vec::new();
                let frames_per_report = (100 / cfg.frame_ms.max(1)).max(1) as usize;
                let reports = 50;
                for _ in 0..reports {
                    let mut peak = 0u8;
                    for _ in 0..frames_per_report {
                        c.read_frame(&mut frame)?;
                        peak = peak.max(level(&frame));
                    }
                    let _ = tx.send(AppEvent::MicLevel(Some(peak)));
                    repaint();
                }
                Ok(())
            });
            if let Err(e) = result {
                let _ = tx.send(AppEvent::Notice(
                    NoticeKind::Warning,
                    format!("microphone test: {e:?}"),
                    unix_now(),
                ));
            }
            let _ = tx.send(AppEvent::MicLevel(None));
            repaint();
        });
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Asks the window to draw again (from a test thread).
pub type Repaint = std::sync::Arc<dyn Fn() + Send + Sync>;

/// What opens an address or a folder with the user's chosen program: `xdg-open` (the OpenURI
/// portal inside the sandbox); on Windows the Explorer of the system folder (an address opens
/// with its default program, a folder in itself).
#[cfg(windows)]
fn opener() -> std::process::Command {
    std::process::Command::new(system32("explorer.exe"))
}

/// An address (`https:`, `mailto:`) with its default program. On Windows through the URL
/// protocol handler (`rundll32 url.dll,FileProtocolHandler`, which hands the whole rest of the
/// line to the shell's open; inference, not a documented interface), not the Explorer: it
/// would read commas in the address as its own switches.
#[cfg(windows)]
fn address_opener() -> std::process::Command {
    let mut c = std::process::Command::new(system32("rundll32.exe"));
    c.arg("url.dll,FileProtocolHandler");
    c
}

/// A program of the system folder by its full path (never one found through `PATH`).
#[cfg(windows)]
fn system32(program: &str) -> PathBuf {
    let root =
        std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    if program == "explorer.exe" {
        root.join(program)
    } else {
        root.join("System32").join(program)
    }
}

#[cfg(not(windows))]
fn opener() -> std::process::Command {
    std::process::Command::new("xdg-open")
}

#[cfg(not(windows))]
fn address_opener() -> std::process::Command {
    opener()
}

/// Opens the system's mail program for this address (`xdg-open mailto:`); only plain addresses
/// pass, so nothing else reaches the command line.
pub fn send_email(address: &str) {
    if !valid_mail(address) {
        return;
    }
    let _ = address_opener()
        .arg(format!("mailto:{address}"))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

/// `--sign-in-url-file`: where scripted tests take the sign-in address from.
static SIGN_IN_URL_FILE: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

pub fn sign_in_url_file(path: std::path::PathBuf) {
    let _ = SIGN_IN_URL_FILE.set(path);
}

/// Opens an `https` address in the system browser (`xdg-open`; in the Flatpak sandbox it goes
/// to the OpenURI portal): the identity provider's sign-in page (RFC 8252 §4.1 – the system
/// browser, never a view of our own). Nothing but a printable `https` URL reaches the command.
pub fn open_browser(url: &str) -> Result<(), String> {
    if !url.starts_with("https://")
        || url.len() > 8192
        || !url.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err("not an https address".into());
    }
    if let Some(path) = SIGN_IN_URL_FILE.get() {
        use std::io::Write;
        // Scripted tests: a new private file only (no link or existing file is written through).
        let mut f = commscraft_private_file::create_new(path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        return writeln!(f, "{url}").map_err(|e| e.to_string());
    }
    address_opener()
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("the browser could not be opened ({e})"))
}

/// Opens the recordings folder (`$XDG_VIDEOS_DIR/CommSCraft-Connect`, created if missing) in the
/// desktop's file manager.
pub fn open_recordings() {
    let Some(dir) = commscraft_client::recording::folder() else {
        return;
    };
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let _ = opener()
        .arg(&dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

/// Opens the folder of the received files (`$XDG_DOWNLOAD_DIR/CommSCraft-Connect`, created if
/// missing) in the desktop's file manager.
pub fn open_downloads() {
    let Some(dir) = commscraft_client::file_call::download_folder() else {
        return;
    };
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let _ = opener()
        .arg(&dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

fn valid_mail(a: &str) -> bool {
    let Some((user, host)) = a.split_once('@') else {
        return false;
    };
    a.len() <= 254
        && !user.is_empty()
        && host.contains('.')
        && !a.starts_with('-')
        && a.chars()
            .all(|c| c.is_ascii_alphanumeric() || "@._+-".contains(c))
}

/// The computer's cameras for the options: (V4L2 device, the maker's name).
pub fn cameras() -> Vec<(String, String)> {
    commscraft_video_ffmpeg::cameras()
        .into_iter()
        .map(|c| (c.path, c.label))
        .collect()
}

/// The camera when none is chosen: `COMMSCRAFT_CAMERA`, else the first camera, else
/// `/dev/video0`.
pub fn default_camera() -> String {
    std::env::var("COMMSCRAFT_CAMERA")
        .unwrap_or_else(|_| commscraft_client::video_call::default_camera())
}

/// Inside the Flatpak sandbox the camera comes through the desktop's Camera portal: ask for it
/// at program start (the desktop asks the user once and remembers), so that a video call finds
/// the camera ready; a refusal comes back as a notice.
pub fn request_camera_access(tx: std::sync::mpsc::Sender<AppEvent>, repaint: Repaint) {
    #[cfg(target_os = "linux")]
    camera_portal(tx, repaint);
    #[cfg(not(target_os = "linux"))]
    let _ = (tx, repaint);
}

#[cfg(target_os = "linux")]
fn camera_portal(tx: std::sync::mpsc::Sender<AppEvent>, repaint: Repaint) {
    if !std::path::Path::new("/.flatpak-info").exists() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("camera-access".into())
        .spawn(move || {
            let r = commscraft_screen_capture::request_camera_access();
            if std::env::var_os("COMMSCRAFT_VERBOSE").is_some() {
                eprintln!("camera access through the portal: {r:?}");
            }
            if let Err(e) = r {
                let _ = tx.send(AppEvent::Notice(
                    NoticeKind::Warning,
                    format!("no access to the camera: {e}"),
                    unix_now(),
                ));
                repaint();
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_os = "linux")]
    fn pcm_lines_become_device_names() {
        let d = parse_pcm(
            "00-03: HDMI 0 : HDMI 0 : playback 1\n01-00: USB Audio : USB Audio : playback 1 : capture 1\nnonsense\n",
        );
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].0, "plughw:0,3");
        assert_eq!(
            d[1],
            ("plughw:1,0".into(), "USB Audio (capture, playback)".into())
        );
        // The names fit the device name check of the audio adapter.
        for (n, _) in &d {
            assert!(commscraft_audio_alsa::Config {
                device: n.clone(),
                ..Default::default()
            }
            .validate()
            .is_ok());
        }
    }

    /// The runner's own Run key, under a value of the test's own: written quoted, read, removed
    /// (twice is fine); a path with a quote is refused.
    #[test]
    #[cfg(windows)]
    fn the_run_value_is_written_and_removed() {
        let name = format!("CommSCraft Connect test {}", std::process::id());
        let exe = r"C:\Program Files\CommSCraft Connect\commscraft-connect.exe";
        set_run_value(&name, true, exe).unwrap();
        assert!(run_value_set(&name));
        let value = windows_registry::CURRENT_USER
            .open(RUN_KEY)
            .and_then(|k| k.get_string(&name))
            .unwrap();
        assert_eq!(value, format!("\"{exe}\""));
        set_run_value(&name, false, exe).unwrap();
        assert!(!run_value_set(&name));
        set_run_value(&name, false, exe).unwrap();
        assert!(set_run_value(&name, true, "C:\\a\" b.exe").is_err());
        assert!(!run_value_set(&name));
    }

    #[test]
    #[cfg(unix)]
    fn the_autostart_entry_is_written_and_removed() {
        let dir = std::env::temp_dir().join(format!("commscraft-autostart-{}", std::process::id()));
        let file = dir.join("autostart").join("commscraft.desktop");
        set_autostart_at(&file, true, "/usr/bin/commscraft-connect").unwrap();
        assert!(std::fs::read_to_string(&file)
            .unwrap()
            .starts_with("[Desktop Entry]"));
        set_autostart_at(&file, false, "/usr/bin/commscraft-connect").unwrap();
        assert!(!file.exists());
        // Off when already off is fine; a path that cannot be quoted is refused.
        set_autostart_at(&file, false, "").unwrap();
        assert!(set_autostart_at(&file, true, "/tmp/%u").is_err());
        // A symbolic link where the entry goes is replaced, its target untouched (issue #387).
        let target = dir.join("other-file");
        std::fs::write(&target, "keep").unwrap();
        std::os::unix::fs::symlink(&target, &file).unwrap();
        set_autostart_at(&file, true, "/usr/bin/commscraft-connect").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        assert!(!std::fs::symlink_metadata(&file)
            .unwrap()
            .file_type()
            .is_symlink());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_exec_key_is_quoted_or_refused() {
        assert_eq!(
            exec_quoted("/opt/Comm S$craft/bin").as_deref(),
            Some("\"/opt/Comm S\\$craft/bin\"")
        );
        assert!(exec_quoted("/tmp/%f").is_none());
        assert!(exec_quoted("/tmp/a\nb").is_none());
        assert!(entry("/usr/bin/commscraft-connect")
            .unwrap()
            .contains("Exec=\"/usr/bin/commscraft-connect\""));
    }

    #[test]
    fn the_test_tone_and_the_level_stay_in_bounds() {
        let tone = test_tone();
        assert_eq!(tone.len(), 12_800);
        assert!(tone.iter().all(|s| s.unsigned_abs() <= 8192));
        // Faded in and out: no click at the ends.
        assert!(tone[0].unsigned_abs() < 100 && tone[tone.len() - 1].unsigned_abs() < 100);
        assert_eq!(level(&[]), 0);
        assert_eq!(level(&[i16::MIN]), 100);
        // Half of full scale is −6 dBFS; −60 dBFS and quieter is 0.
        assert_eq!(level(&[16_384, -100]), 89);
        assert_eq!(level(&[30]), 0);
    }

    #[test]
    fn only_plain_mail_addresses_reach_the_mail_program() {
        assert!(valid_mail("bob@beispiel.invalid"));
        assert!(!valid_mail("bob"));
        assert!(!valid_mail("-x@beispiel.invalid"));
        assert!(!valid_mail("a@b.c?subject=x"));
        assert!(!valid_mail("a b@beispiel.invalid"));
    }
}
