//! Local preferences of the desktop client in `~/.config/CommSCraft-Connect/desktop.conf` (mode 0600):
//! favourites (SIP addresses, group titles, chat rooms) and the options of the options window
//! (language, display, contact list, notifications, sounds, camera device, meetings).
//!
//! No chat content, no presence, no password is ever written here. The file is read bounded;
//! unknown or malformed lines are skipped.

use commscraft_ui::app::Prefs;
use std::path::PathBuf;

/// Largest file read.
const MAX_FILE: u64 = 64 * 1024;
/// Favourites kept at most.
pub const MAX_FAVORITES: usize = 500;

fn path() -> Option<PathBuf> {
    commscraft_client::setup::config_dir().map(|d| d.join("desktop.conf"))
}

/// A favourite as stored: a SIP address or `group:` and a title, printable, one line.
fn valid_favorite(v: &str) -> bool {
    let printable = !v.is_empty() && v.len() <= 300 && v.chars().all(|c| !c.is_control());
    printable
        && (commscraft_ui::normalise_address(v).as_deref() == Some(v)
            || v.starts_with("group:")
            || v.starts_with("room:ma-chan://"))
}

/// A pinned conversation: a SIP address (peer or meeting focus) or a room address, printable.
fn valid_pin(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 300
        && !v.chars().any(|c| c.is_control() || c.is_whitespace())
        && (v.starts_with("sip:") || v.starts_with("ma-chan://"))
}

/// A sound device name as the audio adapter accepts it (empty: none chosen).
fn valid_device(name: &str) -> bool {
    !name.is_empty()
        && commscraft_audio_alsa::Config {
            device: name.to_string(),
            ..Default::default()
        }
        .validate()
        .is_ok()
}

/// A group name or contact-list key as stored in the order and collapsed lines: printable, one
/// line, no tab (the separator of `contact_order`).
fn valid_name(v: &str) -> bool {
    !v.is_empty() && v.len() <= 300 && v.chars().all(|c| !c.is_control())
}

/// A location as kept: printable, one line, at most 256 characters.
fn valid_location(v: &str) -> bool {
    !v.is_empty() && v.chars().count() <= 256 && v.chars().all(|c| !c.is_control())
}

/// The last locations offered in the location menu.
pub const MAX_RECENT_LOCATIONS: usize = 5;

/// Longest idle limit in minutes (design).
pub const MAX_IDLE_MINUTES: u32 = 360;

pub fn parse(text: &str) -> Prefs {
    let mut p = Prefs::default();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim();
        match k.trim() {
            "favorite" if valid_favorite(v) && p.favorites.len() < MAX_FAVORITES => {
                p.favorites.insert(v.to_string());
            }
            "pinned_chat" if valid_pin(v) && p.pinned_chats.len() < commscraft_ui::MAX_PINNED => {
                p.pinned_chats.insert(v.to_string());
            }
            "high_contrast" => p.high_contrast = v == "true",
            "lang" => p.lang = commscraft_ui::text::Lang::from_locale(v),
            "always_on_top" => p.always_on_top = v == "true",
            "last_address" if commscraft_ui::normalise_address(v).as_deref() == Some(v) => {
                p.last_address = v.to_string()
            }
            "show_pictures" => p.show_pictures = v != "false",
            "compact_contacts" => p.compact_contacts = v == "true",
            "sort_by_availability" => p.sort_by_availability = v == "true",
            "away_group" => p.away_group = v == "true",
            "close_to_tray" => p.close_to_tray = v != "false",
            "auto_sign_in" => p.auto_sign_in = v != "false",
            "window_size" => p.window_size = window_size(v),
            "window_maximized" => p.window_maximized = v == "true",
            "show_location" => p.show_location = v != "false",
            // The location and the last ones used (printable, bounded).
            "location" if valid_location(v) => p.location = v.to_string(),
            "recent_location"
                if valid_location(v)
                    && p.recent_locations.len() < MAX_RECENT_LOCATIONS
                    && !p.recent_locations.iter().any(|l| l == v) =>
            {
                p.recent_locations.push(v.to_string())
            }
            // The contact list's own order and collapsed sections (issue #243), bounded.
            "collapsed"
                if valid_name(v) && p.collapsed.len() < commscraft_ui::order::MAX_GROUPS =>
            {
                p.collapsed.insert(v.to_string());
            }
            "group_order"
                if valid_name(v)
                    && p.group_order.len() < commscraft_ui::order::MAX_GROUPS
                    && !p.group_order.iter().any(|g| g == v) =>
            {
                p.group_order.push(v.to_string());
            }
            "contact_order" => {
                let total: usize = p.contact_order.values().map(Vec::len).sum();
                if let Some((group, uri)) = v.split_once('\t') {
                    if valid_name(group)
                        && commscraft_ui::normalise_address(uri).as_deref() == Some(uri)
                        && total < commscraft_ui::order::MAX_CONTACTS
                        && (p.contact_order.contains_key(group)
                            || p.contact_order.len() < commscraft_ui::order::MAX_GROUPS)
                    {
                        let list = p.contact_order.entry(group.to_string()).or_default();
                        if !list.iter().any(|u| u == uri) {
                            list.push(uri.to_string());
                        }
                    }
                }
            }
            "favorites_group" => p.favorites_group = v != "false",
            "meeting_audio_ask" => p.meeting_audio_ask = v != "false",
            "meeting_audio_join" => p.meeting_audio_join = v != "false",
            "show_emoticons" => p.show_emoticons = v != "false",
            "dnd_while_sharing" => p.dnd_while_sharing = v == "true",
            "echo_cancellation" => p.echo_cancellation = v != "false",
            "noise_suppression" => {
                if let Ok(n) = v.parse::<u8>() {
                    p.noise_suppression = n.min(3);
                }
            }
            "auto_gain" => p.auto_gain = v == "true",
            "push_to_talk" => p.push_to_talk = v == "true",
            "data_saver" => p.data_saver = v == "true",
            "auto_framing" => p.auto_framing = v == "true",
            "light_fix" => p.light_fix = v == "true",
            "global_shortcuts" => p.global_shortcuts = v == "true",
            "captions" => p.captions = v == "true",
            "captions_translate" => {
                if let Ok(n) = v.parse::<u8>() {
                    p.captions_translate = n.min(2);
                }
            }
            "models_seen" => {
                if let Ok(n) = v.parse::<u32>() {
                    p.models_seen = n.min(1_000_000);
                }
            }
            "video_effect" => {
                if let Ok(n) = v.parse::<u8>() {
                    p.video_effect = n.min(2);
                }
            }
            // A local file the user chose; bounded, no control characters.
            "avatar" => {
                let n: Vec<u8> = v
                    .split(',')
                    .map(|x| x.trim().parse().unwrap_or(0))
                    .collect();
                let max = [6u8, 6, 4, 6, 5];
                for (i, m) in max.iter().enumerate() {
                    if let (Some(slot), Some(x)) = (p.avatar.get_mut(i), n.get(i)) {
                        *slot = x % m;
                    }
                }
            }
            "video_background" if v.len() <= 4096 && !v.chars().any(char::is_control) => {
                p.video_background = v.to_string();
            }
            "block_strangers" => p.block_strangers = v == "true",
            "show_my_picture" => p.show_my_picture = v != "false",
            "status_alert"
                if commscraft_ui::normalise_address(v).as_deref() == Some(v)
                    && p.status_alerts.len() < MAX_FAVORITES =>
            {
                p.status_alerts.insert(v.to_string());
            }
            "message_alerts" => p.message_alerts = v != "false",
            "quiet_when_dnd" => p.quiet_when_dnd = v != "false",
            "sounds" => p.sounds = v != "false",
            "quiet_sounds_busy" => p.quiet_sounds_busy = v == "true",
            "meeting_participants" => p.meeting_participants = v == "true",
            "save_history" => p.save_history = v != "false",
            "tabbed_conversations" => p.tabbed_conversations = v != "false",
            "reopen_conversations" => p.reopen_conversations = v != "false",
            "modern_layout" => p.modern_layout = v == "true",
            "theme" => p.theme = commscraft_ui::theme::Choice::from_key(v).unwrap_or_default(),
            "rail_labels" => {
                p.rail_labels = commscraft_ui::app::RailLabels::from_key(v).unwrap_or_default()
            }
            "list_width" => p.list_width = width(v, commscraft_ui::app::LIST_WIDTH),
            "context_width" => p.context_width = width(v, commscraft_ui::app::CONTEXT_WIDTH),
            "dense_lists" => p.dense_lists = v == "true",
            "reopen"
                if commscraft_ui::normalise_address(v).as_deref() == Some(v)
                    && p.reopen.len() < commscraft_ui::app::MAX_REOPEN
                    && !p.reopen.iter().any(|r| r == v) =>
            {
                p.reopen.push(v.to_string());
            }
            "always_close_all_tabs" => p.always_close_all_tabs = v == "true",
            // A device name as the audio adapter accepts it.
            "audio_device" if valid_device(v) => p.audio_device = v.to_string(),
            "mic_device" if valid_device(v) => p.mic_device = v.to_string(),
            "ring_device" if valid_device(v) => p.ring_device = v.to_string(),
            // A device file only: printable, absolute, bounded.
            "camera"
                if v.starts_with("/dev/") && v.len() <= 200 && !v.chars().any(char::is_control) =>
            {
                p.camera = v.to_string()
            }
            "im_bold" => p.im_bold = v == "true",
            "im_italic" => p.im_italic = v == "true",
            "im_underline" => p.im_underline = v == "true",
            "im_color" => {
                p.im_color = v
                    .strip_prefix('#')
                    .filter(|h| h.len() == 6)
                    .and_then(|h| u32::from_str_radix(h, 16).ok())
                    .map(|c| {
                        let [_, r, g, b] = c.to_be_bytes();
                        [r, g, b]
                    })
            }
            "chat_text_size" => {
                if let Ok(s) = v.parse::<f32>() {
                    if (12.0..=20.0).contains(&s) {
                        p.chat_text_size = s;
                    }
                }
            }
            "context_open" => p.context_open = v != "false",
            "inactive_minutes" => {
                if let Ok(m) = v.parse::<u32>() {
                    p.inactive_minutes = m.min(MAX_IDLE_MINUTES);
                }
            }
            "away_minutes" => {
                if let Ok(m) = v.parse::<u32>() {
                    p.away_minutes = m.min(MAX_IDLE_MINUTES);
                }
            }
            "scale" => {
                if let Ok(s) = v.parse::<f32>() {
                    if (1.0..=2.0).contains(&s) {
                        p.scale = s;
                    }
                }
            }
            _ => {}
        }
    }
    p
}

/// A column width within its bounds (points).
fn width(v: &str, range: std::ops::RangeInclusive<f32>) -> Option<f32> {
    v.parse::<f32>().ok().filter(|w| range.contains(w))
}

/// A main window size "WxH" within what a screen can hold (points).
pub fn window_size(v: &str) -> Option<[f32; 2]> {
    let (w, h) = v.split_once('x')?;
    let (w, h): (f32, f32) = (w.parse().ok()?, h.parse().ok()?);
    ((340.0..=7680.0).contains(&w) && (480.0..=4320.0).contains(&h)).then_some([w, h])
}

pub fn format(p: &Prefs) -> String {
    let mut out = String::from("# CommSCraft desktop preferences (no chat content)\n");
    if let Some([w, h]) = p.window_size {
        out.push_str(&format!("window_size={}x{}\n", w.round(), h.round()));
    }
    out.push_str(&format!("window_maximized={}\n", p.window_maximized));
    out.push_str(&format!("high_contrast={}\n", p.high_contrast));
    out.push_str(&format!("context_open={}\n", p.context_open));
    out.push_str(&format!("theme={}\n", p.theme.key()));
    out.push_str(&format!("rail_labels={}\n", p.rail_labels.key()));
    for (k, w) in [
        ("list_width", p.list_width),
        ("context_width", p.context_width),
    ] {
        if let Some(w) = w {
            out.push_str(&format!("{k}={}\n", w.round()));
        }
    }
    out.push_str(&format!("scale={}\n", p.scale));
    out.push_str(&format!(
        "noise_suppression={}\n",
        p.noise_suppression.min(3)
    ));
    out.push_str(&format!("video_effect={}\n", p.video_effect.min(2)));
    out.push_str(&format!("models_seen={}\n", p.models_seen));
    out.push_str(&format!(
        "captions_translate={}\n",
        p.captions_translate.min(2)
    ));
    out.push_str(&format!(
        "avatar={}\n",
        p.avatar.map(|x| x.to_string()).join(",")
    ));
    if !p.video_background.is_empty() && !p.video_background.chars().any(char::is_control) {
        out.push_str(&format!("video_background={}\n", p.video_background));
    }
    out.push_str(&format!(
        "lang={}\n",
        if p.lang == commscraft_ui::text::Lang::En {
            "en"
        } else {
            "de"
        }
    ));
    for (k, v) in [
        ("always_on_top", p.always_on_top),
        ("show_pictures", p.show_pictures),
        ("compact_contacts", p.compact_contacts),
        ("sort_by_availability", p.sort_by_availability),
        ("away_group", p.away_group),
        ("close_to_tray", p.close_to_tray),
        ("auto_sign_in", p.auto_sign_in),
        ("show_location", p.show_location),
        ("favorites_group", p.favorites_group),
        ("meeting_audio_ask", p.meeting_audio_ask),
        ("meeting_audio_join", p.meeting_audio_join),
        ("show_emoticons", p.show_emoticons),
        ("dnd_while_sharing", p.dnd_while_sharing),
        ("echo_cancellation", p.echo_cancellation),
        ("auto_gain", p.auto_gain),
        ("push_to_talk", p.push_to_talk),
        ("data_saver", p.data_saver),
        ("auto_framing", p.auto_framing),
        ("light_fix", p.light_fix),
        ("global_shortcuts", p.global_shortcuts),
        ("captions", p.captions),
        ("block_strangers", p.block_strangers),
        ("show_my_picture", p.show_my_picture),
        ("message_alerts", p.message_alerts),
        ("quiet_when_dnd", p.quiet_when_dnd),
        ("sounds", p.sounds),
        ("quiet_sounds_busy", p.quiet_sounds_busy),
        ("meeting_participants", p.meeting_participants),
        ("save_history", p.save_history),
        ("tabbed_conversations", p.tabbed_conversations),
        ("reopen_conversations", p.reopen_conversations),
        ("modern_layout", p.modern_layout),
        ("dense_lists", p.dense_lists),
        ("always_close_all_tabs", p.always_close_all_tabs),
    ] {
        out.push_str(&format!("{k}={v}\n"));
    }
    if valid_location(&p.location) {
        out.push_str(&format!("location={}\n", p.location));
    }
    for l in p
        .recent_locations
        .iter()
        .filter(|l| valid_location(l))
        .take(MAX_RECENT_LOCATIONS)
    {
        out.push_str(&format!("recent_location={l}\n"));
    }
    for c in p.collapsed.iter().filter(|c| valid_name(c)) {
        out.push_str(&format!("collapsed={c}\n"));
    }
    for g in p.group_order.iter().filter(|g| valid_name(g)) {
        out.push_str(&format!("group_order={g}\n"));
    }
    for (group, uris) in p.contact_order.iter().filter(|(g, _)| valid_name(g)) {
        for u in uris {
            if commscraft_ui::normalise_address(u).as_deref() == Some(u.as_str()) {
                out.push_str(&format!("contact_order={group}\t{u}\n"));
            }
        }
    }
    out.push_str(&format!("chat_text_size={}\n", p.chat_text_size));
    out.push_str(&format!(
        "im_bold={}\nim_italic={}\nim_underline={}\n",
        p.im_bold, p.im_italic, p.im_underline
    ));
    if let Some([r, g, b]) = p.im_color {
        out.push_str(&format!("im_color=#{r:02X}{g:02X}{b:02X}\n"));
    }
    out.push_str(&format!("inactive_minutes={}\n", p.inactive_minutes));
    if valid_device(&p.audio_device) {
        out.push_str(&format!("audio_device={}\n", p.audio_device));
    }
    if valid_device(&p.mic_device) {
        out.push_str(&format!("mic_device={}\n", p.mic_device));
    }
    if valid_device(&p.ring_device) {
        out.push_str(&format!("ring_device={}\n", p.ring_device));
    }
    out.push_str(&format!("away_minutes={}\n", p.away_minutes));
    if commscraft_ui::normalise_address(&p.last_address).as_deref() == Some(p.last_address.as_str())
    {
        out.push_str(&format!("last_address={}\n", p.last_address));
    }
    if p.camera.starts_with("/dev/") {
        out.push_str(&format!("camera={}\n", p.camera));
    }
    for f in p
        .favorites
        .iter()
        .filter(|f| valid_favorite(f))
        .take(MAX_FAVORITES)
    {
        out.push_str(&format!("favorite={f}\n"));
    }
    for c in p
        .pinned_chats
        .iter()
        .filter(|c| valid_pin(c))
        .take(commscraft_ui::MAX_PINNED)
    {
        out.push_str(&format!("pinned_chat={c}\n"));
    }
    for r in p
        .reopen
        .iter()
        .filter(|r| commscraft_ui::normalise_address(r).as_deref() == Some(r.as_str()))
        .take(commscraft_ui::app::MAX_REOPEN)
    {
        out.push_str(&format!("reopen={r}\n"));
    }
    for a in p
        .status_alerts
        .iter()
        .filter(|a| commscraft_ui::normalise_address(a).as_deref() == Some(a.as_str()))
        .take(MAX_FAVORITES)
    {
        out.push_str(&format!("status_alert={a}\n"));
    }
    out
}

/// The language chosen in the options, if the file names one.
pub fn saved_lang() -> Option<commscraft_ui::text::Lang> {
    let text = read(&path()?)?;
    text.lines()
        .find_map(|l| l.strip_prefix("lang="))
        .map(|v| commscraft_ui::text::Lang::from_locale(v.trim()))
}

pub fn load() -> Prefs {
    let Some(path) = path() else {
        return Prefs::default();
    };
    let Some(text) = read(&path) else {
        return Prefs::default();
    };
    let mut p = parse(&text);
    // Whether the autostart entry is there is the truth, not a copy in this file.
    p.autostart = crate::autostart::autostart_enabled();
    p
}

/// The file's text: a regular file, never through a symbolic link, checked on the opened file
/// and read with a limit (issue #388).
fn read(path: &std::path::Path) -> Option<String> {
    commscraft_client::setup::read_regular(path).filter(|t| t.len() as u64 <= MAX_FILE)
}

/// Written to a new private file that is renamed into place, never through a symbolic link
/// (issue #382).
pub fn save(p: &Prefs) -> Result<(), String> {
    let path = path().ok_or("no HOME")?;
    if let Some(dir) = path.parent() {
        commscraft_private_file::make_dirs(dir).map_err(|e| e.to_string())?;
    }
    commscraft_client::setup::replace_private(&path, format(p).as_bytes())
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(unix)]
    fn the_file_is_read_only_as_a_bounded_regular_file() {
        // Issue #388: no symbolic link, nothing larger than the limit.
        let dir = std::env::temp_dir().join(format!("commscraft-prefs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("commscraft.conf");
        std::fs::write(&file, "lang=de\n").unwrap();
        assert_eq!(read(&file).as_deref(), Some("lang=de\n"));
        let link = dir.join("link.conf");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert_eq!(read(&link), None);
        let big = dir.join("big.conf");
        std::fs::write(&big, vec![b'x'; MAX_FILE as usize + 1]).unwrap();
        assert_eq!(read(&big), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn window_size_round_trip_and_bounds() {
        assert_eq!(parse("").window_size, None);
        let p = parse("window_size=900x700\n");
        assert_eq!(p.window_size, Some([900.0, 700.0]));
        assert_eq!(parse(&format(&p)).window_size, Some([900.0, 700.0]));
        assert!(!p.window_maximized);
        let mut m = p.clone();
        m.window_maximized = true;
        assert!(parse(&format(&m)).window_maximized);
        for bad in ["10x10", "99999x700", "900", "axb", "900x-1", "NaNx700"] {
            assert_eq!(window_size(bad), None, "{bad}");
        }
    }

    #[test]
    fn theme_rail_columns_and_density_are_kept() {
        use commscraft_ui::app::RailLabels;
        use commscraft_ui::theme::Choice;
        let d = parse("");
        assert_eq!(d.theme, Choice::Light);
        assert_eq!(d.rail_labels, RailLabels::Icons);
        assert_eq!(
            (d.list_width, d.context_width, d.dense_lists),
            (None, None, false)
        );
        let p = Prefs {
            theme: Choice::System,
            rail_labels: RailLabels::IconsText,
            list_width: Some(360.0),
            context_width: Some(300.0),
            dense_lists: true,
            ..Prefs::default()
        };
        assert_eq!(parse(&format(&p)), p);
        // Unknown values and widths out of bounds fall back to the defaults.
        let odd = parse("theme=neon\nrail_labels=huge\nlist_width=9000\ncontext_width=-1\n");
        assert_eq!(odd.theme, Choice::Light);
        assert_eq!(odd.rail_labels, RailLabels::Icons);
        assert_eq!((odd.list_width, odd.context_width), (None, None));
    }

    #[test]
    fn auto_sign_in_is_on_by_default_and_can_be_switched_off() {
        assert!(parse("").auto_sign_in);
        let off = parse("auto_sign_in=false\n");
        assert!(!off.auto_sign_in);
        assert!(!parse(&format(&off)).auto_sign_in);
    }

    #[test]
    fn idle_limits_are_bounded() {
        // A name no platform takes (a tab; Windows names devices as shown, so `;` passes there).
        let p = parse("inactive_minutes=99999\naway_minutes=-3\naudio_device=hw\treboot\n");
        assert!(p.audio_device.is_empty());
        #[cfg(target_os = "linux")]
        assert!(parse("audio_device=hw;reboot\n").audio_device.is_empty());
        assert_eq!(p.inactive_minutes, MAX_IDLE_MINUTES);
        assert_eq!(p.away_minutes, 5);
    }

    #[test]
    fn round_trip_and_hostile_lines() {
        let mut p = Prefs {
            high_contrast: true,
            scale: 1.25,
            lang: commscraft_ui::text::Lang::En,
            compact_contacts: true,
            sounds: false,
            camera: "/dev/video2".into(),
            chat_text_size: 16.0,
            im_bold: true,
            im_italic: false,
            im_underline: false,
            im_color: Some([0xC0, 0x00, 0x00]),
            last_address: "sip:mara@beispiel.invalid".into(),
            inactive_minutes: 0,
            away_minutes: 30,
            save_history: false,
            audio_device: "plughw:1,0".into(),
            mic_device: "plughw:0,0".into(),
            ring_device: "pipewire:NODE=alsa_output.usb-headset.analog-stereo".into(),
            ..Default::default()
        };
        p.favorites
            .insert("room:ma-chan://beispiel.invalid/ab-12".into());
        p.favorites.insert("sip:anna@beispiel.invalid".into());
        p.status_alerts.insert("sip:anna@beispiel.invalid".into());
        p.reopen_conversations = true;
        p.reopen = vec!["sip:anna@beispiel.invalid".into()];
        p.meeting_audio_ask = false;
        p.meeting_audio_join = false;
        p.show_emoticons = false;
        p.dnd_while_sharing = true;
        p.block_strangers = true;
        p.show_my_picture = false;
        p.echo_cancellation = false;
        p.noise_suppression = 2;
        p.auto_gain = true;
        p.push_to_talk = true;
        p.data_saver = true;
        p.auto_framing = true;
        p.light_fix = true;
        p.global_shortcuts = true;
        p.video_effect = 2;
        p.avatar = [4, 3, 2, 1, 0];
        p.captions = true;
        p.models_seen = 1;
        p.captions_translate = 1;
        p.video_background = "/home/mara/Bilder/Büro hell.jpg".into();
        p.favorites.insert("group:Projekt Nord".into());
        p.pinned_chats.insert("sip:anna@beispiel.invalid".into());
        p.pinned_chats
            .insert("ma-chan://chat.beispiel.invalid/raum".into());
        let back = parse(&format(&p));
        assert_eq!(back, p);
        let odd = parse(
            "favorite=not an address\nfavorite=sip:a@b.invalid>;x\nscale=9\nhigh_contrast=yes\nnonsense\n",
        );
        assert!(odd.favorites.is_empty());
        assert_eq!(odd.scale, 1.0);
        assert!(!odd.high_contrast);
        // Unknown noise levels are capped; echo cancellation is on unless switched off.
        let n = parse("noise_suppression=9\n");
        assert_eq!((n.noise_suppression, n.echo_cancellation), (3, true));
    }
}

#[cfg(test)]
mod order_tests {
    use super::*;

    /// Issue #243: the contact list's order and collapsed sections survive a restart; hostile
    /// lines are skipped.
    #[test]
    fn the_contact_list_order_round_trips() {
        let mut p = Prefs::default();
        p.collapsed.insert("Kunden".into());
        p.collapsed.insert("dg:team@beispiel.invalid".into());
        p.group_order = vec!["Team".into(), "Kunden".into()];
        p.contact_order.insert(
            "Team".into(),
            vec![
                "sip:b@beispiel.invalid".into(),
                "sip:a@beispiel.invalid".into(),
            ],
        );
        let back = parse(&format(&p));
        assert_eq!(back.collapsed, p.collapsed);
        assert_eq!(back.group_order, p.group_order);
        assert_eq!(back.contact_order, p.contact_order);
        let hostile =
            parse("contact_order=Team\tnot-an-address\ncollapsed=\ngroup_order=x\u{7}y\n");
        assert!(hostile.contact_order.is_empty());
        assert!(hostile.collapsed.is_empty());
        assert!(hostile.group_order.is_empty());
    }
}

#[cfg(test)]
mod location_tests {
    use super::*;

    /// The location and the last ones used survive a restart; control characters, overlong
    /// and repeated lines are skipped.
    #[test]
    fn locations_round_trip_bounded() {
        let p = Prefs {
            location: "Raum 1".into(),
            recent_locations: vec!["Raum 1".into(), "Home".into()],
            ..Prefs::default()
        };
        let back = parse(&format(&p));
        assert_eq!(back.location, "Raum 1");
        assert_eq!(back.recent_locations, p.recent_locations);
        let mut hostile = String::from("location=a\u{1b}b\n");
        hostile.push_str(&format!("recent_location={}\n", "x".repeat(300)));
        for i in 0..9 {
            hostile.push_str(&format!(
                "recent_location=Ort {i}\nrecent_location=Ort {i}\n"
            ));
        }
        let h = parse(&hostile);
        assert!(h.location.is_empty());
        assert_eq!(h.recent_locations.len(), MAX_RECENT_LOCATIONS);
    }
}
