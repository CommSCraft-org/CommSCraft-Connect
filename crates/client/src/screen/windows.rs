//! The screen capture on Windows (SR-112): the whole desktop (every monitor) or one monitor
//! through GDI, or one window through the window's own picture (`PrintWindow` with the full
//! content, as the desktop window manager composes it); the pictures are taken in the share's
//! own thread (`video_call`). The monitors and the windows to choose from are listed through
//! `xcap` (Apache-2.0; its Win32 calls are inside it, none here). Sharing with control (over
//! RDP) is not there yet and is refused with the reason.
//!
//! Security by design: only what the user picked is captured – a monitor by its place on the
//! desktop, a window by its handle; a window that goes away ends the share instead of falling
//! back to anything else. Window titles are shown only in the client's own picker, never logged.
//! The client's own windows are not offered.

/// What a share on Windows shows, said before it starts (SR-112).
pub const SCOPE: &str =
    "sharing the whole desktop (every monitor) as one picture – /hangup N ends the share";

/// Most windows offered in the picker (design: a long list helps no one).
const MAX_WINDOWS: usize = 64;
/// Most characters of a window title or program name shown (design).
const MAX_TITLE: usize = 120;

/// What is shared.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// The whole desktop, every monitor as one picture.
    Desktop,
    /// One monitor: its area of the desktop, in pixels (virtual desktop coordinates).
    Monitor {
        /// Left edge (negative left of the main monitor).
        x: i32,
        /// Top edge (negative above the main monitor).
        y: i32,
        /// Width in pixels.
        width: u32,
        /// Height in pixels.
        height: u32,
    },
    /// One window, by its handle and its program's process (a handle that names another
    /// program's window by then is not this window).
    Window {
        /// The window's handle.
        id: u32,
        /// The process the window belongs to.
        pid: u32,
    },
}

impl Source {
    /// The part of the desktop a desktop source takes: `None` the whole of it (also for a
    /// window, which is not captured from the desktop).
    pub fn area(&self) -> Option<(i32, i32, u32, u32)> {
        match *self {
            Source::Monitor {
                x,
                y,
                width,
                height,
            } => Some((x, y, width, height)),
            Source::Desktop | Source::Window { .. } => None,
        }
    }
}

/// A source the user may pick, with what the picker shows for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choice {
    /// What is shared when it is picked.
    pub source: Source,
    /// The monitor's name or the window's title.
    pub name: String,
    /// The window's program (empty for a monitor).
    pub program: String,
    /// The monitor is the main one.
    pub primary: bool,
}

/// The user's choice, checked once: the pictures are taken where they are sent.
pub struct Capture {
    /// What the user picked.
    pub source: Source,
}

/// The switch of a split capture: none exists on Windows yet (no sharing over RDP).
pub enum Switch {}

/// Checks that the desktop can be captured (opened once and closed again), so that a share that
/// cannot work is refused at once; `remote` (sharing with control over RDP) is refused.
pub fn start(remote: bool) -> Result<Capture, String> {
    if remote {
        return Err("sharing with control (over RDP) is not available on Windows yet".into());
    }
    start_source(Source::Desktop)
}

/// As [`start`] for the source the user picked: a monitor is opened once, a window must still
/// be there and show.
pub fn start_source(source: Source) -> Result<Capture, String> {
    if let Source::Window { id, pid } = source {
        window(id, pid).ok_or("the window is no longer there")?;
    } else {
        commscraft_video_ffmpeg::init()
            .and_then(|()| commscraft_video_ffmpeg::ScreenGrab::open_with(1, source.area()))
            .map_err(|e| format!("the screen cannot be captured: {e:?}"))?;
    }
    Ok(Capture { source })
}

/// The sources to pick from: the whole desktop, each monitor (the main one first), then the
/// visible windows of other programs, in the desktop's order (the front one first).
pub fn choices() -> Vec<Choice> {
    let mut out = vec![Choice {
        source: Source::Desktop,
        name: String::new(),
        program: String::new(),
        primary: false,
    }];
    let mut monitors: Vec<Choice> = xcap::Monitor::all()
        .unwrap_or_default()
        .iter()
        .filter_map(monitor_choice)
        .collect();
    monitors.sort_by_key(|c| !c.primary);
    out.extend(monitors);
    let own = std::process::id();
    out.extend(
        xcap::Window::all()
            .unwrap_or_default()
            .iter()
            .filter(|w| w.pid().is_ok_and(|p| p != own))
            .filter(|w| !w.is_minimized().unwrap_or(true))
            .filter_map(window_choice)
            .take(MAX_WINDOWS),
    );
    out
}

fn monitor_choice(m: &xcap::Monitor) -> Option<Choice> {
    let (width, height) = (m.width().ok()?, m.height().ok()?);
    if !commscraft_video_ffmpeg::screen_size_ok(width, height) {
        return None;
    }
    Some(Choice {
        source: Source::Monitor {
            x: m.x().ok()?,
            y: m.y().ok()?,
            width,
            height,
        },
        name: clean(&m.friendly_name().or_else(|_| m.name()).unwrap_or_default()),
        program: String::new(),
        primary: m.is_primary().unwrap_or(false),
    })
}

fn window_choice(w: &xcap::Window) -> Option<Choice> {
    let title = clean(&w.title().ok()?);
    let (width, height) = (w.width().ok()?, w.height().ok()?);
    // Too small to be of use, or beyond the screen bound (refused, not cut).
    if title.is_empty()
        || width < 16
        || height < 16
        || !commscraft_video_ffmpeg::screen_size_ok(width, height)
    {
        return None;
    }
    Some(Choice {
        source: Source::Window {
            id: w.id().ok()?,
            pid: w.pid().ok()?,
        },
        name: title,
        program: program(&w.app_name().unwrap_or_default()),
        primary: false,
    })
}

/// A window's program as the picker shows it: the file name without its folder and `.exe`
/// (the program's path is not shown).
fn program(app: &str) -> String {
    let name = app.rsplit(['\\', '/']).next().unwrap_or(app);
    let stem = name
        .len()
        .checked_sub(4)
        .filter(|&i| {
            name.get(i..)
                .is_some_and(|e| e.eq_ignore_ascii_case(".exe"))
        })
        .and_then(|i| name.get(..i))
        .unwrap_or(name);
    clean(stem)
}

/// A title or name as the picker shows it: without control characters and bidirectional
/// overrides (`commscraft_presence::printable`), cut to its bound.
fn clean(s: &str) -> String {
    commscraft_presence::printable(s)
        .chars()
        .take(MAX_TITLE)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Whether a monitor still takes the area `(x, y, width, height)` of the desktop.
pub(crate) fn monitor_there((x, y, width, height): (i32, i32, u32, u32)) -> bool {
    xcap::Monitor::all().unwrap_or_default().iter().any(|m| {
        m.x().is_ok_and(|v| v == x)
            && m.y().is_ok_and(|v| v == y)
            && m.width().is_ok_and(|v| v == width)
            && m.height().is_ok_and(|v| v == height)
    })
}

/// The window with the handle `id` of the process `pid`, if it is still there.
pub(crate) fn window(id: u32, pid: u32) -> Option<xcap::Window> {
    xcap::Window::all()
        .ok()?
        .into_iter()
        .find(|w| w.id().is_ok_and(|i| i == id) && w.pid().is_ok_and(|p| p == pid))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A title cannot bring control characters or bidirectional overrides (which would make it
    /// read differently) into the picker and is bounded.
    #[test]
    fn titles_are_cleaned_and_bounded() {
        assert_eq!(clean(" a\nb\u{7}c "), "abc");
        assert_eq!(clean("a\u{202e}b\u{2066}c"), "abc");
        assert_eq!(clean(&"x".repeat(MAX_TITLE * 2)).chars().count(), MAX_TITLE);
    }

    /// A program is named by its file name, without its folder or `.exe`.
    #[test]
    fn programs_are_named_by_their_file() {
        assert_eq!(program(r"C:\Program Files\Apps\Notepad.EXE"), "Notepad");
        assert_eq!(program("Editor"), "Editor");
        assert_eq!(program(""), "");
    }

    /// The whole desktop comes first, then the monitors (the main one first); the client's own
    /// windows are not offered.
    #[test]
    fn the_desktop_comes_first() {
        let c = choices();
        assert_eq!(c.first().map(|c| &c.source), Some(&Source::Desktop));
        let first_monitor = c
            .iter()
            .position(|c| matches!(c.source, Source::Monitor { .. }));
        if let Some(i) = first_monitor {
            assert!(c.get(i).is_some_and(|c| c.primary));
        }
    }

    /// Sharing with control is refused on Windows; a window that is not there is refused.
    #[test]
    fn what_cannot_be_shared_is_refused() {
        assert!(start(true).is_err());
        assert!(start_source(Source::Window { id: 0, pid: 0 }).is_err());
    }
}
