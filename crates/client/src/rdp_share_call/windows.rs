//! Sharing the own screen on Windows: the main monitor through GDI (`xcap`) and the viewer's
//! input through `SendInput` (`enigo`, MIT; its Win32 calls are inside it, none here). The
//! session itself is in `session.rs`; the shared types and the documentation are in the
//! parent module.
//!
//! - The picture: the monitor the user confirmed, at most `MAX_FPS` a second in a thread of its
//!   own (while the picture still goes as video beside the session, one a second). A monitor
//!   that is no longer where it was ends the capture (nothing else is shown in its place).
//! - The pointer: absolute, on the main monitor (`SendInput`'s absolute coordinates span it,
//!   which is why sharing with control takes the main monitor on Windows), in its physical
//!   pixels (the process is made DPI aware).
//! - Keys: by their scan code of set 1 (`inject::scancode`), so that they do not depend on
//!   the keyboard layout; the E0 keys (arrows, Home, End, right Ctrl …) by their virtual key,
//!   which Windows sends with the extended flag; the keypad's digits and point by their
//!   virtual key as well (by scan code Windows would take them for the E0 keys), so they type
//!   digits whatever the NumLock state. Characters as Unicode input, typed when pressed, a
//!   little apart.
//! - The keys reach the window that has the focus, which may be on another monitor: the
//!   viewer can switch to it (Alt+Tab) without seeing it.
//! - The input runs at the user's own rights: the system keeps it from windows that run
//!   elevated (user interface privilege isolation) and from the secure desktop (the sign-in
//!   and elevation prompts, Ctrl+Alt+Del).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::Arc;
use std::time::Duration;

use commscraft_rdp_share::{self as rs, inject};
use enigo::{Axis, Button, Coordinate, Direction, Enigo, Key, Keyboard, Mouse, Settings};

use super::session::{now_ms, Desktop, Ended, Frame, MAX_FPS};
use crate::screen::Capture;

/// Between two characters typed as Unicode input (design, see [`flush`]).
const CHAR_GAP_MS: u64 = 10;
/// How often the monitor's place is checked (design: a changed layout ends the capture).
const CHECK_MS: u64 = 1000;

/// The main monitor and the input onto it.
pub(super) struct Screen {
    frames: Receiver<Frame>,
    /// Set by the session while the picture is not wanted over RDP yet.
    paused: Arc<AtomicBool>,
    /// Ends the capture thread.
    stop: Arc<AtomicBool>,
    /// `None` when the system gave no input (the viewer then only watches).
    input: Option<Input>,
}

/// The input thread: it types at its own pace (see [`flush`]) so the session never waits.
struct Input {
    tx: SyncSender<(Vec<inject::DesktopInput>, (u32, u32))>,
    /// The first error the thread met since the last look.
    error: Arc<std::sync::Mutex<Option<String>>>,
}

/// Lists of input waiting for the input thread (design: a viewer typing faster than that is
/// told, not queued without end).
const INPUT_QUEUE: usize = 256;

/// Starts the input thread; `None` when the system gives no input.
fn start_input() -> Option<Input> {
    let (tx, rx) = mpsc::sync_channel::<(Vec<inject::DesktopInput>, (u32, u32))>(INPUT_QUEUE);
    let (ready_tx, ready) = mpsc::sync_channel(1);
    let error = Arc::new(std::sync::Mutex::new(None));
    let e = error.clone();
    std::thread::Builder::new()
        .name("rdp-input".into())
        .spawn(move || {
            // The pointer in the picture's pixels: `SendInput`'s absolute coordinates are
            // scaled by the main monitor's size as the process sees it, which without DPI
            // awareness (the terminal client) is smaller than the captured picture on a scaled
            // display. Refused where the process is already aware (the desktop client).
            let _ = enigo::set_dpi_awareness();
            let Ok(mut input) = Enigo::new(&Settings::default()) else {
                let _ = ready_tx.send(false);
                return;
            };
            let _ = ready_tx.send(true);
            // Ends with the share (its sender dropped); dropping `input` releases what is held.
            for (list, frame) in rx {
                if let Some(err) = put(&mut input, &list, frame) {
                    if let Ok(mut slot) = e.lock() {
                        slot.get_or_insert(err);
                    }
                }
            }
        })
        .ok()?;
    ready
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or(false)
        .then_some(Input { tx, error })
}

/// The desktop for the share, made in the share's thread: the monitor the user confirmed must
/// still be the main one ([`crate::screen::start_control`]).
pub(super) fn open(capture: Capture) -> Result<Screen, String> {
    let area = capture.source.area().ok_or(crate::screen::ONLY_MAIN)?;
    if crate::screen::main_monitor().as_ref() != Some(&capture.source) {
        return Err("the shared monitor is no longer the main one".into());
    }
    let (tx, frames) = mpsc::sync_channel(2);
    let paused = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let (p, s) = (paused.clone(), stop.clone());
    std::thread::Builder::new()
        .name("rdp-capture".into())
        .spawn(move || take_pictures(area, &tx, &p, &s))
        .map_err(|e| format!("the screen cannot be captured: {e}"))?;
    Ok(Screen {
        frames,
        paused,
        stop,
        input: start_input(),
    })
}

/// Takes the monitor's pictures until `stop`, the session is gone or the monitor is no longer
/// at its place. A picture that cannot be taken now (a locked screen, the secure desktop) is
/// left out; the session keeps its last one.
fn take_pictures(
    area: (i32, i32, u32, u32),
    tx: &SyncSender<Frame>,
    paused: &AtomicBool,
    stop: &AtomicBool,
) {
    let Some(mut monitor) = crate::screen::monitor_at(area) else {
        return;
    };
    let mut checked = now_ms();
    let mut first = true;
    while !stop.load(Ordering::Relaxed) {
        let begun = now_ms();
        if begun.saturating_sub(checked) >= CHECK_MS {
            checked = begun;
            match crate::screen::monitor_at(area) {
                Some(m) => monitor = m,
                None => return,
            }
        }
        // While paused only the first picture is wanted (its size starts the session).
        let wanted = first || !paused.load(Ordering::Relaxed);
        if let Some(image) = wanted.then(|| monitor.capture_image().ok()).flatten() {
            let (width, height) = image.dimensions();
            let frame = Frame {
                width,
                height,
                stride: width.saturating_mul(4),
                format: Some(rs::Format::Rgbx),
                data: image.into_raw(),
            };
            match tx.try_send(frame) {
                Ok(()) | Err(mpsc::TrySendError::Full(_)) => {}
                Err(mpsc::TrySendError::Disconnected(_)) => return,
            }
        }
        first = false;
        let every = 1000 / MAX_FPS;
        let spent = now_ms().saturating_sub(begun);
        std::thread::sleep(Duration::from_millis(every.saturating_sub(spent).max(5)));
    }
}

/// A point of the screen of `size` from the fractions the session gives, inside the screen.
fn point(x: f64, y: f64, size: (u32, u32)) -> (i32, i32) {
    let at = |f: f64, n: u32| -> i32 {
        let max = f64::from(n.saturating_sub(1));
        // In 0 ..= max (< 2^32), so the conversion keeps the value.
        (f.clamp(0.0, 1.0) * max).round() as i32
    };
    (at(x, size.0), at(y, size.1))
}

/// The button of an evdev button code (`inject`: BTN_LEFT, BTN_RIGHT, BTN_MIDDLE).
fn button(code: i32) -> Option<Button> {
    match code {
        0x110 => Some(Button::Left),
        0x111 => Some(Button::Right),
        0x112 => Some(Button::Middle),
        _ => None,
    }
}

/// How a key goes to `SendInput`.
#[derive(Debug, PartialEq)]
enum Press {
    /// By its scan code, whatever the keyboard layout.
    Scan(u16),
    /// An E0 key by its virtual key, which Windows sends with the extended flag (by its scan
    /// code alone an arrow key would be a keypad digit).
    Key(Key),
}

/// The keypad's digits and point (set 1 without E0): Windows maps these scan codes to the
/// navigation keys and sends them extended, so they go by their virtual key.
fn keypad(scan: u8) -> Option<Key> {
    Some(match scan {
        0x47 => Key::Numpad7,
        0x48 => Key::Numpad8,
        0x49 => Key::Numpad9,
        0x4b => Key::Numpad4,
        0x4c => Key::Numpad5,
        0x4d => Key::Numpad6,
        0x4f => Key::Numpad1,
        0x50 => Key::Numpad2,
        0x51 => Key::Numpad3,
        0x52 => Key::Numpad0,
        0x53 => Key::Decimal,
        _ => return None,
    })
}

/// The press for an evdev key code.
fn press(code: i32) -> Option<Press> {
    let (scan, extended) = inject::scancode(code)?;
    if !extended {
        return Some(match keypad(scan) {
            Some(key) => Press::Key(key),
            None => Press::Scan(u16::from(scan)),
        });
    }
    Some(Press::Key(match scan {
        0x1c => Key::Return,
        0x1d => Key::RControl,
        0x35 => Key::Divide,
        0x37 => Key::PrintScr,
        0x38 => Key::RMenu,
        0x47 => Key::Home,
        0x48 => Key::UpArrow,
        0x49 => Key::PageUp,
        0x4b => Key::LeftArrow,
        0x4d => Key::RightArrow,
        0x4f => Key::End,
        0x50 => Key::DownArrow,
        0x51 => Key::PageDown,
        0x52 => Key::Insert,
        0x53 => Key::Delete,
        0x5b => Key::LWin,
        0x5c => Key::RWin,
        0x5d => Key::Apps,
        _ => return None,
    }))
}

/// Types the characters gathered, if any, one at a time a little apart: programs that take
/// Unicode input through the text services (Windows' Notepad) mix up characters that come all
/// at once (observed in the lab).
fn flush(input: &mut Enigo, typed: &mut String) -> enigo::InputResult<()> {
    if typed.is_empty() {
        return Ok(());
    }
    let text = std::mem::take(typed);
    for c in text.chars() {
        input.text(c.encode_utf8(&mut [0; 4]))?;
        std::thread::sleep(Duration::from_millis(CHAR_GAP_MS));
    }
    Ok(())
}

fn direction(down: bool) -> Direction {
    if down {
        Direction::Press
    } else {
        Direction::Release
    }
}

impl Desktop for Screen {
    fn next(&mut self, wait: Duration) -> Result<Option<Frame>, Ended> {
        super::session::next(&self.frames, wait)
    }

    fn newest(&mut self) -> Result<Option<Frame>, Ended> {
        super::session::newest(&self.frames)
    }

    fn takes_input(&self) -> bool {
        self.input.is_some()
    }

    /// Hands the input to the input thread; an error it met since reported here.
    fn apply(&mut self, list: &[inject::DesktopInput], frame: (u32, u32)) -> Option<String> {
        let input = self.input.as_ref()?;
        if !list.is_empty() && input.tx.try_send((list.to_vec(), frame)).is_err() {
            return Some("the viewer's input came faster than it can be typed; left out".into());
        }
        input.error.lock().ok()?.take()
    }

    fn pause(&mut self, paused: bool) {
        self.paused.store(paused, Ordering::Relaxed);
    }
}

/// Puts the input on the desktop (the screen of `frame`'s size); the first error.
fn put(input: &mut Enigo, list: &[inject::DesktopInput], frame: (u32, u32)) -> Option<String> {
    // Characters are typed when pressed, those in a row together (`flush`).
    let mut typed = String::new();
    for e in list {
        if let inject::DesktopInput::Keysym { sym, down } = *e {
            typed.extend(inject::char_of(sym).filter(|_| down));
            continue;
        }
        let r = flush(input, &mut typed).and_then(|()| match *e {
            inject::DesktopInput::PointerTo { x, y } => {
                let (x, y) = point(x, y, frame);
                input.move_mouse(x, y, Coordinate::Abs)
            }
            inject::DesktopInput::Button { code, down } => match button(code) {
                Some(b) => input.button(b, direction(down)),
                None => Ok(()),
            },
            inject::DesktopInput::Axis { vertical, steps } => {
                let axis = if vertical {
                    Axis::Vertical
                } else {
                    Axis::Horizontal
                };
                input.scroll(steps, axis)
            }
            inject::DesktopInput::Key { code, down } => match press(code) {
                Some(Press::Scan(scan)) => input.raw(scan, direction(down)),
                Some(Press::Key(key)) => input.key(key, direction(down)),
                None => Ok(()),
            },
            inject::DesktopInput::Keysym { .. } => Ok(()),
        });
        if let Err(e) = r {
            return Some(e.to_string());
        }
    }
    flush(input, &mut typed).err().map(|e| e.to_string())
}

impl Drop for Screen {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::Source;

    /// The session's fractions land inside the screen, its edges included.
    #[test]
    fn points_stay_on_the_screen() {
        assert_eq!(point(0.0, 0.0, (1920, 1080)), (0, 0));
        assert_eq!(point(1.0, 1.0, (1920, 1080)), (1919, 1079));
        assert_eq!(point(0.5, 0.5, (1921, 1081)), (960, 540));
        assert_eq!(point(-3.0, 7.0, (100, 50)), (0, 49));
        assert_eq!(point(f64::NAN, 0.5, (100, 50)), (0, 25));
        assert_eq!(point(0.5, 0.5, (0, 0)), (0, 0));
    }

    /// Buttons and keys as `SendInput` takes them; the E0 keys keep their prefix, so an arrow
    /// key is no keypad digit.
    #[test]
    fn buttons_and_keys_are_mapped() {
        assert_eq!(button(0x110), Some(Button::Left));
        assert_eq!(button(0x111), Some(Button::Right));
        assert_eq!(button(0x112), Some(Button::Middle));
        assert_eq!(button(0x113), None);
        assert_eq!(press(30), Some(Press::Scan(0x1e))); // A
        assert_eq!(press(103), Some(Press::Key(Key::UpArrow)));
        assert_eq!(press(97), Some(Press::Key(Key::RControl)));
        assert_eq!(press(125), Some(Press::Key(Key::LWin)));
        assert_eq!(press(0), None);
        // Keypad 8 is a digit, the arrow above it an arrow.
        assert_eq!(press(72), Some(Press::Key(Key::Numpad8)));
        assert_eq!(press(83), Some(Press::Key(Key::Decimal)));
        assert_eq!(press(74), Some(Press::Scan(0x4a))); // keypad minus
                                                        // Every E0 key the viewer can send has its virtual key.
        for s in 0..=0xffu8 {
            if let Some(code) = inject::evdev_key(s, true) {
                assert!(matches!(press(code), Some(Press::Key(_))), "{s:#x}");
            }
        }
    }

    /// Only the main monitor is shared with control.
    #[test]
    fn only_the_main_monitor_is_opened() {
        let c = Capture {
            source: Source::Desktop,
            to_rdp: None,
        };
        assert!(open(c).is_err());
    }
}
