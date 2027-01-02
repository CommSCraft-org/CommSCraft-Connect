//! The viewer's input as input for the user's desktop (the RemoteDesktop portal,
//! `org.freedesktop.portal.RemoteDesktop`, XDG Desktop Portal 1.18: NotifyPointerMotionAbsolute,
//! NotifyPointerButton, NotifyPointerAxisDiscrete, NotifyKeyboardKeycode, NotifyKeyboardKeysym).
//!
//! - Keys: the viewer sends scan codes of set 1 ([MS-RDPBCGR] §2.2.8.1.2.2.1; Microsoft,
//!   "Keyboard Scan Code Specification" rev. 1.3a, appendix C). The portal takes Linux evdev key
//!   codes (`linux/input-event-codes.h`). For the keys without the E0 prefix both numberings
//!   agree (KEY_ESC = 1 = scan code 0x01 … KEY_F12 = 88 = 0x58); the E0 keys have their own
//!   evdev codes (table [`EXTENDED`]). Unknown keys are dropped.
//! - Characters (Unicode keyboard events, §2.2.8.1.2.2.2) become keysyms: Latin-1 characters
//!   are their own keysym, every other character 0x0100_0000 + code point (X11 keysym encoding,
//!   "X Window System Protocol", appendix A). UTF-16 surrogate pairs are joined; a lone
//!   surrogate is dropped.
//! - Buttons: BTN_LEFT 0x110, BTN_RIGHT 0x111, BTN_MIDDLE 0x112 (`input-event-codes.h`).
//! - The wheel: RDP counts 120 per notch, positive away from the user (§2.2.8.1.1.3.1.1.3); the
//!   portal counts notches, positive down or right (inference from libinput's convention, which
//!   the portal's discrete axis follows). Remainders are kept until a notch is full. The wheel
//!   turns where the pointer is; its position in the event is not used (the application
//!   sharing MCU sends 0, 0).
//!
//! Security by design: what is held (keys, buttons) is tracked, so taking control away or
//! ending the share releases everything ([`Injector::release_all`]) – no key stays pressed on
//! the user's desktop.

use std::collections::BTreeSet;

use crate::{Button, RemoteInput};

/// Input for the desktop, as the RemoteDesktop portal takes it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DesktopInput {
    /// The pointer to a point of the shared screen, as fractions of its width and height
    /// (0.0 ..= 1.0); the portal's stream size turns them into stream coordinates.
    PointerTo {
        /// Fraction of the width.
        x: f64,
        /// Fraction of the height.
        y: f64,
    },
    /// A button by its evdev code.
    Button {
        /// The evdev code.
        code: i32,
        /// Pressed (`true`) or released.
        down: bool,
    },
    /// Wheel notches: positive down (vertical) or right (horizontal).
    Axis {
        /// Vertical (`true`) or horizontal.
        vertical: bool,
        /// The notches.
        steps: i32,
    },
    /// A key by its evdev code.
    Key {
        /// The evdev code.
        code: i32,
        /// Pressed (`true`) or released.
        down: bool,
    },
    /// A character by its keysym.
    Keysym {
        /// The keysym.
        sym: i32,
        /// Pressed (`true`) or released.
        down: bool,
    },
}

/// The E0 keys of scan code set 1 and their evdev codes (Keyboard Scan Code Specification
/// appendix C; `input-event-codes.h`).
const EXTENDED: [(u8, i32); 18] = [
    (0x1c, 96),  // keypad Enter: KEY_KPENTER
    (0x1d, 97),  // right Ctrl: KEY_RIGHTCTRL
    (0x35, 98),  // keypad /: KEY_KPSLASH
    (0x37, 99),  // Print Screen: KEY_SYSRQ
    (0x38, 100), // right Alt (AltGr): KEY_RIGHTALT
    (0x47, 102), // Home: KEY_HOME
    (0x48, 103), // Up: KEY_UP
    (0x49, 104), // Page Up: KEY_PAGEUP
    (0x4b, 105), // Left: KEY_LEFT
    (0x4d, 106), // Right: KEY_RIGHT
    (0x4f, 107), // End: KEY_END
    (0x50, 108), // Down: KEY_DOWN
    (0x51, 109), // Page Down: KEY_PAGEDOWN
    (0x52, 110), // Insert: KEY_INSERT
    (0x53, 111), // Delete: KEY_DELETE
    (0x5b, 125), // left Windows: KEY_LEFTMETA
    (0x5c, 126), // right Windows: KEY_RIGHTMETA
    (0x5d, 127), // Menu: KEY_COMPOSE
];

/// Highest scan code without E0 taken (0x58 = F12; 0x56 = the key left of Z on ISO keyboards).
const MAX_PLAIN: u8 = 0x58;

/// The evdev code of a set-1 scan code.
pub fn evdev_key(scancode: u8, extended: bool) -> Option<i32> {
    if extended {
        return EXTENDED
            .iter()
            .find(|(s, _)| *s == scancode)
            .map(|(_, k)| *k);
    }
    (1..=MAX_PLAIN)
        .contains(&scancode)
        .then_some(i32::from(scancode))
}

/// The set-1 scan code of an evdev code and whether it takes the E0 prefix: the way back of
/// [`evdev_key`], for a desktop that takes scan codes (Windows' `SendInput`).
pub fn scancode(code: i32) -> Option<(u8, bool)> {
    if let Some((s, _)) = EXTENDED.iter().find(|(_, k)| *k == code) {
        return Some((*s, true));
    }
    u8::try_from(code)
        .ok()
        .filter(|s| (1..=MAX_PLAIN).contains(s))
        .map(|s| (s, false))
}

/// The character of a keysym made by [`keysym`], the way back.
pub fn char_of(sym: i32) -> Option<char> {
    let sym = u32::try_from(sym).ok()?;
    let cp = if (0x20..=0x7e).contains(&sym) || (0xa0..=0xff).contains(&sym) {
        sym
    } else {
        sym.checked_sub(0x0100_0000)?
    };
    char::from_u32(cp)
}

/// The keysym of a character.
pub fn keysym(c: char) -> i32 {
    let cp = u32::from(c);
    let sym = if (0x20..=0x7e).contains(&cp) || (0xa0..=0xff).contains(&cp) {
        cp
    } else {
        0x0100_0000 + cp
    };
    // At most 0x0110_FFFF: fits in an i32.
    i32::try_from(sym).unwrap_or(0)
}

/// RDP's units per wheel notch.
const NOTCH: i32 = 120;

/// Turns the viewer's input into desktop input and keeps what is held.
#[derive(Debug, Default)]
pub struct Injector {
    keys: BTreeSet<i32>,
    buttons: BTreeSet<i32>,
    syms: BTreeSet<i32>,
    /// The first half of a surrogate pair.
    high: Option<u16>,
    wheel: (i32, i32),
}

impl Injector {
    /// The desktop input for one event of the viewer on a screen of `width × height`.
    pub fn map(&mut self, input: &RemoteInput, width: u16, height: u16) -> Vec<DesktopInput> {
        let to = |x: u16, y: u16| DesktopInput::PointerTo {
            x: f64::from(x) / f64::from(width.max(1)),
            y: f64::from(y) / f64::from(height.max(1)),
        };
        match *input {
            RemoteInput::Move { x, y } => vec![to(x, y)],
            RemoteInput::Button { x, y, button, down } => {
                let code = match button {
                    Button::Left => 0x110,
                    Button::Right => 0x111,
                    Button::Middle => 0x112,
                };
                let changed = if down {
                    self.buttons.insert(code)
                } else {
                    self.buttons.remove(&code)
                };
                if changed {
                    vec![to(x, y), DesktopInput::Button { code, down }]
                } else {
                    vec![to(x, y)]
                }
            }
            // The wheel turns where the pointer is: the application sharing MCU sends wheel
            // events with the position 0, 0 (lab observation), so the pointer stays put.
            RemoteInput::Wheel {
                delta, horizontal, ..
            } => {
                let rest = if horizontal {
                    &mut self.wheel.1
                } else {
                    &mut self.wheel.0
                };
                *rest += i32::from(delta);
                let notches = *rest / NOTCH;
                *rest -= notches * NOTCH;
                if notches == 0 {
                    return Vec::new();
                }
                // Away from the user (positive) scrolls up: negative steps vertically; to the
                // right (positive) stays positive horizontally.
                let steps = if horizontal { notches } else { -notches };
                vec![DesktopInput::Axis {
                    vertical: !horizontal,
                    steps,
                }]
            }
            RemoteInput::Key {
                scancode,
                extended,
                down,
            } => {
                let Some(code) = evdev_key(scancode, extended) else {
                    return Vec::new();
                };
                if down {
                    // Key repeat: a held key may come down again.
                    self.keys.insert(code);
                } else if !self.keys.remove(&code) {
                    return Vec::new();
                }
                vec![DesktopInput::Key { code, down }]
            }
            RemoteInput::Unicode { unit, down } => self.unicode(unit, down),
        }
    }

    fn unicode(&mut self, unit: u16, down: bool) -> Vec<DesktopInput> {
        let c = if (0xd800..0xdc00).contains(&unit) {
            self.high = Some(unit);
            return Vec::new();
        } else if (0xdc00..0xe000).contains(&unit) {
            let Some(high) = self.high.take() else {
                return Vec::new();
            };
            match char::decode_utf16([high, unit]).next() {
                Some(Ok(c)) => c,
                _ => return Vec::new(),
            }
        } else {
            self.high = None;
            match char::from_u32(u32::from(unit)) {
                Some(c) if !c.is_control() => c,
                _ => return Vec::new(),
            }
        };
        let sym = keysym(c);
        if down {
            self.syms.insert(sym);
        } else if !self.syms.remove(&sym) {
            // A release without a press (the viewer sends both for each character): press it
            // first, so the character is typed.
            return vec![
                DesktopInput::Keysym { sym, down: true },
                DesktopInput::Keysym { sym, down: false },
            ];
        }
        vec![DesktopInput::Keysym { sym, down }]
    }

    /// Releases everything held (control taken away, share ended).
    pub fn release_all(&mut self) -> Vec<DesktopInput> {
        let mut out: Vec<DesktopInput> = std::mem::take(&mut self.keys)
            .into_iter()
            .map(|code| DesktopInput::Key { code, down: false })
            .collect();
        out.extend(
            std::mem::take(&mut self.syms)
                .into_iter()
                .map(|sym| DesktopInput::Keysym { sym, down: false }),
        );
        out.extend(
            std::mem::take(&mut self.buttons)
                .into_iter()
                .map(|code| DesktopInput::Button { code, down: false }),
        );
        self.high = None;
        self.wheel = (0, 0);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_codes_become_evdev_codes() {
        assert_eq!(evdev_key(0x01, false), Some(1)); // Esc
        assert_eq!(evdev_key(0x1e, false), Some(30)); // A
        assert_eq!(evdev_key(0x58, false), Some(88)); // F12
        assert_eq!(evdev_key(0x56, false), Some(86)); // <> (ISO)
        assert_eq!(evdev_key(0x00, false), None);
        assert_eq!(evdev_key(0x59, false), None);
        assert_eq!(evdev_key(0x38, true), Some(100)); // AltGr
        assert_eq!(evdev_key(0x48, true), Some(103)); // Up
        assert_eq!(evdev_key(0x5b, true), Some(125)); // Windows
        assert_eq!(evdev_key(0x01, true), None);
    }

    #[test]
    fn evdev_codes_go_back_to_scan_codes() {
        for ext in [false, true] {
            for s in 0..=0xffu8 {
                if let Some(code) = evdev_key(s, ext) {
                    assert_eq!(scancode(code), Some((s, ext)), "{s:#x} {ext}");
                }
            }
        }
        assert_eq!(scancode(1), Some((0x01, false))); // Esc
        assert_eq!(scancode(103), Some((0x48, true))); // Up, not keypad 8
        assert_eq!(scancode(0), None);
        assert_eq!(scancode(89), None);
        assert_eq!(scancode(0x110), None); // a button
        assert_eq!(scancode(-1), None);
    }

    #[test]
    fn keysyms_go_back_to_characters() {
        for c in ['a', '~', 'ä', 'ÿ', '€', '😀', '\u{a0}'] {
            assert_eq!(char_of(keysym(c)), Some(c));
        }
        assert_eq!(char_of(0x1f), None);
        assert_eq!(char_of(0xff0d), None); // an X11 function keysym (Return)
        assert_eq!(char_of(-1), None);
        assert_eq!(char_of(0x0100_d800), None); // a surrogate
    }

    #[test]
    fn characters_become_keysyms() {
        assert_eq!(keysym('a'), 0x61);
        assert_eq!(keysym('ä'), 0xe4);
        assert_eq!(keysym('€'), 0x0100_20ac);
        assert_eq!(keysym('😀'), 0x0101_f600);
    }

    #[test]
    fn input_is_mapped_and_what_is_held_is_released() {
        let mut i = Injector::default();
        let (w, h) = (200, 100);
        assert_eq!(
            i.map(&RemoteInput::Move { x: 100, y: 25 }, w, h),
            vec![DesktopInput::PointerTo { x: 0.5, y: 0.25 }]
        );
        let down = i.map(
            &RemoteInput::Button {
                x: 0,
                y: 0,
                button: Button::Left,
                down: true,
            },
            w,
            h,
        );
        assert_eq!(
            down[1],
            DesktopInput::Button {
                code: 0x110,
                down: true
            }
        );
        // A key held, AltGr held, a character typed with press and release.
        i.map(
            &RemoteInput::Key {
                scancode: 0x1e,
                extended: false,
                down: true,
            },
            w,
            h,
        );
        i.map(
            &RemoteInput::Key {
                scancode: 0x38,
                extended: true,
                down: true,
            },
            w,
            h,
        );
        assert_eq!(
            i.map(
                &RemoteInput::Unicode {
                    unit: u16::from(b'x'),
                    down: false
                },
                w,
                h
            ),
            vec![
                DesktopInput::Keysym {
                    sym: 0x78,
                    down: true
                },
                DesktopInput::Keysym {
                    sym: 0x78,
                    down: false
                },
            ]
        );
        // A release of a key that is not held is dropped.
        assert!(i
            .map(
                &RemoteInput::Key {
                    scancode: 0x10,
                    extended: false,
                    down: false,
                },
                w,
                h
            )
            .is_empty());
        let released = i.release_all();
        assert!(released.contains(&DesktopInput::Key {
            code: 30,
            down: false
        }));
        assert!(released.contains(&DesktopInput::Key {
            code: 100,
            down: false
        }));
        assert!(released.contains(&DesktopInput::Button {
            code: 0x110,
            down: false
        }));
        assert!(i.release_all().is_empty());
    }

    #[test]
    fn the_wheel_counts_notches_and_surrogates_are_joined() {
        let mut i = Injector::default();
        let wheel = |delta, horizontal| RemoteInput::Wheel {
            x: 0,
            y: 0,
            delta,
            horizontal,
        };
        // Half a notch: nothing yet; the second half makes one notch up (negative steps), and
        // the pointer does not move to the event's position.
        assert!(i.map(&wheel(60, false), 10, 10).is_empty());
        assert_eq!(
            i.map(&wheel(60, false), 10, 10),
            vec![DesktopInput::Axis {
                vertical: true,
                steps: -1
            }]
        );
        assert_eq!(
            i.map(&wheel(-240, false), 10, 10)[0],
            DesktopInput::Axis {
                vertical: true,
                steps: 2
            }
        );
        assert_eq!(
            i.map(&wheel(120, true), 10, 10)[0],
            DesktopInput::Axis {
                vertical: false,
                steps: 1
            }
        );
        assert_eq!(
            i.map(&wheel(120, false), 10, 10)[0],
            DesktopInput::Axis {
                vertical: true,
                steps: -1
            }
        );
        // 😀 as surrogate pair; a lone low surrogate is dropped.
        assert!(i
            .map(
                &RemoteInput::Unicode {
                    unit: 0xd83d,
                    down: true
                },
                10,
                10
            )
            .is_empty());
        assert_eq!(
            i.map(
                &RemoteInput::Unicode {
                    unit: 0xde00,
                    down: true
                },
                10,
                10
            ),
            vec![DesktopInput::Keysym {
                sym: 0x0101_f600,
                down: true
            }]
        );
        assert!(i
            .map(
                &RemoteInput::Unicode {
                    unit: 0xde00,
                    down: true
                },
                10,
                10
            )
            .is_empty());
    }
}
