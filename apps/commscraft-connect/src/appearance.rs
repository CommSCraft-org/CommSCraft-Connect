//! The desktop's light or dark preference, for the colour scheme "as the system": the
//! XDG desktop portal's `org.freedesktop.portal.Settings`, key `color-scheme` in the namespace
//! `org.freedesktop.appearance` (GNOME, KDE and others; 0 no preference, 1 dark, 2 light).
//! winit reports no theme on Wayland, so the window system alone does not know it.
//!
//! Security by design: a thread of its own asks every [`EVERY`] seconds over the session bus
//! and keeps one number; nothing is sent anywhere else. Without the portal the value stays
//! unknown and the window system's answer is used.

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::time::Duration;

/// Seconds between two questions (a change in the desktop settings shows within them).
#[cfg(target_os = "linux")]
const EVERY: u64 = 3;
/// Not known (no portal, no answer).
const UNKNOWN: u8 = u8::MAX;

/// The desktop's colour scheme as last asked, shared with the interface thread.
#[derive(Clone)]
pub struct Appearance(Arc<AtomicU8>);

impl Appearance {
    /// Elsewhere than on Linux the value stays unknown: the window system tells the theme
    /// (winit reports it on Windows).
    pub fn start() -> Appearance {
        let shared = Arc::new(AtomicU8::new(UNKNOWN));
        #[cfg(target_os = "linux")]
        {
            let store = shared.clone();
            let _ = std::thread::Builder::new()
                .name("appearance".into())
                .spawn(move || {
                    let conn = futures_lite::future::block_on(zbus::Connection::session()).ok();
                    let Some(conn) = conn else {
                        return;
                    };
                    loop {
                        let v = futures_lite::future::block_on(colour_scheme(&conn));
                        store.store(v.map_or(UNKNOWN, |v| v.min(2) as u8), Ordering::Relaxed);
                        std::thread::sleep(Duration::from_secs(EVERY));
                    }
                });
        }
        Appearance(shared)
    }

    /// `Some(true)`: the desktop prefers dark; `Some(false)`: light or no preference (the
    /// desktops' default is light); `None`: not known.
    pub fn dark(&self) -> Option<bool> {
        dark_of(self.0.load(Ordering::Relaxed))
    }
}

fn dark_of(v: u8) -> Option<bool> {
    match v {
        1 => Some(true),
        0 | 2 => Some(false),
        _ => None,
    }
}

/// The portal's `color-scheme`: `ReadOne` (portal version 2), else the older `Read`, whose
/// answer is wrapped in one more variant.
#[cfg(target_os = "linux")]
async fn colour_scheme(c: &zbus::Connection) -> Option<u32> {
    let call = |method: &'static str| {
        c.call_method(
            Some("org.freedesktop.portal.Desktop"),
            "/org/freedesktop/portal/desktop",
            Some("org.freedesktop.portal.Settings"),
            method,
            &("org.freedesktop.appearance", "color-scheme"),
        )
    };
    let m = match call("ReadOne").await {
        Ok(m) => m,
        Err(_) => call("Read").await.ok()?,
    };
    let v: zbus::OwnedVariant = m.body().deserialize().ok()?;
    number(&v)
}

/// A `u32`, possibly inside one or two variants.
#[cfg(target_os = "linux")]
fn number(v: &zbus::Variant<'_>) -> Option<u32> {
    match v {
        zbus::Variant::U32(n) => Some(*n),
        zbus::Variant::Variant(inner) => match inner.as_ref() {
            zbus::Variant::U32(n) => Some(*n),
            zbus::Variant::Variant(inner) => match inner.as_ref() {
                zbus::Variant::U32(n) => Some(*n),
                _ => None,
            },
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_os = "linux")]
    fn the_portal_answer_is_read_in_both_forms() {
        use zbus::Variant;
        assert_eq!(number(&Variant::U32(1)), Some(1));
        assert_eq!(
            number(&Variant::Variant(Box::new(Variant::U32(2)))),
            Some(2)
        );
        assert_eq!(
            number(&Variant::Variant(Box::new(Variant::Variant(Box::new(
                Variant::U32(1)
            ))))),
            Some(1)
        );
        assert_eq!(number(&Variant::Str("dark".into())), None);
    }

    #[test]
    fn the_scheme_number_means_dark_or_light() {
        assert_eq!(dark_of(1), Some(true));
        assert_eq!(dark_of(0), Some(false), "no preference: light");
        assert_eq!(dark_of(2), Some(false));
        assert_eq!(dark_of(UNKNOWN), None);
    }
}
