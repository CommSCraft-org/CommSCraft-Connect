//! Brings an existing Wayland window to the front with an activation token.
//!
//! A desktop notification server hands the client a token before it reports an action
//! (Desktop Notifications Specification 1.2, signal `ActivationToken`); the client activates its
//! window with it through the Wayland protocol xdg-activation-v1 (`xdg_activation_v1.activate`
//! with the token and the window's `wl_surface`). winit 0.30 takes such a token only when it
//! creates a window, so this crate does it for the window eframe already has.
//!
//! Safety boundary: the only unsafe code takes over the display connection and the surface that
//! eframe/winit created (raw pointers from `raw-window-handle`), without taking ownership. The
//! pointers are kept in [`Activator`], whose owner forgets them before the window is destroyed.

#![warn(missing_docs)]

use std::ffi::c_void;
use std::ptr::NonNull;
use std::sync::Mutex;

use raw_window_handle::{HasDisplayHandle, HasWindowHandle, RawDisplayHandle, RawWindowHandle};

use wayland_client::globals::{registry_queue_init, GlobalListContents};
use wayland_client::protocol::{wl_registry, wl_surface::WlSurface};
use wayland_client::{Connection, Dispatch, Proxy, QueueHandle};
use wayland_protocols::xdg::activation::v1::client::xdg_activation_v1::XdgActivationV1;

/// Why the window could not be activated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The token is empty, too long or not printable.
    BadToken,
    /// The compositor offers no xdg-activation-v1.
    NotSupported,
    /// The Wayland connection failed (text of the error).
    Wayland(String),
}

/// Longest token taken (design; tokens are short strings).
const MAX_TOKEN: usize = 512;

struct State;

impl Dispatch<wl_registry::WlRegistry, GlobalListContents> for State {
    fn event(
        _: &mut Self,
        _: &wl_registry::WlRegistry,
        _: wl_registry::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<XdgActivationV1, ()> for State {
    fn event(
        _: &mut Self,
        _: &XdgActivationV1,
        _: <XdgActivationV1 as Proxy>::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

/// Whether a token from the notification server is fit to pass on.
pub fn token_ok(token: &str) -> bool {
    !token.is_empty() && token.len() <= MAX_TOKEN && token.chars().all(|c| c.is_ascii_graphic())
}

/// The window that tokens bring to the front, kept so that a token is used at once, on the
/// thread it arrives on: while another window covers it, the compositor sends the window no
/// frame callbacks and its own frame loop stands still (eglSwapBuffers waits).
///
/// Contract (the reason this type is the safety boundary): the owner calls [`Activator::track`]
/// from the window's frames and [`Activator::forget`] before the window is destroyed (eframe's
/// `on_exit`). The lock is held during an activation, so `forget` waits for one in progress.
pub struct Activator {
    slot: Mutex<Option<(usize, usize)>>,
}

static GLOBAL: Activator = Activator {
    slot: Mutex::new(None),
};

/// The activator of the program's main window.
pub fn global() -> &'static Activator {
    &GLOBAL
}

impl Activator {
    /// Remembers `window`'s Wayland display and surface (nothing for other platforms).
    pub fn track(&self, window: &(impl HasWindowHandle + HasDisplayHandle)) {
        let (Ok(w), Ok(d)) = (window.window_handle(), window.display_handle()) else {
            return;
        };
        let target = match (w.as_raw(), d.as_raw()) {
            (RawWindowHandle::Wayland(w), RawDisplayHandle::Wayland(d)) => {
                Some((d.display.as_ptr() as usize, w.surface.as_ptr() as usize))
            }
            _ => None,
        };
        if let Ok(mut slot) = self.slot.lock() {
            *slot = target;
        }
    }

    /// Forgets the window (before it is destroyed); waits for an activation in progress.
    pub fn forget(&self) {
        if let Ok(mut slot) = self.slot.lock() {
            *slot = None;
        }
    }

    /// Brings the tracked window to the front with `token`.
    pub fn activate(&self, token: &str) -> Result<(), Error> {
        let slot = self.slot.lock().map_err(|_| Error::NotSupported)?;
        let (display, surface) = (*slot).ok_or(Error::NotSupported)?;
        let (Some(display), Some(surface)) = (
            NonNull::new(display as *mut c_void),
            NonNull::new(surface as *mut c_void),
        ) else {
            return Err(Error::NotSupported);
        };
        // SAFETY: tracked from the live window and forgotten before it goes (contract above);
        // the lock keeps it from being forgotten during the call.
        #[allow(unsafe_code)]
        unsafe {
            activate(display, surface, token)
        }
    }
}

/// Activates the window whose `wl_surface` is `surface` on the connection `display` with
/// `token`.
///
/// # Safety
/// `display` must be the `wl_display` and `surface` a `wl_surface` of that display, both alive
/// for the duration of the call (as eframe hands them out for its window).
#[allow(unsafe_code)]
unsafe fn activate(
    display: NonNull<c_void>,
    surface: NonNull<c_void>,
    token: &str,
) -> Result<(), Error> {
    if !token_ok(token) {
        return Err(Error::BadToken);
    }
    let w = |e: &dyn std::fmt::Display| Error::Wayland(e.to_string());
    // SAFETY: the display is alive (caller); a foreign display is not closed on drop.
    let backend =
        unsafe { wayland_backend::client::Backend::from_foreign_display(display.as_ptr().cast()) };
    let conn = Connection::from_backend(backend);
    let (globals, mut queue) = registry_queue_init::<State>(&conn).map_err(|e| w(&e))?;
    let qh = queue.handle();
    let activation: XdgActivationV1 = globals
        .bind(&qh, 1..=1, ())
        .map_err(|_| Error::NotSupported)?;
    // SAFETY: the surface is a live wl_surface of this display (caller).
    let id = unsafe {
        wayland_backend::client::ObjectId::from_ptr(WlSurface::interface(), surface.as_ptr().cast())
    }
    .map_err(|e| w(&e))?;
    let surface = WlSurface::from_id(&conn, id).map_err(|e| w(&e))?;
    activation.activate(token.to_string(), &surface);
    activation.destroy();
    queue.roundtrip(&mut State).map_err(|e| w(&e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Without a tracked window nothing is activated.
    #[test]
    fn nothing_tracked_nothing_activated() {
        let a = Activator {
            slot: Mutex::new(None),
        };
        assert_eq!(a.activate("token"), Err(Error::NotSupported));
        a.forget();
        assert_eq!(global().activate("token"), Err(Error::NotSupported));
    }

    /// Only short printable tokens are passed on.
    #[test]
    fn tokens_are_checked() {
        assert!(token_ok("gnome-shell/CommSCraft/1234-5-host_TIME7"));
        assert!(!token_ok(""));
        assert!(!token_ok("a b"));
        assert!(!token_ok("a\nb"));
        assert!(!token_ok(&"x".repeat(MAX_TOKEN + 1)));
    }
}
