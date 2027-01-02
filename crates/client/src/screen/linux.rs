//! The screen capture on Linux; the shared types and the documentation are in the parent module.

pub use commscraft_screen_capture::{Capture, Switch};

/// Starts the capture the user picks in the ScreenCast portal, or with `remote` in the
/// RemoteDesktop portal (keyboard and pointer for a viewer in control). A PipeWire node in
/// `COMMSCRAFT_SCREEN_NODE` skips the dialog (tests with a video test source; no input then).
pub fn start(remote: bool) -> Result<Capture, String> {
    with_pick(remote, commscraft_screen_capture::Pick::ScreenOrWindow)
}

/// As [`start`], but the dialog offers single windows only and a screen is refused: for a
/// meeting whose application sharing MCU takes a single application only ([MS-CONFAS]
/// v20250520 §3.3.5.7.3, p. 26). The test node of `COMMSCRAFT_SCREEN_NODE` counts as a window.
pub fn start_window(remote: bool) -> Result<Capture, String> {
    with_pick(remote, commscraft_screen_capture::Pick::Window)
}

fn with_pick(remote: bool, pick: commscraft_screen_capture::Pick) -> Result<Capture, String> {
    use commscraft_screen_capture as sc;
    let node = std::env::var("COMMSCRAFT_SCREEN_NODE")
        .ok()
        .and_then(|n| n.trim().parse::<u32>().ok());
    match node {
        Some(node) => sc::start(sc::Source::Node(node)),
        None if remote => sc::start_remote_portal(pick),
        None => sc::start_portal(pick),
    }
    .map_err(|e| e.to_string())
}
