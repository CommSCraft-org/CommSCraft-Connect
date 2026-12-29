//! The screen capture on Windows: the whole desktop, every monitor, through GDI (SR-112); the
//! pictures are taken in the share's own thread (`video_call`). Sharing with control (over RDP)
//! is not there yet and is refused with the reason.

/// What a share on Windows shows, said before it starts (SR-112).
pub const SCOPE: &str =
    "sharing the whole desktop (every monitor) as one picture – /hangup N ends the share";

/// The user's choice to share the whole desktop: the pictures are taken where they are sent.
pub struct Capture {
    _whole_desktop: (),
}

/// The switch of a split capture: none exists on Windows yet (no sharing over RDP).
pub enum Switch {}

/// Checks that the desktop can be captured (opened once and closed again), so that a share that
/// cannot work is refused at once; `remote` (sharing with control over RDP) is refused.
pub fn start(remote: bool) -> Result<Capture, String> {
    if remote {
        return Err("sharing with control (over RDP) is not available on Windows yet".into());
    }
    commscraft_video_ffmpeg::init()
        .and_then(|()| commscraft_video_ffmpeg::ScreenGrab::open(1))
        .map_err(|e| format!("the desktop cannot be captured: {e:?}"))?;
    Ok(Capture { _whole_desktop: () })
}
