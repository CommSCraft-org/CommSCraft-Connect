//! The platform-neutral part of sharing the own screen over RDP: the session with the viewer,
//! fed by the platform's [`Desktop`] (Linux: the RemoteDesktop portal; Windows: the main
//! monitor through GDI and `SendInput`). The shared types and the documentation are in the
//! parent module.

use super::*;
use std::net::IpAddr;
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use commscraft_call_media::{self as cm, CallMedia};
use commscraft_rdp_share::{self as rs, inject};

use crate::screen::{Capture, Switch};

#[cfg(target_os = "linux")]
use super::linux as platform;
#[cfg(windows)]
use super::windows as platform;

/// Longest wait for the first captured frame, whose size the RDP session announces (design).
const FIRST_FRAME_TIMEOUT_MS: u64 = 10_000;
/// Longest wait for the viewer's RDP session once the call is answered (design).
const START_TIMEOUT_MS: u64 = 30_000;
/// Most frames per second sent to the viewer (design: bitmap updates, screens change slowly).
pub(super) const MAX_FPS: u64 = 10;
/// RDP bytes are handed to the transport only while its TCP send buffer holds less than this:
/// a full buffer drops packets, and the stream ends at a loss (MS-RTASPF §3.1.7; the Windows
/// viewer closed the session on large frames before this, observed in the lab). As for files.
const MAX_BACKLOG: usize = 16 * 1024;
/// Bytes handed over at a time (design; the transport splits them into RTP packets).
const SLICE: usize = 4096;
/// Most RDP bytes waiting for the transport before the share ends (design: a viewer that
/// takes nothing for this long is gone).
const MAX_OUTBOX: usize = 64 * 1024 * 1024;

/// The newest picture in a capture's queue, emptying it; [`Ended`] once the capture is gone
/// (the portal's stream closed, the monitor no longer at its place).
pub(super) fn newest<T>(frames: &Receiver<T>) -> Result<Option<T>, Ended> {
    let mut last = None;
    loop {
        match frames.try_recv() {
            Ok(f) => last = Some(f),
            Err(mpsc::TryRecvError::Empty) => return Ok(last),
            Err(mpsc::TryRecvError::Disconnected) => return Err(Ended),
        }
    }
}

/// The next picture within `wait`; [`Ended`] once the capture is gone.
pub(super) fn next<T>(frames: &Receiver<T>, wait: Duration) -> Result<Option<T>, Ended> {
    match frames.recv_timeout(wait) {
        Ok(f) => Ok(Some(f)),
        Err(mpsc::RecvTimeoutError::Timeout) => Ok(None),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(Ended),
    }
}

pub(super) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// A picture of the shared screen.
pub(super) struct Frame {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// Bytes per row.
    pub stride: u32,
    /// The pixel layout, `None` for one the RDP session cannot send.
    pub format: Option<rs::Format>,
    /// The pixels, `stride` bytes per row.
    pub data: Vec<u8>,
}

/// The capture has ended.
pub(super) struct Ended;

/// The platform's side of a share: the screen's pictures and the desktop's input.
pub(super) trait Desktop {
    /// The next picture, waiting at most `wait` (`None`: none came).
    fn next(&mut self, wait: Duration) -> Result<Option<Frame>, Ended>;
    /// The newest picture waiting, older ones dropped.
    fn newest(&mut self) -> Result<Option<Frame>, Ended>;
    /// Whether the desktop takes the viewer's input at all.
    fn takes_input(&self) -> bool;
    /// Puts the mapped input on the desktop (the screen of `frame`'s size); the first error.
    fn apply(&mut self, list: &[inject::DesktopInput], frame: (u32, u32)) -> Option<String>;
    /// Beside a video share (`true`): the picture is not wanted over RDP yet, so pictures may
    /// be taken seldom.
    fn pause(&mut self, _paused: bool) {}
}

/// Starts the share with the capture the user picked (on Linux from
/// `commscraft_screen_capture::start_remote_portal`, or a test source without input);
/// `viewer_uri` names the viewer in the participant list, `sip_uri` is our CNAME. With
/// `beside_video` (the switch of a split capture), the session starts without a picture until
/// [`ToShare::Resume`].
pub fn spawn(
    id: u32,
    local_ip: IpAddr,
    sip_uri: String,
    viewer_uri: String,
    capture: Capture,
    beside_video: Option<Switch>,
    events: Sender<FromShare>,
) -> ShareHandle {
    let (tx, rx) = mpsc::channel::<ToShare>();
    std::thread::spawn(move || {
        let why = run(
            id,
            local_ip,
            sip_uri,
            viewer_uri,
            capture,
            beside_video,
            &rx,
            &events,
        );
        let _ = events.send(FromShare::Ended(id, why));
    });
    ShareHandle { tx }
}

#[allow(clippy::too_many_arguments)]
fn run(
    id: u32,
    local_ip: IpAddr,
    sip_uri: String,
    viewer_uri: String,
    capture: Capture,
    beside_video: Option<Switch>,
    rx: &Receiver<ToShare>,
    events: &Sender<FromShare>,
) -> String {
    let mut capture = match platform::open(capture) {
        Ok(d) => d,
        Err(e) => return e,
    };
    // Beside a video share: no picture until the switch.
    let mut paused = beside_video.is_some();
    // The screen's size from the first frame: the RDP session announces it.
    let begun = now_ms();
    let mut frame = loop {
        match capture.next(Duration::from_millis(50)) {
            Ok(Some(f)) => break f,
            Err(Ended) => return "the capture ended".into(),
            Ok(None) => {}
        }
        if matches!(
            rx.try_recv(),
            Ok(ToShare::Stop) | Err(mpsc::TryRecvError::Disconnected)
        ) {
            return "stopped".into();
        }
        if now_ms().saturating_sub(begun) > FIRST_FRAME_TIMEOUT_MS {
            return "no picture from the screen".into();
        }
    };
    let (Ok(width), Ok(height)) = (u16::try_from(frame.width), u16::try_from(frame.height)) else {
        return "the screen is too large".into();
    };
    let Some(format) = frame.format else {
        return "unusable pixel format".into();
    };
    let mut sharer = match rs::Sharer::new(rs::Config {
        width,
        height,
        meeting: viewer_uri.contains(";opaque=app:conf:"),
        viewer_uri,
    }) {
        Ok(s) => s,
        Err(e) => return format!("RDP: {e:?}"),
    };
    // Beside the video the graphics stream starts paused ([MS-RDPEMC] §2.2.5.1); before the
    // session is active nothing goes out.
    if paused {
        if let Err(e) = sharer.set_paused(true) {
            return format!("RDP: {e:?}");
        }
    }
    capture.pause(paused);
    if !capture.takes_input() {
        let _ = events.send(FromShare::Notice(
            id,
            "the desktop allowed no input: the viewer can only watch".into(),
        ));
    }
    let mut media = match CallMedia::prepare_data(local_ip, now_ms()) {
        Ok(m) => m,
        Err(e) => return format!("data stream: {e}"),
    };
    let local = sdp::Local {
        key: Some(media.key().clone()),
        ..media.local_description()
    };
    let _ = events.send(FromShare::Ready(id, Box::new(local)));
    let rdp = loop {
        match rx.recv_timeout(Duration::from_millis(20)) {
            Ok(ToShare::Start { rdp }) => break rdp,
            Ok(ToShare::AnswerControl(_) | ToShare::GiveControl(_)) => {}
            // Switched before the RDP session started: the picture comes with it.
            Ok(ToShare::Resume) => {
                paused = false;
                capture.pause(false);
                if let Some(s) = &beside_video {
                    s.to_first();
                }
            }
            Ok(ToShare::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                media.stop(now_ms());
                return "stopped".into();
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                media.poll(now_ms());
                // Keep the capture's queue short while the viewer answers.
                match capture.newest() {
                    Ok(Some(f)) => frame = f,
                    Ok(None) => {}
                    Err(Ended) => {
                        media.stop(now_ms());
                        return "the capture ended".into();
                    }
                }
            }
        }
    };
    if let Err(e) = media.start_data(
        rdp.remote_key.as_ref(),
        &rdp.remote_ice,
        rdp.remote_rtp,
        true,
        now_ms(),
    ) {
        return format!("data stream: {e}");
    }
    media.set_data_abs_send_time(rdp.abs_send_time);
    // The Windows clients' CNAME is their SIP URI (observed in the lab).
    media.set_data_cname(&sip_uri);
    let started = now_ms();
    let mut injector = inject::Injector::default();
    let mut final_sent = false;
    let mut last_frame = 0u64;
    let mut fresh = true;
    // RDP bytes for the viewer, in order, not yet handed to the transport.
    let mut outbox: Vec<u8> = Vec::new();
    let why = 'session: loop {
        let now = now_ms();
        let mut send: Vec<Vec<u8>> = Vec::new();
        let mut reported: Vec<rs::Event> = Vec::new();
        match rx.try_recv() {
            Ok(ToShare::Stop) | Err(mpsc::TryRecvError::Disconnected) => break "stopped".into(),
            // A later answer (to the final offer): nothing changes.
            Ok(ToShare::Start { .. }) | Err(mpsc::TryRecvError::Empty) => {}
            Ok(ToShare::AnswerControl(grant)) => match sharer.answer_control(grant) {
                Ok((b, ev)) => {
                    send.extend(b);
                    reported.extend(ev);
                }
                Err(e) => break format!("RDP: {e:?}"),
            },
            Ok(ToShare::GiveControl(on)) => match sharer.give_control(on) {
                Ok(b) => {
                    send.extend(b);
                    reported.push(rs::Event::Control(on));
                }
                Err(e) => break format!("RDP: {e:?}"),
            },
            Ok(ToShare::Resume) => {
                if paused {
                    paused = false;
                    fresh = true;
                    // The viewer shows the RDP screen again ([MS-RDPEMC] §2.2.5.2).
                    match sharer.set_paused(false) {
                        Ok(b) => send.extend(b),
                        Err(e) => break format!("RDP: {e:?}"),
                    }
                    capture.pause(false);
                    if let Some(s) = &beside_video {
                        s.to_first();
                    }
                    let _ = events.send(FromShare::Notice(
                        id,
                        format!("the screen goes over RDP now ({width}x{height})"),
                    ));
                }
            }
        }
        for e in media.poll(now) {
            match e {
                cm::Event::Data(bytes) => match sharer.on_bytes(&bytes) {
                    Ok(ev) => reported.extend(ev),
                    Err(e) => break 'session format!("RDP: {e:?}"),
                },
                cm::Event::Failed(why) => break 'session format!("data path: {why}"),
                cm::Event::PeerBye => break 'session "the viewer left".into(),
                cm::Event::Selected => {
                    if !final_sent {
                        final_sent = true;
                        if let Some(d) = media.final_description() {
                            let _ = events.send(FromShare::Selected(id, Box::new(d)));
                        }
                    }
                }
                cm::Event::Dtmf(_) | cm::Event::Video(_) => {}
            }
        }
        let size = (frame.width, frame.height);
        for e in reported {
            match e {
                rs::Event::Send(b) => send.push(b),
                rs::Event::Active => {
                    fresh = true;
                    if !paused {
                        let _ = events.send(FromShare::Notice(
                            id,
                            format!("the viewer sees the screen ({width}x{height})"),
                        ));
                    }
                }
                rs::Event::Refresh => fresh = true,
                rs::Event::ControlRequest(true) => {
                    let _ = events.send(FromShare::ControlRequest(id));
                }
                rs::Event::ControlRequest(false) => {}
                rs::Event::Control(on) => {
                    if !on {
                        if let Some(e) = capture.apply(&injector.release_all(), size) {
                            let _ = events.send(FromShare::Notice(id, format!("input: {e}")));
                        }
                    }
                    let _ = events.send(FromShare::Control(id, on));
                }
                rs::Event::Input(list) => {
                    // A shared window smaller than the session's screen: points beside it go
                    // to its edge (the picture is placed at the top left, `rs::fit`).
                    let (fw, fh) = (
                        u16::try_from(frame.width).unwrap_or(width).min(width),
                        u16::try_from(frame.height).unwrap_or(height).min(height),
                    );
                    let mapped: Vec<inject::DesktopInput> = list
                        .iter()
                        .flat_map(|i| injector.map(&i.within(fw, fh), width, height))
                        .collect();
                    if let Some(e) = capture.apply(&mapped, size) {
                        let _ = events.send(FromShare::Notice(id, format!("input: {e}")));
                    }
                }
                rs::Event::Ended(why) => break 'session format!("ended ({why})"),
            }
        }
        for b in send {
            outbox.extend(b);
        }
        if media.data_broken() {
            break "data lost (MS-RTASPF: the stream ends at a loss)".into();
        }
        if !sharer.active() && now.saturating_sub(started) > START_TIMEOUT_MS {
            break "the viewer did not connect".into();
        }
        // The screen: the newest frame, at most MAX_FPS times a second, once active; the first
        // after joining or a refresh goes out even when nothing changed.
        match capture.newest() {
            Ok(Some(f)) => {
                frame = f;
                fresh = true;
            }
            Ok(None) => {}
            Err(Ended) => break "the capture ended".into(),
        }
        // A new frame once the last one is out.
        if sharer.active()
            && !paused
            && fresh
            && outbox.is_empty()
            && now.saturating_sub(last_frame) >= 1000 / MAX_FPS
        {
            let stride = usize::try_from(frame.stride).unwrap_or(0);
            match (
                u16::try_from(frame.width),
                u16::try_from(frame.height),
                frame.format,
            ) {
                (Ok(w), Ok(h), Some(fmt)) if fmt == format => {
                    // A resized window: the session keeps the size it announced, the picture
                    // is placed into it.
                    let fitted;
                    let (data, w, h, stride) = if (w, h) == (width, height) {
                        (frame.data.as_slice(), w, h, stride)
                    } else {
                        match rs::fit(&frame.data, w, h, stride, width, height) {
                            Ok(f) => {
                                fitted = f;
                                (fitted.as_slice(), width, height, usize::from(width) * 4)
                            }
                            Err(e) => break format!("screen: {e:?}"),
                        }
                    };
                    match sharer.frame(data, w, h, stride, fmt) {
                        Ok(updates) => {
                            for u in updates {
                                outbox.extend(u);
                            }
                        }
                        Err(rs::FrameError::Size) => {}
                        Err(e) => break format!("screen: {e:?}"),
                    }
                }
                _ => {}
            }
            fresh = false;
            last_frame = now;
        }
        // Into the transport while its send buffer has room.
        let mut handed = 0;
        while handed < outbox.len() && media.tcp_backlog() < MAX_BACKLOG {
            let end = (handed + SLICE).min(outbox.len());
            media.send_data(outbox.get(handed..end).unwrap_or_default(), now);
            handed = end;
        }
        outbox.drain(..handed);
        if outbox.len() > MAX_OUTBOX {
            break "the viewer takes no more data".into();
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    // Nothing stays pressed on the desktop.
    let _ = capture.apply(&injector.release_all(), (frame.width, frame.height));
    media.stop(now_ms());
    drop(capture);
    why
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The newest picture is the last one queued; a capture gone ends the share, even with
    /// pictures still queued.
    #[test]
    fn the_newest_picture_and_a_capture_gone() {
        let (tx, rx) = mpsc::sync_channel(4);
        assert!(matches!(newest::<u8>(&rx), Ok(None)));
        for i in 1..=3u8 {
            let _ = tx.send(i);
        }
        assert!(matches!(newest(&rx), Ok(Some(3))));
        let _ = tx.send(4);
        drop(tx);
        assert!(matches!(newest(&rx), Err(Ended)));
    }
}
