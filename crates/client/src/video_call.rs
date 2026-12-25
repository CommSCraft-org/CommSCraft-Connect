//! The video of a call in the interactive mode (function 28): one media thread per video stream
//! (gathering, ICE, SRTP, H.264 UC payload, feedback) with a camera/encoder thread and a
//! decoder/window thread.
//!
//! Security by design: the camera is opened only once the video stream is negotiated and closed
//! when it ends; every queue between threads is bounded (pictures and access units are dropped,
//! never queued without limit); the window shows only decoded pictures of the negotiated stream;
//! a missing camera, encoder or window does not end the call – the user is told.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use commscraft_call_media::{self as cm, CallMedia};
use commscraft_h264uc as uc;
use commscraft_media::{rate, VideoEvent};
use commscraft_rtp::feedback;
use commscraft_sdp as sdp;
use commscraft_video_ffmpeg as vf;

/// What we send: VGA at 30 frames per second, constrained baseline, one base layer.
pub const WIDTH: u32 = 640;
pub const HEIGHT: u32 = 480;
pub const FPS: u32 = 30;
pub const BITRATE: u32 = 600_000;
/// The most we send: the maximum of VGA in the resolution table (BW-17).
pub const BITRATE_MAX: u32 = 800_000;

pub enum ToVideo {
    /// The negotiated video stream: start ICE, camera, decoder.
    Start {
        video: Box<sdp::video::NegotiatedVideo>,
        controlling: bool,
    },
    Hold(bool),
    /// In a meeting: the media source ID of the video to watch (CA-12, CA-13).
    Source(u32),
    /// At a CommSCraft Core's forwarding unit: the media source IDs to watch in the further
    /// slots besides the main video, in slot order (at most `media::video::MAX_SLOTS`; missing
    /// slots are freed). Nothing without the unit's terms.
    Slots(Vec<u32>),
    /// Picture control through signalling (function 31, PL-50).
    Control(commscraft_session::media_control::VideoControl),
    /// The SFrame keys of a new epoch of an end-to-end meeting (SR-104).
    E2eeKey(Box<commscraft_e2ee::media::EpochKey>),
    Stop,
}

pub enum FromVideo {
    /// Gathering done: our video stream for the INVITE or the 200 OK.
    Ready(u32, Box<sdp::video::VideoLocal>),
    /// ICE selected the path: the newer description for the final offer.
    Selected(u32, Box<sdp::video::VideoLocal>),
    /// Something the user should know (no camera, no window); the call goes on.
    Notice(u32, String),
    /// In a meeting: no picture from the watched source for a while (watch another one).
    Stalled(u32),
    /// The peer takes no PLI: ask it for a full picture through SIP INFO (PL-50).
    PictureUpdate(u32),
    /// A received picture as RGBA (embedded mode): width, height, pixels.
    Frame(u32, u32, u32, Vec<u8>),
    /// A received picture of a further slot (forwarding unit; embedded mode): slot, width,
    /// height, pixels.
    SlotFrame(u32, u8, u32, u32, Vec<u8>),
    /// Our own camera picture, small, for the self view (embedded mode).
    SelfFrame(u32, u32, u32, Vec<u8>),
    Failed(u32, String),
}

pub struct VideoHandle {
    pub tx: Sender<ToVideo>,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Our SSRC range: 100 values from a random start (SD-64), never 0, within the allowed maximum.
fn ssrc_range() -> (u32, u32) {
    let mut r = [0u8; 4];
    cm::os_random(&mut r);
    let start = 1 + u32::from_be_bytes(r) % (sdp::video::SSRC_RANGE_MAX - 200);
    (start, start + sdp::video::VIDEO_SSRC_RANGE - 1)
}

/// What we encode: size, frame rate, bit rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target {
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrate: u32,
}

const START: Target = Target {
    width: WIDTH,
    height: HEIGHT,
    fps: FPS,
    bitrate: BITRATE,
};

/// The sizes we can send (4:3 and 16:9, from the camera's VGA by scaling), largest first; all
/// are steps of the resolution table (BW-17, `rate::STEPS`).
const SIZES: [(u32, u32, u8); 9] = [
    (640, 480, feedback::ASPECT_4_3),
    (640, 360, feedback::ASPECT_16_9),
    (480, 270, feedback::ASPECT_16_9),
    (424, 320, feedback::ASPECT_4_3),
    (424, 240, feedback::ASPECT_16_9),
    (320, 240, feedback::ASPECT_4_3),
    (320, 180, feedback::ASPECT_16_9),
    (212, 160, feedback::ASPECT_4_3),
    (160, 120, feedback::ASPECT_4_3),
];

/// RT-25 and RT-30: what a video source request and the path allow – the highest of the
/// request's frame rates up to ours, a bit rate within its range and at most `path_bps`, and
/// the largest of our sizes within the request's width, height, pixel count and aspect ratios
/// whose minimum bit rate (BW-17) that bit rate reaches (else the smallest allowed one); the
/// bit rate then stays below the size's maximum. `None` if no entry asks for H.264 UC.
pub fn fit(entries: &[feedback::VsrEntry], path_bps: Option<u32>) -> Option<Target> {
    let e = entries
        .iter()
        .find(|e| e.payload_type == sdp::video::H264UC_PT)?;
    fit_entry(e, path_bps)
}

/// What one request entry and the path allow (see [`fit`]).
fn fit_entry(e: &feedback::VsrEntry, path_bps: Option<u32>) -> Option<Target> {
    let aspects = if e.aspect_ratios == 0 {
        feedback::ASPECT_4_3 | feedback::ASPECT_16_9
    } else {
        e.aspect_ratios
    };
    let max_pixels = if e.max_pixels == 0 {
        u32::MAX
    } else {
        e.max_pixels
    };
    let allowed: Vec<(u32, u32)> = SIZES
        .iter()
        .copied()
        .filter(|(w, h, a)| {
            aspects & a != 0
                && *w <= u32::from(e.max_width.max(1))
                && *h <= u32::from(e.max_height.max(1))
                && w * h <= max_pixels
        })
        .map(|(w, h, _)| (w, h))
        .collect();
    let fps = [
        (feedback::FPS_30, 30),
        (feedback::FPS_15, 15),
        (feedback::FPS_7_5, 8),
    ]
    .iter()
    .find(|(bit, _)| e.frame_rates & bit != 0)
    .map_or(15, |(_, f)| *f)
    .min(FPS);
    let bitrate = requested_bps(e)
        .min(path_bps.unwrap_or(u32::MAX))
        .clamp(32_000, BITRATE_MAX);
    let step = |(w, h): (u32, u32)| rate::step_of(w, h);
    let (width, height) = allowed
        .iter()
        .copied()
        .find(|s| step(*s).is_some_and(|st| st.min_bps <= bitrate))
        .or_else(|| allowed.last().copied())?;
    let bitrate = step((width, height)).map_or(bitrate, |st| bitrate.min(st.max_bps));
    // BW-18: below 640x360 at most 15 fps – the highest of the request's lower rates.
    let fps = if fps > 15 && width * height < 640 * 360 {
        [(feedback::FPS_15, 15), (feedback::FPS_7_5, 8)]
            .iter()
            .find(|(bit, _)| e.frame_rates & bit != 0)
            .map_or(15, |(_, f)| *f)
    } else {
        fps
    };
    Some(Target {
        width,
        height,
        fps,
        bitrate,
    })
}

/// The bit rate an entry asks for: the lower edge of its histogram's highest requested level
/// (element i counts [min + (i − 1) × level, min + i × level], [MS-RTP] §2.2.12.2, p. 32):
/// inside the range on any reading of its upper end, which a mixer may treat as excluded
/// (inference, O-RT-2).
fn requested_bps(e: &feedback::VsrEntry) -> u32 {
    let top = e
        .bitrate_histogram
        .iter()
        .rposition(|n| *n > 0)
        .map_or(0, |i| i as u32);
    e.min_bitrate
        .saturating_add(e.bitrate_per_level.saturating_mul(top))
}

/// The most simulcast streams we send at once (design: every stream is an encoder of its own).
const MAX_SIMULCAST: usize = 3;
/// A further stream is only added while the path leaves this much for it (design).
const MIN_LAYER_BPS: u32 = 64_000;

/// The pixels an entry allows at most.
fn requested_pixels(e: &feedback::VsrEntry) -> u32 {
    let area = u32::from(e.max_width).saturating_mul(u32::from(e.max_height));
    if e.max_pixels == 0 {
        area
    } else {
        area.min(e.max_pixels)
    }
}

/// The streams we send for a request (MS-H264PF §3.1.5.3, p. 23: simulcast of the same camera
/// in several sizes; MS-RTP §2.2.12.2, p. 29: an A/V MCU's aggregated request may have several
/// entries), largest first – the first gets priority ID 0. Up to `max_layers` streams, one per
/// size; the smallest requests are served first from the path, so a narrow path takes size
/// from the large stream and never leaves the small receivers without a picture (design).
/// With one entry or one stream allowed, as [`fit`].
pub fn plan(
    entries: &[feedback::VsrEntry],
    path_bps: Option<u32>,
    max_layers: usize,
) -> Vec<Target> {
    let mut asked: Vec<&feedback::VsrEntry> = entries
        .iter()
        .filter(|e| e.payload_type == sdp::video::H264UC_PT)
        .collect();
    if max_layers <= 1 || asked.len() <= 1 {
        return fit(entries, path_bps).into_iter().collect();
    }
    asked.sort_by_key(|e| requested_pixels(e));
    let mut out: Vec<Target> = Vec::new();
    let mut used = 0u32;
    for e in asked {
        if out.len() >= max_layers {
            break;
        }
        let budget = path_bps.map(|p| p.saturating_sub(used));
        if !out.is_empty() && budget.is_some_and(|b| b < MIN_LAYER_BPS) {
            break;
        }
        let Some(t) = fit_entry(e, budget) else {
            continue;
        };
        if out
            .iter()
            .any(|o| (o.width, o.height) == (t.width, t.height))
        {
            continue;
        }
        used = used.saturating_add(t.bitrate);
        out.push(t);
    }
    out.sort_by_key(|t| std::cmp::Reverse(t.width * t.height));
    out
}

/// How many streams we may send: one if `COMMSCRAFT_SIMULCAST=0` or a further encoder failed.
fn max_layers(simulcast_ok: &AtomicBool) -> usize {
    let off = std::env::var("COMMSCRAFT_SIMULCAST").is_ok_and(|v| v.trim() == "0");
    if off || !simulcast_ok.load(Ordering::Relaxed) {
        1
    } else {
        MAX_SIMULCAST
    }
}

/// New targets from the request and the path: the encoders follow (camera thread), the stream
/// layout changes, the next pictures are IDRs; the user hears of other sizes and rates.
#[allow(clippy::too_many_arguments)]
fn retarget(
    media: &mut CallMedia,
    targets: &Mutex<Vec<Target>>,
    idr: &AtomicBool,
    events: &Sender<FromVideo>,
    id: u32,
    request: &[feedback::VsrEntry],
    path_bps: Option<u32>,
    layers: usize,
    sends: Sends,
) {
    // Without a camera or a screen nothing is sent: no plan, no notice.
    if sends == Sends::Nothing {
        return;
    }
    let saver = data_saver();
    let screen = sends == Sends::Screen;
    // A screen is one stream (never simulcast) at its own rate from the request, not the
    // camera steps' (`screen_rate`); its size follows the screen.
    let (path_bps, layers) = saver_limits(path_bps, if screen { 1 } else { layers }, saver);
    let mut t: Vec<Target> = if screen {
        fit(request, path_bps)
            .map(|x| Target {
                bitrate: screen_rate(request, path_bps),
                ..x
            })
            .into_iter()
            .collect()
    } else {
        plan(request, path_bps, layers)
    };
    if saver {
        for x in &mut t {
            x.fps = x.fps.min(SAVER_FPS);
        }
    }
    if t.is_empty() || targets.lock().map_or(true, |cur| *cur == t) {
        return;
    }
    // The layout first: the media core takes no access unit of a stream not in it.
    let Some(l) = layout_for(&t) else {
        return;
    };
    if !media.set_video_layout(l) {
        return;
    }
    if let Ok(mut cur) = targets.lock() {
        cur.clone_from(&t);
    }
    // A camera's encoders take the new targets with a key frame; a screen's encoder opens anew
    // (with its key frame) only for a clearly other rate (`screen_rebuild_due`).
    if !screen {
        idr.store(true, Ordering::Relaxed);
    }
    let text = match t.first() {
        Some(x) if screen => format!("sharing at {} kbit/s", x.bitrate / 1000),
        _ => {
            let sizes: Vec<String> = t
                .iter()
                .map(|t| {
                    format!(
                        "{}x{} at {} fps, {} kbit/s",
                        t.width,
                        t.height,
                        t.fps,
                        t.bitrate / 1000
                    )
                })
                .collect();
            format!(
                "sending {}{}",
                sizes.join(" and "),
                if t.len() > 1 { " (simulcast)" } else { "" }
            )
        }
    };
    let _ = events.send(FromVideo::Notice(id, text));
}

/// What a video stream sends: nothing (receive only), a camera or a shared screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sends {
    Nothing,
    Camera,
    Screen,
}

/// The bit rate of a shared screen for the viewers' request ([MS-RTP] §2.2.12.2, p. 32): per
/// H.264 entry what it asks for (`requested_bps`), the
/// smallest of them within the path, at most [`SCREEN_MAX_BPS`]; never below the entries'
/// smallest minimum bit rate (capped at [`SCREEN_START_BPS`]), as text needs it. An application
/// sharing MCU forwards our one stream only to viewers whose limit it fits, it does not
/// transcode (observed in the lab: a stream above a viewer's limit reached no one).
fn screen_rate(request: &[feedback::VsrEntry], path_bps: Option<u32>) -> u32 {
    let asked = || {
        request
            .iter()
            .filter(|e| e.payload_type == sdp::video::H264UC_PT)
    };
    let floor = asked()
        .map(|e| e.min_bitrate)
        .min()
        .unwrap_or(0)
        .min(SCREEN_START_BPS);
    asked()
        .map(requested_bps)
        .min()
        .unwrap_or(SCREEN_START_BPS)
        .min(path_bps.unwrap_or(u32::MAX))
        .clamp(32_000, SCREEN_MAX_BPS)
        .max(floor)
}

/// The data saver for weak connections (MCE-03, local): our video at most [`SAVER_BPS`] and
/// [`SAVER_FPS`] in one stream, and a smaller picture asked of the others; only settings we
/// control ourselves, within what the request allows.
static DATA_SAVER: AtomicBool = AtomicBool::new(false);
/// The data saver's limits (design: a small picture that stays fluent on a weak line).
const SAVER_BPS: u32 = 250_000;
const SAVER_FPS: u32 = 15;
const SAVER_RECEIVE: (u32, u32) = (320, 240);

pub fn set_data_saver(on: bool) {
    DATA_SAVER.store(on, Ordering::Relaxed);
}

fn data_saver() -> bool {
    DATA_SAVER.load(Ordering::Relaxed)
}

/// The path and the number of streams with the data saver's limits when it is on.
fn saver_limits(path_bps: Option<u32>, layers: usize, saver: bool) -> (Option<u32>, usize) {
    if saver {
        (Some(path_bps.map_or(SAVER_BPS, |p| p.min(SAVER_BPS))), 1)
    } else {
        (path_bps, layers)
    }
}

/// The stream layout of our streams: stream i has priority ID i (PL-03; §2.2.5, pp. 11–12).
fn layout_for(targets: &[Target]) -> Option<uc::StreamLayout> {
    let layers = targets
        .iter()
        .enumerate()
        .map(|(i, t)| {
            Some(uc::LayerDescription {
                coded_width: u16::try_from(t.width).ok()?,
                coded_height: u16::try_from(t.height).ok()?,
                display_width: u16::try_from(t.width).ok()?,
                display_height: u16::try_from(t.height).ok()?,
                bitrate: t.bitrate,
                fps_idx: uc::fps_index(if t.fps == 8 { 75 } else { t.fps * 10 })?,
                layer_type: 0,
                prid: u8::try_from(i).ok()?,
                constrained_baseline: true,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    uc::StreamLayout::full(layers).ok()
}

fn layout() -> Option<uc::StreamLayout> {
    layout_for(&[START])
}

/// What we ask the peer for (VSR entry, RT-25): H.264 UC up to VGA at 15 or 30 fps.
/// The largest picture we want to receive: VGA, or what `COMMSCRAFT_VIDEO_RECEIVE=WxH` names from
/// the sizes we know (for a small window or a narrow line).
fn receive_size() -> (u32, u32) {
    std::env::var("COMMSCRAFT_VIDEO_RECEIVE")
        .ok()
        .and_then(|v| {
            let (w, h) = v.trim().split_once('x')?;
            let size = (w.parse().ok()?, h.parse().ok()?);
            SIZES
                .iter()
                .any(|&(sw, sh, _)| (sw, sh) == size)
                .then_some(size)
        })
        .unwrap_or((WIDTH, HEIGHT))
}

fn wanted() -> feedback::VsrEntry {
    wanted_for(data_saver())
}

/// What we ask for, with the data saver (`saver`) or without.
fn wanted_for(saver: bool) -> feedback::VsrEntry {
    if saver {
        // A smaller picture at 15 fps, 200 … 300 kbit/s (element i = 2, [MS-RTP] §2.2.12.2).
        let (width, height) = SAVER_RECEIVE;
        return feedback::VsrEntry {
            max_width: width as u16,
            max_height: height as u16,
            bitrate_histogram: [0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
            frame_rates: feedback::FPS_15,
            max_pixels: width * height,
            ..wanted_full(receive_size())
        };
    }
    wanted_full(receive_size())
}

fn wanted_full((width, height): (u32, u32)) -> feedback::VsrEntry {
    feedback::VsrEntry {
        payload_type: sdp::video::H264UC_PT,
        ucconfig_mode: 1,
        flags: feedback::FLAG_CONSTRAINED_BASELINE,
        aspect_ratios: feedback::ASPECT_4_3 | feedback::ASPECT_16_9,
        max_width: width as u16,
        max_height: height as u16,
        min_bitrate: 100_000,
        bitrate_per_level: 100_000,
        // One receiver (us) wanting 500 … 600 kbit/s: element i = 5 (index 4) counts
        // [min + (i − 1) × level, min + i × level] ([MS-RTP] §2.2.12.2, p. 32; RT-25).
        bitrate_histogram: [0, 0, 0, 0, 1, 0, 0, 0, 0, 0],
        frame_rates: feedback::FPS_15 | feedback::FPS_30,
        must_instances: 1,
        max_pixels: width * height,
        ..Default::default()
    }
}

/// What we ask a screen sharer for (function 43): up to 1920×1200 (a desktop, not a camera
/// picture), about 1.5 Mbit/s, 15 or 7.5 frames per second (design; the sharer adapts its
/// picture to the request, observed in the lab).
fn wanted_screen() -> feedback::VsrEntry {
    let (width, height) = (1920u32, 1200u32);
    feedback::VsrEntry {
        max_width: width as u16,
        max_height: height as u16,
        min_bitrate: 100_000,
        bitrate_per_level: 300_000,
        // One receiver wanting 1.3 … 1.6 Mbit/s (element i = 5, [MS-RTP] §2.2.12.2, p. 32).
        bitrate_histogram: [0, 0, 0, 0, 1, 0, 0, 0, 0, 0],
        frame_rates: feedback::FPS_7_5 | feedback::FPS_15,
        max_pixels: width * height,
        ..wanted()
    }
}

/// Spawns the video stream of a call. An empty `camera` means viewing a shared screen: receive
/// only, with the request of [`wanted_screen`].
pub fn spawn(
    id: u32,
    local_ip: IpAddr,
    relay: Option<cm::Relay>,
    bwm: Option<cm::BwmConfig>,
    camera: String,
    events: Sender<FromVideo>,
) -> VideoHandle {
    spawn_with(id, local_ip, relay, bwm, camera, E2ee::Off, events)
}

/// End to end (SR-104): which SFrame key context a stream takes, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum E2ee {
    /// Not end to end.
    Off,
    /// The meeting's camera video.
    Camera,
    /// A shared screen at a CommSCraft Core's sharing MCU (its own key context).
    Screen,
}

impl E2ee {
    /// `context` when `on`, else [`E2ee::Off`].
    pub fn when(on: bool, context: E2ee) -> E2ee {
        if on {
            context
        } else {
            E2ee::Off
        }
    }
}

/// [`spawn`] with the SFrame key context `e2ee` of an end-to-end meeting (SR-104): its camera
/// video, or viewing its shared screen (no camera). Then SFrame with the group's keys
/// ([`ToVideo::E2eeKey`]), never plaintext.
pub fn spawn_with(
    id: u32,
    local_ip: IpAddr,
    relay: Option<cm::Relay>,
    bwm: Option<cm::BwmConfig>,
    camera: String,
    e2ee: E2ee,
    events: Sender<FromVideo>,
) -> VideoHandle {
    let (tx, rx) = mpsc::channel::<ToVideo>();
    std::thread::spawn(move || run(id, local_ip, relay, bwm, camera, None, e2ee, rx, events));
    VideoHandle { tx }
}

/// Spawns the video stream that shares the own screen (function 43): send only, the frames of
/// `capture` (the screen cast portal) encoded at the size the viewer asks for; `e2ee`: in an
/// end-to-end meeting [`E2ee::Screen`], SFrame with the group's screen keys (SR-104).
pub fn spawn_sharing(
    id: u32,
    local_ip: IpAddr,
    relay: Option<cm::Relay>,
    bwm: Option<cm::BwmConfig>,
    capture: commscraft_screen_capture::Capture,
    e2ee: E2ee,
    events: Sender<FromVideo>,
) -> VideoHandle {
    let (tx, rx) = mpsc::channel::<ToVideo>();
    std::thread::spawn(move || {
        run(
            id,
            local_ip,
            relay,
            bwm,
            String::new(),
            Some(capture),
            e2ee,
            rx,
            events,
        )
    });
    VideoHandle { tx }
}

/// Waits for the negotiated stream. Returns it with the source to ask for: any (1:1) until a meeting
/// names one (CA-13). A meeting's roster often comes before our stream starts, and the MCU chooses no
/// source for us, so a name that arrives now must not get lost. `None`: the video was stopped.
fn wait_for_start(
    rx: &Receiver<ToVideo>,
    keys: &mut Vec<commscraft_e2ee::media::EpochKey>,
    mut idle: impl FnMut(),
) -> Option<(Box<sdp::video::NegotiatedVideo>, bool, u32)> {
    let mut source = feedback::SOURCE_ANY;
    loop {
        match rx.recv_timeout(Duration::from_millis(20)) {
            Ok(ToVideo::Start { video, controlling }) => return Some((video, controlling, source)),
            Ok(ToVideo::Source(msi)) => source = msi,
            // The keys of an end-to-end meeting that come before the stream (SR-104).
            Ok(ToVideo::E2eeKey(k)) => keys.push(*k),
            Ok(ToVideo::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => return None,
            Ok(_) | Err(mpsc::RecvTimeoutError::Timeout) => idle(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run(
    id: u32,
    local_ip: IpAddr,
    relay: Option<cm::Relay>,
    bwm: Option<cm::BwmConfig>,
    camera: String,
    share: Option<commscraft_screen_capture::Capture>,
    e2ee: E2ee,
    rx: Receiver<ToVideo>,
    events: Sender<FromVideo>,
) {
    let t0 = now_ms();
    let (mut media, first) = match CallMedia::prepare_video(local_ip, relay.as_ref(), t0) {
        Ok(x) => x,
        Err(e) => {
            let _ = events.send(FromVideo::Failed(id, format!("video sockets: {e}")));
            return;
        }
    };
    drop(relay);
    // Function 32: the video stream's own bandwidth management (call admission control).
    if let Some(cfg) = bwm {
        media.enable_bandwidth_management(cfg);
    }
    // SR-85/SR-96: the same keying for video and video-based sharing (DTLS-SRTP with its own
    // certificate and association on this stream's path).
    crate::calls::choose_keying(&mut media, "video");
    if crate::calls::ICE_RFC8445.load(std::sync::atomic::Ordering::Relaxed) {
        media.enable_ice2();
    }
    // A CommSCraft Core's forwarding unit: further video sources in slots (SR-95).
    if crate::calls::SFU.load(Ordering::Relaxed) && share.is_none() {
        media.allow_sources();
    }
    // SR-104: an end-to-end meeting's video offers SFrame and is never sent in plaintext; a
    // shared screen with the member's screen keys.
    match e2ee {
        E2ee::Off => {}
        E2ee::Camera => media.enable_e2ee(),
        E2ee::Screen => media.enable_e2ee_screen(),
    }
    media.send_initial(first);
    while !media.gathered(now_ms()) {
        media.poll(now_ms());
        std::thread::sleep(Duration::from_millis(5));
    }
    // [MS-ICE2BWM] §3.1.4.2: every path refused – no video (the call goes on with audio).
    if media.bandwidth_blocked() {
        let _ = events.send(FromVideo::Failed(
            id,
            "the bandwidth policy refuses video on every path".into(),
        ));
        return;
    }
    let range = ssrc_range();
    // Without a camera we only receive, and say so: in a meeting the others would otherwise pick
    // our video to watch and wait for it in vain.
    // An empty camera name: receive only by intent (a shared screen, function 43).
    let sharing = share.is_some();
    // The avatar needs no camera (#249).
    let avatar = commscraft_video_effects::effect().is_avatar();
    let screen = camera.is_empty() && !sharing && !avatar;
    if screen {
        media.view_screen();
    }
    let want = if screen { wanted_screen() } else { wanted() };
    let camera_works = !screen && !sharing && (avatar || camera_available(&camera));
    let sends = if sharing {
        Sends::Screen
    } else if camera_works {
        Sends::Camera
    } else {
        Sends::Nothing
    };
    if !camera_works && !camera.is_empty() {
        let _ = events.send(FromVideo::Notice(
            id,
            format!("no camera at {camera}: receiving video only"),
        ));
    }
    let local = |m: &CallMedia, d: sdp::Local| sdp::video::VideoLocal {
        media: sdp::Local {
            key: Some(m.key().clone()),
            direction: if sharing {
                sdp::Direction::SendOnly
            } else if camera_works {
                d.direction
            } else {
                sdp::Direction::RecvOnly
            },
            ..d
        },
        ssrc_range: range,
        // AV1/VP9 when this FFmpeg codes them; a shared screen, shared or viewed, AV1 only
        // (with its screen content tools; a Skype for Business server answers H.264 UC, a
        // CommSCraft Core AV1).
        codecs: if sharing || screen {
            screen_codecs()
        } else {
            video_codecs()
        },
    };
    let _ = events.send(FromVideo::Ready(
        id,
        Box::new(local(&media, media.local_description())),
    ));
    let mut early_keys = Vec::new();
    let Some((negotiated, controlling, mut source)) = wait_for_start(&rx, &mut early_keys, || {
        media.poll(now_ms());
    }) else {
        media.stop(now_ms());
        return;
    };
    for k in &early_keys {
        media.add_e2ee_key(k);
    }
    let Some(layout) = layout() else {
        let _ = events.send(FromVideo::Failed(id, "stream layout".into()));
        return;
    };
    if let Err(e) = media.start_video(
        &negotiated,
        range,
        layout,
        controlling,
        "commscraft@linux",
        now_ms(),
    ) {
        let _ = events.send(FromVideo::Failed(id, e));
        return;
    }
    if negotiated.fec_payload_type.is_some() {
        let _ = events.send(FromVideo::Notice(
            id,
            "forward error correction agreed".into(),
        ));
    }
    let codec = vf_codec(negotiated.codec);
    if codec != vf::VideoCodec::H264 {
        let _ = events.send(FromVideo::Notice(
            id,
            format!("video codec {}", negotiated.codec.name()),
        ));
    }
    let stop = Arc::new(AtomicBool::new(false));
    let idr = Arc::new(AtomicBool::new(true));
    // RT-25: what the peer's video source request allows (VGA at 30 fps until one arrives),
    // one target per simulcast stream.
    let targets = Arc::new(Mutex::new(vec![if sharing { SCREEN_START } else { START }]));
    // Simulcast is H.264 UC's (MS-H264PF); VP9/AV1 send one stream.
    let simulcast_ok = Arc::new(AtomicBool::new(codec == vf::VideoCodec::H264));
    let (au_tx, au_rx) = mpsc::sync_channel::<(u8, Vec<u8>, u32)>(8);
    let (dec_tx, dec_rx) = mpsc::sync_channel::<Vec<u8>>(8);
    if let Some(capture) = share {
        spawn_screen(
            capture,
            au_tx.clone(),
            stop.clone(),
            idr.clone(),
            targets.clone(),
            events.clone(),
            id,
            codec,
        );
    }
    if camera_works {
        spawn_camera(
            camera,
            au_tx,
            stop.clone(),
            idr.clone(),
            targets.clone(),
            simulcast_ok.clone(),
            events.clone(),
            id,
            codec,
        );
    }
    crate::video_window::spawn_codec(dec_rx, stop.clone(), events.clone(), id, codec);
    // The further slots (SR-95): their sources and decoders, each started with its first
    // picture; bounded queues as for the main video.
    let slots_on = negotiated.sfu;
    let mut slot_msi = [feedback::SOURCE_NONE; MAX_SLOTS];
    let mut slot_sent = [feedback::SOURCE_NONE; MAX_SLOTS];
    let mut slot_dec: [Option<SyncSender<Vec<u8>>>; MAX_SLOTS] = Default::default();
    let mut final_sent = false;
    let mut requested = false;
    let mut watched_by_peer: Option<bool> = None;
    // A meeting's source that sends nothing (CA-13: the MCU picks no other one for us).
    let mut last_picture = now_ms();
    let mut stall_reported = false;
    // An MCU asked us to stop sending video (picture_freeze, PL-50): RTCP goes on.
    let mut frozen = false;
    // The peer's last request (none yet: our own limits) and what the path carries (RT-30).
    // A shared screen has no limits of its own: it waits at its start rate for the viewers'
    // request.
    let mut request: Vec<feedback::VsrEntry> = if sharing { Vec::new() } else { vec![wanted()] };
    let mut path_bps: Option<u32> = None;
    // Until the first sequence parameter set arrives the decoder cannot start (a stream joined
    // after its key frame, e.g. a shared screen): ask for a key frame now and then.
    // VP9/AV1: the depacketizer hands on nothing before a key frame (it asks for one itself).
    let mut parameter_sets_seen = codec != vf::VideoCodec::H264;
    let mut last_key_request = 0u64;
    let mut key_requests = 0u32;
    let mut layers = max_layers(&simulcast_ok);
    let mut saver_was = data_saver();
    loop {
        let now = now_ms();
        match rx.try_recv() {
            Ok(ToVideo::Stop) | Err(mpsc::TryRecvError::Disconnected) => break,
            Ok(ToVideo::Hold(h)) => media.set_hold(h),
            Ok(ToVideo::E2eeKey(k)) => media.add_e2ee_key(&k),
            Ok(ToVideo::Control(control)) => {
                use commscraft_session::media_control::VideoControl;
                match control {
                    // XMLMC §3.1.5.1: stop sending RTP video, keep RTCP.
                    VideoControl::Freeze => {
                        if !frozen {
                            let _ = events.send(FromVideo::Notice(
                                id,
                                "the meeting paused your video".into(),
                            ));
                        }
                        frozen = true;
                    }
                    // XMLSMC §4: a full picture now; it also ends a freeze (XMLMC §1.3).
                    VideoControl::FastUpdate => {
                        if frozen {
                            let _ = events.send(FromVideo::Notice(
                                id,
                                "the meeting takes your video again".into(),
                            ));
                        }
                        frozen = false;
                        idr.store(true, Ordering::Relaxed);
                    }
                }
            }
            Ok(ToVideo::Slots(list)) => {
                if slots_on {
                    for (k, m) in slot_msi.iter_mut().enumerate() {
                        *m = list.get(k).copied().unwrap_or(feedback::SOURCE_NONE);
                    }
                }
            }
            Ok(ToVideo::Source(msi)) => {
                if msi != source {
                    source = msi;
                    last_picture = now;
                    stall_reported = false;
                    if requested {
                        media.request_video(source, want, now);
                    }
                }
            }
            // A re-INVITE answer with the same stream: nothing to rebuild here.
            Ok(ToVideo::Start { .. }) | Err(mpsc::TryRecvError::Empty) => {}
        }
        if source != feedback::SOURCE_ANY
            && !stall_reported
            && now.saturating_sub(last_picture) >= STALL_MS
        {
            stall_reported = true;
            let _ = events.send(FromVideo::Stalled(id));
        }
        // A further encoder failed: one stream again; the data saver switched (MCE-03).
        if max_layers(&simulcast_ok) != layers || data_saver() != saver_was {
            layers = max_layers(&simulcast_ok);
            saver_was = data_saver();
            retarget(
                &mut media, &targets, &idr, &events, id, &request, path_bps, layers, sends,
            );
        }
        // A shared screen's viewer asks for a key frame until the first parameter sets arrive,
        // also while nothing arrives yet (design): a sharer whose screen stands still sends no
        // new key frame of its own, so a viewer that joins late would otherwise wait.
        if viewer_key_request_due(
            screen && requested,
            parameter_sets_seen,
            now,
            last_key_request,
            key_requests,
        ) {
            last_key_request = now;
            key_requests = key_requests.saturating_add(1);
            media.request_key_frame(now);
            let _ = events.send(FromVideo::PictureUpdate(id));
        }
        // Slot requests once the path is there, only for slots that changed.
        if requested {
            for k in 0..MAX_SLOTS {
                if let (Some(&want_msi), Some(sent)) = (slot_msi.get(k), slot_sent.get_mut(k)) {
                    if want_msi != *sent {
                        *sent = want_msi;
                        media.request_video_slot((k + 1) as u8, want_msi, want, now);
                    }
                }
            }
        }
        while let Ok((prid, au, ts)) = au_rx.try_recv() {
            if !frozen {
                media.send_layer_access_unit(prid, &au, ts, now);
            }
        }
        for e in media.poll(now) {
            match e {
                cm::Event::Selected => {
                    if !requested {
                        // RT-25: ask the peer for its video (a 1:1 call: any source).
                        requested = true;
                        media.request_video(source, want, now);
                    }
                    if controlling && !final_sent {
                        final_sent = true;
                        if let Some(d) = media.final_description() {
                            let _ =
                                events.send(FromVideo::Selected(id, Box::new(local(&media, d))));
                        }
                    }
                }
                cm::Event::Video(VideoEvent::AccessUnit { data, .. }) => {
                    last_picture = now;
                    if !parameter_sets_seen {
                        parameter_sets_seen = has_parameter_sets(&data);
                        if viewer_key_request_due(
                            true,
                            parameter_sets_seen,
                            now,
                            last_key_request,
                            key_requests,
                        ) {
                            last_key_request = now;
                            key_requests = key_requests.saturating_add(1);
                            // RTCP PLI and the SIP INFO picture_fast_update (PL-50): a
                            // sender may take either (design).
                            media.request_key_frame(now);
                            let _ = events.send(FromVideo::PictureUpdate(id));
                        }
                    }
                    // Bounded: a decoder that falls behind loses access units (the next
                    // key frame request repairs the picture).
                    if dec_tx.try_send(data).is_err() {
                        media.request_key_frame(now);
                    }
                }
                cm::Event::Video(VideoEvent::SlotAccessUnit { slot, data, .. }) => {
                    let Some(d) = usize::from(slot)
                        .checked_sub(1)
                        .and_then(|k| slot_dec.get_mut(k))
                    else {
                        continue;
                    };
                    let tx = d
                        .get_or_insert_with(|| spawn_slot_decoder(&stop, &events, id, slot, codec));
                    // Bounded: a slot decoder that falls behind loses access units.
                    let _ = tx.try_send(data);
                }
                cm::Event::Video(VideoEvent::PictureUpdateNeeded) => {
                    let _ = events.send(FromVideo::PictureUpdate(id));
                }
                cm::Event::Video(VideoEvent::KeyFrameRequested) => {
                    idr.store(true, Ordering::Relaxed)
                }
                cm::Event::Video(VideoEvent::SendRate(bps)) => {
                    // RT-30: the path changed – the same request at another bit rate.
                    path_bps = Some(bps);
                    retarget(
                        &mut media, &targets, &idr, &events, id, &request, path_bps, layers, sends,
                    );
                }
                cm::Event::Video(VideoEvent::SourceRequested { msi, entries }) => {
                    // RT-25: send what the request allows (size, frame rate, bit rate).
                    if msi != feedback::SOURCE_NONE && !entries.is_empty() {
                        let sizes: Vec<String> = entries
                            .iter()
                            .filter(|e| e.payload_type == sdp::video::H264UC_PT)
                            .map(|e| format!("{}x{}", e.max_width, e.max_height))
                            .collect();
                        let before = request
                            .iter()
                            .filter(|e| e.payload_type == sdp::video::H264UC_PT)
                            .count();
                        if sizes.len() > 1 && before != sizes.len() && layers == 1 {
                            let _ = events.send(FromVideo::Notice(
                                id,
                                format!(
                                    "asked for {} video sizes ({}); sending the first",
                                    sizes.len(),
                                    sizes.join(", ")
                                ),
                            ));
                        }
                        request = entries;
                        retarget(
                            &mut media, &targets, &idr, &events, id, &request, path_bps, layers,
                            sends,
                        );
                    }
                    // A VSR is repeated (RT-26): tell the user only when it changes.
                    let watched = msi != feedback::SOURCE_NONE;
                    if watched_by_peer != Some(watched) {
                        watched_by_peer = Some(watched);
                        let _ = events.send(FromVideo::Notice(
                            id,
                            if watched {
                                "your video is watched".into()
                            } else {
                                "nobody watches your video now".into()
                            },
                        ));
                    }
                }
                cm::Event::Video(VideoEvent::Bye) => {
                    let _ = events.send(FromVideo::Notice(
                        id,
                        "the other side ended its video".into(),
                    ));
                }
                cm::Event::Failed(why) => {
                    let _ = events.send(FromVideo::Failed(id, why));
                }
                _ => {}
            }
        }
        std::thread::sleep(Duration::from_millis(3));
    }
    if let Some((received, lost, recovered)) = media.video_stats() {
        let _ = events.send(FromVideo::Notice(
            id,
            format!(
                "received {received} pictures, {lost} lost, {recovered} packets recovered by FEC"
            ),
        ));
    }
    stop.store(true, Ordering::Relaxed);
    media.stop(now_ms());
}

/// Camera → encoder (GPU if available) → access units for the media thread.
/// How often a key frame is asked for while no parameter sets arrived (design).
const KEY_REQUEST_MS: u64 = 1000;

/// A shared screen's bit rate until a request comes (design: text stays sharp at 1080p).
const SCREEN_START_BPS: u32 = 1_500_000;
/// The most a shared screen is sent at (design: 1080p text, within the MCU's usual requests).
const SCREEN_MAX_BPS: u32 = 2_500_000;
/// A shared screen's targets until a request comes.
const SCREEN_START: Target = Target {
    bitrate: SCREEN_START_BPS,
    ..START
};

/// The least time before a shared screen's encoder opens anew for a higher rate (design).
const SCREEN_REBUILD_MS: u64 = 10_000;

/// Whether a shared screen's encoder is opened anew for the bit rate `want`: below 60 % of
/// `open` at once, above 160 % once the last encoder is [`SCREEN_REBUILD_MS`] old.
fn screen_rebuild_due(open: u32, want: u32, age_ms: u64) -> bool {
    let (open, want) = (u64::from(open), u64::from(want));
    // Lower at once (a stream above a viewer's limit reaches no one), higher only after a while.
    want * 10 < open * 6 || (age_ms >= SCREEN_REBUILD_MS && want * 10 > open * 16)
}

/// Whether a viewer asks for a key frame now (a shared screen's once its path is there, any
/// H.264 stream's on an access unit without them): until the first parameter sets came; after `sent` requests the wait doubles from [`KEY_REQUEST_MS`]
/// up to 32 times that (a stopped sharer or missing keys cost no request a second).
fn viewer_key_request_due(
    viewing: bool,
    parameter_sets_seen: bool,
    now: u64,
    last: u64,
    sent: u32,
) -> bool {
    viewing && !parameter_sets_seen && now.saturating_sub(last) >= KEY_REQUEST_MS << sent.min(5)
}

/// Whether an access unit carries a sequence parameter set (NAL type 7, ITU-T H.264 Table 7-1),
/// which a decoder needs to start.
/// Slots of a forwarding unit (SR-95).
const MAX_SLOTS: usize = commscraft_media::video::MAX_SLOTS as usize;

/// A decoder for one further slot: its pictures come back as [`FromVideo::SlotFrame`].
fn spawn_slot_decoder(
    stop: &Arc<AtomicBool>,
    events: &Sender<FromVideo>,
    id: u32,
    slot: u8,
    codec: vf::VideoCodec,
) -> SyncSender<Vec<u8>> {
    let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(8);
    let (ftx, frx) = mpsc::channel::<FromVideo>();
    let out = events.clone();
    std::thread::spawn(move || {
        for e in frx {
            let e = match e {
                FromVideo::Frame(i, w, h, rgba) => FromVideo::SlotFrame(i, slot, w, h, rgba),
                FromVideo::Notice(i, text) => FromVideo::Notice(i, format!("slot {slot}: {text}")),
                other => other,
            };
            if out.send(e).is_err() {
                return;
            }
        }
    });
    crate::video_window::spawn_codec(rx, stop.clone(), ftx, id, codec);
    tx
}

fn has_parameter_sets(au: &[u8]) -> bool {
    commscraft_h264uc::split_annex_b(au)
        .map(|nals| {
            nals.iter()
                .any(|n| n.first().is_some_and(|b| b & 0x1f == 7))
        })
        .unwrap_or(false)
}

/// Diagnosis (lab tests without a camera): `COMMSCRAFT_TEST_CAMERA=PICTURE` – a still PNG or
/// JPEG stands in for the camera, at [`WIDTH`] × [`HEIGHT`].
fn test_camera() -> Option<vf::Picture> {
    let path = std::env::var_os("COMMSCRAFT_TEST_CAMERA")?;
    let bg = commscraft_video_effects::load_background(std::path::Path::new(&path)).ok()?;
    Some(vf::Picture {
        width: WIDTH,
        height: HEIGHT,
        data: commscraft_video_effects::i420_cover(&bg, WIDTH, HEIGHT),
    })
}

/// Whether the camera can be opened now (it is closed again at once).
fn camera_available(device: &str) -> bool {
    if std::env::var_os("COMMSCRAFT_TEST_CAMERA").is_some() {
        return test_camera().is_some();
    }
    if portal_wanted(device) {
        return commscraft_screen_capture::camera_present();
    }
    vf::init()
        .and_then(|()| vf::Camera::open(device, WIDTH, HEIGHT, FPS))
        .is_ok()
        || commscraft_screen_capture::camera_present()
}

/// Inside the Flatpak sandbox (it has no `/dev/video*`, issue #257).
fn sandboxed() -> bool {
    std::path::Path::new("/.flatpak-info").exists()
}

/// The camera through the desktop's Camera portal: in the sandbox, or when chosen.
fn portal_wanted(device: &str) -> bool {
    sandboxed() || device == "portal"
}

/// The camera's picture for the options' video page, as the Windows client shows it: the
/// chosen camera (V4L2, or the Camera portal in the Flatpak) in a thread of its own, about
/// 15 pictures a second as RGBA at most [`crate::video_window::SELF_VIEW_WIDTH`] wide. Dropping
/// it closes the camera.
pub struct Preview {
    /// (width, height, RGBA) – only the newest picture waits.
    pub frames: Receiver<(u32, u32, Vec<u8>)>,
    /// Why the camera could not be opened, once.
    pub failed: Receiver<String>,
    stop: Arc<AtomicBool>,
}

impl Drop for Preview {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Starts the preview of `device` (`/dev/videoN`, or empty for the portal's default camera).
pub fn start_preview(device: &str) -> Preview {
    let (tx, frames) = mpsc::sync_channel(1);
    let (fail_tx, failed) = mpsc::channel();
    let stop = Arc::new(AtomicBool::new(false));
    let (stop1, device) = (stop.clone(), device.to_string());
    let _ = std::thread::Builder::new()
        .name("camera-preview".into())
        .spawn(move || {
            if let Err(e) = vf::init() {
                let _ = fail_tx.send(format!("{e:?}"));
                return;
            }
            // The preview shows what would be sent: with the background effect (#249), the one
            // being chosen in the options already before it is confirmed (I-14); the avatar
            // without opening the camera.
            let mut effects = commscraft_video_effects::Effects::for_preview();
            let mut camera = CameraSource::Avatar;
            while !stop1.load(Ordering::Relaxed) {
                if let Err(e) = follow_avatar(&mut camera, &mut effects, &device) {
                    let _ = fail_tx.send(e);
                    return;
                }
                let Ok(mut picture) = camera.next_picture() else {
                    continue;
                };
                if effects
                    .apply(picture.width, picture.height, &mut picture.data)
                    .is_err()
                {
                    picture = vf::Picture::filled(picture.width, picture.height, 128, 128, 128);
                }
                if let Some(rgba) = crate::video_window::rgba_of_i420(
                    &picture,
                    crate::video_window::SELF_VIEW_WIDTH,
                    crate::video_window::SELF_VIEW_HEIGHT * 2,
                ) {
                    // A full slot drops the picture: the window shows the newest only.
                    if let Err(mpsc::TrySendError::Disconnected(_)) = tx.try_send(rgba) {
                        return;
                    }
                }
                std::thread::sleep(Duration::from_millis(66));
            }
        });
    Preview {
        frames,
        failed,
        stop,
    }
}

/// The camera: V4L2 directly, or the Camera portal over PipeWire (the Flatpak, issue #257).
/// Both deliver I420 pictures of [`WIDTH`] × [`HEIGHT`].
enum CameraSource {
    V4l2(vf::Camera),
    Portal(commscraft_screen_capture::Capture, vf::RgbConverter),
    /// The diagnostic still picture (`COMMSCRAFT_TEST_CAMERA`), 30 times a second.
    Still(vf::Picture),
    /// No camera: the avatar is drawn over an empty picture (#249), [`AVATAR_FPS`] a second.
    Avatar,
}

/// Pictures a second of the avatar (design: enough for the mouth, light on the CPU).
const AVATAR_FPS: u64 = 15;

/// Switches between camera and avatar as the effect asks (#249): with the avatar the camera is
/// closed (not used at all), without it the camera opens again.
fn follow_avatar(
    cam: &mut CameraSource,
    effects: &mut commscraft_video_effects::Effects,
    device: &str,
) -> Result<(), String> {
    let avatar = effects.current().is_avatar();
    match (avatar, matches!(cam, CameraSource::Avatar)) {
        (true, false) => *cam = CameraSource::Avatar,
        (false, true) => *cam = CameraSource::open(device)?,
        _ => {}
    }
    Ok(())
}

impl CameraSource {
    /// Opens the camera: the portal when wanted, else V4L2 and the portal if that fails.
    fn open(device: &str) -> Result<CameraSource, String> {
        if std::env::var_os("COMMSCRAFT_TEST_CAMERA").is_some() {
            return test_camera()
                .map(CameraSource::Still)
                .ok_or_else(|| "COMMSCRAFT_TEST_CAMERA: no readable picture".to_string());
        }
        let portal = || {
            let chosen = device.starts_with("/dev/video").then_some(device);
            let c = commscraft_screen_capture::start_camera_portal(WIDTH, HEIGHT, FPS, chosen)
                .map_err(|e| e.to_string())?;
            let conv = vf::RgbConverter::new((WIDTH, HEIGHT)).map_err(|e| format!("{e:?}"))?;
            Ok(CameraSource::Portal(c, conv))
        };
        if portal_wanted(device) {
            return portal();
        }
        match vf::Camera::open(device, WIDTH, HEIGHT, FPS) {
            Ok(c) => Ok(CameraSource::V4l2(c)),
            Err(e) => portal().map_err(|p: String| format!("{e:?}; camera portal: {p}")),
        }
    }

    /// The next picture (blocks until the camera delivers one, at most two seconds through the
    /// portal).
    fn next_picture(&mut self) -> Result<vf::Picture, String> {
        match self {
            CameraSource::Still(p) => {
                std::thread::sleep(Duration::from_millis(1000 / u64::from(FPS)));
                Ok(vf::Picture {
                    width: p.width,
                    height: p.height,
                    data: p.data.clone(),
                })
            }
            CameraSource::V4l2(c) => c.next_picture().map_err(|e| format!("{e:?}")),
            CameraSource::Avatar => {
                std::thread::sleep(Duration::from_millis(1000 / AVATAR_FPS));
                Ok(vf::Picture::filled(WIDTH, HEIGHT, 16, 128, 128))
            }
            CameraSource::Portal(c, conv) => {
                let f = c
                    .frames
                    .recv_timeout(Duration::from_secs(2))
                    .map_err(|_| "no picture from the camera portal".to_string())?;
                let layout = match f.pixels {
                    commscraft_screen_capture::Pixels::Yuy2 => vf::Rgb4::Yuyv,
                    commscraft_screen_capture::Pixels::Bgrx => vf::Rgb4::Bgrx,
                    commscraft_screen_capture::Pixels::Rgbx => vf::Rgb4::Rgbx,
                    commscraft_screen_capture::Pixels::Bgra => vf::Rgb4::Bgra,
                    commscraft_screen_capture::Pixels::Rgba => vf::Rgb4::Rgba,
                };
                conv.convert(f.width, f.height, f.stride, layout, &f.data)
                    .map_err(|e| format!("{e:?}"))
            }
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            CameraSource::V4l2(_) => "V4L2",
            CameraSource::Still(_) => "test picture",
            CameraSource::Portal(..) => "camera portal",
            CameraSource::Avatar => "avatar, no camera",
        }
    }
}

/// One simulcast stream of the camera thread: its encoder, scaler and frame rate clock.
struct LayerEncoder {
    target: Target,
    enc: vf::Encoder,
    scaler: Option<vf::Scaler>,
    rebuilt_at: u64,
    next_due: u64,
    key: bool,
}

impl LayerEncoder {
    fn new(target: Target, enc: vf::Encoder) -> LayerEncoder {
        LayerEncoder {
            target,
            enc,
            scaler: scaler_for(target),
            rebuilt_at: now_ms(),
            next_due: 0,
            key: true,
        }
    }
}

/// Every camera picture goes to each stream that is due by its frame rate; the first stream
/// (priority ID 0) encodes on the GPU if allowed, further ones on the CPU (design: small
/// pictures, and one GPU encoder session per process). A further encoder that fails ends
/// simulcast, not the video.
#[allow(clippy::too_many_arguments)]
fn spawn_camera(
    device: String,
    out: SyncSender<(u8, Vec<u8>, u32)>,
    stop: Arc<AtomicBool>,
    idr: Arc<AtomicBool>,
    targets: Arc<Mutex<Vec<Target>>>,
    simulcast_ok: Arc<AtomicBool>,
    events: Sender<FromVideo>,
    id: u32,
    codec: vf::VideoCodec,
) {
    std::thread::spawn(move || {
        let wanted_now = || {
            let mut t = targets
                .lock()
                .map(|t| t.clone())
                .unwrap_or_else(|_| vec![START]);
            if !simulcast_ok.load(Ordering::Relaxed) {
                t.truncate(1);
            }
            if t.is_empty() {
                t.push(START);
            }
            t
        };
        // Background blur or replacement, or the avatar instead of the camera (#249, local); a
        // failure is said once.
        let mut effects = commscraft_video_effects::Effects::new();
        let avatar = effects.current().is_avatar();
        let setup = vf::init().map_err(|e| format!("{e:?}")).and_then(|()| {
            let cam = if avatar {
                CameraSource::Avatar
            } else {
                CameraSource::open(&device)?
            };
            // What is asked for already (a request may come before the camera is open).
            let first = wanted_now().first().copied().unwrap_or(START);
            let enc =
                encoder_for(codec, first, hardware_allowed()).map_err(|e| format!("{e:?}"))?;
            Ok((cam, enc, first))
        });
        let (mut cam, enc, first) = match setup {
            Ok(x) => x,
            Err(e) => {
                let _ = events.send(FromVideo::Notice(id, format!("no camera picture: {e}")));
                return;
            }
        };
        let _ = events.send(FromVideo::Notice(
            id,
            format!(
                "camera on ({}), encoding on the {}",
                cam.kind(),
                match enc.backend() {
                    vf::Backend::Vaapi => "GPU (VA-API)",
                    vf::Backend::Software => "CPU",
                }
            ),
        ));
        let mut hardware = enc.backend() == vf::Backend::Vaapi;
        let mut layers = vec![LayerEncoder::new(first, enc)];
        let mut camera_errors = 0u32;
        let mut effect_failed = false;
        // The self view: about five pictures a second, only when video is embedded.
        let mut self_view_due = 0u64;
        while !stop.load(Ordering::Relaxed) {
            let wanted = wanted_now();
            layers.truncate(wanted.len());
            for (i, w) in wanted.iter().enumerate() {
                let rebuild = layers.get(i).is_none_or(|l| {
                    needs_rebuild(l.target, *w, now_ms().saturating_sub(l.rebuilt_at))
                });
                if !rebuild {
                    continue;
                }
                // The old encoder (and its GPU session) goes before the new one is opened.
                layers.truncate(i);
                let built = if i == 0 {
                    encoder_for(codec, *w, hardware).or_else(|e| {
                        if hardware {
                            hardware = false;
                            let _ = events.send(FromVideo::Notice(
                                id,
                                format!("GPU encoder failed ({e:?}), encoding on the CPU"),
                            ));
                            encoder_for(codec, *w, false)
                        } else {
                            Err(e)
                        }
                    })
                } else {
                    encoder_for(codec, *w, false)
                };
                match built {
                    Ok(e) => layers.push(LayerEncoder::new(*w, e)),
                    Err(e) if i == 0 => {
                        let _ =
                            events.send(FromVideo::Notice(id, format!("encoder stopped: {e:?}")));
                        return;
                    }
                    Err(e) => {
                        let _ = events.send(FromVideo::Notice(
                            id,
                            format!("no second video size ({e:?}): sending one size"),
                        ));
                        simulcast_ok.store(false, Ordering::Relaxed);
                        break;
                    }
                }
            }
            if layers.is_empty() {
                return;
            }
            if let Err(e) = follow_avatar(&mut cam, &mut effects, &device) {
                let _ = events.send(FromVideo::Notice(id, format!("camera stopped: {e}")));
                return;
            }
            let picture = match cam.next_picture() {
                Ok(mut p) => {
                    camera_errors = 0;
                    // With an effect on, the camera picture never goes out unprocessed: when the
                    // effect fails, a neutral grey picture is sent instead (privacy by design).
                    match effects.apply(p.width, p.height, &mut p.data) {
                        Ok(_) => effect_failed = false,
                        Err(e) => {
                            if !effect_failed {
                                effect_failed = true;
                                let _ = events.send(FromVideo::Notice(
                                    id,
                                    format!("background effect failed ({e}): your camera picture is not sent"),
                                ));
                            }
                            p = vf::Picture::filled(p.width, p.height, 128, 128, 128);
                        }
                    }
                    p
                }
                // A single bad picture (e.g. a USB camera's truncated buffer) is skipped; only a
                // run of failures means the camera is gone.
                Err(e) => {
                    camera_errors += 1;
                    if camera_gone(camera_errors) {
                        let _ = events.send(FromVideo::Notice(id, format!("camera stopped: {e}")));
                        return;
                    }
                    continue;
                }
            };
            if crate::video_window::embedded() && now_ms() >= self_view_due {
                self_view_due = now_ms() + 200;
                if let Some((w, h, rgba)) = crate::video_window::rgba_of_i420(
                    &picture,
                    crate::video_window::SELF_VIEW_WIDTH,
                    crate::video_window::SELF_VIEW_HEIGHT,
                ) {
                    if crate::backlog::FRAMES.enter()
                        && events.send(FromVideo::SelfFrame(id, w, h, rgba)).is_err()
                    {
                        crate::backlog::FRAMES.leave();
                    }
                }
            }
            // A key frame asked for: on the next picture of every stream.
            if idr.swap(false, Ordering::Relaxed) {
                for l in &mut layers {
                    l.key = true;
                }
            }
            let now = now_ms();
            let ts = (now as u32).wrapping_mul(90);
            let mut failed = None;
            for (prid, l) in (0u8..).zip(layers.iter_mut()) {
                // The stream's frame rate: camera pictures in between are dropped.
                if now < l.next_due {
                    continue;
                }
                l.next_due = now + 1000 / u64::from(l.target.fps.max(1)) - 5;
                let scaled;
                let input = match l.scaler.as_mut() {
                    Some(s) => match s.scale(&picture) {
                        Ok(p) => {
                            scaled = p;
                            &scaled
                        }
                        Err(_) => continue,
                    },
                    None => &picture,
                };
                let key = std::mem::take(&mut l.key);
                match l.enc.encode(input, key) {
                    Ok(units) => {
                        for au in units {
                            // Bounded: a slow network drops pictures here, not memory.
                            let _ = out.try_send((prid, au, ts));
                        }
                    }
                    Err(e) if prid == 0 => {
                        let _ =
                            events.send(FromVideo::Notice(id, format!("encoder stopped: {e:?}")));
                        return;
                    }
                    Err(e) => {
                        let _ = events.send(FromVideo::Notice(
                            id,
                            format!("second video size stopped ({e:?}): sending one size"),
                        ));
                        failed = Some(usize::from(prid));
                        break;
                    }
                }
            }
            if let Some(i) = failed {
                simulcast_ok.store(false, Ordering::Relaxed);
                layers.truncate(i);
            }
        }
    });
}

/// The size we send a screen at: the source's aspect inside what the viewer allows (at most
/// 1920×1080, design), even sides of at least 16.
fn screen_size(src: (u32, u32), allowed: (u32, u32)) -> (u32, u32) {
    let (mw, mh) = (allowed.0.clamp(16, 1920), allowed.1.clamp(16, 1080));
    let (sw, sh) = (src.0.max(1), src.1.max(1));
    let (w, h) = if u64::from(sw) * u64::from(mh) > u64::from(sh) * u64::from(mw) {
        (mw, (u64::from(mw) * u64::from(sh) / u64::from(sw)) as u32)
    } else {
        ((u64::from(mh) * u64::from(sw) / u64::from(sh)) as u32, mh)
    };
    ((w.max(16) / 2) * 2, (h.max(16) / 2) * 2)
}

/// Screen frames to the encoder (function 43): one stream (no simulcast), at most 15 frames a
/// second (design: a desktop changes little), sized by [`screen_size`]; the encoder is rebuilt
/// when the source or the request changes.
#[allow(clippy::too_many_arguments)]
fn spawn_screen(
    capture: commscraft_screen_capture::Capture,
    out: SyncSender<(u8, Vec<u8>, u32)>,
    stop: Arc<AtomicBool>,
    idr: Arc<AtomicBool>,
    targets: Arc<Mutex<Vec<Target>>>,
    events: Sender<FromVideo>,
    id: u32,
    codec: vf::VideoCodec,
) {
    std::thread::spawn(move || {
        if vf::init().is_err() {
            return;
        }
        // The encoder with the size and bit rate it was opened for.
        let mut state: Option<((u32, u32, u32), vf::RgbConverter, vf::Encoder)> = None;
        let mut opened_at = 0u64;
        let mut hardware = hardware_allowed();
        let mut next_due = 0u64;
        let mut announced = false;
        // The desktop sends a picture only when the screen changes: the last one is sent again
        // when a key frame is asked for or nothing new came for a while (the viewer may have
        // joined after the first key frame).
        let mut last: Option<commscraft_screen_capture::Frame> = None;
        let mut last_sent = 0u64;
        while !stop.load(Ordering::Relaxed) {
            let f = match capture.frames.recv_timeout(Duration::from_millis(200)) {
                Ok(f) => {
                    last = Some(f.clone());
                    f
                }
                Err(_) => {
                    let due = idr.load(Ordering::Relaxed)
                        || now_ms().saturating_sub(last_sent) >= REPEAT_MS;
                    match (due, &last) {
                        (true, Some(f)) => f.clone(),
                        _ => continue,
                    }
                }
            };
            let now = now_ms();
            let t = targets
                .lock()
                .ok()
                .and_then(|t| t.first().copied())
                .unwrap_or(SCREEN_START);
            let fps = t.fps.clamp(1, 15);
            if now < next_due {
                continue;
            }
            next_due = now + 1000 / u64::from(fps) - 5;
            let size = screen_size((f.width, f.height), (t.width.max(1280), t.height.max(720)));
            // A new encoder means a key frame: only for a new size or a clearly other rate, and
            // a higher one not sooner than SCREEN_REBUILD_MS after the last (`screen_rebuild_due`).
            let bitrate = match &state {
                Some(((w, h, b), _, _))
                    if (*w, *h) == size
                        && !screen_rebuild_due(*b, t.bitrate, now.saturating_sub(opened_at)) =>
                {
                    *b
                }
                _ => t.bitrate,
            };
            let key = (size.0, size.1, bitrate);
            if state.as_ref().is_none_or(|(k, _, _)| *k != key) {
                // The old encoder (and its GPU session) goes before the new one is opened.
                drop(state.take());
                let target = Target {
                    width: size.0,
                    height: size.1,
                    fps,
                    bitrate,
                };
                let enc = screen_encoder(codec, target, hardware).or_else(|_| {
                    hardware = false;
                    screen_encoder(codec, target, false)
                });
                match (vf::RgbConverter::new(size), enc) {
                    (Ok(c), Ok(e)) => {
                        if !announced {
                            announced = true;
                            let _ = events.send(FromVideo::Notice(
                                id,
                                format!("sharing the screen at {}x{}", size.0, size.1),
                            ));
                        }
                        state = Some((key, c, e));
                        opened_at = now;
                        idr.store(true, Ordering::Relaxed);
                    }
                    (_, Err(e)) | (Err(e), _) => {
                        let _ = events.send(FromVideo::Notice(
                            id,
                            format!("screen encoder stopped: {e:?}"),
                        ));
                        return;
                    }
                }
            }
            let Some((_, conv, enc)) = state.as_mut() else {
                continue;
            };
            let layout = match f.pixels {
                commscraft_screen_capture::Pixels::Bgrx => vf::Rgb4::Bgrx,
                commscraft_screen_capture::Pixels::Rgbx => vf::Rgb4::Rgbx,
                commscraft_screen_capture::Pixels::Bgra => vf::Rgb4::Bgra,
                commscraft_screen_capture::Pixels::Rgba => vf::Rgb4::Rgba,
                commscraft_screen_capture::Pixels::Yuy2 => vf::Rgb4::Yuyv,
            };
            let Ok(picture) = conv.convert(f.width, f.height, f.stride, layout, &f.data) else {
                continue;
            };
            let key = idr.swap(false, Ordering::Relaxed);
            let ts = (now as u32).wrapping_mul(90);
            last_sent = now;
            match enc.encode(&picture, key) {
                Ok(units) => {
                    for au in units {
                        let _ = out.try_send((0, au, ts));
                    }
                }
                Err(e) => {
                    let _ = events.send(FromVideo::Notice(
                        id,
                        format!("screen encoder stopped: {e:?}"),
                    ));
                    return;
                }
            }
        }
    });
}

/// A still screen's last picture is sent again after this long (design: the viewer sees a
/// late joiner's picture within a second, at little cost).
const REPEAT_MS: u64 = 1000;

/// The video codecs we offer besides H.264 UC, in our order (AV1 before VP9: the smaller
/// stream for the same picture), as far as the system's FFmpeg codes them. Diagnosis:
/// `COMMSCRAFT_VIDEO_CODECS=h264` (or a list like `vp9,h264`) limits the offer.
pub fn video_codecs() -> Vec<sdp::video::VideoCodec> {
    static CODECS: std::sync::OnceLock<Vec<sdp::video::VideoCodec>> = std::sync::OnceLock::new();
    CODECS
        .get_or_init(|| {
            let allowed = std::env::var("COMMSCRAFT_VIDEO_CODECS").ok();
            let wanted = |name: &str| {
                allowed
                    .as_deref()
                    .is_none_or(|a| a.split(',').any(|x| x.trim() == name))
            };
            if vf::init().is_err() {
                return Vec::new();
            }
            [
                (sdp::video::VideoCodec::Av1, vf::VideoCodec::Av1),
                (sdp::video::VideoCodec::Vp9, vf::VideoCodec::Vp9),
            ]
            .into_iter()
            .filter(|(s, v)| {
                wanted(&s.name().to_ascii_lowercase()) && vf::video_codec_available(*v)
            })
            .map(|(s, _)| s)
            .collect()
        })
        .clone()
}

/// The codecs a shared screen offers besides H.264 UC: AV1 if this FFmpeg codes it.
fn screen_codecs() -> Vec<sdp::video::VideoCodec> {
    video_codecs()
        .into_iter()
        .filter(|c| *c == sdp::video::VideoCodec::Av1)
        .collect()
}

/// The adapter's codec for a negotiated one.
fn vf_codec(c: sdp::video::VideoCodec) -> vf::VideoCodec {
    match c {
        sdp::video::VideoCodec::H264Uc => vf::VideoCodec::H264,
        sdp::video::VideoCodec::Vp9 => vf::VideoCodec::Vp9,
        sdp::video::VideoCodec::Av1 => vf::VideoCodec::Av1,
    }
}

/// An encoder for a target (GPU first).
fn encoder_for(codec: vf::VideoCodec, t: Target, hardware: bool) -> Result<vf::Encoder, vf::Error> {
    vf::Encoder::for_codec(codec, encoder_config(t, hardware))
}

/// An encoder for a shared screen: as [`encoder_for`], with the screen content tools.
fn screen_encoder(
    codec: vf::VideoCodec,
    t: Target,
    hardware: bool,
) -> Result<vf::Encoder, vf::Error> {
    vf::Encoder::for_codec(
        codec,
        vf::EncoderConfig {
            screen: true,
            ..encoder_config(t, hardware)
        },
    )
}

/// The encoder settings for a target.
fn encoder_config(t: Target, hardware: bool) -> vf::EncoderConfig {
    vf::EncoderConfig {
        width: t.width,
        height: t.height,
        fps: t.fps.max(5),
        bitrate: t.bitrate,
        idr_interval: 300,
        hardware,
        screen: false,
    }
}

/// Failed camera reads in a row after which the camera counts as gone (design value: about a
/// second of pictures).
const CAMERA_ERRORS: u32 = 30;

fn camera_gone(errors_in_a_row: u32) -> bool {
    errors_in_a_row >= CAMERA_ERRORS
}

/// Camera VGA to the target size (none when it is VGA).
fn scaler_for(t: Target) -> Option<vf::Scaler> {
    if (t.width, t.height) == (WIDTH, HEIGHT) {
        None
    } else {
        vf::Scaler::new((WIDTH, HEIGHT), (t.width, t.height)).ok()
    }
}

/// GPU encoding unless `COMMSCRAFT_VIDEO_HW=0` asks for the CPU.
fn hardware_allowed() -> bool {
    std::env::var("COMMSCRAFT_VIDEO_HW").map_or(true, |v| v.trim() != "0")
}

/// Time without a picture from a meeting's watched source before another one is watched (design).
const STALL_MS: u64 = 15_000;

/// Shortest time between two encoder rebuilds for a higher bit rate alone, and the changes that
/// are worth one (design values: a rebuild costs an IDR picture).
const REBUILD_MS: u64 = 2000;
const RAISE_PERCENT: u32 = 20;
const LOWER_PERCENT: u32 = 5;

/// Whether the encoder must be built again: another size or frame rate at once; a lower bit
/// rate at once from 5 % on – we never send more than was asked for (a mixer may drop a stream
/// above the request, inference); a higher one only from 20 % on and
/// when the last rebuild is old enough.
fn needs_rebuild(current: Target, wanted: Target, since_ms: u64) -> bool {
    if (current.width, current.height, current.fps) != (wanted.width, wanted.height, wanted.fps) {
        return true;
    }
    let diff = u64::from(current.bitrate.abs_diff(wanted.bitrate)) * 100;
    let base = u64::from(current.bitrate);
    if wanted.bitrate < current.bitrate {
        return diff >= base * u64::from(LOWER_PERCENT);
    }
    diff >= base * u64::from(RAISE_PERCENT) && since_ms >= REBUILD_MS
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A shared screen follows the request with a rate of its own: the smallest histogram top
    /// of the H.264 entries within the path and `SCREEN_MAX_BPS` (above the camera's 800 kbit/s),
    /// never below the smallest minimum (capped at the start rate); without an entry the start
    /// rate.
    #[test]
    fn a_shared_screen_follows_the_requested_bit_rate() {
        let entry = |pt, min, top: usize| {
            let mut bitrate_histogram = [0; 10];
            if let Some(n) = bitrate_histogram.get_mut(top) {
                *n = 1;
            }
            feedback::VsrEntry {
                payload_type: pt,
                min_bitrate: min,
                bitrate_per_level: 200_000,
                bitrate_histogram,
                ..wanted()
            }
        };
        let h264 = sdp::video::H264UC_PT;
        assert_eq!(screen_rate(&[], None), SCREEN_START_BPS);
        assert_eq!(screen_rate(&[entry(0, 100_000, 3)], None), SCREEN_START_BPS);
        // 100k + 9 × 200k = 1.9 Mbit/s: a screen's rate, not the camera steps' 800 kbit/s.
        assert_eq!(screen_rate(&[entry(h264, 100_000, 9)], None), 1_900_000);
        assert_eq!(
            screen_rate(&[entry(h264, 1_000_000, 9)], None),
            SCREEN_MAX_BPS
        );
        assert_eq!(
            screen_rate(&[entry(h264, 100_000, 9)], Some(600_000)),
            600_000
        );
        // The weaker viewer's top; the floor over the path.
        let two = [entry(h264, 100_000, 9), entry(h264, 700_000, 1)];
        assert_eq!(screen_rate(&two, None), 900_000);
        assert_eq!(screen_rate(&two, Some(300_000)), 300_000);
        assert_eq!(
            screen_rate(&[entry(h264, 700_000, 0)], Some(300_000)),
            700_000
        );
        assert_eq!(
            screen_rate(&[entry(h264, 4_000_000, 0)], Some(300_000)),
            SCREEN_START_BPS
        );
        assert_eq!(SCREEN_START.bitrate, SCREEN_START_BPS);
    }

    /// A shared screen's encoder opens anew only for a clearly other rate, and not too often.
    #[test]
    fn a_shared_screen_rebuilds_its_encoder_rarely() {
        assert!(!screen_rebuild_due(1_000_000, 700_000, 60_000));
        assert!(screen_rebuild_due(1_000_000, 500_000, 60_000));
        assert!(screen_rebuild_due(1_000_000, 1_700_000, SCREEN_REBUILD_MS));
        assert!(!screen_rebuild_due(1_000_000, 1_500_000, 60_000));
        assert!(screen_rebuild_due(1_000_000, 100_000, 0), "lower at once");
        assert!(!screen_rebuild_due(
            1_000_000,
            1_700_000,
            SCREEN_REBUILD_MS - 1
        ));
    }

    /// A screen's viewer asks for a key frame before anything arrives, waiting longer after each
    /// request, and stops with the first parameter sets; a camera call never asks this way.
    #[test]
    fn a_screen_viewer_asks_for_a_key_frame_until_parameter_sets_come() {
        assert!(viewer_key_request_due(true, false, 5_000, 0, 0));
        assert!(!viewer_key_request_due(true, false, 5_500, 5_000, 0));
        assert!(viewer_key_request_due(true, false, 6_000, 5_000, 0));
        assert!(!viewer_key_request_due(true, true, 9_000, 0, 0));
        assert!(!viewer_key_request_due(false, false, 9_000, 0, 0));
        // The wait doubles: 2 s after one request, at most 32 s however many.
        assert!(!viewer_key_request_due(true, false, 6_500, 5_000, 1));
        assert!(viewer_key_request_due(true, false, 7_000, 5_000, 1));
        assert!(!viewer_key_request_due(true, false, 36_000, 5_000, 40));
        assert!(viewer_key_request_due(true, false, 37_000, 5_000, 40));
    }

    /// CA-13: the source a meeting names before our stream has started is not lost.
    #[test]
    fn source_named_before_the_start() {
        let negotiated = || sdp::video::NegotiatedVideo {
            frame_marking: None,
            sfu: false,
            sframe: false,
            codec: sdp::video::VideoCodec::H264Uc,
            payload_type: 122,
            remote_rtp: ("192.0.2.1".parse().unwrap(), 1),
            remote_rtcp: ("192.0.2.1".parse().unwrap(), 2),
            remote_key: None,
            remote_ice: None,
            direction: sdp::Direction::SendRecv,
            fec_payload_type: None,
            ssrc_range: (100, 199),
            feedback: sdp::video::Feedback::default(),
            dtls: None,
        };
        let (tx, rx) = mpsc::channel();
        let mut keys = Vec::new();
        tx.send(ToVideo::Source(7)).unwrap();
        tx.send(ToVideo::Hold(true)).unwrap();
        // SR-104: a key of an end-to-end meeting before the stream is kept.
        tx.send(ToVideo::E2eeKey(Box::new(
            commscraft_e2ee::media::EpochKey {
                epoch: 3,
                base_key: zeroize::Zeroizing::new(vec![1; 32]),
                group_size: 2,
                own_index: 0,
            },
        )))
        .unwrap();
        tx.send(ToVideo::Start {
            video: Box::new(negotiated()),
            controlling: true,
        })
        .unwrap();
        let (_, controlling, source) = wait_for_start(&rx, &mut keys, || {}).unwrap();
        assert!(controlling);
        assert_eq!(source, 7);
        assert_eq!(keys.iter().map(|k| k.epoch).collect::<Vec<_>>(), [3]);
        // Without a name: any source, as in a 1:1 call.
        tx.send(ToVideo::Start {
            video: Box::new(negotiated()),
            controlling: false,
        })
        .unwrap();
        assert_eq!(
            wait_for_start(&rx, &mut keys, || {}).unwrap().2,
            feedback::SOURCE_ANY
        );
        // Stopped before it started.
        tx.send(ToVideo::Stop).unwrap();
        assert!(wait_for_start(&rx, &mut keys, || {}).is_none());
    }

    /// SD-64: 100 SSRCs, never 0, within the allowed maximum.
    #[test]
    fn ssrc_ranges() {
        for _ in 0..1000 {
            let (a, b) = ssrc_range();
            assert!(a >= 1 && b - a == 99 && b <= sdp::video::SSRC_RANGE_MAX);
        }
    }

    /// PL-03 / RT-25: what we send and ask for – VGA, 30 fps, constrained baseline, UCConfig 1.
    #[test]
    fn layout_and_request() {
        let l = layout().unwrap();
        let d = l.layer(0).unwrap();
        assert_eq!((d.coded_width, d.coded_height, d.fps_idx), (640, 480, 4));
        assert!(d.constrained_baseline);
        let w = wanted();
        assert_eq!((w.payload_type, w.ucconfig_mode), (122, 1));
        assert!(w.flags & feedback::FLAG_CONSTRAINED_BASELINE != 0);
        assert!(w.frame_rates & feedback::FPS_30 != 0);
    }

    /// MCE-03: the data saver asks for a small picture at 15 fps and caps what we send to one
    /// stream on at most 250 kbit/s.
    #[test]
    fn the_data_saver_limits_both_ways() {
        let w = wanted_for(true);
        assert_eq!((w.max_width, w.max_height), (320, 240));
        assert_eq!(w.frame_rates, feedback::FPS_15);
        assert_eq!(w.payload_type, wanted_for(false).payload_type);
        assert_eq!(saver_limits(None, 3, true), (Some(SAVER_BPS), 1));
        assert_eq!(saver_limits(Some(100_000), 3, true), (Some(100_000), 1));
        assert_eq!(
            saver_limits(Some(2_000_000), 3, false),
            (Some(2_000_000), 3)
        );
        let full = [wanted_for(false)];
        let (path, layers) = saver_limits(None, 3, true);
        let t = plan(&full, path, layers);
        assert_eq!(t.len(), 1);
        assert!(t.iter().all(|t| t.bitrate <= SAVER_BPS), "{t:?}");
    }

    fn size(t: Option<Target>) -> Option<(u32, u32, u32, u32)> {
        t.map(|t| (t.width, t.height, t.fps, t.bitrate))
    }

    /// RT-25 + RT-30 + BW-17/18: our own request without a path limit gives VGA at 500 kbit/s;
    /// below 640x360 at most 15 fps;
    /// a narrower path picks the largest size whose minimum bit rate it reaches.
    #[test]
    fn fit_follows_the_path() {
        let ours = [wanted()];
        // Our histogram asks for 500 … 600 kbit/s: the lower edge.
        assert_eq!(size(fit(&ours, None)), Some((640, 480, 30, 500_000)));
        assert_eq!(
            size(fit(&ours, Some(2_000_000))),
            Some((640, 480, 30, 500_000))
        );
        // An A/V MCU passing on that wish: 500 kbit/s, 10 kbit/s per level, first level.
        let passed_on = feedback::VsrEntry {
            min_bitrate: 500_000,
            bitrate_per_level: 10_000,
            bitrate_histogram: [1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            ..wanted()
        };
        assert_eq!(size(fit(&[passed_on], None)), Some((640, 480, 30, 500_000)));
        assert_eq!(
            size(fit(&ours, Some(300_000))),
            Some((640, 480, 30, 300_000))
        );
        assert_eq!(
            size(fit(&ours, Some(250_000))),
            Some((480, 270, 15, 250_000))
        );
        assert_eq!(
            size(fit(&ours, Some(120_000))),
            Some((424, 240, 15, 120_000))
        );
        assert_eq!(size(fit(&ours, Some(40_000))), Some((320, 180, 15, 40_000)));
        assert_eq!(
            size(fit(&ours, Some(1))),
            Some((320, 180, 15, 32_000)),
            "floor"
        );
        // An A/V MCU's request: at most 61440 pixels, 15 fps, 40 kbit/s and nothing above.
        let mcu = feedback::VsrEntry {
            payload_type: 122,
            ucconfig_mode: 1,
            aspect_ratios: feedback::ASPECT_16_9,
            max_width: 640,
            max_height: 480,
            min_bitrate: 40_000,
            frame_rates: feedback::FPS_15,
            max_pixels: 61_440,
            ..Default::default()
        };
        assert_eq!(size(fit(&[mcu], None)), Some((320, 180, 15, 40_000)));
        // A wide request with a high histogram level stays below the size's maximum.
        let wide = feedback::VsrEntry {
            min_bitrate: 2_000_000,
            ..wanted()
        };
        assert_eq!(size(fit(&[wide], None)), Some((640, 480, 30, 800_000)));
        assert_eq!(size(fit(&[], None)), None);
    }

    /// MS-H264PF §3.1.5.3 / MS-RTP §2.2.12.2: an A/V MCU's request with a VGA and a 320x180
    /// entry gives two streams, largest first, with priority IDs 0 and 1 in the layout; one
    /// stream allowed, one entry or two entries of the same size give one; a narrow path is
    /// served smallest first and drops a stream it cannot carry.
    #[test]
    fn simulcast_plan() {
        let small = feedback::VsrEntry {
            payload_type: 122,
            ucconfig_mode: 1,
            aspect_ratios: feedback::ASPECT_16_9,
            max_width: 640,
            max_height: 480,
            min_bitrate: 40_000,
            frame_rates: feedback::FPS_15,
            max_pixels: 61_440,
            ..Default::default()
        };
        let big = wanted();
        let two = [big, small];
        let p = plan(&two, None, MAX_SIMULCAST);
        assert_eq!(
            p.iter().map(|t| size(Some(*t))).collect::<Vec<_>>(),
            vec![Some((640, 480, 30, 500_000)), Some((320, 180, 15, 40_000))]
        );
        let l = layout_for(&p).unwrap();
        assert_eq!(l.present, 0b11);
        assert_eq!(
            (l.layer(1).unwrap().coded_width, l.layer(1).unwrap().fps_idx),
            (320, 2)
        );
        // The order of the entries does not matter.
        assert_eq!(plan(&[small, big], None, MAX_SIMULCAST), p);
        // One stream allowed: the first entry, as before.
        assert_eq!(
            plan(&two, None, 1),
            fit(&two, None).into_iter().collect::<Vec<_>>()
        );
        assert_eq!(plan(&[big], Some(300_000), MAX_SIMULCAST).len(), 1);
        assert_eq!(plan(&[big, big], None, MAX_SIMULCAST).len(), 1);
        // 520 kbit/s: 40 for the small stream, 480 for the large one.
        let p = plan(&two, Some(520_000), MAX_SIMULCAST);
        assert_eq!(p.iter().map(|t| t.bitrate).sum::<u32>(), 520_000, "{p:?}");
        // 80 kbit/s: no room for a second stream beside the small one.
        let p = plan(&two, Some(80_000), MAX_SIMULCAST);
        assert_eq!(p.len(), 1, "{p:?}");
        assert_eq!((p[0].width, p[0].height), (320, 180));
        // Never more than allowed, at most one per entry.
        let many = [big, small, small, small];
        assert!(plan(&many, None, 2).len() <= 2);
        assert!(plan(&[], None, MAX_SIMULCAST).is_empty());
        assert!(layout_for(&[]).is_none());
    }

    /// A bad picture now and then does not end the video; a run of failures does.
    #[test]
    fn camera_errors_tolerated() {
        assert!(!camera_gone(1));
        assert!(!camera_gone(CAMERA_ERRORS - 1));
        assert!(camera_gone(CAMERA_ERRORS));
    }

    /// A new size or frame rate rebuilds at once, a lower bit rate from 5 % on; a higher one
    /// only from 20 % on and not within 2 s of the last rebuild.
    #[test]
    fn rebuild_hysteresis() {
        let t = |width, height, fps, bitrate| Target {
            width,
            height,
            fps,
            bitrate,
        };
        let cur = t(640, 480, 30, 600_000);
        assert!(needs_rebuild(cur, t(424, 240, 30, 600_000), 0));
        assert!(needs_rebuild(cur, t(640, 480, 15, 600_000), 0));
        assert!(!needs_rebuild(cur, cur, 10_000));
        // Lower: at once from 5 %.
        assert!(
            !needs_rebuild(cur, t(640, 480, 30, 580_000), 0),
            "under 5 %"
        );
        assert!(needs_rebuild(cur, t(640, 480, 30, 510_000), 0));
        // Higher: from 20 % and not within 2 s.
        assert!(
            !needs_rebuild(cur, t(640, 480, 30, 700_000), 10_000),
            "under 20 %"
        );
        assert!(
            !needs_rebuild(cur, t(640, 480, 30, 720_000), 1_000),
            "too soon"
        );
        assert!(needs_rebuild(cur, t(640, 480, 30, 720_000), 2_000));
    }
}

#[cfg(test)]
mod screen_size_tests {
    #[test]
    fn screen_size_keeps_the_aspect() {
        assert_eq!(super::screen_size((2560, 1440), (1920, 1200)), (1920, 1080));
        assert_eq!(super::screen_size((1920, 1200), (1920, 1200)), (1728, 1080));
        assert_eq!(super::screen_size((800, 1280), (1280, 720)), (450, 720));
        assert_eq!(super::screen_size((1, 1), (5, 5)), (16, 16));
    }
}
