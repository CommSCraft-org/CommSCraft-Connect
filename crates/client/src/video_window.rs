//! The video window in a process of its own (`<client> video-window ID gpu|cpu`, the command-line
//! tool or the desktop client): it decodes the received video and shows it; the client hands it
//! access units over a pipe.
//!
//! Why a process: on an integrated AMD GPU with VCN 4 a GPU encoder changing next to a GPU decoder
//! in the same process hangs the video engine, in separate processes it does not (measured, evidence
//! file 23). A remote peer decides when the encoder changes.
//!
//! Security by design: received video is the most exposed input of the client. A decoder or driver
//! failing on it now ends this process and not the call; the client starts it again on the CPU. It
//! gets no credentials and only the environment a window needs. Before it reads any video it puts
//! itself into a Landlock sandbox ([`sandbox`]): it may read the system's files and use the GPU, but
//! not read the user's files, write files, open TCP connections or gain privileges. A system call
//! filter ([`syscall_filter`]) then allows only the calls its profile needs (an allow list,
//! issue #315): no sockets, no programs started, no debugging of other processes, no kernel
//! interfaces it does not use. What it reports is treated as untrusted: bounded, printable,
//! limited in number.
//!
//! On Windows (SR-111) there is no window process yet: the helper runs in the embedded mode
//! only (pictures back to the client), started by `sandbox-win` in an AppContainer without
//! capabilities, a job and mitigation policies, and checks that it is confined before it reads
//! anything.
//!
//! Fail closed (issue #144): without the system call filter or without the full Landlock (Linux
//! 6.12 or newer) the helper decodes nothing ([`confinement`]). `COMMSCRAFT_VIDEO_UNCONFINED=1`
//! in the client's environment allows decoding without them anyway, by the user's explicit
//! choice.

use std::io::{BufRead, BufReader, Read, Write};
#[cfg(target_os = "linux")]
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::time::Duration;

use commscraft_video_ffmpeg as vf;
#[cfg(target_os = "linux")]
use commscraft_video_wayland::Window;

use crate::video_call::FromVideo;

/// The command of the helper process.
pub const COMMAND: &str = "video-window";
/// What a window needs from the environment.
#[cfg(target_os = "linux")]
const ENVIRONMENT: [&str; 2] = ["WAYLAND_DISPLAY", "XDG_RUNTIME_DIR"];
/// Longest message of the helper that is passed on, and how many of them.
const MAX_NOTICE: usize = 200;
const MAX_NOTICES: usize = 16;
/// Starts of the helper after it failed: the first again on the CPU.
const MAX_RESTARTS: u32 = 2;
/// The helper's exit code when it refuses to decode without its confinement (not restarted).
const EXIT_UNCONFINED: i32 = 3;
/// The variable by which the user allows decoding without confinement (Linux; Windows has no
/// such switch).
#[cfg(target_os = "linux")]
const UNCONFINED: &str = "COMMSCRAFT_VIDEO_UNCONFINED";

/// One access unit on the pipe: its length, then its bytes.
fn write_unit(out: &mut impl Write, unit: &[u8]) -> std::io::Result<()> {
    let length = u32::try_from(unit.len()).map_err(|_| std::io::ErrorKind::InvalidInput)?;
    out.write_all(&length.to_be_bytes())?;
    out.write_all(unit)?;
    out.flush()
}

/// The next access unit; `None` at the end of the pipe. A length above the decoder's limit ends the
/// stream rather than allocating it (the helper reads with this limit through [`read_units`]).
#[cfg(test)]
fn read_unit(input: &mut impl Read) -> std::io::Result<Option<Vec<u8>>> {
    read_bounded(input, vf::MAX_ACCESS_UNIT)
}

/// The largest shared screen sent to the window as it is; larger ones are scaled down (design:
/// bounds the pipe's units).
pub const MAX_RAW_WIDTH: u32 = 2560;
/// See [`MAX_RAW_WIDTH`].
pub const MAX_RAW_HEIGHT: u32 = 1600;
/// The largest raw picture on the pipe: its size header and the pixels.
const MAX_RAW_UNIT: usize = 8 + MAX_RAW_WIDTH as usize * MAX_RAW_HEIGHT as usize * 4;

/// A raw picture on the pipe (shared windows over RDP, function 43): width and height (big
/// endian), then the pixels in BGRX order (XRGB8888 little-endian, what Wayland shows).
pub fn raw_unit(width: u32, height: u32, bgrx: &[u8]) -> Vec<u8> {
    let mut unit = Vec::with_capacity(8 + bgrx.len());
    unit.extend_from_slice(&width.to_be_bytes());
    unit.extend_from_slice(&height.to_be_bytes());
    unit.extend_from_slice(bgrx);
    unit
}

/// Width, height and pixels of a raw unit, if size and length agree.
fn raw_of(unit: &[u8]) -> Option<(u32, u32, &[u8])> {
    let width = u32::from_be_bytes(unit.get(..4)?.try_into().ok()?);
    let height = u32::from_be_bytes(unit.get(4..8)?.try_into().ok()?);
    if width == 0 || height == 0 || width > MAX_RAW_WIDTH || height > MAX_RAW_HEIGHT {
        return None;
    }
    let pixels = unit.get(8..)?;
    (pixels.len() == width as usize * height as usize * 4).then_some((width, height, pixels))
}

/// The size of a `w × h` picture scaled down to fit `max_w × max_h`, aspect kept.
fn fit(w: u32, h: u32, max_w: u32, max_h: u32) -> (u32, u32) {
    let (mut ow, mut oh) = (w, h);
    if ow > max_w {
        oh = (u64::from(oh) * u64::from(max_w) / u64::from(ow)) as u32;
        ow = max_w;
    }
    if oh > max_h {
        ow = (u64::from(ow) * u64::from(max_h) / u64::from(oh)) as u32;
        oh = max_h;
    }
    (ow, oh)
}

/// The RGBA screen as BGRX pixels no larger than the raw maximum (aspect kept, nearest
/// sampling); `None` when the data does not fit the size.
pub fn scaled_bgrx(w: u16, h: u16, rgba: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    let (w, h) = (u32::from(w), u32::from(h));
    if w == 0 || h == 0 || rgba.len() != w as usize * h as usize * 4 {
        return None;
    }
    let (ow, oh) = fit(w, h, MAX_RAW_WIDTH, MAX_RAW_HEIGHT);
    if ow == 0 || oh == 0 {
        return None;
    }
    let mut out = Vec::with_capacity(ow as usize * oh as usize * 4);
    for y in 0..oh {
        let sy = (u64::from(y) * u64::from(h) / u64::from(oh)) as usize;
        for x in 0..ow {
            let sx = (u64::from(x) * u64::from(w) / u64::from(ow)) as usize;
            let i = (sy * w as usize + sx) * 4;
            match rgba.get(i..i + 3) {
                Some([r, g, b]) => out.extend_from_slice(&[*b, *g, *r, 0xff]),
                _ => out.extend_from_slice(&[0, 0, 0, 0xff]),
            }
        }
    }
    Some((ow, oh, out))
}

/// The raw mode of the helper: pictures as they come, shown in the Wayland window from shared
/// memory, else in the software window as I420.
/// Largest picture handed back to an embedding client (design: the conversation window's
/// stage; a 640×360 RGBA picture is 0.9 MB).
pub const EMBED_WIDTH: u32 = 640;
/// See [`EMBED_WIDTH`].
pub const EMBED_HEIGHT: u32 = 360;
/// Pictures handed back per second at most (design).
const EMBED_FPS: u64 = 15;
/// The header line of a picture handed back: `FRAME <width> <height> <bytes>`, then the RGBA
/// bytes. Every other line is a notice.
const FRAME_TAG: &str = "FRAME ";

/// The client shows the received video itself (in the conversation window) instead of the
/// helper's own window; set once by the desktop client.
static EMBEDDED: AtomicBool = AtomicBool::new(false);

/// Received video goes back to the client as pictures (the desktop client's conversation
/// window) instead of into a window of its own.
pub fn set_embedded(on: bool) {
    EMBEDDED.store(on, Ordering::Relaxed);
}

/// Whether received video (and the self view) go back to the client as pictures: always on
/// Windows, which has no window process of its own yet.
pub fn embedded() -> bool {
    cfg!(windows) || EMBEDDED.load(Ordering::Relaxed)
}

/// The self view's size: a small picture in the corner of the stage.
pub const SELF_VIEW_WIDTH: u32 = 320;
/// See [`SELF_VIEW_WIDTH`].
pub const SELF_VIEW_HEIGHT: u32 = 180;

/// An I420 picture as RGBA no larger than `max_w × max_h` (aspect kept, nearest sampling;
/// BT.601 limited range). `None` for a picture whose data does not fit its size.
pub fn rgba_of_i420(p: &vf::Picture, max_w: u32, max_h: u32) -> Option<(u32, u32, Vec<u8>)> {
    let (w, h) = (p.width, p.height);
    if w == 0 || h == 0 || p.data.len() < vf::Picture::i420_len(w, h) {
        return None;
    }
    let (ow, oh) = fit(w, h, max_w, max_h);
    if ow == 0 || oh == 0 {
        return None;
    }
    let (wu, hu) = (w as usize, h as usize);
    let (y_plane, rest) = p.data.split_at(wu * hu);
    let (u_plane, v_plane) = rest.split_at((wu / 2) * (hu / 2));
    let mut out = Vec::with_capacity(ow as usize * oh as usize * 4);
    for oy in 0..oh {
        let sy = (u64::from(oy) * u64::from(h) / u64::from(oh)) as usize;
        for ox in 0..ow {
            let sx = (u64::from(ox) * u64::from(w) / u64::from(ow)) as usize;
            let c = (sy / 2) * (wu / 2) + (sx / 2).min(wu / 2 - 1);
            let yv = i32::from(*y_plane.get(sy * wu + sx).unwrap_or(&16)) - 16;
            let u = i32::from(*u_plane.get(c).unwrap_or(&128)) - 128;
            let v = i32::from(*v_plane.get(c).unwrap_or(&128)) - 128;
            let r = (298 * yv + 409 * v + 128) >> 8;
            let g = (298 * yv - 100 * u - 208 * v + 128) >> 8;
            let b = (298 * yv + 516 * u + 128) >> 8;
            out.extend_from_slice(&[
                r.clamp(0, 255) as u8,
                g.clamp(0, 255) as u8,
                b.clamp(0, 255) as u8,
                0xff,
            ]);
        }
    }
    Some((ow, oh, out))
}

/// Writes one picture back to the client (embedded mode), at most [`EMBED_FPS`] a second.
fn send_frame(last: &mut Option<std::time::Instant>, w: u32, h: u32, rgba: &[u8]) {
    let now = std::time::Instant::now();
    if last.is_some_and(|t| now.duration_since(t) < Duration::from_millis(1000 / EMBED_FPS)) {
        return;
    }
    *last = Some(now);
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{FRAME_TAG}{w} {h} {}", rgba.len());
    let _ = out.write_all(rgba);
    let _ = out.flush();
}

/// Embedded mode: decode and hand the pictures back, no window.
fn embed_main(raw: bool, codec: vf::VideoCodec) -> i32 {
    let mut last = None;
    if raw {
        let units = read_units(MAX_RAW_UNIT);
        let mut size = (0, 0);
        while let Ok(unit) = units.recv() {
            let Some((width, height, pixels)) = raw_of(&unit) else {
                continue;
            };
            if size != (width, height) {
                println!("the shared window is {width}x{height}");
                size = (width, height);
            }
            // BGRX to RGBA, made smaller for the stage (a shared window keeps more detail).
            let (ow, oh) = fit(width, height, EMBED_WIDTH * 2, EMBED_HEIGHT * 2);
            let mut out = Vec::with_capacity(ow as usize * oh as usize * 4);
            for oy in 0..oh {
                let sy = (u64::from(oy) * u64::from(height) / u64::from(oh.max(1))) as usize;
                for ox in 0..ow {
                    let sx = (u64::from(ox) * u64::from(width) / u64::from(ow.max(1))) as usize;
                    let i = (sy * width as usize + sx) * 4;
                    match pixels.get(i..i + 3) {
                        Some([b, g, r]) => out.extend_from_slice(&[*r, *g, *b, 0xff]),
                        _ => out.extend_from_slice(&[0, 0, 0, 0xff]),
                    }
                }
            }
            send_frame(&mut last, ow, oh, &out);
        }
        return 0;
    }
    let mut decoder = match vf::init().and_then(|()| vf::Decoder::for_codec(codec, false)) {
        Ok(d) => d,
        Err(e) => {
            println!("no video decoder: {e:?}");
            return 2;
        }
    };
    let units = read_units(vf::MAX_ACCESS_UNIT);
    let mut size = (0, 0);
    while let Ok(unit) = units.recv() {
        let Ok(pictures) = decoder.decode(&unit) else {
            continue;
        };
        for p in pictures {
            if size == (0, 0) {
                println!(
                    "receiving video {}x{}, decoded on the {}",
                    p.width,
                    p.height,
                    match decoder.backend() {
                        vf::Backend::Vaapi => "GPU, copied back",
                        vf::Backend::Software => "CPU",
                    }
                );
            } else if size != (p.width, p.height) {
                println!("the video is now {}x{}", p.width, p.height);
            }
            size = (p.width, p.height);
            if let Some((w, h, rgba)) = rgba_of_i420(&p, EMBED_WIDTH, EMBED_HEIGHT) {
                send_frame(&mut last, w, h, &rgba);
            }
        }
    }
    0
}

/// The units of the pipe, read by a thread of their own into a bounded queue (two units: the
/// pipe and the client wait when the window is behind).
fn read_units(max: usize) -> Receiver<Vec<u8>> {
    let (tx, rx) = std::sync::mpsc::sync_channel(2);
    std::thread::spawn(move || {
        let mut input = std::io::stdin().lock();
        while let Ok(Some(unit)) = read_bounded(&mut input, max) {
            if tx.send(unit).is_err() {
                return;
            }
        }
    });
    rx
}

fn read_bounded(input: &mut impl Read, max: usize) -> std::io::Result<Option<Vec<u8>>> {
    let mut length = [0u8; 4];
    match input.read_exact(&mut length) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let length = u32::from_be_bytes(length) as usize;
    if length > max {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut unit = vec![0; length];
    input.read_exact(&mut unit)?;
    Ok(Some(unit))
}

/// A message of the helper as it may be shown.
fn clean_notice(line: &str) -> String {
    line.chars()
        .filter(|c| !c.is_control())
        .take(MAX_NOTICE)
        .collect()
}

/// A GPU picture in the window; the window keeps it until the compositor is done with it.
/// Read-only for the helper: programs, libraries, drivers and system configuration.
#[cfg(target_os = "linux")]
const READ_ONLY: [&str; 4] = ["/usr", "/lib", "/lib64", "/etc"];
/// Of `/proc` only the helper itself and what the C library and decoders read about the system
/// (issue #207: no other process's files): `/proc/self` is resolved to the helper's own
/// directory when the rules are made, its threads lie beneath it.
#[cfg(target_os = "linux")]
const PROC_READ: [&str; 4] = ["/proc/self", "/proc/sys", "/proc/cpuinfo", "/proc/meminfo"];
/// What the kernel tells about devices: the GPU drivers of the decoder need it.
#[cfg(target_os = "linux")]
const SYS_READ: [&str; 1] = ["/sys"];
/// Single device files libraries read.
#[cfg(target_os = "linux")]
const DEVICE_FILES: [&str; 3] = ["/dev/null", "/dev/zero", "/dev/urandom"];

/// What the helper is started for, which decides how tightly it is confined (issues #207,
/// #315). In every profile: no socket can be opened or connected, no abstract Unix socket, no
/// signal outside the sandbox, no program started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(target_os = "linux")]
pub enum Profile {
    /// Pictures go back over standard output, decoded on the CPU: no window, no GPU, nothing of
    /// the session's runtime directory.
    Embedded,
    /// The decoder: `/sys` and the one GPU chosen for video (its render node), no window.
    Decode,
    /// The window: its connection to the compositor, made before the sandbox – no GPU, no
    /// decoder, no `/sys`.
    Present,
    /// The local models (captions, translation): `/sys` and the models' directory to read, the
    /// one GPU chosen for computing (if any), no window.
    Infer,
}

#[cfg(target_os = "linux")]
impl Profile {
    /// The system calls this profile may make (issue #315).
    fn calls(self) -> commscraft_seccomp::Calls {
        use commscraft_seccomp::Calls;
        match self {
            Profile::Embedded => Calls::Files,
            Profile::Decode | Profile::Infer => Calls::Gpu,
            Profile::Present => Calls::Window,
        }
    }

    /// The profile for the helper's mode argument.
    pub fn of_mode(mode: Option<&str>) -> Profile {
        match mode {
            Some("decode-gpu") | Some("decode-cpu") => Profile::Decode,
            Some("present") => Profile::Present,
            _ => Profile::Embedded,
        }
    }
}

/// The device files of the GPU chosen for video (the render node, for NVIDIA also its control
/// devices); empty without a usable GPU.
#[cfg(target_os = "linux")]
fn video_gpu_files() -> Vec<std::path::PathBuf> {
    commscraft_gpu_select::choose(
        &commscraft_gpu_select::list(),
        &commscraft_gpu_select::Preference::Automatic,
        commscraft_gpu_select::Purpose::Video,
    )
    .map(|g| g.device_files())
    .unwrap_or_default()
}

/// How far the sandbox could be applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(target_os = "linux")]
pub enum Sandbox {
    /// Every rule applies.
    Full,
    /// The kernel knows only part of the rules.
    Partial,
    /// The kernel has no Landlock: the helper runs without it.
    None,
}

/// The files the helper may read in a profile (paths that do not exist are left out by the rules).
#[cfg(target_os = "linux")]
fn readable_paths(profile: Profile) -> Vec<String> {
    let mut readable: Vec<String> = READ_ONLY
        .iter()
        .chain(PROC_READ.iter())
        .map(|p| p.to_string())
        .collect();
    if profile == Profile::Decode || profile == Profile::Infer {
        readable.extend(SYS_READ.iter().map(|p| p.to_string()));
    }
    if profile == Profile::Infer {
        // The installed models, and a directory given for diagnosis.
        if let Some(root) = crate::models::root() {
            readable.push(root.to_string_lossy().into_owned());
        }
        if let Some(d) = std::env::var_os("COMMSCRAFT_WHISPER_DIR") {
            readable.push(d.to_string_lossy().into_owned());
        }
    }
    readable
}

/// Restricts this process for good (Landlock, no new privileges): reading only the paths of
/// [`readable_paths`], full access only to the `devices` given (the decoder's GPU), no other
/// file access, no TCP, no signals to processes and no abstract Unix sockets outside the
/// sandbox. A kernel without Landlock leaves the process as it is; rules the kernel does not
/// know make the sandbox partial (refused: Linux 6.12 or newer is required).
#[cfg(target_os = "linux")]
pub fn sandbox(
    profile: Profile,
    devices: &[std::path::PathBuf],
) -> Result<Sandbox, landlock::RulesetError> {
    use landlock::{
        path_beneath_rules, Access, AccessFs, AccessNet, Ruleset, RulesetAttr, RulesetCreatedAttr,
        RulesetStatus, Scope, ABI,
    };
    let abi = ABI::V6;
    let read = AccessFs::from_read(abi);
    let readable = readable_paths(profile);
    let scopes = Scope::from_all(abi);
    let ruleset = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))?
        .handle_access(AccessNet::from_all(abi))?
        .scope(scopes)?
        .create()?
        .add_rules(path_beneath_rules(&readable, read))?
        .add_rules(path_beneath_rules(DEVICE_FILES, read | AccessFs::WriteFile))?;
    let ruleset = if matches!(profile, Profile::Decode | Profile::Infer) && !devices.is_empty() {
        // libdrm lists `/dev/dri` to name the device: listing only, no other node in it.
        ruleset
            .add_rules(path_beneath_rules(
                ["/dev/dri"],
                landlock::BitFlags::from(AccessFs::ReadDir),
            ))?
            .add_rules(path_beneath_rules(devices, AccessFs::from_all(abi)))?
    } else {
        ruleset
    };
    let status = ruleset.restrict_self()?;
    Ok(match status.ruleset {
        RulesetStatus::FullyEnforced => Sandbox::Full,
        RulesetStatus::PartiallyEnforced => Sandbox::Partial,
        RulesetStatus::NotEnforced => Sandbox::None,
    })
}

/// The helper's filter program(s) for its profile ([`commscraft_seccomp`], issue #315).
#[cfg(target_os = "linux")]
fn syscall_programs(profile: Profile, learn: bool) -> Result<Vec<seccompiler::BpfProgram>, String> {
    commscraft_seccomp::programs(profile.calls(), learn)
}

/// The variable for the learning mode of the system call filter.
#[cfg(target_os = "linux")]
const LEARN: &str = commscraft_seccomp::LEARN;

/// Applies [`syscall_programs`] to every thread of this process, for good; the learning mode
/// only in a debug build whose environment asked for it ([`LEARN`], issue #361).
#[cfg(target_os = "linux")]
pub fn syscall_filter(profile: Profile) -> Result<(), String> {
    let learn = commscraft_seccomp::learning();
    for program in syscall_programs(profile, learn)? {
        seccompiler::apply_filter_all_threads(&program).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Whether the helper may decode with the confinement it got (issue #144): the messages to
/// report, or why it refuses. The system call filter and the full Landlock are both required –
/// a Landlock the kernel enforces only partly (before Linux 6.12) counts as missing (owner
/// decision of 2026-12-03, issue #315); `allow_unconfined` (the user's explicit choice) takes
/// anything.
#[cfg(target_os = "linux")]
fn confinement(
    landlock: Result<Sandbox, String>,
    filter: Result<(), String>,
    allow_unconfined: bool,
) -> Result<Vec<String>, String> {
    let mut notes = Vec::new();
    let mut missing = Vec::new();
    match landlock {
        Ok(Sandbox::Full) => {}
        Ok(Sandbox::Partial) => missing.push(
            "the sandbox is only partly available (Linux 6.12 or newer is needed)".to_string(),
        ),
        Ok(Sandbox::None) => missing.push("no sandbox (kernel without Landlock)".to_string()),
        Err(e) => missing.push(format!("no sandbox ({})", clean_notice(&e))),
    }
    if let Err(e) = filter {
        missing.push(format!("no system call filter ({})", clean_notice(&e)));
    }
    if missing.is_empty() {
        return Ok(notes);
    }
    if allow_unconfined {
        notes.extend(
            missing
                .into_iter()
                .map(|m| format!("video window: {m}, decoding anyway ({UNCONFINED})")),
        );
        return Ok(notes);
    }
    Err(format!(
        "video window: {}; received video is not decoded unconfined (set {UNCONFINED}=1 to allow it)",
        missing.join(", ")
    ))
}

/// The helper process. Messages for the user go to standard output, one per line.
/// Confines the model helper ([`crate::infer`]) before it reads a model file: `Err` with its
/// exit code when it may not go on (fail closed, issue #144).
#[cfg(target_os = "linux")]
pub fn confine_infer(devices: &[std::path::PathBuf]) -> Result<(), i32> {
    let allow = std::env::var(UNCONFINED).is_ok_and(|v| v.trim() == "1");
    match confinement(
        sandbox(Profile::Infer, devices).map_err(|e| e.to_string()),
        syscall_filter(Profile::Infer),
        allow,
    ) {
        Ok(notes) => {
            notes.iter().for_each(|n| eprintln!("{n}"));
            Ok(())
        }
        Err(refusal) => {
            eprintln!("{refusal}");
            Err(EXIT_UNCONFINED)
        }
    }
}

/// The video helper process's main (arguments: id, mode, codec); returns its exit code.
#[cfg(target_os = "linux")]
pub fn helper_main(mut args: impl Iterator<Item = String>) -> i32 {
    // The arguments are only strings; the profile follows from the mode (issues #207, #315).
    let id = args.next().unwrap_or_default();
    let mode = args.next().unwrap_or_default();
    // The codec of the received stream (H.264 unless named).
    let codec = vf::VideoCodec::from_arg(&args.next().unwrap_or_default());
    let profile = Profile::of_mode(Some(&mode));
    // The decoder writes its messages to standard error (its standard output is the channel to
    // the window); the others to standard output.
    let say = |text: &str| {
        if profile == Profile::Decode {
            eprintln!("{text}");
        } else {
            println!("{text}");
        }
    };
    // Made before the sandbox: the window's connection to the compositor (afterwards no socket
    // can be opened), the decoder's GPU (its render node is the only device it may use).
    let mut compositor = None;
    let mut devices = Vec::new();
    match mode.as_str() {
        "present" => match Window::connect() {
            Ok(c) => compositor = Some(c),
            Err(e) => {
                say(&format!("no video window: {e:?}"));
                return 2;
            }
        },
        "decode-gpu" => {
            devices = video_gpu_files();
            if let Some(node) = devices.first().and_then(|d| d.to_str()) {
                let _ = vf::set_vaapi_device(node);
            }
        }
        _ => {}
    }
    // Before any received video is read (issue #144: fail closed).
    let allow = std::env::var(UNCONFINED).is_ok_and(|v| v.trim() == "1");
    match confinement(
        sandbox(profile, &devices).map_err(|e| e.to_string()),
        syscall_filter(profile),
        allow,
    ) {
        Ok(notes) => notes.iter().for_each(|n| say(n)),
        Err(refusal) => {
            say(&refusal);
            return EXIT_UNCONFINED;
        }
    }
    let title = format!("CommSCraft – call {}", clean_notice(&id));
    match (mode.as_str(), compositor) {
        ("present", Some(c)) => crate::video_split::present_main(c, &title),
        ("decode-gpu", _) => crate::video_split::decode_main(!devices.is_empty(), codec),
        ("decode-cpu", _) => crate::video_split::decode_main(false, codec),
        ("embed-raw", _) => embed_main(true, codec),
        _ => embed_main(false, codec),
    }
}

#[cfg(target_os = "linux")]
fn gpu_wanted() -> bool {
    Window::in_wayland_session()
        && std::env::var("COMMSCRAFT_VIDEO_DECODE").map_or(true, |v| v.trim() != "cpu")
}

#[cfg(target_os = "linux")]
fn start(id: u32, mode: &str, codec: vf::VideoCodec) -> std::io::Result<Child> {
    start_with(
        id,
        mode,
        codec,
        Stdio::piped(),
        Stdio::piped(),
        Stdio::null(),
        false,
    )
}

/// Starts a helper with these standard streams. Only the window (`display`) gets the
/// environment of the Wayland session; every helper the user's choice about the sandbox.
#[cfg(target_os = "linux")]
fn start_with(
    id: u32,
    mode: &str,
    codec: vf::VideoCodec,
    stdin: Stdio,
    stdout: Stdio,
    stderr: Stdio,
    display: bool,
) -> std::io::Result<Child> {
    let mut command = Command::new(std::env::current_exe()?);
    command
        .arg(COMMAND)
        .arg(id.to_string())
        .arg(mode)
        .arg(codec.arg())
        .env_clear()
        .current_dir("/")
        .stdin(stdin)
        .stdout(stdout)
        .stderr(stderr);
    let names: &[&str] = if display { &ENVIRONMENT } else { &[] };
    for name in names.iter().chain([&UNCONFINED, &LEARN]) {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command.spawn()
}

/// The embedded helper (Linux: as every helper, confined by itself).
#[cfg(target_os = "linux")]
fn start_embedded(id: u32, mode: &str, codec: vf::VideoCodec) -> std::io::Result<Child> {
    start(id, mode, codec)
}

/// The AppContainer the video helper runs in on Windows (SR-111).
#[cfg(windows)]
const SANDBOX_PROFILE: &str = "CommSCraft.VideoDecoder";
/// The memory the helper may take on Windows: a decoder of a few pictures at 1080p with room.
#[cfg(windows)]
const HELPER_MEMORY: usize = 1 << 30;
/// The libraries the program ships beside it that a decoder loads: FFmpeg's and Opus
/// (`packaging/windows/ffmpeg-lgpl.sh`), by the start of their names; Cisco's OpenH264 by the
/// name [`crate::openh264`] saves it under.
#[cfg(windows)]
const CODEC_LIBRARIES: [&str; 9] = [
    "avcodec-",
    "avdevice-",
    "avfilter-",
    "avformat-",
    "avutil-",
    "swresample-",
    "swscale-",
    "postproc-",
    "opus",
];

/// Whether `name` is one of the codec libraries the helper may read ([`CODEC_LIBRARIES`],
/// OpenH264's).
#[cfg(windows)]
fn is_codec_library(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.ends_with(".dll")
        && (CODEC_LIBRARIES.iter().any(|p| name.starts_with(p))
            || crate::openh264::binary().is_some_and(|b| b.soname.eq_ignore_ascii_case(&name)))
}

/// The embedded helper on Windows: started confined by `sandbox-win` (an AppContainer without
/// capabilities, a job, mitigation policies, SR-111); with only the codec libraries beside the
/// program made readable to it. No other way to start it exists.
#[cfg(windows)]
fn start_embedded(
    id: u32,
    mode: &str,
    codec: vf::VideoCodec,
) -> std::io::Result<commscraft_sandbox_win::win::Confined> {
    use std::ffi::OsStr;
    let exe = std::env::current_exe()?;
    let folder = exe
        .parent()
        .ok_or_else(|| std::io::Error::other("the program has no folder"))?;
    // The folder's libraries do not change while the program runs: listed once.
    static LIBRARIES: std::sync::OnceLock<Vec<std::path::PathBuf>> = std::sync::OnceLock::new();
    let libraries = match LIBRARIES.get() {
        Some(l) => l,
        None => {
            let mut found = Vec::new();
            for entry in std::fs::read_dir(folder)? {
                let path = entry?.path();
                if path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(is_codec_library)
                {
                    found.push(path);
                }
            }
            LIBRARIES.get_or_init(|| found)
        }
    };
    let libraries: Vec<&std::path::Path> = libraries.iter().map(|p| p.as_path()).collect();
    let id = id.to_string();
    let args = [
        OsStr::new(COMMAND),
        OsStr::new(&id),
        OsStr::new(mode),
        OsStr::new(codec.arg()),
    ];
    commscraft_sandbox_win::win::spawn(SANDBOX_PROFILE, &exe, &libraries, &args, &[], HELPER_MEMORY)
}

/// The video helper process's main on Windows (arguments: id, mode, codec): only the
/// embedded modes. Before it reads anything it checks that it runs in its AppContainer, and
/// decodes nothing otherwise (fail closed); there is no switch to decode unconfined.
#[cfg(windows)]
pub fn helper_main(mut args: impl Iterator<Item = String>) -> i32 {
    let _id = args.next();
    let mode = args.next().unwrap_or_default();
    let codec = vf::VideoCodec::from_arg(&args.next().unwrap_or_default());
    match commscraft_sandbox_win::win::in_app_container() {
        Ok(true) => {}
        Ok(false) => {
            println!("video helper: not confined, received video is not decoded");
            return EXIT_UNCONFINED;
        }
        Err(e) => {
            println!(
                "video helper: its confinement cannot be checked ({})",
                clean_notice(&e.to_string())
            );
            return EXIT_UNCONFINED;
        }
    }
    match mode.as_str() {
        "embed-raw" => embed_main(true, codec),
        "embed" => embed_main(false, codec),
        _ => {
            println!("video helper: this mode is not available on Windows");
            2
        }
    }
}

/// `video-check` on Windows: starts the helper as a video call does (confined, SR-111), feeds
/// it a few pictures encoded here and waits for a decoded picture back. Shows that the helper
/// runs in its AppContainer, finds its codec libraries and decodes – no network, no camera.
#[cfg(windows)]
pub fn self_check() -> Result<String, String> {
    use std::sync::mpsc;
    const SIZE: (u32, u32) = (320, 240);
    vf::init().map_err(|e| format!("no FFmpeg: {e:?}"))?;
    let mut encoder = vf::Encoder::new(vf::EncoderConfig {
        width: SIZE.0,
        height: SIZE.1,
        fps: 15,
        bitrate: 300_000,
        idr_interval: 30,
        hardware: false,
        screen: false,
    })
    .map_err(|e| format!("no H.264 encoder: {e:?}"))?;
    let mut child = start_embedded(0, "embed", vf::VideoCodec::H264)
        .map_err(|e| format!("the helper was not started: {e}"))?;
    let result = (|| {
        let (tx, rx) = mpsc::channel::<Result<String, String>>();
        // Its notices (standard output, until the first picture) and FFmpeg's (standard error).
        let reader = |input: Option<std::fs::File>, tx: mpsc::Sender<Result<String, String>>| {
            std::thread::spawn(move || {
                let Some(input) = input else { return };
                for line in BufReader::new(input).lines().take(MAX_NOTICES * 4) {
                    let Ok(line) = line else { return };
                    let message = if line.starts_with(FRAME_TAG) {
                        Ok(clean_notice(&line))
                    } else {
                        Err(clean_notice(&line))
                    };
                    let picture = message.is_ok();
                    if tx.send(message).is_err() || picture {
                        return;
                    }
                }
            });
        };
        reader(child.stdout.take(), tx.clone());
        reader(child.stderr.take(), tx);
        let mut stdin = child.stdin.take().ok_or("no channel to the helper")?;
        // A helper that ended takes nothing more; what it said is reported below.
        'feed: for i in 0..30u8 {
            let picture = vf::Picture::filled(SIZE.0, SIZE.1, 16 + i * 4, 128, 128);
            for unit in encoder
                .encode(&picture, i == 0)
                .map_err(|e| format!("{e:?}"))?
            {
                if write_unit(&mut stdin, &unit).is_err() {
                    break 'feed;
                }
            }
        }
        let mut notices = Vec::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            match rx.recv_timeout(left) {
                Ok(Ok(frame)) => {
                    return Ok(format!(
                        "the confined video helper decoded a picture ({}); {}",
                        frame.trim_start_matches(FRAME_TAG),
                        notices.join("; ")
                    ))
                }
                Ok(Err(notice)) if notices.len() < MAX_NOTICES => notices.push(notice),
                Ok(Err(_)) => {}
                Err(_) => {
                    let code = child.ended().ok().flatten().flatten();
                    return Err(format!(
                        "no picture from the video helper (exit code {code:?}): {}",
                        notices.join("; ")
                    ));
                }
            }
        }
    })();
    child.end();
    result
}

/// Windows decodes on the CPU for now (the GPU decoder of FFmpeg there is not built yet).
#[cfg(windows)]
fn gpu_wanted() -> bool {
    false
}

/// Passes the lines of a helper's standard error on (the decoder's messages).
fn forward_stderr(stderr: Option<impl Read + Send + 'static>, events: &Sender<FromVideo>, id: u32) {
    let Some(stderr) = stderr else {
        return;
    };
    let events = events.clone();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        for _ in 0..MAX_NOTICES {
            let mut line = Vec::new();
            match (&mut reader)
                .take((MAX_NOTICE * 4) as u64)
                .read_until(b'\n', &mut line)
            {
                Ok(n) if n > 0 => {}
                _ => return,
            }
            let text = clean_notice(&String::from_utf8_lossy(&line));
            let _ = events.send(FromVideo::Notice(id, text));
        }
        // Further lines are read and dropped, so the helper never blocks on a full pipe.
        let _ = std::io::copy(&mut reader, &mut std::io::sink());
    });
}

/// Passes the helper's messages on.
fn forward_notices(
    stdout: Option<impl Read + Send + 'static>,
    events: &Sender<FromVideo>,
    id: u32,
) {
    let Some(stdout) = stdout else {
        return;
    };
    let events = events.clone();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut left = MAX_NOTICES;
        loop {
            let mut line = Vec::new();
            // A line is read only up to a bound, the rest of it counts as the next line.
            match (&mut reader)
                .take((MAX_NOTICE * 4) as u64)
                .read_until(b'\n', &mut line)
            {
                Ok(n) if n > 0 => {}
                _ => return,
            }
            // A picture handed back (embedded mode): its size is checked before it is read;
            // anything that does not fit ends the reading (the helper is not trusted).
            if let Some(head) = line.strip_prefix(FRAME_TAG.as_bytes()) {
                let text = String::from_utf8_lossy(head);
                let mut n = text.split_whitespace().map(|v| v.parse::<usize>().ok());
                let (Some(Some(w)), Some(Some(h)), Some(Some(len))) =
                    (n.next(), n.next(), n.next())
                else {
                    return;
                };
                let max = (EMBED_WIDTH as usize * 2) * (EMBED_HEIGHT as usize * 2) * 4;
                if w == 0 || h == 0 || len != w * h * 4 || len > max {
                    return;
                }
                let mut rgba = vec![0; len];
                if reader.read_exact(&mut rgba).is_err() {
                    return;
                }
                // Dropped when the session loop is behind (issue #253).
                if crate::backlog::FRAMES.enter()
                    && events
                        .send(FromVideo::Frame(id, w as u32, h as u32, rgba))
                        .is_err()
                {
                    crate::backlog::FRAMES.leave();
                }
                continue;
            }
            if left > 0 {
                left -= 1;
                let text = clean_notice(&String::from_utf8_lossy(&line));
                let _ = events.send(FromVideo::Notice(id, text));
            }
        }
    });
}

/// Hands access units to the helper until it or the stream ends. Returns the input, and whether the
/// stream has ended.
fn feed(
    mut stdin: impl Write,
    input: Receiver<Vec<u8>>,
    stop: &AtomicBool,
) -> (Receiver<Vec<u8>>, bool) {
    feed_with(input, stop, |unit| write_unit(&mut stdin, &unit).is_ok())
}

/// The client's side: starts the helper and feeds it. A helper that fails is started again, on the
/// CPU, and the peer is asked for a new picture; a helper still failing then ends the received video
/// and nothing else.
pub fn spawn(input: Receiver<Vec<u8>>, stop: Arc<AtomicBool>, events: Sender<FromVideo>, id: u32) {
    spawn_codec(input, stop, events, id, vf::VideoCodec::H264);
}

/// [`spawn`] for a stream of another codec (VP9 frames, AV1 temporal units).
pub fn spawn_codec(
    input: Receiver<Vec<u8>>,
    stop: Arc<AtomicBool>,
    events: Sender<FromVideo>,
    id: u32,
    codec: vf::VideoCodec,
) {
    spawn_mode(input, stop, events, id, false, codec);
}

/// The same for raw pictures ([`raw_unit`]): a shared window over RDP (function 43).
pub fn spawn_raw(
    input: Receiver<Vec<u8>>,
    stop: Arc<AtomicBool>,
    events: Sender<FromVideo>,
    id: u32,
) {
    spawn_mode(input, stop, events, id, true, vf::VideoCodec::H264);
}

fn spawn_mode(
    input: Receiver<Vec<u8>>,
    stop: Arc<AtomicBool>,
    events: Sender<FromVideo>,
    id: u32,
    raw: bool,
    codec: vf::VideoCodec,
) {
    std::thread::spawn(move || {
        let notice = |text: String| {
            let _ = events.send(FromVideo::Notice(id, text));
        };
        let mut gpu = gpu_wanted();
        let mut input = Some(input);
        let mut restarts = 0;
        loop {
            let Some(units) = input.take() else {
                return;
            };
            #[cfg(target_os = "linux")]
            let run = if embedded() {
                run_embedded(id, raw, codec, units, &stop, &events)
            } else {
                run_split(id, raw, gpu, codec, units, &stop, &events)
            };
            #[cfg(windows)]
            let run = run_embedded(id, raw, codec, units, &stop, &events);
            let Some((units, ended, status)) = run else {
                return;
            };
            if ended || stop.load(Ordering::Relaxed) || status == Some(0) {
                return;
            }
            // It refused to decode without its confinement: starting it again would not help.
            if status == Some(EXIT_UNCONFINED) {
                notice("no received video: the video window cannot be confined".into());
                return;
            }
            restarts += 1;
            if restarts > MAX_RESTARTS {
                notice("the video window keeps failing: no more received video".into());
                return;
            }
            notice(if gpu {
                "the video window failed: decoding on the CPU from here on".into()
            } else {
                "the video window failed: starting it again".into()
            });
            gpu = false;
            input = Some(units);
            let _ = events.send(FromVideo::PictureUpdate(id));
        }
    });
}

/// What one run of the helpers gives back: the input, whether the stream ended, and how the
/// helper(s) ended (`None`: unknown).
/// A helper's exit code: `None` when it could not be read or a signal ended it.
type Run = Option<(Receiver<Vec<u8>>, bool, Option<i32>)>;

/// A started helper process, as [`wait_all`] watches it.
trait Process {
    /// Its exit code once it has ended (`Some(None)`: ended without one).
    fn ended(&mut self) -> std::io::Result<Option<Option<i32>>>;
    /// Ends it.
    fn kill(&mut self) -> std::io::Result<()>;
    /// Waits until it has ended.
    fn wait(&mut self) -> std::io::Result<()>;
    /// Ends it and waits for it.
    fn end(&mut self) {
        let _ = self.kill();
        let _ = self.wait();
    }
}

#[cfg(target_os = "linux")]
impl Process for Child {
    fn ended(&mut self) -> std::io::Result<Option<Option<i32>>> {
        Ok(self.try_wait()?.map(|s| s.code()))
    }

    fn kill(&mut self) -> std::io::Result<()> {
        Child::kill(self)
    }

    fn wait(&mut self) -> std::io::Result<()> {
        Child::wait(self).map(drop)
    }
}

#[cfg(windows)]
impl Process for commscraft_sandbox_win::win::Confined {
    fn ended(&mut self) -> std::io::Result<Option<Option<i32>>> {
        // Windows exit codes are 32-bit; NTSTATUS values keep their bits.
        Ok(self.try_wait()?.map(|c| Some(c as i32)))
    }

    fn kill(&mut self) -> std::io::Result<()> {
        commscraft_sandbox_win::win::Confined::kill(self)
    }

    fn wait(&mut self) -> std::io::Result<()> {
        commscraft_sandbox_win::win::Confined::wait(self).map(drop)
    }
}

/// Waits until the helpers end (or are stopped); the first that fails ends the others. A window
/// the user closed (success) ends the decoder too.
fn wait_all<P: Process>(children: &mut [P], stop: &AtomicBool) -> Option<i32> {
    loop {
        if stop.load(Ordering::Relaxed) {
            children.iter_mut().for_each(P::end);
        }
        let mut ended = None;
        for c in children.iter_mut() {
            match c.ended() {
                Ok(Some(code)) => {
                    ended = Some(code);
                    break;
                }
                Ok(None) => {}
                Err(_) => {
                    ended = Some(None);
                    break;
                }
            }
        }
        if let Some(status) = ended {
            children.iter_mut().for_each(P::end);
            return status;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The embedded helper: decodes and hands pictures back over its standard output.
fn run_embedded(
    id: u32,
    raw: bool,
    codec: vf::VideoCodec,
    units: Receiver<Vec<u8>>,
    stop: &Arc<AtomicBool>,
    events: &Sender<FromVideo>,
) -> Run {
    let mut child = match start_embedded(id, if raw { "embed-raw" } else { "embed" }, codec) {
        Ok(c) => c,
        Err(e) => {
            let _ = events.send(FromVideo::Notice(id, format!("no video process: {e}")));
            return None;
        }
    };
    forward_notices(child.stdout.take(), events, id);
    // Windows pipes the helper's standard error too (Linux starts it with none).
    forward_stderr(child.stderr.take(), events, id);
    let Some(stdin) = child.stdin.take() else {
        child.end();
        return None;
    };
    let feeder = {
        let stop = Arc::clone(stop);
        std::thread::spawn(move || feed(stdin, units, &stop))
    };
    let status = wait_all(std::slice::from_mut(&mut child), stop);
    let (units, ended) = feeder.join().ok()?;
    Some((units, ended, status))
}

/// The decoder and the window as two processes (issue #315); a shared screen goes to a window
/// directly.
#[cfg(target_os = "linux")]
fn run_split(
    id: u32,
    raw: bool,
    gpu: bool,
    codec: vf::VideoCodec,
    units: Receiver<Vec<u8>>,
    stop: &Arc<AtomicBool>,
    events: &Sender<FromVideo>,
) -> Run {
    use commscraft_helper_ipc::{Channel, Message};
    let fail = |e: String| {
        let _ = events.send(FromVideo::Notice(id, format!("no video process: {e}")));
    };
    let (to_window, window_end) = match Channel::pair() {
        Ok(p) => p,
        Err(e) => {
            fail(e.to_string());
            return None;
        }
    };
    let mut window = match start_with(
        id,
        "present",
        codec,
        Stdio::from(window_end.into_fd()),
        Stdio::piped(),
        Stdio::null(),
        true,
    ) {
        Ok(c) => c,
        Err(e) => {
            fail(e.to_string());
            return None;
        }
    };
    forward_notices(window.stdout.take(), events, id);
    let mut children = vec![window];
    // What the client sends, and to whom.
    let (channel, raw_pictures) = if raw {
        (to_window, true)
    } else {
        let (to_decoder, decoder_end) = match Channel::pair() {
            Ok(p) => p,
            Err(e) => {
                fail(e.to_string());
                let _ = wait_all(&mut children, &AtomicBool::new(true));
                return None;
            }
        };
        let mode = if gpu { "decode-gpu" } else { "decode-cpu" };
        match start_with(
            id,
            mode,
            codec,
            Stdio::from(decoder_end.into_fd()),
            Stdio::from(to_window.into_fd()),
            Stdio::piped(),
            false,
        ) {
            Ok(mut d) => {
                forward_stderr(d.stderr.take(), events, id);
                children.push(d);
            }
            Err(e) => {
                fail(e.to_string());
                let _ = wait_all(&mut children, &AtomicBool::new(true));
                return None;
            }
        }
        (to_decoder, false)
    };
    let feeder = {
        let stop = Arc::clone(stop);
        std::thread::spawn(move || {
            let mut picture = 0u32;
            feed_with(units, &stop, |unit| {
                if raw_pictures {
                    picture = picture.wrapping_add(1);
                    // A shared screen: BGRX pictures to the window as they are.
                    match raw_of(&unit)
                        .and_then(|(w, h, px)| crate::video_split::cpu_frame(picture, w, h, px))
                    {
                        Some(m) => channel.send(&m).is_ok(),
                        None => true,
                    }
                } else {
                    channel.send(&Message::VideoUnit(unit)).is_ok()
                }
            })
        })
    };
    let status = wait_all(&mut children, stop);
    let (units, ended) = feeder.join().ok()?;
    Some((units, ended, status))
}

/// Hands units to `send` until it fails, the stream ends or the video is stopped. Returns the
/// input, and whether the stream has ended.
fn feed_with(
    input: Receiver<Vec<u8>>,
    stop: &AtomicBool,
    mut send: impl FnMut(Vec<u8>) -> bool,
) -> (Receiver<Vec<u8>>, bool) {
    loop {
        if stop.load(Ordering::Relaxed) {
            return (input, true);
        }
        match input.recv_timeout(Duration::from_millis(100)) {
            Ok(unit) => {
                if !send(unit) {
                    return (input, false);
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return (input, true),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_i420_picture_becomes_bounded_rgba() {
        // 4×2 mid grey (Y 126, neutral chroma) → grey, alpha opaque; too little data → None.
        let p = vf::Picture {
            width: 4,
            height: 2,
            data: [vec![126u8; 8], vec![128u8; 2], vec![128u8; 2]].concat(),
        };
        let (w, h, rgba) = rgba_of_i420(&p, 640, 360).unwrap();
        assert_eq!((w, h), (4, 2));
        assert_eq!(rgba.len(), 4 * 2 * 4);
        assert_eq!(&rgba[..4], &[128, 128, 128, 255]);
        let big = vf::Picture {
            width: 1280,
            height: 720,
            data: vec![16; vf::Picture::i420_len(1280, 720)],
        };
        let (w, h, _) = rgba_of_i420(&big, EMBED_WIDTH, EMBED_HEIGHT).unwrap();
        assert!(w <= EMBED_WIDTH && h <= EMBED_HEIGHT);
        let short = vf::Picture {
            width: 4,
            height: 2,
            data: vec![0; 3],
        };
        assert!(rgba_of_i420(&short, 640, 360).is_none());
    }

    use super::*;

    /// The system call filter, applied to one thread only: starting a program and any socket are
    /// refused (the decoder has its channels already); other threads are not affected.
    #[cfg(target_os = "linux")]
    #[test]
    fn syscall_filter_refuses_what_the_decoder_never_needs() {
        let programs = syscall_programs(Profile::Decode, false).unwrap();
        assert_eq!(programs.len(), 1);
        let filtered = std::thread::spawn(move || {
            programs
                .iter()
                .for_each(|p| seccompiler::apply_filter(p).unwrap());
            let exec = std::process::Command::new("/bin/true").status();
            let udp = std::net::UdpSocket::bind("127.0.0.1:0");
            let tcp = std::net::TcpListener::bind("127.0.0.1:0");
            let unix = std::os::unix::net::UnixDatagram::unbound();
            (exec.is_err(), udp.is_err(), tcp.is_err(), unix.is_err())
        })
        .join()
        .unwrap();
        assert_eq!(filtered, (true, true, true, true));
        // This thread has no filter.
        assert!(std::net::UdpSocket::bind("127.0.0.1:0").is_ok());
    }

    /// Issue #315: the window keeps the connection it made before the filter but can neither
    /// open a new socket nor connect one it holds (no D-Bus, no other service).
    #[cfg(target_os = "linux")]
    #[test]
    fn the_window_opens_and_connects_no_socket() {
        let programs = syscall_programs(Profile::Present, false).unwrap();
        let dir = std::env::temp_dir().join(format!("cc-surfaces-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let service = dir.join("service");
        let _listener = std::os::unix::net::UnixListener::bind(&service).unwrap();
        // Made before the filter, as the compositor's connection.
        let held = std::os::unix::net::UnixDatagram::unbound().unwrap();
        let path = service.clone();
        let filtered = std::thread::spawn(move || {
            programs
                .iter()
                .for_each(|p| seccompiler::apply_filter(p).unwrap());
            let new = std::os::unix::net::UnixStream::connect(&path);
            let pair = std::os::unix::net::UnixStream::pair();
            let reconnect = held.connect(&path);
            let exec = std::process::Command::new("/bin/true").status();
            (
                new.is_err(),
                pair.is_err(),
                reconnect.is_err(),
                exec.is_err(),
            )
        })
        .join()
        .unwrap();
        assert_eq!(filtered, (true, true, true, true));
        // This thread has no filter: the service is there.
        assert!(std::os::unix::net::UnixStream::connect(&service).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #315: an allow list – a call no profile lists fails with ENOSYS (creating a
    /// directory here), and the window, which opens no file, cannot open one.
    #[cfg(target_os = "linux")]
    #[test]
    fn calls_outside_the_allow_list_fail() {
        let dir = std::env::temp_dir().join(format!("cc-allow-{}", std::process::id()));
        let file = std::env::temp_dir().join(format!("cc-allow-{}.txt", std::process::id()));
        std::fs::write(&file, b"x").unwrap();
        let decode = syscall_programs(Profile::Decode, false).unwrap();
        let (d, f) = (dir.clone(), file.clone());
        let created = std::thread::spawn(move || {
            decode
                .iter()
                .for_each(|p| seccompiler::apply_filter(p).unwrap());
            (
                std::fs::create_dir(&d).map_err(|e| e.raw_os_error()),
                std::fs::read(&f).is_ok(),
            )
        })
        .join()
        .unwrap();
        assert_eq!(created, (Err(Some(libc::ENOSYS)), true));
        let present = syscall_programs(Profile::Present, false).unwrap();
        let f = file.clone();
        let opened = std::thread::spawn(move || {
            present
                .iter()
                .for_each(|p| seccompiler::apply_filter(p).unwrap());
            std::fs::read(&f).is_err()
        })
        .join()
        .unwrap();
        assert!(opened);
        // The learning mode keeps refusing sockets and programs.
        let learn = syscall_programs(Profile::Present, true).unwrap();
        assert_eq!(learn.len(), 2);
        let refused = std::thread::spawn(move || {
            learn
                .iter()
                .for_each(|p| seccompiler::apply_filter(p).unwrap());
            (
                std::os::unix::net::UnixDatagram::unbound().is_err(),
                std::process::Command::new("/bin/true").status().is_err(),
            )
        })
        .join()
        .unwrap();
        assert_eq!(refused, (true, true));
        let _ = std::fs::remove_file(&file);
        assert!(!dir.exists());
    }

    /// Issue #207: the embedded helper may open no socket at all, not even a Unix socket.
    #[cfg(target_os = "linux")]
    #[test]
    fn embedded_helper_gets_no_socket() {
        let programs = syscall_programs(Profile::Embedded, false).unwrap();
        let filtered = std::thread::spawn(move || {
            programs
                .iter()
                .for_each(|p| seccompiler::apply_filter(p).unwrap());
            let unix = std::os::unix::net::UnixDatagram::unbound();
            let pair = std::os::unix::net::UnixStream::pair();
            let udp = std::net::UdpSocket::bind("127.0.0.1:0");
            (unix.is_err(), pair.is_err(), udp.is_err())
        })
        .join()
        .unwrap();
        assert_eq!(filtered, (true, true, true));
        assert_eq!(Profile::of_mode(Some("embed")), Profile::Embedded);
        assert_eq!(Profile::of_mode(Some("embed-raw")), Profile::Embedded);
        // Issue #315: decoder and window in profiles of their own.
        assert_eq!(Profile::of_mode(Some("decode-gpu")), Profile::Decode);
        assert_eq!(Profile::of_mode(Some("decode-cpu")), Profile::Decode);
        assert_eq!(Profile::of_mode(Some("present")), Profile::Present);
        assert_eq!(Profile::of_mode(None), Profile::Embedded);
    }

    /// Shared screens: RGBA becomes BGRX, kept when it fits, scaled down with the aspect kept;
    /// data that does not fit the size is refused.
    #[test]
    fn shared_screen_pixels() {
        let rgba: Vec<u8> = std::iter::repeat_n([10u8, 20, 30, 255], 4)
            .flatten()
            .collect();
        let (w, h, px) = scaled_bgrx(2, 2, &rgba).unwrap();
        assert_eq!((w, h), (2, 2));
        assert_eq!(px.get(..4), Some(&[30u8, 20, 10, 255][..]));
        let big = vec![0u8; 3840 * 2160 * 4];
        let (w, h, px) = scaled_bgrx(3840, 2160, &big).unwrap();
        assert_eq!((w, h), (2560, 1440));
        assert_eq!(px.len(), 2560 * 1440 * 4);
        assert!(scaled_bgrx(2, 2, &rgba[..15]).is_none());
    }

    /// Issue #144: without the system call filter or Landlock nothing is decoded unless the user
    /// allows it; a partial Landlock is taken with a note.
    #[cfg(target_os = "linux")]
    #[test]
    fn confinement_fails_closed() {
        let ok = || Ok(());
        let no_filter = || Err("EINVAL".to_string());
        assert_eq!(confinement(Ok(Sandbox::Full), ok(), false), Ok(vec![]));
        // A partial Landlock is not enough (issue #315); allowed by the user it is decoded.
        let partial = confinement(Ok(Sandbox::Partial), ok(), false).unwrap_err();
        assert!(partial.contains("6.12") && partial.contains(UNCONFINED));
        assert_eq!(
            confinement(Ok(Sandbox::Partial), ok(), true).map(|n| n.len()),
            Ok(1)
        );
        assert!(confinement(Ok(Sandbox::Full), no_filter(), false).is_err());
        assert!(confinement(Ok(Sandbox::None), ok(), false).is_err());
        assert!(confinement(Err("ENOSYS".into()), ok(), false).is_err());
        let refusal = confinement(Ok(Sandbox::None), no_filter(), false).unwrap_err();
        assert!(refusal.contains("Landlock") && refusal.contains("system call filter"));
        assert!(refusal.contains(UNCONFINED));
        // Allowed by the user: decoded, with both gaps reported.
        assert_eq!(
            confinement(Ok(Sandbox::None), no_filter(), true).map(|n| n.len()),
            Ok(2)
        );
    }

    /// What goes over the pipe; hostile lengths are refused before allocating.
    #[test]
    fn units_on_the_pipe() {
        let mut pipe = Vec::new();
        write_unit(&mut pipe, b"abc").unwrap();
        write_unit(&mut pipe, b"").unwrap();
        let mut r = pipe.as_slice();
        assert_eq!(read_unit(&mut r).unwrap(), Some(b"abc".to_vec()));
        assert_eq!(read_unit(&mut r).unwrap(), Some(Vec::new()));
        assert_eq!(read_unit(&mut r).unwrap(), None);
        let too_long = ((vf::MAX_ACCESS_UNIT + 1) as u32).to_be_bytes();
        assert!(read_unit(&mut too_long.as_slice()).is_err());
        assert!(
            read_unit(&mut [0u8, 0, 0, 9, 1].as_slice()).is_err(),
            "cut off"
        );
        // Raw pictures: size and length must agree, the size is bounded.
        let px = vec![7u8; 16 * 16 * 4];
        let unit = raw_unit(16, 16, &px);
        assert_eq!(raw_of(&unit), Some((16, 16, &px[..])));
        assert_eq!(raw_of(&unit[..unit.len() - 1]), None);
        let mut huge = unit.clone();
        huge.splice(..4, (MAX_RAW_WIDTH + 1).to_be_bytes());
        assert_eq!(raw_of(&huge), None);
    }

    /// The sandbox (checked in a child process, since it cannot be undone): the user's files and TCP
    /// are out of reach, the system's files are not.
    #[cfg(target_os = "linux")]
    #[test]
    fn sandbox_keeps_the_users_files_out() {
        const CHILD: &str = "COMMSCRAFT_SANDBOX_TEST_FILE";
        if let Ok(path) = std::env::var(CHILD) {
            let listener = std::env::var("COMMSCRAFT_SANDBOX_TEST_PORT").unwrap();
            let runtime = std::env::var("COMMSCRAFT_SANDBOX_TEST_RUNTIME").unwrap();
            if sandbox(Profile::Decode, &[]).unwrap() == Sandbox::None {
                println!("SANDBOX-UNAVAILABLE");
                return;
            }
            // Issue #207: nothing of the session's runtime directory, no other process.
            assert!(std::fs::read(&runtime).is_err(), "the runtime directory");
            assert!(
                std::fs::read_to_string("/proc/1/status").is_err(),
                "another process"
            );
            assert!(
                std::fs::read_to_string("/proc/self/status").is_ok(),
                "itself"
            );
            assert!(
                std::fs::read(&path).is_err(),
                "a file outside the system paths"
            );
            assert!(std::fs::write("/usr/commscraft-sandbox-test", b"x").is_err());
            assert!(
                std::fs::read("/etc/hostname").is_ok() || std::fs::read("/etc/os-release").is_ok()
            );
            assert!(
                std::net::TcpStream::connect(listener.as_str()).is_err(),
                "TCP"
            );
            println!("SANDBOX-OK");
            return;
        }
        let dir = std::env::temp_dir().join(format!("commscraft-sandbox-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let secret = dir.join("secret");
        std::fs::write(&secret, b"password").unwrap();
        // A stand-in for a file in the runtime directory the helper would see.
        let runtime = dir.join("runtime");
        std::fs::create_dir_all(&runtime).unwrap();
        let runtime_file = runtime.join("bus-token");
        std::fs::write(&runtime_file, b"token").unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "video_window::tests::sandbox_keeps_the_users_files_out",
                "--nocapture",
            ])
            .env(CHILD, &secret)
            .env("COMMSCRAFT_SANDBOX_TEST_RUNTIME", &runtime_file)
            // The old rules made all of it readable; it must stay out of reach now.
            .env("XDG_RUNTIME_DIR", &runtime)
            .env(
                "COMMSCRAFT_SANDBOX_TEST_PORT",
                listener.local_addr().unwrap().to_string(),
            )
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{text}");
        assert!(
            text.contains("SANDBOX-OK") || text.contains("SANDBOX-UNAVAILABLE"),
            "{text}"
        );
        eprintln!(
            "sandbox: {}",
            if text.contains("SANDBOX-OK") {
                "enforced"
            } else {
                "not available here"
            }
        );
    }

    /// Issue #207: the embedded helper still decodes under its tighter confinement – the real
    /// `helper_main` in a child process, fed an H.264 stream on standard input, answers with
    /// pictures on standard output (or reports that the kernel has no sandbox).
    #[cfg(target_os = "linux")]
    #[test]
    fn embedded_helper_decodes_under_its_confinement() {
        const CHILD: &str = "COMMSCRAFT_EMBED_TEST_CHILD";
        if std::env::var(CHILD).is_ok() {
            std::process::exit(helper_main(
                ["1".to_string(), "embed".to_string()].into_iter(),
            ));
        }
        let Ok(mut enc) = vf::init().and_then(|()| {
            vf::Encoder::new(vf::EncoderConfig {
                width: 320,
                height: 180,
                fps: 15,
                bitrate: 300_000,
                idr_interval: 30,
                hardware: false,
                screen: false,
            })
        }) else {
            eprintln!("no H.264 encoder here; skipping");
            return;
        };
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "video_window::tests::embedded_helper_decodes_under_its_confinement",
            ])
            .env(CHILD, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        for i in 0..20u8 {
            let p = vf::Picture::filled(320, 180, 16 + i * 8, 128, 128);
            for unit in enc.encode(&p, i == 0).unwrap() {
                write_unit(&mut stdin, &unit).unwrap();
            }
            std::thread::sleep(Duration::from_millis(70));
        }
        drop(stdin);
        let out = child.wait_with_output().unwrap();
        // (The helper's notices go through println!, which the test harness captures.)
        if out.status.code() == Some(EXIT_UNCONFINED) {
            eprintln!("no Landlock here; the helper refused as it should");
            return;
        }
        assert!(
            out.stdout.windows(14).any(|w| w == b"FRAME 320 180 "),
            "{:?} {}",
            out.status,
            String::from_utf8_lossy(&out.stdout)
                .chars()
                .take(300)
                .collect::<String>()
        );
    }

    /// Writes a short H.264 stream in the pipe format to `COMMSCRAFT_UNITS_OUT` (manual check of
    /// the helper with a real window: `commscraft-connect video-window 1 < file`).
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore]
    fn write_units_for_a_manual_check() {
        let path = std::env::var("COMMSCRAFT_UNITS_OUT").unwrap();
        vf::init().unwrap();
        let mut enc = vf::Encoder::new(vf::EncoderConfig {
            width: 320,
            height: 180,
            fps: 15,
            bitrate: 300_000,
            idr_interval: 30,
            hardware: false,
            screen: false,
        })
        .unwrap();
        let mut out = Vec::new();
        for i in 0..60u8 {
            let p = vf::Picture::filled(320, 180, 16 + (i % 30) * 6, 128, 128);
            for unit in enc.encode(&p, i == 0).unwrap() {
                write_unit(&mut out, &unit).unwrap();
            }
        }
        std::fs::write(path, out).unwrap();
    }

    /// A message cannot fake a line of the client or fill the screen.
    #[test]
    fn notices_are_cleaned() {
        assert_eq!(
            clean_notice("ok\r\n* signed out\x1b[2J\n"),
            "ok* signed out[2J"
        );
        assert_eq!(clean_notice(&"x".repeat(1000)).len(), MAX_NOTICE);
    }

    /// The model process reads the models and the system's files, never the rest of the home
    /// directory, and the window and the embedded decoder never read the models.
    #[cfg(target_os = "linux")]
    #[test]
    fn only_the_model_process_reads_the_models() {
        let infer = readable_paths(Profile::Infer);
        if let Some(root) = crate::models::root() {
            let root = root.to_string_lossy().into_owned();
            assert!(infer.contains(&root));
            assert!(!readable_paths(Profile::Present).contains(&root));
            assert!(!readable_paths(Profile::Embedded).contains(&root));
        }
        if let Some(home) = std::env::var_os("HOME") {
            let home = home.to_string_lossy().into_owned();
            assert!(!infer.contains(&home));
        }
        assert!(!readable_paths(Profile::Present).iter().any(|p| p == "/sys"));
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    /// Outside its AppContainer the helper decodes nothing (fail closed, SR-111), whatever the
    /// mode; the client does not start it again then.
    #[test]
    fn the_windows_helper_refuses_to_run_unconfined() {
        for mode in ["embed", "embed-raw", "present", ""] {
            let args = ["7", mode, "h264"].map(String::from).into_iter();
            assert_eq!(helper_main(args), EXIT_UNCONFINED, "{mode}");
        }
    }

    /// Only the codec libraries the program ships are named for the helper.
    #[test]
    fn codec_libraries_are_ffmpegs_opus_and_openh264() {
        for name in [
            "avcodec-62.dll",
            "SwScale-9.DLL",
            "openh264-8.dll",
            "opus.dll",
        ] {
            assert!(is_codec_library(name), "{name}");
        }
        for name in ["evil.dll", "user32.dll", "avcodec-62.exe", "openh264-7.dll"] {
            assert!(!is_codec_library(name), "{name}");
        }
    }
}
