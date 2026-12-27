//! Sending and receiving a file (1:1): the data stream (`CallMedia::prepare_data`, ICE over
//! TCP as for application sharing), the framing of the file in it (`commscraft_ft::frame`) and
//! the two sides' state machines (`commscraft_ft::transfer`); the control messages go through
//! the engine as INFO.
//!
//! A received file is written to a `.part` file in the download folder and gets its name only
//! when all offered octets arrived; the offered name is reduced to a plain file name (no
//! folders, no hidden files, no control or formatting characters) and never overwrites an
//! existing file: the `.part` file is created exclusively and readable by the user only, and the
//! finished file is published under a name nobody else holds. A file is accepted only when it
//! fits the download folder's free space (with a reserve) and a fixed upper bound. The sender
//! sends exactly the offered octets.

use std::fs::File;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use commscraft_call_media::{self as cm, CallMedia};
use commscraft_ft::{frame, transfer, FileInfo, Message};
use commscraft_sdp as sdp;

/// Longest wait for the peer's decision and the path (design: the Windows client lets an
/// offer wait as long as the conversation is open; we give up after ten minutes).
const DECISION_TIMEOUT_MS: u64 = 600_000;
/// Longest silence once the file goes (design).
const STALL_TIMEOUT_MS: u64 = 30_000;
/// The file goes out once the peer's first RTCP came in, or this long after our final offer
/// (design: the Windows viewer waits for RTCP, observed in the lab for RDP).
const PEER_WAIT_MS: u64 = 3_000;
/// We send more only while our TCP send buffer holds less than this (it drops at 64 KiB).
const MAX_BACKLOG: usize = 16 * 1024;
/// Octets read from the file per step (a few frames).
const CHUNK: usize = frame::MAX_PAYLOAD * 8;
/// Progress reports to the user interface at most this often.
const PROGRESS_EVERY_MS: u64 = 250;
/// Largest file accepted, independent of the offered size (design: 64 GiB).
const MAX_RECEIVE_BYTES: u64 = 64 << 30;
/// Free space left in the download folder after a received file (design: 1 GiB).
const FREE_SPACE_RESERVE: u64 = 1 << 30;

/// Commands to a file transfer thread.
pub enum ToFile {
    /// The data stream was answered (again, after the final offer).
    Start {
        /// The negotiated data stream.
        data: Box<sdp::screen::NegotiatedRdp>,
        /// Whether we are the controlling ICE agent.
        controlling: bool,
    },
    /// A control message of the peer.
    Control(Message),
    /// The user takes the offered file (receiver).
    Accept,
    /// The user declines the offer or stops the transfer.
    Cancel,
    /// Ends the transfer thread.
    Stop,
}

/// Reports of a file transfer thread (with its call id).
pub enum FromFile {
    /// Our data stream for the offer (sender) or the 200 OK (receiver).
    Ready(u32, Box<sdp::Local>),
    /// ICE chose the path (sender): the final offer.
    Selected(u32, Box<sdp::Local>),
    /// A control message to send.
    Control(u32, Message),
    /// Octets done of the file's size.
    Progress(u32, u64, u64),
    /// The received file is complete under this name.
    Saved(u32, PathBuf),
    /// Something to tell the user.
    Notice(u32, String),
    /// The transfer ended (the reason); the call is ended by the adapter.
    Ended(u32, String),
}

/// Which side we are.
pub enum Role {
    /// The file at this path.
    Send(PathBuf),
    /// Into this folder; the ID of the sender's offer.
    Receive(PathBuf, u32),
}

/// The handle of a file transfer thread.
pub struct FileHandle {
    /// Where its commands go.
    pub tx: Sender<ToFile>,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// `$XDG_DOWNLOAD_DIR/CommSCraft-Connect` (from `user-dirs.dirs`) or `~/Downloads/CommSCraft-Connect`;
/// `COMMSCRAFT_DOWNLOAD_DIR` for lab tests.
pub fn download_folder() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("COMMSCRAFT_DOWNLOAD_DIR") {
        return Some(PathBuf::from(d));
    }
    let home = crate::xdg::home()?;
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".config"));
    let dir = std::fs::read_to_string(config.join("user-dirs.dirs"))
        .ok()
        .and_then(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix("XDG_DOWNLOAD_DIR="))
                .map(|v| {
                    v.trim_matches('"')
                        .replace("$HOME", &home.to_string_lossy())
                })
        })
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join("Downloads"));
    Some(crate::xdg::subfolder(&dir))
}

/// The offered name as a plain file name: the last path element, without control characters,
/// leading dots, trailing dots and spaces (Windows drops them silently) or characters file
/// systems refuse, at most 200 octets; a Windows device name (`CON`, `NUL`, `COM1.txt`, …)
/// gets a `_` in front, on every platform, so the file never opens a device; "file" if
/// nothing stays.
pub fn safe_name(offered: &str) -> String {
    let last = offered.rsplit(['/', '\\']).next().unwrap_or_default();
    let mut name: String = last
        .chars()
        .filter(|c| !c.is_control() && !is_format(*c) && !"<>:\"|?*".contains(*c))
        .collect();
    name = name.trim().trim_start_matches('.').trim().to_string();
    while name.len() > 200 {
        name.pop();
    }
    let name = name.trim_end_matches(['.', ' ']);
    if name.is_empty() {
        "file".into()
    } else if is_device(name) {
        format!("_{name}")
    } else {
        name.to_string()
    }
}

/// Whether Windows takes `name` for a device: the part before the first dot, without trailing
/// spaces, is a reserved device name in any case (Microsoft Learn, "Naming Files, Paths, and
/// Namespaces": CON, PRN, AUX, NUL, COM0–9, LPT0–9, also with the superscript digits 1–3).
fn is_device(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    match stem.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" => true,
        s => s
            .strip_prefix("COM")
            .or_else(|| s.strip_prefix("LPT"))
            .is_some_and(|n| {
                matches!(n, "¹" | "²" | "³")
                    || (n.len() == 1 && n.chars().all(|c| c.is_ascii_digit()))
            }),
    }
}

/// Invisible formatting characters (Unicode general category Cf and the like) that can make a
/// name look different from what it is, e.g. the bidirectional overrides that turn
/// "x\u{202E}fdp.exe" into an apparent "xexe.pdf" (Unicode TR 9 §2; TR 36 §2.3).
fn is_format(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{061C}' | '\u{070F}' | '\u{180E}' | '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}'
        | '\u{FFF9}'..='\u{FFFB}' | '\u{110BD}' | '\u{110CD}' | '\u{13430}'..='\u{1343F}'
        | '\u{1BCA0}'..='\u{1BCA3}' | '\u{1D173}'..='\u{1D17A}' | '\u{E0001}'
        | '\u{E0020}'..='\u{E007F}')
}

/// The candidate names for `name`: `name`, `stem (2).ext`, … `stem (999).ext`, then one with
/// the time.
fn candidates(name: &str) -> impl Iterator<Item = String> + '_ {
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s, format!(".{e}")),
        _ => (name, String::new()),
    };
    let last = format!("{stem} ({}){ext}", now_ms());
    std::iter::once(name.to_string())
        .chain((2..1000).map(move |n| format!("{stem} ({n}){ext}")))
        .chain(std::iter::once(last))
}

/// Creates a new file for `name` in `dir` that did not exist before (`O_EXCL`), readable and
/// writable by the user only (0600, on Windows the protected access list); the next candidate
/// name when one is taken.
fn create_private(dir: &Path, name: &str) -> std::io::Result<(PathBuf, File)> {
    let mut last = std::io::Error::other("no free name");
    for candidate in candidates(name) {
        let p = dir.join(candidate);
        match crate::private_file::create_new(&p) {
            Ok(f) => return Ok((p, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = e,
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

/// Gives the finished `.part` file its name without ever replacing a file: a hard link under a
/// free name (fails when the name is taken), then the `.part` name is removed. Where the file
/// system has no hard links, the name is first claimed with an exclusive empty file and the
/// `.part` file renamed onto that claim.
fn publish(part: &Path, dir: &Path, name: &str) -> std::io::Result<PathBuf> {
    let mut last = std::io::Error::other("no free name");
    for candidate in candidates(name) {
        let target = dir.join(candidate);
        match std::fs::hard_link(part, &target) {
            Ok(()) => {
                std::fs::remove_file(part)?;
                return Ok(target);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = e,
            Err(_) => {
                let (claim, f) = create_private(dir, name)?;
                drop(f);
                return std::fs::rename(part, &claim).map(|()| claim);
            }
        }
    }
    Err(last)
}

/// Whether a file of `size` octets may be received into `dir`: below the fixed bound and with
/// the reserve left free (an unknown free space counts as none).
fn fits(dir: &Path, size: u64) -> Result<(), String> {
    if size > MAX_RECEIVE_BYTES {
        return Err("the file is larger than CommSCraft accepts (64 GiB)".into());
    }
    // The space an unprivileged user may take (statvfs `f_bavail`, GetDiskFreeSpaceEx).
    let free = fs4::available_space(dir).unwrap_or(0);
    if size.saturating_add(FREE_SPACE_RESERVE) > free {
        return Err("not enough free space in the download folder".into());
    }
    Ok(())
}

/// Starts the transfer thread of call `id`; its reports go to `events`.
pub fn spawn(
    id: u32,
    local_ip: IpAddr,
    sip_uri: String,
    file: FileInfo,
    role: Role,
    events: Sender<FromFile>,
) -> FileHandle {
    let (tx, rx) = mpsc::channel::<ToFile>();
    std::thread::spawn(move || {
        let why = run(id, local_ip, &sip_uri, file, role, &rx, &events);
        let _ = events.send(FromFile::Ended(id, why));
    });
    FileHandle { tx }
}

/// The side's state machine and file.
enum Side {
    Send {
        machine: transfer::Sender,
        source: File,
        started: bool,
        finished: bool,
    },
    Receive {
        machine: transfer::Receiver,
        dir: PathBuf,
        part: Option<(PathBuf, File)>,
        reader: frame::Reader,
    },
}

fn run(
    id: u32,
    local_ip: IpAddr,
    sip_uri: &str,
    file: FileInfo,
    role: Role,
    rx: &Receiver<ToFile>,
    events: &Sender<FromFile>,
) -> String {
    let size = file.size;
    let mut side = match role {
        Role::Send(path) => match File::open(&path) {
            Ok(source) => Side::Send {
                machine: transfer::Sender::new(file),
                source,
                started: false,
                finished: false,
            },
            Err(e) => return format!("cannot read the file: {e}"),
        },
        Role::Receive(dir, publish) => Side::Receive {
            machine: transfer::Receiver::new(file, publish),
            dir,
            part: None,
            reader: frame::Reader::new(),
        },
    };
    let mut media = match CallMedia::prepare_data(local_ip, now_ms()) {
        Ok(m) => m,
        Err(e) => return format!("data stream: {e}"),
    };
    let local = sdp::Local {
        key: Some(media.key().clone()),
        ..media.local_description()
    };
    let _ = events.send(FromFile::Ready(id, Box::new(local)));
    let control = |m: Vec<Message>| {
        for m in m {
            let _ = events.send(FromFile::Control(id, m));
        }
    };
    let begun = now_ms();
    let mut started_media = false;
    let mut controlling = false;
    let mut selected = false;
    let mut final_at: Option<u64> = None;
    let mut last_activity = begun;
    let mut last_progress = 0u64;
    let mut done_bytes = 0u64;
    let mut next_request = transfer::DOWNLOAD_REQUEST + 2;
    let why: String = 'run: loop {
        let now = now_ms();
        loop {
            let msg = match rx.try_recv() {
                Ok(m) => m,
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => break 'run "stopped".into(),
            };
            match msg {
                ToFile::Stop => break 'run "stopped".into(),
                ToFile::Start {
                    data,
                    controlling: c,
                } => {
                    if !started_media {
                        if let Err(e) = media.start_data(
                            data.remote_key.as_ref(),
                            &data.remote_ice,
                            data.remote_rtp,
                            c,
                            now,
                        ) {
                            break 'run format!("data stream: {e}");
                        }
                        media.set_data_abs_send_time(data.abs_send_time);
                        // The Windows clients' CNAME is their SIP URI (observed in the lab, RDP).
                        media.set_data_cname(sip_uri);
                        started_media = true;
                        controlling = c;
                    }
                }
                ToFile::Control(m) => {
                    last_activity = now;
                    match &mut side {
                        Side::Send { machine, .. } => control(machine.on_message(&m)),
                        Side::Receive { machine, .. } => control(machine.on_message(&m)),
                    }
                }
                ToFile::Accept => {
                    if let Side::Receive {
                        machine, dir, part, ..
                    } = &mut side
                    {
                        if part.is_none() {
                            let name = safe_name(&machine.file().name);
                            let opened = crate::private_file::make_dirs(dir)
                                .map_err(|e| format!("cannot write the file: {e}"))
                                .and_then(|()| fits(dir, machine.file().size))
                                .and_then(|()| {
                                    create_private(dir, &format!("{name}.part"))
                                        .map_err(|e| format!("cannot write the file: {e}"))
                                });
                            match opened {
                                Ok(pf) => *part = Some(pf),
                                Err(why) => {
                                    control(machine.decline());
                                    break 'run why;
                                }
                            }
                            last_activity = now;
                            control(machine.accept());
                        }
                    }
                }
                ToFile::Cancel => {
                    let m = match &mut side {
                        Side::Send { machine, .. } => {
                            next_request += 1;
                            machine.cancel(next_request)
                        }
                        Side::Receive { machine, .. } => machine.decline(),
                    };
                    control(m);
                    break 'run "cancelled".into();
                }
            }
        }
        for e in media.poll(now) {
            match e {
                cm::Event::Data(bytes) => {
                    if let Side::Receive {
                        machine,
                        reader,
                        part,
                        ..
                    } = &mut side
                    {
                        last_activity = now;
                        let frames = match reader.push(&bytes) {
                            Ok(f) => f,
                            Err(_) => break 'run "the data stream is malformed".into(),
                        };
                        for f in frames {
                            let (data, out) = machine.on_frame(f);
                            if let (false, Some((_, file))) = (data.is_empty(), part.as_mut()) {
                                if let Err(e) = file.write_all(&data) {
                                    break 'run format!("cannot write the file: {e}");
                                }
                            }
                            control(out);
                        }
                        done_bytes = machine.received();
                    }
                }
                cm::Event::Failed(why) => break 'run format!("data path: {why}"),
                cm::Event::PeerBye => {}
                cm::Event::Selected => {
                    selected = true;
                    // We offered (the sender): the final offer goes out now.
                    if controlling && final_at.is_none() {
                        final_at = Some(now);
                        if let Some(d) = media.final_description() {
                            let _ = events.send(FromFile::Selected(id, Box::new(d)));
                        }
                    }
                }
                cm::Event::Dtmf(_) | cm::Event::Video(_) => {}
            }
        }
        if media.data_broken() {
            break "data lost (the stream ends at a loss)".into();
        }
        match &mut side {
            Side::Send {
                machine,
                source,
                started,
                finished,
            } => {
                let peer_ready = media.data_peer_heard()
                    || final_at.is_some_and(|t| now.saturating_sub(t) > PEER_WAIT_MS);
                if let (Some(transfer), true, true, false) =
                    (machine.transfer(), selected, peer_ready, *finished)
                {
                    if !*started {
                        *started = true;
                        media.send_data(&frame::start(transfer), now);
                    }
                    let mut buf = vec![0u8; CHUNK];
                    while media.tcp_backlog() < MAX_BACKLOG && !*finished {
                        // Exactly the offered octets: never more, and a file that shrank or
                        // grew since the offer stops the transfer.
                        let left = size.saturating_sub(done_bytes);
                        if left == 0 {
                            match source.read(&mut [0u8; 1]) {
                                Ok(0) => {}
                                Ok(_) => break 'run "the file changed while it was sent".into(),
                                Err(e) => break 'run format!("cannot read the file: {e}"),
                            }
                            *finished = true;
                            machine.all_sent();
                            media.send_data(&frame::end(transfer), now);
                            break;
                        }
                        let want = usize::try_from(left).unwrap_or(CHUNK).min(CHUNK);
                        match source.read(buf.get_mut(..want).unwrap_or_default()) {
                            Ok(0) => break 'run "the file changed while it was sent".into(),
                            Ok(n) => {
                                for f in frame::data(buf.get(..n).unwrap_or_default()) {
                                    media.send_data(&f, now);
                                }
                                done_bytes = done_bytes.saturating_add(n as u64);
                                last_activity = now;
                            }
                            Err(e) => break 'run format!("cannot read the file: {e}"),
                        }
                    }
                    media.flush();
                }
                match machine.outcome() {
                    transfer::Outcome::Done => break "sent".into(),
                    transfer::Outcome::Cancelled => break "the receiver declined".into(),
                    transfer::Outcome::Failed(why) => break why.clone(),
                    transfer::Outcome::Running => {}
                }
            }
            Side::Receive { machine, part, .. } => match machine.outcome().clone() {
                transfer::Outcome::Done => {
                    if let Some((path, file)) = part.take() {
                        let _ = file.sync_all();
                        drop(file);
                        let name = path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .and_then(|n| n.strip_suffix(".part"))
                            .map(str::to_string)
                            .unwrap_or_else(|| "file".into());
                        let dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
                        match publish(&path, &dir, &name) {
                            Ok(target) => {
                                let _ = events.send(FromFile::Saved(id, target));
                            }
                            Err(e) => break format!("cannot save the file: {e}"),
                        }
                    }
                    let _ = events.send(FromFile::Progress(id, size, size));
                    // The sender confirms and hangs up; we wait briefly for that.
                    let until = now_ms() + 5_000;
                    while now_ms() < until {
                        match rx.recv_timeout(Duration::from_millis(20)) {
                            Ok(ToFile::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                            _ => {
                                media.poll(now_ms());
                            }
                        }
                    }
                    break "received".into();
                }
                transfer::Outcome::Cancelled => break "the sender stopped".into(),
                transfer::Outcome::Failed(why) => break why,
                transfer::Outcome::Running => {}
            },
        }
        if done_bytes > 0 && now.saturating_sub(last_progress) >= PROGRESS_EVERY_MS {
            last_progress = now;
            let _ = events.send(FromFile::Progress(id, done_bytes, size));
        }
        let waited = now.saturating_sub(last_activity);
        let transferring = done_bytes > 0;
        if (transferring && waited > STALL_TIMEOUT_MS)
            || (!transferring && now.saturating_sub(begun) > DECISION_TIMEOUT_MS)
        {
            break "the transfer stalled".into();
        }
        std::thread::sleep(Duration::from_millis(2));
    };
    // An incomplete download is removed.
    if let Side::Receive {
        part: Some((path, file)),
        ..
    } = side
    {
        drop(file);
        let _ = std::fs::remove_file(path);
    }
    media.stop(now_ms());
    why
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offered_names_become_plain_file_names() {
        assert_eq!(safe_name("../../etc/passwd"), "passwd");
        assert_eq!(safe_name("C:\\Users\\x\\Bericht.pdf"), "Bericht.pdf");
        assert_eq!(safe_name(".bashrc"), "bashrc");
        assert_eq!(safe_name("a\u{0}b\nc.txt"), "abc.txt");
        assert_eq!(safe_name(".."), "file");
        assert_eq!(safe_name(""), "file");
        assert!(safe_name(&"x".repeat(500)).len() <= 200);
        // Bidirectional overrides and zero-width characters are taken out.
        assert_eq!(safe_name("x\u{202E}fdp.exe"), "xfdp.exe");
        // Windows devices and the names Windows changes silently.
        for device in [
            "NUL",
            "con",
            "COM1.txt",
            "lpt9.tar.gz",
            "Aux .log",
            "COM¹",
            "CONIN$",
        ] {
            assert_eq!(safe_name(device), format!("_{device}"), "{device}");
        }
        assert_eq!(safe_name("report.pdf. . "), "report.pdf");
        assert_eq!(safe_name("..."), "file");
        for plain in ["CONSOLE.txt", "COM10", "nul-ish", "LPT"] {
            assert_eq!(safe_name(plain), plain, "{plain}");
        }
        assert_eq!(safe_name("a\u{200B}b\u{2066}c\u{FEFF}.txt"), "abc.txt");
    }

    #[cfg(unix)]
    #[test]
    fn existing_files_are_never_overwritten() {
        let dir = std::env::temp_dir().join(format!("cs-ft-{}", now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), b"x").unwrap();
        // The part file is new and private.
        let (part, mut f) = create_private(&dir, "a.txt.part").unwrap();
        f.write_all(b"new").unwrap();
        drop(f);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&part).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let (again, _) = create_private(&dir, "a.txt.part").unwrap();
        assert_eq!(again, dir.join("a.txt (2).part"));
        // Publishing takes the next free name and leaves the old file alone.
        let target = publish(&part, &dir, "a.txt").unwrap();
        assert_eq!(target, dir.join("a (2).txt"));
        assert_eq!(std::fs::read(dir.join("a.txt")).unwrap(), b"x");
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        assert!(!part.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn oversized_files_are_refused() {
        let dir = std::env::temp_dir();
        assert!(fits(&dir, MAX_RECEIVE_BYTES + 1).is_err());
        assert!(fits(&dir, u64::MAX).is_err());
        assert!(fits(&dir, 1).is_ok());
    }
}
