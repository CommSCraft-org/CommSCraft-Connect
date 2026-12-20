//! Received video in two sandboxed processes (issue #315, owner decision of 2026-12-03): a
//! **decoder** that may use the GPU but has no window and no socket, and a **window** that
//! shows the pictures over Wayland but has no GPU and no decoder. Pictures go from one to the
//! other as file descriptors – DMA-BUFs from VA-API without copying, sealed memfds for pictures
//! decoded on the CPU – over a `commscraft-helper-ipc` channel; the window hands each GPU picture
//! back when the compositor is done with it. Wayland only (owner decision of 2026-12-03).
//!
//! ```text
//! client ──VideoUnit──▶ decoder ──Frame (fds)──▶ window ──▶ compositor
//!                                 ◀──FrameRelease──
//! ```
//!
//! A shared screen (function 43) has no decoder: the client sends its pictures to a window
//! directly. Messages for the user go as lines over the decoder's standard error and the
//! window's standard output.

use std::collections::HashMap;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::Arc;
use std::time::Duration;

use commscraft_helper_ipc::{Channel, FrameInfo, Message, Plane};
use commscraft_video_ffmpeg as vf;
use commscraft_video_wayland::{Error as WindowError, Frame, Plane as WPlane, Window};

/// DRM fourcc XRGB8888 (`XR24`): the format of pictures from the CPU (BGRX bytes in memory).
pub const XRGB8888: u32 = u32::from_le_bytes(*b"XR24");
/// GPU pictures the decoder lends out at most (it skips pictures beyond: its surfaces are few).
const MAX_LENT: usize = 4;
/// How often the window follows the user while no picture comes.
const IDLE: Duration = Duration::from_millis(50);

/// This process's end of a channel on standard input or output (a duplicate of the descriptor).
fn channel_on(fd: std::os::fd::BorrowedFd<'_>) -> Option<Channel> {
    fd.try_clone_to_owned().ok().map(Channel::from_fd)
}

/// Messages received by a thread of their own into a bounded queue.
fn receive(channel: Arc<Channel>, bound: usize) -> Receiver<Message> {
    let (tx, rx) = std::sync::mpsc::sync_channel(bound);
    std::thread::spawn(move || {
        while let Ok(m) = channel.recv() {
            if tx.send(m).is_err() {
                return;
            }
        }
    });
    rx
}

/// An I420 picture as BGRX of the same size (BT.601 limited range), for the window's
/// shared-memory buffer. `None` for a picture whose data does not fit its size.
pub fn bgrx_of_i420(p: &vf::Picture) -> Option<Vec<u8>> {
    let (w, h) = (p.width as usize, p.height as usize);
    if w == 0 || h == 0 || p.data.len() < vf::Picture::i420_len(p.width, p.height) {
        return None;
    }
    let (y_plane, rest) = p.data.split_at(w * h);
    let (cw, ch) = (w.div_ceil(2), h.div_ceil(2));
    let (u_plane, v_plane) = rest.split_at(cw * ch);
    let mut out = Vec::with_capacity(w * h * 4);
    for y in 0..h {
        for x in 0..w {
            let c = (y / 2) * cw + x / 2;
            let yv = i32::from(*y_plane.get(y * w + x).unwrap_or(&16)) - 16;
            let u = i32::from(*u_plane.get(c).unwrap_or(&128)) - 128;
            let v = i32::from(*v_plane.get(c).unwrap_or(&128)) - 128;
            let r = (298 * yv + 409 * v + 128) >> 8;
            let g = (298 * yv - 100 * u - 208 * v + 128) >> 8;
            let b = (298 * yv + 516 * u + 128) >> 8;
            out.extend_from_slice(&[
                b.clamp(0, 255) as u8,
                g.clamp(0, 255) as u8,
                r.clamp(0, 255) as u8,
                0,
            ]);
        }
    }
    Some(out)
}

/// A CPU picture as a frame message: BGRX in a sealed memfd (not sealed against writing: the
/// window only reads it, with `pread`).
pub fn cpu_frame(id: u32, width: u32, height: u32, bgrx: &[u8]) -> Option<Message> {
    let stride = width.checked_mul(4)?;
    if bgrx.len() != stride as usize * height as usize {
        return None;
    }
    let fd = commscraft_helper_ipc::sealed_memfd("commscraft-picture", bgrx, false).ok()?;
    Some(Message::Frame(
        FrameInfo {
            id,
            width,
            height,
            fourcc: XRGB8888,
            modifier: 0,
            planes: vec![Plane {
                fd: 0,
                offset: 0,
                stride,
            }],
        },
        vec![fd],
    ))
}

/// The decoder helper: access units in on standard input, pictures out on standard output,
/// messages on standard error. `gpu`: decode on the GPU and lend its surfaces as DMA-BUFs.
pub fn decode_main(gpu: bool, codec: vf::VideoCodec) -> i32 {
    let (Some(input), Some(output)) = (
        channel_on(std::io::stdin().as_fd()),
        channel_on(std::io::stdout().as_fd()),
    ) else {
        eprintln!("video decoder: no channels");
        return 2;
    };
    let output = Arc::new(output);
    let units = receive(Arc::new(input), 2);
    let releases = receive(Arc::clone(&output), 16);
    let mut decoder = match vf::init().and_then(|()| vf::Decoder::for_codec(codec, gpu)) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("no video decoder: {e:?}");
            return 2;
        }
    };
    // Surfaces lent to the window, by picture ID, until it hands them back.
    let mut lent: HashMap<u32, vf::DmaBuf> = HashMap::new();
    let mut next_id: u32 = 0;
    let mut size = (0, 0);
    loop {
        while let Ok(m) = releases.try_recv() {
            if let Message::FrameRelease { id } = m {
                lent.remove(&id);
            }
        }
        let unit = match units.recv_timeout(IDLE) {
            Ok(Message::VideoUnit(u)) => u,
            Ok(Message::Close) | Err(RecvTimeoutError::Disconnected) => return 0,
            Ok(_) | Err(RecvTimeoutError::Timeout) => continue,
        };
        let decoded = if gpu {
            decoder.decode_to_surfaces(&unit)
        } else {
            decoder
                .decode(&unit)
                .map(|p| p.into_iter().map(vf::Decoded::Picture).collect())
        };
        let Ok(decoded) = decoded else {
            continue;
        };
        for d in decoded {
            let (w, h) = match &d {
                vf::Decoded::Surface(s) => (s.width, s.height),
                vf::Decoded::Picture(p) => (p.width, p.height),
            };
            if size == (0, 0) {
                eprintln!(
                    "receiving video {w}x{h}, decoded on the {}",
                    match &d {
                        vf::Decoded::Surface(_) => "GPU, shown directly",
                        vf::Decoded::Picture(_) if decoder.backend() == vf::Backend::Vaapi =>
                            "GPU, copied back",
                        vf::Decoded::Picture(_) => "CPU",
                    }
                );
            } else if size != (w, h) {
                eprintln!("the video is now {w}x{h}");
            }
            size = (w, h);
            next_id = next_id.wrapping_add(1);
            let sent = match d {
                vf::Decoded::Surface(s) => {
                    if lent.len() >= MAX_LENT {
                        // The window is behind: this picture is skipped.
                        continue;
                    }
                    let fds: Vec<OwnedFd> = s
                        .planes
                        .iter()
                        .filter_map(|p| p.fd.try_clone().ok())
                        .collect();
                    if fds.len() != s.planes.len() {
                        continue;
                    }
                    let planes = (0u8..)
                        .zip(&s.planes)
                        .map(|(i, p)| Plane {
                            fd: i,
                            offset: p.offset,
                            stride: p.stride,
                        })
                        .collect();
                    let m = Message::Frame(
                        FrameInfo {
                            id: next_id,
                            width: s.width,
                            height: s.height,
                            fourcc: s.fourcc,
                            modifier: s.modifier,
                            planes,
                        },
                        fds,
                    );
                    lent.insert(next_id, s);
                    output.send(&m)
                }
                vf::Decoded::Picture(p) => {
                    match bgrx_of_i420(&p).and_then(|b| cpu_frame(next_id, p.width, p.height, &b)) {
                        Some(m) => output.send(&m),
                        None => continue,
                    }
                }
            };
            if sent.is_err() {
                // The window is gone (closed by the user, or failed): nothing more to show.
                return 0;
            }
        }
    }
}

/// What the window holds of a GPU picture while the compositor uses it; dropping it hands the
/// picture back to the decoder.
struct Lent {
    id: u32,
    back: Arc<Channel>,
    _fds: Vec<OwnedFd>,
}

impl Drop for Lent {
    fn drop(&mut self) {
        let _ = self.back.send(&Message::FrameRelease { id: self.id });
    }
}

/// The window helper: pictures in on standard input (from the decoder, or the client for a
/// shared screen), messages on standard output. `compositor`: the connection made before the
/// sandbox (afterwards no socket can be opened).
pub fn present_main(compositor: commscraft_video_wayland::WaylandConnection, title: &str) -> i32 {
    let Some(input) = channel_on(std::io::stdin().as_fd()) else {
        println!("video window: no channel");
        return 2;
    };
    let input = Arc::new(input);
    let frames = receive(Arc::clone(&input), 2);
    let mut compositor = Some(compositor);
    let mut window: Option<Window> = None;
    let mut closed = false;
    loop {
        let (info, fds) = match frames.recv_timeout(IDLE) {
            Ok(Message::Frame(info, fds)) => (info, fds),
            Ok(Message::Close) | Err(RecvTimeoutError::Disconnected) => return 0,
            Ok(_) => continue,
            Err(RecvTimeoutError::Timeout) => {
                if let Some(w) = window.as_mut().filter(|_| !closed) {
                    if w.idle() == Err(WindowError::Closed) {
                        closed = true;
                    }
                }
                if closed {
                    return 0;
                }
                continue;
            }
        };
        if window.is_none() {
            let Some(c) = compositor.take() else {
                return 2;
            };
            match Window::open_on(c, title) {
                Ok(w) => window = Some(w),
                Err(e) => {
                    println!("no video window: {e:?}");
                    return 2;
                }
            }
        }
        let Some(w) = window.as_mut() else {
            return 2;
        };
        let shown = if info.fourcc == XRGB8888 && info.modifier == 0 && fds.len() == 1 {
            // A CPU picture: read it (never mapped) and show it through shared memory.
            let len = info.width as usize * info.height as usize * 4;
            let stride_ok = info
                .planes
                .first()
                .is_some_and(|p| p.stride == info.width * 4);
            match fds.first().filter(|_| stride_ok) {
                Some(fd) => match commscraft_helper_ipc::read_sealed(fd, len) {
                    Ok(bgrx) => w.show_pixels(info.width, info.height, &bgrx).map(|_| ()),
                    Err(_) => continue,
                },
                None => continue,
            }
        } else {
            show_lent(w, info, fds, &input)
        };
        match shown {
            Ok(()) => {}
            Err(WindowError::Closed) => return 0,
            Err(e) => {
                // The caller starts the video again on the CPU path.
                println!("no direct video window: {e:?}");
                return 2;
            }
        }
    }
}

/// Shows a GPU picture without copying; it goes back to the decoder once the compositor is done.
fn show_lent(
    w: &mut Window,
    info: FrameInfo,
    fds: Vec<OwnedFd>,
    back: &Arc<Channel>,
) -> Result<(), WindowError> {
    // The memory's inode tells whether the window knows this buffer already.
    let key = fds
        .first()
        .and_then(|fd| fd.try_clone().ok())
        .and_then(|fd| std::fs::File::from(fd).metadata().ok())
        .map(|m| m.ino())
        .ok_or(WindowError::Unsupported)?;
    let planes: Vec<WPlane<'_>> = info
        .planes
        .iter()
        .filter_map(|p| {
            fds.get(usize::from(p.fd)).map(|fd| WPlane {
                fd: fd.as_fd(),
                offset: p.offset,
                stride: p.stride,
            })
        })
        .collect();
    if planes.len() != info.planes.len() {
        return Err(WindowError::Unsupported);
    }
    let frame = Frame {
        width: info.width,
        height: info.height,
        fourcc: info.fourcc,
        modifier: info.modifier,
        planes: &planes,
        key,
    };
    let fd_copies: Vec<OwnedFd> = fds.iter().filter_map(|f| f.try_clone().ok()).collect();
    let lent = Lent {
        id: info.id,
        back: Arc::clone(back),
        _fds: fd_copies,
    };
    w.show(&frame, Box::new(lent))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// I420 to BGRX (BT.601 limited range): black, white, red; a picture too short is refused.
    #[test]
    fn i420_becomes_bgrx() {
        let solid = |y: u8, u: u8, v: u8| vf::Picture {
            width: 4,
            height: 2,
            data: [vec![y; 8], vec![u; 2], vec![v; 2]].concat(),
        };
        let px = |p: &vf::Picture| bgrx_of_i420(p).unwrap()[..4].to_vec();
        assert_eq!(px(&solid(16, 128, 128)), [0, 0, 0, 0]);
        assert_eq!(px(&solid(235, 128, 128)), [255, 255, 255, 0]);
        let red = px(&solid(82, 90, 240));
        assert!(red[2] > 240 && red[1] < 10 && red[0] < 10, "{red:?}");
        assert_eq!(bgrx_of_i420(&solid(16, 128, 128)).unwrap().len(), 4 * 2 * 4);
        let short = vf::Picture {
            width: 4,
            height: 2,
            data: vec![0; 5],
        };
        assert!(bgrx_of_i420(&short).is_none());
    }

    /// A CPU picture goes to the window as a sealed memfd and arrives the same; a buffer that
    /// does not fit its size is not sent.
    #[test]
    fn a_cpu_picture_crosses_the_channel() {
        let (a, b) = Channel::pair().unwrap();
        let bgrx: Vec<u8> = (0..(8 * 2 * 4)).map(|i| i as u8).collect();
        a.send(&cpu_frame(5, 8, 2, &bgrx).unwrap()).unwrap();
        match b.recv().unwrap() {
            Message::Frame(info, fds) => {
                assert_eq!((info.id, info.width, info.height), (5, 8, 2));
                assert_eq!(info.fourcc, XRGB8888);
                let got = commscraft_helper_ipc::read_sealed(&fds[0], bgrx.len()).unwrap();
                assert_eq!(got, bgrx);
            }
            other => panic!("{other:?}"),
        }
        assert!(cpu_frame(1, 8, 2, &bgrx[..10]).is_none());
    }
}
