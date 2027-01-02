//! Capturing the own screen for sharing it (function 43): the desktop's ScreenCast portal
//! (`org.freedesktop.portal.ScreenCast`, XDG Desktop Portal) lets the user pick a screen or a
//! window in the desktop's own dialog and hands over a PipeWire stream; this crate reads its
//! frames. Adapter crate: D-Bus through `ashpd` (zbus 6), PipeWire through `pipewire` (the FFI
//! stays in pipewire-rs; this crate has no `unsafe`).
//!
//! The camera goes the same way (issue #257): the Camera portal hands over a PipeWire remote
//! with the cameras the user allowed, so the Flatpak needs no access to `/dev/video*`.
//!
//! For a share the viewer may control, the RemoteDesktop portal
//! (`org.freedesktop.portal.RemoteDesktop`) opens the session instead and the ScreenCast source
//! is chosen on it: one dialog picks the screen and allows keyboard and pointer, and the
//! pointer can be put on the shared stream ([`Remote`]).
//!
//! Security by design: nothing is captured without the user's choice in the portal dialog; the
//! portal session ends with [`Capture`]; frames go through a bounded channel (a slow encoder
//! drops frames instead of piling them up); sizes are checked against [`MAX_SIDE`].

#![warn(missing_docs)]

use std::os::fd::OwnedFd;
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};

use pipewire as pw;
use pw::spa;

/// Largest frame side taken (design: 8K).
pub const MAX_SIDE: u32 = 7680;
/// Frames waiting for the encoder at most.
const QUEUE: usize = 2;

/// The pixel layout of a frame: 4-byte RGB (screens), YUYV 4:2:2 with 2 bytes per pixel
/// (cameras).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pixels {
    /// B, G, R and an unused byte.
    Bgrx,
    /// R, G, B and an unused byte.
    Rgbx,
    /// B, G, R, alpha.
    Bgra,
    /// R, G, B, alpha.
    Rgba,
    /// YUYV 4:2:2.
    Yuy2,
}

impl Pixels {
    /// Bytes per pixel.
    pub fn bytes(self) -> u32 {
        match self {
            Pixels::Yuy2 => 2,
            _ => 4,
        }
    }
}

/// What a stream is asked for: a screen (4-byte RGB, any size) or a camera (YUYV at a size
/// and rate).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Want {
    /// A screen or window, as the portal gives it.
    Screen,
    /// A camera, asked for this size and rate.
    Camera {
        /// Width in pixels.
        width: u32,
        /// Height in pixels.
        height: u32,
        /// Frames per second.
        fps: u32,
    },
}

/// One captured frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// Bytes per row.
    pub stride: u32,
    /// The pixel layout.
    pub pixels: Pixels,
    /// The pixels, `stride` bytes per row.
    pub data: Vec<u8>,
}

/// Why a capture could not be started.
#[derive(Debug)]
pub enum Error {
    /// The portal is missing or refused (the user cancelled the dialog).
    Portal(String),
    /// PipeWire failed (its error text).
    PipeWire(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Portal(e) => write!(f, "desktop portal: {e}"),
            Error::PipeWire(e) => write!(f, "PipeWire: {e}"),
        }
    }
}

/// What the desktop's dialog offers to share.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pick {
    /// A screen (monitor) only.
    Screen,
    /// A screen or a single window.
    ScreenOrWindow,
    /// A single window only, never a screen: a meeting whose application sharing MCU reports
    /// `singleApplication` ([MS-CONFAS] v20250520 §3.3.5.7.3, p. 26: clients "MUST NOT initiate
    /// a sharing session to share the desktop").
    Window,
}

impl Pick {
    /// The portal's source types for this pick.
    fn sources(self) -> ashpd::desktop::screencast::SourceType {
        use ashpd::desktop::screencast::SourceType;
        match self {
            Pick::Screen => SourceType::MONITOR,
            Pick::ScreenOrWindow => SourceType::MONITOR | SourceType::WINDOW,
            Pick::Window => SourceType::WINDOW,
        }
    }

    /// Whether the stream the portal chose fits this pick. A portal that names no source type
    /// (an older portal) had only window sources to offer for [`Pick::Window`] (inference: the
    /// dialog lists only the types asked for); one that names a screen for it is refused.
    fn accepts(self, chosen: Option<ashpd::desktop::screencast::SourceType>) -> bool {
        use ashpd::desktop::screencast::SourceType;
        match (self, chosen) {
            (Pick::Window, Some(t)) => t == SourceType::WINDOW,
            _ => true,
        }
    }
}

/// The stream's source type checked against the pick (fail closed for [`Pick::Window`]).
fn check_pick(
    pick: Pick,
    chosen: Option<ashpd::desktop::screencast::SourceType>,
) -> Result<(), Error> {
    if pick.accepts(chosen) {
        Ok(())
    } else {
        Err(Error::Portal(
            "a screen was chosen, but only a single window may be shared here".into(),
        ))
    }
}

/// What to capture.
pub enum Source {
    /// A stream the portal handed over: its PipeWire remote and node.
    Portal {
        /// The PipeWire remote.
        remote: OwnedFd,
        /// The stream's node.
        node: u32,
    },
    /// A node of the user's PipeWire session (tests: a video test source).
    Node(u32),
    /// A portal's PipeWire remote; the stream goes to the camera whose V4L2 device is given
    /// (looked up in the remote's registry by `api.v4l2.path`), else the session manager links
    /// it to its default node (the Camera portal's remote shows only the allowed cameras).
    Remote(OwnedFd, Option<String>),
}

/// A running capture; dropping it stops the stream (and ends the portal session it holds).
pub struct Capture {
    /// The captured frames (bounded: frames are dropped rather than queued without limit).
    pub frames: Receiver<Frame>,
    /// Stops the PipeWire thread; none for the second half of [`Capture::split`].
    stop: Option<pw::channel::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
    _portal: Option<PortalSession>,
    remote: Option<Remote>,
    /// A half of [`Capture::split`]: the routing ends with the last half.
    _alive: Option<std::sync::Arc<()>>,
}

/// Keyboard and pointer on the user's desktop through the RemoteDesktop portal, for the
/// stream of the same session (a share the viewer may control). Every call waits for the
/// portal; errors are reported and leave the session as it is.
pub struct Remote {
    proxy: ashpd::desktop::remote_desktop::RemoteDesktop,
    session: ashpd::desktop::Session<ashpd::desktop::remote_desktop::RemoteDesktop>,
    /// The stream's node (NotifyPointerMotionAbsolute addresses it) and its size in the
    /// stream's logical coordinates, when the portal names it.
    node: u32,
    size: Option<(f64, f64)>,
    keyboard: bool,
    pointer: bool,
}

impl Remote {
    /// Whether the user allowed the keyboard and the pointer.
    pub fn devices(&self) -> (bool, bool) {
        (self.keyboard, self.pointer)
    }

    /// The pointer to a point of the stream, as fractions of its size; `frame` is the
    /// frame's size, used when the portal did not name the stream's size.
    pub fn pointer_to(&self, x: f64, y: f64, frame: (u32, u32)) -> Result<(), Error> {
        if !self.pointer {
            return Ok(());
        }
        let (w, h) = self
            .size
            .unwrap_or((f64::from(frame.0), f64::from(frame.1)));
        let (x, y) = (x.clamp(0.0, 1.0) * w, y.clamp(0.0, 1.0) * h);
        futures_lite::future::block_on(self.proxy.notify_pointer_motion_absolute(
            &self.session,
            self.node,
            x,
            y,
            Default::default(),
        ))
        .map_err(|e| Error::Portal(e.to_string()))
    }

    /// A pointer button (evdev code) pressed or released.
    pub fn button(&self, code: i32, down: bool) -> Result<(), Error> {
        if !self.pointer {
            return Ok(());
        }
        futures_lite::future::block_on(self.proxy.notify_pointer_button(
            &self.session,
            code,
            state(down),
            Default::default(),
        ))
        .map_err(|e| Error::Portal(e.to_string()))
    }

    /// Wheel notches (positive down or right).
    pub fn axis(&self, vertical: bool, steps: i32) -> Result<(), Error> {
        use ashpd::desktop::remote_desktop::Axis;
        if !self.pointer {
            return Ok(());
        }
        let axis = if vertical {
            Axis::Vertical
        } else {
            Axis::Horizontal
        };
        futures_lite::future::block_on(self.proxy.notify_pointer_axis_discrete(
            &self.session,
            axis,
            steps,
            Default::default(),
        ))
        .map_err(|e| Error::Portal(e.to_string()))
    }

    /// A key (evdev code) pressed or released.
    pub fn key(&self, code: i32, down: bool) -> Result<(), Error> {
        if !self.keyboard {
            return Ok(());
        }
        futures_lite::future::block_on(self.proxy.notify_keyboard_keycode(
            &self.session,
            code,
            state(down),
            Default::default(),
        ))
        .map_err(|e| Error::Portal(e.to_string()))
    }

    /// A character (keysym) pressed or released.
    pub fn keysym(&self, sym: i32, down: bool) -> Result<(), Error> {
        if !self.keyboard {
            return Ok(());
        }
        futures_lite::future::block_on(self.proxy.notify_keyboard_keysym(
            &self.session,
            sym,
            state(down),
            Default::default(),
        ))
        .map_err(|e| Error::Portal(e.to_string()))
    }
}

fn state(down: bool) -> ashpd::desktop::remote_desktop::KeyState {
    use ashpd::desktop::remote_desktop::KeyState;
    if down {
        KeyState::Pressed
    } else {
        KeyState::Released
    }
}

impl Capture {
    /// Keyboard and pointer of the session, for a share started with
    /// [`start_remote_portal`].
    pub fn remote(&self) -> Option<&Remote> {
        self.remote.as_ref()
    }

    /// Splits the frames between two consumers of one share (video-based screen sharing that
    /// turns into RDP when the viewer gets control, as the Windows client does it, observed in
    /// the lab): the first frame goes to both, later ones to the second half until
    /// [`Switch::to_first`], then to the first half only, starting with the last frame the
    /// second half got. The first half has the session's input ([`Capture::remote`]); the
    /// capture itself ends when both halves are gone, so either may end first.
    pub fn split(mut self) -> (Capture, Capture, Switch) {
        let (dummy_tx, dummy_rx) = std::sync::mpsc::sync_channel::<Frame>(1);
        drop(dummy_tx);
        let source = std::mem::replace(&mut self.frames, dummy_rx);
        let remote = self.remote.take();
        let (first_tx, first_rx) = std::sync::mpsc::sync_channel::<Frame>(QUEUE);
        let (second_tx, second_rx) = std::sync::mpsc::sync_channel::<Frame>(QUEUE);
        let switch = Switch::default();
        let flag = switch.first.clone();
        let alive = std::sync::Arc::new(());
        let half = |frames, remote| Capture {
            frames,
            stop: None,
            thread: None,
            _portal: None,
            remote,
            _alive: Some(alive.clone()),
        };
        let first = half(first_rx, remote);
        let second = half(second_rx, None);
        let owner = self;
        let _ = std::thread::Builder::new()
            .name("capture-split".into())
            .spawn(move || {
                route(&source, &first_tx, &second_tx, &flag, &alive);
                // The last half is gone: the capture ends.
                drop(owner);
            });
        (first, second, switch)
    }
}

/// Where the frames of a [`Capture::split`] go.
#[derive(Debug, Clone, Default)]
pub struct Switch {
    first: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Switch {
    /// From now on every frame goes to the first half.
    pub fn to_first(&self) {
        self.first.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether the frames go to the first half.
    pub fn is_first(&self) -> bool {
        self.first.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Puts a frame into a bounded queue; a full queue or a half that is gone drops it (as the
/// capture does).
fn offer(tx: &SyncSender<Frame>, f: Frame) {
    let _ = tx.try_send(f);
}

/// The routing of [`Capture::split`] until the capture ends or both halves are gone (only the
/// routing holds `alive` then).
fn route(
    source: &Receiver<Frame>,
    first: &SyncSender<Frame>,
    second: &SyncSender<Frame>,
    to_first: &std::sync::atomic::AtomicBool,
    alive: &std::sync::Arc<()>,
) {
    use std::sync::mpsc::RecvTimeoutError;
    let mut started = false;
    let mut switched = false;
    // The last frame the second half got: the first half starts with it after the switch, as
    // the screen may not change for a while.
    let mut last: Option<Frame> = None;
    while std::sync::Arc::strong_count(alive) > 1 {
        if !switched && to_first.load(std::sync::atomic::Ordering::SeqCst) {
            switched = true;
            if let Some(f) = last.take() {
                offer(first, f);
            }
        }
        let f = match source.recv_timeout(std::time::Duration::from_millis(50)) {
            Ok(f) => f,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        if !started {
            started = true;
            offer(first, f.clone());
            if !switched {
                last = Some(f.clone());
                offer(second, f);
            }
        } else if switched {
            offer(first, f);
        } else {
            last = Some(f.clone());
            offer(second, f);
        }
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        if let Some(stop) = &self.stop {
            let _ = stop.send(());
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Keeps the portal session (and its connection) alive while capturing.
enum PortalSession {
    Screen {
        _proxy: ashpd::desktop::screencast::Screencast,
        _session: ashpd::desktop::Session<ashpd::desktop::screencast::Screencast>,
    },
    Camera {
        _proxy: ashpd::desktop::camera::Camera,
    },
}

/// Whether the desktop's Camera portal reports a camera (false without portal).
pub fn camera_present() -> bool {
    futures_lite::future::block_on(async {
        match ashpd::desktop::camera::Camera::new().await {
            Ok(c) => c.is_present().await.unwrap_or(false),
            Err(_) => false,
        }
    })
}

/// Asks the desktop for access to the cameras (the Camera portal; the desktop may ask the user
/// once and remembers the answer) – at program start, so that a video call finds the camera
/// ready. `Ok(false)`: no camera.
pub fn request_camera_access() -> Result<bool, Error> {
    use ashpd::desktop::camera::{Camera, CameraAccessOptions};
    futures_lite::future::block_on(async {
        let p = |e: ashpd::Error| Error::Portal(e.to_string());
        let proxy = Camera::new().await.map_err(p)?;
        if !proxy.is_present().await.map_err(p)? {
            return Ok(false);
        }
        proxy
            .request_access(CameraAccessOptions::default())
            .await
            .map_err(p)?
            .response()
            .map_err(p)?;
        Ok(true)
    })
}

/// Asks the desktop for the camera (the Camera portal; the desktop may ask the user once) and
/// starts reading it as YUYV at the given size and rate – the camera of the V4L2 device
/// `device` when given (`/dev/videoN`), else the default one.
pub fn start_camera_portal(
    width: u32,
    height: u32,
    fps: u32,
    device: Option<&str>,
) -> Result<Capture, Error> {
    use ashpd::desktop::camera::{Camera, CameraAccessOptions, OpenPipeWireRemoteOptions};
    let (proxy, remote) = futures_lite::future::block_on(async {
        let p = |e: ashpd::Error| Error::Portal(e.to_string());
        let proxy = Camera::new().await.map_err(p)?;
        if !proxy.is_present().await.map_err(p)? {
            return Err(Error::Portal("no camera".into()));
        }
        proxy
            .request_access(CameraAccessOptions::default())
            .await
            .map_err(p)?
            .response()
            .map_err(p)?;
        let remote = proxy
            .open_pipe_wire_remote(OpenPipeWireRemoteOptions::default())
            .await
            .map_err(p)?;
        Ok::<_, Error>((proxy, remote))
    })?;
    let device = device
        .filter(|d| d.starts_with("/dev/video") && d.len() <= 32 && !d.contains(".."))
        .map(str::to_string);
    let mut c = start_with(
        Source::Remote(remote, device),
        Want::Camera { width, height, fps },
    )?;
    c._portal = Some(PortalSession::Camera { _proxy: proxy });
    Ok(c)
}

/// Asks the desktop for what `pick` allows – a screen, a window or either (its own dialog) –
/// and starts reading it.
pub fn start_portal(pick: Pick) -> Result<Capture, Error> {
    use ashpd::desktop::screencast::{
        CursorMode, OpenPipeWireRemoteOptions, Screencast, SelectSourcesOptions, StartCastOptions,
    };
    let (proxy, session, remote, node) = futures_lite::future::block_on(async {
        let p = |e: ashpd::Error| Error::Portal(e.to_string());
        let proxy = Screencast::new().await.map_err(p)?;
        let session = proxy.create_session(Default::default()).await.map_err(p)?;
        proxy
            .select_sources(
                &session,
                SelectSourcesOptions::default()
                    .set_cursor_mode(CursorMode::EMBEDDED)
                    .set_sources(pick.sources())
                    .set_multiple(false),
            )
            .await
            .map_err(p)?
            .response()
            .map_err(p)?;
        let streams = proxy
            .start(&session, None, StartCastOptions::default())
            .await
            .map_err(p)?
            .response()
            .map_err(p)?;
        let stream = streams
            .streams()
            .first()
            .ok_or_else(|| Error::Portal("no stream chosen".into()))?;
        check_pick(pick, stream.source_type())?;
        let node = stream.pipe_wire_node_id();
        let remote = proxy
            .open_pipe_wire_remote(&session, OpenPipeWireRemoteOptions::default())
            .await
            .map_err(p)?;
        Ok::<_, Error>((proxy, session, remote, node))
    })?;
    let mut c = start(Source::Portal { remote, node })?;
    c._portal = Some(PortalSession::Screen {
        _proxy: proxy,
        _session: session,
    });
    Ok(c)
}

/// Asks the desktop for what `pick` allows and for keyboard and pointer (the RemoteDesktop
/// portal with the ScreenCast source on its session: one dialog) and starts reading it; the
/// capture carries the [`Remote`] for the viewer's input.
pub fn start_remote_portal(pick: Pick) -> Result<Capture, Error> {
    use ashpd::desktop::remote_desktop::{DeviceType, RemoteDesktop, SelectDevicesOptions};
    use ashpd::desktop::screencast::{
        CursorMode, OpenPipeWireRemoteOptions, Screencast, SelectSourcesOptions,
    };
    let (proxy, session, remote, node, size, devices) = futures_lite::future::block_on(async {
        let p = |e: ashpd::Error| Error::Portal(e.to_string());
        let proxy = RemoteDesktop::new().await.map_err(p)?;
        let screencast = Screencast::new().await.map_err(p)?;
        let session = proxy.create_session(Default::default()).await.map_err(p)?;
        proxy
            .select_devices(
                &session,
                SelectDevicesOptions::default()
                    .set_devices(DeviceType::KEYBOARD | DeviceType::POINTER),
            )
            .await
            .map_err(p)?
            .response()
            .map_err(p)?;
        screencast
            .select_sources(
                &session,
                SelectSourcesOptions::default()
                    .set_cursor_mode(CursorMode::EMBEDDED)
                    .set_sources(pick.sources())
                    .set_multiple(false),
            )
            .await
            .map_err(p)?
            .response()
            .map_err(p)?;
        let started = proxy
            .start(&session, None, Default::default())
            .await
            .map_err(p)?
            .response()
            .map_err(p)?;
        let stream = started
            .streams()
            .first()
            .ok_or_else(|| Error::Portal("no stream chosen".into()))?;
        check_pick(pick, stream.source_type())?;
        let node = stream.pipe_wire_node_id();
        let size = stream
            .size()
            .filter(|(w, h)| *w > 0 && *h > 0)
            .map(|(w, h)| (f64::from(w), f64::from(h)));
        let devices = started.devices();
        let remote = screencast
            .open_pipe_wire_remote(&session, OpenPipeWireRemoteOptions::default())
            .await
            .map_err(p)?;
        Ok::<_, Error>((proxy, session, remote, node, size, devices))
    })?;
    let mut c = start(Source::Portal { remote, node })?;
    c.remote = Some(Remote {
        proxy,
        session,
        node,
        size,
        keyboard: devices.contains(DeviceType::KEYBOARD),
        pointer: devices.contains(DeviceType::POINTER),
    });
    Ok(c)
}

/// Starts reading a PipeWire screen stream in a thread of its own.
pub fn start(source: Source) -> Result<Capture, Error> {
    start_with(source, Want::Screen)
}

/// Starts reading a PipeWire video stream (screen or camera) in a thread of its own.
pub fn start_with(source: Source, want: Want) -> Result<Capture, Error> {
    let (tx, frames) = std::sync::mpsc::sync_channel::<Frame>(QUEUE);
    let (stop, stop_rx) = pw::channel::channel::<()>();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), Error>>();
    let thread = std::thread::Builder::new()
        .name("screen-capture".into())
        .spawn(move || {
            if let Err(e) = run(source, want, tx, stop_rx, &ready_tx) {
                let _ = ready_tx.send(Err(e));
            }
        })
        .map_err(|e| Error::PipeWire(e.to_string()))?;
    match ready_rx.recv() {
        Ok(Ok(())) => Ok(Capture {
            frames,
            stop: Some(stop),
            thread: Some(thread),
            _portal: None,
            remote: None,
            _alive: None,
        }),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(Error::PipeWire("capture thread ended".into())),
    }
}

/// The format of the stream as negotiated.
#[derive(Default)]
struct Negotiated {
    info: spa::param::video::VideoInfoRaw,
    pixels: Option<Pixels>,
}

fn pixels_of(f: spa::param::video::VideoFormat) -> Option<Pixels> {
    use spa::param::video::VideoFormat as V;
    match f {
        V::BGRx => Some(Pixels::Bgrx),
        V::RGBx => Some(Pixels::Rgbx),
        V::BGRA => Some(Pixels::Bgra),
        V::RGBA => Some(Pixels::Rgba),
        V::YUY2 => Some(Pixels::Yuy2),
        _ => None,
    }
}

/// The node of the remote whose V4L2 device is `device` (a registry round trip; matched by
/// `object.path` `v4l2:<device>`).
fn v4l2_node(
    mainloop: &pw::main_loop::MainLoopRc,
    core: &pw::core::CoreRc,
    device: &str,
) -> Option<u32> {
    use std::cell::Cell;
    use std::rc::Rc;
    let registry = core.get_registry().ok()?;
    let found = Rc::new(Cell::new(None));
    let done = Rc::new(Cell::new(false));
    let pending = core.sync(0).ok()?;
    let (done1, loop1) = (done.clone(), mainloop.clone());
    let _core = core
        .add_listener_local()
        .done(move |id, seq| {
            if id == pw::core::PW_ID_CORE && seq == pending {
                done1.set(true);
                loop1.quit();
            }
        })
        .register();
    // The registry's global properties carry `object.path` (`v4l2:/dev/videoN`), the node's
    // full properties also `api.v4l2.path`.
    let (found1, device) = (found.clone(), device.to_string());
    let object_path = format!("v4l2:{device}");
    let _registry = registry
        .add_listener_local()
        .global(move |g| {
            let video = g.type_ == pw::types::ObjectType::Node
                && g.props.is_some_and(|p| {
                    p.get("media.class") == Some("Video/Source")
                        && (p.get("object.path") == Some(object_path.as_str())
                            || p.get("api.v4l2.path") == Some(device.as_str()))
                });
            if video && found1.get().is_none() {
                found1.set(Some(g.id));
            }
        })
        .register();
    while !done.get() {
        mainloop.run();
    }
    found.get()
}

fn run(
    source: Source,
    want: Want,
    tx: SyncSender<Frame>,
    stop: pw::channel::Receiver<()>,
    ready: &std::sync::mpsc::Sender<Result<(), Error>>,
) -> Result<(), Error> {
    let e = |x: pw::Error| Error::PipeWire(x.to_string());
    pw::init();
    let mainloop = pw::main_loop::MainLoopRc::new(None).map_err(e)?;
    let context = pw::context::ContextRc::new(&mainloop, None).map_err(e)?;
    let (core, target) = match source {
        Source::Portal { remote, node } => {
            (context.connect_fd_rc(remote, None).map_err(e)?, Some(node))
        }
        Source::Node(node) => (context.connect_rc(None).map_err(e)?, Some(node)),
        Source::Remote(remote, device) => {
            let core = context.connect_fd_rc(remote, None).map_err(e)?;
            let node = device.and_then(|d| v4l2_node(&mainloop, &core, &d));
            if std::env::var_os("COMMSCRAFT_VERBOSE").is_some() {
                eprintln!("camera node through the portal: {node:?}");
            }
            (core, node)
        }
    };
    let (category, role) = match want {
        Want::Screen => ("Capture", "Screen"),
        Want::Camera { .. } => ("Capture", "Camera"),
    };
    let stream = pw::stream::StreamBox::new(
        &core,
        "commscraft-screen",
        pw::properties::properties! {
            *pw::keys::MEDIA_TYPE => "Video",
            *pw::keys::MEDIA_CATEGORY => category,
            *pw::keys::MEDIA_ROLE => role,
        },
    )
    .map_err(e)?;
    let _listener = stream
        .add_local_listener_with_user_data(Negotiated::default())
        .param_changed(|stream, n, id, param| {
            let Some(param) = param else { return };
            if id != spa::param::ParamType::Format.as_raw() {
                return;
            }
            if n.info.parse(param).is_ok() {
                n.pixels = pixels_of(n.info.format());
                // Buffers we can map (memory or memfd): a camera node otherwise offers DMA-BUFs
                // we do not import, and the buffer negotiation fails.
                if let Some(b) = buffers_pod() {
                    if let Some(pod) = spa::pod::Pod::from_bytes(&b) {
                        let _ = stream.update_params(&mut [pod]);
                    }
                }
            }
        })
        .process(move |stream, n| {
            let Some(mut buffer) = stream.dequeue_buffer() else {
                return;
            };
            let (Some(pixels), size) = (n.pixels, n.info.size()) else {
                return;
            };
            let (w, h) = (size.width, size.height);
            if w == 0 || h == 0 || w > MAX_SIDE || h > MAX_SIDE {
                return;
            }
            let datas = buffer.datas_mut();
            let Some(d) = datas.first_mut() else { return };
            let chunk = d.chunk();
            let stride = u32::try_from(chunk.stride())
                .unwrap_or(0)
                .max(w * pixels.bytes());
            let offset = chunk.offset() as usize;
            let len = (stride as usize).saturating_mul(h as usize);
            let Some(bytes) = d
                .data()
                .and_then(|b| b.get(offset..offset.saturating_add(len)))
            else {
                return;
            };
            let frame = Frame {
                width: w,
                height: h,
                stride,
                pixels,
                data: bytes.to_vec(),
            };
            // A full queue drops the frame (the encoder is behind).
            if let Err(TrySendError::Disconnected(_)) = tx.try_send(frame) {}
        })
        .register()
        .map_err(e)?;
    let format = match want {
        Want::Screen => format_pod(),
        Want::Camera { width, height, fps } => camera_pod(width, height, fps),
    }
    .ok_or_else(|| Error::PipeWire("format".into()))?;
    let pod = spa::pod::Pod::from_bytes(&format).ok_or_else(|| Error::PipeWire("pod".into()))?;
    stream
        .connect(
            spa::utils::Direction::Input,
            target,
            pw::stream::StreamFlags::AUTOCONNECT | pw::stream::StreamFlags::MAP_BUFFERS,
            &mut [pod],
        )
        .map_err(e)?;
    let ml = mainloop.clone();
    let _stop = stop.attach(mainloop.loop_(), move |()| ml.quit());
    let _ = ready.send(Ok(()));
    mainloop.run();
    Ok(())
}

/// The formats we take: 4-byte RGB layouts in any size and rate (the encoder converts).
fn format_pod() -> Option<Vec<u8>> {
    use spa::param::format::{FormatProperties as F, MediaSubtype, MediaType};
    use spa::param::video::VideoFormat as V;
    let obj = spa::pod::object!(
        spa::utils::SpaTypes::ObjectParamFormat,
        spa::param::ParamType::EnumFormat,
        spa::pod::property!(F::MediaType, Id, MediaType::Video),
        spa::pod::property!(F::MediaSubtype, Id, MediaSubtype::Raw),
        spa::pod::property!(
            F::VideoFormat,
            Choice,
            Enum,
            Id,
            V::BGRx,
            V::BGRx,
            V::RGBx,
            V::BGRA,
            V::RGBA
        ),
        spa::pod::property!(
            F::VideoSize,
            Choice,
            Range,
            Rectangle,
            spa::utils::Rectangle {
                width: 1920,
                height: 1080
            },
            spa::utils::Rectangle {
                width: 1,
                height: 1
            },
            spa::utils::Rectangle {
                width: MAX_SIDE,
                height: MAX_SIDE
            }
        ),
        spa::pod::property!(
            F::VideoFramerate,
            Choice,
            Range,
            Fraction,
            spa::utils::Fraction { num: 15, denom: 1 },
            spa::utils::Fraction { num: 0, denom: 1 },
            spa::utils::Fraction { num: 60, denom: 1 }
        ),
    );
    spa::pod::serialize::PodSerializer::serialize(
        std::io::Cursor::new(Vec::new()),
        &spa::pod::Value::Object(obj),
    )
    .ok()
    .map(|(c, _)| c.into_inner())
}

/// The format a camera is asked for: uncompressed YUYV (no JPEG decoding of camera data), the
/// size and rate given preferred, others within bounds accepted (the encoder scales).
fn camera_pod(width: u32, height: u32, fps: u32) -> Option<Vec<u8>> {
    use spa::param::format::{FormatProperties as F, MediaSubtype, MediaType};
    use spa::param::video::VideoFormat as V;
    let obj = spa::pod::object!(
        spa::utils::SpaTypes::ObjectParamFormat,
        spa::param::ParamType::EnumFormat,
        spa::pod::property!(F::MediaType, Id, MediaType::Video),
        spa::pod::property!(F::MediaSubtype, Id, MediaSubtype::Raw),
        spa::pod::property!(F::VideoFormat, Id, V::YUY2),
        spa::pod::property!(
            F::VideoSize,
            Choice,
            Range,
            Rectangle,
            spa::utils::Rectangle { width, height },
            spa::utils::Rectangle {
                width: 1,
                height: 1
            },
            spa::utils::Rectangle {
                width: MAX_SIDE,
                height: MAX_SIDE
            }
        ),
        spa::pod::property!(
            F::VideoFramerate,
            Choice,
            Range,
            Fraction,
            spa::utils::Fraction { num: fps, denom: 1 },
            spa::utils::Fraction { num: 0, denom: 1 },
            spa::utils::Fraction { num: 120, denom: 1 }
        ),
    );
    spa::pod::serialize::PodSerializer::serialize(
        std::io::Cursor::new(Vec::new()),
        &spa::pod::Value::Object(obj),
    )
    .ok()
    .map(|(c, _)| c.into_inner())
}

/// The buffer types taken: plain memory or memfd, both mapped by PipeWire (MAP_BUFFERS).
fn buffers_pod() -> Option<Vec<u8>> {
    use spa::pod::{ChoiceValue, Object, Property, PropertyFlags, Value};
    use spa::utils::{Choice, ChoiceEnum, ChoiceFlags};
    let mask = (1i32 << spa::sys::SPA_DATA_MemPtr) | (1i32 << spa::sys::SPA_DATA_MemFd);
    let obj = Object {
        type_: spa::utils::SpaTypes::ObjectParamBuffers.as_raw(),
        id: spa::param::ParamType::Buffers.as_raw(),
        properties: vec![Property {
            key: spa::sys::SPA_PARAM_BUFFERS_dataType,
            flags: PropertyFlags::empty(),
            value: Value::Choice(ChoiceValue::Int(Choice(
                ChoiceFlags::empty(),
                ChoiceEnum::Flags {
                    default: mask,
                    flags: vec![mask],
                },
            ))),
        }],
    };
    spa::pod::serialize::PodSerializer::serialize(
        std::io::Cursor::new(Vec::new()),
        &Value::Object(obj),
    )
    .ok()
    .map(|(c, _)| c.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A single-window pick asks the portal for windows only and refuses a screen it returns
    /// anyway ([MS-CONFAS] v20250520 §3.3.5.7.3: no desktop with `singleApplication`).
    #[test]
    fn a_window_pick_takes_no_screen() {
        use ashpd::desktop::screencast::SourceType as T;
        assert_eq!(Pick::Window.sources(), T::WINDOW);
        assert_eq!(Pick::Screen.sources(), T::MONITOR);
        assert_eq!(Pick::ScreenOrWindow.sources(), T::MONITOR | T::WINDOW);
        assert!(check_pick(Pick::Window, Some(T::WINDOW)).is_ok());
        assert!(check_pick(Pick::Window, None).is_ok());
        assert!(check_pick(Pick::Window, Some(T::MONITOR)).is_err());
        assert!(check_pick(Pick::Window, Some(T::VIRTUAL)).is_err());
        assert!(check_pick(Pick::Window, Some(T::MONITOR | T::WINDOW)).is_err());
        assert!(check_pick(Pick::ScreenOrWindow, Some(T::MONITOR)).is_ok());
        assert!(check_pick(Pick::Screen, Some(T::MONITOR)).is_ok());
    }

    #[test]
    fn format_pods_serialize() {
        assert!(format_pod().is_some_and(|p| !p.is_empty()));
        assert!(camera_pod(640, 360, 15).is_some_and(|p| !p.is_empty()));
        assert!(buffers_pod().is_some_and(|p| !p.is_empty()));
        assert_eq!(Pixels::Yuy2.bytes(), 2);
        assert_eq!(Pixels::Bgrx.bytes(), 4);
    }

    fn frame(n: u8) -> Frame {
        Frame {
            width: 1,
            height: 1,
            stride: 4,
            pixels: Pixels::Bgrx,
            data: vec![n; 4],
        }
    }

    fn take(rx: &Receiver<Frame>) -> Option<u8> {
        rx.recv_timeout(std::time::Duration::from_secs(2))
            .ok()
            .and_then(|f| f.data.first().copied())
    }

    /// The first frame to both halves, then the second half (video) until the switch, then the
    /// first half (RDP) – starting with the last picture even when the screen does not change.
    #[test]
    fn split_routes_by_the_switch() {
        let (tx, source) = std::sync::mpsc::sync_channel::<Frame>(8);
        let (first_tx, first) = std::sync::mpsc::sync_channel::<Frame>(8);
        let (second_tx, second) = std::sync::mpsc::sync_channel::<Frame>(8);
        let switch = Switch::default();
        let flag = switch.first.clone();
        let alive = std::sync::Arc::new(());
        let halves = (alive.clone(), alive.clone());
        let t = std::thread::spawn(move || route(&source, &first_tx, &second_tx, &flag, &alive));
        tx.send(frame(1)).unwrap();
        assert_eq!(take(&first), Some(1));
        assert_eq!(take(&second), Some(1));
        tx.send(frame(2)).unwrap();
        tx.send(frame(3)).unwrap();
        assert_eq!(take(&second), Some(2));
        assert_eq!(take(&second), Some(3));
        assert!(first.try_recv().is_err());
        assert!(!switch.is_first());
        switch.to_first();
        assert!(switch.is_first());
        // No new frame: the first half still gets the last picture.
        assert_eq!(take(&first), Some(3));
        tx.send(frame(4)).unwrap();
        assert_eq!(take(&first), Some(4));
        assert!(second.try_recv().is_err());
        // One half gone: the routing goes on for the other; both gone: it ends, even without
        // frames.
        drop(halves.1);
        tx.send(frame(5)).unwrap();
        assert_eq!(take(&first), Some(5));
        drop(halves.0);
        t.join().unwrap();
    }

    /// The capture ends: the routing ends too.
    #[test]
    fn split_ends_with_the_capture() {
        let (tx, source) = std::sync::mpsc::sync_channel::<Frame>(8);
        let (first_tx, _first) = std::sync::mpsc::sync_channel::<Frame>(8);
        let (second_tx, _second) = std::sync::mpsc::sync_channel::<Frame>(8);
        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let alive = std::sync::Arc::new(());
        let _half = alive.clone();
        let t = std::thread::spawn(move || route(&source, &first_tx, &second_tx, &flag, &alive));
        drop(tx);
        t.join().unwrap();
    }
}

/// One local file (`file://`) the user picks in the desktop's file chooser (portal), shown
/// with `filter` when given. Blocks until the user chose or cancelled; `None` when cancelled or
/// the portal is missing.
fn choose_one(
    title: &str,
    filter: Option<ashpd::desktop::file_chooser::FileFilter>,
) -> Option<std::path::PathBuf> {
    use ashpd::desktop::file_chooser::SelectedFiles;
    futures_lite::future::block_on(async {
        let mut request = SelectedFiles::open_file()
            .title(title)
            .modal(true)
            .multiple(false);
        if let Some(f) = filter {
            request = request.filter(f.clone()).current_filter(f);
        }
        let files = request.send().await.ok()?.response().ok()?;
        file_path(files.uris().first()?.as_str())
    })
}

/// One picture (PNG or JPEG), e.g. a background for the camera (#249).
pub fn choose_picture(title: &str) -> Option<std::path::PathBuf> {
    use ashpd::desktop::file_chooser::FileFilter;
    let filter = FileFilter::new("PNG/JPEG")
        .mimetype("image/png")
        .mimetype("image/jpeg");
    choose_one(title, Some(filter))
}

/// Any one file (sending a file).
pub fn choose_file(title: &str) -> Option<std::path::PathBuf> {
    choose_one(title, None)
}

/// An OpenDocument presentation, the filter on the presentation types (ODF 1.4 Part 2 §3.3:
/// `.odp`, `.otp`; a flat `.fodp`).
pub fn choose_presentation(title: &str) -> Option<std::path::PathBuf> {
    use ashpd::desktop::file_chooser::FileFilter;
    let filter = FileFilter::new("OpenDocument")
        .mimetype("application/vnd.oasis.opendocument.presentation")
        .mimetype("application/vnd.oasis.opendocument.presentation-template")
        .mimetype("application/vnd.oasis.opendocument.presentation-flat-xml")
        .glob("*.odp")
        .glob("*.otp")
        .glob("*.fodp");
    choose_one(title, Some(filter))
}

/// The local path of a `file://` URI (RFC 8089: an empty host or `localhost`), percent-decoded
/// (RFC 3986 §2.1); `None` for other schemes, other hosts or a malformed escape.
pub fn file_path(uri: &str) -> Option<std::path::PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let rest = uri.strip_prefix("file://")?;
    let path = rest
        .strip_prefix("localhost")
        .unwrap_or(rest)
        .strip_prefix('/')
        .map(|p| format!("/{p}"))?;
    let mut out = Vec::with_capacity(path.len());
    let mut bytes = path.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let hex = |c: u8| (c as char).to_digit(16);
            let (h, l) = (bytes.next().and_then(hex)?, bytes.next().and_then(hex)?);
            out.push(u8::try_from(h * 16 + l).ok()?);
        } else {
            out.push(b);
        }
    }
    Some(std::path::PathBuf::from(std::ffi::OsString::from_vec(out)))
}

#[cfg(test)]
mod file_uri_tests {
    use super::file_path;

    #[test]
    fn file_uris() {
        assert_eq!(
            file_path("file:///home/a/Bilder/Mein%20Hintergrund.png").unwrap(),
            std::path::PathBuf::from("/home/a/Bilder/Mein Hintergrund.png")
        );
        assert_eq!(
            file_path("file://localhost/tmp/x.jpg").unwrap(),
            std::path::PathBuf::from("/tmp/x.jpg")
        );
        assert!(file_path("https://example.invalid/x.png").is_none());
        assert!(file_path("file://otherhost/x.png").is_none());
        assert!(file_path("file:///bad%2").is_none());
    }
}
