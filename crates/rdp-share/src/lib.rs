//! The RDP side of our own application sharing (function 43): CommSCraft as the sharer.
//!
//! The sharer is the RDP server, the viewer the RDP client (MS-RTASPF 20250520 §1.3); the viewer
//! sends the first PDU (observed in the lab between two Windows clients). This crate only turns
//! bytes into bytes; the transport is the RTP data stream of `media::data`, as for the viewer
//! (`rdp-view`). The connection sequence is our own ([MS-RDPBCGR] 20250520 §1.3.1.1) with
//! IronRDP's PDU types – the server half of what `rdp-view` does: X.224 Connection Confirm with
//! standard RDP security, MCS Connect Response with the GCC server blocks, Attach User and
//! Channel Join confirms, the end of licensing at once (STATUS_VALID_CLIENT, §2.2.1.12), Demand
//! Active and the server's finalization PDUs (§2.2.1.19–2.2.1.22).
//!
//! What MS-RTASPF requires: encryption level "None" and no bulk compression (§1.5, p. 7), no
//! Security Exchange PDU (§3.1.5, p. 9). The screen goes out over the graphics pipeline when
//! the viewer opens the dynamic channels (module `gfx`; the only way the Windows viewer took),
//! otherwise as fast-path bitmap updates (module `screen`). On the multiparty channel `encomsp`
//! we are the sharing manager ([MS-RDPEMC] v20240423 §1.3): the viewer is announced with
//! Participant-Created; its request for control (§2.2.4.3) is handed to the user, whose answer
//! goes back (§2.2.4.4) followed by the viewer's entry, with MAY_INTERACT when granted – in the
//! form the Windows sharer uses (see `Sharer::viewer_entry`). Mouse and keyboard from the viewer (fast-
//! path input, §2.2.8.1.2, or slow-path input, §2.2.8.1.1.3) are reported only while the viewer
//! has control – before that they are dropped.
//!
//! Security by design: the viewer's input is hostile. PDUs are framed by IronRDP's length check
//! and at most [`MAX_PDU`] bytes; the input buffer and a static channel's reassembly are bounded;
//! every decode error ends the session; IronRDP's decoders run behind `catch_unwind`.

#![warn(missing_docs)]

mod gfx;
pub mod inject;
mod rle;
mod screen;

use std::borrow::Cow;

use commscraft_rdp_view::encomsp;
use ironrdp_core::{decode, encode_vec, Encode};
use ironrdp_pdu::gcc::{
    ChannelName, ClientColorDepth, ClientEarlyCapabilityFlags, ConferenceCreateResponse,
    RdpVersion, ServerCoreData, ServerCoreOptionalData, ServerGccBlocks, ServerNetworkData,
    ServerSecurityData,
};
use ironrdp_pdu::input::fast_path::{FastPathInput, FastPathInputEvent, KeyboardFlags};
use ironrdp_pdu::input::mouse::PointerFlags;
use ironrdp_pdu::input::InputEvent;
use ironrdp_pdu::mcs::{self, SendDataIndicationCtx};
use ironrdp_pdu::nego::{ConnectionConfirm, ConnectionRequest, ResponseFlags, SecurityProtocol};
use ironrdp_pdu::rdp::capability_sets::{
    Bitmap, BitmapDrawingFlags, CapabilitySet, DemandActive, General, GeneralExtraFlags, Input,
    InputFlags, MultifragmentUpdate, Order, OrderFlags, OrderSupportExFlags, Pointer,
    ServerDemandActive, VirtualChannel, VirtualChannelFlags,
};
use ironrdp_pdu::rdp::client_info::CompressionType;
use ironrdp_pdu::rdp::finalization_messages::{ControlAction, ControlPdu, FontPdu, SynchronizePdu};
use ironrdp_pdu::rdp::headers::{
    CompressionFlags, ShareControlHeader, ShareControlPdu, ShareDataHeader, ShareDataPdu,
    StreamPriority,
};
use ironrdp_pdu::rdp::server_license::{LicensePdu, LicensingErrorMessage};
use ironrdp_pdu::rdp::ClientInfoPdu;
use ironrdp_pdu::x224::{X224Data, X224};
use ironrdp_pdu::Action;

pub use screen::{Depth, Format, FrameError, TILE};

/// Largest PDU taken from the viewer (design: the viewer sends small PDUs).
pub const MAX_PDU: usize = 64 * 1024;
/// Most bytes buffered before a whole PDU is there.
const MAX_BUFFER: usize = 2 * MAX_PDU;
/// The flag the Windows sharer adds to a participant's updates (not in [MS-RDPEMC] §2.2.4.1;
/// observed in the lab: without it the Windows viewer offers no "Request Control").
const MAY_REQUEST_CONTROL: u16 = 0x0008;

/// Most bytes of one reassembled static channel message (design; `encomsp` PDUs are small).
const MAX_CHANNEL_MESSAGE: usize = 64 * 1024;
/// Most participants listed in a meeting (design).
const MAX_PARTICIPANTS: usize = 1024;
/// Largest screen side (as the viewer takes it, `rdp-view`).
pub const MAX_SIDE: u16 = commscraft_rdp_view::MAX_SIDE;

/// The MCS IDs we hand out: the user channel, the I/O channel and the first static channel
/// (as IronRDP's acceptor and the Windows sharer number them, §2.2.1.4 / observed).
const USER_CHANNEL: u16 = 1002;
const IO_CHANNEL: u16 = 1003;
const FIRST_STATIC_CHANNEL: u16 = 1004;
/// The share ID of the Demand Active PDU (§2.2.1.13.1.1: chosen by the server).
const SHARE_ID: u32 = 0x0001_03ea;
/// The viewer's ID in the participant list and its group ([MS-RDPEMC] §2.2.4.1; chosen by the
/// sharing manager, design: one viewer per 1:1 share).
const VIEWER_ID: u32 = 1;
const VIEWER_GROUP: u32 = 1;
/// The group of every participant in a meeting ([MS-CONFAS] v20240423 §3.2.5.2.1).
const MEETING_GROUP: u32 = 3_766_552_189;
/// The MCU's own entry in a meeting: the ID the Windows sharer gives it (observed in the lab,
/// relayed by the MCU), named by the MCU's URI.
const MCU_ID: u32 = 0x8000_0001;
/// CHANNEL_FLAG_FIRST | CHANNEL_FLAG_LAST ([MS-RDPBCGR] §2.2.6.1.1).
const CHANNEL_FIRST: u32 = 0x0000_0001;
const CHANNEL_LAST: u32 = 0x0000_0002;
const CHANNEL_HEADER: usize = 8;

/// Why the session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The viewer broke the protocol (the step it broke).
    Protocol(String),
    /// The viewer wanted something we do not offer (a security protocol, encryption).
    Refused(String),
    /// A message beyond a bound.
    TooLarge,
}

/// A mouse button.
pub use commscraft_rdp_view::Button;

/// Mouse and keyboard input from the viewer, in screen coordinates of the shared screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteInput {
    /// The pointer moved.
    Move {
        /// Column.
        x: u16,
        /// Row.
        y: u16,
    },
    /// A button was pressed or released.
    Button {
        /// Column.
        x: u16,
        /// Row.
        y: u16,
        /// Which button.
        button: Button,
        /// Pressed (`true`) or released.
        down: bool,
    },
    /// The wheel turned: positive away from the user (vertical) or to the right (horizontal),
    /// in units of 120 per notch (§2.2.8.1.1.3.1.1.3).
    Wheel {
        /// Column.
        x: u16,
        /// Row.
        y: u16,
        /// See above.
        delta: i16,
        /// See above.
        horizontal: bool,
    },
    /// A key by its scan code (set 1); `extended` for the E0 keys (§2.2.8.1.2.2.1).
    Key {
        /// The scan code.
        scancode: u8,
        /// See above.
        extended: bool,
        /// Pressed (`true`) or released.
        down: bool,
    },
    /// A character as UTF-16 code unit (§2.2.8.1.2.2.2).
    Unicode {
        /// The code unit.
        unit: u16,
        /// Pressed (`true`) or released.
        down: bool,
    },
}

impl RemoteInput {
    /// The input with its point kept inside a picture of `width × height` (a shared window
    /// smaller than the session's screen: the rest of the screen is black, a point there goes
    /// to the window's edge). Keys stay as they are.
    pub fn within(self, width: u16, height: u16) -> RemoteInput {
        let (mx, my) = (width.saturating_sub(1), height.saturating_sub(1));
        match self {
            RemoteInput::Move { x, y } => RemoteInput::Move {
                x: x.min(mx),
                y: y.min(my),
            },
            RemoteInput::Button { x, y, button, down } => RemoteInput::Button {
                x: x.min(mx),
                y: y.min(my),
                button,
                down,
            },
            RemoteInput::Wheel {
                x,
                y,
                delta,
                horizontal,
            } => RemoteInput::Wheel {
                x: x.min(mx),
                y: y.min(my),
                delta,
                horizontal,
            },
            other => other,
        }
    }
}

/// A frame of another size than the session's screen of `into_w × into_h` (a shared window
/// that was resized: the RDP session keeps the size it announced), placed at the top left:
/// cut where it is larger, black where it is smaller. The result has `into_w × 4` bytes per
/// row.
pub fn fit(
    pixels: &[u8],
    width: u16,
    height: u16,
    stride: usize,
    into_w: u16,
    into_h: u16,
) -> Result<Vec<u8>, FrameError> {
    let row = usize::from(width) * 4;
    if stride < row
        || pixels.len() < stride.saturating_mul(usize::from(height).saturating_sub(1)) + row
    {
        return Err(FrameError::Buffer);
    }
    let out_row = usize::from(into_w) * 4;
    let mut out = vec![0u8; out_row * usize::from(into_h)];
    let copy = usize::from(width.min(into_w)) * 4;
    for y in 0..usize::from(height.min(into_h)) {
        let from = pixels
            .get(y * stride..y * stride + copy)
            .ok_or(FrameError::Buffer)?;
        let to = out
            .get_mut(y * out_row..y * out_row + copy)
            .ok_or(FrameError::Buffer)?;
        to.copy_from_slice(from);
    }
    Ok(out)
}

/// What the sharer reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Bytes to send to the viewer.
    Send(Vec<u8>),
    /// The session is active: frames can go out ([`Sharer::frame`]).
    Active,
    /// The viewer asks for control (`true`) – answer with [`Sharer::answer_control`] – or gave
    /// it back (`false`, already taken away).
    ControlRequest(bool),
    /// Whether the viewer has control now.
    Control(bool),
    /// Input from the viewer while it has control.
    Input(Vec<RemoteInput>),
    /// The viewer asked for the whole screen again (Refresh Rect, §2.2.11.2): the next frame
    /// sends every tile.
    Refresh,
    /// The viewer ended the session.
    Ended(String),
}

/// Settings of the sharer.
#[derive(Debug, Clone)]
pub struct Config {
    /// The shared screen's size.
    pub width: u16,
    /// See `width`.
    pub height: u16,
    /// The viewer's SIP URI: its name in the participant list (MS-RTASPF §3.1).
    pub viewer_uri: String,
    /// The viewer is the application sharing MCU of a meeting ([MS-CONFAS] v20240423 §1.3):
    /// it names the participants (Participant-Created PDUs on `encomsp`, observed in the lab)
    /// and the sharer lists them back; otherwise the one viewer is the participant.
    pub meeting: bool,
}

/// A participant in the sharer's list ([MS-RDPEMC] v20240423 §2.2.4.1).
#[derive(Debug, Clone)]
struct Participant {
    id: u32,
    group: u32,
    name: String,
}

enum State {
    WaitRequest,
    WaitInitial,
    /// Erect Domain, Attach User, the channel joins and the Client Info PDU.
    Connecting,
    WaitConfirmActive,
    /// The viewer's finalization PDUs up to its Font List PDU.
    WaitFinalization,
    Active,
    Ended,
}

/// The RDP sharer: bytes from the viewer in, bytes to the viewer out.
pub struct Sharer {
    config: Config,
    state: State,
    buffer: Vec<u8>,
    /// The static channels the viewer asked for, by MCS ID.
    channels: Vec<(u16, String)>,
    encomsp_channel: Option<u16>,
    /// Static channel messages being reassembled (channel, bytes), one per channel.
    partial: Vec<(u16, Vec<u8>)>,
    /// The graphics pipeline on `drdynvc`, when the viewer takes it (module `gfx`).
    gfx: Option<gfx::Gfx>,
    screen: screen::Screen,
    /// The session's color depth (the viewer's, from its Client Core Data).
    depth: Depth,
    /// The participants who watch: the viewer in a 1:1 share, the MCU's participants in a
    /// meeting.
    viewers: Vec<Participant>,
    /// Our own ID in a meeting, as the MCU named it (IS_PARTICIPANT).
    own_id: Option<u32>,
    /// The participant who asked for control or has it.
    holder: u32,
    /// The holder may use mouse and keyboard ([MS-RDPEMC] MAY_INTERACT).
    control: bool,
    /// A request for control waits for the user's answer.
    asked: bool,
    /// The graphics stream is paused ([MS-RDPEMC] §1.3.1.3): the screen goes beside as video
    /// until the viewer takes control.
    paused: bool,
    /// The flags of the viewer's last control request, echoed in the response when granted
    /// ([MS-RDPEMC] §4.1.9; the Windows viewer asks with REQUEST_INTERACT and
    /// ALLOW_CONTROL_REQUESTS and took a response with other flags as refused, observed in the
    /// lab).
    requested: u16,
    /// The tag of that request, echoed in the response (see `encomsp::Pdu::ControlChange`).
    tag: u32,
}

pub(crate) fn protocol(step: &str, e: impl std::fmt::Display) -> Error {
    Error::Protocol(format!("{step}: {e}"))
}

fn x224<T>(pdu: T) -> Result<Vec<u8>, Error>
where
    X224<T>: Encode,
{
    encode_vec(&X224(pdu)).map_err(|e| protocol("encode", e))
}

/// A Send Data Indication on `channel` with `data`.
fn indication(channel: u16, data: Vec<u8>) -> Result<Vec<u8>, Error> {
    x224(mcs::SendDataIndication {
        initiator_id: USER_CHANNEL,
        channel_id: channel,
        user_data: Cow::Owned(data),
    })
}

impl Sharer {
    /// A new sharer; it waits for the viewer's X.224 Connection Request.
    pub fn new(config: Config) -> Result<Sharer, Error> {
        if !commscraft_rdp_view::screen_size_ok(config.width, config.height) {
            return Err(Error::Protocol(format!(
                "screen size {}x{}",
                config.width, config.height
            )));
        }
        let viewers = if config.meeting {
            Vec::new()
        } else {
            vec![Participant {
                id: VIEWER_ID,
                group: VIEWER_GROUP,
                name: config.viewer_uri.clone(),
            }]
        };
        Ok(Sharer {
            viewers,
            own_id: None,
            holder: VIEWER_ID,
            screen: screen::Screen::new(config.width, config.height),
            depth: Depth::Bpp32,
            config,
            state: State::WaitRequest,
            buffer: Vec::new(),
            channels: Vec::new(),
            encomsp_channel: None,
            partial: Vec::new(),
            gfx: None,
            control: false,
            asked: false,
            paused: false,
            requested: 0,
            tag: 0,
        })
    }

    /// Whether the session is active.
    pub fn active(&self) -> bool {
        matches!(self.state, State::Active)
    }

    /// Whether the screen goes out over the graphics pipeline (its surface exists).
    pub fn graphics_pipeline(&self) -> bool {
        self.gfx.as_ref().is_some_and(gfx::Gfx::ready)
    }

    /// Whether the viewer has control.
    pub fn has_control(&self) -> bool {
        self.control
    }

    /// The name (SIP URI) of the participant who asked for control or has it.
    pub fn holder(&self) -> Option<&str> {
        self.viewers
            .iter()
            .find(|p| p.id == self.holder)
            .map(|p| p.name.as_str())
    }

    /// A captured frame for the viewer: over the graphics pipeline when the viewer takes it
    /// (nothing until its surface exists), otherwise as fast-path bitmap updates of the tiles
    /// that changed since the last frame. Nothing before the session is active.
    pub fn frame(
        &mut self,
        pixels: &[u8],
        width: u16,
        height: u16,
        stride: usize,
        format: Format,
    ) -> Result<Vec<Vec<u8>>, FrameError> {
        if !self.active() {
            return Ok(Vec::new());
        }
        if let Some(gfx) = self.gfx.as_mut() {
            if width != self.config.width || height != self.config.height {
                return Err(FrameError::Size);
            }
            // IronRDP's encoders are third-party code: a panic ends the frame, not the client.
            return std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                gfx.frame(pixels, stride, format)
            }))
            .unwrap_or_else(|_| Err(FrameError::Encode("encoder failure".into())));
        }
        self.screen.frame(pixels, width, height, stride, format)
    }

    /// The user's answer to the viewer's request for control: the response (§2.2.4.4) and,
    /// when granted, the viewer's entry with MAY_INTERACT.
    pub fn answer_control(&mut self, grant: bool) -> Result<(Vec<Vec<u8>>, Vec<Event>), Error> {
        if !self.asked {
            return Ok((Vec::new(), Vec::new()));
        }
        self.asked = false;
        let flags = if grant { self.requested } else { 0 };
        let mut message = encomsp::control_response_tagged(flags, self.holder, 0, self.tag);
        let mut events = Vec::new();
        if grant {
            self.control = true;
            events.push(Event::Control(true));
        }
        // The entry follows the response either way, as with the Windows sharer; without it
        // the Windows viewer offered no new request after a refusal (observed in the lab).
        message.extend(self.meeting_level(self.holder));
        message.extend(self.viewer_entry(false));
        Ok((self.on_encomsp(message)?, events))
    }

    /// Gives the viewer control without a request, or takes it back (the viewer's entry with or
    /// without MAY_INTERACT, §2.2.4.1).
    pub fn give_control(&mut self, on: bool) -> Result<Vec<Vec<u8>>, Error> {
        self.asked = false;
        if self.control == on {
            return Ok(Vec::new());
        }
        if !self.viewers.iter().any(|p| p.id == self.holder) {
            // Nobody asked: the first participant who watches (a meeting's MCU named them).
            match self.viewers.first() {
                Some(p) => self.holder = p.id,
                None => return Ok(Vec::new()),
            }
        }
        self.control = on;
        let mut entry = self.meeting_level(self.holder);
        entry.extend(self.viewer_entry(false));
        self.on_encomsp(entry)
    }

    /// Pauses or resumes the graphics stream: the Graphics Stream-Paused or -Resumed PDU
    /// ([MS-RDPEMC] v20240423 §2.2.5, p. 20) once the session is active, or with the joining
    /// entries. Resuming sends the whole screen with the next frame. Inference: the Windows
    /// viewer showed our frames after the switch to RDP only with the Resumed PDU; its log names
    /// the graphics stream resumed after the switch (observed in the lab).
    pub fn set_paused(&mut self, paused: bool) -> Result<Vec<Vec<u8>>, Error> {
        if self.paused == paused {
            return Ok(Vec::new());
        }
        self.paused = paused;
        if !paused {
            if let Some(gfx) = self.gfx.as_mut() {
                gfx.invalidate();
            }
            self.screen.invalidate();
        }
        self.on_encomsp(encomsp::graphics_stream(paused))
    }

    /// The viewer's entry in the participant list with its current control level. The first,
    /// on joining, carries MAY_VIEW and IS_PARTICIPANT ([MS-RDPEMC] §2.2.4.1); updates carry
    /// MAY_VIEW, or MAY_INTERACT alone while the viewer has control, each with flag 0x0008.
    /// This is the Windows sharer's sequence (observed in the lab: 0x05 on joining, 0x09 as
    /// update and after taking control back, 0x0A on granting); the Windows viewer offers
    /// "Request Control" only with 0x0008 and took other grants as refused.
    fn viewer_entry(&self, first: bool) -> Vec<u8> {
        self.entry(self.holder, first)
    }

    /// The entry of participant `id` (nothing for an unknown ID).
    fn entry(&self, id: u32, first: bool) -> Vec<u8> {
        let Some(p) = self.viewers.iter().find(|p| p.id == id) else {
            return Vec::new();
        };
        let flags = if first {
            encomsp::MAY_VIEW | encomsp::IS_PARTICIPANT
        } else if self.control && id == self.holder {
            encomsp::MAY_INTERACT | MAY_REQUEST_CONTROL
        } else {
            encomsp::MAY_VIEW | MAY_REQUEST_CONTROL
        };
        encomsp::participant_created(p.id, p.group, flags, &p.name)
    }

    /// The MCU's own entry in a meeting: MAY_INTERACT while anyone has control (the Windows
    /// sharer grants it to the MCU too; observed in the lab, without it the MCU passed on no
    /// input). Nothing in a 1:1 share.
    fn mcu_entry(&self, first: bool) -> Vec<u8> {
        if !self.config.meeting {
            return Vec::new();
        }
        let flags = if first {
            encomsp::MAY_VIEW | encomsp::IS_PARTICIPANT
        } else if self.control {
            encomsp::MAY_INTERACT | MAY_REQUEST_CONTROL
        } else {
            encomsp::MAY_VIEW | MAY_REQUEST_CONTROL
        };
        encomsp::participant_created(MCU_ID, MEETING_GROUP, flags, &self.config.viewer_uri)
    }

    /// In a meeting, participant `id`'s level for the MCU (Change Participant Control Level,
    /// as the Windows sharer sends it, observed in the lab) and the MCU's entry, ahead of the
    /// participant's own entry. Nothing in a 1:1 share.
    fn meeting_level(&self, id: u32) -> Vec<u8> {
        if !self.config.meeting {
            return Vec::new();
        }
        let flags = if self.control && id == self.holder {
            encomsp::MAY_INTERACT | MAY_REQUEST_CONTROL
        } else {
            encomsp::MAY_VIEW | MAY_REQUEST_CONTROL
        };
        let mut b = encomsp::control_level(flags, id);
        b.extend(self.mcu_entry(false));
        b
    }

    /// A message on `encomsp` in one chunk (CHANNEL_PDU_HEADER, §2.2.6.1.1); nothing when the
    /// viewer did not join the channel or the session is not active.
    fn on_encomsp(&self, message: Vec<u8>) -> Result<Vec<Vec<u8>>, Error> {
        let (Some(channel), State::Active) = (self.encomsp_channel, &self.state) else {
            return Ok(Vec::new());
        };
        let len = u32::try_from(message.len()).map_err(|_| Error::TooLarge)?;
        let mut data = Vec::with_capacity(CHANNEL_HEADER + message.len());
        data.extend_from_slice(&len.to_le_bytes());
        data.extend_from_slice(&(CHANNEL_FIRST | CHANNEL_LAST).to_le_bytes());
        data.extend(message);
        Ok(vec![indication(channel, data)?])
    }

    /// Takes bytes from the viewer (in order, as `media::data` hands them over).
    pub fn on_bytes(&mut self, bytes: &[u8]) -> Result<Vec<Event>, Error> {
        if matches!(self.state, State::Ended) {
            return Ok(Vec::new());
        }
        if self.buffer.len().saturating_add(bytes.len()) > MAX_BUFFER {
            return self.fail(Error::TooLarge);
        }
        self.buffer.extend_from_slice(bytes);
        let mut out = Vec::new();
        loop {
            let info = match ironrdp_pdu::find_size(&self.buffer) {
                Ok(Some(info)) => info,
                Ok(None) => break,
                Err(e) => return self.fail(protocol("framing", e)),
            };
            if info.length > MAX_PDU || info.length == 0 {
                return self.fail(Error::TooLarge);
            }
            if self.buffer.len() < info.length {
                break;
            }
            let pdu: Vec<u8> = self.buffer.drain(..info.length).collect();
            // IronRDP is third-party code: should it panic on hostile input, the session ends
            // instead of the client (security by design).
            let handled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.on_pdu(info.action, &pdu, &mut out)
            }));
            match handled {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return self.fail(e),
                Err(_) => return self.fail(Error::Protocol("decoder failure".into())),
            }
            if matches!(self.state, State::Ended) {
                break;
            }
        }
        Ok(out)
    }

    fn fail(&mut self, e: Error) -> Result<Vec<Event>, Error> {
        self.state = State::Ended;
        self.buffer.clear();
        self.control = false;
        Err(e)
    }

    fn on_pdu(&mut self, action: Action, pdu: &[u8], out: &mut Vec<Event>) -> Result<(), Error> {
        if action == Action::FastPath {
            if !matches!(self.state, State::Active) {
                return Err(Error::Protocol("fast-path before activation".into()));
            }
            let input = decode::<FastPathInput>(pdu).map_err(|e| protocol("fast-path input", e))?;
            self.on_fast_path_input(input.input_events(), out);
            return Ok(());
        }
        if matches!(self.state, State::Active) {
            // The active session answers on `encomsp`, which needs the state to stay active.
            self.state = self.on_active(pdu, out)?;
            return Ok(());
        }
        let state = std::mem::replace(&mut self.state, State::Ended);
        self.state = match state {
            State::WaitRequest => {
                let request = decode::<X224<ConnectionRequest>>(pdu)
                    .map_err(|e| protocol("connection request", e))?
                    .0;
                // Standard RDP security is always allowed (PROTOCOL_RDP = 0 is implied,
                // §2.2.1.1.1); we select it whatever else the viewer offers.
                let _ = request;
                out.push(Event::Send(x224(ConnectionConfirm::Response {
                    flags: ResponseFlags::empty(),
                    protocol: SecurityProtocol::empty(),
                })?));
                State::WaitInitial
            }
            State::WaitInitial => {
                out.push(Event::Send(self.connect_response(pdu)?));
                State::Connecting
            }
            State::Connecting => self.on_connecting(pdu, out)?,
            State::WaitConfirmActive => self.on_confirm_active(pdu)?,
            State::WaitFinalization => self.on_finalization(pdu, out)?,
            State::Active => State::Active,
            State::Ended => State::Ended,
        };
        Ok(())
    }

    /// The MCS Connect Response to the viewer's Connect Initial (§2.2.1.4): no encryption
    /// (MS-RTASPF §1.5), an ID for every static channel the viewer asked for.
    fn connect_response(&mut self, pdu: &[u8]) -> Result<Vec<u8>, Error> {
        let data = decode::<X224<X224Data<'_>>>(pdu)
            .map_err(|e| protocol("connect initial", e))?
            .0;
        let initial = decode::<mcs::ConnectInitial>(data.data.as_ref())
            .map_err(|e| protocol("connect initial", e))?;
        let blocks = initial.conference_create_request.gcc_blocks();
        // The session's color depth is the viewer's ([MS-RDPBCGR] v20260309 §2.2.1.3.2,
        // pp. 50–51; §2.2.7.1.2 preferredBitsPerPixel, p. 138); palettes (4, 8 bits) are not sent.
        self.depth = match blocks.core.client_color_depth() {
            ClientColorDepth::Bpp32 => Depth::Bpp32,
            ClientColorDepth::Bpp24 => Depth::Bpp24,
            ClientColorDepth::Rgb565Bpp16 => Depth::Bpp16,
            ClientColorDepth::Rgb555Bpp16 => Depth::Bpp15,
            ClientColorDepth::Bpp4 | ClientColorDepth::Bpp8 => {
                return Err(Error::Refused("the viewer wants a palette".into()))
            }
        };
        self.screen.set_depth(self.depth);
        let requested: Vec<ChannelName> = blocks
            .network
            .as_ref()
            .map(|n| n.channels.iter().map(|c| c.name.clone()).collect())
            .unwrap_or_default();
        // At most 31 static channels (§2.2.1.3.4 channelCount).
        if requested.len() > 31 {
            return Err(Error::Protocol("too many static channels".into()));
        }
        let mut ids = Vec::new();
        for (i, name) in requested.iter().enumerate() {
            let id = FIRST_STATIC_CHANNEL + u16::try_from(i).unwrap_or(0);
            let name = name.as_str().unwrap_or("").to_string();
            if name == "encomsp" {
                self.encomsp_channel = Some(id);
            }
            // The graphics pipeline when the viewer supports it (RNS_UD_CS_SUPPORT_DYNVC_GFX_
            // PROTOCOL, [MS-RDPBCGR] v20260309 §2.2.1.3.2) and joins the dynamic channels.
            let gfx_supported = blocks
                .core
                .optional_data
                .early_capability_flags
                .is_some_and(|f| {
                    f.contains(ClientEarlyCapabilityFlags::SUPPORT_DYN_VC_GFX_PROTOCOL)
                });
            if name == "drdynvc" && gfx_supported {
                self.gfx = Some(gfx::Gfx::new(
                    id,
                    USER_CHANNEL,
                    (self.config.width, self.config.height),
                    (blocks.core.desktop_width, blocks.core.desktop_height),
                ));
            }
            self.channels.push((id, name));
            ids.push(id);
        }
        let blocks = ServerGccBlocks {
            core: ServerCoreData {
                version: RdpVersion::V5_PLUS,
                optional_data: ServerCoreOptionalData {
                    client_requested_protocols: Some(SecurityProtocol::empty()),
                    early_capability_flags: None,
                },
            },
            network: ServerNetworkData {
                channel_ids: ids,
                io_channel: IO_CHANNEL,
            },
            security: ServerSecurityData::no_security(),
            message_channel: None,
            multi_transport_channel: None,
        };
        let response = mcs::ConnectResponse {
            conference_create_response: ConferenceCreateResponse::new(USER_CHANNEL, blocks)
                .map_err(|e| protocol("connect response", e))?,
            called_connect_id: 1,
            domain_parameters: mcs::DomainParameters::target(),
        };
        let data = encode_vec(&response).map_err(|e| protocol("encode", e))?;
        x224(X224Data {
            data: Cow::Owned(data),
        })
    }

    /// Erect Domain (no answer), Attach User (§2.2.1.7), Channel Join (§2.2.1.9) and the
    /// Client Info PDU (§2.2.1.11), answered with the end of licensing and Demand Active.
    fn on_connecting(&mut self, pdu: &[u8], out: &mut Vec<Event>) -> Result<State, Error> {
        let message = decode::<X224<mcs::McsMessage<'_>>>(pdu)
            .map_err(|e| protocol("connection", e))?
            .0;
        match message {
            mcs::McsMessage::ErectDomainRequest(_) => Ok(State::Connecting),
            mcs::McsMessage::AttachUserRequest(_) => {
                out.push(Event::Send(x224(mcs::AttachUserConfirm {
                    result: 0,
                    initiator_id: USER_CHANNEL,
                })?));
                Ok(State::Connecting)
            }
            mcs::McsMessage::ChannelJoinRequest(join) => {
                let known = join.channel_id == USER_CHANNEL
                    || join.channel_id == IO_CHANNEL
                    || self.channels.iter().any(|(id, _)| *id == join.channel_id);
                out.push(Event::Send(x224(mcs::ChannelJoinConfirm {
                    // rt-successful (0) or rt-no-such-channel (14, T.125 §7 Result).
                    result: if known { 0 } else { 14 },
                    initiator_id: USER_CHANNEL,
                    requested_channel_id: join.channel_id,
                    channel_id: join.channel_id,
                })?));
                Ok(State::Connecting)
            }
            mcs::McsMessage::SendDataRequest(request) if request.channel_id == IO_CHANNEL => {
                let _info = decode::<ClientInfoPdu>(request.user_data.as_ref())
                    .map_err(|e| protocol("client info", e))?;
                let license: LicensePdu = LicensingErrorMessage::new_valid_client()
                    .map_err(|e| protocol("licensing", e))?
                    .into();
                out.push(Event::Send(indication(
                    IO_CHANNEL,
                    encode_vec(&license).map_err(|e| protocol("encode", e))?,
                )?));
                out.push(Event::Send(self.demand_active()?));
                Ok(State::WaitConfirmActive)
            }
            mcs::McsMessage::DisconnectProviderUltimatum(_) => {
                out.push(Event::Ended("disconnected".into()));
                Ok(State::Ended)
            }
            _ => Err(Error::Protocol(
                "unexpected MCS PDU while connecting".into(),
            )),
        }
    }

    /// The Demand Active PDU (§2.2.1.13.1): the screen size, 32 bits per pixel, fast-path output
    /// and input, scancodes and Unicode keys, no orders and no bitmap caches.
    fn demand_active(&self) -> Result<Vec<u8>, Error> {
        let demand = ShareControlPdu::ServerDemandActive(ServerDemandActive {
            pdu: DemandActive {
                source_descriptor: "COMMSCRAFT".into(),
                capability_sets: vec![
                    CapabilitySet::General(General {
                        extra_flags: GeneralExtraFlags::FASTPATH_OUTPUT_SUPPORTED,
                        refresh_rect_support: true,
                        suppress_output_support: false,
                        ..Default::default()
                    }),
                    CapabilitySet::Bitmap(Bitmap {
                        pref_bits_per_pix: self.depth.bits(),
                        desktop_width: self.config.width,
                        desktop_height: self.config.height,
                        // In a meeting the MCU asks for 1 024 × 768 and kept that size (the
                        // rest of a larger screen cut off) until the flag announced a desktop
                        // of another size ([MS-RDPBCGR] v20260309 §2.2.7.1.2 desktopResizeFlag;
                        // observed in the lab). A 1:1 viewer takes the size without it.
                        desktop_resize_flag: self.config.meeting,
                        drawing_flags: BitmapDrawingFlags::empty(),
                    }),
                    CapabilitySet::Order(Order::new(
                        OrderFlags::NEGOTIATE_ORDER_SUPPORT,
                        OrderSupportExFlags::empty(),
                        0,
                        0,
                    )),
                    // Pointer caches as the Windows sharer announces them (observed in the lab).
                    CapabilitySet::Pointer(Pointer {
                        color_pointer_cache_size: 25,
                        pointer_cache_size: 25,
                    }),
                    CapabilitySet::Input(Input {
                        // As the Windows sharer announces them, without the deprecated
                        // INPUT_FLAG_FASTPATH_INPUT ([MS-RDPBCGR] §2.2.7.1.6; observed in the lab).
                        input_flags: InputFlags::SCANCODES
                            | InputFlags::MOUSEX
                            | InputFlags::UNICODE
                            | InputFlags::FASTPATH_INPUT_2,
                        keyboard_layout: 0,
                        keyboard_type: None,
                        keyboard_subtype: 0,
                        keyboard_function_key: 0,
                        keyboard_ime_filename: String::new(),
                    }),
                    CapabilitySet::VirtualChannel(VirtualChannel {
                        flags: VirtualChannelFlags::NO_COMPRESSION,
                        chunk_size: None,
                    }),
                    CapabilitySet::MultiFragmentUpdate(MultifragmentUpdate {
                        max_request_size: 64 * 1024,
                    }),
                ],
            },
        });
        share_control(demand)
    }

    /// A Send Data Request from the viewer as context for IronRDP's share header decoders.
    fn request(pdu: &[u8]) -> Result<SendDataIndicationCtx<'_>, Error> {
        let message = decode::<X224<mcs::McsMessage<'_>>>(pdu)
            .map_err(|e| protocol("MCS", e))?
            .0;
        match message {
            mcs::McsMessage::SendDataRequest(r) => match r.user_data {
                Cow::Borrowed(user_data) => Ok(SendDataIndicationCtx {
                    initiator_id: r.initiator_id,
                    channel_id: r.channel_id,
                    user_data,
                }),
                Cow::Owned(_) => Err(Error::Protocol("MCS data not borrowed".into())),
            },
            mcs::McsMessage::DisconnectProviderUltimatum(_) => {
                Err(Error::Refused("viewer disconnected".into()))
            }
            _ => Err(Error::Protocol("unexpected MCS PDU".into())),
        }
    }

    /// The viewer's Confirm Active PDU (§2.2.1.13.2).
    fn on_confirm_active(&mut self, pdu: &[u8]) -> Result<State, Error> {
        let ctx = Self::request(pdu)?;
        if ctx.channel_id != IO_CHANNEL {
            return Ok(State::WaitConfirmActive);
        }
        let share = ironrdp_pdu::rdp::headers::decode_share_control(ctx)
            .map_err(|e| protocol("confirm active", e))?;
        match share.pdu {
            ShareControlPdu::ClientConfirmActive(c) => {
                for cs in &c.pdu.capability_sets {
                    if let CapabilitySet::General(g) = cs {
                        self.screen.set_bare(
                            g.extra_flags
                                .contains(GeneralExtraFlags::NO_BITMAP_COMPRESSION_HDR),
                        );
                    }
                }
                Ok(State::WaitFinalization)
            }
            _ => Ok(State::WaitConfirmActive),
        }
    }

    /// The viewer's Synchronize, Control (Cooperate, Request Control) and Font List PDUs, each
    /// answered (§2.2.1.19–2.2.1.22); after the Font Map PDU the session is active.
    fn on_finalization(&mut self, pdu: &[u8], out: &mut Vec<Event>) -> Result<State, Error> {
        let ctx = Self::request(pdu)?;
        if ctx.channel_id != IO_CHANNEL {
            return Ok(State::WaitFinalization);
        }
        let data = ironrdp_pdu::rdp::headers::decode_share_data(ctx)
            .map_err(|e| protocol("finalization", e))?;
        let answer = match data.pdu {
            ShareDataPdu::Synchronize(_) => Some(ShareDataPdu::Synchronize(SynchronizePdu {
                target_user_id: USER_CHANNEL,
            })),
            ShareDataPdu::Control(c) if c.action == ControlAction::Cooperate => {
                Some(ShareDataPdu::Control(ControlPdu {
                    action: ControlAction::Cooperate,
                    grant_id: 0,
                    control_id: 0,
                }))
            }
            ShareDataPdu::Control(c) if c.action == ControlAction::RequestControl => {
                Some(ShareDataPdu::Control(ControlPdu {
                    action: ControlAction::GrantedControl,
                    // grantId: the viewer's user channel, controlId: the server channel ID
                    // (§2.2.1.16, 0x03EA).
                    grant_id: data.initiator_id,
                    control_id: u32::from(ironrdp_pdu::rdp::capability_sets::SERVER_CHANNEL_ID),
                }))
            }
            ShareDataPdu::FontList(_) => Some(ShareDataPdu::FontMap(FontPdu::default())),
            _ => None,
        };
        let font_map = matches!(answer, Some(ShareDataPdu::FontMap(_)));
        if let Some(answer) = answer {
            out.push(Event::Send(share_data(answer)?));
        }
        if !font_map {
            return Ok(State::WaitFinalization);
        }
        self.state = State::Active;
        out.push(Event::Active);
        // Joined, then the first update, as the Windows sharer sends them (observed in the lab).
        let mut entries = Vec::new();
        if self.config.meeting {
            // In a meeting the MCU names the participants first (`on_multiparty`).
            // The whole desktop is shared ([MS-RDPEMC] §2.2.3.1; the Windows sharer sends it in
            // a meeting, observed in the lab), then the MCU's own entry, as a 1:1 viewer's.
            entries.extend(encomsp::filter_updated(false));
            entries.extend(self.mcu_entry(true));
            entries.extend(self.mcu_entry(false));
        } else {
            entries.extend(self.viewer_entry(true));
            entries.extend(self.viewer_entry(false));
        }
        if self.paused {
            entries.extend(encomsp::graphics_stream(true));
        }
        for message in self.on_encomsp(entries)? {
            out.push(Event::Send(message));
        }
        if let Some(gfx) = self.gfx.as_mut() {
            for message in gfx.start()? {
                out.push(Event::Send(message));
            }
        }
        Ok(State::Active)
    }

    /// The active session: slow-path input, the viewer's refresh request and shutdown on the
    /// I/O channel, the multiparty channel; other channels are ignored.
    fn on_active(&mut self, pdu: &[u8], out: &mut Vec<Event>) -> Result<State, Error> {
        let ctx = match Self::request(pdu) {
            Ok(ctx) => ctx,
            Err(Error::Refused(why)) => {
                out.push(Event::Ended(why));
                return Ok(State::Ended);
            }
            Err(e) => return Err(e),
        };
        if ctx.channel_id == IO_CHANNEL {
            let data = ironrdp_pdu::rdp::headers::decode_share_data(ctx)
                .map_err(|e| protocol("share data", e))?;
            match data.pdu {
                ShareDataPdu::Input(input) => {
                    let events: Vec<RemoteInput> =
                        input.0.iter().filter_map(slow_path_input).collect();
                    self.report_input(events, out);
                }
                ShareDataPdu::RefreshRectangle(_) => {
                    self.screen.invalidate();
                    if let Some(gfx) = self.gfx.as_mut() {
                        gfx.invalidate();
                    }
                    out.push(Event::Refresh);
                }
                ShareDataPdu::ShutdownRequest => {
                    out.push(Event::Ended("viewer shut down".into()));
                    return Ok(State::Ended);
                }
                _ => {}
            }
        } else if Some(ctx.channel_id) == self.encomsp_channel {
            if let Some(message) = self.reassemble(ctx.channel_id, ctx.user_data)? {
                self.on_multiparty(&message, out)?;
            }
        } else if Some(ctx.channel_id) == self.gfx.as_ref().map(gfx::Gfx::channel) {
            if let Some(message) = self.reassemble(ctx.channel_id, ctx.user_data)? {
                if let Some(gfx) = self.gfx.as_mut() {
                    for b in gfx.on_message(&message)? {
                        out.push(Event::Send(b));
                    }
                }
            }
        }
        Ok(State::Active)
    }

    /// Reassembles a static channel message from its chunks (§2.2.6.1, §3.1.5.2.2).
    fn reassemble(&mut self, channel: u16, data: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        let (header, _) = data
            .split_first_chunk::<CHANNEL_HEADER>()
            .ok_or_else(|| Error::Protocol("channel header".into()))?;
        let ([t0, t1, t2, t3], [f0, f1, f2, f3]) = (
            [header[0], header[1], header[2], header[3]],
            [header[4], header[5], header[6], header[7]],
        );
        let total = u32::from_le_bytes([t0, t1, t2, t3]);
        let flags = u32::from_le_bytes([f0, f1, f2, f3]);
        let chunk = data.get(CHANNEL_HEADER..).unwrap_or(&[]);
        let total = usize::try_from(total).map_err(|_| Error::TooLarge)?;
        if total > MAX_CHANNEL_MESSAGE {
            return Err(Error::TooLarge);
        }
        if flags & CHANNEL_FIRST != 0 {
            self.partial.retain(|(c, _)| *c != channel);
            self.partial.push((channel, Vec::with_capacity(total)));
        }
        let Some(at) = self.partial.iter().position(|(c, _)| *c == channel) else {
            return Err(Error::Protocol(
                "channel chunk without a first chunk".into(),
            ));
        };
        let (c, mut message) = self.partial.swap_remove(at);
        if message.len() + chunk.len() > total {
            return Err(Error::Protocol("channel chunks do not fit".into()));
        }
        message.extend_from_slice(chunk);
        if flags & CHANNEL_LAST != 0 {
            if message.len() != total {
                return Err(Error::Protocol("channel message length".into()));
            }
            return Ok(Some(message));
        }
        self.partial.push((c, message));
        Ok(None)
    }

    /// A message on `encomsp` from the viewer: its control level request (§2.2.4.3).
    fn on_multiparty(&mut self, message: &[u8], out: &mut Vec<Event>) -> Result<(), Error> {
        let pdus = encomsp::decode(message)
            .map_err(|e| protocol("multiparty channel", format!("{e:?}")))?;
        for pdu in pdus {
            let (flags, id, tag) = match pdu {
                encomsp::Pdu::ControlChange { flags, id, tag } => (flags, id, tag),
                encomsp::Pdu::ParticipantCreated {
                    id,
                    group,
                    flags,
                    name,
                } if self.config.meeting => {
                    self.on_participant(id, group, flags, name, out)?;
                    continue;
                }
                encomsp::Pdu::ParticipantRemoved { id, .. } if self.config.meeting => {
                    self.on_participant_left(id, out);
                    continue;
                }
                _ => continue,
            };
            if !self.viewers.iter().any(|p| p.id == id) {
                continue;
            }
            if flags & encomsp::REQUEST_INTERACT != 0 {
                if !self.control && !self.asked {
                    self.holder = id;
                    self.tag = tag;
                    self.asked = true;
                    self.requested = flags;
                    out.push(Event::ControlRequest(true));
                }
            } else if id == self.holder {
                // The viewer gives control back: taken at once, confirmed with its entry.
                self.asked = false;
                if self.control {
                    self.control = false;
                    out.push(Event::ControlRequest(false));
                    out.push(Event::Control(false));
                    let mut answer =
                        encomsp::control_response_tagged(encomsp::REQUEST_VIEW, id, 0, tag);
                    answer.extend(self.meeting_level(self.holder));
                    answer.extend(self.viewer_entry(false));
                    for message in self.on_encomsp(answer)? {
                        out.push(Event::Send(message));
                    }
                }
            }
        }
        Ok(())
    }

    /// A participant the meeting's MCU names: our own entry (IS_PARTICIPANT) gives our ID, every
    /// other participant is listed back with MAY_VIEW and the flag that offers "Request
    /// Control" (inference from the 1:1 sharer; observed in the lab: the Windows viewer in the
    /// meeting offered no "Request Control" before).
    fn on_participant(
        &mut self,
        id: u32,
        group: u32,
        flags: u16,
        name: String,
        out: &mut Vec<Event>,
    ) -> Result<(), Error> {
        if flags & encomsp::IS_PARTICIPANT != 0 {
            self.own_id = Some(id);
            return Ok(());
        }
        if self.own_id == Some(id) || self.viewers.iter().any(|p| p.id == id) {
            return Ok(());
        }
        // A bounded list (design: an MCU meeting has at most a few hundred participants).
        if self.viewers.len() >= MAX_PARTICIPANTS {
            return Ok(());
        }
        let group = if group == 0 { MEETING_GROUP } else { group };
        self.viewers.push(Participant { id, group, name });
        let mut entry = self.meeting_level(id);
        entry.extend(self.entry(id, false));
        for message in self.on_encomsp(entry)? {
            out.push(Event::Send(message));
        }
        Ok(())
    }

    /// A participant left the meeting: a request of theirs is void, their control ends.
    fn on_participant_left(&mut self, id: u32, out: &mut Vec<Event>) {
        self.viewers.retain(|p| p.id != id);
        if id != self.holder {
            return;
        }
        if self.asked {
            self.asked = false;
            out.push(Event::ControlRequest(false));
        }
        if self.control {
            self.control = false;
            out.push(Event::Control(false));
        }
    }

    fn on_fast_path_input(&mut self, events: &[FastPathInputEvent], out: &mut Vec<Event>) {
        let events: Vec<RemoteInput> = events.iter().filter_map(fast_path_input).collect();
        self.report_input(events, out);
    }

    /// Input reaches the user's desktop only while the viewer has control.
    fn report_input(&mut self, events: Vec<RemoteInput>, out: &mut Vec<Event>) {
        if !self.control || events.is_empty() {
            return;
        }
        let (w, h) = (self.config.width, self.config.height);
        let clamp = |x: u16, y: u16| (x.min(w.saturating_sub(1)), y.min(h.saturating_sub(1)));
        let events = events
            .into_iter()
            .map(|e| match e {
                RemoteInput::Move { x, y } => {
                    let (x, y) = clamp(x, y);
                    RemoteInput::Move { x, y }
                }
                RemoteInput::Button { x, y, button, down } => {
                    let (x, y) = clamp(x, y);
                    RemoteInput::Button { x, y, button, down }
                }
                RemoteInput::Wheel {
                    x,
                    y,
                    delta,
                    horizontal,
                } => {
                    let (x, y) = clamp(x, y);
                    RemoteInput::Wheel {
                        x,
                        y,
                        delta,
                        horizontal,
                    }
                }
                other => other,
            })
            .collect();
        out.push(Event::Input(events));
    }
}

/// A Share Control PDU from us to the viewer: a Send Data Indication on the I/O channel
/// (IronRDP's `encode_share_control` builds the client's Send Data Request).
fn share_control(pdu: ShareControlPdu) -> Result<Vec<u8>, Error> {
    let header = ShareControlHeader {
        share_control_pdu: pdu,
        pdu_source: USER_CHANNEL,
        share_id: SHARE_ID,
    };
    indication(
        IO_CHANNEL,
        encode_vec(&header).map_err(|e| protocol("encode", e))?,
    )
}

/// A Share Data PDU from us to the viewer on the I/O channel.
fn share_data(pdu: ShareDataPdu) -> Result<Vec<u8>, Error> {
    share_control(ShareControlPdu::Data(ShareDataHeader {
        share_data_pdu: pdu,
        stream_priority: StreamPriority::Medium,
        compression_flags: CompressionFlags::empty(),
        compression_type: CompressionType::K8,
    }))
}

/// A pointer event ([MS-RDPBCGR] §2.2.8.1.1.3.1.1.3) as our input.
fn mouse(flags: PointerFlags, wheel: i16, x: u16, y: u16) -> Option<RemoteInput> {
    if flags.intersects(PointerFlags::VERTICAL_WHEEL | PointerFlags::HORIZONTAL_WHEEL) {
        return Some(RemoteInput::Wheel {
            x,
            y,
            delta: wheel,
            horizontal: flags.contains(PointerFlags::HORIZONTAL_WHEEL),
        });
    }
    let button = if flags.contains(PointerFlags::LEFT_BUTTON) {
        Some(Button::Left)
    } else if flags.contains(PointerFlags::RIGHT_BUTTON) {
        Some(Button::Right)
    } else if flags.contains(PointerFlags::MIDDLE_BUTTON_OR_WHEEL) {
        Some(Button::Middle)
    } else {
        None
    };
    match button {
        Some(button) => Some(RemoteInput::Button {
            x,
            y,
            button,
            down: flags.contains(PointerFlags::DOWN),
        }),
        None if flags.contains(PointerFlags::MOVE) => Some(RemoteInput::Move { x, y }),
        None => None,
    }
}

fn fast_path_input(event: &FastPathInputEvent) -> Option<RemoteInput> {
    match event {
        FastPathInputEvent::KeyboardEvent(flags, code) => Some(RemoteInput::Key {
            scancode: *code,
            extended: flags.contains(KeyboardFlags::EXTENDED),
            down: !flags.contains(KeyboardFlags::RELEASE),
        }),
        FastPathInputEvent::UnicodeKeyboardEvent(flags, unit) => Some(RemoteInput::Unicode {
            unit: *unit,
            down: !flags.contains(KeyboardFlags::RELEASE),
        }),
        FastPathInputEvent::MouseEvent(m) => mouse(
            m.flags,
            m.number_of_wheel_rotation_units,
            m.x_position,
            m.y_position,
        ),
        _ => None,
    }
}

fn slow_path_input(event: &InputEvent) -> Option<RemoteInput> {
    use ironrdp_pdu::input::scan_code::KeyboardFlags as SlowKeyboard;
    use ironrdp_pdu::input::unicode::KeyboardFlags as SlowUnicode;
    match event {
        InputEvent::ScanCode(k) => Some(RemoteInput::Key {
            scancode: u8::try_from(k.key_code).ok()?,
            extended: k.flags.contains(SlowKeyboard::EXTENDED),
            down: !k.flags.contains(SlowKeyboard::RELEASE),
        }),
        InputEvent::Unicode(u) => Some(RemoteInput::Unicode {
            unit: u.unicode_code,
            down: !u.flags.contains(SlowUnicode::RELEASE),
        }),
        InputEvent::Mouse(m) => mouse(
            m.flags,
            m.number_of_wheel_rotation_units,
            m.x_position,
            m.y_position,
        ),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
