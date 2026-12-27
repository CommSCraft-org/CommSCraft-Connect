//! The RDP viewer of application sharing (function 43): CommSCraft's adapter around IronRDP.
//!
//! The sharer is the RDP server, the viewer the RDP client. The bytes run over the RTP data
//! stream of `media::data` (MS-RTASPF); this crate only turns bytes into bytes and pictures and
//! knows no sockets. The connection sequence is our own ([MS-RDPBCGR] 20250520 §1.3.1.1) with
//! IronRDP's PDU types: X.224 Connection Request with standard RDP security, MCS Connect
//! Initial, Erect Domain, Attach User, Channel Join, Client Info, licensing (expected to end at
//! once), Demand/Confirm Active and the finalization. After that IronRDP's active stage decodes
//! the screen updates into an RGBA image. The Windows sharer draws through the graphics
//! pipeline ([MS-RDPEGFX]) on the dynamic channels (`drdynvc`), not with bitmap updates
//! (observed in the lab): we ask for `drdynvc` as the Windows viewer does and offer the pipeline's
//! capability sets without AVC (H.264), so RemoteFX, planar and ClearCodec are decoded in
//! IronRDP's Rust code.
//!
//! What MS-RTASPF 20250520 requires: encryption level "None" (§1.5, p. 7), no bulk compression
//! between viewer and the sharer's side (§1.5), and no Security Exchange PDU (§3.1.5, p. 9) – so
//! we offer no encryption method and send none. The FriendlyName of [MS-RDPEMC] is the
//! participants' SIP URI (§3.1, p. 9); the sharer sends it on the multiparty channel `encomsp`,
//! which we join. On it the viewer asks for control ([MS-RDPEMC] v20240423 §2.2.4.3, module
//! `encomsp`); once the sharer lists us with MAY_INTERACT, mouse and keyboard go to the sharer
//! as fast-path input ([MS-RDPBCGR] §2.2.8.1.2) – never before.
//!
//! Security by design: the input is hostile; PDUs are framed with IronRDP's length check and at
//! most [`MAX_PDU`] bytes, the input buffer is bounded, every decode error ends the session, the
//! screen size is bounded ([`MAX_SIDE`], [`MAX_PIXELS`]) before its picture is allocated. Every
//! length a peer announces before we hold the data is checked before IronRDP sees it (issue
//! #489, SR-91): a static channel message ([`MAX_CHANNEL_MESSAGE`]), a dynamic channel message
//! ([`MAX_DVC_MESSAGE`]), a graphics message's declared size, the graphics output size of a
//! reset and the surfaces created (each and together, [`MAX_SURFACES`],
//! [`MAX_SURFACE_PIXELS`]).

#![warn(missing_docs)]

use ironrdp_core::{decode, encode_vec, impl_as_any};
use ironrdp_dvc::{DrdynvcClient, DvcClientProcessor, DvcMessage, DvcProcessor};
use ironrdp_egfx::client::{GraphicsPipelineClient, GraphicsPipelineHandler};
use ironrdp_egfx::pdu::{
    CapabilitiesV103Flags, CapabilitiesV104Flags, CapabilitiesV107Flags, CapabilitiesV10Flags,
    CapabilitiesV8Flags, CapabilitySet as EgfxCapabilitySet,
};
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_graphics::zgfx;
use ironrdp_pdu::gcc::{
    ChannelDef, ChannelName, ChannelOptions, ClientCoreData, ClientCoreOptionalData,
    ClientEarlyCapabilityFlags, ClientGccBlocks, ClientNetworkData, ClientSecurityData, ColorDepth,
    ConnectionType, EncryptionMethod, HighColorDepth, RdpVersion, SecureAccessSequence,
    SupportedColorDepths,
};
use ironrdp_pdu::mcs;
use ironrdp_pdu::nego::{
    ConnectionConfirm, ConnectionRequest, NegoRequestData, RequestFlags, SecurityProtocol,
};
use ironrdp_pdu::rdp::capability_sets::{
    Bitmap, BitmapCache, BitmapDrawingFlags, Brush, CacheDefinition, CacheEntry, CapabilitySet,
    ClientConfirmActive, DemandActive, General, GeneralExtraFlags, GlyphCache, GlyphSupportLevel,
    Input, InputFlags, MultifragmentUpdate, OffscreenBitmapCache, Order, OrderFlags,
    OrderSupportExFlags, Pointer, SupportLevel, VirtualChannel, VirtualChannelFlags,
    BITMAP_CACHE_ENTRIES_NUM, GLYPH_CACHE_NUM, SERVER_CHANNEL_ID,
};
use ironrdp_pdu::rdp::client_info::{
    AddressFamily, ClientInfo, ClientInfoFlags, CompressionType, Credentials, ExtendedClientInfo,
    ExtendedClientOptionalInfo,
};
use ironrdp_pdu::rdp::finalization_messages::{ControlAction, ControlPdu, FontPdu, SynchronizePdu};
use ironrdp_pdu::rdp::headers::{
    BasicSecurityHeader, BasicSecurityHeaderFlags, ShareControlPdu, ShareDataPdu,
};
use ironrdp_pdu::rdp::ClientInfoPdu;
use ironrdp_pdu::x224::{X224Data, X224};
use ironrdp_pdu::Action;
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{
    composite_graphics_pipeline, ActiveStage, ActiveStageBuilder, ActiveStageOutput,
};
use ironrdp_svc::{StaticChannelSet, SvcClientProcessor, SvcMessage, SvcProcessor};
use std::borrow::Cow;

pub mod encomsp;

/// Largest RDP PDU taken (design; [MS-RDPBCGR] PDUs are at most 16 bit long, fast-path 15 bit).
pub const MAX_PDU: usize = 64 * 1024;
/// Most bytes waiting for a whole PDU (design).
pub const MAX_BUFFER: usize = 4 * MAX_PDU;
/// Largest screen side taken (design).
pub const MAX_SIDE: u16 = 8192;
/// Largest screen area taken (design, issue #209): two 4K screens side by side (7680 × 2160),
/// about 63 MiB as RGBA – a sharer cannot make the viewer allocate the 256 MiB of 8192 × 8192.
pub const MAX_PIXELS: u32 = 7680 * 2160;

/// Whether a screen size the sharer announces is taken: both sides 1..=[`MAX_SIDE`] and the
/// area at most [`MAX_PIXELS`].
pub fn screen_size_ok(width: u16, height: u16) -> bool {
    width > 0
        && height > 0
        && width <= MAX_SIDE
        && height <= MAX_SIDE
        && u32::from(width) * u32::from(height) <= MAX_PIXELS
}

/// Why the session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The input broke the protocol (the step it broke).
    Protocol(String),
    /// The sharer refused the connection or ended it.
    Refused(String),
    /// A message beyond a bound.
    TooLarge,
}

/// What the viewer reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Bytes to send to the sharer.
    Send(Vec<u8>),
    /// The session is active; the screen has this size.
    Active {
        /// Width in pixels.
        width: u16,
        /// Height in pixels.
        height: u16,
    },
    /// The screen changed (inclusive rectangle); read it with [`Viewer::image`].
    Updated {
        /// Left column.
        left: u16,
        /// Top row.
        top: u16,
        /// Right column.
        right: u16,
        /// Bottom row.
        bottom: u16,
    },
    /// The sharer ended the session.
    Ended(String),
    /// Our control level changed: we may (or may no longer) use mouse and keyboard on the
    /// shared screen ([MS-RDPEMC] §2.2.4.1 MAY_INTERACT).
    Control(bool),
    /// The sharer answered our control request (its reason code, [MS-RDPEMC] §2.2.4.4).
    ControlAnswer(u32),
}

/// A mouse button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Button {
    /// The left button.
    Left,
    /// The right button.
    Right,
    /// The middle button (the wheel).
    Middle,
}

/// Mouse and keyboard input for the shared screen (screen coordinates of the sharer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserInput {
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
    /// Wheel turned: positive away from the user, in units of 120 per notch.
    Wheel {
        /// Column.
        x: u16,
        /// Row.
        y: u16,
        /// See above.
        delta: i16,
    },
    /// A key by its scan code ([MS-RDPBCGR] §2.2.8.1.2.2.1); `extended` for the E0 keys.
    Key {
        /// The scan code.
        scancode: u8,
        /// See above.
        extended: bool,
        /// Pressed (`true`) or released.
        down: bool,
    },
    /// A character as UTF-16 code unit ([MS-RDPBCGR] §2.2.8.1.2.2.2).
    Unicode {
        /// The code unit.
        unit: u16,
        /// Pressed (`true`) or released.
        down: bool,
    },
}

/// Most `encomsp` PDUs kept until the viewer reads them (design).
const MAX_ENCOMSP_PENDING: usize = 256;

/// Settings of the viewer.
#[derive(Debug, Clone)]
pub struct Config {
    /// The screen size we ask for (the sharer decides).
    pub width: u16,
    /// See `width`.
    pub height: u16,
    /// Our SIP URI (the participant's name, MS-RTASPF §3.1).
    pub sip_uri: String,
    /// Our computer's name (at most 15 characters are sent).
    pub client_name: String,
}

/// The `encomsp` channel: its PDUs decoded and kept for the viewer ([MS-RDPEMC]).
#[derive(Debug, Default)]
struct Encomsp {
    pending: Vec<encomsp::Pdu>,
    broken: Option<encomsp::Error>,
}

impl_as_any!(Encomsp);

impl SvcProcessor for Encomsp {
    fn channel_name(&self) -> ChannelName {
        ChannelName::from_static(b"encomsp\0")
    }

    fn process(&mut self, payload: &[u8]) -> ironrdp_pdu::PduResult<Vec<SvcMessage>> {
        match encomsp::decode(payload) {
            Ok(pdus) => {
                let room = MAX_ENCOMSP_PENDING.saturating_sub(self.pending.len());
                if pdus.len() > room {
                    self.broken = Some(encomsp::Error::Length);
                }
                self.pending.extend(pdus.into_iter().take(room));
            }
            Err(e) => self.broken = Some(e),
        }
        Ok(Vec::new())
    }
}

impl SvcClientProcessor for Encomsp {}

/// Largest decompressed graphics pipeline message we accept. The format would allow 65 535
/// segments of up to 65 535 bytes each ([MS-RDPEGFX] 20260511 §3.1.9.1.2, p. 79); 16 MiB holds
/// a full 4K frame in 32 bits per pixel and bounds what a hostile peer can make us allocate.
const MAX_GFX_MESSAGE: usize = 16 * 1024 * 1024;

/// Largest static virtual channel message reassembled (design): `drdynvc` carries one dynamic
/// channel PDU per message (a chunk of at most 1 600 octets), `encomsp` short PDUs. The header's
/// `length` is the whole message ([MS-RDPBCGR] 20260309 §2.2.6.1.1, p. 133), up to 4 GiB.
pub const MAX_CHANNEL_MESSAGE: u32 = 64 * 1024;
/// Largest dynamic channel message reassembled: a graphics message wrapped uncompressed, and
/// room for its headers. The Data First PDU's `Length` is the whole message ([MS-RDPEDYC]
/// 20240423 §2.2.3.1, p. 23; §2.2.3.3, p. 25), up to 4 GiB.
pub const MAX_DVC_MESSAGE: u64 = MAX_GFX_MESSAGE as u64 + 64 * 1024;
/// Most graphics surfaces alive at once, and their pixels together (design): one surface per
/// monitor – at most 16 ([MS-RDPEGFX] 20260511 §2.2.2.14, p. 29) – and some offscreen ones;
/// together twice [`MAX_PIXELS`] (about 126 MiB as RGBA). IronRDP bounds surfaces and caches
/// together at 256 MiB on top.
pub const MAX_SURFACES: usize = 64;
/// The pixels of all surfaces together (see [`MAX_SURFACES`]).
pub const MAX_SURFACE_PIXELS: u64 = 2 * MAX_PIXELS as u64;

/// CHANNEL_PDU_HEADER flags ([MS-RDPBCGR] 20260309 §2.2.6.1.1, pp. 133–134).
const CHANNEL_FLAG_FIRST: u32 = 0x0000_0001;
const CHANNEL_PACKET_COMPRESSED: u32 = 0x0020_0000;
/// Dynamic channel commands that announce a message's length ([MS-RDPEDYC] 20240423 §2.2.3.1,
/// p. 23; §2.2.3.3, p. 25).
const DVC_DATA_FIRST: u8 = 0x02;
const DVC_DATA_FIRST_COMPRESSED: u8 = 0x06;

/// Checks one chunk of static channel data before it is reassembled (SR-91): the
/// CHANNEL_PDU_HEADER (`length` u32, `flags` u32), and on `drdynvc` (`dynamic`) the length a
/// Data First PDU announces. Its header byte: `cbId` (bits 0–1), `Len` (bits 2–3) and `Cmd`
/// (bits 4–7); `cbId` and `Len` give the size of `ChannelId` and `Length` (1, 2 or 4 octets,
/// 3 is invalid; [MS-RDPEDYC] §2.2.3.1, p. 23). Bulk compression is not offered (no
/// INFO_COMPRESSION in the Client Info), so compressed channel data is refused.
fn channel_chunk_ok(user_data: &[u8], dynamic: bool) -> Result<(), Error> {
    let u32_at = |b: &[u8], at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
    };
    let (Some(length), Some(flags)) = (u32_at(user_data, 0), u32_at(user_data, 4)) else {
        return Err(Error::Protocol("channel data without header".into()));
    };
    if flags & CHANNEL_PACKET_COMPRESSED != 0 {
        return Err(Error::Protocol("compressed channel data".into()));
    }
    if flags & CHANNEL_FLAG_FIRST == 0 {
        return Ok(());
    }
    if length > MAX_CHANNEL_MESSAGE {
        return Err(Error::TooLarge);
    }
    if !dynamic {
        return Ok(());
    }
    let dvc = user_data.get(8..).unwrap_or_default();
    let Some(&b0) = dvc.first() else {
        return Ok(());
    };
    let cmd = b0 >> 4;
    if cmd != DVC_DATA_FIRST && cmd != DVC_DATA_FIRST_COMPRESSED {
        return Ok(());
    }
    let size = |code: u8| match code {
        0 => Some(1usize),
        1 => Some(2),
        2 => Some(4),
        _ => None,
    };
    let (Some(id_len), Some(len_len)) = (size(b0 & 3), size((b0 >> 2) & 3)) else {
        return Err(Error::Protocol("dynamic channel header".into()));
    };
    let Some(field) = dvc.get(1 + id_len..1 + id_len + len_len) else {
        return Err(Error::Protocol("dynamic channel header".into()));
    };
    let total = field
        .iter()
        .rev()
        .fold(0u64, |v, &b| (v << 8) | u64::from(b));
    if total > MAX_DVC_MESSAGE {
        return Err(Error::TooLarge);
    }
    Ok(())
}

/// RDPGFX_CMDID_WIRETOSURFACE_1 ([MS-RDPEGFX] 20260511 §2.2.1.5, p. 17).
const CMD_WIRE_TO_SURFACE_1: u16 = 0x0001;
/// RDPGFX_CMDID_CREATESURFACE, _DELETESURFACE, _RESETGRAPHICS (§2.2.1.5, p. 17): surfaceId,
/// width, height (u16 each) after the header (§2.2.2.9, p. 26); surfaceId (§2.2.2.10, p. 26);
/// width, height (u32 each, at most 32 766; §2.2.2.14, pp. 28–29).
const CMD_CREATE_SURFACE: u16 = 0x0009;
const CMD_DELETE_SURFACE: u16 = 0x000A;
const CMD_RESET_GRAPHICS: u16 = 0x000E;
/// RDP_SEGMENTED_DATA descriptor MULTIPART: segmentCount (u16) and uncompressedSize (u32) follow
/// ([MS-RDPEGFX] 20260511 §2.2.5.1, p. 72).
const ZGFX_MULTIPART: u8 = 0xE1;
/// RDPGFX_CODECID_CAVIDEO, RemoteFX ([MS-RDPEGFX] 20260511 §2.2.2.1, p. 19).
const CODEC_CAVIDEO: u16 = 0x0003;
/// The codec ID the application sharing MCU puts on RemoteFX tiles: not in the list of
/// [MS-RDPEGFX] §2.2.2.1, but its bitmap data is a RemoteFX stream, starting with TS_RFX_SYNC
/// (block type 0xCCC0, magic 0xCACCACCA, version 0x0100; [MS-RDPRFX] 20240423 §2.2.2.2.1,
/// p. 20) (observed in the lab, inference from the observed bytes).
const CODEC_MCU_REMOTEFX: u16 = 0x0005;

/// The graphics surfaces alive, by ID, with their pixels (SR-91).
#[derive(Debug, Default)]
struct Surfaces {
    pixels: std::collections::BTreeMap<u16, u64>,
}

impl Surfaces {
    /// One PDU of a decompressed graphics message, before IronRDP allocates for it: the output
    /// size of a reset within the screen limits ([`screen_size_ok`]), a created surface within
    /// them as well and within [`MAX_SURFACES`] and [`MAX_SURFACE_PIXELS`] together.
    fn take(&mut self, cmd: u16, pdu: &[u8]) -> Result<(), Error> {
        let u16_at = |at: usize| -> Option<u16> {
            Some(u16::from_le_bytes(pdu.get(at..at + 2)?.try_into().ok()?))
        };
        let u32_at = |at: usize| -> Option<u32> {
            Some(u32::from_le_bytes(pdu.get(at..at + 4)?.try_into().ok()?))
        };
        let bad = |what: &str| Error::Protocol(format!("graphics pipeline: {what}"));
        match cmd {
            CMD_RESET_GRAPHICS => {
                let (Some(w), Some(h)) = (u32_at(8), u32_at(12)) else {
                    return Err(bad("short reset"));
                };
                let fits = u16::try_from(w)
                    .ok()
                    .zip(u16::try_from(h).ok())
                    .is_some_and(|(w, h)| screen_size_ok(w, h));
                if !fits {
                    return Err(Error::TooLarge);
                }
                // IronRDP's client drops every surface on a reset (its allocation is what is
                // counted here; §3.3.5.14, p. 99 only requires the output to be resized).
                self.pixels.clear();
            }
            CMD_CREATE_SURFACE => {
                let (Some(id), Some(w), Some(h)) = (u16_at(8), u16_at(10), u16_at(12)) else {
                    return Err(bad("short surface"));
                };
                if !screen_size_ok(w, h) {
                    return Err(Error::TooLarge);
                }
                self.pixels.remove(&id);
                let total: u64 = self.pixels.values().sum::<u64>() + u64::from(w) * u64::from(h);
                if self.pixels.len() >= MAX_SURFACES || total > MAX_SURFACE_PIXELS {
                    return Err(Error::TooLarge);
                }
                self.pixels.insert(id, u64::from(w) * u64::from(h));
            }
            CMD_DELETE_SURFACE => {
                if let Some(id) = u16_at(8) {
                    self.pixels.remove(&id);
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// Walks a decompressed graphics message before IronRDP takes it: checks what it would
/// allocate ([`Surfaces::take`]) and rewrites the MCU's RemoteFX codec ID to
/// RDPGFX_CODECID_CAVIDEO in every RDPGFX_WIRE_TO_SURFACE_PDU_1. The message is a sequence of
/// PDUs, each starting with RDPGFX_HEADER (cmdId, flags, pduLength over the whole PDU;
/// [MS-RDPEGFX] §2.2.1.5, p. 16), the codec ID following the surface ID (§2.2.2.1, p. 19). A
/// malformed length stops the walk; IronRDP's decoder then reports it.
fn check_and_fix(message: &mut [u8], surfaces: &mut Surfaces) -> Result<(), Error> {
    let mut at = 0usize;
    while let Some(rest) = message.get_mut(at..) {
        let Some(h) = rest.get(..8).and_then(|h| <[u8; 8]>::try_from(h).ok()) else {
            return Ok(());
        };
        let cmd = u16::from_le_bytes([h[0], h[1]]);
        let Ok(len) = usize::try_from(u32::from_le_bytes([h[4], h[5], h[6], h[7]])) else {
            return Ok(());
        };
        if len < 8 || len > rest.len() {
            return Ok(());
        }
        surfaces.take(cmd, rest.get(..len).unwrap_or_default())?;
        if cmd == CMD_WIRE_TO_SURFACE_1 && len >= 12 {
            if let Some(codec) = rest.get_mut(10..12) {
                if *codec == CODEC_MCU_REMOTEFX.to_le_bytes() {
                    codec.copy_from_slice(&CODEC_CAVIDEO.to_le_bytes());
                }
            }
        }
        at = at.saturating_add(len);
    }
    Ok(())
}

/// The graphics pipeline behind a filter for the MCU's codec ID: decompresses each message
/// with its own bulk decompressor ([MS-RDPEGFX] §2.2.5, p. 72; §3.1.9.1, p. 79), rewrites the codec IDs and
/// hands the message on uncompressed to IronRDP's pipeline client.
struct GfxCodecIds {
    inner: GraphicsPipelineClient,
    zgfx: zgfx::Decompressor,
    surfaces: Surfaces,
}

impl GfxCodecIds {
    fn new(inner: GraphicsPipelineClient) -> Self {
        Self {
            inner,
            zgfx: zgfx::Decompressor::new(),
            surfaces: Surfaces::default(),
        }
    }
}

impl_as_any!(GfxCodecIds);

impl DvcProcessor for GfxCodecIds {
    fn channel_name(&self) -> &str {
        self.inner.channel_name()
    }

    fn start(&mut self, channel_id: u32) -> ironrdp_pdu::PduResult<Vec<DvcMessage>> {
        self.inner.start(channel_id)
    }

    fn process(
        &mut self,
        channel_id: u32,
        payload: &[u8],
    ) -> ironrdp_pdu::PduResult<Vec<DvcMessage>> {
        // SR-91: a multipart message says its size before it is decompressed; more than we take
        // is refused at once (IronRDP stops at the declared size, one segment past it at most).
        if payload.first() == Some(&ZGFX_MULTIPART) {
            let declared = payload
                .get(3..7)
                .and_then(|b| <[u8; 4]>::try_from(b).ok())
                .map(u32::from_le_bytes);
            if declared.is_none_or(|n| n as usize > MAX_GFX_MESSAGE) {
                return Err(ironrdp_pdu::pdu_other_err!(
                    "graphics pipeline",
                    "message too large"
                ));
            }
        }
        let mut message = Vec::new();
        self.zgfx
            .decompress(payload, &mut message)
            .map_err(|e| ironrdp_pdu::pdu_other_err!("graphics pipeline", source: e))?;
        if message.len() > MAX_GFX_MESSAGE {
            return Err(ironrdp_pdu::pdu_other_err!(
                "graphics pipeline",
                "message too large"
            ));
        }
        if let Err(e) = check_and_fix(&mut message, &mut self.surfaces) {
            return Err(ironrdp_pdu::pdu_other_err!(
                "graphics pipeline",
                if matches!(e, Error::TooLarge) {
                    "surface or output too large"
                } else {
                    "malformed command"
                }
            ));
        }
        self.inner
            .process(channel_id, &zgfx::wrap_uncompressed(&message))
    }

    fn close(&mut self, channel_id: u32) {
        self.inner.close(channel_id);
    }
}

impl DvcClientProcessor for GfxCodecIds {}

/// Fuzzing entry (issue #489), not part of the API: hostile bytes through the checks in front
/// of IronRDP and the graphics pipeline itself – as static channel data (`drdynvc` or
/// `encomsp`) and as graphics messages, each split off by a two-octet length.
#[doc(hidden)]
pub fn fuzz_graphics(data: &[u8]) {
    let mut gfx = GfxCodecIds::new(GraphicsPipelineClient::new(Box::new(Gfx), None));
    if gfx.start(1).is_err() {
        return;
    }
    let mut rest = data;
    while let [kind, a, b, tail @ ..] = rest {
        let n = (usize::from(*a) << 8 | usize::from(*b)).min(tail.len());
        let (chunk, after) = tail.split_at(n);
        match kind % 3 {
            0 => {
                let _ = channel_chunk_ok(chunk, true);
            }
            1 => {
                let _ = channel_chunk_ok(chunk, false);
            }
            _ => {
                let mut message = chunk.to_vec();
                let _ = check_and_fix(&mut message, &mut Surfaces::default());
                if gfx.process(1, chunk).is_err() {
                    return;
                }
            }
        }
        rest = after;
    }
}

/// The static channels we ask for: `drdynvc` and `encomsp`.
const STATIC_CHANNELS: usize = 2;

/// The graphics pipeline's handler: the capability sets without H.264 (AVC), whose decoder
/// runs only in the sandboxed window process; RemoteFX, planar and ClearCodec are decoded in
/// IronRDP's Rust code. Version 10.1 is left out (it has no flag to switch AVC off), 8.1 too.
struct Gfx;

impl GraphicsPipelineHandler for Gfx {
    fn capabilities(&self) -> Vec<EgfxCapabilitySet> {
        vec![
            EgfxCapabilitySet::V10_7 {
                flags: CapabilitiesV107Flags::SMALL_CACHE | CapabilitiesV107Flags::AVC_DISABLED,
            },
            EgfxCapabilitySet::V10_6 {
                flags: CapabilitiesV104Flags::SMALL_CACHE | CapabilitiesV104Flags::AVC_DISABLED,
            },
            EgfxCapabilitySet::V10_5 {
                flags: CapabilitiesV104Flags::SMALL_CACHE | CapabilitiesV104Flags::AVC_DISABLED,
            },
            EgfxCapabilitySet::V10_4 {
                flags: CapabilitiesV104Flags::SMALL_CACHE | CapabilitiesV104Flags::AVC_DISABLED,
            },
            EgfxCapabilitySet::V10_3 {
                flags: CapabilitiesV103Flags::AVC_DISABLED,
            },
            EgfxCapabilitySet::V10_2 {
                flags: CapabilitiesV10Flags::SMALL_CACHE | CapabilitiesV10Flags::AVC_DISABLED,
            },
            EgfxCapabilitySet::V10 {
                flags: CapabilitiesV10Flags::SMALL_CACHE | CapabilitiesV10Flags::AVC_DISABLED,
            },
            EgfxCapabilitySet::V8 {
                flags: CapabilitiesV8Flags::SMALL_CACHE,
            },
        ]
    }
}

enum State {
    WaitConfirm,
    WaitConnectResponse,
    WaitAttach,
    WaitJoin { remaining: Vec<u16> },
    WaitDemandActive,
    WaitFinalization { share_id: u32, font_map: bool },
    Active(Box<ActiveStage>),
    Ended,
}

/// The RDP viewer: bytes from the sharer in, bytes to the sharer and screen updates out.
pub struct Viewer {
    config: Config,
    state: State,
    buffer: Vec<u8>,
    io_channel: u16,
    user_channel: u16,
    /// The static channels' IDs from the server, in the order we asked for them
    /// ([`STATIC_CHANNELS`]).
    static_channels: Vec<u16>,
    image: Option<DecodedImage>,
    /// Our own entry in the participant list ([MS-RDPEMC] §2.2.4.1).
    own: encomsp::Own,
    /// Our request for control waits for the sharer's answer (a response to giving control
    /// back is no answer to report).
    asking: bool,
}

/// The cookie's name: the first 9 characters of our SIP URI with its scheme, as the Windows
/// viewer sends it (for sip:alice@contoso.com: `Cookie: mstshash=sip:alice`, observed in the lab); printable characters only.
fn cookie_name(sip_uri: &str) -> String {
    let uri = sip_uri.trim();
    let uri = if uri.starts_with("sip:") {
        uri.to_string()
    } else {
        format!("sip:{uri}")
    };
    uri.chars()
        .filter(|c| c.is_ascii_graphic())
        .take(9)
        .collect()
}

fn protocol(step: &str, e: impl std::fmt::Display) -> Error {
    Error::Protocol(format!("{step}: {e}"))
}

/// An error with its chain of sources, so the cause below IronRDP's context reaches the log.
fn with_sources(e: &dyn std::error::Error) -> String {
    let mut msg = e.to_string();
    let mut src = e.source();
    while let Some(s) = src {
        msg.push_str(": ");
        msg.push_str(&s.to_string());
        src = s.source();
    }
    msg
}

fn x224<T>(pdu: T) -> Result<Vec<u8>, Error>
where
    X224<T>: ironrdp_core::Encode,
{
    encode_vec(&X224(pdu)).map_err(|e| protocol("encode", e))
}

impl Viewer {
    /// A new viewer and the first bytes to send (the X.224 Connection Request with standard RDP
    /// security, [MS-RDPBCGR] §2.2.1.1: `requestedProtocols` PROTOCOL_RDP = 0).
    pub fn new(config: Config) -> Result<(Viewer, Vec<u8>), Error> {
        let request = ConnectionRequest {
            // The routing cookie `mstshash` ([MS-RDPBCGR] §2.2.1.1) as the Windows viewer
            // sends it (observed in the lab).
            nego_data: Some(NegoRequestData::cookie(cookie_name(&config.sip_uri))),
            flags: RequestFlags::empty(),
            protocol: SecurityProtocol::empty(),
            correlation_info: None,
        };
        let bytes = x224(request)?;
        Ok((
            Viewer {
                config,
                state: State::WaitConfirm,
                buffer: Vec::new(),
                io_channel: 0,
                user_channel: 0,
                static_channels: Vec::new(),
                image: None,
                own: encomsp::Own::default(),
                asking: false,
            },
            bytes,
        ))
    }

    /// The decoded screen (RGBA, `width * 4` bytes per row) once the session is active.
    pub fn image(&self) -> Option<(u16, u16, &[u8])> {
        self.image
            .as_ref()
            .map(|i| (i.width(), i.height(), i.data()))
    }

    /// Whether the session is active.
    pub fn active(&self) -> bool {
        matches!(self.state, State::Active(_))
    }

    /// Whether the sharer lets us use mouse and keyboard ([MS-RDPEMC] MAY_INTERACT).
    pub fn has_control(&self) -> bool {
        self.own.may_interact()
    }

    /// Asks the sharer for control (`true`) or gives it back (`false`): the Change Participant
    /// Control Level PDU on `encomsp` ([MS-RDPEMC] §2.2.4.3), REQUEST_VIEW with or without
    /// REQUEST_INTERACT. Needs an active session and our participant ID.
    pub fn request_control(&mut self, on: bool) -> Result<Vec<u8>, Error> {
        let id = self
            .own
            .id
            .ok_or_else(|| Error::Protocol("no participant ID from the sharer yet".into()))?;
        let State::Active(stage) = &self.state else {
            return Err(Error::Protocol("session not active".into()));
        };
        let flags = if on {
            encomsp::REQUEST_INTERACT | encomsp::ALLOW_CONTROL_REQUESTS
        } else {
            encomsp::REQUEST_VIEW
        };
        let message = SvcMessage::from(encomsp::control_change(flags, id));
        let bytes = stage
            .process_svc_processor_messages(ironrdp_svc::SvcProcessorMessages::<Encomsp>::new(
                vec![message],
            ))
            .map_err(|e| protocol("control request", with_sources(&e)))?;
        self.asking = on;
        Ok(bytes)
    }

    /// Mouse and keyboard input as fast-path input PDUs ([MS-RDPBCGR] §2.2.8.1.2), only while
    /// we have control; coordinates are kept inside the screen.
    pub fn input(&mut self, events: &[UserInput]) -> Result<Vec<Vec<u8>>, Error> {
        use ironrdp_pdu::input::fast_path::{FastPathInputEvent, KeyboardFlags};
        use ironrdp_pdu::input::mouse::{MousePdu, PointerFlags};
        if !self.own.may_interact() {
            return Ok(Vec::new());
        }
        let (Some(image), State::Active(stage)) = (self.image.as_mut(), &mut self.state) else {
            return Ok(Vec::new());
        };
        let (w, h) = (image.width(), image.height());
        let clamp = |x: u16, y: u16| (x.min(w.saturating_sub(1)), y.min(h.saturating_sub(1)));
        let mouse = |flags: PointerFlags, x: u16, y: u16, wheel: i16| {
            let (x, y) = clamp(x, y);
            FastPathInputEvent::MouseEvent(MousePdu {
                flags,
                number_of_wheel_rotation_units: wheel,
                x_position: x,
                y_position: y,
            })
        };
        let list: Vec<FastPathInputEvent> = events
            .iter()
            .map(|e| match *e {
                UserInput::Move { x, y } => mouse(PointerFlags::MOVE, x, y, 0),
                UserInput::Button { x, y, button, down } => {
                    let mut f = match button {
                        Button::Left => PointerFlags::LEFT_BUTTON,
                        Button::Right => PointerFlags::RIGHT_BUTTON,
                        Button::Middle => PointerFlags::MIDDLE_BUTTON_OR_WHEEL,
                    };
                    if down {
                        f |= PointerFlags::DOWN;
                    }
                    mouse(f, x, y, 0)
                }
                // The rotation is 9 bits, its sign in WHEEL_NEGATIVE, which IronRDP sets
                // ([MS-RDPBCGR] §2.2.8.1.1.3.1.1.3).
                UserInput::Wheel { x, y, delta } => {
                    mouse(PointerFlags::VERTICAL_WHEEL, x, y, delta.clamp(-255, 255))
                }
                UserInput::Key {
                    scancode,
                    extended,
                    down,
                } => {
                    let mut f = KeyboardFlags::empty();
                    if !down {
                        f |= KeyboardFlags::RELEASE;
                    }
                    if extended {
                        f |= KeyboardFlags::EXTENDED;
                    }
                    FastPathInputEvent::KeyboardEvent(f, scancode)
                }
                UserInput::Unicode { unit, down } => FastPathInputEvent::UnicodeKeyboardEvent(
                    if down {
                        KeyboardFlags::empty()
                    } else {
                        KeyboardFlags::RELEASE
                    },
                    unit,
                ),
            })
            .collect();
        let outputs = stage
            .process_fastpath_input(image, &list)
            .map_err(|e| protocol("input", with_sources(&e)))?;
        Ok(outputs
            .into_iter()
            .filter_map(|o| match o {
                ActiveStageOutput::ResponseFrame(b) => Some(b),
                _ => None,
            })
            .collect())
    }

    /// Takes bytes from the sharer (in order, as `media::data` hands them over).
    pub fn on_bytes(&mut self, bytes: &[u8]) -> Result<Vec<Event>, Error> {
        if matches!(self.state, State::Ended) {
            return Ok(Vec::new());
        }
        if self.buffer.len().saturating_add(bytes.len()) > MAX_BUFFER {
            self.state = State::Ended;
            return Err(Error::TooLarge);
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
        Err(e)
    }

    fn on_pdu(&mut self, action: Action, pdu: &[u8], out: &mut Vec<Event>) -> Result<(), Error> {
        let state = std::mem::replace(&mut self.state, State::Ended);
        let next = match state {
            State::Active(mut stage) => {
                if self.on_active(&mut stage, action, pdu, out)? {
                    State::Ended
                } else {
                    State::Active(stage)
                }
            }
            _ if action != Action::X224 => {
                return Err(Error::Protocol("fast-path before activation".into()))
            }
            State::WaitConfirm => {
                let confirm = decode::<X224<ConnectionConfirm>>(pdu)
                    .map_err(|e| protocol("connection confirm", e))?
                    .0;
                match confirm {
                    ConnectionConfirm::Response { protocol: p, .. } if p.is_empty() => {}
                    ConnectionConfirm::Response { protocol: p, .. } => {
                        return Err(Error::Refused(format!("security protocol {p:?}")))
                    }
                    ConnectionConfirm::Failure { code } => {
                        return Err(Error::Refused(format!("{code:?}")))
                    }
                }
                out.push(Event::Send(self.connect_initial()?));
                State::WaitConnectResponse
            }
            State::WaitConnectResponse => {
                let data = decode::<X224<X224Data<'_>>>(pdu)
                    .map_err(|e| protocol("connect response", e))?
                    .0;
                let response = decode::<mcs::ConnectResponse>(data.data.as_ref())
                    .map_err(|e| protocol("connect response", e))?;
                let blocks = response.conference_create_response.gcc_blocks();
                if !blocks.security.encryption_method.is_empty() {
                    return Err(Error::Refused("RDP encryption required".into()));
                }
                self.io_channel = blocks.network.io_channel;
                self.static_channels = blocks
                    .network
                    .channel_ids
                    .iter()
                    .copied()
                    .take(STATIC_CHANNELS)
                    .collect();
                out.push(Event::Send(x224(mcs::ErectDomainPdu {
                    sub_height: 0,
                    sub_interval: 0,
                })?));
                out.push(Event::Send(x224(mcs::AttachUserRequest)?));
                State::WaitAttach
            }
            State::WaitAttach => {
                let confirm = decode::<X224<mcs::AttachUserConfirm>>(pdu)
                    .map_err(|e| protocol("attach user", e))?
                    .0;
                self.user_channel = confirm.initiator_id;
                let mut remaining = vec![self.user_channel, self.io_channel];
                remaining.extend(self.static_channels.iter().copied());
                for &channel_id in &remaining {
                    out.push(Event::Send(x224(mcs::ChannelJoinRequest {
                        initiator_id: self.user_channel,
                        channel_id,
                    })?));
                }
                State::WaitJoin { remaining }
            }
            State::WaitJoin { mut remaining } => {
                let confirm = decode::<X224<mcs::ChannelJoinConfirm>>(pdu)
                    .map_err(|e| protocol("channel join", e))?
                    .0;
                if confirm.result != 0 {
                    return Err(Error::Refused(format!(
                        "channel {} not joined",
                        confirm.requested_channel_id
                    )));
                }
                let before = remaining.len();
                remaining.retain(|&c| c != confirm.requested_channel_id);
                if remaining.len() == before {
                    return Err(Error::Protocol("unexpected channel join confirm".into()));
                }
                if remaining.is_empty() {
                    out.push(Event::Send(self.client_info()?));
                    State::WaitDemandActive
                } else {
                    State::WaitJoin { remaining }
                }
            }
            State::WaitDemandActive => self.on_demand_active(pdu, out)?,
            State::WaitFinalization { share_id, font_map } => {
                self.on_finalization(share_id, font_map, pdu, out)?
            }
            State::Ended => State::Ended,
        };
        self.state = next;
        Ok(())
    }

    /// MCS Connect Initial with the GCC blocks ([MS-RDPBCGR] §2.2.1.3): no encryption method
    /// (MS-RTASPF §1.5), the `encomsp` channel, 32-bit colour.
    fn connect_initial(&self) -> Result<Vec<u8>, Error> {
        let width = self.config.width.clamp(200, MAX_SIDE);
        let height = self.config.height.clamp(200, MAX_SIDE);
        let name: String = self
            .config
            .client_name
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .take(15)
            .collect();
        let blocks = ClientGccBlocks {
            core: ClientCoreData {
                version: RdpVersion::V5_PLUS,
                desktop_width: width,
                desktop_height: height,
                color_depth: ColorDepth::Bpp8,
                sec_access_sequence: SecureAccessSequence::Del,
                keyboard_layout: 0,
                client_build: 0,
                client_name: if name.is_empty() {
                    "commscraft".into()
                } else {
                    name
                },
                keyboard_type: ironrdp_pdu::gcc::KeyboardType::IBM_ENHANCED,
                keyboard_subtype: 0,
                keyboard_functional_keys_count: 12,
                ime_file_name: String::new(),
                optional_data: ClientCoreOptionalData {
                    post_beta2_color_depth: Some(ColorDepth::Bpp8),
                    client_product_id: Some(1),
                    serial_number: Some(0),
                    high_color_depth: Some(HighColorDepth::Bpp24),
                    supported_color_depths: Some(
                        SupportedColorDepths::BPP32
                            | SupportedColorDepths::BPP24
                            | SupportedColorDepths::BPP16
                            | SupportedColorDepths::BPP15,
                    ),
                    early_capability_flags: Some(
                        ClientEarlyCapabilityFlags::SUPPORT_ERR_INFO_PDU
                            | ClientEarlyCapabilityFlags::WANT_32_BPP_SESSION
                            | ClientEarlyCapabilityFlags::SUPPORT_DYN_VC_GFX_PROTOCOL,
                    ),
                    dig_product_id: Some(String::new()),
                    connection_type: Some(ConnectionType::NotUsed),
                    server_selected_protocol: Some(SecurityProtocol::empty()),
                    desktop_physical_width: None,
                    desktop_physical_height: None,
                    desktop_orientation: None,
                    desktop_scale_factor: None,
                    device_scale_factor: None,
                },
            },
            security: ClientSecurityData {
                encryption_methods: EncryptionMethod::empty(),
                ext_encryption_methods: 0,
            },
            // As the Windows viewer asks for them (observed in the lab): the dynamic channels, which
            // carry the graphics pipeline the sharer draws with, then the multiparty channel.
            network: Some(ClientNetworkData {
                channels: vec![
                    ChannelDef {
                        name: ChannelName::from_static(b"drdynvc\0"),
                        options: ChannelOptions::INITIALIZED
                            | ChannelOptions::ENCRYPT_RDP
                            | ChannelOptions::COMPRESS_RDP,
                    },
                    ChannelDef {
                        name: ChannelName::from_static(b"encomsp\0"),
                        options: ChannelOptions::INITIALIZED,
                    },
                ],
            }),
            cluster: None,
            monitor: None,
            message_channel: None,
            multi_transport_channel: None,
            monitor_extended: None,
        };
        let initial = mcs::ConnectInitial::with_gcc_blocks(blocks)
            .map_err(|e| protocol("connect initial", e))?;
        let data = encode_vec(&initial).map_err(|e| protocol("encode", e))?;
        x224(X224Data {
            data: Cow::Owned(data),
        })
    }

    /// The Client Info PDU ([MS-RDPBCGR] §2.2.1.11): no password, no compression
    /// (MS-RTASPF §1.5); the user name is our SIP URI (inference: the sharer shows the
    /// participant by the multiparty channel, not by this name).
    fn client_info(&self) -> Result<Vec<u8>, Error> {
        let user: String = self
            .config
            .sip_uri
            .trim_start_matches("sip:")
            .chars()
            .filter(|c| !c.is_control())
            .take(255)
            .collect();
        let info = ClientInfoPdu {
            security_header: BasicSecurityHeader {
                flags: BasicSecurityHeaderFlags::INFO_PKT,
            },
            client_info: ClientInfo {
                credentials: Credentials {
                    username: user,
                    password: String::new(),
                    domain: None,
                },
                password_cookie: None,
                code_page: 0,
                flags: ClientInfoFlags::MOUSE
                    | ClientInfoFlags::UNICODE
                    | ClientInfoFlags::LOGON_NOTIFY
                    | ClientInfoFlags::NO_AUDIO_PLAYBACK
                    | ClientInfoFlags::VIDEO_DISABLE,
                compression_type: CompressionType::K8,
                alternate_shell: String::new(),
                work_dir: String::new(),
                extra_info: ExtendedClientInfo {
                    address_family: AddressFamily::INET,
                    address: "0.0.0.0".into(),
                    dir: String::new(),
                    optional_data: ExtendedClientOptionalInfo::default(),
                },
            },
        };
        let data = encode_vec(&info).map_err(|e| protocol("encode", e))?;
        x224(mcs::SendDataRequest {
            initiator_id: self.user_channel,
            channel_id: self.io_channel,
            user_data: Cow::Owned(data),
        })
    }

    /// Licensing ends at once (a License Error PDU STATUS_VALID_CLIENT, [MS-RDPBCGR]
    /// §2.2.1.12) or is skipped; then the Demand Active PDU, answered with Confirm Active and
    /// the client's finalization PDUs (§2.2.1.13.2, §2.2.1.14–2.2.1.18).
    fn on_demand_active(&mut self, pdu: &[u8], out: &mut Vec<Event>) -> Result<State, Error> {
        let ind =
            mcs::decode_send_data_indication(pdu).map_err(|e| protocol("demand active", e))?;
        // A licensing PDU (security header with SEC_LICENSE_PKT, §2.2.1.12): the sharer has
        // nothing to license; a license request would need an answer we do not give (open), so
        // anything but the end of licensing stalls. Tried only when the PDU is no Share Control
        // PDU, whose length field could carry the same bit.
        let license = matches!(ind.user_data, [lo, hi, ..]
            if u16::from_le_bytes([*lo, *hi]) & BasicSecurityHeaderFlags::LICENSE_PKT.bits() != 0);
        let ctx = match ironrdp_pdu::rdp::headers::decode_share_control(ind) {
            Ok(ctx) => ctx,
            Err(_) if license => return Ok(State::WaitDemandActive),
            Err(e) => return Err(protocol("demand active", e)),
        };
        let ShareControlPdu::ServerDemandActive(demand) = ctx.pdu else {
            return Ok(State::WaitDemandActive);
        };
        let (width, height) = demand
            .pdu
            .capability_sets
            .iter()
            .find_map(|c| match c {
                CapabilitySet::Bitmap(b) => Some((b.desktop_width, b.desktop_height)),
                _ => None,
            })
            .unwrap_or((self.config.width, self.config.height));
        if !screen_size_ok(width, height) {
            return Err(Error::Protocol(format!("screen size {width}x{height}")));
        }
        let confirm = ShareControlPdu::ClientConfirmActive(confirm_active(width, height));
        let share_id = ctx.share_id;
        let mut buf = ironrdp_core::WriteBuf::new();
        ironrdp_pdu::rdp::headers::encode_share_control(
            self.user_channel,
            self.io_channel,
            share_id,
            confirm,
            &mut buf,
        )
        .map_err(|e| protocol("confirm active", e))?;
        out.push(Event::Send(buf.filled().to_vec()));
        for data in [
            ShareDataPdu::Synchronize(SynchronizePdu {
                target_user_id: self.user_channel,
            }),
            ShareDataPdu::Control(ControlPdu {
                action: ControlAction::Cooperate,
                grant_id: 0,
                control_id: 0,
            }),
            ShareDataPdu::Control(ControlPdu {
                action: ControlAction::RequestControl,
                grant_id: 0,
                control_id: 0,
            }),
            ShareDataPdu::FontList(FontPdu::default()),
        ] {
            let mut buf = ironrdp_core::WriteBuf::new();
            ironrdp_pdu::rdp::headers::encode_share_data(
                self.user_channel,
                self.io_channel,
                share_id,
                data,
                &mut buf,
            )
            .map_err(|e| protocol("finalization", e))?;
            out.push(Event::Send(buf.filled().to_vec()));
        }
        self.image = Some(DecodedImage::new(PixelFormat::RgbA32, width, height));
        Ok(State::WaitFinalization {
            share_id,
            font_map: false,
        })
    }

    /// The sharer's finalization PDUs end with the Font Map PDU (§2.2.1.22); then the active
    /// stage takes over.
    fn on_finalization(
        &mut self,
        share_id: u32,
        font_map: bool,
        pdu: &[u8],
        out: &mut Vec<Event>,
    ) -> Result<State, Error> {
        let ind = mcs::decode_send_data_indication(pdu).map_err(|e| protocol("finalization", e))?;
        if ind.channel_id != self.io_channel {
            return Ok(State::WaitFinalization { share_id, font_map });
        }
        let ctx = ironrdp_pdu::rdp::headers::decode_share_data(ind)
            .map_err(|e| protocol("finalization", e))?;
        if !matches!(ctx.pdu, ShareDataPdu::FontMap(_)) {
            return Ok(State::WaitFinalization { share_id, font_map });
        }
        let mut channels = StaticChannelSet::new();
        let gfx = GfxCodecIds::new(GraphicsPipelineClient::new(Box::new(Gfx), None));
        channels.insert(DrdynvcClient::new().with_dynamic_channel(gfx));
        channels.insert(Encomsp::default());
        if let Some(&id) = self.static_channels.first() {
            channels.attach_channel_id(std::any::TypeId::of::<DrdynvcClient>(), id);
        }
        if let Some(&id) = self.static_channels.get(1) {
            channels.attach_channel_id(std::any::TypeId::of::<Encomsp>(), id);
        }
        let stage = ActiveStageBuilder {
            static_channels: channels,
            user_channel_id: self.user_channel,
            io_channel_id: self.io_channel,
            message_channel_id: None,
            share_id,
            compression_type: None,
            enable_server_pointer: false,
            pointer_software_rendering: true,
        }
        .build();
        let (width, height) = self
            .image
            .as_ref()
            .map(|i| (i.width(), i.height()))
            .unwrap_or((self.config.width, self.config.height));
        out.push(Event::Active { width, height });
        Ok(State::Active(Box::new(stage)))
    }

    fn on_active(
        &mut self,
        stage: &mut ActiveStage,
        action: Action,
        pdu: &[u8],
        out: &mut Vec<Event>,
    ) -> Result<bool, Error> {
        // SR-91: channel data is checked before IronRDP reassembles it.
        if action == Action::X224 {
            if let Ok(X224(mcs::McsMessage::SendDataIndication(d))) =
                decode::<X224<mcs::McsMessage<'_>>>(pdu)
            {
                if self.static_channels.contains(&d.channel_id) {
                    let dynamic = self.static_channels.first() == Some(&d.channel_id);
                    channel_chunk_ok(&d.user_data, dynamic)?;
                }
            }
        }
        let Some(image) = self.image.as_mut() else {
            return Err(Error::Protocol("no screen".into()));
        };
        let outputs = stage
            .process(image, action, pdu, None)
            .map_err(|e| protocol("screen update", with_sources(&e)))?;
        let mut ended = false;
        for o in outputs {
            match o {
                ActiveStageOutput::ResponseFrame(bytes) => out.push(Event::Send(bytes)),
                ActiveStageOutput::GraphicsUpdate(r) => out.push(Event::Updated {
                    left: r.left,
                    top: r.top,
                    right: r.right,
                    bottom: r.bottom,
                }),
                ActiveStageOutput::Terminate(reason) => {
                    out.push(Event::Ended(format!("{reason:?}")));
                    ended = true;
                }
                ActiveStageOutput::DeactivateAll => {
                    // Reactivation (§1.3.1.3) is not taken yet: the session ends.
                    out.push(Event::Ended("deactivated".into()));
                    ended = true;
                }
                _ => {}
            }
        }
        // What came on `encomsp`: our control level and the answers to our requests.
        if let Some(channel) = stage.get_svc_processor_mut::<Encomsp>() {
            if let Some(e) = channel.broken.take() {
                return Err(protocol("multiparty channel", format!("{e:?}")));
            }
            for pdu in std::mem::take(&mut channel.pending) {
                if self.own.take(&pdu) {
                    out.push(Event::Control(self.own.may_interact()));
                }
                if let encomsp::Pdu::ControlResponse { reason, .. } = pdu {
                    if std::mem::take(&mut self.asking) {
                        out.push(Event::ControlAnswer(reason));
                    }
                }
            }
        }
        // The pipeline sits behind `GfxCodecIds`, so the active stage does not find it by its
        // type: what it decoded is composited here, as IronRDP describes for a pipeline
        // registered under another processor.
        if let Some(mut gfx) = stage.get_dvc_mut::<GfxCodecIds>() {
            let done = composite_graphics_pipeline(&mut gfx.processor_mut().inner, image)
                .map_err(|e| protocol("graphics pipeline", with_sources(&e)))?;
            let full = (image.width(), image.height());
            let region = if done.reset && full.0 > 0 && full.1 > 0 {
                Some((0, 0, full.0.saturating_sub(1), full.1.saturating_sub(1)))
            } else {
                done.region.map(|r| (r.left, r.top, r.right, r.bottom))
            };
            if let Some((left, top, right, bottom)) = region {
                out.push(Event::Updated {
                    left,
                    top,
                    right,
                    bottom,
                });
            }
        }
        Ok(ended)
    }
}

/// The Confirm Active PDU's capability sets ([MS-RDPBCGR] §2.2.1.13.2): no orders, no caches,
/// no bulk compression; the screen comes through the graphics pipeline (or bitmap updates).
fn confirm_active(width: u16, height: u16) -> ClientConfirmActive {
    ClientConfirmActive {
        originator_id: SERVER_CHANNEL_ID,
        pdu: DemandActive {
            source_descriptor: "COMMSCRAFT".into(),
            capability_sets: vec![
                CapabilitySet::General(General {
                    extra_flags: GeneralExtraFlags::FASTPATH_OUTPUT_SUPPORTED
                        | GeneralExtraFlags::NO_BITMAP_COMPRESSION_HDR,
                    ..Default::default()
                }),
                CapabilitySet::Bitmap(Bitmap {
                    pref_bits_per_pix: 32,
                    desktop_width: width,
                    desktop_height: height,
                    desktop_resize_flag: false,
                    drawing_flags: BitmapDrawingFlags::ALLOW_SKIP_ALPHA,
                }),
                CapabilitySet::Order(Order::new(
                    OrderFlags::NEGOTIATE_ORDER_SUPPORT | OrderFlags::ZERO_BOUNDS_DELTAS_SUPPORT,
                    OrderSupportExFlags::empty(),
                    0,
                    0,
                )),
                CapabilitySet::BitmapCache(BitmapCache {
                    caches: [CacheEntry {
                        entries: 0,
                        max_cell_size: 0,
                    }; BITMAP_CACHE_ENTRIES_NUM],
                }),
                CapabilitySet::Input(Input {
                    input_flags: InputFlags::SCANCODES | InputFlags::UNICODE,
                    keyboard_layout: 0,
                    keyboard_type: Some(ironrdp_pdu::gcc::KeyboardType::IBM_ENHANCED),
                    keyboard_subtype: 0,
                    keyboard_function_key: 12,
                    keyboard_ime_filename: String::new(),
                }),
                CapabilitySet::Pointer(Pointer {
                    color_pointer_cache_size: 0,
                    pointer_cache_size: 0,
                }),
                CapabilitySet::Brush(Brush {
                    support_level: SupportLevel::Default,
                }),
                CapabilitySet::GlyphCache(GlyphCache {
                    glyph_cache: [CacheDefinition {
                        entries: 0,
                        max_cell_size: 0,
                    }; GLYPH_CACHE_NUM],
                    frag_cache: CacheDefinition {
                        entries: 0,
                        max_cell_size: 0,
                    },
                    glyph_support_level: GlyphSupportLevel::None,
                }),
                CapabilitySet::OffscreenBitmapCache(OffscreenBitmapCache {
                    is_supported: false,
                    cache_size: 0,
                    cache_entries: 0,
                }),
                CapabilitySet::VirtualChannel(VirtualChannel {
                    flags: VirtualChannelFlags::NO_COMPRESSION,
                    chunk_size: Some(0),
                }),
                CapabilitySet::MultiFragmentUpdate(MultifragmentUpdate {
                    max_request_size: 8 * 1024 * 1024,
                }),
            ],
        },
    }
}

#[cfg(test)]
mod tests;
