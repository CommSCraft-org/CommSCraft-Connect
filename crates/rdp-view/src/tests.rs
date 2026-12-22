use super::*;
use ironrdp_pdu::gcc::{
    ConferenceCreateResponse, ServerCoreData, ServerCoreOptionalData, ServerGccBlocks,
    ServerNetworkData, ServerSecurityData,
};
use ironrdp_pdu::nego::ResponseFlags;
use ironrdp_pdu::rdp::capability_sets::ServerDemandActive;
use ironrdp_pdu::rdp::headers::{ShareControlHeader, ShareDataHeader, StreamPriority};

const IO: u16 = 1003;
const DVC: u16 = 1004;
const ENC: u16 = 1005;
const USER: u16 = 1007;
const SHARE: u32 = 0x0001_03ea;

fn config() -> Config {
    Config {
        width: 1280,
        height: 720,
        sip_uri: "sip:alice@contoso.com".into(),
        client_name: "alice-pc".into(),
    }
}

fn indication(channel: u16, data: Vec<u8>) -> Vec<u8> {
    x224(mcs::SendDataIndication {
        initiator_id: 1002,
        channel_id: channel,
        user_data: Cow::Owned(data),
    })
    .unwrap()
}

fn share_control(pdu: ShareControlPdu) -> Vec<u8> {
    indication(
        IO,
        encode_vec(&ShareControlHeader {
            share_control_pdu: pdu,
            pdu_source: 1002,
            share_id: SHARE,
        })
        .unwrap(),
    )
}

fn share_data(pdu: ShareDataPdu) -> Vec<u8> {
    share_control(ShareControlPdu::Data(ShareDataHeader {
        share_data_pdu: pdu,
        stream_priority: StreamPriority::Medium,
        compression_flags: ironrdp_pdu::rdp::headers::CompressionFlags::empty(),
        compression_type: CompressionType::K8,
    }))
}

fn connect_response(encryption: EncryptionMethod) -> Vec<u8> {
    let blocks = ServerGccBlocks {
        core: ServerCoreData {
            version: RdpVersion::V5_PLUS,
            optional_data: ServerCoreOptionalData::default(),
        },
        network: ServerNetworkData {
            channel_ids: vec![DVC, ENC],
            io_channel: IO,
        },
        security: if encryption.is_empty() {
            ServerSecurityData::no_security()
        } else {
            ServerSecurityData {
                encryption_method: encryption,
                encryption_level: ironrdp_pdu::gcc::EncryptionLevel::ClientCompatible,
                server_random: Some([7; 32]),
                server_cert: vec![1; 16],
            }
        },
        message_channel: None,
        multi_transport_channel: None,
    };
    let response = mcs::ConnectResponse {
        conference_create_response: ConferenceCreateResponse::new(USER, blocks).unwrap(),
        called_connect_id: 1,
        domain_parameters: mcs::DomainParameters::target(),
    };
    x224(X224Data {
        data: Cow::Owned(encode_vec(&response).unwrap()),
    })
    .unwrap()
}

fn sends(events: &[Event]) -> Vec<&Vec<u8>> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::Send(b) => Some(b),
            _ => None,
        })
        .collect()
}

/// Drives the connection sequence up to the Demand Active PDU; returns the viewer.
fn until_demand_active() -> Viewer {
    let (mut v, first) = Viewer::new(config()).unwrap();
    let request = decode::<X224<ConnectionRequest>>(&first).unwrap().0;
    assert!(request.protocol.is_empty(), "standard RDP security");
    let confirm = x224(ConnectionConfirm::Response {
        flags: ResponseFlags::empty(),
        protocol: SecurityProtocol::empty(),
    })
    .unwrap();
    let out = v.on_bytes(&confirm).unwrap();
    let initial = decode::<X224<X224Data<'_>>>(sends(&out)[0]).unwrap().0;
    let initial = decode::<mcs::ConnectInitial>(initial.data.as_ref()).unwrap();
    let blocks = initial.conference_create_request.gcc_blocks();
    assert!(blocks.security.encryption_methods.is_empty());
    let channels = &blocks.network.as_ref().unwrap().channels;
    assert_eq!(channels[0].name.as_str(), Some("drdynvc"));
    assert_eq!(channels[1].name.as_str(), Some("encomsp"));
    let early = blocks.core.optional_data.early_capability_flags.unwrap();
    assert!(early.contains(ClientEarlyCapabilityFlags::SUPPORT_DYN_VC_GFX_PROTOCOL));
    let out = v
        .on_bytes(&connect_response(EncryptionMethod::empty()))
        .unwrap();
    assert_eq!(sends(&out).len(), 2, "erect domain and attach user");
    let attach = x224(mcs::AttachUserConfirm {
        result: 0,
        initiator_id: USER,
    })
    .unwrap();
    let out = v.on_bytes(&attach).unwrap();
    assert_eq!(
        sends(&out).len(),
        4,
        "user, I/O, drdynvc and encomsp channel"
    );
    // The three confirms in one go, split across calls in the middle of a PDU.
    let mut joins = Vec::new();
    for c in [USER, IO, DVC, ENC] {
        joins.extend(
            x224(mcs::ChannelJoinConfirm {
                result: 0,
                initiator_id: USER,
                requested_channel_id: c,
                channel_id: c,
            })
            .unwrap(),
        );
    }
    assert!(v.on_bytes(&joins[..5]).unwrap().is_empty());
    let out = v.on_bytes(&joins[5..]).unwrap();
    let info = mcs::decode_send_data_indication(sends(&out)[0]);
    // A Send Data Request is not an indication: decode it as request instead.
    assert!(info.is_err());
    let request = decode::<X224<mcs::SendDataRequest<'_>>>(sends(&out)[0])
        .unwrap()
        .0;
    let info = decode::<ClientInfoPdu>(request.user_data.as_ref()).unwrap();
    assert_eq!(info.client_info.credentials.username, "alice@contoso.com");
    assert!(info.client_info.credentials.password.is_empty());
    assert!(!info
        .client_info
        .flags
        .contains(ClientInfoFlags::COMPRESSION));
    v
}

/// The viewer in an active session with an 800 × 600 screen.
fn active_viewer() -> Viewer {
    let mut v = until_demand_active();
    let demand = share_control(ShareControlPdu::ServerDemandActive(ServerDemandActive {
        pdu: DemandActive {
            source_descriptor: "RDP".into(),
            capability_sets: vec![CapabilitySet::Bitmap(Bitmap {
                pref_bits_per_pix: 32,
                desktop_width: 800,
                desktop_height: 600,
                desktop_resize_flag: false,
                drawing_flags: BitmapDrawingFlags::empty(),
            })],
        },
    }));
    v.on_bytes(&demand).unwrap();
    let mut fin = share_data(ShareDataPdu::Synchronize(SynchronizePdu {
        target_user_id: USER,
    }));
    fin.extend(share_data(ShareDataPdu::FontMap(FontPdu::default())));
    v.on_bytes(&fin).unwrap();
    assert!(v.active());
    v
}

/// Data on the `encomsp` channel: one chunk with CHANNEL_PDU_HEADER, first and last
/// ([MS-RDPBCGR] §2.2.6.1.1).
fn on_encomsp(data: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&(data.len() as u32).to_le_bytes());
    b.extend_from_slice(&0x0000_0003u32.to_le_bytes());
    b.extend_from_slice(data);
    indication(ENC, b)
}

fn participant(id: u32, flags: u16) -> Vec<u8> {
    let name: Vec<u16> = "sip:alice@contoso.com".encode_utf16().collect();
    let mut b = Vec::new();
    b.extend_from_slice(&0x0008u16.to_le_bytes());
    b.extend_from_slice(&((16 + name.len() * 2) as u16).to_le_bytes());
    b.extend_from_slice(&id.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&flags.to_le_bytes());
    b.extend_from_slice(&(name.len() as u16).to_le_bytes());
    for u in name {
        b.extend_from_slice(&u.to_le_bytes());
    }
    b
}

/// Asking for control ([MS-RDPEMC] §2.2.4.3): no input before the sharer lists us with
/// MAY_INTERACT; the request goes on `encomsp` with our participant ID; once granted, mouse and
/// keyboard go out as fast-path input; taken back, they stop again.
#[test]
fn control_is_asked_for_and_input_follows_only_when_granted() {
    use encomsp::{IS_PARTICIPANT, MAY_INTERACT, MAY_VIEW};
    let mut v = active_viewer();
    let click = [
        UserInput::Move { x: 10, y: 20 },
        UserInput::Button {
            x: 10,
            y: 20,
            button: Button::Left,
            down: true,
        },
        UserInput::Key {
            scancode: 0x1e,
            extended: false,
            down: true,
        },
    ];
    // No participant ID yet: no request.
    assert!(v.request_control(true).is_err());
    let out = v
        .on_bytes(&on_encomsp(&participant(7, MAY_VIEW | IS_PARTICIPANT)))
        .unwrap();
    assert!(!out.iter().any(|e| matches!(e, Event::Control(_))));
    assert!(!v.has_control());
    assert!(
        v.input(&click).unwrap().is_empty(),
        "no input without control"
    );
    let request = v.request_control(true).unwrap();
    let request = decode::<X224<mcs::SendDataRequest<'_>>>(&request)
        .unwrap()
        .0;
    assert_eq!(request.channel_id, ENC);
    assert_eq!(
        &request.user_data[8..],
        &[0x09, 0x00, 0x0A, 0x00, 0x0A, 0x00, 0x07, 0x00, 0x00, 0x00]
    );
    let out = v
        .on_bytes(&on_encomsp(&participant(
            7,
            MAY_VIEW | MAY_INTERACT | IS_PARTICIPANT,
        )))
        .unwrap();
    assert!(out.contains(&Event::Control(true)));
    assert!(v.has_control());
    let frames = v.input(&click).unwrap();
    assert_eq!(frames.len(), 1, "three events in one fast-path input PDU");
    // Fast-path input header: action 0 with the event count 3 in bits 2..5 ([MS-RDPBCGR]
    // §2.2.8.1.2).
    assert_eq!(frames[0][0], 3 << 2);
    let out = v
        .on_bytes(&on_encomsp(&participant(7, MAY_VIEW | IS_PARTICIPANT)))
        .unwrap();
    assert!(out.contains(&Event::Control(false)));
    assert!(v.input(&click).unwrap().is_empty());
}

/// A broken `encomsp` PDU ends the session ([MS-RDPEMC] §3.2.5.2.1).
#[test]
fn a_broken_multiparty_pdu_ends_the_session() {
    let mut v = active_viewer();
    assert!(v
        .on_bytes(&on_encomsp(&[0x08, 0x00, 0x40, 0x00, 1, 2]))
        .is_err());
    assert!(!v.active());
}

/// Function 43 over RDP: the whole connection sequence against a modelled sharer, up to the
/// active session with the sharer's screen size.
#[test]
fn connection_sequence() {
    let mut v = until_demand_active();
    // Licensing ends at once: a licensing PDU is passed over.
    let license = indication(IO, vec![0x80, 0x00, 0x00, 0x00, 0xff, 0x03, 0x10, 0x00]);
    assert!(v.on_bytes(&license).unwrap().is_empty());
    let demand = share_control(ShareControlPdu::ServerDemandActive(ServerDemandActive {
        pdu: DemandActive {
            source_descriptor: "RDP".into(),
            capability_sets: vec![CapabilitySet::Bitmap(Bitmap {
                pref_bits_per_pix: 32,
                desktop_width: 800,
                desktop_height: 600,
                desktop_resize_flag: false,
                drawing_flags: BitmapDrawingFlags::empty(),
            })],
        },
    }));
    let out = v.on_bytes(&demand).unwrap();
    assert_eq!(
        sends(&out).len(),
        5,
        "confirm active and four finalization PDUs"
    );
    assert!(!v.active());
    let mut fin = share_data(ShareDataPdu::Synchronize(SynchronizePdu {
        target_user_id: USER,
    }));
    fin.extend(share_data(ShareDataPdu::FontMap(FontPdu::default())));
    let out = v.on_bytes(&fin).unwrap();
    assert!(out.contains(&Event::Active {
        width: 800,
        height: 600
    }));
    assert!(v.active());
    let (w, h, data) = v.image().unwrap();
    assert_eq!((w, h, data.len()), (800, 600, 800 * 600 * 4));
}

/// A sharer that wants RDP encryption is refused (MS-RTASPF §1.5: level "None").
#[test]
fn encryption_refused() {
    let (mut v, _) = Viewer::new(config()).unwrap();
    let confirm = x224(ConnectionConfirm::Response {
        flags: ResponseFlags::empty(),
        protocol: SecurityProtocol::empty(),
    })
    .unwrap();
    v.on_bytes(&confirm).unwrap();
    let r = v.on_bytes(&connect_response(EncryptionMethod::BIT_128));
    assert!(matches!(r, Err(Error::Refused(_))), "{r:?}");
    // Ended: further input is ignored.
    assert!(v.on_bytes(&confirm).unwrap().is_empty());
}

/// Hostile input: a TLS-only answer, garbage, an oversized length and a flood end the session.
#[test]
fn hostile_input() {
    let (mut v, _) = Viewer::new(config()).unwrap();
    let tls = x224(ConnectionConfirm::Response {
        flags: ResponseFlags::empty(),
        protocol: SecurityProtocol::SSL,
    })
    .unwrap();
    assert!(matches!(v.on_bytes(&tls), Err(Error::Refused(_))));

    let (mut v, _) = Viewer::new(config()).unwrap();
    assert!(v.on_bytes(&[0x03, 0x00, 0x00, 0x08, 1, 2, 3, 4]).is_err());

    let (mut v, _) = Viewer::new(config()).unwrap();
    assert!(v.on_bytes(&[0x03, 0x00, 0x00, 0x00]).is_err(), "length 0");

    let (mut v, _) = Viewer::new(config()).unwrap();
    // A TPKT header announcing 65535 bytes, then never enough: bounded by MAX_BUFFER.
    let mut flood = vec![0x03, 0x00, 0xff, 0xff];
    flood.resize(1000, 0);
    assert!(v.on_bytes(&flood).unwrap().is_empty());
    let big = vec![0u8; MAX_BUFFER];
    assert_eq!(v.on_bytes(&big), Err(Error::TooLarge));

    // Fast-path before activation.
    let (mut v, _) = Viewer::new(config()).unwrap();
    assert!(v.on_bytes(&[0x00, 0x04, 0x00, 0x00]).is_err());
}

/// One RDPGFX PDU: header (cmdId, flags 0, pduLength) and body.
fn gfx_pdu(cmd: u16, body: &[u8]) -> Vec<u8> {
    let mut p = cmd.to_le_bytes().to_vec();
    p.extend_from_slice(&0u16.to_le_bytes());
    p.extend_from_slice(&u32::try_from(body.len() + 8).unwrap().to_le_bytes());
    p.extend_from_slice(body);
    p
}

/// RDPGFX_WIRE_TO_SURFACE_PDU_1 head: surface 0, the codec, XRGB, a 64×64 rectangle, no data.
fn wire_to_surface(codec: u16) -> Vec<u8> {
    let mut b = 0u16.to_le_bytes().to_vec();
    b.extend_from_slice(&codec.to_le_bytes());
    b.push(0x20);
    for v in [0u16, 0, 64, 64] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.extend_from_slice(&0u32.to_le_bytes());
    gfx_pdu(CMD_WIRE_TO_SURFACE_1, &b)
}

/// The MCU's RemoteFX codec ID becomes CAVIDEO in every WireToSurface1 of a message; other
/// commands and other codecs stay as they are.
#[test]
fn mcu_remotefx_codec_id_rewritten() {
    let solid_fill = gfx_pdu(0x0004, &[5, 0, 0, 0]);
    let mut msg = [
        wire_to_surface(CODEC_MCU_REMOTEFX),
        solid_fill.clone(),
        wire_to_surface(0x000a),
        wire_to_surface(CODEC_MCU_REMOTEFX),
    ]
    .concat();
    check_and_fix(&mut msg, &mut Surfaces::default()).unwrap();
    let expected = [
        wire_to_surface(CODEC_CAVIDEO),
        solid_fill,
        wire_to_surface(0x000a),
        wire_to_surface(CODEC_CAVIDEO),
    ]
    .concat();
    assert_eq!(msg, expected);
}

/// Hostile lengths stop the walk without touching the rest or panicking.
#[test]
fn codec_id_walk_bounded() {
    // pduLength 0 and pduLength beyond the message: nothing after them is rewritten.
    for bad in [0u32, 4, 1_000_000] {
        let mut head = 0x0004u16.to_le_bytes().to_vec();
        head.extend_from_slice(&0u16.to_le_bytes());
        head.extend_from_slice(&bad.to_le_bytes());
        let mut msg = [head, wire_to_surface(CODEC_MCU_REMOTEFX)].concat();
        let before = msg.clone();
        check_and_fix(&mut msg, &mut Surfaces::default()).unwrap();
        assert_eq!(msg, before, "length {bad}");
    }
    // Too short for a codec ID, truncated header, empty message.
    let mut short = gfx_pdu(CMD_WIRE_TO_SURFACE_1, &[0, 0]);
    let before = short.clone();
    check_and_fix(&mut short, &mut Surfaces::default()).unwrap();
    assert_eq!(short, before);
    check_and_fix(&mut [1, 0, 0], &mut Surfaces::default()).unwrap();
    check_and_fix(&mut [], &mut Surfaces::default()).unwrap();
}

/// The filter in front of the pipeline keeps the pipeline's channel name, and garbage instead
/// of bulk-compressed data is an error, not a panic.
#[test]
fn gfx_filter_errors_on_garbage() {
    let mut f = GfxCodecIds::new(GraphicsPipelineClient::new(Box::new(Gfx), None));
    assert_eq!(f.channel_name(), ironrdp_egfx::CHANNEL_NAME);
    assert!(f.start(1).is_ok());
    assert!(f.process(1, &[0xff, 0xff, 0xff]).is_err());
    assert!(f.process(1, &[]).is_err());
}

/// Issue #209: a sharer announcing a huge screen ends the session before the picture is
/// allocated; a large but real one (two 4K screens) is taken.
#[test]
fn huge_screen_sizes_are_refused() {
    assert!(screen_size_ok(7680, 2160));
    assert!(screen_size_ok(3840, 2160));
    assert!(!screen_size_ok(8192, 8192));
    assert!(!screen_size_ok(4800, 4800));
    assert!(!screen_size_ok(0, 600));
    assert!(!screen_size_ok(9000, 10));
    let mut v = until_demand_active();
    let demand = share_control(ShareControlPdu::ServerDemandActive(ServerDemandActive {
        pdu: DemandActive {
            source_descriptor: "RDP".into(),
            capability_sets: vec![CapabilitySet::Bitmap(Bitmap {
                pref_bits_per_pix: 32,
                desktop_width: 8192,
                desktop_height: 8192,
                desktop_resize_flag: false,
                drawing_flags: BitmapDrawingFlags::empty(),
            })],
        },
    }));
    let r = v.on_bytes(&demand);
    assert!(matches!(r, Err(Error::Protocol(_))), "{r:?}");
    assert!(v.image().is_none());
}

/// One static channel chunk: CHANNEL_PDU_HEADER (`length`, `flags`) and the data.
fn channel_chunk(length: u32, flags: u32, data: &[u8]) -> Vec<u8> {
    let mut b = length.to_le_bytes().to_vec();
    b.extend_from_slice(&flags.to_le_bytes());
    b.extend_from_slice(data);
    b
}

/// A DVC Data First PDU (Cmd 0x02 or 0x06) with a 1-octet channel ID and a `Length` field of
/// `len_size` octets ([MS-RDPEDYC] §2.2.3.1, p. 23).
fn data_first(cmd: u8, len_size: u8, total: u64) -> Vec<u8> {
    let code = match len_size {
        1 => 0,
        2 => 1,
        _ => 2,
    };
    let mut b = vec![(cmd << 4) | (code << 2), 7];
    b.extend_from_slice(&total.to_le_bytes()[..usize::from(len_size)]);
    b.extend_from_slice(b"data");
    b
}

/// SR-91 (issue #489): the lengths a static or dynamic channel message announces are checked
/// before anything is reassembled; compressed channel data (not offered) is refused; other and
/// later chunks pass.
#[test]
fn channel_lengths_are_checked_before_reassembly() {
    let first_last = 0x0000_0003;
    assert!(channel_chunk_ok(&channel_chunk(4, first_last, b"abcd"), false).is_ok());
    assert!(channel_chunk_ok(&channel_chunk(MAX_CHANNEL_MESSAGE, 1, b"a"), false).is_ok());
    assert_eq!(
        channel_chunk_ok(&channel_chunk(MAX_CHANNEL_MESSAGE + 1, 1, b"a"), false),
        Err(Error::TooLarge)
    );
    assert_eq!(
        channel_chunk_ok(&channel_chunk(u32::MAX, 1, b"a"), true),
        Err(Error::TooLarge)
    );
    // A later chunk carries the same length; the first one was checked.
    assert!(channel_chunk_ok(&channel_chunk(u32::MAX, 0, b"a"), false).is_ok());
    assert!(matches!(
        channel_chunk_ok(&channel_chunk(4, first_last | 0x0020_0000, b"abcd"), false),
        Err(Error::Protocol(_))
    ));
    assert!(matches!(
        channel_chunk_ok(&[1, 0, 0], false),
        Err(Error::Protocol(_))
    ));
    // Dynamic channel messages: the announced total, in each length field size.
    for (cmd, size) in [(0x02, 1), (0x02, 2), (0x02, 4), (0x06, 4)] {
        let max = if size == 1 {
            255
        } else if size == 2 {
            65_535
        } else {
            MAX_DVC_MESSAGE
        };
        let ok = data_first(cmd, size, max);
        assert!(
            channel_chunk_ok(&channel_chunk(ok.len() as u32, first_last, &ok), true).is_ok(),
            "{cmd} {size}"
        );
    }
    let huge = data_first(0x02, 4, u64::from(u32::MAX));
    assert_eq!(
        channel_chunk_ok(&channel_chunk(huge.len() as u32, first_last, &huge), true),
        Err(Error::TooLarge)
    );
    let just_over = data_first(0x06, 4, MAX_DVC_MESSAGE + 1);
    assert_eq!(
        channel_chunk_ok(
            &channel_chunk(just_over.len() as u32, first_last, &just_over),
            true
        ),
        Err(Error::TooLarge)
    );
    // The same octets on `encomsp` are no dynamic channel PDU.
    assert!(channel_chunk_ok(&channel_chunk(huge.len() as u32, first_last, &huge), false).is_ok());
    // An invalid Len value (3), a cut header; other commands (Data, 0x3) pass.
    let mut bad = huge.clone();
    bad[0] |= 0x0c;
    assert!(matches!(
        channel_chunk_ok(&channel_chunk(bad.len() as u32, first_last, &bad), true),
        Err(Error::Protocol(_))
    ));
    assert!(matches!(
        channel_chunk_ok(&channel_chunk(2, first_last, &[0x28, 7]), true),
        Err(Error::Protocol(_))
    ));
    assert!(channel_chunk_ok(&channel_chunk(3, first_last, &[0x30, 7, 1]), true).is_ok());
    // The header byte as IronRDP writes it: Cmd in the high nibble, Len and cbId below.
    let pdu = ironrdp_dvc::pdu::DrdynvcDataPdu::DataFirst(ironrdp_dvc::pdu::DataFirstPdu::new(
        7,
        u32::MAX,
        b"x".to_vec(),
    ));
    let bytes = ironrdp_core::encode_vec(&pdu).unwrap();
    assert_eq!(bytes[0] >> 4, 0x02);
    assert_eq!(
        channel_chunk_ok(&channel_chunk(bytes.len() as u32, first_last, &bytes), true),
        Err(Error::TooLarge)
    );
}

/// SR-91: through the whole viewer, an oversized dynamic channel message ends the session at
/// its first chunk; an ordinary multiparty PDU still passes.
#[test]
fn an_oversized_channel_message_ends_the_session() {
    let mut v = active_viewer();
    let huge = data_first(0x02, 4, u64::from(u32::MAX));
    let r = v.on_bytes(&indication(DVC, channel_chunk(huge.len() as u32, 3, &huge)));
    assert_eq!(r, Err(Error::TooLarge));
    assert!(!v.active());
    let mut v = active_viewer();
    let r = v.on_bytes(&indication(
        ENC,
        channel_chunk(MAX_CHANNEL_MESSAGE + 1, 1, b"x"),
    ));
    assert_eq!(r, Err(Error::TooLarge));
}

/// RDPGFX_RESET_GRAPHICS_PDU (§2.2.2.14): width, height, no monitors, padded to 340 octets.
fn reset_graphics(width: u32, height: u32) -> Vec<u8> {
    let mut body = width.to_le_bytes().to_vec();
    body.extend_from_slice(&height.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    body.resize(332, 0);
    gfx_pdu(CMD_RESET_GRAPHICS, &body)
}

/// RDPGFX_CREATE_SURFACE_PDU (§2.2.2.9): surfaceId, width, height, pixelFormat.
fn create_surface(id: u16, width: u16, height: u16) -> Vec<u8> {
    let mut body = id.to_le_bytes().to_vec();
    body.extend_from_slice(&width.to_le_bytes());
    body.extend_from_slice(&height.to_le_bytes());
    body.push(0x20);
    gfx_pdu(CMD_CREATE_SURFACE, &body)
}

/// SR-91: a reset's output size and every created surface are checked before IronRDP
/// allocates: within the screen limits, at most [`MAX_SURFACES`] alive and
/// [`MAX_SURFACE_PIXELS`] together; deleting or a reset frees them.
#[test]
fn surfaces_and_resets_are_bounded() {
    let mut s = Surfaces::default();
    let ok = |s: &mut Surfaces, m: Vec<u8>| {
        let mut m = m;
        check_and_fix(&mut m, s)
    };
    // The largest output the format allows would be 4 GiB as RGBA.
    assert_eq!(
        ok(&mut s, reset_graphics(32_766, 32_766)),
        Err(Error::TooLarge)
    );
    assert_eq!(ok(&mut s, reset_graphics(1 << 16, 2)), Err(Error::TooLarge));
    assert_eq!(ok(&mut s, reset_graphics(0, 600)), Err(Error::TooLarge));
    assert_eq!(ok(&mut s, reset_graphics(3840, 2160)), Ok(()));
    assert_eq!(
        ok(&mut s, create_surface(1, 16_384, 16_384)),
        Err(Error::TooLarge)
    );
    assert_eq!(ok(&mut s, create_surface(1, 7680, 2160)), Ok(()));
    assert_eq!(ok(&mut s, create_surface(2, 7680, 2160)), Ok(()));
    // A third full one passes the per-surface limit but not the total.
    assert_eq!(
        ok(&mut s, create_surface(3, 7680, 2160)),
        Err(Error::TooLarge)
    );
    // Creating an ID again replaces it; deleting frees it.
    assert_eq!(ok(&mut s, create_surface(2, 7680, 2160)), Ok(()));
    let mut delete = gfx_pdu(CMD_DELETE_SURFACE, &2u16.to_le_bytes());
    assert_eq!(check_and_fix(&mut delete, &mut s), Ok(()));
    assert_eq!(ok(&mut s, create_surface(3, 7680, 2160)), Ok(()));
    // A reset frees all; then many small ones up to the count.
    assert_eq!(ok(&mut s, reset_graphics(1920, 1080)), Ok(()));
    let many: Vec<u8> = (0..MAX_SURFACES as u16)
        .flat_map(|i| create_surface(i, 64, 64))
        .collect();
    assert_eq!(ok(&mut s, many), Ok(()));
    assert_eq!(
        ok(&mut s, create_surface(999, 64, 64)),
        Err(Error::TooLarge)
    );
    // Short PDUs are refused, not read past their end.
    assert!(matches!(
        ok(&mut s, gfx_pdu(CMD_RESET_GRAPHICS, &[0; 4])),
        Err(Error::Protocol(_))
    ));
    assert!(matches!(
        ok(&mut s, gfx_pdu(CMD_CREATE_SURFACE, &[0; 3])),
        Err(Error::Protocol(_))
    ));
}

/// SR-91: a multipart graphics message that declares more than [`MAX_GFX_MESSAGE`] is refused
/// before it is decompressed; a reset beyond the screen limits ends the pipeline's message.
#[test]
fn the_graphics_filter_refuses_before_allocating() {
    let mut f = GfxCodecIds::new(GraphicsPipelineClient::new(Box::new(Gfx), None));
    assert!(f.start(1).is_ok());
    let mut multipart = vec![ZGFX_MULTIPART, 1, 0];
    multipart.extend_from_slice(&u32::MAX.to_le_bytes());
    multipart.extend_from_slice(&[0; 16]);
    let Err(e) = f.process(1, &multipart) else {
        panic!("taken")
    };
    assert!(format!("{e:?}").contains("message too large"), "{e:?}");
    let mut f = GfxCodecIds::new(GraphicsPipelineClient::new(Box::new(Gfx), None));
    assert!(f.start(1).is_ok());
    let reset = zgfx::wrap_uncompressed(&reset_graphics(32_766, 32_766));
    let Err(e) = f.process(1, &reset) else {
        panic!("taken")
    };
    assert!(
        format!("{e:?}").contains("surface or output too large"),
        "{e:?}"
    );
}

/// SR-91: the fuzzing entry survives pseudo-random input (a short offline run of what the fuzz
/// target `rdp_graphics` does; seeded, so a failure repeats).
#[test]
fn the_fuzzing_entry_survives_random_input() {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for round in 0..2000 {
        let len = (next() % 4096) as usize;
        let mut data: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        // Now and then a plausible prefix: a graphics message or a Data First header.
        let prefix: &[u8] = match round % 4 {
            0 => &[2, 0x01, 0x00, 0xE0, 0x04],
            1 => &[0, 0x00, 0x10, 0x03, 0, 0, 0, 1, 0, 0, 0, 0x28, 7],
            _ => &[],
        };
        data.splice(0..0, prefix.iter().copied());
        fuzz_graphics(&data);
    }
}
