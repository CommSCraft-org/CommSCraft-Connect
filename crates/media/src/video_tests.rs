use super::video::*;
use commscraft_h264uc as uc;
use commscraft_rtp as rtp;
use commscraft_sdp as sdp;
use commscraft_srtp as srtp;

fn layout() -> uc::StreamLayout {
    uc::StreamLayout::full(vec![uc::LayerDescription {
        coded_width: 640,
        coded_height: 480,
        display_width: 640,
        display_height: 480,
        bitrate: 600_000,
        fps_idx: 4,
        layer_type: 0,
        prid: 0,
        constrained_baseline: true,
    }])
    .unwrap()
}

fn all_feedback() -> sdp::video::Feedback {
    sdp::video::Feedback {
        send_src: true,
        recv_src: true,
        send_pli: true,
        recv_pli: true,
    }
}

/// A pair of video cores facing each other: A has range 100–199 and key 1, B 200–299 and key 2.
fn pair(seq_zero: bool) -> (Video, Video) {
    let ka = sdp::Key::new(1, [1; 30]);
    let kb = sdp::Key::new(1, [2; 30]);
    let neg = |range, key: &sdp::Key| sdp::video::NegotiatedVideo {
        frame_marking: None,
        sfu: false,
        sframe: false,
        codec: sdp::video::VideoCodec::H264Uc,
        payload_type: 122,
        remote_rtp: ("192.0.2.1".parse().unwrap(), 1),
        remote_rtcp: ("192.0.2.1".parse().unwrap(), 2),
        remote_key: Some(key.clone()),
        remote_ice: None,
        direction: sdp::Direction::SendRecv,
        fec_payload_type: None,
        ssrc_range: range,
        feedback: all_feedback(),
        dtls: None,
    };
    let random = if seq_zero {
        [9, 9, 9, 9, 0, 0, 1, 2, 3, 4]
    } else {
        [9; 10]
    };
    let a = Video::new(
        &neg((200, 299), &kb),
        Some(&ka),
        (100, 199),
        layout(),
        random,
        "a",
    )
    .unwrap();
    let b = Video::new(
        &neg((100, 199), &ka),
        Some(&kb),
        (200, 299),
        layout(),
        [7; 10],
        "b",
    )
    .unwrap();
    (a, b)
}

fn au(idr: bool, size: usize) -> Vec<u8> {
    let mut v = Vec::new();
    if idr {
        v.extend_from_slice(&[
            0, 0, 0, 1, 0x67, 0x42, 0xc0, 0x1e, 0, 0, 0, 1, 0x68, 0xce, 0x3c,
        ]);
    }
    v.extend_from_slice(&[0, 0, 0, 1, if idr { 0x65 } else { 0x41 }]);
    v.extend((0..size).map(|i| (i % 250) as u8 + 1));
    v
}

fn nals(au: &[u8]) -> Vec<Vec<u8>> {
    uc::split_annex_b(au)
        .unwrap()
        .into_iter()
        .map(<[u8]>::to_vec)
        .collect()
}

/// PL-01 … PL-09 through SRTP: access units arrive unchanged; our SSRC is the start of our
/// range; sequence number 0 is skipped (note <2>).
#[test]
fn access_units_through_srtp() {
    let (mut a, mut b) = pair(true);
    assert_eq!(a.ssrc(), 100);
    for (n, (idr, size)) in [(true, 3000), (false, 400), (false, 2500)]
        .into_iter()
        .enumerate()
    {
        let unit = au(idr, size);
        let packets = a.on_access_unit(&unit, 3000 * n as u32);
        if n == 0 {
            assert_eq!(
                u16::from_be_bytes([packets[0][2], packets[0][3]]),
                1,
                "never sequence 0"
            );
        }
        let mut got = Vec::new();
        for p in &packets {
            got.extend(b.on_rtp(p, 0, 0));
        }
        match got.as_slice() {
            [VideoEvent::AccessUnit { data, idr: i }] => {
                assert_eq!(nals(data), nals(&unit));
                assert_eq!(*i, idr);
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!((a.sent_units, b.received_units), (3, 3));
}

/// SD-64 / RT-02: packets of an SSRC outside the peer's range, of another payload type or
/// failing SRTP authentication are dropped without effect.
#[test]
fn foreign_packets_dropped() {
    let (mut a, mut b) = pair(false);
    let packets = a.on_access_unit(&au(true, 100), 0);
    let mut forged = packets[0].clone();
    forged[10] ^= 1; // the SSRC changes – authentication fails
    assert!(b.on_rtp(&forged, 0, 0).is_empty());
    // Plaintext RTP with an SSRC outside the range, to a core without SRTP.
    let neg = sdp::video::NegotiatedVideo {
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
        feedback: all_feedback(),
        dtls: None,
    };
    let mut plain = Video::new(&neg, None, (200, 299), layout(), [3; 10], "p").unwrap();
    let mut s = rtp::Sender::new([0, 0, 1, 244, 0, 1, 0, 0, 0, 0]); // SSRC 500
    let pkt = s.packet(122, true, &[0x7c, 0x85, 1, 2], 0).unwrap();
    assert!(plain.on_rtp(&pkt, 0, 0).is_empty());
    // One side only encrypting is refused.
    assert!(Video::new(
        &neg,
        Some(&sdp::Key::new(1, [1; 30])),
        (200, 299),
        layout(),
        [3; 10],
        "p"
    )
    .is_err());
}

/// RT-25 / RT-26: a lost access unit makes the receiver send an extended PLI about the peer's
/// stream (repeated on the fast schedule); the sender reports a key frame request. A VSR goes
/// out with the key-frame flag and arrives as a source request.
#[test]
fn feedback_loop() {
    let (mut a, mut b) = pair(false);
    // Lose the middle packet of a fragmented access unit.
    let packets = a.on_access_unit(&au(true, 3000), 0);
    assert!(packets.len() >= 3);
    for (i, p) in packets.iter().enumerate() {
        if i != 1 {
            b.on_rtp(p, 0, 1000);
        }
    }
    assert_eq!(b.lost_units, 1);
    let rtcp = b.rtcp_due(1000, 0);
    let mut events = Vec::new();
    for p in &rtcp {
        events.extend(a.on_rtcp(p, 1000));
    }
    assert!(
        events.contains(&VideoEvent::KeyFrameRequested),
        "{events:?}"
    );
    // Repeated after 190 ms, not before.
    assert!(b.rtcp_due(1100, 0).is_empty());
    assert_eq!(b.rtcp_due(1190, 0).len(), 1);
    // VSR from B for any source with VGA at 30 fps.
    let entry = rtp::feedback::VsrEntry {
        payload_type: 122,
        ucconfig_mode: 1,
        flags: rtp::feedback::FLAG_CONSTRAINED_BASELINE,
        aspect_ratios: rtp::feedback::ASPECT_4_3,
        max_width: 640,
        max_height: 480,
        min_bitrate: 100_000,
        frame_rates: rtp::feedback::FPS_30,
        max_pixels: 640 * 480,
        ..Default::default()
    };
    b.request_source(rtp::feedback::SOURCE_ANY, entry, 5000);
    let mut events = Vec::new();
    for p in b.rtcp_due(5000, 0) {
        events.extend(a.on_rtcp(&p, 5000));
    }
    assert!(events.contains(&VideoEvent::KeyFrameRequested));
    assert!(events.iter().any(|e| matches!(e, VideoEvent::SourceRequested { msi, entries } if *msi == rtp::feedback::SOURCE_ANY && entries.len() == 1)));
}

fn plain_neg(range: (u32, u32)) -> sdp::video::NegotiatedVideo {
    sdp::video::NegotiatedVideo {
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
        ssrc_range: range,
        feedback: all_feedback(),
        dtls: None,
    }
}

/// A pair without SRTP, so the tests can read the RTCP packets themselves.
fn plain_pair() -> (Video, Video) {
    let neg = plain_neg;
    let a = Video::new(&neg((200, 299)), None, (100, 199), layout(), [9; 10], "a").unwrap();
    let b = Video::new(&neg((100, 199)), None, (200, 299), layout(), [7; 10], "b").unwrap();
    (a, b)
}

fn extensions_of(packets: &[Vec<u8>]) -> Vec<rtp::Extension> {
    packets
        .iter()
        .flat_map(|p| rtp::parse_rtcp(p).unwrap())
        .flat_map(|i| match i {
            rtp::Rtcp::SenderReport { extensions, .. }
            | rtp::Rtcp::ReceiverReport { extensions, .. } => extensions,
            _ => Vec::new(),
        })
        .collect()
}

/// RT-28 … RT-30: every report carries our estimate of the peer's stream – also before it
/// sends (about the start of its range) –, the receiver-side limit five times and peer info
/// until the peer reported an estimate for us; a probe goes right before the report; the
/// peer's estimate becomes our send rate.
#[test]
fn rate_feedback_in_reports() {
    let (mut a, mut b) = plain_pair();
    let first = a.rtcp_due(0, 0);
    assert_eq!(first.len(), 2, "packet pair: probe + report");
    assert_eq!(
        rtp::parse_rtcp(&first[0]).unwrap().len(),
        1,
        "probe: a simple SR"
    );
    let ext = extensions_of(&first);
    assert!(ext.contains(&rtp::Extension::Bandwidth {
        ssrc: 200,
        bps: 1_500_000,
        confidence: Some(2)
    }));
    assert!(ext.contains(&rtp::Extension::ReceiverLimit(1_500_000)));
    assert!(ext.iter().any(|e| matches!(
        e,
        rtp::Extension::PeerInfo {
            ssrc: 100,
            no_cache: true,
            ..
        }
    )));
    // B learns what it may send to A.
    let mut events = Vec::new();
    for p in &first {
        events.extend(b.on_rtcp(p, 0));
    }
    assert_eq!(events, vec![VideoEvent::SendRate(1_500_000)]);
    assert_eq!(b.send_target(0), Some(1_500_000));
    // The same rate again is no new event.
    assert!(b.on_rtcp(&first[1], 10).is_empty());
    // B got an estimate for itself: no peer info from B; A still sends it.
    let ext_b = extensions_of(&b.rtcp_due(0, 0));
    assert!(!ext_b
        .iter()
        .any(|e| matches!(e, rtp::Extension::PeerInfo { .. })));
    // The limit five times in all.
    let mut limits = 1;
    for k in 1..8u64 {
        let ext = extensions_of(&a.rtcp_due(k * 5000, 0));
        limits += ext
            .iter()
            .filter(|e| matches!(e, rtp::Extension::ReceiverLimit(_)))
            .count();
        assert!(ext
            .iter()
            .any(|e| matches!(e, rtp::Extension::Bandwidth { ssrc: 200, .. })));
    }
    assert_eq!(limits, 5);
    // Our capacity can be set (start value and limit).
    a.set_receive_capacity(600_000);
    assert_eq!(a.receive_estimate(), 600_000);
}

/// §2.2.11.2: a gap in the sequence numbers is reported at once (not with the next regular
/// report) and at most every 500 ms; the sender answers it with a key frame request.
#[test]
fn packet_loss_notification() {
    let (mut a, mut b) = plain_pair();
    let _ = b.rtcp_due(0, 0);
    let mut sent = Vec::new();
    for k in 0..3u32 {
        sent.extend(a.on_access_unit(&au(k == 0, 100), k * 3000));
    }
    assert_eq!(sent.len(), 3);
    let lost = rtp::parse(&sent[1]).unwrap().header.sequence;
    b.on_rtp(&sent[0], 0, 100);
    b.on_rtp(&sent[2], 0, 120);
    let early = b.rtcp_due(130, 0);
    let ext = extensions_of(&early);
    assert!(
        ext.contains(&rtp::Extension::PacketLoss { sequence: lost }),
        "{ext:?}"
    );
    let mut events = Vec::new();
    for p in &early {
        events.extend(a.on_rtcp(p, 130));
    }
    assert!(events.contains(&VideoEvent::KeyFrameRequested));
    // Another gap 200 ms later waits until 500 ms have passed.
    let more: Vec<Vec<u8>> = (3..6u32)
        .flat_map(|k| a.on_access_unit(&au(false, 100), k * 3000))
        .collect();
    b.on_rtp(&more[0], 0, 300);
    b.on_rtp(&more[2], 0, 320);
    let too_soon = extensions_of(&b.rtcp_due(330, 0));
    assert!(!too_soon
        .iter()
        .any(|e| matches!(e, rtp::Extension::PacketLoss { .. })));
    let later = extensions_of(&b.rtcp_due(640, 0));
    let second = rtp::parse(&more[1]).unwrap().header.sequence;
    assert!(later.contains(&rtp::Extension::PacketLoss { sequence: second }));
}

/// Function 31 (PL-50): a lost picture from a peer that takes no PLI asks the application for a
/// signalled picture update – at most once a second; with PLI negotiated it does not.
#[test]
fn picture_update_without_pli() {
    let neg = |range, pli| sdp::video::NegotiatedVideo {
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
        ssrc_range: range,
        feedback: sdp::video::Feedback {
            recv_pli: pli,
            ..all_feedback()
        },
        dtls: None,
    };
    for pli in [false, true] {
        let mut a = Video::new(
            &neg((200, 299), true),
            None,
            (100, 199),
            layout(),
            [9; 10],
            "a",
        )
        .unwrap();
        let mut b = Video::new(
            &neg((100, 199), pli),
            None,
            (200, 299),
            layout(),
            [7; 10],
            "b",
        )
        .unwrap();
        let mut asked = 0;
        for (k, at) in [(0u32, 0u64), (1, 300), (2, 1300)] {
            let packets = a.on_access_unit(&au(k == 0, 3000), k * 3000);
            assert!(packets.len() >= 3);
            for (i, p) in packets.iter().enumerate() {
                if i != 1 {
                    asked += b
                        .on_rtp(p, 0, at)
                        .iter()
                        .filter(|e| **e == VideoEvent::PictureUpdateNeeded)
                        .count();
                }
            }
        }
        // Three lost pictures at 0, 300 and 1300 ms: two requests without PLI, none with it.
        assert_eq!(asked, if pli { 0 } else { 2 }, "pli negotiated: {pli}");
    }
}

/// PL-06: a pair with FEC. An IDR picture gets a FEC packet behind its data, with the marker, and a
/// lost packet of it comes back without a key frame request; an ordinary picture gets FEC only
/// after the peer reported loss.
#[test]
fn fec_recovers_a_lost_packet() {
    let ka = sdp::Key::new(1, [1; 30]);
    let kb = sdp::Key::new(1, [2; 30]);
    let neg = |range, key: &sdp::Key, fec| sdp::video::NegotiatedVideo {
        frame_marking: None,
        sfu: false,
        sframe: false,
        codec: sdp::video::VideoCodec::H264Uc,
        payload_type: 122,
        remote_rtp: ("192.0.2.1".parse().unwrap(), 1),
        remote_rtcp: ("192.0.2.1".parse().unwrap(), 2),
        remote_key: Some(key.clone()),
        remote_ice: None,
        direction: sdp::Direction::SendRecv,
        fec_payload_type: fec,
        ssrc_range: range,
        feedback: all_feedback(),
        dtls: None,
    };
    let mut a = Video::new(
        &neg((200, 299), &kb, Some(123)),
        Some(&ka),
        (100, 199),
        layout(),
        [9; 10],
        "a",
    )
    .unwrap();
    let mut b = Video::new(
        &neg((100, 199), &ka, Some(123)),
        Some(&kb),
        (200, 299),
        layout(),
        [8; 10],
        "b",
    )
    .unwrap();
    let plain_type = |p: &[u8]| p.get(1).map(|b| b & 0x7f);
    let idr = |n: usize| {
        let mut au = vec![0, 0, 0, 1, 0x65];
        au.extend((0..n).map(|i| (i % 200 + 1) as u8));
        au
    };
    // A large IDR picture (the stream layout goes with the first one).
    let mut packets = a.on_access_unit(&idr(4000), 9000);
    assert!(packets.len() >= 3);
    let fec = packets.last().unwrap().clone();
    assert_eq!(plain_type(&fec), Some(123));
    assert_eq!(
        fec[1] & 0x80,
        0x80,
        "the last FEC packet of the unit has the marker"
    );
    // One lost in the middle: nothing is lost in the end, no key frame request is due.
    packets.remove(1);
    let mut units = Vec::new();
    for (i, p) in packets.iter().enumerate() {
        for e in b.on_rtp(p, i as u32, 1000) {
            if let VideoEvent::AccessUnit { data, idr } = e {
                assert!(idr);
                units.push(data);
            }
        }
    }
    assert_eq!(units.len(), 1, "recovered");
    assert_eq!(b.lost_units, 0);
    assert_eq!(b.recovered_packets(), 1);
    // An ordinary picture has no FEC ...
    let inter = |n: usize| {
        let mut au = vec![0, 0, 0, 1, 0x41];
        au.extend((0..n).map(|i| (i % 200 + 1) as u8));
        au
    };
    let before = a.on_access_unit(&inter(4000), 12000);
    assert!(before.iter().all(|p| plain_type(p) == Some(122)));
    // ... until the peer reports loss (it saw the gap, also of the recovered packet).
    for report in b.rtcp_due(100_000, 1 << 40) {
        let _ = a.on_rtcp(&report, 100_000);
    }
    let after = a.on_access_unit(&inter(4000), 15000);
    assert_eq!(plain_type(after.last().unwrap()), Some(123));
    // A single small packet gets none.
    let small = a.on_access_unit(&inter(20), 18000);
    assert!(small.iter().all(|p| plain_type(p) == Some(122)));

    // Without FEC negotiated its packets are not taken.
    let mut c = Video::new(
        &neg((100, 199), &ka, None),
        Some(&kb),
        (200, 299),
        layout(),
        [7; 10],
        "c",
    )
    .unwrap();
    for (i, p) in after.iter().enumerate() {
        let _ = c.on_rtp(p, i as u32, 3000);
    }
    assert_eq!(c.recovered_packets(), 0);
}

fn layer(prid: u8, width: u16, height: u16) -> uc::LayerDescription {
    uc::LayerDescription {
        coded_width: width,
        coded_height: height,
        display_width: width,
        display_height: height,
        bitrate: 200_000,
        fps_idx: 2,
        layer_type: 0,
        prid,
        constrained_baseline: true,
    }
}

/// MS-H264PF §3.1.5.3 / MS-RTP §3.1: a second simulcast stream goes out on its own SSRC (the
/// start of our range + its priority ID; inference) with its own sequence numbers and PRID 1 in
/// PACSI and prefix NAL unit, and both carry the full stream layout of both streams. A stream
/// not in the layout sends nothing; the one sender report comes from the lowest SSRC and counts
/// both streams (§2.2.8); a PLI about the second stream asks for a key frame.
#[test]
fn simulcast_streams() {
    let (mut a, mut b) = plain_pair();
    assert!(a.on_layer_access_unit(1, &au(true, 100), 0).is_empty());
    let both = uc::StreamLayout::full(vec![layout().layers[0], layer(1, 320, 180)]).unwrap();
    a.set_layout(both.clone()).unwrap();
    assert_eq!(a.prids(), vec![0, 1]);
    let big = a.on_layer_access_unit(0, &au(true, 3000), 9000);
    let small = a.on_layer_access_unit(1, &au(true, 300), 9000);
    let ssrcs = |ps: &[Vec<u8>]| -> Vec<u32> {
        ps.iter()
            .map(|p| rtp::parse(p).unwrap().header.ssrc)
            .collect()
    };
    assert!(ssrcs(&big).iter().all(|s| *s == 100));
    assert!(ssrcs(&small).iter().all(|s| *s == 101));
    assert_eq!(a.sent_units, 1, "an access unit counts once per picture");
    // Each stream decodes on its own and names its PRID and the whole layout.
    for (packets, prid) in [(&big, 0u8), (&small, 1)] {
        let mut d = uc::Depacketizer::new();
        let mut units = Vec::new();
        for p in packets.iter() {
            let r = rtp::parse(p).unwrap();
            let pacsi = match uc::nal_type(r.payload) {
                Some(uc::NAL_STAP_A) => {
                    let len = usize::from(u16::from_be_bytes([r.payload[1], r.payload[2]]));
                    Some(uc::Pacsi::parse(&r.payload[3..3 + len]).unwrap())
                }
                _ => None,
            };
            if let Some(p) = pacsi {
                assert_eq!(p.prid, prid);
                assert_eq!(p.layout.as_ref(), Some(&both));
            }
            units.extend(d.push(uc::RtpIn {
                seq: r.header.sequence,
                timestamp: r.header.timestamp,
                marker: r.header.marker,
                payload: r.payload,
            }));
        }
        assert!(
            matches!(units.as_slice(), [uc::Output::AccessUnit { idr: true, .. }]),
            "{units:?}"
        );
    }
    // Our peer takes the first stream it sees (the A/V MCU forwards one, §3.1.5.3.1).
    let got: Vec<VideoEvent> = big.iter().flat_map(|p| b.on_rtp(p, 0, 0)).collect();
    assert_eq!(got.len(), 1);
    // One sender report from SSRC 100 with the packets of both streams.
    let reports: Vec<rtp::Rtcp> = a
        .rtcp_due(0, 0)
        .iter()
        .flat_map(|p| rtp::parse_rtcp(p).unwrap())
        .collect();
    let counted = (big.len() + small.len()) as u32;
    assert!(reports.iter().any(|r| matches!(r,
        rtp::Rtcp::SenderReport { ssrc: 100, info, .. } if info.packets == counted)));
    assert!(!reports
        .iter()
        .any(|r| matches!(r, rtp::Rtcp::SenderReport { ssrc: 101, .. })));
    let pli = rtp::feedback::Pli {
        sender_ssrc: 200,
        media_ssrc: 101,
        extended: Some((1, 2)),
    }
    .to_bytes()
    .unwrap();
    assert!(a.on_rtcp(&pli, 0).contains(&VideoEvent::KeyFrameRequested));
    // Back to one stream: the second one ends.
    a.set_layout(layout()).unwrap();
    assert_eq!(a.prids(), vec![0]);
    assert!(a.on_layer_access_unit(1, &au(true, 100), 0).is_empty());
    // A priority ID beyond our SSRC range, or a layout without PRID 0, is refused.
    let far = uc::StreamLayout::full(vec![layout().layers[0], layer(63, 160, 120)]).unwrap();
    let mut narrow = Video::new(
        &plain_neg((200, 299)),
        None,
        (100, 110),
        layout(),
        [1; 10],
        "n",
    )
    .unwrap();
    assert!(narrow.set_layout(far).is_err());
    let without_base = uc::StreamLayout::full(vec![layer(1, 320, 180)]).unwrap();
    assert!(a.set_layout(without_base).is_err());
    assert_eq!(a.prids(), vec![0]);
}

/// A second stream gets other sequence numbers than the first (its own start).
#[test]
fn simulcast_sequence_numbers_differ() {
    let (mut a, _) = plain_pair();
    let both = uc::StreamLayout::full(vec![layout().layers[0], layer(1, 320, 180)]).unwrap();
    a.set_layout(both).unwrap();
    let seq = |p: &Vec<u8>| rtp::parse(p).unwrap().header.sequence;
    let s0 = seq(&a.on_layer_access_unit(0, &au(false, 100), 0)[0]);
    let s1 = seq(&a.on_layer_access_unit(1, &au(false, 100), 0)[0]);
    assert_ne!(s0, s1);
    assert!(s1 < 0x8000, "MS-SRTP §5.1: a low start");
}

/// MS-RTP §3.1: within the peer's range the stream may move to another SSRC (an A/V MCU
/// forwarding another simulcast stream). The new SSRC takes over after 200 ms
/// of silence on the current one, its access units arrive, and a PLI about it goes out; a
/// second SSRC while the current one still sends is dropped.
#[test]
fn stream_moves_to_another_ssrc() {
    // A takes the peer's range 200–299.
    let (mut b, _) = plain_pair();
    let mut first = Video::new(
        &plain_neg((100, 199)),
        None,
        (200, 299),
        layout(),
        [7; 10],
        "f",
    )
    .unwrap();
    let mut second = Video::new(
        &plain_neg((100, 199)),
        None,
        (201, 299),
        layout(),
        [5; 10],
        "s",
    )
    .unwrap();
    let units = |v: &mut Video, b: &mut Video, now: u64| -> usize {
        v.on_access_unit(&au(true, 500), (now * 90) as u32)
            .iter()
            .flat_map(|p| b.on_rtp(p, 0, now))
            .filter(|e| matches!(e, VideoEvent::AccessUnit { .. }))
            .count()
    };
    assert_eq!(units(&mut first, &mut b, 1000), 1);
    assert_eq!(
        units(&mut second, &mut b, 1100),
        0,
        "the current one still sends"
    );
    assert_eq!(units(&mut first, &mut b, 1150), 1);
    assert_eq!(
        units(&mut second, &mut b, 1400),
        1,
        "silent for 250 ms: followed"
    );
    assert_eq!(
        units(&mut first, &mut b, 1450),
        0,
        "the old one is gone now"
    );
    let pli = b
        .rtcp_due(1400, 0)
        .iter()
        .flat_map(|p| rtp::parse_rtcp(p).unwrap())
        .any(|r| matches!(r, rtp::Rtcp::Feedback(rtp::feedback::Feedback::Pli(p)) if p.media_ssrc == 201));
    assert!(pli, "a key frame from the new stream");
    assert_eq!(b.received_units, 3);
}

/// MS-RTP §2.2.12.1: the PLI asks for a sync frame on the stream that arrives – priority ID 1
/// when a mixer forwards our peer's second simulcast stream.
#[test]
fn pli_names_the_stream_that_arrives() {
    let (mut b, _) = plain_pair();
    let both = uc::StreamLayout::full(vec![layout().layers[0], layer(1, 320, 180)]).unwrap();
    let mut peer = Video::new(
        &plain_neg((100, 199)),
        None,
        (200, 299),
        both.clone(),
        [7; 10],
        "p",
    )
    .unwrap();
    peer.set_layout(both).unwrap();
    let first = peer.on_layer_access_unit(1, &au(true, 3000), 0);
    for p in &first {
        b.on_rtp(p, 0, 0);
    }
    // Lose a middle packet of the next one.
    let next = peer.on_layer_access_unit(1, &au(false, 3000), 3000);
    for (i, p) in next.iter().enumerate() {
        if i != 1 {
            b.on_rtp(p, 0, 10);
        }
    }
    assert_eq!(b.lost_units, 1);
    let bits: Vec<Option<(u16, u64)>> = b
        .rtcp_due(10, 0)
        .iter()
        .flat_map(|p| rtp::parse_rtcp(p).unwrap())
        .filter_map(|r| match r {
            rtp::Rtcp::Feedback(rtp::feedback::Feedback::Pli(p)) => Some(p.extended),
            _ => None,
        })
        .collect();
    assert_eq!(bits.len(), 1);
    assert_eq!(bits[0].map(|(_, b)| b), Some(0b10));
}

/// Two video cores negotiated on VP9 or AV1 (with an FEC type offered that must stay unused).
fn codec_pair(codec: sdp::video::VideoCodec) -> (Video, Video) {
    let ka = sdp::Key::new(1, [1; 30]);
    let kb = sdp::Key::new(1, [2; 30]);
    let neg = |range, key: &sdp::Key| sdp::video::NegotiatedVideo {
        frame_marking: None,
        sfu: false,
        sframe: false,
        codec,
        payload_type: codec.payload_type(),
        remote_rtp: ("192.0.2.1".parse().unwrap(), 1),
        remote_rtcp: ("192.0.2.1".parse().unwrap(), 2),
        remote_key: Some(key.clone()),
        remote_ice: None,
        direction: sdp::Direction::SendRecv,
        fec_payload_type: Some(123),
        ssrc_range: range,
        feedback: all_feedback(),
        dtls: None,
    };
    let a = Video::new(
        &neg((200, 299), &kb),
        Some(&ka),
        (100, 199),
        layout(),
        [9; 10],
        "a",
    )
    .unwrap();
    let b = Video::new(
        &neg((100, 199), &ka),
        Some(&kb),
        (200, 299),
        layout(),
        [7; 10],
        "b",
    )
    .unwrap();
    (a, b)
}

/// SR-82: VP9 frames and AV1 temporal units through SRTP arrive unchanged (AV1 in the
/// low-overhead form the decoder reads), one stream, no FEC packets; a lost packet loses the
/// frame, the next delta frame is held back and a PLI asks for a key frame.
#[test]
fn vp9_and_av1_through_srtp() {
    let vp9 = |key: bool, len: usize| {
        let mut f = vec![if key { 0b1000_0000 } else { 0b1000_0100 }];
        f.extend((0..len).map(|i| (i % 251) as u8));
        f
    };
    let av1 = |key: bool, len: usize| {
        let mut t = vec![0x12, 0x00];
        if key {
            t.extend([0x0a, 0x03, 0x00, 0x00, 0x00]);
        }
        t.push(0x32);
        // leb128 (AV1 §4.10.5) of a length below 2^14.
        t.extend([(len & 0x7f) as u8 | 0x80, (len >> 7) as u8]);
        t.extend((0..len).map(|i| (i % 251) as u8));
        t
    };
    for codec in [sdp::video::VideoCodec::Vp9, sdp::video::VideoCodec::Av1] {
        let frame = |key, len| {
            if codec == sdp::video::VideoCodec::Vp9 {
                vp9(key, len)
            } else {
                av1(key, len)
            }
        };
        let (mut a, mut b) = codec_pair(codec);
        assert_eq!(a.codec(), codec);
        assert!(a.set_layout(layout()).is_ok());
        for (n, (key, len)) in [(true, 3000), (false, 400), (false, 2600)]
            .into_iter()
            .enumerate()
        {
            let unit = frame(key, len);
            let packets = a.on_access_unit(&unit, 3000 * n as u32);
            assert!(
                packets.iter().all(|p| p[1] & 0x7f == codec.payload_type()),
                "no FEC"
            );
            let mut got = Vec::new();
            for p in &packets {
                got.extend(b.on_rtp(p, 0, 0));
            }
            match got.as_slice() {
                [VideoEvent::AccessUnit { data, idr }] => {
                    assert_eq!(data, &unit, "{codec:?} {n}");
                    assert_eq!(*idr, key);
                }
                other => panic!("{codec:?} {n}: {other:?}"),
            }
        }
        // Simulcast layers are H.264 UC's only.
        assert!(a
            .on_layer_access_unit(1, &frame(false, 100), 9000)
            .is_empty());
        // Loss: the middle packet of a fragmented frame.
        let packets = a.on_access_unit(&frame(false, 3000), 12_000);
        assert!(packets.len() >= 3);
        for (i, p) in packets.iter().enumerate() {
            if i != 1 {
                assert!(b
                    .on_rtp(p, 0, 1000)
                    .iter()
                    .all(|e| !matches!(e, VideoEvent::AccessUnit { .. })));
            }
        }
        assert_eq!(b.lost_units, 1);
        // The next delta frame waits for a key frame.
        for p in a.on_access_unit(&frame(false, 300), 15_000) {
            assert!(b.on_rtp(&p, 0, 1000).is_empty());
        }
        let mut events = Vec::new();
        for p in b.rtcp_due(1000, 0) {
            events.extend(a.on_rtcp(&p, 1000));
        }
        assert!(
            events.contains(&VideoEvent::KeyFrameRequested),
            "{events:?}"
        );
        let key = frame(true, 500);
        let mut got = Vec::new();
        for p in a.on_access_unit(&key, 18_000) {
            got.extend(b.on_rtp(&p, 0, 1100));
        }
        assert!(
            matches!(got.as_slice(), [VideoEvent::AccessUnit { idr: true, .. }]),
            "{got:?}"
        );
    }
}

/// SR-85: a video stream keyed by DTLS sends and takes nothing before the keys; afterwards
/// packets flow protected with them.
#[test]
fn video_dtls_srtp_waits_for_the_keys() {
    let mut neg = plain_neg((2000, 2099));
    neg.dtls = Some(sdp::Dtls {
        fingerprint: sdp::Fingerprint([1; 32]),
        setup: sdp::Setup::Active,
    });
    let mut v = Video::new(&neg, None, (1000, 1099), layout(), [7; 10], "a@test").unwrap();
    assert!(v.awaiting_keys());
    let au = [0u8, 0, 0, 1, 0x41, 9, 8, 7];
    assert!(v.on_access_unit(&au, 0).is_empty());
    assert!(v.rtcp_due(10_000, 0).is_empty());
    assert!(v.bye().is_none());
    let key = sdp::Key::new(1, [9; 30]);
    let ctx = || {
        srtp::Context::new(
            key.master_key().try_into().unwrap(),
            key.master_salt().try_into().unwrap(),
            None,
        )
    };
    v.set_srtp(ctx(), ctx());
    assert!(!v.awaiting_keys());
    let out = v.on_access_unit(&au, 3000);
    assert_eq!(out.len(), 1);
    // Protected with the keys: the plain payload is not in it, our own context opens it.
    assert!(!out[0].windows(4).any(|w| w == [0x41, 9, 8, 7]));
    assert!(ctx().unprotect_rtp(&out[0]).is_ok());
}

/// A CommSCraft Core forwarding unit: the client asks for a further source in slot 1 (VSR with the
/// slot's SSRC as media source), the unit sees the request, sends the slot under range start +
/// offset + 1 and the client decodes it apart from the main video; slots outside 1 … MAX_SLOTS,
/// a client that did not allow slots and a unit that does not serve them take nothing.
#[test]
fn further_sources_come_in_slots() {
    let (mut client, mut unit) = pair(false);
    client.allow_slots();
    unit.serve_slots();
    // B (the unit) has range 200–299: slot 1 is 251.
    client.request_slot(1, 0x0300, rtp::feedback::VsrEntry::default(), 0);
    let mut asked = Vec::new();
    for p in client.rtcp_due(0, 1) {
        asked.extend(unit.on_rtcp(&p, 0));
    }
    assert!(
        asked.contains(&VideoEvent::SlotRequested {
            slot: 1,
            msi: 0x0300
        }),
        "{asked:?}"
    );
    assert!(asked.contains(&VideoEvent::SlotKeyFrameRequested { slot: 1 }));
    assert!(
        !asked
            .iter()
            .any(|e| matches!(e, VideoEvent::SourceRequested { .. })),
        "not the main video"
    );
    // The slot's pictures, and the main video beside them.
    let mut got = Vec::new();
    for (i, p) in unit
        .on_slot_access_unit(1, &au(true, 3000), 900)
        .iter()
        .enumerate()
    {
        got.extend(client.on_rtp(p, i as u32, 10));
    }
    for (i, p) in unit.on_access_unit(&au(true, 500), 900).iter().enumerate() {
        got.extend(client.on_rtp(p, i as u32, 10));
    }
    assert!(
        got.iter().any(|e| matches!(
            e,
            VideoEvent::SlotAccessUnit {
                slot: 1,
                idr: true,
                ..
            }
        )),
        "{got:?}"
    );
    assert!(got
        .iter()
        .any(|e| matches!(e, VideoEvent::AccessUnit { idr: true, .. })));
    assert!(unit.on_slot_access_unit(0, &au(true, 100), 1).is_empty());
    assert!(unit
        .on_slot_access_unit(MAX_SLOTS + 1, &au(true, 100), 1)
        .is_empty());
    let (mut plain_client, mut plain_unit) = pair(false);
    for p in unit.on_slot_access_unit(2, &au(true, 100), 2) {
        let e = plain_client.on_rtp(&p, 0, 20);
        assert!(
            !e.iter()
                .any(|e| matches!(e, VideoEvent::SlotAccessUnit { .. })),
            "no slots allowed"
        );
    }
    assert!(
        plain_unit
            .on_slot_access_unit(1, &au(true, 100), 1)
            .is_empty(),
        "not serving"
    );
}

/// The forwarding unit's side takes a sender's simulcast streams at once: priority ID 0 as the
/// main access units, priority ID 1 under range start + 1 as `LayerAccessUnit`, neither
/// displacing the other; a peer that does not serve slots keeps following one stream; an SSRC
/// past the layers is not a layer; the unit's request may carry several entries.
#[test]
fn the_unit_takes_simulcast_streams_apart() {
    let (mut a, mut unit) = plain_pair();
    unit.serve_slots();
    let both = uc::StreamLayout::full(vec![layout().layers[0], layer(1, 320, 180)]).unwrap();
    a.set_layout(both).unwrap();
    let mut got = Vec::new();
    for round in 0..3u32 {
        let ts = 9000 * (round + 1);
        let big = a.on_layer_access_unit(0, &au(round == 0, 3000), ts);
        let small = a.on_layer_access_unit(1, &au(round == 0, 300), ts);
        // The small stream first, then the big one: neither takes the other's place.
        for p in small.iter().chain(big.iter()) {
            got.extend(unit.on_rtp(p, round, u64::from(round) * 40));
        }
    }
    let main = got
        .iter()
        .filter(|e| matches!(e, VideoEvent::AccessUnit { .. }))
        .count();
    let layers: Vec<(u8, bool)> = got
        .iter()
        .filter_map(|e| match e {
            VideoEvent::LayerAccessUnit { prid, idr, .. } => Some((*prid, *idr)),
            _ => None,
        })
        .collect();
    assert_eq!(main, 3, "{got:?}");
    assert_eq!(layers, vec![(1, true), (1, false), (1, false)]);
    // A peer that does not serve slots: the first stream it sees, as before.
    let (mut a2, mut b2) = plain_pair();
    a2.set_layout(uc::StreamLayout::full(vec![layout().layers[0], layer(1, 320, 180)]).unwrap())
        .unwrap();
    let mut plain = Vec::new();
    for p in a2
        .on_layer_access_unit(1, &au(true, 300), 9000)
        .iter()
        .chain(a2.on_layer_access_unit(0, &au(true, 3000), 9000).iter())
    {
        plain.extend(b2.on_rtp(p, 0, 0));
    }
    assert!(!plain
        .iter()
        .any(|e| matches!(e, VideoEvent::LayerAccessUnit { .. })));
    assert_eq!(plain.len(), 1, "{plain:?}");
    // The unit's request with two entries.
    let entry = |w: u16, h: u16| rtp::feedback::VsrEntry {
        max_width: w,
        max_height: h,
        ..Default::default()
    };
    unit.request_source_entries(
        rtp::feedback::SOURCE_ANY,
        vec![entry(640, 480), entry(320, 240)],
        0,
    );
    let asked: Vec<VideoEvent> = unit
        .rtcp_due(0, 1)
        .iter()
        .flat_map(|p| a.on_rtcp(p, 0))
        .collect();
    assert!(
        asked.iter().any(|e| matches!(e,
            VideoEvent::SourceRequested { entries, .. } if entries.len() == 2)),
        "{asked:?}"
    );
}

/// Two video cores with SFrame and Frame Marking taken (SR-104): `a` has range `ours` and key
/// `mine`, the peer range `theirs` and key `peer`.
fn sframe_video(ours: (u32, u32), theirs: (u32, u32), mine: u8, peer: u8) -> Video {
    let neg = sdp::video::NegotiatedVideo {
        frame_marking: Some(2),
        sfu: true,
        sframe: true,
        codec: sdp::video::VideoCodec::H264Uc,
        payload_type: 122,
        remote_rtp: ("192.0.2.1".parse().unwrap(), 1),
        remote_rtcp: ("192.0.2.1".parse().unwrap(), 2),
        remote_key: Some(sdp::Key::new(1, [peer; 30])),
        remote_ice: None,
        direction: sdp::Direction::SendRecv,
        fec_payload_type: Some(123),
        ssrc_range: theirs,
        feedback: all_feedback(),
        dtls: None,
    };
    Video::new(
        &neg,
        Some(&sdp::Key::new(1, [mine; 30])),
        ours,
        layout(),
        [mine; 10],
        "x",
    )
    .unwrap()
}

fn video_epoch_key(index: u32) -> commscraft_sframe::media::EpochKey {
    commscraft_sframe::media::EpochKey {
        epoch: 1,
        base_key: zeroize::Zeroizing::new(vec![5; 32]),
        group_size: 3,
        own_index: index,
    }
}

/// SR-104: a member's video goes through a forwarding unit that has no keys.
/// - The unit sees only the SFrame ciphertext and the sender's I bit, and sends both on.
/// - The receiving member decrypts. It judges the key frame by the content, never by the I bit
///   the unit passed on.
/// - Without keys a member sends and takes nothing. A forged frame is dropped and counted,
///   and the picture asks for a key frame.
/// - The stream has no FEC.
#[test]
fn e2ee_video_passes_a_unit_without_keys() {
    // Member A → unit side U (one leg); unit side W → member B (another leg).
    let mut a = sframe_video((100, 199), (200, 299), 1, 2);
    let mut u = sframe_video((200, 299), (100, 199), 2, 1);
    let mut w = sframe_video((300, 399), (400, 499), 3, 4);
    let mut b = sframe_video((400, 499), (300, 399), 4, 3);
    assert!(a.sframe() && u.sframe());
    // Fail closed: no keys, nothing sent.
    assert!(a.on_access_unit(&au(true, 3000), 0).is_empty());
    a.enable_e2ee().unwrap();
    a.add_e2ee_key(&video_epoch_key(0)).unwrap();
    b.enable_e2ee().unwrap();
    b.add_e2ee_key(&video_epoch_key(1)).unwrap();
    u.forward_sframe();
    w.forward_sframe();
    // A member's API is not the unit's: nothing without forwarding.
    assert!(a.on_sframe_unit(0, b"x", true, 0).is_empty());
    let mut ts = 0;
    let mut through = |unit: &[u8], lie: Option<bool>, tamper: bool| {
        ts += 3000;
        let packets = a.on_access_unit(unit, ts);
        assert!(packets.len() > 1, "a large frame takes several packets");
        let mut got = Vec::new();
        for p in &packets {
            got.extend(u.on_rtp(p, 0, 0));
        }
        let (mut ct, i) = match got.as_slice() {
            [VideoEvent::AccessUnit { data, idr }] => (data.clone(), *idr),
            other => panic!("{other:?}"),
        };
        assert!(
            !ct.windows(32).any(|w| unit.windows(32).any(|x| x == w)),
            "the unit never sees the picture"
        );
        if tamper {
            let last = ct.len() - 1;
            ct[last] ^= 1;
        }
        let mut out = Vec::new();
        for p in w.on_sframe_unit(0, &ct, lie.unwrap_or(i), ts) {
            out.extend(b.on_rtp(&p, 0, 0));
        }
        (i, out)
    };
    // A key frame: the unit learns it from the I bit, B from the picture.
    let idr = au(true, 3000);
    let (i, out) = through(&idr, None, false);
    assert!(i);
    match out.as_slice() {
        [VideoEvent::AccessUnit { data, idr: true }] => assert_eq!(nals(data), nals(&idr)),
        other => panic!("{other:?}"),
    }
    // The unit claims a key frame for an ordinary picture: B does not believe it.
    let p = au(false, 2500);
    let (i, out) = through(&p, Some(true), false);
    assert!(!i);
    match out.as_slice() {
        [VideoEvent::AccessUnit { data, idr: false }] => assert_eq!(nals(data), nals(&p)),
        other => panic!("{other:?}"),
    }
    // A forged frame: dropped, counted, a key frame is asked for.
    let (_, out) = through(&au(false, 2500), None, true);
    assert!(out
        .iter()
        .all(|e| !matches!(e, VideoEvent::AccessUnit { .. })));
    drop(through);
    assert_eq!(b.e2ee_dropped(), 1);
    assert_eq!(b.lost_units, 1);
    assert_eq!((b.received_units, a.sent_units), (2, 3));
}

/// SR-104: a shared screen has its own SFrame key context. Through a unit without keys it
/// decrypts at a member viewing the screen, never at a stream of the camera context: the same
/// member's camera and screen never share a key and nonce (draft-ietf-avtcore-rtp-sframe-03
/// §9.5).
#[test]
fn e2ee_screen_has_its_own_key_context() {
    let mut a = sframe_video((100, 199), (200, 299), 1, 2);
    let mut u = sframe_video((200, 299), (100, 199), 2, 1);
    let mut w = sframe_video((300, 399), (400, 499), 3, 4);
    let mut viewer = sframe_video((400, 499), (300, 399), 4, 3);
    let mut camera = sframe_video((400, 499), (300, 399), 4, 3);
    for (v, i) in [(&mut a, 0), (&mut viewer, 1), (&mut camera, 1)] {
        v.enable_e2ee().unwrap();
        v.add_e2ee_key(&video_epoch_key(i)).unwrap();
    }
    a.set_screen();
    viewer.set_screen();
    u.forward_sframe();
    w.forward_sframe();
    let idr = au(true, 3000);
    let mut ct = Vec::new();
    for p in &a.on_access_unit(&idr, 3000) {
        for e in u.on_rtp(p, 0, 0) {
            if let VideoEvent::AccessUnit { data, .. } = e {
                ct = data;
            }
        }
    }
    assert!(!ct.is_empty());
    let packets = w.on_sframe_unit(0, &ct, true, 3000);
    let at_viewer: Vec<VideoEvent> = packets
        .iter()
        .flat_map(|p| viewer.on_rtp(p, 0, 0))
        .collect();
    match at_viewer.as_slice() {
        [VideoEvent::AccessUnit { data, idr: true }] => assert_eq!(nals(data), nals(&idr)),
        other => panic!("{other:?}"),
    }
    let at_camera: Vec<VideoEvent> = packets
        .iter()
        .flat_map(|p| camera.on_rtp(p, 0, 0))
        .collect();
    assert!(at_camera
        .iter()
        .all(|e| !matches!(e, VideoEvent::AccessUnit { .. })));
    assert_eq!(camera.e2ee_dropped(), 1);
}

/// SR-104: without SFrame in the SDP there is no end-to-end video; a stream with it has no
/// further simulcast stream and never takes the H.264 slot path.
#[test]
fn e2ee_video_needs_sframe_in_the_sdp() {
    let (mut plain, _) = pair(false);
    assert!(!plain.sframe());
    assert!(plain.enable_e2ee().is_err());
    plain.forward_sframe();
    assert!(plain.on_sframe_unit(0, b"x", true, 0).is_empty());
    let mut a = sframe_video((100, 199), (200, 299), 1, 2);
    a.enable_e2ee().unwrap();
    a.add_e2ee_key(&video_epoch_key(0)).unwrap();
    assert!(a.on_layer_access_unit(1, &au(true, 100), 0).is_empty());
    a.serve_slots();
    assert!(a.on_slot_access_unit(1, &au(true, 100), 0).is_empty());
}

/// SR-104: further sources in slots are SFrame too. The unit sends a member's frame in a slot,
/// and the receiving member decrypts it there.
#[test]
fn e2ee_video_in_a_slot() {
    let mut a = sframe_video((100, 199), (200, 299), 1, 2);
    let mut u = sframe_video((200, 299), (100, 199), 2, 1);
    let mut w = sframe_video((300, 399), (400, 499), 3, 4);
    let mut b = sframe_video((400, 499), (300, 399), 4, 3);
    a.enable_e2ee().unwrap();
    a.add_e2ee_key(&video_epoch_key(0)).unwrap();
    b.enable_e2ee().unwrap();
    b.add_e2ee_key(&video_epoch_key(1)).unwrap();
    u.forward_sframe();
    w.forward_sframe();
    w.serve_slots();
    b.allow_slots();
    let unit = au(true, 2000);
    let mut ct = Vec::new();
    for p in a.on_access_unit(&unit, 90) {
        for e in u.on_rtp(&p, 0, 0) {
            if let VideoEvent::AccessUnit { data, .. } = e {
                ct = data;
            }
        }
    }
    let mut got = Vec::new();
    for p in w.on_sframe_unit(2, &ct, true, 90) {
        got.extend(b.on_rtp(&p, 0, 0));
    }
    match got.as_slice() {
        [VideoEvent::SlotAccessUnit {
            slot: 2,
            data,
            idr: true,
        }] => assert_eq!(nals(data), nals(&unit)),
        other => panic!("{other:?}"),
    }
    assert!(w.on_sframe_unit(4, &ct, true, 90).is_empty(), "no slot 4");
}
