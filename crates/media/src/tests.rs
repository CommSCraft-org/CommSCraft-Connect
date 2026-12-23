use super::*;

fn key(b: u8) -> sdp::Key {
    sdp::Key::new(1, [b; 30])
}

/// The two halves of a call: A sends with key 1, B with key 2.
fn pair(codec: sdp::Codec, pt: u8) -> (Audio, Audio) {
    pair_red(codec, pt, None)
}

fn pair_red(codec: sdp::Codec, pt: u8, red: Option<u8>) -> (Audio, Audio) {
    let n = |remote: u8| sdp::Negotiated {
        sfu: None,
        sframe: false,
        dtls: None,
        codec,
        payload_type: pt,
        dtmf_payload_type: Some(101),
        red_payload_type: red,
        remote_rtp: ("192.0.2.1".parse().unwrap(), 5000),
        remote_rtcp: ("192.0.2.1".parse().unwrap(), 5001),
        remote_key: Some(key(remote)),
        remote_ice: None,
        direction: sdp::Direction::SendRecv,
        music_on_hold: false,
        ssrtp: false,
    };
    let a = Audio::new(&n(2), Some(&key(1)), [1; 10], "a@client").unwrap();
    let b = Audio::new(&n(1), Some(&key(2)), [2; 10], "b@client").unwrap();
    (a, b)
}

fn tone(n: usize, rate: f64, offset: usize) -> Vec<i16> {
    (0..n)
        .map(|i| {
            (8000.0 * (2.0 * std::f64::consts::PI * 1020.0 * (i + offset) as f64 / rate).sin())
                as i16
        })
        .collect()
}

fn energy(s: &[i16]) -> f64 {
    s.iter().map(|&x| f64::from(x).powi(2)).sum::<f64>() / s.len().max(1) as f64
}

#[test]
fn classification() {
    assert_eq!(
        classify(&[0x00, 0x01, 0, 0, 0x21, 0x12, 0xa4, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        Kind::Stun
    );
    assert_eq!(
        classify(&[0x80, 0x09, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1]),
        Kind::Rtp
    );
    assert_eq!(classify(&[0x80, 200, 0, 6]), Kind::Rtcp);
    assert_eq!(classify(&[0x80, 201]), Kind::Rtcp);
    assert_eq!(classify(&[0x40, 0]), Kind::Other);
    // RFC 7983 §7: DTLS records (content types 20–63), not STUN.
    let mut record = vec![22u8, 0xfe, 0xfd];
    record.resize(30, 0);
    assert_eq!(classify(&record), Kind::Dtls);
    record[0] = 0x10;
    assert_eq!(classify(&record), Kind::Other);
    assert_eq!(classify(&[23, 0xfe]), Kind::Other);
    assert_eq!(classify(&[]), Kind::Other);
}

/// Encrypted G.722 end to end, with reordering and one lost packet concealed.
#[test]
fn g722_call_path() {
    let (mut a, mut b) = pair(sdp::Codec::G722, 9);
    assert_eq!((a.sample_rate(), a.frame_samples()), (16000, 320));
    let mut packets = Vec::new();
    for f in 0..20 {
        packets.push(a.on_capture(&tone(320, 16000.0, f * 320)).unwrap());
    }
    assert!(
        packets.iter().all(|p| p.len() == 12 + 160 + 1 + 10),
        "header + G.722 + MKI + tag"
    );
    packets.swap(4, 5);
    packets.remove(10);
    for (i, p) in packets.iter().enumerate() {
        assert_eq!(b.on_rtp(p, i as u32 * 160), None);
    }
    let mut played = Vec::new();
    for _ in 0..20 {
        played.push(b.playout());
    }
    assert!(played.iter().all(|f| f.len() == 320));
    assert!(energy(&played[12]) > 1e6, "tone arrives");
    assert_eq!(b.stats.concealed, 1);
    assert_eq!(b.stats.received, 19);
}

#[test]
fn g711_and_mute() {
    let (mut a, mut b) = pair(sdp::Codec::Pcma, 8);
    assert_eq!(a.frame_samples(), 160);
    a.set_muted(true);
    for f in 0..5 {
        let p = a.on_capture(&tone(160, 8000.0, f * 160)).unwrap();
        b.on_rtp(&p, 0);
    }
    for _ in 0..5 {
        assert!(energy(&b.playout()) < 100.0, "muted ⇒ silence");
    }
}

/// RFC 4733 / MS-DTMF: one digit, reported once although the end packet comes three times.
#[test]
fn dtmf_digits() {
    let (mut a, mut b) = pair(sdp::Codec::G722, 9);
    assert!(a.send_dtmf('5'));
    assert!(!a.send_dtmf('6'), "one digit at a time");
    let mut digits = Vec::new();
    for f in 0..10 {
        let p = a.on_capture(&tone(320, 16000.0, f * 320)).unwrap();
        if let Some(d) = b.on_rtp(&p, 0) {
            digits.push(d);
        }
    }
    assert_eq!(digits, vec!['5']);
}

/// Security by design: wrong keys, foreign SSRCs, other payload types and oversized packets are
/// dropped before decoding.
#[test]
fn hostile_media() {
    let (mut a, mut b) = pair(sdp::Codec::G722, 9);
    let (mut evil, _) = pair(sdp::Codec::G722, 9);
    // `evil` encrypts with the same key 1 but another SSRC: accepted keys, foreign stream.
    let first = a.on_capture(&tone(320, 16000.0, 0)).unwrap();
    b.on_rtp(&first, 0);
    let mut forged = first.clone();
    forged[20] ^= 0xff;
    b.on_rtp(&forged, 0);
    evil.sender = rtp::Sender::new([9; 10]);
    let foreign = evil.on_capture(&tone(320, 16000.0, 0)).unwrap();
    b.on_rtp(&foreign, 0);
    b.on_rtp(&vec![0x80; 1600], 0);
    assert_eq!(b.stats.received, 1);
    assert_eq!(b.stats.dropped, 3);
}

#[test]
fn rtcp_reports_and_bye() {
    let (mut a, mut b) = pair(sdp::Codec::G722, 9);
    let p = a.on_capture(&tone(320, 16000.0, 0)).unwrap();
    b.on_rtp(&p, 0);
    let due = a.rtcp_due(0, 1 << 32);
    assert_eq!(due.len(), 2, "probe and report");
    assert!(due.iter().all(|p| classify(p) == Kind::Rtcp));
    assert!(a.rtcp_due(4999, 0).is_empty(), "5 s interval");
    for p in &due {
        assert!(!b.on_rtcp(p, 0));
    }
    assert!(b.on_rtcp(&a.bye().unwrap(), 0), "BYE of the peer");
}

/// Hold (RFC 3264 §8.4, MS-SDPEXT §3.1.5.23): no RTP while not sending, the timestamp keeps
/// running, and sending resumes with the next frame.
#[test]
fn hold_stops_rtp() {
    let (mut a, mut b) = pair(sdp::Codec::Pcmu, 0);
    let first = a.on_capture(&tone(160, 8000.0, 0)).unwrap();
    b.on_rtp(&first, 0);
    a.set_sending(false);
    for f in 1..=10 {
        assert!(a.on_capture(&tone(160, 8000.0, f * 160)).is_none());
    }
    a.set_sending(true);
    let p = a.on_capture(&tone(160, 8000.0, 11 * 160)).unwrap();
    assert!(b.on_rtp(&p, 0).is_none());
}

/// Without keys, to look into the RTCP packets.
fn plain_pair() -> (Audio, Audio) {
    let n = sdp::Negotiated {
        sfu: None,
        sframe: false,
        dtls: None,
        codec: sdp::Codec::Pcmu,
        payload_type: 0,
        dtmf_payload_type: None,
        red_payload_type: None,
        remote_rtp: ("192.0.2.1".parse().unwrap(), 5000),
        remote_rtcp: ("192.0.2.1".parse().unwrap(), 5001),
        remote_key: None,
        remote_ice: None,
        direction: sdp::Direction::SendRecv,
        music_on_hold: false,
        ssrtp: false,
    };
    let a = Audio::new(&n, None, [1; 10], "a@client").unwrap();
    let b = Audio::new(&n, None, [2; 10], "b@client").unwrap();
    (a, b)
}

fn report_of(p: &[u8]) -> (Vec<rtp::ReportBlock>, Vec<rtp::Extension>) {
    match rtp::parse_rtcp(p).unwrap().into_iter().next().unwrap() {
        rtp::Rtcp::SenderReport {
            reports,
            extensions,
            ..
        }
        | rtp::Rtcp::ReceiverReport {
            reports,
            extensions,
            ..
        } => (reports, extensions),
        other => panic!("{other:?}"),
    }
}

/// [MS-RTP] §2.2.10.1, §2.2.11, §3.2–3.2.6 and RFC 3550 §6.4.1 (LSR/DLSR).
#[test]
fn rtcp_profile() {
    let (mut a, mut b) = plain_pair();
    // Three frames fill the jitter buffer; three 20 ms frames played = six 10 ms healer frames.
    for f in 0..3 {
        b.on_rtp(&a.on_capture(&tone(160, 8000.0, f * 160)).unwrap(), 0);
    }
    for _ in 0..3 {
        b.playout();
    }
    // A's SR reaches B at 1000 ms; B reports 500 ms later.
    let ntp = 0x0001_2345_6789_abcd_u64;
    for p in a.rtcp_due(0, ntp) {
        b.on_rtcp(&p, 1000);
    }
    let due = b.rtcp_due(1500, 0);
    assert_eq!(due.len(), 2);
    assert_eq!(
        rtp::parse_rtcp(&due[0]).unwrap().len(),
        1,
        "probe: a simple SR"
    );
    let (blocks, ext) = report_of(&due[1]);
    assert_eq!(blocks[0].ssrc, a.sender.ssrc);
    assert_eq!((blocks[0].lsr, blocks[0].dlsr), (0x2345_6789, 32768));
    // RT-27 healer metrics, RT-28 our estimate of A's stream (capacity, low confidence) and
    // RT-29 peer info, since B has no estimate from A yet.
    assert!(matches!(
        ext[..],
        [
            rtp::Extension::AudioHealer { ssrc, total: 6, .. },
            rtp::Extension::Bandwidth { ssrc: about, bps: AUDIO_CAPACITY_BPS, confidence: Some(2) },
            rtp::Extension::PeerInfo { ssrc: own, inbound: AUDIO_CAPACITY_BPS, no_cache: true, .. },
        ] if ssrc == a.sender.ssrc && about == a.sender.ssrc && own == b.sender.ssrc
    ));
    assert!(rtp::parse_rtcp(&due[1])
        .unwrap()
        .contains(&rtp::Rtcp::MediaQuality {
            ssrc: b.sender.ssrc,
            quality: rtp::Quality::default()
        }));

    // B's report carries a positive estimate for A: no fast rate for A at all (§3.2.5).
    for p in &due {
        a.on_rtcp(p, 1600);
    }
    assert_eq!(a.rate, Rate::Normal);
    // A has its estimate from B: no more peer info from A.
    let a_ext: Vec<rtp::Extension> = a
        .rtcp_due(1_000_000, 0)
        .iter()
        .flat_map(|p| rtp::parse_rtcp(p).unwrap())
        .flat_map(|i| match i {
            rtp::Rtcp::SenderReport { extensions, .. }
            | rtp::Rtcp::ReceiverReport { extensions, .. } => extensions,
            _ => Vec::new(),
        })
        .collect();
    assert!(!a_ext
        .iter()
        .any(|e| matches!(e, rtp::Extension::PeerInfo { .. })));
    // A peer that reports no estimate: A switches to the packet pair fast rate (250 ms × 40).
    let (mut a, _) = plain_pair();
    let only_block = rtp::Report {
        ssrc: 77,
        info: None,
        reports: &[rtp::ReportBlock {
            ssrc: a.sender.ssrc,
            fraction_lost: 0,
            cumulative_lost: 0,
            highest_sequence: 0,
            jitter: 0,
            lsr: 0,
            dlsr: 0,
        }],
        extensions: &[],
        cname: "x",
        quality: None,
    }
    .build();
    a.on_rtcp(&only_block, 1600);
    assert_eq!(a.rate, Rate::PairFast);
    let mut t = 5000;
    let mut fast = 0;
    while a.rate == Rate::PairFast {
        assert_eq!(a.rtcp_due(t, 0).len(), 2);
        assert!(a.rtcp_due(t + PAIR_FAST_MS - 1, 0).is_empty());
        t += PAIR_FAST_MS;
        fast += 1;
    }
    assert_eq!(fast, PAIR_FAST_COUNT);
    // Another report does not restart it.
    a.on_rtcp(&only_block, t);
    assert_eq!(a.rate, Rate::Normal);

    // A positive estimate ends the fast rate early.
    let (mut c, _) = plain_pair();
    let c_ssrc = c.sender.ssrc;
    let about_c = |bps| {
        let block = rtp::ReportBlock {
            ssrc: c_ssrc,
            fraction_lost: 0,
            cumulative_lost: 0,
            highest_sequence: 0,
            jitter: 0,
            lsr: 0,
            dlsr: 0,
        };
        let ext = [rtp::Extension::Bandwidth {
            ssrc: c_ssrc,
            bps,
            confidence: None,
        }];
        rtp::Report {
            ssrc: 77,
            info: None,
            reports: &[block],
            extensions: &ext,
            cname: "x",
            quality: None,
        }
        .build()
    };
    c.on_rtcp(&about_c(rtp::BANDWIDTH_PACKET_PAIR), 0);
    assert_eq!(c.rate, Rate::PairFast, "−3 is no estimate");
    c.on_rtcp(&about_c(1_000_000), 0);
    assert_eq!(
        (c.rate, c.peer.estimated_bps),
        (Rate::Normal, Some(1_000_000))
    );

    // −6: packet trains, 1 s × 21; pair packet and five train packets of the same size.
    c.on_rtcp(&about_c(rtp::BANDWIDTH_SEND_TRAIN), 10_000);
    assert_eq!(c.rate, Rate::TrainFast);
    let train = c.rtcp_due(11_000, 0);
    assert_eq!(train.len(), 2 + usize::from(TRAIN_PACKETS));
    assert!(
        train[1..].iter().all(|p| p.len() == train[1].len()),
        "equal sizes"
    );
    let (_, last) = report_of(train.last().unwrap());
    assert!(matches!(
        last[0],
        rtp::Extension::PacketTrain {
            last: true,
            index: 4,
            count: 5,
            ..
        }
    ));
    assert!(c.rtcp_due(11_999, 0).is_empty());

    // TURN bandwidth: in the next five reports, then no more.
    c.set_turn_bandwidth(2_000_000);
    let mut seen = 0;
    for k in 0..10u64 {
        let p = c.rtcp_due(20_000 + k * 6000, 0);
        let (_, ext) = report_of(&p[1]);
        seen += ext
            .iter()
            .filter(|e| **e == rtp::Extension::TurnBandwidth(2_000_000))
            .count();
    }
    assert_eq!(seen, 5);
}

/// SD-50 (MS-SDPEXT §3.1.5.12.2): early media sends no speech; DTMF only after the first
/// received packet; after the answer speech flows again.
#[test]
fn early_media_sends_only_dtmf_after_reception() {
    let (mut a, mut b) = pair(sdp::Codec::Pcmu, 0);
    a.set_early(true);
    assert!(a.on_capture(&tone(160, 8000.0, 0)).is_none(), "no speech");
    assert!(a.send_dtmf('5'));
    assert!(
        a.on_capture(&tone(160, 8000.0, 0)).is_none(),
        "no DTMF before a packet arrived"
    );
    // A packet from the far end arrives (e.g. an announcement).
    a.on_rtp(&b.on_capture(&tone(160, 8000.0, 0)).unwrap(), 0);
    let mut digits = Vec::new();
    let mut sent = 0;
    while let Some(p) = a.on_capture(&tone(160, 8000.0, 0)) {
        sent += 1;
        digits.extend(b.on_rtp(&p, 0));
    }
    assert!(sent > 0);
    assert_eq!(digits, vec!['5'], "only the DTMF packets went out");
    // Answered: speech.
    a.set_early(false);
    assert!(a.on_capture(&tone(160, 8000.0, 0)).is_some());
}

/// [MS-RTP] §3.2: the policy server's bandwidth goes to the peer in five reports.
#[test]
fn policy_bandwidth_five_times() {
    let (mut a, _) = plain_pair();
    a.set_policy_bandwidth(85_000);
    let mut seen = 0;
    for k in 0..8u64 {
        let p = a.rtcp_due(k * 6000, 0);
        let (_, ext) = report_of(&p[1]);
        seen += ext
            .iter()
            .filter(|e| **e == rtp::Extension::PolicyBandwidth(85_000))
            .count();
    }
    assert_eq!(seen, 5);
}

/// SD-12 / [MS-SSRTP]: with an SSRTP answer, packets of the MCU are taken as SSRTP; a packet in
/// SRTP format is refused.
#[test]
fn receives_ssrtp_from_an_mcu() {
    let mcu = key(2);
    let n = sdp::Negotiated {
        sfu: None,
        sframe: false,
        dtls: None,
        codec: sdp::Codec::Pcmu,
        payload_type: 0,
        dtmf_payload_type: None,
        red_payload_type: None,
        remote_rtp: ("192.0.2.1".parse().unwrap(), 5000),
        remote_rtcp: ("192.0.2.1".parse().unwrap(), 5001),
        remote_key: Some(mcu.clone()),
        remote_ice: None,
        direction: sdp::Direction::SendRecv,
        music_on_hold: false,
        ssrtp: true,
    };
    let mut b = Audio::new(&n, Some(&key(1)), [2; 10], "b@client").unwrap();
    let keys = srtp::SessionKeys::derive(
        mcu.master_key().try_into().unwrap(),
        mcu.master_salt().try_into().unwrap(),
        false,
    );
    let header = [0x80, 0, 0, 7, 0, 0, 0, 160, 0xAB, 0xCD, 0, 1];
    let payload = vec![0xffu8; 160];
    let p = srtp::ssrtp_protect(&keys, &header, &payload, 0x0100_0000_0001, 0).unwrap();
    let mut wire = header.to_vec();
    wire.extend(p.encrypted_payload);
    wire.extend(&0x0100_0000_0001u64.to_be_bytes()[2..]);
    wire.push(1);
    wire.extend(p.tag);
    b.on_rtp(&wire, 0);
    assert_eq!(b.stats.received, 1);
    // SRTP format with the same key: not SSRTP, refused.
    let mut srtp_tx = srtp::Context::new(
        mcu.master_key().try_into().unwrap(),
        mcu.master_salt().try_into().unwrap(),
        Some(1),
    );
    let mut plain = header.to_vec();
    plain[3] = 8;
    plain.extend(&payload);
    b.on_rtp(&srtp_tx.protect_rtp(&plain).unwrap(), 0);
    assert_eq!(b.stats.received, 1);
}

/// Function 45 (QE-02, OB-47; RFC 3550 §6.4.1): the quality figures of both directions – our
/// reception (loss of one packet in 20), the peer's report about our stream and the round trip
/// from LSR/DLSR (A sends its report at 1000 ms, B gets it at 1050 ms and reports 300 ms later,
/// A gets that at 1450 ms: RTT = 1450 − 1000 − 300 = 150 ms, ±1 ms rounding of DLSR).
#[test]
fn quality_figures() {
    let (mut a, mut b) = pair(sdp::Codec::G722, 9);
    assert!(a.quality().inbound.is_none(), "nothing received yet");
    for f in 0..20 {
        let p = a.on_capture(&tone(320, 16000.0, f * 320)).unwrap();
        if f != 10 {
            b.on_rtp(&p, f as u32 * 160);
        }
    }
    for p in a.rtcp_due(1000, 0x1234_5678_9abc_0000) {
        b.on_rtcp(&p, 1050);
    }
    for p in b.rtcp_due(1350, 0x0000_0001_0000_0000) {
        a.on_rtcp(&p, 1450);
    }
    let qa = a.quality();
    assert_eq!((qa.codec, qa.sample_rate), ("G722", 16000));
    assert_eq!(qa.outbound.packets, 20);
    let rtt = qa.outbound.rtt_avg_ms.unwrap();
    assert!((150..=151).contains(&rtt), "{rtt}");
    assert!(
        qa.outbound.loss_max_ppm.unwrap() > 0,
        "the peer reported a loss"
    );
    let qb = b.quality();
    let inb = qb.inbound.unwrap();
    assert_eq!(inb.packets, 19);
    assert_eq!(inb.ssrc, qa.outbound.ssrc);
    assert!(inb.loss_max_ppm.unwrap() > 0 && inb.jitter_avg_ms.is_some());
    // The live figures (MCE-03) are the latest report's: one report so far, so equal to the
    // averages.
    assert_eq!(qa.outbound.rtt_now_ms, qa.outbound.rtt_avg_ms);
    assert_eq!(qa.outbound.loss_now_ppm, qa.outbound.loss_avg_ppm);
    assert_eq!(inb.loss_now_ppm, inb.loss_max_ppm);
    assert_eq!(inb.jitter_now_ms, inb.jitter_avg_ms);
}

/// A peer that pauses (hold, silence) and resumes: its sequence numbers continue where they
/// stopped while our playout went on concealing – after an empty buffer the playout starts over,
/// so the resumed audio is played instead of dropped as late.
#[test]
fn playout_resumes_after_a_pause() {
    let (mut a, mut b) = pair(sdp::Codec::Pcmu, 0);
    for f in 0..5 {
        b.on_rtp(&a.on_capture(&tone(160, 8000.0, f * 160)).unwrap(), 0);
    }
    for _ in 0..5 {
        assert!(energy(&b.playout()) > 1e6);
    }
    // 2 s without packets.
    for _ in 0..100 {
        b.playout();
    }
    let dropped = b.stats.dropped;
    for f in 5..10 {
        b.on_rtp(&a.on_capture(&tone(160, 8000.0, f * 160)).unwrap(), 0);
    }
    assert_eq!(b.stats.dropped, dropped, "resumed packets are not late");
    assert!(
        (0..5).map(|_| energy(&b.playout())).any(|e| e > 1e6),
        "audio again"
    );
}

/// Redundant audio ([MS-RTPRADEX], PL-20): off until the peer reports loss; then each packet
/// carries the previous frame, and a lost packet is played from the next one's redundant block
/// instead of being concealed. Off again after clean reports.
#[test]
fn redundant_audio_recovers_a_lost_packet() {
    let (mut a, mut b) = pair_red(sdp::Codec::G722, 9, Some(97));
    let first = a.on_capture(&tone(320, 16000.0, 0)).unwrap();
    assert_eq!(first.len(), 12 + 160 + 1 + 10, "no redundancy without loss");
    a.on_loss_report(RED_ON_LOSS);
    assert!(a.sending_redundancy());
    let mut packets = vec![first];
    for f in 1..20 {
        packets.push(a.on_capture(&tone(320, 16000.0, f * 320)).unwrap());
    }
    assert_eq!(
        packets[2].len(),
        12 + 5 + 160 + 160 + 1 + 10,
        "RED headers + two frames"
    );
    assert_eq!(a.stats.sent_redundant, 19);
    packets.remove(10);
    for (i, p) in packets.iter().enumerate() {
        assert_eq!(b.on_rtp(p, i as u32 * 160), None);
    }
    let played: Vec<Vec<i16>> = (0..20).map(|_| b.playout()).collect();
    assert_eq!(
        b.stats.concealed, 0,
        "the lost frame came from the redundancy"
    );
    assert_eq!(b.stats.recovered, 1);
    assert!(energy(&played[10]) > 1e6);
    for _ in 0..RED_OFF_REPORTS {
        a.on_loss_report(0);
    }
    assert!(!a.sending_redundancy());
    assert_eq!(
        a.on_capture(&tone(320, 16000.0, 0)).unwrap().len(),
        12 + 160 + 1 + 10
    );
}

/// Without a negotiated RED type, or with a RED payload in another codec, nothing is taken.
#[test]
fn redundant_audio_only_when_negotiated() {
    let (mut a, _) = pair_red(sdp::Codec::G722, 9, None);
    a.on_loss_report(255);
    assert!(!a.sending_redundancy());
    // A RED packet whose primary is PCMU while G.722 was negotiated is dropped.
    let (mut c, mut d) = pair_red(sdp::Codec::G722, 9, Some(97));
    let body = rtp::red_payload(0, 160, &[0; 160], &[0; 160]).unwrap();
    let p = c.sender.packet(97, false, &body, 160).unwrap();
    let p = c.protect(p).unwrap();
    let _ = d.on_rtp(&p, 0);
    assert_eq!((d.stats.dropped, d.stats.received), (1, 1));
    // A redundant block in another codec is ignored, the primary taken.
    let body = rtp::red_payload(9, 160, &[0; 160], &[0; 160]).unwrap();
    let mut body = body;
    body[0] = 0x80; // redundant block type 0 (PCMU)
    let p = c.sender.packet(97, false, &body, 160).unwrap();
    let p = c.protect(p).unwrap();
    let _ = d.on_rtp(&p, 160);
    assert_eq!(
        (d.stats.dropped, d.stats.recovered, d.jitter.buffer.len()),
        (1, 0, 1)
    );
}

/// A stand-in for Opus: every fourth sample as 16 bits (a packet stays below 1500 octets),
/// refusing a payload that starts with 0xff 0x7f.
struct RawCodec;

impl AudioCodec for RawCodec {
    fn encode(&mut self, pcm: &[i16], out: &mut Vec<u8>) -> bool {
        out.extend(pcm.iter().step_by(4).flat_map(|s| s.to_le_bytes()));
        true
    }
    fn decode(&mut self, payload: &[u8], out: &mut Vec<i16>) -> bool {
        if payload.starts_with(&[0xff, 0x7f]) {
            return false;
        }
        for b in payload.as_chunks::<2>().0 {
            out.extend([i16::from_le_bytes(*b); 4]);
        }
        true
    }
}

/// Opus through a registered coder: 20 ms at the coder's rate, the RTP clock at 48 kHz (RFC
/// 7587 §4.1) for timestamps and telephone events; no coder, no Opus.
#[test]
fn opus_through_a_registered_coder() {
    let n = sdp::Negotiated {
        sfu: None,
        sframe: false,
        dtls: None,
        codec: sdp::Codec::Opus,
        payload_type: 111,
        dtmf_payload_type: Some(100),
        red_payload_type: None,
        remote_rtp: ("192.0.2.1".parse().unwrap(), 5000),
        remote_rtcp: ("192.0.2.1".parse().unwrap(), 5001),
        remote_key: None,
        remote_ice: None,
        direction: sdp::Direction::SendRecv,
        music_on_hold: false,
        ssrtp: false,
    };
    assert!(!opus_available());
    assert_eq!(Audio::new(&n, None, [1; 10], "a").err(), Some(Error::Codec));
    assert!(!register_opus(OpusProvider {
        sample_rate: 44_100,
        new: |_| Ok(Box::new(RawCodec)),
    }));
    assert!(register_opus(OpusProvider {
        sample_rate: 48_000,
        new: |_| Ok(Box::new(RawCodec)),
    }));
    assert!(opus_available());
    let mut a = Audio::new(&n, None, [1; 10], "a").unwrap();
    let mut b = Audio::new(&n, None, [2; 10], "b").unwrap();
    assert_eq!((a.sample_rate(), a.frame_samples()), (48_000, 960));
    assert_eq!(a.quality().codec, "opus");
    let mut stamps = Vec::new();
    for f in 0..6 {
        let p = a.on_capture(&tone(960, 48_000.0, f * 960)).unwrap();
        stamps.push(rtp::parse(&p).unwrap().header.timestamp);
        assert_eq!(b.on_rtp(&p, f as u32 * 160), None);
    }
    assert!(stamps.windows(2).all(|w| w[1].wrapping_sub(w[0]) == 960));
    let played: Vec<Vec<i16>> = (0..6).map(|_| b.playout()).collect();
    assert!(played.iter().all(|f| f.len() == 960));
    assert!(energy(&played[4]) > 1e6, "tone arrives");
    // An undecodable payload is concealed, not played.
    let mut bad = a.on_capture(&tone(960, 48_000.0, 0)).unwrap();
    let at = bad.len() - 240 * 2;
    bad[at] = 0xff;
    bad[at + 1] = 0x7f;
    b.on_rtp(&bad, 7 * 160);
    let before = b.stats.concealed;
    for _ in 0..4 {
        b.playout();
    }
    assert!(b.stats.concealed > before);
    // A digit at the 48 kHz event clock: 100 ms = 4800 units.
    assert!(a.send_dtmf('7'));
    let mut last = None;
    let mut digit = None;
    for f in 0..10 {
        let p = a.on_capture(&tone(960, 48_000.0, f * 960)).unwrap();
        let h = rtp::parse(&p).unwrap();
        if h.header.payload_type == 100 {
            last = rtp::TelephoneEvent::decode(h.payload).map(|e| e.duration);
        }
        digit = digit.or(b.on_rtp(&p, 0));
    }
    assert_eq!((digit, last), (Some('7'), Some(4800)));
}

/// SR-85: with DTLS-SRTP negotiated nothing goes out or comes in before the keys; afterwards
/// the call runs encrypted (here with AES-256-GCM contexts as DTLS-SRTP gives them).
#[test]
fn dtls_srtp_waits_for_the_keys() {
    let n = sdp::Negotiated {
        sfu: None,
        sframe: false,
        dtls: Some(sdp::Dtls {
            fingerprint: sdp::Fingerprint([1; 32]),
            setup: sdp::Setup::Active,
        }),
        codec: sdp::Codec::G722,
        payload_type: 9,
        dtmf_payload_type: Some(101),
        red_payload_type: None,
        remote_rtp: ("192.0.2.1".parse().unwrap(), 5000),
        remote_rtcp: ("192.0.2.1".parse().unwrap(), 5001),
        remote_key: None,
        remote_ice: None,
        direction: sdp::Direction::SendRecv,
        music_on_hold: false,
        ssrtp: false,
    };
    let mut a = Audio::new(&n, None, [1; 10], "a@client").unwrap();
    let mut b = Audio::new(&n, None, [2; 10], "b@client").unwrap();
    assert!(a.awaiting_keys());
    assert_eq!(
        a.on_capture(&tone(320, 16000.0, 0)),
        None,
        "no plaintext RTP"
    );
    assert!(a.bye().is_none(), "no plaintext RTCP");
    let mut plain = vec![0x80u8, 9, 0, 1, 0, 0, 0, 0, 0, 0, 0, 7];
    plain.extend_from_slice(&[0u8; 160]);
    assert_eq!(b.on_rtp(&plain, 0), None, "no plaintext taken");
    let suite = srtp::AeadSuite::Aes256Gcm;
    let ctx = |k: u8| srtp::Context::new_gcm(suite, &[k; 32], &[k; 12]).unwrap();
    a.set_srtp(ctx(1), ctx(2));
    b.set_srtp(ctx(2), ctx(1));
    assert!(!a.awaiting_keys());
    let p = a.on_capture(&tone(320, 16000.0, 0)).unwrap();
    assert_eq!(p.len(), 12 + 160 + 16, "header + G.722 + GCM tag");
    assert_eq!(b.on_rtp(&p, 0), None);
    assert_eq!(b.stats.received, 1);
}

/// RFC 7667 §3.7: through a selective forwarding unit several participants arrive on one stream,
/// each with its own SSRC. Once allowed, every source gets its own jitter buffer and decoder and
/// the playout mixes them; without it a second SSRC stays dropped (RT-02).
#[test]
fn forwarded_sources_are_mixed() {
    let run = |allow: bool| {
        let (mut a, mut b) = pair(sdp::Codec::G722, 9);
        let (mut c, _) = pair(sdp::Codec::G722, 9);
        c.sender = rtp::Sender::new([9; 10]);
        if allow {
            b.allow_sources();
        }
        for f in 0..20 {
            let pa = a.on_capture(&tone(320, 16000.0, f * 320)).unwrap();
            let pc = c.on_capture(&tone(320, 16000.0, f * 320)).unwrap();
            b.on_rtp(&pa, f as u32 * 160);
            b.on_rtp(&pc, f as u32 * 160);
        }
        let played: Vec<Vec<i16>> = (0..20).map(|_| b.playout()).collect();
        (b, energy(&played[12]))
    };
    let (single, alone) = run(false);
    assert_eq!((single.stats.received, single.stats.dropped), (20, 20));
    assert!(single.source_ssrcs().is_empty());
    let (mixed, both) = run(true);
    assert_eq!((mixed.stats.received, mixed.stats.dropped), (40, 0));
    assert_eq!(mixed.source_ssrcs().len(), 1);
    // The same tone twice, in phase: about four times the energy of one.
    assert!(alone > 1e6 && both > 3.0 * alone, "{alone} {both}");
}

/// The number of further sources is bounded: beyond [`MAX_SOURCES`] a new SSRC is dropped
/// until a source has been silent for [`SOURCE_IDLE_FRAMES`] frames, which then gives its place
/// up.
#[test]
fn forwarded_sources_are_bounded() {
    let (mut a, mut b) = pair(sdp::Codec::G722, 9);
    b.allow_sources();
    let first = a.on_capture(&tone(320, 16000.0, 0)).unwrap();
    b.on_rtp(&first, 0);
    let packet_of = |seed: u8| {
        let (mut s, _) = pair(sdp::Codec::G722, 9);
        s.sender = rtp::Sender::new([seed; 10]);
        s.on_capture(&tone(320, 16000.0, 0)).unwrap()
    };
    for seed in 0..MAX_SOURCES as u8 {
        b.on_rtp(&packet_of(10 + seed), 0);
    }
    assert_eq!(b.source_ssrcs().len(), MAX_SOURCES);
    let dropped = b.stats.dropped;
    let (mut late, _) = pair(sdp::Codec::G722, 9);
    late.sender = rtp::Sender::new([99; 10]);
    b.on_rtp(&late.on_capture(&tone(320, 16000.0, 0)).unwrap(), 0);
    assert_eq!(b.stats.dropped, dropped + 1, "no place for a ninth source");
    for _ in 0..SOURCE_IDLE_FRAMES {
        b.playout();
    }
    // A fresh packet (the first one is in the SRTP replay window now).
    b.on_rtp(&late.on_capture(&tone(320, 16000.0, 320)).unwrap(), 160);
    assert_eq!(b.source_ssrcs().len(), MAX_SOURCES);
    assert_eq!(b.stats.dropped, dropped + 1, "a silent source made room");
}

/// Towards a forwarding unit every frame carries its audio level (RFC 6464 §3) and SRTP runs
/// with Cryptex (RFC 9335): on the wire the extension is marked encrypted and its level is not
/// readable; after decryption it is, with voice activity for a tone and silence (127) when
/// muted.
#[test]
fn audio_level_is_sent_encrypted() {
    let (mut a, mut b) = pair(sdp::Codec::G722, 9);
    let sfu = |x: &mut Audio| {
        x.audio_level = Some(3);
        if let (Some(t), Some(r)) = (x.tx_srtp.as_mut(), x.rx_srtp.as_mut()) {
            t.set_cryptex();
            r.set_cryptex();
        }
    };
    sfu(&mut a);
    sfu(&mut b);
    let wire = a.on_capture(&tone(320, 16000.0, 0)).unwrap();
    assert_eq!(wire[0] & 0x10, 0x10);
    assert_eq!(&wire[12..14], &[0xc0, 0xde]);
    assert_eq!(rtp::audio_level(&wire, 3), None, "not readable on the path");
    let plain = b.rx_srtp.as_mut().unwrap().unprotect_rtp(&wire).unwrap();
    let (vad, level) = rtp::audio_level(&plain, 3).unwrap();
    assert!(vad && level < 20, "{level}");
    a.muted = true;
    let wire = a.on_capture(&tone(320, 16000.0, 320)).unwrap();
    let plain = b.rx_srtp.as_mut().unwrap().unprotect_rtp(&wire).unwrap();
    assert_eq!(rtp::audio_level(&plain, 3), Some((false, 127)));
    // The media path takes the packet with its extension.
    let wire = a.on_capture(&tone(320, 16000.0, 640)).unwrap();
    b.on_rtp(&wire, 320);
    assert_eq!(b.stats.dropped, 0);
}

/// Through a forwarding unit the first packet may be a forwarded one: the peer is the sender of
/// the first sender report (the unit forwards no RTCP), and its stream moves from the sources
/// to the peer's place; reports about other SSRCs stay ignored.
#[test]
fn the_peer_of_a_forwarding_unit_is_known_by_its_report() {
    let (mut unit, mut b) = pair(sdp::Codec::G722, 9);
    let (mut other, _) = pair(sdp::Codec::G722, 9);
    other.sender = rtp::Sender::new([9; 10]);
    b.allow_sources();
    b.audio_level = Some(1);
    // The forwarded packet comes first, then the unit's own.
    b.on_rtp(&other.on_capture(&tone(320, 16000.0, 0)).unwrap(), 0);
    b.on_rtp(&unit.on_capture(&tone(320, 16000.0, 0)).unwrap(), 0);
    assert_eq!(b.remote_ssrc, None);
    assert_eq!(b.source_ssrcs().len(), 2);
    for p in unit.rtcp_due(0, 1 << 32) {
        b.on_rtcp(&p, 0);
    }
    assert_eq!(b.remote_ssrc, Some(unit.sender.ssrc));
    assert_eq!(b.source_ssrcs(), vec![other.sender.ssrc]);
    assert!(b.last_sr.is_some(), "the unit's report is taken");
    // The unit's stream continues in the peer's place.
    b.on_rtp(&unit.on_capture(&tone(320, 16000.0, 320)).unwrap(), 160);
    assert_eq!(b.stats.dropped, 0);
}

/// The listener's volume per forwarded source: 0 silences it, 200 doubles it, 100 removes the
/// setting; the peer's own stream is not touched; the number of settings is bounded.
#[test]
fn forwarded_sources_have_a_volume_of_their_own() {
    let level = |volume: Option<u16>| {
        let (mut a, mut b) = pair(sdp::Codec::G722, 9);
        let (mut c, _) = pair(sdp::Codec::G722, 9);
        c.sender = rtp::Sender::new([9; 10]);
        b.allow_sources();
        if let Some(v) = volume {
            assert!(b.set_source_volume(c.sender.ssrc, v));
        }
        for f in 0..20 {
            let pa = a.on_capture(&vec![0i16; 320]).unwrap();
            let pc = c.on_capture(&tone(320, 16000.0, f * 320)).unwrap();
            b.on_rtp(&pa, f as u32 * 160);
            b.on_rtp(&pc, f as u32 * 160);
        }
        let played: Vec<Vec<i16>> = (0..20).map(|_| b.playout()).collect();
        energy(&played[12])
    };
    let normal = level(None);
    assert!(normal > 1e6);
    assert!(level(Some(0)) < normal / 1000.0, "silenced");
    let loud = level(Some(200));
    assert!(loud > 3.0 * normal, "{loud} {normal}");
    assert!((level(Some(100)) - normal).abs() < normal / 100.0);
    let (mut a, _) = pair(sdp::Codec::G722, 9);
    for ssrc in 0..MAX_VOLUMES as u32 {
        assert!(a.set_source_volume(ssrc, 50));
    }
    assert!(!a.set_source_volume(9_999_999, 50), "bounded");
    assert!(a.set_source_volume(1, 100), "100 removes a setting");
    assert!(a.set_source_volume(9_999_999, 50));
}

/// SR-104: end to end, every frame is SFrame; nothing before the keys, no DTMF, nothing
/// plaintext or under another key is played.
#[test]
fn e2ee_audio_is_sframe_only() {
    use commscraft_sframe::media::EpochKey;
    let epoch_key = |base: u8, index: u32| EpochKey {
        epoch: 1,
        base_key: zeroize::Zeroizing::new(vec![base; 32]),
        group_size: 2,
        own_index: index,
    };
    let (mut a, mut b) = pair(sdp::Codec::G722, 9);
    a.enable_e2ee().unwrap();
    b.enable_e2ee().unwrap();
    assert_eq!(a.e2ee_epoch(), Some(None));
    // No keys yet: nothing is sent.
    assert!(a.on_capture(&tone(320, 16000.0, 0)).is_none());
    a.add_e2ee_key(&epoch_key(5, 0)).unwrap();
    b.add_e2ee_key(&epoch_key(5, 1)).unwrap();
    assert!(!a.send_dtmf('5'));
    let mut packets = Vec::new();
    for f in 0..20 {
        packets.push(a.on_capture(&tone(320, 16000.0, f * 320)).unwrap());
    }
    // Header, descriptor, SFrame header (KID and CTR), G.722, AES-GCM tag, MKI, SRTP tag.
    assert!(packets.iter().all(|p| p.len() > 12 + 160 + 1 + 10 + 16));
    for (i, p) in packets.iter().enumerate() {
        assert_eq!(b.on_rtp(p, i as u32 * 160), None);
    }
    let mut played = Vec::new();
    for _ in 0..20 {
        played.push(b.playout());
    }
    assert!(energy(&played[12]) > 1e6, "the tone arrives decrypted");
    assert_eq!(b.stats.received, 20);
    // A replay, a plaintext stream and a stream under another group's key are dropped.
    let dropped = b.stats.dropped;
    assert_eq!(b.on_rtp(&packets[3], 0), None);
    let (mut plain, _) = pair(sdp::Codec::G722, 9);
    let (mut other, _) = pair(sdp::Codec::G722, 9);
    other.enable_e2ee().unwrap();
    other.add_e2ee_key(&epoch_key(6, 0)).unwrap();
    for f in 0..3 {
        let p = plain.on_capture(&tone(320, 16000.0, f * 320)).unwrap();
        let o = other.on_capture(&tone(320, 16000.0, f * 320)).unwrap();
        b.on_rtp(&p, 0);
        b.on_rtp(&o, 0);
    }
    assert_eq!(b.stats.received, 20);
    assert!(b.stats.dropped > dropped);
    // A stream without end-to-end encryption cannot take keys.
    assert!(plain.add_e2ee_key(&epoch_key(5, 0)).is_err());
}
