use super::*;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn negotiated_from(other: &CallMedia) -> sdp::Negotiated {
    let d = other.local_description();
    sdp::Negotiated {
        sfu: None,
        sframe: false,
        dtls: None,
        codec: sdp::Codec::G722,
        payload_type: 9,
        dtmf_payload_type: Some(101),
        red_payload_type: None,
        remote_rtp: (d.address, d.rtp_port),
        remote_rtcp: (d.address, d.rtcp_port),
        remote_key: Some(other.key().clone()),
        remote_ice: d.ice.clone(),
        direction: sdp::Direction::SendRecv,
        music_on_hold: false,
        ssrtp: false,
    }
}

/// Two call halves over loopback UDP: ICE selects the host pairs, then encrypted G.722 and a
/// DTMF digit travel from A to B; the final offer lists only the selected candidates.
#[test]
fn loopback_call_media() {
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let t0 = now_ms();
    let (mut a, fa) = CallMedia::prepare(ip, None, t0).unwrap();
    let (mut b, fb) = CallMedia::prepare(ip, None, t0).unwrap();
    assert!(fa.is_empty() && fb.is_empty(), "no relay, no TURN");
    assert!(a.gathered(t0));
    let desc = a.local_description();
    // Two UDP host candidates, and without a TCP TURN server the artificial active TCP
    // server-reflexive candidate for both components ([MS-ICE2] §3.1.4.8.1.3.2).
    let cands = &desc.ice.as_ref().unwrap().candidates;
    assert_eq!(cands.len(), 4);
    let artificial: Vec<_> = cands
        .iter()
        .filter(|c| c.transport == sdp::Transport::TcpActive)
        .collect();
    assert_eq!(artificial.len(), 2);
    assert!(artificial
        .iter()
        .all(|c| c.kind == sdp::CandidateType::ServerReflexive
            && c.port >= 1024
            && c.related.is_some()));
    assert_eq!(desc.ice.as_ref().unwrap().ufrag.len(), 8);
    let (na, nb) = (negotiated_from(&b), negotiated_from(&a));
    a.start(&na, true, "a@test", t0).unwrap();
    b.start(&nb, false, "b@test", t0).unwrap();

    let mut selected = (false, false);
    let deadline = t0 + 15_000;
    while !(selected.0 && selected.1) && now_ms() < deadline {
        let now = now_ms();
        selected.0 |= a.poll(now).contains(&Event::Selected);
        selected.1 |= b.poll(now).contains(&Event::Selected);
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    assert_eq!(selected, (true, true), "ICE completed on both sides");
    let fin = a.final_description().unwrap();
    assert_eq!(fin.ice.as_ref().unwrap().candidates.len(), 2);
    assert_eq!(fin.remote_candidates.len(), 2);

    // 40 frames of tone A → B, one DTMF digit.
    let frame: Vec<i16> = (0..320)
        .map(|i| {
            (8000.0 * (2.0 * std::f64::consts::PI * 1020.0 * f64::from(i) / 16000.0).sin()) as i16
        })
        .collect();
    assert!(a.send_dtmf('#'));
    let mut digits = Vec::new();
    let mut energy = 0f64;
    for _ in 0..60 {
        let now = now_ms();
        a.send_frame(&frame, now);
        a.poll(now);
        for e in b.poll(now) {
            if let Event::Dtmf(d) = e {
                digits.push(d);
            }
        }
        energy += b
            .playout()
            .iter()
            .map(|&s| f64::from(s).powi(2))
            .sum::<f64>();
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(digits, vec!['#']);
    assert!(energy > 1e9, "audio arrived: {energy}");

    // Hold: A stops sending RTP at once; B plays silence once its buffer is empty.
    a.set_hold(true);
    assert!(!a.sending());
    for _ in 0..20 {
        a.send_frame(&frame, now_ms());
        a.poll(now_ms());
        b.poll(now_ms());
        // Drains the jitter buffer; concealment then decays to silence.
        let _ = b.playout();
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let mut held = 0f64;
    for _ in 0..10 {
        a.send_frame(&frame, now_ms());
        b.poll(now_ms());
        held += b
            .playout()
            .iter()
            .map(|&s| f64::from(s).powi(2))
            .sum::<f64>();
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(held < 1e7, "no audio on hold: {held}");
    // SD-07: holding with music on hold sends again (the peer still receives).
    a.set_hold_music(true);
    assert!(a.sending());
    let mut music = 0f64;
    for _ in 0..20 {
        a.send_frame(&frame, now_ms());
        b.poll(now_ms());
        music += b
            .playout()
            .iter()
            .map(|&s| f64::from(s).powi(2))
            .sum::<f64>();
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(music > 1e9, "music on hold arrived: {music}");
    a.set_hold_music(false);
    assert!(!a.sending());
    a.set_hold(false);
    assert!(a.sending());
    a.stop(now_ms());
    let mut bye = false;
    for _ in 0..20 {
        bye |= b.poll(now_ms()).contains(&Event::PeerBye);
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    assert!(bye, "RTCP BYE received");
}

/// Datagrams from unknown addresses never reach the media core.
#[test]
fn strangers_are_ignored() {
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let t0 = now_ms();
    let (mut a, _) = CallMedia::prepare(ip, None, t0).unwrap();
    let (b, _) = CallMedia::prepare(ip, None, t0).unwrap();
    a.start(&negotiated_from(&b), true, "a@test", t0).unwrap();
    let stranger = UdpSocket::bind("127.0.0.1:0").unwrap();
    let target = a.host_address(0).unwrap();
    let mut rtp_like = vec![0x80, 9, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1];
    rtp_like.extend_from_slice(&[0u8; 160]);
    for _ in 0..5 {
        stranger.send_to(&rtp_like, target).unwrap();
    }
    std::thread::sleep(std::time::Duration::from_millis(20));
    a.poll(now_ms());
    assert_eq!(
        a.audio.as_ref().unwrap().stats.received + a.audio.as_ref().unwrap().stats.dropped,
        0
    );
}

#[test]
fn rfc4571_framing() {
    let mut d = Deframer4571::default();
    let mut stream = frame_4571(b"abc");
    stream.extend(frame_4571(b""));
    stream.extend(frame_4571(&[7u8; 1500]));
    assert!(d.push(&stream[..4]).unwrap().is_empty());
    let got = d.push(&stream[4..]).unwrap();
    assert_eq!(got, vec![b"abc".to_vec(), Vec::new(), vec![7u8; 1500]]);
    assert!(
        Deframer4571::default().push(&[0x05, 0xdd]).is_err(),
        "1501 octets"
    );
}

/// A TURN server over TCP for the test: pseudo-TLS, MS-TURN framing, digest challenge, allocation
/// with HMAC-SHA256; then it returns the first Send request it receives.
fn mock_tcp_turn(
    listener: std::net::TcpListener,
    relayed: SocketAddr,
) -> std::thread::JoinHandle<Vec<u8>> {
    use commscraft_stun as stun;
    std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        let mut hello = [0u8; 50];
        std::io::Read::read_exact(&mut s, &mut hello).unwrap();
        assert_eq!(&hello[..5], &[0x16, 3, 1, 0, 0x2d]);
        let mut answer = vec![0x16, 3, 1, 0, 0x4e, 2, 0, 0, 0x46, 3, 1];
        answer.extend_from_slice(&[0; 32]);
        answer.push(0x20);
        answer.extend_from_slice(&[1; 32]);
        answer.extend_from_slice(&[0, 0x18, 0, 0x0e, 0, 0, 0]);
        std::io::Write::write_all(&mut s, &answer).unwrap();
        let mut frames = turn::Deframer::default();
        let mut buf = [0u8; 4096];
        let key = stun::ms_turn_sha256_key(b"nonce", b"pw", b"user", b"realm");
        loop {
            let n = std::io::Read::read(&mut s, &mut buf).unwrap();
            assert!(n > 0, "connection closed");
            for (kind, p) in frames.push(&buf[..n]).unwrap() {
                assert_eq!(kind, 2);
                let req = turn::parse(&p).unwrap();
                let reply = |kind: u16, attrs: Vec<(u16, Vec<u8>)>, sign: bool| {
                    let mut m = stun::Message::new(kind, req.transaction);
                    m.push(
                        stun::MS_MAGIC_COOKIE,
                        stun::MS_MAGIC_COOKIE_VALUE.to_be_bytes().to_vec(),
                    );
                    for (k, v) in attrs {
                        m.push(k, v);
                    }
                    let raw = m.encode().unwrap();
                    let raw = if sign {
                        stun::with_integrity(raw, stun::Integrity::LegacySha256(&key)).unwrap()
                    } else {
                        raw
                    };
                    turn::frame(2, &raw)
                };
                let out = match (req.kind, req.get(stun::MESSAGE_INTEGRITY).is_some()) {
                    (turn::ALLOCATE, false) => reply(
                        turn::ALLOCATE_ERROR,
                        vec![
                            (stun::ERROR_CODE, stun::encode_error(401, "Unauthorized")),
                            (stun::REALM, b"realm".to_vec()),
                            (stun::NONCE, b"nonce".to_vec()),
                            (stun::MS_VERSION, 3u32.to_be_bytes().to_vec()),
                        ],
                        false,
                    ),
                    (turn::ALLOCATE, true) => reply(
                        turn::ALLOCATE_RESPONSE,
                        vec![
                            (stun::MAPPED_ADDRESS, stun::encode_address(relayed)),
                            (stun::LIFETIME, 600u32.to_be_bytes().to_vec()),
                        ],
                        true,
                    ),
                    (turn::SEND, _) => return req.get(stun::DATA).unwrap().to_vec(),
                    _ => Vec::new(),
                };
                std::io::Write::write_all(&mut s, &out).unwrap();
            }
        }
    })
}

/// MS-ICE2 regular mode over the TCP relay (port 443 in production): pseudo-TLS, allocation,
/// TCP-ACT/TCP-PASS relayed candidates (never the default), and an ICE check towards a passive
/// peer candidate sent as a TURN Send request carrying an RFC 4571-framed STUN request.
#[test]
fn tcp_relay_allocation_and_check() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let relayed: SocketAddr = "127.0.0.1:40443".parse().unwrap();
    let relay = Relay {
        // An unused UDP port: the UDP allocation fails silently, only TCP matters here.
        server: "127.0.0.1:9".parse().unwrap(),
        tcp_server: Some(listener.local_addr().unwrap()),
        username: "user".into(),
        password: zeroize::Zeroizing::new(b"pw".to_vec()),
        ipv4_only: false,
        rfc8656: false,
        tls: None,
    };
    let server = mock_tcp_turn(listener, relayed);
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let t0 = now_ms();
    let (mut a, first) = CallMedia::prepare(ip, Some(&relay), t0).unwrap();
    a.send_initial(first);
    let deadline = t0 + 5000;
    while now_ms() < deadline
        && !a
            .candidates()
            .iter()
            .any(|(_, c)| c.transport == ice::Transport::TcpActive)
    {
        a.poll(now_ms());
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let d = a.local_description();
    let cands = &d.ice.as_ref().unwrap().candidates;
    let tcp: Vec<_> = cands
        .iter()
        .filter(|c| c.transport != sdp::Transport::Udp)
        .collect();
    assert_eq!(tcp.len(), 4, "active and passive, RTP and RTCP: {cands:?}");
    assert!(tcp
        .iter()
        .all(|c| c.kind == sdp::CandidateType::Relay
            && SocketAddr::new(c.address, c.port) == relayed));
    // ICE-19 §15.1, [MS-SDPEXT] §4.1.3 p. 54: relayed candidates carry raddr/rport (the Windows
    // client refuses an offer without them) – their own address and port.
    assert!(
        tcp.iter().all(|c| c.related == Some((c.address, c.port))),
        "{cands:?}"
    );
    assert_ne!(
        SocketAddr::new(d.address, d.rtp_port),
        relayed,
        "SD-45: default never TCP"
    );

    // The peer offers only a TCP-passive candidate: our active relay candidate checks it.
    let peer: SocketAddr = "127.0.0.1:50000".parse().unwrap();
    let mut n = negotiated_from(&a);
    n.remote_ice = Some(sdp::Ice {
        ufrag: "PEER".into(),
        pwd: "peerpassword0123456789ab".into(),
        candidates: vec![sdp::Candidate {
            foundation: "9".into(),
            component: 1,
            transport: sdp::Transport::TcpPassive,
            priority: 1,
            address: peer.ip(),
            port: peer.port(),
            kind: sdp::CandidateType::Relay,
            related: None,
        }],
        ice2: false,
        lite: false,
        ipv6_in_candidate: false,
    });
    a.start(&n, true, "a@test", now_ms()).unwrap();
    for _ in 0..50 {
        a.poll(now_ms());
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let data = server.join().unwrap();
    let len = usize::from(u16::from_be_bytes([data[0], data[1]]));
    assert_eq!(len, data.len() - 2, "RFC 4571 length prefix");
    let stun = commscraft_stun::Message::decode(&data[2..]).unwrap();
    assert_eq!(stun.kind, 0x0001, "Binding Request");
    assert!(
        stun.get(commscraft_stun::USERNAME)
            .is_some_and(|u| u.starts_with(b"PEER:")),
        "USERNAME = remote:local"
    );
}

/// Issue #42: the TCP relay's write buffer never grows beyond its bound; media is dropped, a
/// control message that does not fit gives the relay up.
#[test]
fn tcp_write_buffer_bounded() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let relay = Relay {
        server: "127.0.0.1:9".parse().unwrap(),
        tcp_server: None,
        username: "u".into(),
        password: zeroize::Zeroizing::new(b"p".to_vec()),
        ipv4_only: false,
        rfc8656: false,
        tls: None,
    };
    let mut t = TcpRelay {
        stream,
        client: Box::new(turn_client(
            &relay,
            turn::Transport::Tcp,
            turn::Stream::Audio,
        )),
        frames: turn::Deframer::default(),
        out: Vec::new(),
        allocated: None,
        active: None,
        failed: false,
        peers: HashMap::new(),
    };
    for _ in 0..100 {
        t.queue_media(&[0u8; 1500]);
    }
    assert!(
        t.out.len() <= MAX_WRITE_BUFFER && !t.failed,
        "media dropped, relay kept"
    );
    t.queue_control(&[0u8; 2000]);
    assert!(
        t.failed && t.out.is_empty(),
        "control that does not fit: relay given up"
    );
    t.queue_control(&[0u8; 10]);
    assert!(t.out.is_empty());
}

/// SD-50 over real sockets: during early media A (the caller) plays B but sends no speech; after
/// the 200 of the same fork (`confirm`) A's speech arrives.
#[test]
fn early_media_then_confirm() {
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let t0 = now_ms();
    let (mut a, _) = CallMedia::prepare(ip, None, t0).unwrap();
    let (mut b, _) = CallMedia::prepare(ip, None, t0).unwrap();
    let (na, nb) = (negotiated_from(&b), negotiated_from(&a));
    a.start_early(&na, true, "a@test", t0).unwrap();
    b.start(&nb, false, "b@test", t0).unwrap();
    let frame: Vec<i16> = (0..320)
        .map(|i| {
            (8000.0 * (2.0 * std::f64::consts::PI * 1020.0 * f64::from(i) / 16000.0).sin()) as i16
        })
        .collect();
    let energy = |v: Vec<i16>| v.iter().map(|&s| f64::from(s).powi(2)).sum::<f64>();
    let run = |a: &mut CallMedia, b: &mut CallMedia, rounds: usize| {
        let (mut at_a, mut at_b) = (0f64, 0f64);
        for _ in 0..rounds {
            let now = now_ms();
            a.send_frame(&frame, now);
            b.send_frame(&frame, now);
            a.poll(now);
            b.poll(now);
            at_a += energy(a.playout());
            at_b += energy(b.playout());
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        (at_a, at_b)
    };
    let (at_a, at_b) = run(&mut a, &mut b, 400);
    assert!(at_a > 1e9, "A hears B's early media: {at_a}");
    assert!(at_b < 1e6, "A sends no speech before the answer: {at_b}");
    a.confirm(&na, true, "a@test", now_ms()).unwrap();
    let (_, at_b) = run(&mut a, &mut b, 60);
    assert!(at_b > 1e9, "speech after the answer: {at_b}");
}

/// What the UDP test TURN server answers to a bandwidth check: (local, local relay, remote) V
/// flags.
type CheckAnswer = (bool, bool, bool);

/// A UDP TURN server for the bandwidth tests: challenge, SHA-256 allocation (relayed address
/// `relayed`), and the bandwidth requests of MS-TURNBWM. Returns the BAC message types it saw,
/// with the amount's maximum send value when one was present.
/// The send bandwidth the mock policy server reserves (kbit/s).
const RESERVED_SEND_KBPS: u32 = 300;

fn mock_udp_turn_bwm(
    socket: UdpSocket,
    relayed: SocketAddr,
    answer: CheckAnswer,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> std::thread::JoinHandle<Vec<(u8, Option<u32>)>> {
    use commscraft_stun as stun;
    std::thread::spawn(move || {
        socket
            .set_read_timeout(Some(std::time::Duration::from_millis(50)))
            .unwrap();
        let key = stun::ms_turn_sha256_key(b"nonce", b"pw", b"user", b"realm");
        let mut seen = Vec::new();
        let mut buf = [0u8; 2048];
        // After the stop the socket is drained first: a request sent just before it still
        // counts (a slow runner may not have read it yet).
        let mut drain_until = None;
        loop {
            let got = socket.recv_from(&mut buf);
            if stop.load(std::sync::atomic::Ordering::Relaxed) {
                let until = *drain_until.get_or_insert_with(|| {
                    std::time::Instant::now() + std::time::Duration::from_secs(2)
                });
                if got.is_err() || std::time::Instant::now() > until {
                    break;
                }
            }
            let Ok((n, from)) = got else {
                continue;
            };
            let Some(req) = turn::parse(&buf[..n]) else {
                continue;
            };
            let reply = |kind: u16, attrs: Vec<(u16, Vec<u8>)>, sign: bool| {
                let mut m = stun::Message::new(kind, req.transaction);
                m.push(
                    stun::MS_MAGIC_COOKIE,
                    stun::MS_MAGIC_COOKIE_VALUE.to_be_bytes().to_vec(),
                );
                for (k, v) in attrs {
                    m.push(k, v);
                }
                let raw = m.encode().unwrap();
                if sign {
                    stun::with_integrity(raw, stun::Integrity::LegacySha256(&key)).unwrap()
                } else {
                    raw
                }
            };
            let site = |valid: bool| -> Vec<u8> {
                let flags: u32 = u32::from(valid) << 31;
                [flags, 85, 85]
                    .iter()
                    .flat_map(|v| v.to_be_bytes())
                    .collect()
            };
            let out = if req.get(stun::MESSAGE_INTEGRITY).is_none() {
                reply(
                    turn::ALLOCATE_ERROR,
                    vec![
                        (stun::ERROR_CODE, stun::encode_error(401, "Unauthorized")),
                        (stun::REALM, b"realm".to_vec()),
                        (stun::NONCE, b"nonce".to_vec()),
                        (stun::MS_VERSION, 3u32.to_be_bytes().to_vec()),
                    ],
                    false,
                )
            } else if let Some(bac) = req.get(turn_bwm::attr::BAC_MESSAGE) {
                let kind = bac[3];
                let max_send = req
                    .get(turn_bwm::attr::RESERVATION_AMOUNT)
                    .map(|a| u32::from_be_bytes([a[4], a[5], a[6], a[7]]));
                seen.push((kind, max_send));
                let attrs = match kind {
                    0 => {
                        let mut v = vec![
                            (turn_bwm::attr::REMOTE_SITE_ADDRESS_RESPONSE, site(answer.2)),
                            (turn_bwm::attr::LOCAL_SITE_ADDRESS_RESPONSE, site(answer.0)),
                        ];
                        if req.get(turn_bwm::attr::REMOTE_RELAY_SITE_ADDRESS).is_some() {
                            v.push((
                                turn_bwm::attr::REMOTE_RELAY_SITE_ADDRESS_RESPONSE,
                                site(answer.2),
                            ));
                        }
                        if req.get(turn_bwm::attr::LOCAL_RELAY_SITE_ADDRESS).is_some() {
                            v.push((
                                turn_bwm::attr::LOCAL_RELAY_SITE_ADDRESS_RESPONSE,
                                site(answer.1),
                            ));
                        }
                        v
                    }
                    _ => vec![
                        (turn_bwm::attr::RESERVATION_ID, vec![0x42; 16]),
                        (
                            turn_bwm::attr::RESERVATION_AMOUNT,
                            [15u32, RESERVED_SEND_KBPS, 15, RESERVED_SEND_KBPS]
                                .iter()
                                .flat_map(|v| v.to_be_bytes())
                                .collect(),
                        ),
                    ],
                };
                reply(turn::ALLOCATE_RESPONSE, attrs, true)
            } else {
                reply(
                    turn::ALLOCATE_RESPONSE,
                    vec![
                        (stun::MAPPED_ADDRESS, stun::encode_address(relayed)),
                        (stun::LIFETIME, 600u32.to_be_bytes().to_vec()),
                    ],
                    true,
                )
            };
            let _ = socket.send_to(&out, from);
        }
        seen
    })
}

/// The media under test, the server's stop flag and its log of bandwidth requests.
type BwmSetup = (
    CallMedia,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
    std::thread::JoinHandle<Vec<(u8, Option<u32>)>>,
);

fn bwm_media(answer: CheckAnswer, peer: Option<sdp::Ice>) -> BwmSetup {
    bwm_stream(answer, peer, false)
}

fn bwm_stream(answer: CheckAnswer, peer: Option<sdp::Ice>, video: bool) -> BwmSetup {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let relay = Relay {
        server: server.local_addr().unwrap(),
        tcp_server: None,
        username: "user".into(),
        password: zeroize::Zeroizing::new(b"pw".to_vec()),
        ipv4_only: false,
        rfc8656: false,
        tls: None,
    };
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let handle = mock_udp_turn_bwm(
        server,
        "127.0.0.1:40500".parse().unwrap(),
        answer,
        stop.clone(),
    );
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let (mut m, first) = if video {
        CallMedia::prepare_video(ip, Some(&relay), now_ms()).unwrap()
    } else {
        CallMedia::prepare(ip, Some(&relay), now_ms()).unwrap()
    };
    m.enable_bandwidth_management(BwmConfig {
        call_id: "call-1".into(),
        profile: turn_bwm::LocationProfile {
            peer: turn_bwm::Location::Unknown,
            own: turn_bwm::Location::Unknown,
            federation: turn_bwm::Federation::None,
        },
        peer,
        amount: if video {
            crate::bwm::video_amount()
        } else {
            crate::bwm::audio_amount()
        },
    });
    m.send_initial(first);
    (m, stop, handle)
}

fn peer_offer() -> sdp::Ice {
    let cand = |kind, port| sdp::Candidate {
        foundation: "1".into(),
        component: 1,
        transport: sdp::Transport::Udp,
        priority: 1,
        address: "198.51.100.7".parse().unwrap(),
        port,
        kind,
        related: None,
    };
    sdp::Ice {
        ufrag: "PEER".into(),
        pwd: "peerpassword0123456789ab".into(),
        candidates: vec![
            cand(sdp::CandidateType::Host, 7000),
            cand(sdp::CandidateType::Relay, 7100),
        ],
        ice2: false,
        lite: false,
        ipv6_in_candidate: false,
    }
}

/// [MS-ICE2BWM] §3.1.4.2 (BW-02, BW-03): the callee checks while gathering; a refused local
/// relay is not offered; a policy without any path blocks the call.
#[test]
fn callee_bandwidth_check() {
    let (mut m, stop, handle) = bwm_media((true, false, true), Some(peer_offer()));
    let t0 = now_ms();
    while !m.gathered(now_ms()) && now_ms() < t0 + 5000 {
        m.poll(now_ms());
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let d = m.local_description();
    let cands = &d.ice.as_ref().unwrap().candidates;
    assert!(
        cands.iter().all(|c| c.kind != sdp::CandidateType::Relay),
        "relay refused: {cands:?}"
    );
    assert!(!m.bandwidth_blocked());
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let seen = handle.join().unwrap();
    assert_eq!(
        seen.first(),
        Some(&(0, Some(bwm::AUDIO_KBPS))),
        "a check with the audio amount"
    );

    let (mut m, stop, handle) = bwm_media((false, false, true), Some(peer_offer()));
    let t0 = now_ms();
    while !m.gathered(now_ms()) && now_ms() < t0 + 5000 {
        m.poll(now_ms());
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(m.bandwidth_blocked(), "no path out of the local site");
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    handle.join().unwrap();
}

/// §3.1.4.4.2, §3.1.4.8.2.2–3 and MS-TURNBWM §2.2.3: towards a peer without ICE the caller
/// commits, updates, and cancels the reservation at the end.
#[test]
fn commit_update_cancel_without_ice() {
    let (mut m, stop, handle) = bwm_media((true, true, true), None);
    let t0 = now_ms();
    while !m.gathered(now_ms()) && now_ms() < t0 + 5000 {
        m.poll(now_ms());
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let mut n = negotiated_from(&m);
    n.remote_ice = None;
    n.remote_key = Some(m.key().clone());
    n.remote_rtp = ("198.51.100.7".parse().unwrap(), 7000);
    n.remote_rtcp = ("198.51.100.7".parse().unwrap(), 7001);
    m.start(&n, true, "a@test", now_ms()).unwrap();
    // Commit, then (with a simulated clock) an update after 19 s. The commit's answer is
    // awaited in real time (a slow runner), while the simulated clock stays below the
    // commit's repetition (bwm::COMMIT_MS), so it is sent once.
    let committed = |m: &CallMedia| {
        m.bwm
            .as_ref()
            .is_some_and(|b| b.phase == bwm::Phase::Committed)
    };
    let t = now_ms();
    let mut k = 0u64;
    while !committed(&m) && now_ms() < t + 5000 {
        m.poll(t + (k * 10).min(bwm::COMMIT_MS - 10));
        k += 1;
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(committed(&m), "the commit was answered");
    m.poll(t + bwm::UPDATE_MS + 1000);
    std::thread::sleep(std::time::Duration::from_millis(50));
    m.poll(t + bwm::UPDATE_MS + 1100);
    m.stop(t + bwm::UPDATE_MS + 2000);
    std::thread::sleep(std::time::Duration::from_millis(100));
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let seen = handle.join().unwrap();
    assert_eq!(
        seen,
        vec![
            (1, Some(bwm::AUDIO_KBPS)),
            (2, Some(bwm::AUDIO_KBPS)),
            (2, Some(0))
        ],
        "commit, update, cancel"
    );
}

fn video_layout() -> commscraft_h264uc::StreamLayout {
    commscraft_h264uc::StreamLayout::full(vec![commscraft_h264uc::LayerDescription {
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

fn video_negotiated_from(other: &CallMedia, range: (u32, u32)) -> sdp::video::NegotiatedVideo {
    let d = other.local_description();
    sdp::video::NegotiatedVideo {
        frame_marking: None,
        sfu: false,
        sframe: false,
        codec: sdp::video::VideoCodec::H264Uc,
        payload_type: 122,
        remote_rtp: (d.address, d.rtp_port),
        remote_rtcp: (d.address, d.rtcp_port),
        remote_key: Some(other.key().clone()),
        remote_ice: d.ice.clone(),
        direction: sdp::Direction::SendRecv,
        fec_payload_type: None,
        ssrc_range: range,
        feedback: sdp::video::Feedback {
            send_src: true,
            recv_src: true,
            send_pli: true,
            recv_pli: true,
        },
        dtls: None,
    }
}

/// Function 28: two video streams over loopback UDP – ICE on their own sockets, then a VSR
/// from B arrives at A as a source and key-frame request, and access units from A arrive at B
/// through SRTP; RTCP BYE ends it.
#[test]
fn loopback_video_stream() {
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let t0 = now_ms();
    let (mut a, _) = CallMedia::prepare_video(ip, None, t0).unwrap();
    let (mut b, _) = CallMedia::prepare_video(ip, None, t0).unwrap();
    let (na, nb) = (
        video_negotiated_from(&b, (2000, 2099)),
        video_negotiated_from(&a, (1000, 1099)),
    );
    a.start_video(&na, (1000, 1099), video_layout(), true, "a@test", t0)
        .unwrap();
    b.start_video(&nb, (2000, 2099), video_layout(), false, "b@test", t0)
        .unwrap();
    let mut selected = (false, false);
    let deadline = t0 + 15_000;
    while !(selected.0 && selected.1) && now_ms() < deadline {
        let now = now_ms();
        selected.0 |= a.poll(now).contains(&Event::Selected);
        selected.1 |= b.poll(now).contains(&Event::Selected);
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    assert_eq!(selected, (true, true));

    // B asks for video.
    let entry = commscraft_rtp::feedback::VsrEntry {
        payload_type: 122,
        ucconfig_mode: 1,
        max_width: 640,
        max_height: 480,
        frame_rates: commscraft_rtp::feedback::FPS_30,
        ..Default::default()
    };
    b.request_video(commscraft_rtp::feedback::SOURCE_ANY, entry, now_ms());
    let mut asked = (false, false);
    for _ in 0..100 {
        let now = now_ms();
        b.poll(now);
        for e in a.poll(now) {
            match e {
                Event::Video(media::VideoEvent::SourceRequested { .. }) => asked.0 = true,
                Event::Video(media::VideoEvent::KeyFrameRequested) => asked.1 = true,
                _ => {}
            }
        }
        if asked == (true, true) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(asked, (true, true), "VSR with key-frame flag arrived");

    // A sends an IDR (fragmented) and a P access unit.
    let mut idr = vec![
        0, 0, 0, 1, 0x67, 0x42, 0xc0, 0x1e, 0, 0, 0, 1, 0x68, 0xce, 0x3c, 0, 0, 0, 1, 0x65,
    ];
    idr.extend((0..4000u32).map(|i| (i % 250) as u8 + 1));
    let p = vec![0, 0, 0, 1, 0x41, 9, 8, 7];
    let mut got = Vec::new();
    for (n, au) in [idr.clone(), p.clone()].iter().enumerate() {
        a.send_access_unit(au, 3000 * n as u32, now_ms());
    }
    for _ in 0..100 {
        a.poll(now_ms());
        for e in b.poll(now_ms()) {
            if let Event::Video(media::VideoEvent::AccessUnit { data, idr }) = e {
                got.push((data, idr));
            }
        }
        if got.len() == 2 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    assert_eq!(got.len(), 2, "both access units arrived");
    assert!(got[0].1 && !got[1].1);
    assert_eq!(got[1].0, p);
    a.stop(now_ms());
    let mut bye = false;
    for _ in 0..50 {
        bye |= b
            .poll(now_ms())
            .contains(&Event::Video(media::VideoEvent::Bye));
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    assert!(bye, "RTCP BYE of the video stream");
}

/// Function 32 for video: the video stream is managed on its own – its commit reserves the video
/// amount (BW-17 sizes), and the send bit rate the server reserves bounds the encoder's target.
#[test]
fn video_stream_bandwidth_reservation() {
    let (mut m, stop, handle) = bwm_stream((true, true, true), None, true);
    let t0 = now_ms();
    while !m.gathered(now_ms()) && now_ms() < t0 + 5000 {
        m.poll(now_ms());
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let d = m.local_description();
    let n = sdp::video::NegotiatedVideo {
        frame_marking: None,
        sfu: false,
        sframe: false,
        codec: sdp::video::VideoCodec::H264Uc,
        payload_type: 122,
        remote_rtp: ("198.51.100.7".parse().unwrap(), 7000),
        remote_rtcp: ("198.51.100.7".parse().unwrap(), 7001),
        remote_key: Some(m.key().clone()),
        remote_ice: None,
        direction: sdp::Direction::SendRecv,
        fec_payload_type: None,
        ssrc_range: (2000, 2099),
        feedback: sdp::video::Feedback {
            send_src: true,
            recv_src: true,
            send_pli: true,
            recv_pli: true,
        },
        dtls: None,
    };
    assert!(d.ice.is_some());
    m.start_video(&n, (1000, 1099), video_layout(), true, "a@test", now_ms())
        .unwrap();
    let mut rates = Vec::new();
    let t = now_ms();
    for k in 0..60u64 {
        for e in m.poll(t + k * 10) {
            if let Event::Video(media::VideoEvent::SendRate(bps)) = e {
                rates.push(bps);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    m.stop(now_ms());
    std::thread::sleep(std::time::Duration::from_millis(100));
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let seen = handle.join().unwrap();
    assert_eq!(
        seen.first(),
        Some(&(1, Some(bwm::VIDEO_MAX_KBPS))),
        "commit"
    );
    assert!(!rates.is_empty(), "the reservation retargets the encoder");
    assert!(
        rates.iter().all(|r| *r <= RESERVED_SEND_KBPS * 1000),
        "{rates:?}"
    );
}

/// Two data streams over loopback TCP (passive and active host candidates): once ICE has
/// selected, a final offer naming an active candidate gives the connection's real source port,
/// not port 9 (the MCU refused port 9 with a media connectivity failure, observed in the lab).
#[test]
fn final_offer_names_active_source_port() {
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let t0 = now_ms();
    let mut a = CallMedia::prepare_data(ip, t0).unwrap();
    let mut b = CallMedia::prepare_data(ip, t0).unwrap();
    let (da, db) = (a.local_description(), b.local_description());
    let actives = |d: &sdp::Local| {
        d.ice
            .as_ref()
            .unwrap()
            .candidates
            .iter()
            .filter(|c| c.transport == sdp::Transport::TcpActive)
            .map(|c| c.port)
            .collect::<Vec<_>>()
    };
    assert!(actives(&da).iter().all(|&p| p == 9), "offered with port 9");
    a.start_data(Some(b.key()), &db.ice, (db.address, db.rtp_port), true, t0)
        .unwrap();
    b.start_data(Some(a.key()), &da.ice, (da.address, da.rtp_port), false, t0)
        .unwrap();
    let mut selected = (false, false);
    let deadline = t0 + 15_000;
    while !(selected.0 && selected.1) && now_ms() < deadline {
        let now = now_ms();
        selected.0 |= a.poll(now).contains(&Event::Selected);
        selected.1 |= b.poll(now).contains(&Event::Selected);
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    assert_eq!(selected, (true, true), "ICE completed on both sides");
    let mut seen_active = false;
    for fin in [
        a.final_description().unwrap(),
        b.final_description().unwrap(),
    ] {
        // Component 1 only: the data stream's SDP lists no others (`a=rtcp-mux`).
        let cands: Vec<_> = fin
            .ice
            .as_ref()
            .unwrap()
            .candidates
            .iter()
            .filter(|c| c.component == 1)
            .collect();
        assert_eq!(cands.len(), 1, "only the selected candidate: {cands:?}");
        if cands[0].transport == sdp::Transport::TcpActive {
            seen_active = true;
            assert_ne!(cands[0].port, 9);
            assert_eq!(fin.rtp_port, cands[0].port);
        }
    }
    assert!(
        seen_active,
        "one side reaches the other over its active candidate"
    );
}

/// [MS-ICE2] §3.1.4.8.1.3.1: two halves in TCP-only mode over loopback – the active candidate
/// connects to the passive one, ICE selects the TCP pair and audio arrives (RFC 4571 framing,
/// RTP and RTCP on one connection).
#[test]
fn loopback_tcp_only() {
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let t0 = now_ms();
    let (mut a, _) = CallMedia::prepare_tcp_only(ip, None, t0).unwrap();
    let (mut b, _) = CallMedia::prepare_tcp_only(ip, None, t0).unwrap();
    let desc = a.local_description();
    let cands = &desc.ice.as_ref().unwrap().candidates;
    assert_eq!(cands.len(), 4, "active and passive host, two components");
    assert!(cands
        .iter()
        .all(|c| c.transport != sdp::Transport::Udp && c.port >= 1024));
    let passive = cands
        .iter()
        .find(|c| c.transport == sdp::Transport::TcpPassive)
        .unwrap();
    assert_eq!(
        desc.rtp_port, passive.port,
        "the default candidate is TCP in this mode"
    );
    let (na, nb) = (negotiated_from(&b), negotiated_from(&a));
    a.start(&na, true, "a@test", t0).unwrap();
    b.start(&nb, false, "b@test", t0).unwrap();
    let mut selected = (false, false);
    let deadline = t0 + 15_000;
    while !(selected.0 && selected.1) && now_ms() < deadline {
        let now = now_ms();
        selected.0 |= a.poll(now).contains(&Event::Selected);
        selected.1 |= b.poll(now).contains(&Event::Selected);
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    assert_eq!(selected, (true, true), "ICE completed over TCP");
    let frame: Vec<i16> = (0..320)
        .map(|i| {
            (8000.0 * (2.0 * std::f64::consts::PI * 1020.0 * f64::from(i) / 16000.0).sin()) as i16
        })
        .collect();
    let mut energy = 0f64;
    for _ in 0..60 {
        let now = now_ms();
        a.send_frame(&frame, now);
        a.poll(now);
        b.poll(now);
        energy += b
            .playout()
            .iter()
            .map(|&s| f64::from(s).powi(2))
            .sum::<f64>();
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(energy > 1e9, "audio arrived over TCP: {energy}");
}

/// TCP-only (passive, controlling) against a peer that has only its artificial active TCP
/// candidate as a TCP path ([MS-ICE2] §3.1.4.8.1.3.2) – the peer opens the connection.
#[test]
fn tcp_only_against_artificial_active_candidate() {
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let t0 = now_ms();
    let (mut a, _) = CallMedia::prepare_tcp_only(ip, None, t0).unwrap();
    let (mut b, _) = CallMedia::prepare(ip, None, t0).unwrap();
    let (na, nb) = (negotiated_from(&b), negotiated_from(&a));
    a.start(&na, true, "a@test", t0).unwrap();
    b.start(&nb, false, "b@test", t0).unwrap();
    let mut selected = (false, false);
    let deadline = t0 + 15_000;
    while !(selected.0 && selected.1) && now_ms() < deadline {
        let now = now_ms();
        selected.0 |= a.poll(now).contains(&Event::Selected);
        selected.1 |= b.poll(now).contains(&Event::Selected);
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    assert_eq!(
        selected,
        (true, true),
        "ICE completed over the peer's connection"
    );
}

/// IPv6 relays (MS-TURN version 4, §2.2.2.23): a UDP allocation that also names an IPv6 relay in
/// MS-Alternate Mapped Address gives a second relayed candidate per component with its own
/// foundation and a lower priority; the default address stays the IPv4 relay.
#[test]
fn dual_family_udp_allocation() {
    use commscraft_stun as stun;
    let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    server
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let relay = Relay {
        server: server.local_addr().unwrap(),
        tcp_server: None,
        username: "user".into(),
        password: zeroize::Zeroizing::new(b"pw".to_vec()),
        ipv4_only: false,
        rfc8656: false,
        tls: None,
    };
    let v4: SocketAddr = "192.0.2.40:50000".parse().unwrap();
    let v6: SocketAddr = "[2001:db8::40]:50001".parse().unwrap();
    let mock = std::thread::spawn(move || {
        let key = stun::ms_turn_sha256_key(b"nonce", b"pw", b"user", b"realm");
        let mut buf = [0u8; 2048];
        let mut answered = 0;
        while answered < 2 {
            let Ok((n, from)) = server.recv_from(&mut buf) else {
                return;
            };
            let req = turn::parse(&buf[..n]).unwrap();
            if req.kind != turn::ALLOCATE {
                continue;
            }
            let signed = req.get(stun::MESSAGE_INTEGRITY).is_some();
            let (kind, attrs) = if signed {
                answered += 1;
                (
                    turn::ALLOCATE_RESPONSE,
                    vec![
                        (stun::MAPPED_ADDRESS, stun::encode_address(v4)),
                        (stun::MS_ALTERNATE_MAPPED_ADDRESS, stun::encode_address(v6)),
                        (stun::LIFETIME, 600u32.to_be_bytes().to_vec()),
                    ],
                )
            } else {
                (
                    turn::ALLOCATE_ERROR,
                    vec![
                        (stun::ERROR_CODE, stun::encode_error(401, "Unauthorized")),
                        (stun::REALM, b"realm".to_vec()),
                        (stun::NONCE, b"nonce".to_vec()),
                        (stun::MS_VERSION, 4u32.to_be_bytes().to_vec()),
                    ],
                )
            };
            let mut m = stun::Message::new(kind, req.transaction);
            m.push(
                stun::MS_MAGIC_COOKIE,
                stun::MS_MAGIC_COOKIE_VALUE.to_be_bytes().to_vec(),
            );
            for (k, v) in attrs {
                m.push(k, v);
            }
            let raw = m.encode().unwrap();
            let raw = if signed {
                stun::with_integrity(raw, stun::Integrity::LegacySha256(&key)).unwrap()
            } else {
                raw
            };
            server.send_to(&raw, from).unwrap();
        }
    });
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let t0 = now_ms();
    let (mut a, first) = CallMedia::prepare(ip, Some(&relay), t0).unwrap();
    a.send_initial(first);
    let deadline = t0 + 5000;
    let six = |a: &CallMedia| {
        a.candidates()
            .iter()
            .filter(|(_, c)| c.address.is_ipv6())
            .count()
    };
    while now_ms() < deadline && six(&a) < 2 {
        a.poll(now_ms());
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let d = a.local_description();
    let cands = &d.ice.as_ref().unwrap().candidates;
    let relayed6: Vec<_> = cands
        .iter()
        .filter(|c| c.kind == sdp::CandidateType::Relay && c.address.is_ipv6())
        .collect();
    assert_eq!(relayed6.len(), 2, "RTP and RTCP: {cands:?}");
    assert!(relayed6
        .iter()
        .all(|c| c.foundation == "9" && c.address == v6.ip()));
    let best4 = cands
        .iter()
        .filter(|c| c.kind == sdp::CandidateType::Relay && c.address.is_ipv4())
        .map(|c| c.priority)
        .max()
        .unwrap();
    assert!(relayed6.iter().all(|c| c.priority < best4));
    assert_eq!(d.address, v4.ip(), "the default stays the IPv4 relay");
    mock.join().unwrap();
}

/// A media server's host sockets stay inside its port range; a full range is an error.
#[test]
fn host_sockets_stay_in_the_port_range() {
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    // A range of three free ports.
    let base = {
        let s = std::net::UdpSocket::bind((ip, 0)).unwrap();
        s.local_addr().unwrap().port()
    };
    let range = (base, base.saturating_add(2));
    let (a, _) = CallMedia::prepare_in(ip, None, range, now_ms()).unwrap();
    let d = a.local_description();
    for p in [d.rtp_port, d.rtcp_port] {
        assert!((range.0..=range.1).contains(&p), "{p} in {range:?}");
    }
    assert_ne!(d.rtp_port, d.rtcp_port);
    // One port left: the second socket finds none.
    assert!(CallMedia::prepare_in(ip, None, range, now_ms()).is_err());
    drop(a);
    assert!(CallMedia::prepare_in(ip, None, range, now_ms()).is_ok());
    // The video stream in the same way.
    let (v, _) = CallMedia::prepare_video_in(ip, None, range, now_ms()).unwrap();
    let d = v.local_description();
    for p in [d.rtp_port, d.rtcp_port] {
        assert!((range.0..=range.1).contains(&p), "{p} in {range:?}");
    }
    assert!(CallMedia::prepare_video_in(ip, None, range, now_ms()).is_err());
}

/// SR-85: two CommSCraft call halves with DTLS-SRTP over loopback: the SDP offer and answer
/// carry the fingerprints, ICE selects the pairs, the DTLS handshake on the RTP path gives the
/// keys and encrypted audio flows; nothing is sent before. A peer that picks DTLS we did not
/// offer is refused.
#[test]
fn loopback_dtls_srtp() {
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let t0 = now_ms();
    let (mut a, _) = CallMedia::prepare(ip, None, t0).unwrap();
    let (mut b, _) = CallMedia::prepare(ip, None, t0).unwrap();
    a.enable_dtls().unwrap();
    b.enable_dtls().unwrap();
    // The real offer/answer.
    let offer = sdp::offer(&a.local_description(), sdp::Encryption::Required);
    assert!(offer.contains("a=fingerprint:sha-256 ") && offer.contains("a=setup:actpass"));
    let (answer, nb) = sdp::answer(
        offer.as_bytes(),
        &b.local_description(),
        b.key().clone(),
        sdp::Encryption::Required,
    )
    .unwrap();
    assert!(answer.contains("a=setup:active") && !answer.contains("a=crypto"));
    let na =
        sdp::answer_to_offer(answer.as_bytes(), Some(a.key()), sdp::Encryption::Required).unwrap();
    assert!(na.remote_key.is_none() && na.dtls.is_some());
    // Without our offer the answer is refused.
    let (mut c, _) = CallMedia::prepare(ip, None, t0).unwrap();
    assert!(c.start(&na, true, "c@test", t0).is_err());

    a.start(&na, true, "a@test", t0).unwrap();
    b.start(&nb, false, "b@test", t0).unwrap();
    let frame: Vec<i16> = (0..320)
        .map(|i| {
            (8000.0 * (2.0 * std::f64::consts::PI * 1020.0 * f64::from(i) / 16000.0).sin()) as i16
        })
        .collect();
    let deadline = t0 + 15_000;
    let mut energy = 0f64;
    let mut failures = Vec::new();
    while energy < 1e9 && now_ms() < deadline {
        let now = now_ms();
        a.send_frame(&frame, now);
        for e in a.poll(now).into_iter().chain(b.poll(now)) {
            if let Event::Failed(f) = e {
                failures.push(f);
            }
        }
        energy += b
            .playout()
            .iter()
            .map(|&s| f64::from(s).powi(2))
            .sum::<f64>();
        std::thread::sleep(std::time::Duration::from_millis(3));
    }
    assert!(failures.is_empty(), "{failures:?}");
    assert!(energy > 1e9, "encrypted audio arrived: {energy}");
    assert!(a.quality().is_none_or(|q| q.encrypted && q.dtls_srtp));
    assert!(b.dtls.as_ref().is_some_and(dtls::Session::keyed));
    // SR-97: DTLS 1.3 with the strongest hybrid post-quantum group and AES-256-GCM.
    for side in [&a, &b] {
        let d = side.dtls.as_ref().unwrap();
        assert_eq!(d.key_exchange(), Some("SecP384r1MLKEM1024"));
        assert_eq!(d.cipher(), Some("AES-256-GCM"));
    }
    assert!(a
        .quality()
        .is_none_or(|q| q.key_exchange == Some("SecP384r1MLKEM1024")));
    a.stop(now_ms());
    b.stop(now_ms());
}

/// SR-97: with DTLS and the AES-256-GCM SDES key both on (a CommSCraft Core that announces
/// both), the offer carries the fingerprint and both SDES keys; a peer with DTLS answers with
/// DTLS alone – the keys stay between the two devices – and one without DTLS takes GCM.
#[test]
fn dtls_wins_over_sdes_gcm_when_both_are_offered() {
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let t0 = now_ms();
    let (mut a, _) = CallMedia::prepare(ip, None, t0).unwrap();
    let (mut b, _) = CallMedia::prepare(ip, None, t0).unwrap();
    a.enable_gcm();
    a.enable_dtls().unwrap();
    b.enable_gcm();
    b.enable_dtls().unwrap();
    let offer = sdp::offer(&a.local_description(), sdp::Encryption::Required);
    assert!(offer.contains("a=fingerprint:sha-256 "));
    assert!(offer.contains("AEAD_AES_256_GCM") && offer.contains("AES_CM_128_HMAC_SHA1_80"));
    let (answer, _) = sdp::answer(
        offer.as_bytes(),
        &b.local_description(),
        b.key().clone(),
        sdp::Encryption::Required,
    )
    .unwrap();
    assert!(answer.contains("a=setup:active") && !answer.contains("a=crypto"));
    // A peer without DTLS (no fingerprint of its own) takes the GCM key.
    let (mut c, _) = CallMedia::prepare(ip, None, t0).unwrap();
    c.enable_gcm();
    let (answer, _) = sdp::answer(
        offer.as_bytes(),
        &c.local_description(),
        c.key().clone(),
        sdp::Encryption::Required,
    )
    .unwrap();
    assert!(answer.contains("AEAD_AES_256_GCM") && !answer.contains("a=fingerprint"));
}

/// SR-96: with both sides on AEAD_AES_256_GCM over SDES (a CommSCraft Core that announces
/// it) the offer lists the GCM key first, the answer takes it alone, and the audio arrives
/// encrypted with AES-256-GCM; a peer without GCM (Skype for Business) answers with AES_CM.
#[test]
fn loopback_srtp_gcm_over_sdes() {
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let t0 = now_ms();
    let (mut a, _) = CallMedia::prepare(ip, None, t0).unwrap();
    let (mut b, _) = CallMedia::prepare(ip, None, t0).unwrap();
    a.enable_gcm();
    b.enable_gcm();
    let la = a.local_description();
    let offer = sdp::offer(&la, sdp::Encryption::Required);
    let gcm_at = offer.find(" AEAD_AES_256_GCM inline:").unwrap();
    let cm_at = offer.find(" AES_CM_128_HMAC_SHA1_80 inline:").unwrap();
    assert!(gcm_at < cm_at, "GCM offered first");
    // A peer without GCM keeps AES_CM.
    let (sfb, _) = CallMedia::prepare(ip, None, t0).unwrap();
    let (old, n_old) = sdp::answer(
        offer.as_bytes(),
        &sfb.local_description(),
        sfb.key().clone(),
        sdp::Encryption::Required,
    )
    .unwrap();
    assert!(old.contains("AES_CM_128_HMAC_SHA1_80") && !old.contains("AEAD_AES_256_GCM"));
    assert_eq!(
        n_old.remote_key.as_ref().map(|k| k.suite),
        Some(sdp::Suite::AesCm128HmacSha1_80)
    );
    // Both with GCM: the answer has the GCM key alone, under the offer's tag.
    let lb = b.local_description();
    let (answer, nb) = sdp::answer(
        offer.as_bytes(),
        &lb,
        b.key().clone(),
        sdp::Encryption::Required,
    )
    .unwrap();
    assert!(
        answer.contains("a=crypto:3 AEAD_AES_256_GCM inline:"),
        "{answer}"
    );
    assert!(!answer.contains("AES_CM_128_HMAC_SHA1_80"));
    let na = sdp::answer_to_offer_keys(
        answer.as_bytes(),
        la.key.as_ref(),
        la.gcm.as_ref(),
        sdp::Encryption::Required,
    )
    .unwrap();
    assert_eq!(
        na.remote_key.as_ref().map(|k| k.suite),
        Some(sdp::Suite::AeadAes256Gcm)
    );
    assert_eq!(
        nb.remote_key.as_ref().map(|k| k.suite),
        Some(sdp::Suite::AeadAes256Gcm)
    );
    // Without our GCM key the answer's GCM line is not ours: refused.
    assert!(sdp::answer_to_offer(
        answer.as_bytes(),
        la.key.as_ref(),
        sdp::Encryption::Required
    )
    .is_err());
    a.start(&na, true, "a@test", t0).unwrap();
    b.start(&nb, false, "b@test", t0).unwrap();
    let frame: Vec<i16> = (0..320)
        .map(|i| {
            (8000.0 * (2.0 * std::f64::consts::PI * 1020.0 * f64::from(i) / 16000.0).sin()) as i16
        })
        .collect();
    let deadline = t0 + 15_000;
    let mut energy = 0f64;
    let mut failures = Vec::new();
    while energy < 1e9 && now_ms() < deadline {
        let now = now_ms();
        a.send_frame(&frame, now);
        for e in a.poll(now).into_iter().chain(b.poll(now)) {
            if let Event::Failed(f) = e {
                failures.push(f);
            }
        }
        energy += b
            .playout()
            .iter()
            .map(|&s| f64::from(s).powi(2))
            .sum::<f64>();
        std::thread::sleep(std::time::Duration::from_millis(3));
    }
    assert!(failures.is_empty(), "{failures:?}");
    assert!(energy > 1e9, "GCM-encrypted audio arrived: {energy}");
    assert!(a.quality().is_none_or(|q| q.encrypted && !q.dtls_srtp));
    a.stop(now_ms());
    b.stop(now_ms());
}

/// SR-86: UDP relays use RFC 8656 TURN only when the CommSCraft Core announced it; otherwise
/// (and always at Skype for Business) the first Allocate is MS-TURN.
#[test]
fn rfc_8656_relay_only_when_announced() {
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let relay = |rfc8656: bool| Relay {
        server: "127.0.0.1:9".parse().unwrap(),
        tcp_server: None,
        username: "user".into(),
        password: zeroize::Zeroizing::new(b"pw".to_vec()),
        ipv4_only: false,
        rfc8656,
        tls: None,
    };
    let (_, first) = CallMedia::prepare(ip, Some(&relay(true)), now_ms()).unwrap();
    assert_eq!(first.len(), 2);
    for (_, w) in &first {
        let m = commscraft_stun::Message::decode(w).unwrap();
        assert_eq!(m.format(), commscraft_stun::Format::Rfc5389);
        assert_eq!(m.kind, turn::rfc8656::ALLOCATE);
        assert_eq!(
            m.get(commscraft_stun::REQUESTED_TRANSPORT),
            Some(&[17, 0, 0, 0][..])
        );
        assert_eq!(
            m.get(commscraft_stun::REQUESTED_ADDRESS_FAMILY),
            Some(&[1, 0, 0, 0][..])
        );
    }
    let (_, first) = CallMedia::prepare(ip, Some(&relay(false)), now_ms()).unwrap();
    assert_eq!(first.len(), 2);
    for (_, w) in &first {
        let m = commscraft_stun::Message::decode(w).unwrap();
        assert_eq!(m.format(), commscraft_stun::Format::Legacy);
        assert!(m.get(commscraft_stun::MS_SERVICE_QUALITY).is_some());
    }
}

/// A local TLS "relay" for `relay.example.test` with its CA: the client configuration trusts
/// only that CA.
fn tls_relay() -> (
    std::net::TcpListener,
    std::sync::Arc<rustls::ServerConfig>,
    std::sync::Arc<rustls::ClientConfig>,
) {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["relay.example.test".to_string()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
        std::sync::Arc::new(server),
        std::sync::Arc::new(client),
    )
}

fn tls_relay_config(
    tcp: SocketAddr,
    config: std::sync::Arc<rustls::ClientConfig>,
    name: &str,
) -> Relay {
    Relay {
        server: "127.0.0.1:9".parse().unwrap(),
        tcp_server: Some(tcp),
        username: "user".into(),
        password: zeroize::Zeroizing::new(b"pw".to_vec()),
        ipv4_only: false,
        rfc8656: true,
        tls: Some(RelayTls {
            config,
            name: rustls::pki_types::ServerName::try_from(name.to_string()).unwrap(),
        }),
    }
}

/// The TLS relays' (index, failed) after polling for up to `ms`, or until `done` holds.
fn poll_tls(
    m: &mut CallMedia,
    ms: u64,
    done: impl Fn(&[(usize, bool)]) -> bool,
) -> Vec<(usize, bool)> {
    let start = std::time::Instant::now();
    loop {
        m.poll(now_ms());
        let state: Vec<(usize, bool)> = m
            .sockets
            .iter()
            .enumerate()
            .filter_map(|(i, s)| match s {
                Socket::Relay {
                    link: Link::Tls(_),
                    failed,
                    ..
                } => Some((i, *failed)),
                _ => None,
            })
            .collect();
        if done(&state) || start.elapsed() > std::time::Duration::from_millis(ms) {
            return state;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// SR-86: at an RFC 8656 relay with a TCP port, each component also allocates over TLS (§3.1):
/// the certificate is verified, the first Allocate arrives as one framed STUN message, and the
/// MS-TURN TCP relay is not used. TLS candidates are UDP relayed ones with their own foundation
/// and a lower priority.
#[test]
fn rfc_8656_relay_over_tls() {
    use std::io::Read;
    let (listener, server, client) = tls_relay();
    let tcp = listener.local_addr().unwrap();
    let got = std::thread::spawn(move || {
        let mut firsts = Vec::new();
        for _ in 0..2 {
            let (s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let conn = rustls::ServerConnection::new(server.clone()).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, s);
            let mut head = [0u8; 20];
            tls.read_exact(&mut head).unwrap();
            let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
            let mut rest = vec![0u8; len];
            tls.read_exact(&mut rest).unwrap();
            let mut msg = head.to_vec();
            msg.extend_from_slice(&rest);
            assert_eq!(
                turn::rfc8656::frame_len(&msg),
                turn::rfc8656::Frame::Len(msg.len())
            );
            // A relayed address for the candidate test: answer with ChannelData that no
            // channel takes (ignored), then keep the connection until the client is done.
            firsts.push((msg, tls));
        }
        firsts
    });
    let relay = tls_relay_config(tcp, client, "relay.example.test");
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let (mut m, first) = CallMedia::prepare(ip, Some(&relay), now_ms()).unwrap();
    // The UDP Allocates come back to send; the TLS ones are queued on their links.
    assert_eq!(first.len(), 2);
    assert!(!m.sockets.iter().any(|s| matches!(s, Socket::Tcp(_))));
    let state = poll_tls(&mut m, 5000, |s| s.len() == 2 && got.is_finished());
    assert_eq!(state.len(), 2);
    assert!(state.iter().all(|(_, failed)| !failed), "{state:?}");
    let firsts = got.join().unwrap();
    for (msg, _) in &firsts {
        let a = commscraft_stun::Message::decode(msg).unwrap();
        assert_eq!(a.kind, turn::rfc8656::ALLOCATE);
        assert_eq!(
            a.get(commscraft_stun::REQUESTED_TRANSPORT),
            Some(&[17, 0, 0, 0][..])
        );
    }
    // Candidates of an allocated TLS relay: UDP, relayed, foundation 10, below the UDP relay.
    let (i, _) = state[0];
    if let Some(Socket::Relay { allocated, .. }) = m.sockets.get_mut(i) {
        *allocated = Some("192.0.2.10:50000".parse().unwrap());
    }
    let (j, udp_relay) = m
        .sockets
        .iter()
        .enumerate()
        .find(|(_, s)| {
            matches!(
                s,
                Socket::Relay {
                    link: Link::Udp(_),
                    ..
                }
            )
        })
        .map(|(j, _)| (j, "192.0.2.11:50000".parse::<SocketAddr>().unwrap()))
        .unwrap();
    if let Some(Socket::Relay { allocated, .. }) = m.sockets.get_mut(j) {
        *allocated = Some(udp_relay);
    }
    let c = m.candidates();
    let tls_c = c.iter().find(|(s, _)| *s == i).map(|(_, l)| l).unwrap();
    let udp_c = c.iter().find(|(s, _)| *s == j).map(|(_, l)| l).unwrap();
    assert_eq!(tls_c.transport, ice::Transport::Udp);
    assert_eq!(tls_c.kind, ice::Kind::Relayed);
    assert_eq!(tls_c.foundation, "10");
    assert_eq!(udp_c.foundation, "3");
    assert!(tls_c.priority < udp_c.priority);
    drop(firsts);
}

/// SR-86: a relay certificate for another name ends the TLS relay (never unverified), and so
/// does a stream that is neither STUN nor ChannelData (fail closed).
#[test]
fn rfc_8656_tls_relay_fails_closed() {
    use std::io::Write;
    // Wrong name: the handshake fails, the relay is given up.
    let (listener, server, client) = tls_relay();
    let tcp = listener.local_addr().unwrap();
    let srv = server.clone();
    let t = std::thread::spawn(move || {
        for _ in 0..2 {
            let Ok((s, _)) = listener.accept() else {
                return;
            };
            s.set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let conn = rustls::ServerConnection::new(srv.clone()).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, s);
            let _ = tls.flush();
            let mut b = [0u8; 1];
            let _ = std::io::Read::read(&mut tls, &mut b);
        }
    });
    let relay = tls_relay_config(tcp, client.clone(), "other.example.test");
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let (mut m, _) = CallMedia::prepare(ip, Some(&relay), now_ms()).unwrap();
    let state = poll_tls(&mut m, 5000, |s| s.iter().all(|(_, f)| *f));
    assert_eq!(state.len(), 2);
    assert!(state.iter().all(|(_, f)| *f), "{state:?}");
    drop(m);
    t.join().unwrap();

    // Right name, but the relay sends bytes that are no TURN message.
    let (listener, server, client) = tls_relay();
    let tcp = listener.local_addr().unwrap();
    let t = std::thread::spawn(move || {
        let mut keep = Vec::new();
        for _ in 0..2 {
            let (s, _) = listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(server.clone()).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, s);
            tls.write_all(&[0x80, 0, 0, 4, 1, 2, 3, 4]).unwrap();
            tls.flush().unwrap();
            keep.push(tls);
        }
        std::thread::sleep(std::time::Duration::from_millis(3000));
    });
    let relay = tls_relay_config(tcp, client, "relay.example.test");
    let (mut m, _) = CallMedia::prepare(ip, Some(&relay), now_ms()).unwrap();
    let state = poll_tls(&mut m, 5000, |s| s.len() == 2 && s.iter().all(|(_, f)| *f));
    assert_eq!(state.len(), 2);
    assert!(state.iter().all(|(_, f)| *f), "{state:?}");
    drop(m);
    t.join().unwrap();
}

/// SR-85 for video: two video streams with DTLS-SRTP over loopback – the real SDP offer and
/// answer carry the video fingerprints (no SDES key in the answer), ICE selects the pairs, the
/// stream's own DTLS association keys SRTP and access units arrive; nothing flows before.
#[test]
fn loopback_video_dtls_srtp() {
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let t0 = now_ms();
    let (mut a, _) = CallMedia::prepare_video(ip, None, t0).unwrap();
    let (mut b, _) = CallMedia::prepare_video(ip, None, t0).unwrap();
    a.enable_dtls().unwrap();
    b.enable_dtls().unwrap();
    let video = |m: &CallMedia, range| sdp::video::VideoLocal {
        media: m.local_description(),
        ssrc_range: range,
        codecs: Vec::new(),
    };
    let (va, vb) = (video(&a, (1000, 1099)), video(&b, (2000, 2099)));
    let mut audio = a.local_description();
    audio.dtls = None;
    let offer = sdp::video::offer_with_video(&audio, &va, sdp::Encryption::Required).unwrap();
    let voffer = &offer[offer.find("m=video").unwrap()..];
    assert!(voffer.contains("a=fingerprint:sha-256 ") && voffer.contains("a=setup:actpass"));
    let mut b_audio = b.local_description();
    b_audio.dtls = None;
    let (answer, _, nb) = sdp::video::answer_with_video(
        offer.as_bytes(),
        &b_audio,
        sdp::Key::new(5, [3; 30]),
        Some((&vb, sdp::Key::new(5, [4; 30]))),
        sdp::Encryption::Required,
    )
    .unwrap();
    let nb = nb.unwrap();
    let vanswer = &answer[answer.find("m=video").unwrap()..];
    assert!(vanswer.contains("a=setup:active") && !vanswer.contains("a=crypto"));
    let na = sdp::video::video_answer_to_offer(
        answer.as_bytes(),
        Some(a.key()),
        sdp::Encryption::Required,
    )
    .unwrap()
    .unwrap();
    assert!(na.remote_key.is_none() && na.dtls.is_some() && nb.dtls.is_some());

    a.start_video(&na, (1000, 1099), video_layout(), true, "a@test", t0)
        .unwrap();
    b.start_video(&nb, (2000, 2099), video_layout(), false, "b@test", t0)
        .unwrap();
    let p = vec![0, 0, 0, 1, 0x41, 9, 8, 7];
    let mut idr = vec![
        0, 0, 0, 1, 0x67, 0x42, 0xc0, 0x1e, 0, 0, 0, 1, 0x68, 0xce, 0x3c, 0, 0, 0, 1, 0x65,
    ];
    idr.extend((0..2000u32).map(|i| (i % 250) as u8 + 1));
    let deadline = t0 + 15_000;
    let (mut got, mut failures) = (Vec::new(), Vec::new());
    let mut n = 0u32;
    while got.is_empty() && now_ms() < deadline {
        let now = now_ms();
        // Before the keys nothing is sent; afterwards the access units arrive encrypted.
        if b.dtls.as_ref().is_some_and(dtls::Session::keyed) {
            a.send_access_unit(&idr, 3000 * n, now);
            a.send_access_unit(&p, 3000 * n + 1500, now);
            n += 1;
        }
        for e in a.poll(now) {
            if let Event::Failed(f) = e {
                failures.push(f);
            }
        }
        for e in b.poll(now) {
            match e {
                Event::Video(media::VideoEvent::AccessUnit { data, .. }) => got.push(data),
                Event::Failed(f) => failures.push(f),
                _ => {}
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(3));
    }
    assert!(failures.is_empty(), "{failures:?}");
    assert!(!got.is_empty(), "encrypted video arrived");
    assert!(a.dtls.as_ref().is_some_and(dtls::Session::keyed));
    a.stop(now_ms());
    b.stop(now_ms());
}

/// Issue #484: this host's addresses are found by the OS, not by a list we keep.
#[test]
fn this_host_is_checked_against_the_interfaces() {
    assert!(on_this_host("127.0.0.1".parse().unwrap()));
    assert!(on_this_host("::ffff:127.0.0.1".parse().unwrap()));
    // Documentation addresses are never configured here (and where the system binds foreign
    // addresses, the check says "not known" for every address).
    assert!(!on_this_host("203.0.113.9".parse().unwrap()));
    assert!(!on_this_host("2001:db8::9".parse().unwrap()));
    // The address a route would use, where there is one.
    if let Some(ip) = std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| s.connect("192.0.2.1:9").map(|()| s))
        .and_then(|s| s.local_addr())
        .ok()
        .map(|a| a.ip())
        .filter(|ip| !ip.is_unspecified())
    {
        assert!(on_this_host(ip), "{ip}");
    }
}

/// ICE after RFC 8445 between two CommSCraft clients at a CommSCraft Core: both descriptions
/// carry `a=ice-options:ice2`, both agents switch to RFC 8445 and audio flows. When only one side
/// announces it, both keep MS-ICE2.
#[test]
fn loopback_ice_rfc8445() {
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    for both in [true, false] {
        let t0 = now_ms();
        let (mut a, _) = CallMedia::prepare(ip, None, t0).unwrap();
        let (mut b, _) = CallMedia::prepare(ip, None, t0).unwrap();
        a.enable_ice2();
        if both {
            b.enable_ice2();
        }
        let offer = sdp::offer(&a.local_description(), sdp::Encryption::Required);
        assert!(offer.contains("a=ice-options:ice2\r\n"));
        let (answer, nb) = sdp::answer(
            offer.as_bytes(),
            &b.local_description(),
            b.key().clone(),
            sdp::Encryption::Required,
        )
        .unwrap();
        assert_eq!(answer.contains("a=ice-options:ice2"), both);
        let na = sdp::answer_to_offer(answer.as_bytes(), Some(a.key()), sdp::Encryption::Required)
            .unwrap();
        a.start(&na, true, "a@test", t0).unwrap();
        b.start(&nb, false, "b@test", t0).unwrap();
        assert_eq!(a.ice.as_ref().unwrap().rfc8445(), both);
        assert_eq!(b.ice.as_ref().unwrap().rfc8445(), both);
        let frame: Vec<i16> = (0..320)
            .map(|i| {
                (8000.0 * (2.0 * std::f64::consts::PI * 1020.0 * f64::from(i) / 16000.0).sin())
                    as i16
            })
            .collect();
        let deadline = t0 + 15_000;
        let mut energy = 0f64;
        let mut failures = Vec::new();
        while energy < 1e9 && now_ms() < deadline {
            let now = now_ms();
            a.send_frame(&frame, now);
            for e in a.poll(now).into_iter().chain(b.poll(now)) {
                if let Event::Failed(f) = e {
                    failures.push(f);
                }
            }
            energy += b
                .playout()
                .iter()
                .map(|&s| f64::from(s).powi(2))
                .sum::<f64>();
            std::thread::sleep(std::time::Duration::from_millis(3));
        }
        assert!(failures.is_empty(), "{failures:?}");
        assert!(energy > 1e9, "audio arrived (both: {both}): {energy}");
    }
}

/// RFC 8445 §6.1.1: the answerer facing an offer from an ice-lite agent (`a=ice-lite`, RFC 8839
/// §5.3) takes the controlling role when both sides follow RFC 8445, and audio flows with the
/// offerer controlled; without RFC 8445 on our side the flag is not looked at (MS-ICE2 knows
/// no lite agents) and the answerer stays controlled.
#[test]
fn loopback_answerer_controls_an_ice_lite_offerer() {
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    for ours in [true, false] {
        let t0 = now_ms();
        let (mut a, _) = CallMedia::prepare(ip, None, t0).unwrap();
        let (mut b, _) = CallMedia::prepare(ip, None, t0).unwrap();
        a.enable_ice2();
        if ours {
            b.enable_ice2();
        }
        let offer = sdp::offer(&a.local_description(), sdp::Encryption::Required).replacen(
            "t=0 0\r\n",
            "t=0 0\r\na=ice-lite\r\n",
            1,
        );
        let (answer, nb) = sdp::answer(
            offer.as_bytes(),
            &b.local_description(),
            b.key().clone(),
            sdp::Encryption::Required,
        )
        .unwrap();
        assert!(!answer.contains("ice-lite"), "we are a full agent");
        let na = sdp::answer_to_offer(answer.as_bytes(), Some(a.key()), sdp::Encryption::Required)
            .unwrap();
        // The lite offerer is controlled; the answerer's order would make it controlled too.
        a.start(&na, false, "a@test", t0).unwrap();
        b.start(&nb, false, "b@test", t0).unwrap();
        assert_eq!(b.ice.as_ref().unwrap().controlling(), ours);
        if !ours {
            continue;
        }
        let frame: Vec<i16> = (0..320)
            .map(|i| {
                (8000.0 * (2.0 * std::f64::consts::PI * 1020.0 * f64::from(i) / 16000.0).sin())
                    as i16
            })
            .collect();
        let deadline = t0 + 15_000;
        let mut energy = 0f64;
        while energy < 1e9 && now_ms() < deadline {
            let now = now_ms();
            b.send_frame(&frame, now);
            let _ = a.poll(now);
            let _ = b.poll(now);
            energy += a
                .playout()
                .iter()
                .map(|&s| f64::from(s).powi(2))
                .sum::<f64>();
            std::thread::sleep(std::time::Duration::from_millis(3));
        }
        assert!(energy > 1e9, "audio arrived: {energy}");
    }
}

/// A forwarding unit's terms end to end: both sides take them (the answerer with the offer's
/// ID), SRTP runs with Cryptex and the audio level travels encrypted; audio arrives. When the
/// answerer does not take them (a client in a 1:1 call), the offerer stays with one source.
#[test]
fn loopback_sfu_terms() {
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    for both in [true, false] {
        let t0 = now_ms();
        let (mut a, _) = CallMedia::prepare(ip, None, t0).unwrap();
        let (mut b, _) = CallMedia::prepare(ip, None, t0).unwrap();
        a.allow_sources();
        if both {
            b.allow_sources();
        }
        let offer = sdp::offer(&a.local_description(), sdp::Encryption::Required);
        assert!(offer.contains("a=cryptex\r\n"));
        let (answer, nb) = sdp::answer(
            offer.as_bytes(),
            &b.local_description(),
            b.key().clone(),
            sdp::Encryption::Required,
        )
        .unwrap();
        let na = sdp::answer_to_offer(answer.as_bytes(), Some(a.key()), sdp::Encryption::Required)
            .unwrap();
        assert_eq!(na.sfu.is_some(), both);
        assert_eq!(nb.sfu.is_some(), both);
        a.start(&na, true, "a@test", t0).unwrap();
        b.start(&nb, false, "b@test", t0).unwrap();
        let frame: Vec<i16> = (0..320)
            .map(|i| {
                (8000.0 * (2.0 * std::f64::consts::PI * 1020.0 * f64::from(i) / 16000.0).sin())
                    as i16
            })
            .collect();
        let deadline = t0 + 15_000;
        let mut energy = 0f64;
        while energy < 1e9 && now_ms() < deadline {
            let now = now_ms();
            a.send_frame(&frame, now);
            for e in a.poll(now).into_iter().chain(b.poll(now)) {
                assert!(!matches!(e, Event::Failed(_)), "{e:?}");
            }
            energy += b
                .playout()
                .iter()
                .map(|&s| f64::from(s).powi(2))
                .sum::<f64>();
            std::thread::sleep(std::time::Duration::from_millis(3));
        }
        assert!(energy > 1e9, "audio arrived (both: {both}): {energy}");
        assert_eq!(b.audio.as_ref().unwrap().stats.dropped, 0);
    }
}

/// The forwarding unit's side: a server leg answers with the terms and keeps the client's
/// decrypted packets; another leg forwards one of them to its client, which takes it as a
/// further source (its own SSRC) and mixes it. A leg without the terms forwards nothing.
#[test]
fn loopback_forwarding_unit() {
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let t0 = now_ms();
    // Two clients (a, c) each with a server leg (b for a, d for c).
    let pair = |forward: bool| {
        let (mut client, _) = CallMedia::prepare(ip, None, t0).unwrap();
        let (mut leg, _) = CallMedia::prepare(ip, None, t0).unwrap();
        client.allow_sources();
        if forward {
            leg.serve_forwarding();
        }
        let offer = sdp::offer(&client.local_description(), sdp::Encryption::Required);
        let (answer, nl) = sdp::answer(
            offer.as_bytes(),
            &leg.local_description(),
            leg.key().clone(),
            sdp::Encryption::Required,
        )
        .unwrap();
        let nc = sdp::answer_to_offer(
            answer.as_bytes(),
            Some(client.key()),
            sdp::Encryption::Required,
        )
        .unwrap();
        client.start(&nc, true, "client@test", t0).unwrap();
        leg.start(&nl, false, "unit@test", t0).unwrap();
        (client, leg)
    };
    let (mut a, mut b) = pair(true);
    let (mut c, mut d) = pair(true);
    let (mut e, mut f) = pair(false);
    assert!(b.forwards() && d.forwards() && !f.forwards());
    let tone: Vec<i16> = (0..320)
        .map(|i| {
            (8000.0 * (2.0 * std::f64::consts::PI * 1020.0 * f64::from(i) / 16000.0).sin()) as i16
        })
        .collect();
    let silence = vec![0i16; 320];
    let deadline = t0 + 15_000;
    let mut energy = 0f64;
    let mut levels = Vec::new();
    while energy < 1e9 && now_ms() < deadline {
        let now = now_ms();
        a.send_frame(&tone, now);
        // The unit's own stream to c carries silence; a's voice comes forwarded.
        d.send_frame(&silence, now);
        for m in [&mut a, &mut b, &mut c, &mut d, &mut e, &mut f] {
            for ev in m.poll(now) {
                assert!(!matches!(ev, Event::Failed(_)), "{ev:?}");
            }
        }
        for p in b.take_received() {
            levels.push(b.level_of(&p));
            d.forward_rtp(&p, now);
            f.forward_rtp(&p, now);
        }
        b.playout();
        energy += c
            .playout()
            .iter()
            .map(|&s| f64::from(s).powi(2))
            .sum::<f64>();
        e.playout();
        std::thread::sleep(std::time::Duration::from_millis(3));
    }
    assert!(
        energy > 1e9,
        "a's voice reached c through the unit: {energy}"
    );
    assert!(levels
        .iter()
        .any(|l| l.is_some_and(|(vad, db)| vad && db < 20)));
    assert!(d.audio.as_ref().unwrap().stats.forwarded > 0);
    assert_eq!(f.audio.as_ref().unwrap().stats.forwarded, 0);
    // Until the unit's first sender report its own stream counts as a source too.
    assert!((1..=2).contains(&c.audio.as_ref().unwrap().source_ssrcs().len()));
    assert!(f.take_received().is_empty());
}

/// A CommSCraft Core forwarding unit's video: on the terms the client asks for a further source in
/// slot 1 and the unit's leg sees the request, then sends the slot; the client gets it apart from
/// the main video. Without the terms neither side takes slots.
#[test]
fn loopback_video_slots() {
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let t0 = now_ms();
    let run = |terms: bool| {
        let (mut client, _) = CallMedia::prepare_video(ip, None, t0).unwrap();
        let (mut unit, _) = CallMedia::prepare_video(ip, None, t0).unwrap();
        client.allow_sources();
        unit.serve_forwarding();
        let mut nc = video_negotiated_from(&unit, (2000, 2099));
        let mut nu = video_negotiated_from(&client, (1000, 1099));
        nc.sfu = terms;
        nu.sfu = terms;
        client
            .start_video(&nc, (1000, 1099), video_layout(), true, "c@test", t0)
            .unwrap();
        unit.start_video(&nu, (2000, 2099), video_layout(), false, "u@test", t0)
            .unwrap();
        let deadline = t0 + 15_000;
        let mut selected = (false, false);
        while !(selected.0 && selected.1) && now_ms() < deadline {
            let now = now_ms();
            selected.0 |= client.poll(now).contains(&Event::Selected);
            selected.1 |= unit.poll(now).contains(&Event::Selected);
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert_eq!(selected, (true, true));
        client.request_video_slot(
            1,
            0x0201,
            commscraft_rtp::feedback::VsrEntry::default(),
            now_ms(),
        );
        let mut asked = false;
        for _ in 0..100 {
            let now = now_ms();
            client.poll(now);
            asked |= unit.poll(now).iter().any(|e| {
                matches!(
                    e,
                    Event::Video(media::VideoEvent::SlotRequested {
                        slot: 1,
                        msi: 0x0201
                    })
                )
            });
            if asked {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let mut idr = vec![
            0, 0, 0, 1, 0x67, 0x42, 0xc0, 0x1e, 0, 0, 0, 1, 0x68, 0xce, 0x3c, 0, 0, 0, 1, 0x65,
        ];
        idr.extend((0..3000u32).map(|i| (i % 250) as u8 + 1));
        unit.send_slot_access_unit(1, &idr, 3000, now_ms());
        let mut got = false;
        for _ in 0..100 {
            unit.poll(now_ms());
            got |= client.poll(now_ms()).iter().any(|e| {
                matches!(
                    e,
                    Event::Video(media::VideoEvent::SlotAccessUnit {
                        slot: 1,
                        idr: true,
                        ..
                    })
                )
            });
            if got {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        client.stop(now_ms());
        unit.stop(now_ms());
        (asked, got)
    };
    assert_eq!(run(true), (true, true));
    assert_eq!(run(false), (false, false));
}

/// SR-104: a member's meeting video offers SFrame. An answer without it fails the stream
/// (no plaintext). With it the video is SFrame, and the epoch keys reach it. On the forwarding
/// unit's side the video forwards SFrame without keys.
#[test]
fn e2ee_meeting_video_is_sframe_or_nothing() {
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let t0 = now_ms();
    let (mut a, _) = CallMedia::prepare_video(ip, None, t0).unwrap();
    let (peer, _) = CallMedia::prepare_video(ip, None, t0).unwrap();
    a.enable_e2ee();
    assert!(a.local_description().sframe, "offered");
    a.add_e2ee_key(&commscraft_sframe::media::EpochKey {
        epoch: 1,
        base_key: zeroize::Zeroizing::new(vec![2; 32]),
        group_size: 2,
        own_index: 0,
    });
    let plain = video_negotiated_from(&peer, (2000, 2099));
    assert!(a
        .start_video(&plain, (1000, 1099), video_layout(), true, "a@test", t0)
        .is_err());
    assert!(!a.video_sframe());
    let mut sframe = plain.clone();
    sframe.sframe = true;
    sframe.frame_marking = Some(2);
    a.start_video(&sframe, (1000, 1099), video_layout(), true, "a@test", t0)
        .unwrap();
    assert!(a.video_sframe());
    // The unit's side: no keys, forwarding.
    let (mut unit, _) = CallMedia::prepare_video(ip, None, t0).unwrap();
    unit.serve_forwarding();
    unit.start_video(&sframe, (3000, 3099), video_layout(), false, "u@test", t0)
        .unwrap();
    assert!(unit.video_sframe() && !unit.e2ee());
}
