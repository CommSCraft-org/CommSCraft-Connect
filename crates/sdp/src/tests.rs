use super::*;

/// [MS-SDPEXT] §4.1.3 (pp. 53–55), audio section, line breaks of the printed page joined.
const SPEC_OFFER: &str = "v=0\r
o=- 0 0 IN IP4 172.24.32.152\r
s=session\r
c=IN IP4 172.24.32.152\r
b=CT:99980\r
t=0 0\r
a=x-mediabw:main-video send=585;recv=1416\r
a=x-devicecaps:audio:send,recv;video:send,recv\r
m=audio 50005 RTP/AVP 117 114 9 111 112 115 116 8 0 97 13 118 101\r
a=rtcp-fb:* x-message app send:dsh recv:dsh\r
a=rtcp-rsize\r
a=ice-ufrag: 6nxO\r
a=ice-pwd: G6rUJNNaobz8IdDZrAbyFDoO\r
a=candidate:1 1 UDP 2130706431 172.24.32.152 50005 typ host\r
a=candidate:1 2 UDP 2130705918 172.24.32.152 50009 typ host\r
a=candidate:2 1 TCP-PASS 6556159 172.29.105.171 53127 typ relay raddr 172.29.105.171 rport 53127\r
a=candidate:2 2 TCP-PASS 6556158 172.29.105.171 53127 typ relay raddr 172.29.105.171 rport 53127\r
a=candidate:3 1 UDP 16648703 172.29.105.171 59353 typ relay raddr 172.29.105.171 rport 59353\r
a=candidate:3 2 UDP 16648702 172.29.105.171 59627 typ relay raddr 172.29.105.171 rport 59627\r
a=candidate:4 1 TCP-ACT 7076863 172.29.105.171 53127 typ relay raddr 172.29.105.171 rport 53127\r
a=candidate:4 2 TCP-ACT 7076350 172.29.105.171 53127 typ relay raddr 172.29.105.171 rport 53127\r
a=candidate:5 1 TCP-ACT 1684797951 172.24.32.152 50004 typ srflx raddr 172.24.32.152 rport 50004\r
a=candidate:5 2 TCP-ACT 1684797438 172.24.32.152 50004 typ srflx raddr 172.24.32.152 rport 50004\r
a=label:main-audio\r
a=cryptoscale:1 client AES_CM_128_HMAC_SHA1_80 inline:15PHFDbUI8l9/bOHUYM9geb2IakQY3tMe31TgoPC|2^31|1:1\r
a=crypto:2 AES_CM_128_HMAC_SHA1_80 inline:C62B/j2xrqnk18t4bxXthuGv/Lxc9DmYDG4mnAOK|2^31|1:1\r
a=maxptime:200\r
a=rtcp:50009\r
a=rtpmap:117 G722/8000/2\r
a=fmtp:117 bitrate=128000\r
a=rtpmap:114 x-msrta/16000\r
a=fmtp:114 bitrate=29000\r
a=rtpmap:9 G722/8000\r
a=rtpmap:111 SIREN/16000\r
a=fmtp:111 bitrate=16000\r
a=rtpmap:112 G7221/16000\r
a=fmtp:112 bitrate=24000\r
a=rtpmap:115 x-msrta/8000\r
a=fmtp:115 bitrate=11800\r
a=rtpmap:116 AAL2-G726-32/8000\r
a=rtpmap:8 PCMA/8000\r
a=rtpmap:0 PCMU/8000\r
a=rtpmap:97 RED/8000\r
a=rtpmap:13 CN/8000\r
a=rtpmap:118 CN/16000\r
a=rtpmap:101 telephone-event/8000\r
a=fmtp:101 0-16\r
";

fn local() -> Local {
    Local {
        gcm: None,
        sfu: None,
        sframe: false,
        dtls: None,
        address: "192.0.2.5".parse().unwrap(),
        rtp_port: 40000,
        rtcp_port: 40001,
        key: Some(Key::new(1, [7; 30])),
        ice: Some(Ice {
            ufrag: "abcdefgh".into(),
            pwd: "0123456789abcdefghijklmnop".into(),
            candidates: vec![Candidate {
                foundation: "1".into(),
                component: 1,
                transport: Transport::Udp,
                priority: 2130706431,
                address: "192.0.2.5".parse().unwrap(),
                port: 40000,
                kind: CandidateType::Host,
                related: None,
            }],
            ice2: false,
            lite: false,
            ipv6_in_candidate: false,
        }),
        direction: Direction::SendRecv,
        remote_candidates: Vec::new(),
        ssrtp: false,
        music_on_hold: false,
        opus: false,
    }
}

#[test]
fn parses_the_specification_offer() {
    let s = parse(SPEC_OFFER.as_bytes()).unwrap();
    let m = audio(&s).unwrap();
    assert_eq!(
        (m.port, m.proto.as_str(), m.formats.len()),
        (50005, "RTP/AVP", 13)
    );
    assert_eq!(codec_of(m, 9), Some(Codec::G722));
    assert_eq!(codec_of(m, 117), None, "G.722 stereo is not offered by us");
    assert_eq!(codec_of(m, 8), Some(Codec::Pcma));
    assert_eq!(dtmf_pt(m, Codec::G722), Some(101));
    let ice = ice_of(&s, m).unwrap();
    assert_eq!((ice.ufrag.as_str(), ice.candidates.len()), ("6nxO", 10));
    assert_eq!(ice.candidates[2].transport, Transport::TcpPassive);
    assert_eq!(ice.candidates[2].kind, CandidateType::Relay);
    assert_eq!(
        ice.candidates[2].related,
        Some(("172.29.105.171".parse().unwrap(), 53127))
    );
    let keys = keys_of(m);
    assert_eq!(
        keys.len(),
        1,
        "only a=crypto, a=cryptoscale is not used for 1:1"
    );
    assert_eq!((keys[0].tag, keys[0].mki), (2, Some(1)));
    assert_eq!(
        endpoints(&s, m).unwrap().1,
        ("172.24.32.152".parse().unwrap(), 50009)
    );
    // Candidate and crypto lines survive a round trip through our writer.
    for c in &ice.candidates {
        assert_eq!(&Candidate::parse(&c.attribute()).unwrap(), c);
    }
    assert_eq!(Key::parse(&keys[0].attribute()).unwrap(), keys[0]);
}

/// SD-03, SD-11, §4.3.1: answering the optional-encryption offer of the specification.
#[test]
fn answers_the_specification_offer() {
    let (sdp, n) = answer(
        SPEC_OFFER.as_bytes(),
        &local(),
        Key::new(9, [3; 30]),
        Encryption::Required,
    )
    .unwrap();
    assert!(
        sdp.contains("m=audio 40000 RTP/SAVP 9 8 0 97 101\r\n"),
        "{sdp}"
    );
    // Redundant audio answered with the offer's number, no fmtp (SD-23, [MS-RTPRADEX] §3.1).
    assert!(sdp.contains("a=rtpmap:97 RED/8000\r\n") && !sdp.contains("a=fmtp:97"));
    assert_eq!(n.red_payload_type, Some(97));
    assert!(
        sdp.contains("a=crypto:2 AES_CM_128_HMAC_SHA1_80 inline:"),
        "same tag as the offer"
    );
    assert!(sdp.contains("|2^31|1:1\r\n"));
    assert!(sdp.contains("a=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-16\r\n"));
    assert!(
        sdp.contains("o=- 0 0 IN IP4 192.0.2.5\r\n"),
        "SD-02: versions stay 0"
    );
    assert_eq!(
        (n.codec, n.payload_type, n.dtmf_payload_type),
        (Codec::G722, 9, Some(101))
    );
    assert_eq!(n.remote_rtp, ("172.24.32.152".parse().unwrap(), 50005));
    assert_eq!(n.remote_key.as_ref().map(|k| k.tag), Some(2));
    // Our own answer parses again.
    let again = parse(sdp.as_bytes()).unwrap();
    assert_eq!(again.media[0].formats, vec![9, 8, 0, 97, 101]);
}

#[test]
fn offer_and_answer_evaluation() {
    let l = local();
    let o = offer(
        &l,
        Encryption::Optional {
            allow_plaintext: false,
        },
    );
    assert!(o.contains("m=audio 40000 RTP/AVP 9 0 8 97 101\r\n"));
    assert!(o.contains("a=rtpmap:97 RED/8000\r\n"));
    assert!(o.contains("a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:"));
    assert!(offer(&l, Encryption::Required).contains("RTP/SAVP"));
    assert!(!offer(&l, Encryption::Off).contains("a=crypto"));
    let peer_key = Key::new(1, [5; 30]);
    let ans = format!(
        "v=0\r\no=- 0 0 IN IP4 198.51.100.7\r\ns=session\r\nc=IN IP4 198.51.100.7\r\nt=0 0\r\nm=audio 5000 RTP/SAVP 0 101\r\na=crypto:{}\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\na=inactive\r\n",
        peer_key.attribute()
    );
    let n = answer_to_offer(ans.as_bytes(), l.key.as_ref(), Encryption::Required).unwrap();
    assert_eq!(
        (n.codec, n.remote_rtcp.1, n.direction),
        (Codec::Pcmu, 5001, Direction::Inactive)
    );
    assert_eq!(n.remote_key, Some(peer_key.clone()));
    // A plaintext answer is refused unless the policy allows it.
    let plain = "v=0\r\nc=IN IP4 198.51.100.7\r\nm=audio 5000 RTP/AVP 0\r\n";
    assert_eq!(
        answer_to_offer(
            plain.as_bytes(),
            l.key.as_ref(),
            Encryption::Optional {
                allow_plaintext: false
            }
        ),
        Err(Error::Unencrypted)
    );
    assert!(answer_to_offer(
        plain.as_bytes(),
        l.key.as_ref(),
        Encryption::Optional {
            allow_plaintext: true
        }
    )
    .is_ok());
    // A peer echoing our own key is refused (MS-SRTP §5.1).
    let echo = ans.replace(&peer_key.attribute(), &l.key.as_ref().unwrap().attribute());
    assert!(matches!(
        answer_to_offer(echo.as_bytes(), l.key.as_ref(), Encryption::Required),
        Err(Error::Crypto(_))
    ));
}

/// K-SD-3: the answer examples of §4.3.1.2/§4.3.2.2 carry truncated keys (38/39 base64
/// characters instead of 40); they are refused, as are other suites and long MKIs.
#[test]
fn key_attribute_checks() {
    assert_eq!(
        Key::parse(
            "2 AES_CM_128_HMAC_SHA1_80 inline:z8aIuyfeJZ2bkLVNPadciqjXwGMXo0s0IomrZr|2^31|1:1"
        ),
        Err(Error::Crypto("base64"))
    );
    let ok = "2 AES_CM_128_HMAC_SHA1_80 inline:C62B/j2xrqnk18t4bxXthuGv/Lxc9DmYDG4mnAOK";
    assert_eq!(Key::parse(ok).unwrap().mki, None);
    assert!(
        Key::parse(&format!("{ok}|2^31|1:4")).is_err(),
        "MKI length must be 1"
    );
    assert!(Key::parse(&format!("{ok}|2^31|300:1")).is_err());
    assert!(Key::parse(
        "2 AES_CM_128_HMAC_SHA1_32 inline:C62B/j2xrqnk18t4bxXthuGv/Lxc9DmYDG4mnAOK"
    )
    .is_err());
    assert!(
        Key::parse(&format!("{ok} KDR=1")).is_err(),
        "no session parameters"
    );
    assert!(
        !format!("{:?}", Key::new(1, [1; 30])).contains("key:"),
        "keys are never printed"
    );
}

#[test]
fn hostile_sdp() {
    assert_eq!(parse(&vec![b'a'; MAX_SDP + 1]), Err(Error::TooLarge));
    assert_eq!(parse(b"m=audio 1 RTP/AVP 0\r\n"), Err(Error::Syntax("v=0")));
    assert!(parse(b"v=0\r\nc=IN IP4 999.1.1.1\r\n").is_err());
    assert!(parse("v=0\r\n".repeat(600).as_bytes()).is_err());
    let many_m = format!("v=0\r\n{}", "m=audio 1 RTP/AVP 0\r\n".repeat(20));
    assert_eq!(parse(many_m.as_bytes()), Err(Error::TooLarge));
    // An encrypted offer without key, and offers without our codecs, are refused.
    let savp = "v=0\r\nc=IN IP4 198.51.100.7\r\nm=audio 5000 RTP/SAVP 0\r\n";
    assert!(matches!(
        answer(
            savp.as_bytes(),
            &local(),
            Key::new(1, [3; 30]),
            Encryption::Required
        ),
        Err(Error::Crypto(_))
    ));
    let opus =
        "v=0\r\nc=IN IP4 198.51.100.7\r\nm=audio 5000 RTP/AVP 111\r\na=rtpmap:111 opus/48000/2\r\n";
    assert_eq!(
        answer(
            opus.as_bytes(),
            &local(),
            Key::new(1, [3; 30]),
            Encryption::Off
        )
        .err(),
        Some(Error::NoAudio)
    );
    assert!(
        Candidate::parse("1 3 UDP 1 192.0.2.1 1 typ host").is_err(),
        "component"
    );
    assert!(Candidate::parse("1 1 SCTP 1 192.0.2.1 1 typ host").is_err());
    assert!(Candidate::parse("1 1 UDP 1 not-an-ip 1 typ host").is_err());
}

#[test]
fn final_offer_lists_remote_candidates() {
    let mut l = local();
    l.remote_candidates = vec![
        (1, "198.51.100.7:5000".parse().unwrap()),
        (2, "198.51.100.7:5001".parse().unwrap()),
    ];
    let o = offer(&l, Encryption::Required);
    assert!(
        o.contains("a=remote-candidates:1 198.51.100.7 5000 2 198.51.100.7 5001\r\n"),
        "{o}"
    );
}

/// MS-SDPEXT §3.1.5.23/§3.1.5.27: a hold offer with music on hold is answered recvonly; an
/// inactive hold offer is answered inactive; `a=feature:MoH` only counts on the audio line.
#[test]
fn hold_and_music_on_hold() {
    let moh = SPEC_OFFER.to_string() + "a=sendonly\r\na=feature:MoH\r\n";
    let (sdp, n) = answer(
        moh.as_bytes(),
        &local(),
        Key::new(9, [3; 30]),
        Encryption::Required,
    )
    .unwrap();
    assert!(sdp.contains("a=recvonly\r\n"), "{sdp}");
    assert_eq!((n.direction, n.music_on_hold), (Direction::SendOnly, true));
    let inactive = SPEC_OFFER.to_string() + "a=inactive\r\n";
    let (sdp, n) = answer(
        inactive.as_bytes(),
        &local(),
        Key::new(9, [3; 30]),
        Encryption::Required,
    )
    .unwrap();
    assert!(sdp.contains("a=inactive\r\n"), "{sdp}");
    assert_eq!((n.direction, n.music_on_hold), (Direction::Inactive, false));
}

/// SD-07 (MS-SDPEXT §3.1.5.27.2): our music on hold offer carries a=sendonly and
/// a=feature:MoH on the audio line; without sendonly, or in an answer, there is no MoH line.
#[test]
fn our_music_on_hold_offer() {
    let mut l = local();
    l.music_on_hold = true;
    l.direction = Direction::SendOnly;
    let o = offer(&l, Encryption::Required);
    assert!(o.contains("a=sendonly\r\na=feature:MoH\r\n"), "{o}");
    assert_eq!(o.matches("a=feature:MoH").count(), 1);
    // A peer reading our offer sees music on hold.
    let (_, n) = answer(
        o.as_bytes(),
        &local(),
        Key::new(9, [3; 30]),
        Encryption::Required,
    )
    .unwrap();
    assert_eq!((n.direction, n.music_on_hold), (Direction::SendOnly, true));
    l.direction = Direction::Inactive;
    assert!(!offer(&l, Encryption::Required).contains("feature:MoH"));
    // An answer never carries it.
    let moh = SPEC_OFFER.to_string() + "a=recvonly\r\n";
    let mut ours = local();
    ours.music_on_hold = true;
    let (sdp, _) = answer(
        moh.as_bytes(),
        &ours,
        Key::new(9, [3; 30]),
        Encryption::Required,
    )
    .unwrap();
    assert!(!sdp.contains("feature:MoH"), "{sdp}");
}

/// The offer's ICE parameters for the callee's bandwidth check; none without ICE.
#[test]
fn offer_ice_parameters() {
    let ice = offer_ice(SPEC_OFFER.as_bytes()).expect("the specification offer has ICE");
    assert!(!ice.candidates.is_empty());
    assert!(offer_ice(b"v=0\r\nm=audio 5000 RTP/AVP 0\r\n").is_none());
    assert!(offer_ice(b"garbage").is_none());
}

/// SD-12 ([MS-SDPEXT] §3.1.5.2.1): "SRTP and Client SSRTP" offered; the MCU answers server SSRTP
/// (we receive SSRTP) or SRTP (SRTP wins if both); a client flavor in the answer is no key; an
/// answer of ours never carries cryptoscale.
#[test]
fn ssrtp_offer_and_answers() {
    let mut l = local();
    l.ssrtp = true;
    let o = offer(&l, Encryption::Required);
    let ours = Key::new(1, [7; 30]);
    let (_, rest) = ours
        .attribute()
        .split_once(' ')
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .unwrap();
    assert!(o.contains(&format!("a=crypto:{}\r\n", ours.attribute())));
    assert!(
        o.contains(&format!("a=cryptoscale:2 client {rest}\r\n")),
        "{o}"
    );

    let mcu = Key::new(9, [3; 30]);
    let (_, mcu_rest) = mcu
        .attribute()
        .split_once(' ')
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .unwrap();
    let base = SPEC_OFFER.replace("RTP/AVP", "RTP/SAVP");
    let server = format!("{base}a=cryptoscale:2 server {mcu_rest}\r\n");
    let n = answer_to_offer(server.as_bytes(), Some(&ours), Encryption::Required).unwrap();
    assert!(n.ssrtp);
    assert_eq!(
        n.remote_key.as_ref().unwrap().master_key(),
        mcu.master_key()
    );
    let both = format!("{server}a=crypto:1 {mcu_rest}\r\n");
    assert!(
        !answer_to_offer(both.as_bytes(), Some(&ours), Encryption::Required)
            .unwrap()
            .ssrtp,
        "SRTP wins"
    );
    let client = format!("{base}a=cryptoscale:2 client {mcu_rest}\r\n");
    assert!(answer_to_offer(client.as_bytes(), Some(&ours), Encryption::Required).is_err());

    let (a, _) = answer(
        SPEC_OFFER.as_bytes(),
        &l,
        Key::new(9, [3; 30]),
        Encryption::Required,
    )
    .unwrap();
    assert!(!a.contains("cryptoscale"), "answers name one encryption");
}

/// [MS-SDPEXT] §4.1.3 (p. 56): the video section of the same offer, printed line breaks joined.
const SPEC_VIDEO: &str = "m=video 50002 RTP/SAVP 122 121 123\r
a=rtcp-fb:* x-message app send:src,x-pli recv:src,x-pli\r
a=rtcp-rsize\r
a=ice-ufrag: tTaJ\r
a=ice-pwd: 4jUT5Tp48gTR3iEvJiWVVDpG\r
a=x-caps:121 263:1920:1080:30.0:2000000:1;4359:1280:720:30.0:1500000:1;8455:640:480:30.0:600000:1;12551:640:360:30.0:600000:1;16647:352:288:15.0:250000:1;20743:424:240:15.0:250000:1;24839:176:144:15.0:180000:1\r
a=candidate:1 1 UDP 2130706431 172.24.32.125 50002 typ host\r
a=candidate:1 2 UDP 2130705918 172.24.32.125 50008 typ host\r
a=label:main-video\r
a=crypto:2 AES_CM_128_HMAC_SHA1_80 inline:o6ZolyOppaJqBxlYQ9/R4ykPCjgKDJMisiVvXSMb|2^31|1:1\r
a=remote-candidates:1 172.24.32.152 50012 2 172.24.32.152 50011\r
a=rtcp:50008\r
a=x-ssrc-range:101-200\r
a=rtpmap:122 X-H264UC/90000\r
a=fmtp:122 packetization-mode=1;mst-mode=NI-TC\r
a=rtpmap:121 x-rtvc1/90000\r
a=rtpmap:123 x-ulpfecuc/90000\r
";

fn video_local() -> video::VideoLocal {
    let mut media = local();
    media.rtp_port = 40002;
    media.rtcp_port = 40003;
    media.key = Some(Key::new(1, [9; 30]));
    video::VideoLocal {
        codecs: Vec::new(),
        media,
        ssrc_range: (1001, 1100),
    }
}

/// SD-27 / SD-63 / SD-64: our offer has the video line of the example's shape after the audio
/// line; the example's own video line read as an answer gives H.264 UC (PT 122, not RTVideo
/// 121), the SSRC range, the feedback capabilities and the key of tag 2.
#[test]
fn video_offer_and_spec_line() {
    let policy = Encryption::Required;
    let offer = video::offer_with_video(&local(), &video_local(), policy).unwrap();
    let audio_at = offer.find("m=audio").unwrap();
    let video_at = offer.find("m=video 40002 RTP/SAVP 122 123\r\n").unwrap();
    assert!(audio_at < video_at);
    let v = &offer[video_at..];
    for line in [
        "a=x-ssrc-range:1001-1100\r\n",
        "a=rtcp-fb:* x-message app send:src,x-pli recv:src,x-pli\r\na=rtcp-rsize\r\n",
        "a=label:main-video\r\n",
        "a=rtcp:40003\r\n",
        "a=rtpmap:122 X-H264UC/90000\r\na=fmtp:122 packetization-mode=1;mst-mode=NI-TC\r\n",
    ] {
        assert!(v.contains(line), "{line}");
    }
    assert!(!v.contains("x-caps"), "SD-60: not for H.264 UC");
    // SD-61: our video bandwidth at session level, before the first media line.
    let bw = offer
        .find("a=x-mediabw:main-video send=1500;recv=1500\r\n")
        .unwrap();
    assert!(bw < audio_at);
    // The example's video line as an answer to an offer with key tag 2.
    let answer = format!("{SPEC_OFFER}{SPEC_VIDEO}");
    let ours = Key::new(2, [9; 30]);
    let n = video::video_answer_to_offer(answer.as_bytes(), Some(&ours), policy)
        .unwrap()
        .unwrap();
    assert_eq!(n.payload_type, 122);
    assert_eq!(n.ssrc_range, (101, 200));
    assert_eq!(n.remote_rtp, ("172.24.32.152".parse().unwrap(), 50002));
    assert_eq!(n.remote_rtcp.1, 50008);
    assert_eq!(n.remote_key.as_ref().map(|k| k.tag), Some(2));
    assert!(n.feedback.send_src && n.feedback.recv_pli);
    assert_eq!(n.remote_ice.unwrap().candidates.len(), 2);
}

/// SD-27: H.264 UC only with exactly the NI-TC parameters and an SSRC range; otherwise the
/// video is treated as rejected.
#[test]
fn h264uc_conditions() {
    let ours = Key::new(2, [9; 30]);
    let p = Encryption::Required;
    let without = |what: &str, by: &str| {
        let a = format!("{SPEC_OFFER}{}", SPEC_VIDEO.replace(what, by));
        video::video_answer_to_offer(a.as_bytes(), Some(&ours), p).unwrap()
    };
    assert!(without("mst-mode=NI-TC", "mst-mode=NI-T").is_none());
    assert!(without("a=x-ssrc-range:101-200\r\n", "").is_none());
    assert!(without("a=x-ssrc-range:101-200", "a=x-ssrc-range:200-101").is_none());
    assert!(without("a=x-ssrc-range:101-200", "a=x-ssrc-range:0-5").is_none());
    assert!(without("m=video 50002", "m=video 0").is_none());
    // A reused key is an error, not a silent acceptance.
    let a = format!("{SPEC_OFFER}{SPEC_VIDEO}");
    let same = Key::parse(
        "2 AES_CM_128_HMAC_SHA1_80 inline:o6ZolyOppaJqBxlYQ9/R4ykPCjgKDJMisiVvXSMb|2^31|1:1",
    )
    .unwrap();
    assert!(video::video_answer_to_offer(a.as_bytes(), Some(&same), p).is_err());
}

/// RFC 3264 §6: the answer names every offered line in order – audio taken, video taken or
/// rejected with port 0, application sharing rejected; the plain audio answer rejects video.
#[test]
fn answer_names_every_line() {
    let appsharing = "m=applicationsharing 50010 TCP/RTP/AVP 127\r\na=rtpmap:127 x-data/90000\r\n";
    let offer = format!("{SPEC_OFFER}{SPEC_VIDEO}{appsharing}");
    let p = Encryption::Required;
    let (sdp, n, v) = video::answer_with_video(
        offer.as_bytes(),
        &local(),
        Key::new(0, [4; 30]),
        Some((&video_local(), Key::new(0, [6; 30]))),
        p,
    )
    .unwrap();
    assert_eq!(n.payload_type, 9, "audio as before");
    let v = v.unwrap();
    assert_eq!(v.ssrc_range, (101, 200));
    let lines: Vec<&str> = sdp.lines().filter(|l| l.starts_with("m=")).collect();
    assert_eq!(
        lines,
        vec![
            "m=audio 40000 RTP/SAVP 9 8 0 97 101",
            "m=video 40002 RTP/SAVP 122 123",
            "m=applicationsharing 0 TCP/RTP/AVP 127"
        ]
    );
    assert!(
        sdp.contains("a=crypto:2 AES_CM_128_HMAC_SHA1_80"),
        "video key with the offer's tag"
    );
    // Without our video: the video line is rejected, still in place.
    let (sdp, _) = answer(offer.as_bytes(), &local(), Key::new(0, [4; 30]), p).unwrap();
    let lines: Vec<&str> = sdp.lines().filter(|l| l.starts_with("m=")).collect();
    assert_eq!(
        lines,
        vec![
            "m=audio 40000 RTP/SAVP 9 8 0 97 101",
            "m=video 0 RTP/SAVP 122 121 123",
            "m=applicationsharing 0 TCP/RTP/AVP 127"
        ]
    );
    // SD-64: our range overlapping the peer's – video rejected.
    let mut clash = video_local();
    clash.ssrc_range = (150, 249);
    let (sdp, _, v) = video::answer_with_video(
        offer.as_bytes(),
        &local(),
        Key::new(0, [4; 30]),
        Some((&clash, Key::new(0, [6; 30]))),
        p,
    )
    .unwrap();
    assert!(v.is_none() && sdp.contains("m=video 0 "));
}

/// SD-28: FEC in our offer, in an answer only if offered, and taken from the peer's answer.
#[test]
fn ulpfec_negotiation() {
    let offer = video::offer_with_video(&local(), &video_local(), Encryption::Off).unwrap();
    assert!(offer.contains(" 122 123\r\n"), "{offer}");
    assert!(
        offer.contains("a=rtpmap:123 x-ulpfecuc/90000\r\n"),
        "{offer}"
    );
    let mut other = video_local();
    other.ssrc_range = (900_000, 900_099);
    let key = Key::new(1, [3; 30]);
    let answer_to = |offer: &str| {
        video::answer_with_video(
            offer.as_bytes(),
            &local(),
            key.clone(),
            Some((&other, key.clone())),
            Encryption::Off,
        )
        .unwrap()
    };
    let (answer, _, neg) = answer_to(&offer);
    assert_eq!(neg.unwrap().fec_payload_type, Some(123));
    assert!(answer.contains("a=rtpmap:123 x-ulpfecuc/90000\r\n"));
    let back = video::video_answer_to_offer(answer.as_bytes(), None, Encryption::Off)
        .unwrap()
        .unwrap();
    assert_eq!(back.fec_payload_type, Some(123));
    // An offer without FEC: none in the answer.
    let without = offer
        .replace(" 122 123\r\n", " 122\r\n")
        .replace("a=rtpmap:123 x-ulpfecuc/90000\r\n", "");
    let (answer, _, neg) = answer_to(&without);
    assert_eq!(neg.unwrap().fec_payload_type, None);
    assert!(!answer.contains("ulpfec"));
    // A name without its format in the line does not count.
    let stray = offer.replace(" 122 123\r\n", " 122\r\n");
    let (_, _, neg) = answer_to(&stray);
    assert_eq!(neg.unwrap().fec_payload_type, None);
}

/// What a video line may do when the audio line is on hold or the video line only receives.
#[test]
fn direction_intersection() {
    use Direction::*;
    assert_eq!(SendRecv.intersect(SendRecv), SendRecv);
    assert_eq!(RecvOnly.intersect(SendRecv), RecvOnly);
    assert_eq!(SendRecv.intersect(SendOnly), SendOnly);
    assert_eq!(RecvOnly.intersect(SendOnly), Inactive);
    assert_eq!(SendRecv.intersect(Inactive), Inactive);
    assert_eq!(SendOnly.intersect(RecvOnly), Inactive);
}

/// Function 32: the callee's bandwidth check of the video stream uses the candidates of the
/// offer's video line, not those of the audio line.
#[test]
fn video_line_candidates_of_an_offer() {
    let mut v = video_local();
    if let Some(ice) = v.media.ice.as_mut() {
        for c in &mut ice.candidates {
            c.port = 40002;
        }
    }
    let offer = video::offer_with_video(&local(), &v, Encryption::Required).unwrap();
    let audio = offer_ice(offer.as_bytes()).unwrap();
    let video = video::offer_video_ice(offer.as_bytes()).unwrap();
    assert_eq!(audio.candidates[0].port, 40000);
    assert_eq!(video.candidates[0].port, 40002);
    assert!(
        video::offer_video_ice(SPEC_OFFER.as_bytes()).is_none(),
        "no video line"
    );
}

/// Function 43: a sharer's offer in the shape the Windows client sends for desktop sharing
/// (observed in the lab, addresses and keys replaced): an RDP line (SD-80/81) and the screen video
/// line (CS-03). The viewer takes the video line receive-only with the screen label and rejects
/// the RDP line with port 0, in the offer's order.
const SHARER_OFFER: &str = "v=0\r\no=- 0 1 IN IP4 192.0.2.20\r\ns=session\r\nc=IN IP4 192.0.2.20\r\nb=CT:99980\r\nt=0 0\r\n\
a=x-mediabw:applicationsharing-video send=12000;recv=12000\r\n\
m=applicationsharing 14720 TCP/RTP/AVP 127\r\na=ice-ufrag:aaaa\r\na=ice-pwd:bbbbbbbbbbbbbbbbbbbbbbbb\r\n\
a=candidate:1 1 TCP-PASS 2120613887 192.0.2.20 2447 typ host\r\n\
a=crypto:2 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw|2^31|1:1\r\n\
a=setup:active\r\na=connection:new\r\na=rtcp:14720\r\na=mid:1\r\na=rtpmap:127 x-data/90000\r\n\
a=x-applicationsharing-session-id:1\r\na=x-applicationsharing-role:sharer\r\na=x-applicationsharing-media-type:rdp\r\na=x-applicationsharing-contentflow:sendonly\r\n\
m=video 6612 RTP/AVP 122 123\r\na=x-ssrc-range:2980344164-2980344263\r\na=rtcp-fb:* x-message app send:src,x-pli recv:src,x-pli\r\na=rtcp-rsize\r\n\
a=label:applicationsharing-video\r\na=ice-ufrag:cccc\r\na=ice-pwd:dddddddddddddddddddddddd\r\na=x-mediasettings:applicationsharing-video=required\r\n\
a=candidate:1 1 UDP 2130706431 192.0.2.20 6612 typ host\r\na=candidate:1 2 UDP 2130705918 192.0.2.20 6613 typ host\r\n\
a=crypto:2 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw|2^31|1:1\r\n\
a=rtcp:6613\r\na=sendonly\r\na=rtpmap:122 X-H264UC/90000\r\na=fmtp:122 packetization-mode=1;mst-mode=NI-TC\r\na=rtpmap:123 x-ulpfecuc/90000\r\n";

#[test]
fn screen_sharing_viewer_answer() {
    let offer = SHARER_OFFER.as_bytes();
    assert!(screen::offered(offer));
    assert!(screen::offered_rdp(offer));
    assert!(screen::offer_ice(offer).is_some());
    let (answer, n) = screen::answer(
        offer,
        &video_local(),
        Key::new(1, [5; 30]),
        Encryption::Required,
    )
    .unwrap();
    let s = parse(answer.as_bytes()).unwrap();
    assert_eq!(s.media.len(), 2);
    assert_eq!(s.media[0].kind, "applicationsharing");
    assert_eq!(s.media[0].port, 0);
    let v = &s.media[1];
    assert_eq!(v.kind, "video");
    assert_eq!(v.port, 40002);
    assert_eq!(v.attr("label"), Some("applicationsharing-video"));
    assert!(answer.contains("a=recvonly\r\n"));
    assert!(answer.contains("a=x-mediabw:applicationsharing-video send=12000;recv=12000\r\n"));
    assert!(answer.find("a=x-mediabw").unwrap() < answer.find("m=").unwrap());
    // The key under the offered tag, and the sharer's stream.
    assert!(answer.contains("a=crypto:2 "));
    assert_eq!(n.payload_type, 122);
    assert_eq!(n.ssrc_range, (2980344164, 2980344263));
    assert_eq!(n.direction, Direction::SendOnly);
    // A main video line is no screen.
    let main = SHARER_OFFER.replace("label:applicationsharing-video", "label:main-video");
    assert!(!screen::offered(main.as_bytes()));
    assert!(screen::answer(
        main.as_bytes(),
        &video_local(),
        Key::new(1, [5; 30]),
        Encryption::Required
    )
    .is_err());
}

/// Function 43 in meetings: the viewer's offer to the application sharing MCU (CS-02, CS-03).
#[test]
fn screen_viewer_offer() {
    let o = screen::viewer_offer(&video_local(), Encryption::Required).unwrap();
    let s = parse(o.as_bytes()).unwrap();
    assert_eq!(s.media.len(), 2);
    assert_eq!(s.media[0].kind, "applicationsharing");
    assert_eq!(s.media[0].attr("x-applicationsharing-role"), Some("viewer"));
    assert_eq!(s.media[1].kind, "video");
    assert_eq!(s.media[1].attr("label"), Some("applicationsharing-video"));
    assert!(o.contains("m=video 40002 RTP/SAVP 122 123\r\n"));
    assert!(o.contains("a=recvonly\r\n"));
}

/// A shared screen offers AV1 before H.264 UC when we take it: an answer with AV1 (a
/// CommSCraft Core) gives AV1, one with H.264 UC only (Skype for Business) H.264 UC.
#[test]
fn screen_offer_takes_av1_first() {
    let mut v = video_local();
    v.codecs = vec![video::VideoCodec::Av1];
    for o in [
        screen::sharer_offer(&v, Encryption::Required).unwrap(),
        screen::viewer_offer(&v, Encryption::Required).unwrap(),
    ] {
        let pt = video::AV1_PT;
        assert!(
            o.contains(&format!("m=video 40002 RTP/SAVP {pt} 122 123\r\n")),
            "{o}"
        );
        assert!(o.contains(&format!("a=rtpmap:{pt} AV1/90000\r\n")), "{o}");
    }
    let mut ours = video_local();
    ours.media.rtp_port = 40010;
    ours.media.key = Some(Key::new(1, [7; 30]));
    ours.ssrc_range = (2001, 2100);
    let offer = screen::sharer_offer(&v, Encryption::Required).unwrap();
    for (codecs, want) in [
        (vec![video::VideoCodec::Av1], video::VideoCodec::Av1),
        (Vec::new(), video::VideoCodec::H264Uc),
    ] {
        ours.codecs = codecs;
        let (_, n) = screen::answer(
            offer.as_bytes(),
            &ours,
            Key::new(1, [5; 30]),
            Encryption::Required,
        )
        .unwrap();
        assert_eq!(n.codec, want);
    }
}

/// Function 43 over RDP: a sharer's window-sharing offer (RDP only, observed in the lab shape,
/// addresses and keys replaced) answered as viewer.
#[test]
fn rdp_viewer_answer() {
    let offer = "v=0\r\no=- 0 0 IN IP4 192.0.2.20\r\ns=session\r\nc=IN IP4 192.0.2.20\r\nb=CT:99980\r\nt=0 0\r\n\
m=applicationsharing 13635 TCP/RTP/AVP 127\r\na=ice-ufrag:aaaa\r\na=ice-pwd:bbbbbbbbbbbbbbbbbbbbbbbb\r\n\
a=candidate:1 1 TCP-PASS 2120613887 192.0.2.20 28160 typ host\r\na=candidate:1 2 TCP-PASS 2120613374 192.0.2.20 28160 typ host\r\n\
a=candidate:2 1 TCP-ACT 2121006591 192.0.2.20 13635 typ host\r\n\
a=crypto:2 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw|2^31|1:1\r\n\
a=setup:active\r\na=connection:new\r\na=rtcp:13635\r\na=mid:1\r\na=rtpmap:127 x-data/90000\r\na=rtcp-mux\r\n\
a=extmap:1 http:\\\\www.webrtc.org\\experiments\\rtp-hdrext\\abs-send-time\r\n\
a=extmap:3 http:\\\\skype.com\\experiments\\rtp-hdrext\\fast_bandwidth_feedback\r\n\
a=x-bwealgorithm:packetpair\r\n\
a=x-applicationsharing-session-id:1\r\na=x-applicationsharing-role:sharer\r\na=x-applicationsharing-media-type:rdp\r\na=x-applicationsharing-contentflow:sendonly\r\n";
    assert!(screen::offered_rdp_sharer(offer.as_bytes()));
    assert!(!screen::offered(offer.as_bytes()));
    let mut local = local();
    local.rtp_port = 9;
    if let Some(ice) = local.ice.as_mut() {
        ice.candidates[0].transport = Transport::TcpActive;
        ice.candidates[0].port = 9;
        let mut rtcp = ice.candidates[0].clone();
        rtcp.component = 2;
        ice.candidates.push(rtcp);
    }
    let (a, n) = screen::answer_rdp(
        offer.as_bytes(),
        &local,
        Key::new(1, [5; 30]),
        Encryption::Required,
    )
    .unwrap();
    assert!(
        a.contains("m=applicationsharing 9 TCP/RTP/SAVP 127\r\n"),
        "{a}"
    );
    assert!(a.contains("TCP-ACT"));
    assert!(a.contains("a=crypto:2 "));
    assert!(a.contains("a=x-applicationsharing-role:viewer\r\n"));
    assert!(a.contains("a=x-applicationsharing-contentflow:recvonly\r\n"));
    assert!(a.contains("a=x-applicationsharing-session-id:1\r\na=x-applicationsharing-role"));
    assert!(
        a.contains("a=setup:active\r\na=connection:existing\r\n") && a.contains("a=rtcp-mux\r\n")
    );
    // RTCP on the same connection: no `a=rtcp`, candidates of component 1 only.
    assert!(!a.contains("a=rtcp:"));
    assert!(a
        .lines()
        .filter(|l| l.starts_with("a=candidate:"))
        .all(|l| l.split(' ').nth(1) == Some("1")));
    parse(a.as_bytes()).unwrap();
    assert_eq!(n.remote_rtp.1, 13635);
    // The send time extension is taken over with its ID, the other one is not.
    assert_eq!(n.abs_send_time, Some(1));
    assert!(a.contains(
        "a=extmap:1 http:\\\\www.webrtc.org\\experiments\\rtp-hdrext\\abs-send-time\r\n"
    ));
    assert!(a.contains(
        "a=extmap:3 http:\\\\skype.com\\experiments\\rtp-hdrext\\fast_bandwidth_feedback\r\n"
    ));
    assert!(a.contains("a=x-bwealgorithm:packetpair\r\n"));
    assert_eq!(n.remote_key.unwrap().tag, 2);
    assert!(n
        .remote_ice
        .unwrap()
        .candidates
        .iter()
        .any(|c| c.transport == Transport::TcpPassive && c.port == 28160));
    // Without a key under the policy "required": refused.
    let plain = offer.replace("a=crypto:2 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw|2^31|1:1\r\n", "");
    assert!(screen::answer_rdp(
        plain.as_bytes(),
        &local,
        Key::new(1, [5; 30]),
        Encryption::Required
    )
    .is_err());
}

/// Function 43 over RDP: only the passive TCP candidate is answered (the sharer connects to it
/// and takes RTP only from the first candidate it can use); the sharer's final offer after ICE
/// (with `a=remote-candidates`) is answered with its candidate as our remote candidate for both
/// components and `a=setup:passive`, which the sharer needs before it takes RTP.
#[test]
fn rdp_viewer_final_answer() {
    let offer = "v=0\r\no=- 0 1 IN IP4 192.0.2.20\r\ns=session\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\n\
m=applicationsharing 25012 TCP/RTP/SAVP 127\r\na=ice-ufrag:aaaa\r\na=ice-pwd:bbbbbbbbbbbbbbbbbbbbbbbb\r\n\
a=candidate:2 1 TCP-ACT 2121006591 192.0.2.20 25012 typ host\r\n\
a=crypto:2 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw|2^31|1:1\r\n\
a=remote-candidates:1 192.0.2.10 40000 2 192.0.2.10 40000\r\n\
a=setup:active\r\na=connection:existing\r\na=mid:1\r\na=rtpmap:127 x-data/90000\r\na=rtcp-mux\r\n\
a=x-applicationsharing-session-id:1\r\na=x-applicationsharing-role:sharer\r\na=x-applicationsharing-media-type:rdp\r\na=x-applicationsharing-contentflow:sendonly\r\n";
    let mut local = local();
    if let Some(ice) = local.ice.as_mut() {
        let mut active = ice.candidates[0].clone();
        active.transport = Transport::TcpActive;
        active.port = 9;
        ice.candidates[0].transport = Transport::TcpPassive;
        ice.candidates[0].port = 40000;
        ice.candidates.push(active);
    }
    let (a, _) = screen::answer_rdp(
        offer.as_bytes(),
        &local,
        Key::new(1, [5; 30]),
        Encryption::Required,
    )
    .unwrap();
    let cands: Vec<&str> = a
        .lines()
        .filter(|l| l.starts_with("a=candidate:"))
        .collect();
    assert_eq!(cands.len(), 1, "{a}");
    assert!(cands[0].contains("TCP-PASS") && cands[0].contains(" 40000 "));
    assert!(
        a.contains("a=remote-candidates:1 192.0.2.20 25012 2 192.0.2.20 25012\r\n"),
        "{a}"
    );
    assert!(a.contains("a=setup:passive\r\na=connection:existing\r\n"));
    // The first offer (no remote candidates): no remote candidates, setup active.
    let first = offer.replace(
        "a=remote-candidates:1 192.0.2.10 40000 2 192.0.2.10 40000\r\n",
        "",
    );
    let (a, _) = screen::answer_rdp(
        first.as_bytes(),
        &local,
        Key::new(1, [5; 30]),
        Encryption::Required,
    )
    .unwrap();
    assert!(!a.contains("a=remote-candidates") && a.contains("a=setup:active\r\n"));
}

/// Function 43 in meetings over RDP: our viewer offer to the application sharing MCU – only the
/// RDP line, passive candidate first, component 1, viewer role, the send time extension; the
/// final offer with remote candidates; the MCU's answer read with its key for our tag.
#[test]
fn rdp_viewer_offer_to_the_mcu() {
    let mut local = local();
    local.key = Some(Key::new(1, [5; 30]));
    if let Some(ice) = local.ice.as_mut() {
        let mut active = ice.candidates[0].clone();
        active.transport = Transport::TcpActive;
        active.port = 9;
        let mut passive = ice.candidates[0].clone();
        passive.transport = Transport::TcpPassive;
        passive.port = 40000;
        let mut rtcp = passive.clone();
        rtcp.component = 2;
        ice.candidates = vec![active, passive, rtcp];
    }
    let o = screen::rdp_viewer_offer(&local, Encryption::Required).unwrap();
    assert!(
        o.contains("m=applicationsharing 40000 TCP/RTP/SAVP 127\r\n"),
        "{o}"
    );
    let cands: Vec<&str> = o
        .lines()
        .filter(|l| l.starts_with("a=candidate:"))
        .collect();
    assert_eq!(cands.len(), 2);
    assert!(cands[0].contains("TCP-PASS") && cands[1].contains("TCP-ACT"));
    assert!(o.contains("a=crypto:1 "));
    assert!(o.contains("a=setup:active\r\na=connection:new\r\n"));
    assert!(o.contains("a=x-applicationsharing-role:viewer\r\n"));
    assert!(o.contains("a=x-applicationsharing-contentflow:recvonly\r\n"));
    assert!(o.contains(
        "a=extmap:1 http:\\\\www.webrtc.org\\experiments\\rtp-hdrext\\abs-send-time\r\n"
    ));
    assert!(!o.contains("m=video") && !o.contains("m=audio"));
    parse(o.as_bytes()).unwrap();
    // The final offer after ICE.
    let mut fin = local.clone();
    fin.remote_candidates = vec![(1, "192.0.2.30:5000".parse().unwrap())];
    let f = screen::rdp_viewer_offer(&fin, Encryption::Required).unwrap();
    assert!(
        f.contains("a=remote-candidates:1 192.0.2.30 5000\r\n")
            && f.contains("a=connection:existing\r\n")
    );
    // No key under "required": refused.
    let mut plain = local.clone();
    plain.key = None;
    assert!(screen::rdp_viewer_offer(&plain, Encryption::Required).is_err());

    let answer = "v=0\r\no=- 0 0 IN IP4 192.0.2.30\r\ns=session\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\n\
m=applicationsharing 5000 TCP/RTP/SAVP 127\r\na=ice-ufrag:aaaa\r\na=ice-pwd:bbbbbbbbbbbbbbbbbbbbbbbb\r\n\
a=candidate:1 1 TCP-PASS 2120613887 192.0.2.30 5000 typ host\r\n\
a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw|2^31|1:1\r\n\
a=rtpmap:127 x-data/90000\r\na=rtcp-mux\r\n\
a=extmap:1 http:\\\\www.webrtc.org\\experiments\\rtp-hdrext\\abs-send-time\r\n\
a=x-applicationsharing-session-id:7\r\na=x-applicationsharing-role:sharer\r\na=x-applicationsharing-media-type:rdp\r\n";
    let key = Key::new(1, [5; 30]);
    let n =
        screen::rdp_answer_to_offer(answer.as_bytes(), Some(&key), Encryption::Required).unwrap();
    assert_eq!(n.remote_rtp.1, 5000);
    assert_eq!(n.remote_key.unwrap().tag, 1);
    assert_eq!(n.session_id.as_deref(), Some("7"));
    assert_eq!(n.abs_send_time, Some(1));
    // Without the MCU's key under "required", or in the viewer role: refused.
    let plain = answer.replace("a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw|2^31|1:1\r\n", "");
    assert!(
        screen::rdp_answer_to_offer(plain.as_bytes(), Some(&key), Encryption::Required).is_err()
    );
    let viewer = answer.replace("role:sharer", "role:viewer");
    assert!(
        screen::rdp_answer_to_offer(viewer.as_bytes(), Some(&key), Encryption::Required).is_err()
    );
}

/// Function 43, our own share over RDP: the sharer offer as the Windows sharer makes it (only the
/// RDP line, sharer role, sendonly, session ID 1) and the viewer's answer read in the viewer role.
#[test]
fn rdp_sharer_offer_and_the_viewers_answer() {
    let mut local = local();
    local.key = Some(Key::new(2, [6; 30]));
    if let Some(ice) = local.ice.as_mut() {
        let mut passive = ice.candidates[0].clone();
        passive.transport = Transport::TcpPassive;
        passive.port = 41000;
        ice.candidates = vec![passive];
    }
    let o = screen::rdp_sharer_offer(&local, Encryption::Required).unwrap();
    assert!(
        o.contains("m=applicationsharing 41000 TCP/RTP/SAVP 127\r\n"),
        "{o}"
    );
    assert!(o.contains(
        "a=x-applicationsharing-session-id:1\r\na=x-applicationsharing-role:sharer\r\na=x-applicationsharing-media-type:rdp\r\na=x-applicationsharing-contentflow:sendonly\r\n"
    ));
    assert!(!o.contains("role:viewer") && !o.contains("m=video") && !o.contains("m=audio"));
    parse(o.as_bytes()).unwrap();

    let answer = "v=0\r\no=- 0 0 IN IP4 192.0.2.40\r\ns=session\r\nc=IN IP4 192.0.2.40\r\nt=0 0\r\n\
m=applicationsharing 6000 TCP/RTP/SAVP 127\r\na=ice-ufrag:aaaa\r\na=ice-pwd:bbbbbbbbbbbbbbbbbbbbbbbb\r\n\
a=candidate:1 1 TCP-PASS 2120613887 192.0.2.40 6000 typ host\r\n\
a=crypto:2 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw|2^31|1:1\r\n\
a=setup:active\r\na=connection:existing\r\na=rtpmap:127 x-data/90000\r\na=rtcp-mux\r\n\
a=x-applicationsharing-session-id:1\r\na=x-applicationsharing-role:viewer\r\na=x-applicationsharing-media-type:rdp\r\na=x-applicationsharing-contentflow:recvonly\r\n";
    let key = Key::new(2, [6; 30]);
    let n = screen::rdp_viewer_answer(answer.as_bytes(), Some(&key), Encryption::Required).unwrap();
    assert_eq!(n.remote_rtp.1, 6000);
    assert_eq!(n.remote_key.unwrap().tag, 2);
    // An answer in the sharer role is no viewer's answer.
    let sharer = answer.replace("role:viewer", "role:sharer");
    assert!(
        screen::rdp_viewer_answer(sharer.as_bytes(), Some(&key), Encryption::Required).is_err()
    );
}

/// Function 43, our own share the viewer may control: RDP and screen video in one offer, as the
/// Windows sharer offers a desktop (observed in the lab); the viewer's later re-offer with RDP alone
/// is the switch, answered with our RDP line on the chosen path and the video rejected.
#[test]
fn hybrid_share_offer_and_the_switch_to_rdp() {
    let mut data = local();
    data.key = Some(Key::new(2, [6; 30]));
    if let Some(ice) = data.ice.as_mut() {
        let mut passive = ice.candidates[0].clone();
        passive.transport = Transport::TcpPassive;
        passive.port = 41000;
        ice.candidates = vec![passive];
    }
    let mut video = video_local();
    video.media.key = Some(Key::new(1, [7; 30]));
    let o = screen::hybrid_sharer_offer(&data, &video, Encryption::Required).unwrap();
    let s = parse(o.as_bytes()).unwrap();
    assert_eq!(s.media.len(), 2, "{o}");
    let rdp = &s.media[0];
    assert_eq!((rdp.kind.as_str(), rdp.port), ("applicationsharing", 41000));
    assert_eq!(rdp.attr("x-applicationsharing-role"), Some("sharer"));
    assert_eq!(
        rdp.attr("x-applicationsharing-contentflow"),
        Some("sendonly")
    );
    let v = &s.media[1];
    assert_eq!(v.kind, "video");
    assert_eq!(v.attr("label"), Some(screen::SCREEN_VIDEO_LABEL));
    assert!(o.contains("a=sendonly\r\n"));
    assert!(o.contains("a=x-mediasettings:applicationsharing-video=required\r\n"));
    // The viewer takes it like a video share.
    assert!(screen::offered(o.as_bytes()) && screen::offered_rdp_sharer(o.as_bytes()));
    // Not under "required" without a data key.
    let mut plain = data.clone();
    plain.key = None;
    assert!(screen::hybrid_sharer_offer(&plain, &video, Encryption::Required).is_err());

    // The Windows viewer's re-offer once it has control (observed in the lab).
    let switch = "v=0\r\no=- 0 3 IN IP4 192.0.2.40\r\ns=session\r\nc=IN IP4 192.0.2.40\r\nb=CT:99980\r\nt=0 0\r\n\
a=x-mediabw:applicationsharing-video send=12000;recv=12000\r\n\
m=applicationsharing 6000 TCP/RTP/SAVP 127\r\na=ice-ufrag:aaaa\r\na=ice-pwd:bbbbbbbbbbbbbbbbbbbbbbbb\r\n\
a=candidate:3 1 TCP-PASS 174455807 192.0.2.40 6000 typ relay raddr 192.0.2.41 rport 4326\r\n\
a=crypto:2 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw|2^31|1:1\r\n\
a=remote-candidates:1 192.0.2.30 41000 2 192.0.2.30 41000\r\na=setup:passive\r\na=connection:existing\r\n\
a=rtpmap:127 x-data/90000\r\na=rtcp-mux\r\n\
a=extmap:1 http:\\\\www.webrtc.org\\experiments\\rtp-hdrext\\abs-send-time\r\n\
a=x-applicationsharing-session-id:1\r\na=x-applicationsharing-role:viewer\r\na=x-applicationsharing-media-type:rdp\r\na=x-applicationsharing-contentflow:recvonly\r\n\
m=video 0 RTP/SAVP 122\r\n";
    assert!(screen::offers_switch_to_rdp(switch.as_bytes()));
    // The first answer (RDP inactive, video taken) and our own offer are no switch.
    assert!(!screen::offers_switch_to_rdp(o.as_bytes()));
    let inactive = switch.replace("contentflow:recvonly", "contentflow:inactive");
    assert!(!screen::offers_switch_to_rdp(inactive.as_bytes()));

    let (body, n) = screen::switch_answer(switch.as_bytes(), &data, Encryption::Required).unwrap();
    let a = parse(body.as_bytes()).unwrap();
    assert_eq!(a.media.len(), 2, "{body}");
    assert_eq!(a.media[0].port, 41000);
    assert_eq!(a.media[0].attr("x-applicationsharing-role"), Some("sharer"));
    assert_eq!(
        a.media[0].attr("x-applicationsharing-contentflow"),
        Some("sendonly")
    );
    assert!(body.contains("a=connection:existing\r\n"), "{body}");
    assert!(
        body.contains("a=remote-candidates:1 192.0.2.40 6000 2 192.0.2.40 6000\r\n"),
        "{body}"
    );
    assert_eq!((a.media[1].kind.as_str(), a.media[1].port), ("video", 0));
    assert_eq!(n.remote_key.map(|k| k.tag), Some(2));
    assert_eq!(n.abs_send_time, Some(1));
    // Without the viewer's key under "required": refused.
    let unkeyed = switch.replace("a=crypto:2 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw|2^31|1:1\r\n", "");
    assert!(screen::switch_answer(unkeyed.as_bytes(), &data, Encryption::Required).is_err());
}

/// [MS-RTPRADEX] §3.1/SD-23: "RED" is case-sensitive, the binding symmetric, dynamic only.
#[test]
fn redundant_audio_negotiation() {
    let offer_with = |red: &str| {
        format!("v=0\r\no=- 0 0 IN IP4 198.51.100.7\r\ns=session\r\nc=IN IP4 198.51.100.7\r\nt=0 0\r\nm=audio 5000 RTP/AVP 0 {red}\r\na=rtpmap:0 PCMU/8000\r\n")
    };
    let take = |o: String| {
        answer(
            o.as_bytes(),
            &local(),
            Key::new(1, [3; 30]),
            Encryption::Off,
        )
        .unwrap()
        .1
        .red_payload_type
    };
    assert_eq!(take(offer_with("98\r\na=rtpmap:98 RED/8000")), Some(98));
    assert_eq!(take(offer_with("98\r\na=rtpmap:98 red/8000")), None);
    assert_eq!(take(offer_with("20\r\na=rtpmap:20 RED/8000")), None);
    // Listed in rtpmap but not among the formats.
    assert_eq!(
        take(offer_with("\r\na=rtpmap:98 RED/8000").replace(" 0 \r\n", " 0\r\n")),
        None
    );
    // An answer to our offer: only our number counts.
    let ans = |pt: u8| {
        format!("v=0\r\no=- 0 0 IN IP4 198.51.100.7\r\ns=session\r\nc=IN IP4 198.51.100.7\r\nt=0 0\r\nm=audio 5000 RTP/AVP 0 {pt}\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:{pt} RED/8000\r\n")
    };
    let n = |a: String| {
        answer_to_offer(a.as_bytes(), None, Encryption::Off)
            .unwrap()
            .red_payload_type
    };
    assert_eq!(n(ans(97)), Some(97));
    assert_eq!(n(ans(99)), None);
}

/// A file transfer's offer as the Windows sender writes it (observed in the owner's lab;
/// addresses and keys replaced).
const FILE_OFFER: &str = "v=0\r\no=- 0 0 IN IP4 192.0.2.40\r\ns=session\r\nc=IN IP4 192.0.2.40\r\nb=CT:99980\r\nt=0 0\r\n\
m=data 54757 TCP/RTP/SAVP 127\r\na=ice-ufrag:aaaa\r\na=ice-pwd:bbbbbbbbbbbbbbbbbbbbbbbb\r\n\
a=candidate:1 1 TCP-PASS 2120613887 192.0.2.20 17424 typ host\r\na=candidate:1 2 TCP-PASS 2120613374 192.0.2.20 17424 typ host\r\n\
a=candidate:2 1 TCP-ACT 2121006591 192.0.2.20 20549 typ host\r\na=candidate:2 2 TCP-ACT 2121006078 192.0.2.20 20549 typ host\r\n\
a=candidate:3 1 TCP-PASS 174455807 192.0.2.40 54757 typ relay raddr 192.0.2.20 rport 21838\r\n\
a=cryptoscale:1 client AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw|2^31|1:1\r\n\
a=crypto:2 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw|2^31|1:1\r\n\
a=crypto:3 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw|2^31\r\n\
a=setup:passive\r\na=connection:new\r\na=rtcp:54757\r\na=mid:1\r\na=sendonly\r\na=rtpmap:127 x-data/90000\r\na=rtcp-mux\r\n\
a=extmap:1 http:\\\\www.webrtc.org\\experiments\\rtp-hdrext\\abs-send-time\r\n\
a=extmap:3 http:\\\\skype.com\\experiments\\rtp-hdrext\\fast_bandwidth_feedback\r\n\
a=x-bwealgorithm:packetpair\r\n";

fn tcp_local() -> Local {
    let mut local = local();
    local.rtp_port = 40000;
    if let Some(ice) = local.ice.as_mut() {
        ice.candidates[0].transport = Transport::TcpPassive;
        let mut act = ice.candidates[0].clone();
        act.transport = Transport::TcpActive;
        act.port = 9;
        ice.candidates.push(act);
        let mut rtcp = ice.candidates[0].clone();
        rtcp.component = 2;
        ice.candidates.push(rtcp);
    }
    local
}

/// The receiver answers a file offer as the Windows receiver does: recvonly, our key for the
/// offered tag, component 1 only, the passive candidate, the extensions taken over.
#[test]
fn file_receiver_answer() {
    assert!(file::offered(FILE_OFFER.as_bytes()));
    assert!(!screen::offered_rdp_sharer(FILE_OFFER.as_bytes()));
    let (a, n) = file::answer(
        FILE_OFFER.as_bytes(),
        &tcp_local(),
        Key::new(1, [5; 30]),
        Encryption::Required,
    )
    .unwrap();
    assert!(a.contains("m=data 40000 TCP/RTP/SAVP 127\r\n"), "{a}");
    assert!(a.contains("a=recvonly\r\n") && a.contains("a=rtcp-mux\r\n"));
    assert!(a.contains("a=setup:passive\r\na=connection:existing\r\na=mid:1\r\n"));
    // As the Windows receiver: the key for the first `a=crypto` (tag 2; `a=cryptoscale` is not taken).
    assert!(a.contains("a=crypto:2 "), "{a}");
    assert!(a.contains("TCP-PASS") && !a.contains("TCP-ACT"));
    assert!(!a.contains("a=rtcp:"));
    assert!(a.contains("a=x-bwealgorithm:packetpair\r\n"));
    parse(a.as_bytes()).unwrap();
    assert_eq!(n.remote_key.unwrap().tag, 2);
    assert_eq!(n.abs_send_time, Some(1));
    assert_eq!(n.remote_rtp.1, 54757);
    // Without a key under "required": refused.
    let plain: String = FILE_OFFER
        .lines()
        .filter(|l| !l.starts_with("a=crypto") && !l.starts_with("a=cryptoscale"))
        .map(|l| format!("{l}\n"))
        .collect();
    assert!(file::answer(
        plain.as_bytes(),
        &tcp_local(),
        Key::new(1, [5; 30]),
        Encryption::Required
    )
    .is_err());
}

/// The sender's offer and its final offer; the receiver's answer read back.
#[test]
fn file_sender_offer_and_answer() {
    let o = file::sender_offer(&tcp_local(), Encryption::Required).unwrap();
    assert!(o.contains("m=data 40000 TCP/RTP/SAVP 127\r\n"), "{o}");
    assert!(o.contains("a=setup:passive\r\na=connection:new\r\na=mid:1\r\na=sendonly\r\n"));
    assert!(o.contains("a=rtpmap:127 x-data/90000\r\na=rtcp-mux\r\n"));
    assert!(o.contains("abs-send-time"));
    assert!(file::offered(o.as_bytes()));
    let mut fin = tcp_local();
    fin.remote_candidates = vec![(1, "192.0.2.40:58819".parse().unwrap())];
    let f = file::sender_offer(&fin, Encryption::Required).unwrap();
    assert!(
        f.contains("a=remote-candidates:")
            && f.contains("a=setup:active\r\na=connection:existing\r\n")
    );
    // The receiver's answer (our offer answered by our receiver code).
    let (a, _) = file::answer(
        o.as_bytes(),
        &local(),
        Key::new(2, [9; 30]),
        Encryption::Required,
    )
    .unwrap();
    let n = file::answer_to_offer(a.as_bytes(), tcp_local().key.as_ref(), Encryption::Required)
        .unwrap();
    assert_eq!(n.remote_key, Some(Key::new(1, [9; 30])));
    // Our own key echoed back by the receiver: refused (its answer code already refuses it).
    assert!(file::answer(
        o.as_bytes(),
        &local(),
        Key::new(2, [7; 30]),
        Encryption::Required
    )
    .is_err());
}

/// Opus (RFC 7587) is offered first when we can code it; an SfB answer without it keeps the
/// SfB codecs with redundancy and telephone-event/8000; between two CommSCraft peers Opus wins
/// with telephone-event/48000 and without RED/8000 (SD-23).
#[test]
fn opus_first_and_the_sfb_codecs_unchanged() {
    let mut l = local();
    l.opus = true;
    let o = offer(&l, Encryption::Required);
    assert!(
        o.contains("m=audio 40000 RTP/SAVP 111 9 0 8 97 101 100\r\n"),
        "{o}"
    );
    assert!(o.contains("a=rtpmap:111 opus/48000/2\r\n"));
    assert!(o.contains("a=rtpmap:100 telephone-event/48000\r\n"));
    assert!(o.contains("a=rtpmap:101 telephone-event/8000\r\n"));
    // Without a coder, the offer is the SfB one, byte for byte.
    let mut plain = l.clone();
    plain.opus = false;
    assert!(offer(&plain, Encryption::Required).contains("RTP/SAVP 9 0 8 97 101\r\n"));
    assert!(!offer(&plain, Encryption::Required).contains("opus"));
    let peer_key = Key::new(1, [5; 30]);
    // An SfB answer: G.722 with RED and telephone-event/8000.
    let sfb = format!(
        "v=0\r\nc=IN IP4 198.51.100.7\r\nm=audio 5000 RTP/SAVP 9 97 101\r\na=crypto:{}\r\na=rtpmap:9 G722/8000\r\na=rtpmap:97 RED/8000\r\na=rtpmap:101 telephone-event/8000\r\n",
        peer_key.attribute()
    );
    let n = answer_to_offer(sfb.as_bytes(), l.key.as_ref(), Encryption::Required).unwrap();
    assert_eq!(
        (n.codec, n.red_payload_type, n.dtmf_payload_type),
        (Codec::G722, Some(97), Some(101))
    );
    // A CommSCraft answer: Opus, its own telephone events, RED not used with Opus.
    let ours = format!(
        "v=0\r\nc=IN IP4 198.51.100.7\r\nm=audio 5000 RTP/SAVP 111 9 97 101 100\r\na=crypto:{}\r\na=rtpmap:111 OPUS/48000/2\r\na=rtpmap:9 G722/8000\r\na=rtpmap:97 RED/8000\r\na=rtpmap:101 telephone-event/8000\r\na=rtpmap:100 telephone-event/48000\r\n",
        peer_key.attribute()
    );
    let n = answer_to_offer(ours.as_bytes(), l.key.as_ref(), Encryption::Required).unwrap();
    assert_eq!(
        (
            n.codec,
            n.payload_type,
            n.red_payload_type,
            n.dtmf_payload_type
        ),
        (Codec::Opus, 111, None, Some(100))
    );
    assert_eq!(Codec::Opus.clock_rate(), 48_000);
    // Opus with another channel count or clock is not ours.
    let mono = ours.replace("OPUS/48000/2", "opus/48000");
    let n = answer_to_offer(mono.as_bytes(), l.key.as_ref(), Encryption::Required).unwrap();
    assert_eq!(n.codec, Codec::G722);
}

/// Answering: Opus only if we can code it; otherwise the SfB codecs of the offer.
#[test]
fn answer_takes_opus_only_when_we_can() {
    let mut caller = local();
    caller.opus = true;
    let o = offer(&caller, Encryption::Required);
    let mut callee = local();
    callee.opus = true;
    let (sdp, n) = answer(
        o.as_bytes(),
        &callee,
        Key::new(9, [0x3c; 30]),
        Encryption::Required,
    )
    .unwrap();
    assert_eq!(
        (n.codec, n.dtmf_payload_type, n.red_payload_type),
        (Codec::Opus, Some(100), None)
    );
    assert!(sdp.contains("a=rtpmap:111 opus/48000/2\r\n"));
    assert!(sdp.contains("a=rtpmap:100 telephone-event/48000\r\n"));
    assert!(!sdp.contains("RED/8000"));
    callee.opus = false;
    let (sdp, n) = answer(
        o.as_bytes(),
        &callee,
        Key::new(9, [0x3c; 30]),
        Encryption::Required,
    )
    .unwrap();
    assert_eq!(
        (n.codec, n.dtmf_payload_type, n.red_payload_type),
        (Codec::G722, Some(101), Some(97))
    );
    assert!(!sdp.contains("opus"));
}

/// AV1 and VP9 (AV1 RTP v1.0.0 §7.2, RFC 9628 §6.1) before H.264 UC when we take them; an SfB
/// answer (H.264 UC only) gives H.264 UC with its FEC; a CommSCraft answer AV1 without FEC.
#[test]
fn av1_and_vp9_before_h264uc() {
    let policy = Encryption::Required;
    let mut v = video_local();
    v.codecs = vec![video::VideoCodec::Av1, video::VideoCodec::Vp9];
    let offer = video::offer_with_video(&local(), &v, policy).unwrap();
    assert!(
        offer.contains("m=video 40002 RTP/SAVP 99 98 122 123\r\n"),
        "{offer}"
    );
    assert!(offer.contains("a=rtpmap:99 AV1/90000\r\n"));
    assert!(offer.contains("a=rtpmap:98 VP9/90000\r\n"));
    assert!(offer.contains("a=fmtp:122 packetization-mode=1;mst-mode=NI-TC\r\n"));
    assert!(!offer.contains("a=fmtp:99") && !offer.contains("a=fmtp:98"));
    // Without them, the offer of before.
    assert!(video::offer_with_video(&local(), &video_local(), policy)
        .unwrap()
        .contains("RTP/SAVP 122 123\r\n"));
    assert_eq!(
        video::offered_video_codecs(offer.as_bytes()),
        vec![
            video::VideoCodec::Av1,
            video::VideoCodec::Vp9,
            video::VideoCodec::H264Uc
        ]
    );
    // The SfB answer: H.264 UC with FEC.
    let ours = Key::new(2, [9; 30]);
    let sfb = format!("{SPEC_OFFER}{SPEC_VIDEO}");
    let n = video::video_answer_to_offer(sfb.as_bytes(), Some(&ours), policy)
        .unwrap()
        .unwrap();
    assert_eq!((n.codec, n.payload_type), (video::VideoCodec::H264Uc, 122));
    assert_eq!(n.fec_payload_type, Some(123));
    // A CommSCraft peer answers our offer: it takes the first format both sides have.
    let mut peer = video_local();
    peer.codecs = vec![video::VideoCodec::Vp9, video::VideoCodec::Av1];
    peer.media.key = Some(Key::new(1, [0x44; 30]));
    // SD-64: a range of its own.
    peer.ssrc_range = (2001, 2100);
    let (answer, _, nv) = video::answer_with_video(
        offer.as_bytes(),
        &local(),
        Key::new(1, [0x55; 30]),
        Some((&peer, Key::new(1, [0x66; 30]))),
        policy,
    )
    .unwrap();
    let nv = nv.unwrap();
    assert_eq!(
        (nv.codec, nv.payload_type, nv.fec_payload_type),
        (video::VideoCodec::Av1, 99, None)
    );
    assert!(answer.contains("m=video 40002 RTP/SAVP 99\r\n"), "{answer}");
    assert!(!answer.contains("X-H264UC"));
    // Our side reads that answer as AV1.
    let back = video::video_answer_to_offer(answer.as_bytes(), v.media.key.as_ref(), policy)
        .unwrap()
        .unwrap();
    assert_eq!(
        (back.codec, back.fec_payload_type),
        (video::VideoCodec::Av1, None)
    );
    // A peer without AV1/VP9 answers H.264 UC with FEC.
    peer.codecs.clear();
    let (answer, _, nv) = video::answer_with_video(
        offer.as_bytes(),
        &local(),
        Key::new(1, [0x55; 30]),
        Some((&peer, Key::new(1, [0x66; 30]))),
        policy,
    )
    .unwrap();
    assert_eq!(nv.unwrap().codec, video::VideoCodec::H264Uc);
    assert!(answer.contains("RTP/SAVP 122 123\r\n"));
    // VP9 only on one side: VP9.
    peer.codecs = vec![video::VideoCodec::Vp9];
    let (_, _, nv) = video::answer_with_video(
        offer.as_bytes(),
        &local(),
        Key::new(1, [0x55; 30]),
        Some((&peer, Key::new(1, [0x66; 30]))),
        policy,
    )
    .unwrap();
    assert_eq!(nv.unwrap().codec, video::VideoCodec::Vp9);
    // Without an SSRC range nothing is taken (SD-64).
    let bare = offer.replace("a=x-ssrc-range:1001-1100\r\n", "");
    assert!(video::offered_video_codecs(bare.as_bytes()).is_empty());
}

/// The reason for no video names the missing condition, never an address or a key.
#[test]
fn why_no_video_names_the_cause() {
    let full = format!("{SPEC_OFFER}{SPEC_VIDEO}");
    let ok = video::why_no_video(full.as_bytes());
    assert!(
        ok.starts_with("video line with formats [122 X-H264UC/90000"),
        "{ok}"
    );
    assert!(!ok.contains(':') || !ok.contains("no x-ssrc"), "{ok}");
    assert!(!ok.contains("172.") && !ok.contains("inline"), "{ok}");
    let no_range = full.replace("a=x-ssrc-range:101-200\r\n", "");
    assert!(video::why_no_video(no_range.as_bytes()).ends_with(": no x-ssrc-range"));
    let fmtp = full.replace("mst-mode=NI-TC", "mst-mode=NI-T");
    assert!(video::why_no_video(fmtp.as_bytes())
        .contains("H.264 UC fmtp packetization-mode=1;mst-mode=NI-T"));
    assert_eq!(
        video::why_no_video(SPEC_OFFER.as_bytes()),
        "no video line in the answer"
    );
    let i = full.find("m=video ").unwrap();
    let j = full[i..].find(' ').unwrap() + i + 1;
    let k = full[j..].find(' ').unwrap() + j;
    let zero = format!("{}0{}", &full[..j], &full[k..]);
    assert_eq!(
        video::why_no_video(zero.as_bytes()),
        "video line rejected (port 0)"
    );
    assert_eq!(video::why_no_video(b"\xff"), "answer not readable");
}

/// RFC 3264 §8: the rejected video line stays with port 0 and the audio line's transport.
#[test]
fn rejected_video_line_stays() {
    let offer = offer(&local(), Encryption::Required);
    let again = video::with_rejected_video(offer.clone());
    assert_eq!(again, format!("{offer}m=video 0 RTP/SAVP 122\r\n"));
}

/// SD-42 ([MS-SDPEXT] 20250520 §3.1.5.20.5, §3.1.5.21.1, pp. 34–35): IPv6 candidates go into
/// `a=x-candidate-ipv6`, never into a=candidate; the peer's x-candidate-ipv6 is read, but only
/// with an IPv6 address.
#[test]
fn ipv6_candidates_use_the_extension_attribute() {
    let mut l = local();
    if let Some(ice) = l.ice.as_mut() {
        ice.candidates.push(Candidate {
            foundation: "2".into(),
            component: 1,
            transport: Transport::Udp,
            priority: 16515327,
            address: "2001:db8::40".parse().unwrap(),
            port: 50000,
            kind: CandidateType::Relay,
            related: Some(("2001:db8::40".parse().unwrap(), 50000)),
        });
    }
    let o = offer(&l, Encryption::Required);
    assert!(
        o.contains("a=x-candidate-ipv6:2 1 UDP 16515327 2001:db8::40 50000 typ relay raddr 2001:db8::40 rport 50000\r\n"),
        "{o}"
    );
    assert!(o.contains("a=candidate:1 1 UDP 2130706431 192.0.2.5 40000 typ host\r\n"));
    assert!(!o.contains("a=candidate:2 "), "{o}");
    // Read back: both candidates, IPv6 from the extension.
    let s = parse(o.as_bytes()).unwrap();
    let ice = ice_of(&s, &s.media[0]).unwrap();
    assert_eq!(ice.candidates.len(), 2);
    assert!(ice.candidates[1].address.is_ipv6());
    // An x-candidate-ipv6 with an IPv4 address is syntactically wrong and ignored.
    let bad = o.replace(
        "a=x-candidate-ipv6:2 1 UDP 16515327 2001:db8::40",
        "a=x-candidate-ipv6:2 1 UDP 16515327 198.51.100.9",
    );
    let s = parse(bad.as_bytes()).unwrap();
    assert_eq!(ice_of(&s, &s.media[0]).unwrap().candidates.len(), 1);
}

/// SR-85: DTLS-SRTP between CommSCraft clients – the offer carries fingerprint and actpass
/// beside the SDES key; a DTLS answerer answers active with its fingerprint and no key; a peer
/// without DTLS keeps SDES; broken or contradictory attributes are refused.
#[test]
fn dtls_srtp_offer_and_answer() {
    let fp_a = Fingerprint([0xab; 32]);
    let fp_b = Fingerprint([0x01; 32]);
    let mut caller = local();
    caller.dtls = Some(Dtls {
        fingerprint: fp_a,
        setup: Setup::Active,
    });
    let o = offer(&caller, Encryption::Required);
    assert!(o.contains(&format!("a=fingerprint:{}\r\n", fp_a.attribute())));
    assert!(o.contains("a=setup:actpass\r\n"));
    assert!(o.contains("a=crypto:1 "));
    assert!(!offer(&caller, Encryption::Off).contains("a=fingerprint"));
    // The callee with DTLS: active, its fingerprint, no key.
    let mut callee = local();
    callee.dtls = Some(Dtls {
        fingerprint: fp_b,
        setup: Setup::Passive,
    });
    let (ans, n) = answer(
        o.as_bytes(),
        &callee,
        Key::new(9, [3; 30]),
        Encryption::Required,
    )
    .unwrap();
    assert!(ans.contains("a=setup:active\r\n"));
    assert!(ans.contains(&format!("a=fingerprint:{}\r\n", fp_b.attribute())));
    assert!(!ans.contains("a=crypto"));
    assert!(ans.contains(" RTP/SAVP "));
    assert_eq!(n.remote_key, None);
    assert_eq!(
        n.dtls,
        Some(Dtls {
            fingerprint: fp_a,
            setup: Setup::ActPass
        })
    );
    // The caller reads it.
    let back = answer_to_offer(ans.as_bytes(), caller.key.as_ref(), Encryption::Required).unwrap();
    assert_eq!(back.remote_key, None);
    assert_eq!(
        back.dtls,
        Some(Dtls {
            fingerprint: fp_b,
            setup: Setup::Active
        })
    );
    // A callee without DTLS answers with SDES as before; the caller takes the key.
    let (sdes, n) = answer(
        o.as_bytes(),
        &local(),
        Key::new(9, [3; 30]),
        Encryption::Required,
    )
    .unwrap();
    assert!(!sdes.contains("a=fingerprint"));
    assert!(n.remote_key.is_some() && n.dtls.is_none());
    let back = answer_to_offer(sdes.as_bytes(), caller.key.as_ref(), Encryption::Required).unwrap();
    assert!(back.remote_key.is_some() && back.dtls.is_none());
    // An offer without DTLS gets no fingerprint from a DTLS callee.
    let (plain, n) = answer(
        offer(&local(), Encryption::Required).as_bytes(),
        &callee,
        Key::new(9, [3; 30]),
        Encryption::Required,
    )
    .unwrap();
    assert!(!plain.contains("a=fingerprint") && n.dtls.is_none());
    // An answer may not say actpass.
    let bad = ans.replace("a=setup:active", "a=setup:actpass");
    assert!(answer_to_offer(bad.as_bytes(), caller.key.as_ref(), Encryption::Required).is_err());
}

#[test]
fn fingerprints_parse_strictly() {
    let fp = Fingerprint([0x5a; 32]);
    assert_eq!(Fingerprint::parse(&fp.attribute()), Some(fp));
    assert_eq!(
        Fingerprint::parse(&fp.attribute().replace("sha-256", "SHA-256")),
        Some(fp)
    );
    assert_eq!(
        Fingerprint::parse(&fp.attribute().replace("sha-256", "sha-1")),
        None
    );
    let short = fp.attribute();
    assert_eq!(Fingerprint::parse(&short[..short.len() - 3]), None);
    assert_eq!(Fingerprint::parse(&format!("{short}:00")), None);
    assert_eq!(Fingerprint::parse(&short.replacen("5A", "5", 1)), None);
    assert_eq!(Fingerprint::parse(&short.replacen("5A", "ZZ", 1)), None);
    assert_eq!(Fingerprint::parse("sha-256"), None);
}

/// The callee's video: its own SSRC range (SD-64: no overlap with the caller's).
fn callee_video() -> video::VideoLocal {
    let mut v = video_local();
    v.ssrc_range = (2001, 2100);
    v
}

/// SR-85: video offers DTLS-SRTP like audio (fingerprint, actpass, beside the SDES key); a DTLS
/// callee answers with its fingerprint, active and no key, and the caller reads it; a callee
/// without DTLS answers with SDES as before; an answer saying actpass is refused.
#[test]
fn video_dtls_srtp_offer_and_answer() {
    let (fp_a, fp_b, fp_c, fp_d) = (
        Fingerprint([0xab; 32]),
        Fingerprint([0x01; 32]),
        Fingerprint([0xcd; 32]),
        Fingerprint([0x02; 32]),
    );
    let dtls = |fingerprint| {
        Some(Dtls {
            fingerprint,
            setup: Setup::Passive,
        })
    };
    let (mut audio, mut video) = (local(), video_local());
    audio.dtls = dtls(fp_a);
    video.media.dtls = dtls(fp_c);
    let o = video::offer_with_video(&audio, &video, Encryption::Required).unwrap();
    let vpart = &o[o.find("m=video").unwrap()..];
    assert!(vpart.contains(&format!("a=fingerprint:{}\r\n", fp_c.attribute())));
    assert!(vpart.contains("a=setup:actpass\r\n"));
    assert!(vpart.contains("a=crypto:"));
    assert!(!video::offer_with_video(&audio, &video, Encryption::Off)
        .unwrap()
        .contains("a=fingerprint"));

    // The callee with DTLS on both streams.
    let (mut ca, mut cv) = (local(), callee_video());
    ca.dtls = dtls(fp_b);
    cv.media.dtls = dtls(fp_d);
    let (ans, _, v) = video::answer_with_video(
        o.as_bytes(),
        &ca,
        Key::new(9, [3; 30]),
        Some((&cv, Key::new(9, [5; 30]))),
        Encryption::Required,
    )
    .unwrap();
    let v = v.unwrap();
    let vans = &ans[ans.find("m=video").unwrap()..];
    assert!(vans.starts_with("m=video 40002 RTP/SAVP "));
    assert!(vans.contains("a=setup:active\r\n"));
    assert!(vans.contains(&format!("a=fingerprint:{}\r\n", fp_d.attribute())));
    assert!(!vans.contains("a=crypto"));
    assert_eq!(v.remote_key, None);
    assert_eq!(
        v.dtls,
        Some(Dtls {
            fingerprint: fp_c,
            setup: Setup::ActPass
        })
    );
    // The caller reads the video answer: DTLS, no key.
    let back = video::video_answer_to_offer(
        ans.as_bytes(),
        video.media.key.as_ref(),
        Encryption::Required,
    )
    .unwrap()
    .unwrap();
    assert_eq!(back.remote_key, None);
    assert_eq!(
        back.dtls,
        Some(Dtls {
            fingerprint: fp_d,
            setup: Setup::Active
        })
    );

    // A callee without video DTLS answers with SDES; the caller takes the key.
    let (sdes, _, v) = video::answer_with_video(
        o.as_bytes(),
        &ca,
        Key::new(9, [3; 30]),
        Some((&callee_video(), Key::new(9, [5; 30]))),
        Encryption::Required,
    )
    .unwrap();
    let v = v.unwrap();
    assert!(v.remote_key.is_some() && v.dtls.is_none());
    let vs = &sdes[sdes.find("m=video").unwrap()..];
    assert!(!vs.contains("a=fingerprint") && vs.contains("a=crypto:"));
    let back = video::video_answer_to_offer(
        sdes.as_bytes(),
        video.media.key.as_ref(),
        Encryption::Required,
    )
    .unwrap()
    .unwrap();
    assert!(back.remote_key.is_some() && back.dtls.is_none());

    // An offer without video DTLS gets no fingerprint from a DTLS callee.
    let plain = video::offer_with_video(&local(), &video_local(), Encryption::Required).unwrap();
    let (ans, _, v) = video::answer_with_video(
        plain.as_bytes(),
        &ca,
        Key::new(9, [3; 30]),
        Some((&cv, Key::new(9, [5; 30]))),
        Encryption::Required,
    )
    .unwrap();
    assert!(!ans[ans.find("m=video").unwrap()..].contains("a=fingerprint"));
    assert!(v.unwrap().dtls.is_none());

    // An answer that says actpass is refused.
    // (No key of ours in it, a fingerprint saying actpass on the video line, which is last.)
    let bad = ans.replace("a=crypto:", "a=x-dropped:");
    let bad = format!(
        "{}a=fingerprint:{}\r\na=setup:actpass\r\n",
        bad,
        fp_d.attribute()
    );
    assert!(video::video_answer_to_offer(
        bad.as_bytes(),
        video.media.key.as_ref(),
        Encryption::Required
    )
    .is_err());
}

/// RFC 8839 §5.6: `a=ice-options:ice2` is written when we announce RFC 8445 and read at media
/// or session level, as one token of a list; anything else is MS-ICE2.
#[test]
fn ice2_option_is_written_and_read() {
    let mut l = local();
    assert!(!offer(&l, Encryption::Required).contains("ice-options"));
    l.ice.as_mut().unwrap().ice2 = true;
    let o = offer(&l, Encryption::Required);
    assert!(o.contains("a=ice-options:ice2\r\n"));
    assert!(offer_ice(o.as_bytes()).unwrap().ice2);
    let plain = offer(&local(), Encryption::Required);
    assert!(!offer_ice(plain.as_bytes()).unwrap().ice2);
    // Session level, in a list.
    let session = plain.replacen("t=0 0\r\n", "t=0 0\r\na=ice-options:trickle ice2\r\n", 1);
    assert!(offer_ice(session.as_bytes()).unwrap().ice2);
    // Not a token of its own: no.
    let wrong = plain.replacen("t=0 0\r\n", "t=0 0\r\na=ice-options:ice2x\r\n", 1);
    assert!(!offer_ice(wrong.as_bytes()).unwrap().ice2);
}

/// A local description with an IPv6 relay candidate beside the IPv4 host one.
fn local_with_ipv6(ice2: bool) -> Local {
    let mut l = local();
    if let Some(ice) = l.ice.as_mut() {
        ice.ice2 = ice2;
        ice.candidates.push(Candidate {
            foundation: "2".into(),
            component: 1,
            transport: Transport::Udp,
            priority: 16515327,
            address: "2001:db8::40".parse().unwrap(),
            port: 50000,
            kind: CandidateType::Relay,
            related: Some(("2001:db8::40".parse().unwrap(), 50000)),
        });
    }
    l
}

/// RFC 8839 §5.1: an answer to an offer that carries `ice2`, from a side that announces it
/// too, puts IPv6 candidates into `a=candidate`; an offer never does (it may reach a Skype for
/// Business peer, SD-42), and neither does an answer to an offer without `ice2`.
#[test]
fn ipv6_in_a_candidate_only_in_answers_between_rfc8445_agents() {
    const V6: &str = "2 1 UDP 16515327 2001:db8::40 50000 typ relay";
    let ours = local_with_ipv6(true);
    let o = offer(&ours, Encryption::Required);
    assert!(o.contains(&format!("a=x-candidate-ipv6:{V6}")), "{o}");
    assert!(!o.contains(&format!("a=candidate:{V6}")), "{o}");
    // The peer's offer with ice2: our answer names IPv6 in a=candidate, and it reads back.
    let their = offer(&local_with_ipv6(true), Encryption::Required);
    let (a, _) = answer(
        their.as_bytes(),
        &ours,
        Key::new(9, [3; 30]),
        Encryption::Required,
    )
    .unwrap();
    assert!(a.contains(&format!("a=candidate:{V6}")), "{a}");
    assert!(!a.contains("x-candidate-ipv6"), "{a}");
    let back = offer_ice(a.as_bytes()).unwrap();
    assert!(back.candidates.iter().any(|c| c.address.is_ipv6()));
    // An offer without ice2 (a Skype for Business peer): the extension attribute.
    let sfb = offer(&local(), Encryption::Required);
    let (a, _) = answer(
        sfb.as_bytes(),
        &ours,
        Key::new(9, [3; 30]),
        Encryption::Required,
    )
    .unwrap();
    assert!(a.contains(&format!("a=x-candidate-ipv6:{V6}")), "{a}");
    // We do not announce ice2 (signed in at a Skype for Business Server): the extension too.
    let (a, _) = answer(
        their.as_bytes(),
        &local_with_ipv6(false),
        Key::new(9, [3; 30]),
        Encryption::Required,
    )
    .unwrap();
    assert!(a.contains(&format!("a=x-candidate-ipv6:{V6}")), "{a}");
}

/// RFC 8839 §5.3: `a=ice-lite` is read at session level only; we never write it.
#[test]
fn ice_lite_is_read_at_session_level() {
    let plain = offer(&local(), Encryption::Required);
    assert!(!plain.contains("ice-lite"));
    assert!(!offer_ice(plain.as_bytes()).unwrap().lite);
    let lite = plain.replacen("t=0 0\r\n", "t=0 0\r\na=ice-lite\r\n", 1);
    assert!(offer_ice(lite.as_bytes()).unwrap().lite);
    // At media level it is no flag of the session (RFC 8839 §5.3: session level).
    let media = plain.replacen("a=ice-ufrag:", "a=ice-lite\r\na=ice-ufrag:", 1);
    assert!(!offer_ice(media.as_bytes()).unwrap().lite);
}

/// The forwarding unit's terms: the offer carries our attribute, `a=cryptex` (RFC 9335 §4)
/// and the audio level extension (RFC 6464 §4); an answerer with the capability echoes them
/// with the offer's ID, one without leaves them out, and so does an answer without
/// encryption; an answer is taken only with all three (Cryptex at session level too).
#[test]
fn sfu_terms_are_offered_and_answered() {
    let mut l = local();
    assert!(!offer(&l, Encryption::Required).contains(SFU_ATTRIBUTE));
    l.sfu = Some(AUDIO_LEVEL_ID);
    let o = offer(&l, Encryption::Required);
    assert!(o.contains(
        "a=x-commscraft-sfu\r\na=cryptex\r\na=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level vad=on\r\n"
    ));
    // The server's side with the capability, the offer's ID 5.
    let offer5 = o.replace("a=extmap:1 ", "a=extmap:5/sendrecv ");
    let mut server = local();
    server.sfu = Some(AUDIO_LEVEL_ID);
    let (sdp, n) = answer(
        offer5.as_bytes(),
        &server,
        Key::new(9, [3; 30]),
        Encryption::Required,
    )
    .unwrap();
    assert_eq!(n.sfu, Some(5));
    assert!(sdp.contains("a=cryptex\r\na=extmap:5 urn:ietf:params:rtp-hdrext:ssrc-audio-level"));
    let back = answer_to_offer(sdp.as_bytes(), l.key.as_ref(), Encryption::Required).unwrap();
    assert_eq!(back.sfu, Some(5));
    // Without the capability: nothing echoed, nothing taken.
    let (plain, n) = answer(
        o.as_bytes(),
        &local(),
        Key::new(9, [3; 30]),
        Encryption::Required,
    )
    .unwrap();
    assert_eq!(n.sfu, None);
    assert!(!plain.contains("cryptex") && !plain.contains(SFU_ATTRIBUTE));
    assert_eq!(
        answer_to_offer(plain.as_bytes(), l.key.as_ref(), Encryption::Required)
            .unwrap()
            .sfu,
        None
    );
    // Without encryption: no forwarding unit.
    let optional = offer(
        &l,
        Encryption::Optional {
            allow_plaintext: true,
        },
    );
    let (clear, n) = answer(
        optional.as_bytes(),
        &server,
        Key::new(9, [3; 30]),
        Encryption::Off,
    )
    .unwrap();
    assert_eq!(n.sfu, None);
    assert!(!clear.contains(SFU_ATTRIBUTE));
    // An answer without Cryptex, or with an ID outside 1–14, is not taken; Cryptex at
    // session level is.
    let no_cryptex = sdp.replace("a=cryptex\r\n", "");
    let taken = |s: &str| {
        answer_to_offer(s.as_bytes(), l.key.as_ref(), Encryption::Required)
            .unwrap()
            .sfu
    };
    assert_eq!(taken(&no_cryptex), None);
    assert_eq!(taken(&sdp.replace("a=extmap:5 ", "a=extmap:15 ")), None);
    let session = no_cryptex.replacen("t=0 0\r\n", "t=0 0\r\na=cryptex\r\n", 1);
    assert_eq!(taken(&session), Some(5));
}

/// A CommSCraft Core forwarding unit's terms on the video line: offered only on the main video over
/// SRTP, answered only when offered, taken by both sides; never over RTP/AVP.
#[test]
fn sfu_terms_on_the_video_line() {
    let with = |on: bool| {
        let mut v = video_local();
        v.media.sfu = on.then_some(AUDIO_LEVEL_ID);
        let mut a = local();
        a.sfu = on.then_some(AUDIO_LEVEL_ID);
        (a, v)
    };
    let video_part = |s: &str| s[s.find("m=video").unwrap()..].to_string();
    for (offerer, answerer, taken) in [
        (true, true, true),
        (true, false, false),
        (false, true, false),
    ] {
        let (oa, ov) = with(offerer);
        let offer = video::offer_with_video(&oa, &ov, Encryption::Required).unwrap();
        assert_eq!(
            video_part(&offer).contains("a=x-commscraft-sfu\r\n"),
            offerer
        );
        let (aa, mut av) = with(answerer);
        av.ssrc_range = (2001, 2100);
        let (answer, _, nv) = video::answer_with_video(
            offer.as_bytes(),
            &aa,
            Key::new(1, [5; 30]),
            Some((&av, Key::new(1, [6; 30]))),
            Encryption::Required,
        )
        .unwrap();
        assert_eq!(nv.unwrap().sfu, taken, "{offerer} {answerer}");
        assert_eq!(video_part(&answer).contains("a=x-commscraft-sfu"), taken);
        let back = video::video_answer_to_offer(
            answer.as_bytes(),
            ov.media.key.as_ref(),
            Encryption::Required,
        )
        .unwrap()
        .unwrap();
        assert_eq!(back.sfu, taken);
    }
    let (oa, ov) = with(true);
    let plain = video::offer_with_video(&oa, &ov, Encryption::Off).unwrap();
    assert!(
        !video_part(&plain).contains("x-commscraft-sfu"),
        "not over RTP/AVP"
    );
}

/// SR-96: AEAD_AES_256_GCM keys (RFC 7714 §14.1, Table 3): 44 octets inline, no MKI; a wrong
/// length, an MKI or an unknown suite is refused; the key material is never printed.
#[test]
fn gcm_keys_over_sdes() {
    let k = Key::new_gcm(3, [9; 44]);
    let a = k.attribute();
    assert!(
        a.starts_with("3 AEAD_AES_256_GCM inline:") && a.ends_with("|2^31"),
        "{a}"
    );
    let back = Key::parse(&a).unwrap();
    assert_eq!(back, k);
    assert_eq!(
        (back.master_key().len(), back.master_salt().len()),
        (32, 12)
    );
    assert!(!format!("{back:?}").contains("9, 9"));
    let b64_30 = commscraft_sipae::base64::encode(&[1u8; 30]);
    assert!(Key::parse(&format!("3 AEAD_AES_256_GCM inline:{b64_30}|2^31")).is_err());
    assert!(Key::parse(&format!("{a}|1:1")).is_err(), "no MKI with GCM");
    let b64_44 = commscraft_sipae::base64::encode(&[1u8; 44]);
    assert!(Key::parse(&format!("3 AEAD_AES_128_GCM inline:{b64_44}|2^31")).is_err());
    // An AES_CM key keeps its MKI.
    let cm = Key::new(1, [7; 30]);
    assert_eq!(Key::parse(&cm.attribute()).unwrap().mki, Some(1));
    // Without a GCM key of our own an offer's GCM line is not taken; with one it is, alone.
    let mut l = local();
    l.gcm = Some(Key::new_gcm(3, [5; 44]));
    let offer = offer(&l, Encryption::Required);
    let (ans, n) = answer(
        offer.as_bytes(),
        &local(),
        Key::new(1, [8; 30]),
        Encryption::Required,
    )
    .unwrap();
    assert!(!ans.contains("AEAD_AES_256_GCM"));
    assert_eq!(n.remote_key.unwrap().suite, Suite::AesCm128HmacSha1_80);
    let mut lb = local();
    lb.gcm = Some(Key::new_gcm(9, [6; 44]));
    let (ans, n) = answer(
        offer.as_bytes(),
        &lb,
        Key::new(1, [8; 30]),
        Encryption::Required,
    )
    .unwrap();
    assert!(ans.contains("a=crypto:3 AEAD_AES_256_GCM") && !ans.contains("AES_CM_128"));
    assert_eq!(n.remote_key.unwrap().suite, Suite::AeadAes256Gcm);
    // The same GCM key echoed back is refused (send and receive keys differ).
    let echo = ans.replace(
        &lb.gcm
            .as_ref()
            .map(|k| {
                let mut k = k.clone();
                k.tag = 3;
                k.attribute()
            })
            .unwrap(),
        &l.gcm.as_ref().unwrap().attribute(),
    );
    assert!(answer_to_offer_keys(
        echo.as_bytes(),
        l.key.as_ref(),
        l.gcm.as_ref(),
        Encryption::Required
    )
    .is_err());
}

/// SR-104 (draft-ietf-avtcore-rtp-sframe-03 §6): `a=sframe` at media level, offered only
/// with encryption, answered only when offered, taken by both sides; a plaintext section with
/// the attribute does not count.
#[test]
fn sframe_is_offered_and_taken_only_both_ways() {
    let mut l = local();
    assert!(!offer(&l, Encryption::Required).contains("a=sframe"));
    l.sframe = true;
    let o = offer(&l, Encryption::Required);
    assert_eq!(o.matches("a=sframe\r\n").count(), 1);
    let mut server = local();
    server.sframe = true;
    let (sdp, n) = answer(
        o.as_bytes(),
        &server,
        Key::new(9, [3; 30]),
        Encryption::Required,
    )
    .unwrap();
    assert!(n.sframe && sdp.contains("a=sframe\r\n"));
    let back = answer_to_offer(sdp.as_bytes(), l.key.as_ref(), Encryption::Required).unwrap();
    assert!(back.sframe);
    // An answerer without it leaves it out, and the offerer sees that.
    let (plain, n) = answer(
        o.as_bytes(),
        &local(),
        Key::new(9, [3; 30]),
        Encryption::Required,
    )
    .unwrap();
    assert!(!n.sframe && !plain.contains("sframe"));
    let back = answer_to_offer(plain.as_bytes(), l.key.as_ref(), Encryption::Required).unwrap();
    assert!(!back.sframe);
    // Not offered: an answerer with it does not add it.
    let (none, n) = answer(
        offer(&local(), Encryption::Required).as_bytes(),
        &server,
        Key::new(9, [3; 30]),
        Encryption::Required,
    )
    .unwrap();
    assert!(!n.sframe && !none.contains("sframe"));
    // Without a key no attribute is written.
    let mut clear = l.clone();
    clear.key = None;
    assert!(!offer(&clear, Encryption::Off).contains("sframe"));
}

/// SR-104: SFrame on video carries Video Frame Marking (RFC 9626 §3.2) under Cryptex
/// (RFC 9335 §4). The answer keeps the offer's extension ID (RFC 8285 §7). A video section
/// with `a=sframe` but without Cryptex or Frame Marking does not count as SFrame.
#[test]
fn video_sframe_needs_frame_marking_under_cryptex() {
    let policy = Encryption::Required;
    let (mut audio, mut video) = (local(), video_local());
    audio.sframe = true;
    video.media.sframe = true;
    let o = video::offer_with_video(&audio, &video, policy).unwrap();
    let v = &o[o.find("m=video").unwrap()..];
    assert!(v.contains(
        "a=sframe\r\na=cryptex\r\na=extmap:2 urn:ietf:params:rtp-hdrext:framemarking\r\n"
    ));
    // The offer's ID, not ours, in the answer.
    let o5 = o.replace(
        "a=extmap:2 urn:ietf:params:rtp-hdrext:framemarking",
        "a=extmap:5 urn:ietf:params:rtp-hdrext:framemarking",
    );
    let (mut server, mut server_video) = (local(), callee_video());
    server.sframe = true;
    server_video.media.sframe = true;
    let (sdp, _, n) = video::answer_with_video(
        o5.as_bytes(),
        &server,
        Key::new(9, [3; 30]),
        Some((&server_video, Key::new(1, [4; 30]))),
        policy,
    )
    .unwrap();
    let n = n.unwrap();
    assert!(n.sframe && n.frame_marking == Some(5));
    let back = &sdp[sdp.find("m=video").unwrap()..];
    assert!(back.contains("a=extmap:5 urn:ietf:params:rtp-hdrext:framemarking\r\n"));
    let ours = video.media.key.clone();
    let taken = video::video_answer_to_offer(sdp.as_bytes(), ours.as_ref(), policy)
        .unwrap()
        .unwrap();
    assert!(taken.sframe && taken.frame_marking == Some(5));
    // Without Cryptex or without Frame Marking it is not SFrame, on either side.
    for broken in [
        o.replace("a=sframe\r\na=cryptex\r\n", "a=sframe\r\n"),
        o.replace("a=extmap:2 urn:ietf:params:rtp-hdrext:framemarking\r\n", ""),
    ] {
        let (sdp, _, n) = video::answer_with_video(
            broken.as_bytes(),
            &server,
            Key::new(9, [3; 30]),
            Some((&server_video, Key::new(1, [4; 30]))),
            policy,
        )
        .unwrap();
        let n = n.unwrap();
        assert!(!n.sframe && n.frame_marking.is_none());
        assert!(!sdp[sdp.find("m=video").unwrap()..].contains("sframe"));
    }
}

/// SR-01 for SDP: a body of exactly MAX_SDP bytes is parsed, one more byte is refused; the
/// origin address is read from `o=`.
#[test]
fn sdp_bounds_hold_exactly_at_the_limit() {
    let head = "v=0\r\no=- 0 0 IN IP4 192.0.2.9\r\na=x-pad:";
    let mut body = head.as_bytes().to_vec();
    body.resize(MAX_SDP, b'p');
    let s = parse(&body).unwrap();
    assert_eq!(s.origin_address, Some("192.0.2.9".parse().unwrap()));
    body.push(b'p');
    assert_eq!(parse(&body), Err(Error::TooLarge));
}

/// A candidate foundation takes up to 32 characters of `ALPHA / DIGIT / "+" / "/"`
/// (RFC 8839 §5.1); one more, or any other character, refuses the line.
#[test]
fn candidate_foundations_are_checked_exactly() {
    let line = |f: &str| format!("{f} 1 UDP 1 192.0.2.1 1 typ host");
    let longest = "a".repeat(32);
    assert_eq!(
        Candidate::parse(&line(&longest)).unwrap().foundation,
        longest
    );
    assert!(Candidate::parse(&line(&"a".repeat(33))).is_err());
    assert_eq!(Candidate::parse(&line("a+/9")).unwrap().foundation, "a+/9");
    for bad in ["a-b", "a.b", "a=b"] {
        assert!(Candidate::parse(&line(bad)).is_err(), "{bad}");
    }
}

/// ice-ufrag of 4 and ice-pwd of 22 to 256 characters of `ice-char` (RFC 8839 §5.4); shorter,
/// longer or other characters give no ICE parameters.
#[test]
fn ice_credentials_are_checked_exactly() {
    let offer = |u: &str, p: &str| {
        format!(
            "v=0\r\nc=IN IP4 198.51.100.7\r\nm=audio 5000 RTP/AVP 0\r\na=ice-ufrag:{u}\r\na=ice-pwd:{p}\r\n"
        )
    };
    let pwd = "p".repeat(22);
    let ice = offer_ice(offer("a+/=", &pwd).as_bytes()).unwrap();
    assert_eq!(
        (ice.ufrag.as_str(), ice.pwd.as_str()),
        ("a+/=", pwd.as_str())
    );
    assert!(offer_ice(offer(&"u".repeat(256), &"p".repeat(256)).as_bytes()).is_some());
    for (u, p) in [
        ("abc", pwd.clone()),
        ("abcd", "p".repeat(21)),
        (&"u".repeat(257) as &str, pwd.clone()),
        ("abcd", "p".repeat(257)),
        ("ab-d", pwd.clone()),
        ("abcd", format!("{}.", "p".repeat(22))),
    ] {
        assert!(offer_ice(offer(u, &p).as_bytes()).is_none(), "{u} {p}");
    }
}

/// `a=setup` takes each of its three values (RFC 4145 §4); the direction is the first
/// direction attribute, sendrecv when there is none (RFC 4566 §6).
#[test]
fn setup_and_direction_take_every_value() {
    for (v, setup) in [
        ("actpass", Setup::ActPass),
        ("active", Setup::Active),
        ("passive", Setup::Passive),
    ] {
        assert_eq!(Setup::parse(v), Some(setup));
        assert_eq!(Setup::parse(setup.as_str()), Some(setup));
    }
    assert_eq!(Setup::parse("holdconn"), None);
    let direction = |attrs: &str| {
        let body = format!("v=0\r\nc=IN IP4 198.51.100.7\r\nm=audio 5000 RTP/AVP 0\r\n{attrs}");
        let s = parse(body.as_bytes()).unwrap();
        Direction::of(s.media.first().unwrap())
    };
    assert_eq!(direction(""), Direction::SendRecv);
    assert_eq!(direction("a=recvonly\r\n"), Direction::RecvOnly);
    assert_eq!(direction("a=sendonly\r\n"), Direction::SendOnly);
    assert_eq!(direction("a=inactive\r\n"), Direction::Inactive);
    assert_eq!(
        direction("a=sendrecv\r\na=sendonly\r\n"),
        Direction::SendRecv
    );
    assert_eq!(
        direction("a=recvonly\r\na=sendrecv\r\n"),
        Direction::RecvOnly
    );
}

/// RFC 8122 §5: fingerprint and setup at session level count for a media description without
/// its own; the media level wins over the session level.
#[test]
fn dtls_parameters_fall_back_to_the_session_level() {
    let (a, b) = (Fingerprint([0x5a; 32]), Fingerprint([0x3c; 32]));
    let dtls = |session: &str, media: &str| {
        let body = format!(
            "v=0\r\nc=IN IP4 198.51.100.7\r\n{session}m=audio 5000 UDP/TLS/RTP/SAVP 0\r\n{media}"
        );
        let s = parse(body.as_bytes()).unwrap();
        dtls_of(&s, s.media.first().unwrap())
    };
    let fp = |f: Fingerprint| format!("a=fingerprint:{}\r\n", f.attribute());
    let at_session = dtls(&format!("{}a=setup:passive\r\n", fp(a)), "").unwrap();
    assert_eq!(
        (at_session.fingerprint, at_session.setup),
        (a, Setup::Passive)
    );
    let at_media = dtls(
        &format!("{}a=setup:passive\r\n", fp(a)),
        &format!("{}a=setup:actpass\r\n", fp(b)),
    )
    .unwrap();
    assert_eq!((at_media.fingerprint, at_media.setup), (b, Setup::ActPass));
    assert_eq!(dtls(&fp(a), "").unwrap().setup, Setup::Active);
    assert_eq!(dtls("a=setup:passive\r\n", ""), None);
}

/// RFC 4568 §9.1: the crypto tag has at most nine digits.
#[test]
fn crypto_tags_have_at_most_nine_digits() {
    let key = |tag: &str| {
        Key::parse(&format!(
            "{tag} AES_CM_128_HMAC_SHA1_80 inline:C62B/j2xrqnk18t4bxXthuGv/Lxc9DmYDG4mnAOK|2^31"
        ))
    };
    assert!(key("999999999").is_ok());
    assert!(key("1000000000").is_err());
}
