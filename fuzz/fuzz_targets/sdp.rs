//! SDP bodies of offers and answers (MS-SDPEXT): the parser and every entry point that takes a
//! peer's offer or answer – audio, video, screen sharing (video and RDP), file transfer.
//! The first byte picks the encryption policy, whether our own key is known and whether we
//! offer DTLS-SRTP; the rest is the SDP body.
#![no_main]
use commscraft_sdp::{
    file, screen, video, CandidateType, Direction, Dtls, Encryption, Fingerprint, Ice, Key,
    Local, Candidate, Setup, Transport,
};

/// Our side, as a call would have it (documentation addresses only).
fn local() -> Local {
    let address = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 5));
    Local {
        gcm: None,
        address,
        // Opus too, so the answer paths with it are fed.
        opus: true,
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
                priority: 2_130_706_431,
                address,
                port: 40000,
                kind: CandidateType::Host,
                related: None,
            }],
            ice2: true,
            lite: false,
            ipv6_in_candidate: false,
        }),
        direction: Direction::SendRecv,
        remote_candidates: Vec::new(),
        ssrtp: false,
        music_on_hold: false,
        dtls: None,
        sfu: Some(commscraft_sdp::AUDIO_LEVEL_ID),
        // SR-104: the answer paths with a=sframe are fuzzed too.
        sframe: true,
    }
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = commscraft_sdp::parse(data);
    let Some((&mode, body)) = data.split_first() else {
        return;
    };
    let policy = match mode % 4 {
        0 => Encryption::Required,
        1 => Encryption::Optional {
            allow_plaintext: false,
        },
        2 => Encryption::Optional {
            allow_plaintext: true,
        },
        _ => Encryption::Off,
    };
    let ours = Key::new(1, [7; 30]);
    let our_key = (mode & 4 != 0).then_some(&ours);
    let mut local = local();
    if mode & 8 != 0 {
        local.dtls = Some(Dtls {
            fingerprint: Fingerprint([0x5a; 32]),
            setup: Setup::ActPass,
        });
    }
    let _ = Fingerprint::parse(&String::from_utf8_lossy(body));
    let video_local = video::VideoLocal {
        codecs: vec![video::VideoCodec::Av1, video::VideoCodec::Vp9],
        media: local.clone(),
        ssrc_range: (1000, 1099),
    };
    let fresh = || Key::new(3, [9; 30]);

    // A peer's offer.
    let _ = commscraft_sdp::offer_ice(body);
    let _ = video::offered_video_codecs(body);
    let _ = video::why_no_video(body);
    let _ = commscraft_sdp::answer(body, &local, fresh(), policy);
    let _ = video::offered_video(body);
    let _ = video::offer_video_ice(body);
    let _ = video::answer_with_video(
        body,
        &local,
        fresh(),
        Some((&video_local, Key::new(4, [8; 30]))),
        policy,
    );
    let _ = screen::offered(body);
    let _ = screen::offered_rdp(body);
    let _ = screen::offer_ice(body);
    let _ = screen::offered_rdp_sharer(body);
    let _ = screen::offers_switch_to_rdp(body);
    let _ = screen::answer(body, &video_local, fresh(), policy);
    let _ = screen::answer_rdp(body, &local, fresh(), policy);
    let _ = screen::switch_answer(body, &local, policy);
    let _ = file::offered(body);
    let _ = file::answer(body, &local, fresh(), policy);

    // A peer's answer to our offer.
    let _ = commscraft_sdp::answer_to_offer(body, our_key, policy);
    let _ = video::video_answer_to_offer(body, our_key, policy);
    let _ = screen::rdp_answer_to_offer(body, our_key, policy);
    let _ = screen::rdp_viewer_answer(body, our_key, policy);
    let _ = file::answer_to_offer(body, our_key, policy);
});
