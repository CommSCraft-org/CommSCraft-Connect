#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::*;

const USER: &[u8] = b"relayuser";
const PASS: &[u8] = b"relaypass";
const REALM: &[u8] = b"cslab.example.test";
/// "obMatJos2" + base64 of 0x000001 (Password algorithms) + random part.
const NONCE: &[u8] = b"obMatJos2AAABr4nd0mN0nce";

fn client() -> Client {
    let mut n = 0u8;
    Client::new(
        Credentials {
            username: USER.to_vec(),
            password: Zeroizing::new(PASS.to_vec()),
        },
        Box::new(move |b: &mut [u8]| {
            for x in b.iter_mut() {
                n = n.wrapping_add(1);
                *x = n;
            }
        }),
    )
}

fn key() -> [u8; 32] {
    stun::long_term_key_sha256(USER, REALM, PASS)
}

fn algorithms() -> Vec<u8> {
    vec![0, 2, 0, 0]
}

/// The server's 401 for a request.
fn challenge(req: &[u8], nonce: &[u8], algs: Option<Vec<u8>>, code: u16) -> Vec<u8> {
    let r = Message::decode(req).unwrap();
    let mut m = Message::new(r.kind | 0x0110, r.transaction);
    m.push(stun::ERROR_CODE, stun::encode_error(code, "Unauthorized"));
    m.push(stun::REALM, REALM.to_vec());
    m.push(stun::NONCE, nonce.to_vec());
    if let Some(a) = algs {
        m.push(stun::PASSWORD_ALGORITHMS, a);
    }
    m.encode().unwrap()
}

/// An authenticated success response with `attrs` (built for the transaction ID).
fn success(req: &[u8], attrs: impl FnOnce(&[u8; 16]) -> Vec<(u16, Vec<u8>)>, k: &[u8]) -> Vec<u8> {
    let r = Message::decode(req).unwrap();
    let mut m = Message::new(r.kind | 0x0100, r.transaction);
    for (t, v) in attrs(&r.transaction) {
        m.push(t, v);
    }
    stun::with_integrity(m.encode().unwrap(), Integrity::Sha256(k)).unwrap()
}

fn relayed() -> SocketAddr {
    "192.0.2.10:50000".parse().unwrap()
}

fn allocated(c: &mut Client) {
    let first = c.start(0).unwrap();
    let m = Message::decode(&first).unwrap();
    assert_eq!(m.get(stun::REQUESTED_TRANSPORT), Some(&[17, 0, 0, 0][..]));
    assert!(m.get(stun::MESSAGE_INTEGRITY_SHA256).is_none());
    let (w, e) = c.on_packet(&challenge(&first, NONCE, Some(algorithms()), 401), 10);
    assert!(e.is_empty());
    let second = &w[0];
    // The server verifies the authenticated Allocate with the SHA-256 key.
    assert_eq!(
        stun::verify_integrity(second, Integrity::Sha256(&key())),
        Ok(())
    );
    assert_eq!(stun::verify_fingerprint(second), Ok(()));
    let m2 = Message::decode(second).unwrap();
    assert_eq!(m2.get(stun::PASSWORD_ALGORITHM), Some(&[0, 2, 0, 0][..]));
    assert_eq!(m2.get(stun::PASSWORD_ALGORITHMS), Some(&algorithms()[..]));
    assert!(m2.get(stun::MESSAGE_INTEGRITY).is_none(), "never SHA-1");
    let ok = success(
        second,
        |t| {
            vec![
                (
                    stun::XOR_RELAYED_ADDRESS,
                    stun::encode_xor_address(relayed(), t),
                ),
                (
                    stun::XOR_MAPPED_ADDRESS,
                    stun::encode_xor_address("198.51.100.7:4000".parse().unwrap(), t),
                ),
                (stun::LIFETIME, 600u32.to_be_bytes().to_vec()),
            ]
        },
        &key(),
    );
    let (_, e) = c.on_packet(&ok, 20);
    assert_eq!(
        e,
        vec![Event::Allocated {
            relayed: relayed(),
            alternate: None,
            reflexive: Some("198.51.100.7:4000".parse().unwrap()),
            lifetime: 600
        }]
    );
}

/// SR-86: Allocate with the SHA-256 challenge, permissions, Send/Data indications, a channel to
/// the active destination, refreshes and the deletion follow RFC 8656.
#[test]
fn allocation_permissions_channels_and_refresh() {
    let mut c = client();
    allocated(&mut c);
    let peer: SocketAddr = "203.0.113.5:6000".parse().unwrap();
    // First data to a peer: CreatePermission, then the Send indication.
    let w = c.send(peer, b"check");
    assert_eq!(w.len(), 2);
    let perm = Message::decode(&w[0]).unwrap();
    assert_eq!(perm.kind, CREATE_PERMISSION);
    assert_eq!(
        stun::decode_xor_address(perm.get(stun::XOR_PEER_ADDRESS).unwrap(), &perm.transaction),
        Ok(peer)
    );
    let ind = Message::decode(&w[1]).unwrap();
    assert_eq!(ind.kind, SEND_INDICATION);
    assert_eq!(ind.get(stun::DATA), Some(&b"check"[..]));
    assert!(ind.get(stun::MESSAGE_INTEGRITY_SHA256).is_none());
    // Further data: no second permission request.
    assert_eq!(c.send(peer, b"again").len(), 1);
    let (_, e) = c.on_packet(&success(&w[0], |_| vec![], &key()), 40);
    assert!(e.is_empty());
    // Data indications: from the permitted peer only.
    let data_from = |from: SocketAddr| {
        let mut m = Message::new(DATA_INDICATION, Message::rfc5389_transaction([7; 12]));
        m.push(
            stun::XOR_PEER_ADDRESS,
            stun::encode_xor_address(from, &m.transaction),
        );
        m.push(stun::DATA, b"answer".to_vec());
        m.encode().unwrap()
    };
    let (_, e) = c.on_packet(&data_from(peer), 50);
    assert_eq!(
        e,
        vec![Event::Data {
            from: Some(peer),
            data: b"answer".to_vec()
        }]
    );
    let (_, e) = c.on_packet(&data_from("203.0.113.99:6000".parse().unwrap()), 51);
    assert!(e.is_empty(), "no permission, no data");
    // The active destination: ChannelBind 0x4000, then ChannelData both ways.
    assert!(c.send_raw(b"x").is_none(), "no channel before the binding");
    let bind = c.set_active(peer, 60).unwrap();
    let bm = Message::decode(&bind).unwrap();
    assert_eq!(bm.kind, CHANNEL_BIND);
    assert_eq!(bm.get(stun::CHANNEL_NUMBER), Some(&[0x40, 0, 0, 0][..]));
    let (_, e) = c.on_packet(&success(&bind, |_| vec![], &key()), 70);
    assert_eq!(e, vec![Event::ActiveDestination(peer)]);
    assert_eq!(c.send_raw(b"media").unwrap(), b"\x40\x00\x00\x05media");
    assert_eq!(
        c.send(peer, b"media"),
        vec![b"\x40\x00\x00\x05media".to_vec()]
    );
    let (_, e) = c.on_packet(b"\x40\x00\x00\x03abc", 72);
    assert_eq!(
        e,
        vec![Event::Data {
            from: Some(peer),
            data: b"abc".to_vec()
        }]
    );
    let (_, e) = c.on_packet(b"\x40\x01\x00\x03abc", 73);
    assert!(e.is_empty(), "unknown channel");
    let (_, e) = c.on_packet(b"\x40\x00\x00\x09abc", 74);
    assert!(e.is_empty(), "short ChannelData");
    // Refresh at 3/4 of 600 s, the permission after 240 s, the channel after 480 s.
    let (w, _) = c.on_tick(240_100);
    let kinds: Vec<u16> = w.iter().map(|x| Message::decode(x).unwrap().kind).collect();
    assert!(kinds.contains(&CREATE_PERMISSION), "{kinds:x?}");
    // The refresh names the full peer address (a server refuses port 0 like any bad peer).
    for x in &w {
        let m = Message::decode(x).unwrap();
        if m.kind == CREATE_PERMISSION {
            let a = m.get(stun::XOR_PEER_ADDRESS).unwrap();
            assert_eq!(stun::decode_xor_address(a, &m.transaction), Ok(peer));
        }
    }
    for x in &w {
        c.on_packet(&success(x, |_| vec![], &key()), 240_200);
    }
    let (w, _) = c.on_tick(450_100);
    let kinds: Vec<u16> = w.iter().map(|x| Message::decode(x).unwrap().kind).collect();
    assert!(kinds.contains(&REFRESH), "{kinds:x?}");
    for x in &w {
        let ok = success(
            x,
            |_| vec![(stun::LIFETIME, 600u32.to_be_bytes().to_vec())],
            &key(),
        );
        c.on_packet(&ok, 450_200);
    }
    let (w, _) = c.on_tick(480_100);
    let kinds: Vec<u16> = w.iter().map(|x| Message::decode(x).unwrap().kind).collect();
    assert!(kinds.contains(&CHANNEL_BIND), "{kinds:x?}");
    // Delete: Refresh with LIFETIME 0.
    let close = Message::decode(&c.close(500_000).unwrap()).unwrap();
    assert_eq!(close.kind, REFRESH);
    assert_eq!(close.get(stun::LIFETIME), Some(&[0, 0, 0, 0][..]));
}

/// SR-86: no MD5 and no SHA-1 – a challenge without the nonce cookie, without the Password
/// algorithms feature or without SHA-256 among the algorithms ends the allocation.
#[test]
fn bid_down_is_refused() {
    for (nonce, algs) in [
        (&b"plainnonce12345"[..], Some(algorithms())),
        (&b"obMatJos2AAAAr4nd0m"[..], Some(algorithms())),
        (NONCE, None),
        (NONCE, Some(vec![0, 1, 0, 0])),
        (&b"obMatJos2!!!!x"[..], Some(algorithms())),
    ] {
        let mut c = client();
        let first = c.start(0).unwrap();
        let (w, e) = c.on_packet(&challenge(&first, nonce, algs.clone(), 401), 10);
        assert!(w.is_empty());
        assert_eq!(
            e,
            vec![Event::Failed(401)],
            "{:?}",
            String::from_utf8_lossy(nonce)
        );
    }
    // MD5 listed first, SHA-256 second: SHA-256 is used.
    let mut c = client();
    let first = c.start(0).unwrap();
    let (w, _) = c.on_packet(
        &challenge(&first, NONCE, Some(vec![0, 1, 0, 0, 0, 2, 0, 0]), 401),
        10,
    );
    assert_eq!(
        stun::verify_integrity(&w[0], Integrity::Sha256(&key())),
        Ok(())
    );
}

/// SR-86: answers that do not verify are ignored (an attacker cannot end or fake the
/// allocation); 438 renews the nonce; at most three challenges; retransmissions end in a timeout.
#[test]
fn unauthenticated_answers_and_timeouts() {
    let mut c = client();
    let first = c.start(0).unwrap();
    let (w, _) = c.on_packet(&challenge(&first, NONCE, Some(algorithms()), 401), 10);
    let second = w[0].clone();
    // A success signed with another key, an unsigned error: both ignored.
    let other = stun::long_term_key_sha256(USER, REALM, b"wrong");
    let fake = success(
        &second,
        |t| {
            vec![(
                stun::XOR_RELAYED_ADDRESS,
                stun::encode_xor_address(relayed(), t),
            )]
        },
        &other,
    );
    assert!(c.on_packet(&fake, 20).1.is_empty());
    let r = Message::decode(&second).unwrap();
    let mut err = Message::new(ALLOCATE_ERROR, r.transaction);
    err.push(stun::ERROR_CODE, stun::encode_error(486, "quota"));
    assert!(c.on_packet(&err.encode().unwrap(), 21).1.is_empty());
    assert!(c.relayed().is_none());
    // 438: the same request with the new nonce.
    let (w, e) = c.on_packet(&challenge(&second, b"obMatJos2AAABn3wn0nce", None, 438), 30);
    assert!(e.is_empty());
    let third = Message::decode(&w[0]).unwrap();
    assert_eq!(third.get(stun::NONCE), Some(&b"obMatJos2AAABn3wn0nce"[..]));
    assert_eq!(
        stun::verify_integrity(&w[0], Integrity::Sha256(&key())),
        Ok(())
    );
    // Two more challenges are too many.
    let (w, _) = c.on_packet(&challenge(&w[0], NONCE, Some(algorithms()), 401), 40);
    let (w2, e) = c.on_packet(&challenge(&w[0], NONCE, Some(algorithms()), 401), 50);
    assert!(w2.is_empty());
    assert_eq!(e, vec![Event::Failed(401)]);
    // Retransmissions: 500 ms doubled, 7 transmissions, then the timeout.
    let mut c = client();
    c.start(0).unwrap();
    let mut sent = 1;
    let mut now = 0;
    let mut failed = false;
    while now < 100_000 && !failed {
        now += 100;
        let (w, e) = c.on_tick(now);
        sent += w.len();
        failed = e.contains(&Event::Failed(0));
    }
    assert!(failed);
    assert_eq!(sent, 7);
    // Garbage and legacy messages are malformed.
    assert_eq!(c.on_packet(b"\x00\x01\x00", 1).1, vec![Event::Malformed]);
}

#[test]
fn nonce_features_and_algorithm_lists() {
    assert_eq!(nonce_features(b"obMatJos2AAABxyz"), Some(1));
    assert_eq!(nonce_features(b"obMatJos2AAAC"), Some(2));
    assert_eq!(nonce_features(b"obMatJos2AA"), None);
    assert_eq!(nonce_features(b"xbMatJos2AAAB"), None);
    assert!(offers_sha256(&[0, 2, 0, 0]));
    assert!(offers_sha256(&[0, 1, 0, 1, 9, 0, 0, 0, 0, 2, 0, 0]));
    assert!(!offers_sha256(&[0, 1, 0, 0]));
    assert!(!offers_sha256(&[0, 2]));
    assert!(!offers_sha256(&[0, 1, 0xff, 0xff, 0, 2, 0, 0]));
    assert!(is_channel_data(&[0x40, 0]) && is_channel_data(&[0x7f]));
    assert!(!is_channel_data(&[0x00]) && !is_channel_data(&[0x80]) && !is_channel_data(&[]));
}

/// SR-86: over a TLS stream (§3.1) ChannelData is padded to four (§12.5), requests are not
/// retransmitted and end after Ti = 39.5 s (RFC 8489 §6.2.2).
#[test]
fn stream_mode_pads_and_does_not_retransmit() {
    let mut c = client();
    c.set_stream();
    assert!(c.is_stream());
    let first = c.start(0).unwrap();
    // No retransmission over a stream, however long the answer takes …
    let (w, e) = c.on_tick(30_000);
    assert!(w.is_empty() && e.is_empty());
    // … and the transaction ends after 39.5 s.
    let (w, e) = c.on_tick(39_500);
    assert!(w.is_empty());
    assert_eq!(e, vec![Event::Failed(0)]);
    assert_eq!(frame_len(&first), Frame::Len(first.len()));

    let mut c = client();
    c.set_stream();
    allocated(&mut c);
    let peer: SocketAddr = "203.0.113.5:6000".parse().unwrap();
    let bind = c.set_active(peer, 100).unwrap();
    let (_, e) = c.on_packet(&success(&bind, |_| vec![], &key()), 110);
    assert_eq!(e, vec![Event::ActiveDestination(peer)]);
    // Five bytes of data: 4 + 5 = 9, padded to 12; the length field says 5.
    let w = c.send_raw(b"hello").unwrap();
    assert_eq!(w.len(), 12);
    assert_eq!(&w[..4], &[0x40, 0x00, 0x00, 0x05]);
    assert_eq!(&w[9..], &[0, 0, 0]);
    assert_eq!(frame_len(&w), Frame::Len(12));
    // Padded ChannelData from the server is taken as well.
    let (_, e) = c.on_packet(&w, 120);
    assert_eq!(
        e,
        vec![Event::Data {
            from: Some(peer),
            data: b"hello".to_vec()
        }]
    );
}

/// SR-86: the stream is cut only into STUN and ChannelData messages; anything else ends it.
#[test]
fn stream_framing_is_strict() {
    assert_eq!(frame_len(&[]), Frame::Incomplete);
    assert_eq!(frame_len(&[0x00, 0x01, 0x00]), Frame::Incomplete);
    // STUN: 20 bytes of header plus the length.
    let mut stun = vec![0x00, 0x01, 0x00, 0x08];
    stun.resize(27, 0);
    assert_eq!(frame_len(&stun), Frame::Incomplete);
    stun.push(0);
    assert_eq!(frame_len(&stun), Frame::Len(28));
    stun.extend_from_slice(&[0x40, 0x00]);
    assert_eq!(frame_len(&stun), Frame::Len(28), "only the first message");
    // A STUN length that is not a multiple of four (RFC 8489 §6.3).
    assert_eq!(frame_len(&[0x00, 0x01, 0x00, 0x05]), Frame::Invalid);
    // ChannelData: padded to four; channels outside 0x4000–0x4FFF are refused.
    assert_eq!(
        frame_len(&[0x40, 0x00, 0x00, 0x01, 0xAA]),
        Frame::Incomplete
    );
    assert_eq!(
        frame_len(&[0x40, 0x00, 0x00, 0x01, 0xAA, 0, 0, 0]),
        Frame::Len(8)
    );
    assert_eq!(frame_len(&[0x50, 0x00, 0x00, 0x00]), Frame::Invalid);
    // The first bits 10 and 11 are neither form.
    assert_eq!(frame_len(&[0x80, 0x00, 0x00, 0x00]), Frame::Invalid);
    assert_eq!(frame_len(&[0xC0, 0x00, 0x00, 0x00]), Frame::Invalid);
    // The largest messages stay bounded by the 16-bit length.
    assert_eq!(frame_len(&[0x4F, 0xFF, 0xFF, 0xFF]), Frame::Incomplete);
}
