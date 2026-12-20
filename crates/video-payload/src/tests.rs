use super::*;

/// A VP9 key frame header octet (frame_marker 2, profile 0, show_existing 0, frame_type 0)
/// and a delta frame one (frame_type 1).
const VP9_KEY: u8 = 0b1000_0000;
const VP9_DELTA: u8 = 0b1000_0100;

fn vp9_frame(key: bool, len: usize, fill: u8) -> Vec<u8> {
    let mut f = vec![if key { VP9_KEY } else { VP9_DELTA }];
    f.extend(std::iter::repeat_n(fill, len - 1));
    f
}

/// An AV1 temporal unit as encoders write it: temporal delimiter, then (for a key frame) a
/// sequence header, then a frame OBU – all with size fields.
fn av1_tu(key: bool, frame_len: usize, fill: u8) -> Vec<u8> {
    let mut t = vec![0x12, 0x00];
    if key {
        t.extend([0x0a, 0x03, 0x00, 0x00, 0x00]);
    }
    t.push(0x32); // OBU_FRAME (6) with size field
    put_leb128(frame_len, &mut t);
    t.extend(std::iter::repeat_n(fill, frame_len));
    t
}

fn run(d: &mut Depacketizer, seq: &mut u16, ts: u32, packets: &[Packet]) -> Vec<Output> {
    let mut out = Vec::new();
    for p in packets {
        out.extend(d.push(*seq, ts, p.marker, &p.payload));
        *seq = seq.wrapping_add(1);
    }
    out
}

#[test]
fn vp9_round_trip_and_descriptor() {
    let mut p = Packetizer::new(Codec::Vp9, 200, 0x7ffe).unwrap();
    let key = vp9_frame(true, 1000, 1);
    let packets = p.packetize(&key, true).unwrap();
    assert_eq!(packets.len(), 6);
    // RFC 9628 Figure 3: I, B on the first; E and the marker on the last; 15-bit PID.
    assert_eq!(packets[0].payload[..3], [0x88, 0xff, 0xfe]);
    assert_eq!(packets[5].payload[0], 0x84);
    assert!(packets[5].marker && !packets[0].marker);
    let delta = p.packetize(&vp9_frame(false, 50, 2), false).unwrap();
    // P set, the next PID, then the wrap after 0x7fff.
    assert_eq!(delta[0].payload[..3], [0xcc, 0xff, 0xff]);
    let wrapped = p.packetize(&vp9_frame(false, 5, 2), false).unwrap();
    assert_eq!(wrapped[0].payload[..3], [0xcc, 0x80, 0x00]);
    let mut d = Depacketizer::new(Codec::Vp9);
    let mut seq = 65530;
    assert_eq!(
        run(&mut d, &mut seq, 0, &packets),
        vec![Output::Frame {
            data: key.clone(),
            key: true
        }]
    );
    assert_eq!(
        run(&mut d, &mut seq, 3000, &delta),
        vec![Output::Frame {
            data: vp9_frame(false, 50, 2),
            key: false
        }]
    );
    assert!(is_key(Codec::Vp9, &key) && !is_key(Codec::Vp9, &vp9_frame(false, 5, 0)));
    assert!(!is_key(Codec::Vp9, &[]) && !is_key(Codec::Vp9, &[0x00]));
}

/// Both descriptor modes with layer indices, reference indices and a scalability structure.
#[test]
fn vp9_descriptor_variants() {
    // Flexible, predicted, layers, two reference indices; 7-bit PID.
    let p = [0xfc, 0x05, 0x00, 0x03, 0x02, 0xaa, 0xbb];
    assert_eq!(vp9_descriptor(&p), Some((0xfc, &[0xaa, 0xbb][..])));
    // Non-flexible, key, layers (two octets), SS with Y and a PG of one picture with one
    // reference.
    let p = [
        0xaa, 0x80, 0x01, 0x00, 0x00, 0x18, 0x02, 0x80, 0x01, 0xe0, 0x01, 0x04, 0x01, 0xcc,
    ];
    assert_eq!(vp9_descriptor(&p), Some((0xaa, &[0xcc][..])));
    // Cut short anywhere: refused.
    for n in 0..p.len() - 1 {
        assert!(vp9_descriptor(&p[..n]).is_none() || n >= 13, "{n}");
    }
}

#[test]
fn av1_round_trip_with_fragments() {
    let mut p = Packetizer::new(Codec::Av1, 100, 0).unwrap();
    let key = av1_tu(true, 450, 7);
    let packets = p.packetize(&key, true).unwrap();
    assert!(packets.len() >= 5);
    // N on the first packet only; Y/Z on fragments; marker on the last.
    assert_eq!(packets[0].payload[0] & 0x08, 0x08);
    assert!(packets[1..].iter().all(|p| p.payload[0] & 0x08 == 0));
    assert!(packets.iter().any(|p| p.payload[0] & 0x40 != 0));
    assert!(packets.last().unwrap().marker);
    assert!(packets.iter().all(|p| p.payload.len() <= 100));
    let mut d = Depacketizer::new(Codec::Av1);
    let mut seq = 1;
    let out = run(&mut d, &mut seq, 0, &packets);
    // The temporal unit comes back in the low-overhead format.
    assert_eq!(
        out,
        vec![Output::Frame {
            data: key.clone(),
            key: true
        }]
    );
    assert!(is_key(Codec::Av1, &key) && !is_key(Codec::Av1, &av1_tu(false, 10, 0)));
    let delta = p.packetize(&av1_tu(false, 30, 9), false).unwrap();
    assert_eq!(delta.len(), 1);
    assert_eq!(
        run(&mut d, &mut seq, 3000, &delta),
        vec![Output::Frame {
            data: av1_tu(false, 30, 9),
            key: false
        }]
    );
}

/// W ≠ 0 (the last element without length) and OBUs sent with their size fields.
#[test]
fn av1_other_senders() {
    // W = 2: a sequence header with length, then a frame OBU to the end; N set.
    let payload = [0x28, 0x04, 0x08, 0x00, 0x00, 0x00, 0x30, 0xde, 0xad];
    let mut d = Depacketizer::new(Codec::Av1);
    let out = d.push(5, 0, true, &payload);
    assert_eq!(
        out,
        vec![Output::Frame {
            data: vec![0x12, 0x00, 0x0a, 0x03, 0x00, 0x00, 0x00, 0x32, 0x02, 0xde, 0xad],
            key: true
        }]
    );
    // An element with its own size field and a temporal delimiter (ignored).
    let payload = [0x00, 0x02, 0x12, 0x00, 0x04, 0x32, 0x02, 0x01, 0x02];
    assert_eq!(
        d.push(6, 3000, true, &payload),
        vec![Output::Frame {
            data: vec![0x12, 0x00, 0x32, 0x02, 0x01, 0x02],
            key: false
        }]
    );
}

/// A lost packet drops the frame, reports the loss once, and only a key frame starts again.
#[test]
fn loss_waits_for_a_key_frame() {
    for codec in [Codec::Vp9, Codec::Av1] {
        let frame = |key, n, f| match codec {
            Codec::Vp9 => vp9_frame(key, n, f),
            Codec::Av1 => av1_tu(key, n, f),
        };
        let mut p = Packetizer::new(codec, 120, 9).unwrap();
        let mut d = Depacketizer::new(codec);
        let mut seq = 100;
        let k = p.packetize(&frame(true, 300, 1), true).unwrap();
        assert_eq!(run(&mut d, &mut seq, 0, &k).len(), 1);
        let lossy = p.packetize(&frame(false, 300, 2), false).unwrap();
        assert!(lossy.len() >= 3);
        // The second packet never arrives: its sequence number is skipped.
        let mut out = run(&mut d, &mut seq, 3000, &lossy[..1]);
        seq = seq.wrapping_add(1);
        out.extend(run(&mut d, &mut seq, 3000, &lossy[2..]));
        assert_eq!(out, vec![Output::Lost], "{codec:?}");
        let next = p.packetize(&frame(false, 30, 3), false).unwrap();
        assert!(run(&mut d, &mut seq, 6000, &next).is_empty(), "{codec:?}");
        let k = p.packetize(&frame(true, 30, 4), true).unwrap();
        assert!(matches!(
            run(&mut d, &mut seq, 9000, &k)[..],
            [Output::Frame { key: true, .. }]
        ));
        // Old and repeated packets are ignored.
        assert!(d
            .push(seq.wrapping_sub(1), 9000, true, &k[0].payload)
            .is_empty());
    }
}

/// A stream joined in the middle asks for a key frame once.
#[test]
fn joined_in_the_middle() {
    let mut p = Packetizer::new(Codec::Vp9, 200, 0).unwrap();
    let mut d = Depacketizer::new(Codec::Vp9);
    let mut seq = 7;
    let delta = p.packetize(&vp9_frame(false, 20, 1), false).unwrap();
    assert_eq!(run(&mut d, &mut seq, 0, &delta), vec![Output::Lost]);
    assert!(run(&mut d, &mut seq, 3000, &delta).is_empty());
}

/// Hostile input: never a panic, never an oversized frame; leb128 bounds.
#[test]
fn hostile_payloads() {
    assert_eq!(leb128(&[0x80; 9]), None);
    assert_eq!(leb128(&[0xff, 0xff, 0xff, 0xff, 0x1f]), None);
    assert_eq!(
        leb128(&[0xff, 0xff, 0xff, 0xff, 0x0f]),
        Some((u32::MAX as usize, 5))
    );
    assert!(Packetizer::new(Codec::Av1, 10, 0).is_err());
    let mut p = Packetizer::new(Codec::Av1, 1200, 0).unwrap();
    assert!(p.packetize(&[0x80, 0x00], true).is_err(), "forbidden bit");
    assert!(
        p.packetize(&[0x32, 0x05, 0x01], true).is_err(),
        "size beyond the end"
    );
    for codec in [Codec::Vp9, Codec::Av1] {
        let mut d = Depacketizer::new(codec);
        let mut x: u32 = 0x1234_5678;
        for seq in 0..3000u16 {
            let len = (x % 40) as usize;
            let payload: Vec<u8> = (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    x as u8
                })
                .collect();
            for o in d.push(seq, u32::from(seq / 3), x & 1 == 0, &payload) {
                if let Output::Frame { data, .. } = o {
                    assert!(data.len() <= MAX_FRAME);
                }
            }
        }
        assert!(d.push(0, 0, true, &[]).len() <= 1);
    }
}
