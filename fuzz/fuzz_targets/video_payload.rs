//! VP9 and AV1 RTP payloads (depacketizer) and AV1 temporal units (packetizer, key-frame check).
#![no_main]
use commscraft_video_payload::{is_key, Codec, Depacketizer, Packetizer};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let codec = if sel & 1 == 0 { Codec::Vp9 } else { Codec::Av1 };
    // Packets: two length octets, flags (marker, timestamp step), then the payload.
    let mut d = Depacketizer::new(codec);
    let mut r = rest;
    let (mut seq, mut ts) = (u16::from(sel), 0u32);
    while let [a, b, flags, tail @ ..] = r {
        let n = (usize::from(*a) << 8 | usize::from(*b)).min(tail.len());
        let (payload, after) = tail.split_at(n);
        // Next, repeated, or one skipped.
        seq = seq.wrapping_add(match flags >> 6 {
            3 => 0,
            2 => 2,
            _ => 1,
        });
        ts = ts.wrapping_add(u32::from(flags & 0x0f) * 3000);
        let _ = d.push(seq, ts, flags & 0x10 != 0, payload);
        r = after;
    }
    let _ = is_key(codec, rest);
    if let Ok(mut p) = Packetizer::new(codec, 64 + usize::from(sel >> 1), 0) {
        let _ = p.packetize(rest, sel & 2 != 0);
    }
});
