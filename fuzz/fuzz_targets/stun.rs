//! STUN and MS-TURN messages; the TURN client of RFC 8656 with a server's datagrams (STUN
//! answers, Data indications, ChannelData) and its parsers of nonces and algorithm lists.
#![no_main]
use commscraft_turn::{rfc8656, Credentials};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = commscraft_stun::Message::decode(data);
    let _ = commscraft_stun::verify_integrity(data, commscraft_stun::Integrity::Sha256(&[7; 32]));
    let _ = rfc8656::nonce_features(data);
    let _ = rfc8656::offers_sha256(data);
    let mut c = rfc8656::Client::new(
        Credentials {
            username: b"user".to_vec(),
            password: zeroize::Zeroizing::new(b"pass".to_vec()),
        },
        Box::new(|b: &mut [u8]| b.fill(1)),
    );
    let _ = c.start(0);
    let _ = c.on_packet(data, 1);
    let _ = c.on_tick(10_000);
});
