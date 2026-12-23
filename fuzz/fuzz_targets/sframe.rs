//! SFrame (RFC 9605) with hostile frames: header parsing, decryption under fixed keys and the
//! MLS key layout of §5.2, including KIDs a sender never used.
#![no_main]
use commscraft_sframe::mls::MlsSframe;
use commscraft_sframe::{Context, Header};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&kind, rest)) = data.split_first() else {
        return;
    };
    match kind % 3 {
        0 => {
            if let Ok((header, len)) = Header::parse(rest) {
                let mut out = Vec::new();
                header.encode(&mut out);
                // One encoding per header: re-encoding gives the parsed bytes back.
                assert_eq!(Some(&out[..]), rest.get(..len));
            }
        }
        1 => {
            let mut c = Context::new();
            for kid in 0..4 {
                let _ = c.add_decrypt_key(kid, &[kid as u8; 32]);
            }
            let _ = c.add_decrypt_key(0x1234_5678, &[9; 32]);
            let _ = c.decrypt(b"metadata", rest);
            let _ = c.decrypt(b"", rest);
        }
        _ => {
            let Ok(mut m) = MlsSframe::new(u32::from(kind >> 4).max(1)) else {
                return;
            };
            let _ = m.add_epoch(3, &[5; 32], 5, 1);
            for chunk in rest.chunks(64) {
                let _ = m.decrypt(b"", chunk);
            }
            let _ = m.encrypt(u64::from(kind), b"", rest);
        }
    }
});
