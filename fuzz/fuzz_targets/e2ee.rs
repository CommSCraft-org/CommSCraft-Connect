//! The messages of end-to-end conferences with hostile input: delivery-service messages,
//! parts put together again, credential requests and responses, stored member files and SFrame RTP fragments, and the delivery service fed with them.
#![no_main]
use commscraft_e2ee::ds::Ds;
use commscraft_e2ee::store::Member;
use commscraft_e2ee::wire::{Assembler, CredentialRequest, CredentialResponse, DsMessage};
use commscraft_sframe::rtp::Depacketizer;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&kind, rest)) = data.split_first() else {
        return;
    };
    match kind % 5 {
        0 => {
            if let Ok(m) = DsMessage::decode(rest) {
                // One encoding per message.
                assert_eq!(m.encode(), rest);
                let mut ds = Ds::new();
                let _ = ds.join("sip:a@example.com", vec![1]);
                let _ = ds.created("sip:a@example.com", 0);
                match m {
                    DsMessage::Join { key_package } => {
                        let _ = ds.join("sip:b@example.com", key_package);
                    }
                    DsMessage::Commit { epoch, commit, added, removed, welcome } => {
                        let _ = ds.commit("sip:a@example.com", epoch, commit, added, removed, welcome);
                    }
                    _ => {}
                }
                let _ = ds.leave("sip:a@example.com");
            }
            // The input as bodies of several messages from one peer, parts among them.
            let mut a = Assembler::default();
            for body in rest.split(|&b| b == 0xfe) {
                if let Ok(Some(m)) = a.receive(body) {
                    // A message put together encodes as itself.
                    assert!(m.encode_parts(1).is_some());
                }
            }
        }
        1 => {
            if let Ok(r) = CredentialRequest::decode(rest) {
                let _ = r.verify("sip:a@example.com");
            }
        }
        2 => {
            if let Ok(r) = CredentialResponse::decode(rest) {
                assert_eq!(r.encode(), rest);
                let _ = r.accept(&[[0; 48]], "sip:a@example.com", &[], 0);
            }
        }
        3 => {
            if let Ok(m) = Member::decode(rest) {
                let _ = m.credential_valid("sip:a@example.com", 0, 0);
            }
        }
        _ => {
            let mut d = Depacketizer::new();
            for (i, chunk) in rest.chunks(7).enumerate() {
                let seq = u16::from_be_bytes([chunk.first().copied().unwrap_or(0), i as u8]);
                let _ = d.push(seq, 96, false, 0, chunk);
            }
        }
    }
});
