use super::*;

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    hex(s).try_into().unwrap()
}

/// RFC 3711 appendix B.3 (IE-09).
#[test]
fn rfc3711_b3_key_derivation() {
    let key: [u8; 16] = arr("E1F97A0D3E018BE0D64FA32C06DE4139");
    let salt: [u8; 14] = arr("0EC675AD498AFEEBB6960B3AABE6");
    let k = SessionKeys::derive(&key, &salt, false);
    assert_eq!(
        k.encryption.to_vec(),
        hex("C61E7A93744F39EE10734AFE3FF7A087")
    );
    assert_eq!(k.salt.to_vec(), hex("30CBBC08863D8C85D49DB34A9AE1"));
    assert_eq!(
        k.authentication.to_vec(),
        hex("CEBE321F6FF7716B6FD4AB49AF256A156D38BAA4")
    );
}

const MASTER_KEY: &str = "CB4A3C93F3D587ABA1AB0BDF8C6AA0FB";
const MASTER_SALT: &str = "53EF4F4594296D0EB286D9CC96E4";

/// [MS-SSRTP] §4.1, p. 18.
#[test]
fn ssrtp_key_derivation() {
    let rtp = SessionKeys::derive(&arr(MASTER_KEY), &arr(MASTER_SALT), false);
    assert_eq!(
        rtp.encryption.to_vec(),
        hex("C3FCC67BFBF17CFA2DC69F4B4CFC59CD")
    );
    assert_eq!(
        rtp.authentication.to_vec(),
        hex("23B8B2D911CF8C6416F4AAB94083E0CC32615694")
    );
    assert_eq!(rtp.salt.to_vec(), hex("929B3AD0FDB565FDBEAA50412C8D"));
    let rtcp = SessionKeys::derive(&arr(MASTER_KEY), &arr(MASTER_SALT), true);
    assert_eq!(
        rtcp.encryption.to_vec(),
        hex("122E3C94A0D945242AF0B79C6EDCE0BB")
    );
    assert_eq!(
        rtcp.authentication.to_vec(),
        hex("999BDAC078DBC12E7677AD05B9B2B54CBFDCBAA6")
    );
    assert_eq!(rtcp.salt.to_vec(), hex("839D270762975E43F6351493434E"));
}

const PAYLOAD: &str = "3F68B92587D38C18D22AFA3FCF30B63098BDB1213F30F91054911E0521EE3A8EE386794C5B5F
D4B9A6477719F27937B6A0C7E8221250A57C5A42E8A99565F7559F21998F2555003F4677DB4AFCD3
59738B51D538B4BE1780CC618E686E9862343F0C65D5A86C334B1915B48D99FCAD8E39E9C8F9BD6
915FD7CBBFFD94A73F373615C5CC8C827B2E4C33EEB492D38";

const ENCRYPTED: &str =
    "C1D49FFD5B845AAC755FCE604A2B9225D672DDB5A3C4664447F3D39D841B6C84373437FAED0
11C30AD1D91FB9CC7CF1796A97D99886EBB694E6C050ED100073D2526C9FC56AB08555B3A1A2589
D1491D0402EB79C1C1C6E439C815B4AB83421F57293008B70AB296DAFFD7E6E2E67E6A93FF89FE8C
DE14C49FBAB13E233793B1934AA8A5BDBC3BD6B0A91D520EC9";

/// [MS-SSRTP] §4.2, pp. 18–19.
#[test]
fn ssrtp_packet_transform() {
    let keys = SessionKeys::derive(&arr(MASTER_KEY), &arr(MASTER_SALT), false);
    let header = hex("80728001AE773346DE1A3236");
    let payload = hex(PAYLOAD);
    assert_eq!(payload.len(), 142);
    let out = ssrtp_protect(&keys, &header, &payload, 0x5E1A_3236_8001, 2).unwrap();
    assert_eq!(out.encrypted_payload, hex(ENCRYPTED));
    let mut expected_block = hex(ENCRYPTED);
    expected_block.extend(hex("5E1A32368001"));
    expected_block.resize(192, 0);
    expected_block.extend(hex("80728001AE773346DE1A3236"));
    expected_block.extend(hex("00000002"));
    assert_eq!(out.authenticated_block.len(), 208);
    assert_eq!(out.authenticated_block, expected_block);
    assert_eq!(out.tag.to_vec(), hex("2FA5BAC13AC58423BE4A"));
}

#[test]
fn rejects_malformed_input() {
    let keys = SessionKeys::derive(&[0; 16], &[0; 14], false);
    assert_eq!(
        ssrtp_protect(&keys, &[0x80], &[], 0, 0),
        Err(SrtpError::MalformedHeader)
    );
    let header_with_missing_csrc = hex("81728001AE773346DE1A3236");
    assert_eq!(
        ssrtp_protect(&keys, &header_with_missing_csrc, &[], 0, 0),
        Err(SrtpError::MalformedHeader)
    );
    assert_eq!(
        ssrtp_protect(&keys, &hex("80728001AE773346DE1A3236"), &[], MAX_ESN + 1, 0),
        Err(SrtpError::EsnOutOfRange)
    );
}

/// RFC 3711 appendix B.2: AES-CM key stream at the start and around the 2^16 block boundary.
#[test]
fn rfc3711_b2_aes_cm_keystream() {
    let key: [u8; 16] = arr("2B7E151628AED2A6ABF7158809CF4F3C");
    let iv = u128::from_be_bytes(arr("F0F1F2F3F4F5F6F7F8F9FAFBFCFD0000"));
    let mut ks = vec![0u8; 65282 * 16];
    aes_cm(&key, iv, &mut ks);
    assert_eq!(&ks[..48], hex("E03EAD0935C95E80E166B16DD92B4EB4 D23513162B02D0F72A43A2FE4A5F97AB 41E95B3BB0A2E8DD477901E4FCA894C0"));
    let block = |n: usize| ks[n * 16..n * 16 + 16].to_vec();
    assert_eq!(block(0xfeff), hex("EC8CDF7398607CB0F2D21675EA9EA1E4"));
    assert_eq!(block(0xff00), hex("362B7C3C6773516318A077D7FC5073AE"));
    assert_eq!(block(0xff01), hex("6A2CC3787889374FBEB4C81B17BA6C44"));
}

/// Secondary reference (libsrtp v2.6.0 `test/srtp_driver.c`, `srtp_validate()`, data only):
/// RFC 3711 B.3 master key/salt, SSRC 0xCAFEBABE, no MKI, first SRTCP index 1.
#[test]
fn libsrtp_reference_packets() {
    let key: [u8; 16] = arr("E1F97A0D3E018BE0D64FA32C06DE4139");
    let salt: [u8; 14] = arr("0EC675AD498AFEEBB6960B3AABE6");
    let rtp = hex("800F1234DECAFBADCAFEBABE ABABABABABABABABABABABABABABABAB");
    let srtp =
        hex("800F1234DECAFBADCAFEBABE 4E55DC4CE79978D88CA4D215949D2402 B78D6ACC99EA179B8DBB");
    let mut tx = Context::new(&key, &salt, None);
    assert_eq!(tx.protect_rtp(&rtp).unwrap(), srtp);
    let mut rx = Context::new(&key, &salt, None);
    assert_eq!(rx.unprotect_rtp(&srtp).unwrap(), rtp);
    assert_eq!(rx.unprotect_rtp(&srtp), Err(SrtpError::Replay));

    let rtcp = hex("81C8000BCAFEBABE ABABABABABABABABABABABABABABABAB");
    let srtcp =
        hex("81C8000BCAFEBABE 7128035BE487B9BDBEF89041F977A5A8 80000001 993E08CD54D6C1230798");
    tx.set_rtcp_index(1);
    assert_eq!(tx.protect_rtcp(&rtcp).unwrap(), srtcp);
    assert_eq!(rx.unprotect_rtcp(&srtcp).unwrap(), rtcp);
    assert_eq!(rx.unprotect_rtcp(&srtcp), Err(SrtpError::Replay));
    assert_eq!(rx.failures, 2);
}

fn rtp_packet(seq: u16, ssrc: u32, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0x80, 9];
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(&u32::from(seq).wrapping_mul(160).to_be_bytes());
    p.extend_from_slice(&ssrc.to_be_bytes());
    p.extend_from_slice(payload);
    p
}

/// MS-SRTP profile: one-byte MKI (SR-03), tampering, wrong MKI, out-of-order inside the window,
/// too old packets, ROC rollover across sequence number 65535 → 0.
#[test]
fn profile_replay_and_rollover() {
    let key = [7u8; 16];
    let salt = [9u8; 14];
    let mut tx = Context::new(&key, &salt, Some(1));
    let mut rx = Context::new(&key, &salt, Some(1));
    let seqs: Vec<u16> = (65500..=65535).chain(0..40).collect();
    let packets: Vec<Vec<u8>> = seqs
        .iter()
        .map(|&s| {
            tx.protect_rtp(&rtp_packet(s, 0x1234, &[s as u8; 160]))
                .unwrap()
        })
        .collect();
    assert_eq!(packets[0].len(), 12 + 160 + 1 + 10);
    // Deliver with some reordering.
    let mut order: Vec<usize> = (0..packets.len()).collect();
    order.swap(10, 12);
    order.swap(40, 37);
    for &k in &order {
        let p = rx.unprotect_rtp(&packets[k]).unwrap();
        assert_eq!(p, rtp_packet(seqs[k], 0x1234, &[seqs[k] as u8; 160]));
    }
    // After the wrap the ROC is 1: a replay of the first packet (index 65500) is too old.
    assert_eq!(rx.unprotect_rtp(&packets[0]), Err(SrtpError::Replay));
    // Tampered payload, tag or MKI.
    let mut bad = tx.protect_rtp(&rtp_packet(40, 0x1234, &[1; 20])).unwrap();
    bad[15] ^= 1;
    assert_eq!(rx.unprotect_rtp(&bad), Err(SrtpError::Authentication));
    let mut bad = tx.protect_rtp(&rtp_packet(41, 0x1234, &[1; 20])).unwrap();
    let mki_at = bad.len() - 11;
    bad[mki_at] = 2;
    assert_eq!(rx.unprotect_rtp(&bad), Err(SrtpError::UnknownMki));
    assert_eq!(
        rx.unprotect_rtp(&[0x80, 0, 0]),
        Err(SrtpError::MalformedHeader)
    );
    // A different key never authenticates.
    let mut other = Context::new(&[8u8; 16], &salt, Some(1));
    let foreign = other
        .protect_rtp(&rtp_packet(42, 0x1234, &[1; 20]))
        .unwrap();
    assert_eq!(rx.unprotect_rtp(&foreign), Err(SrtpError::Authentication));
    // SRTCP with MKI, index shared by all streams.
    let mut rtcp = vec![0x80, 201, 0, 1];
    rtcp.extend_from_slice(&0x1234u32.to_be_bytes());
    let a = tx.protect_rtcp(&rtcp).unwrap();
    let b = tx.protect_rtcp(&rtcp).unwrap();
    assert_ne!(a, b);
    assert_eq!(rx.unprotect_rtcp(&b).unwrap(), rtcp);
    assert_eq!(
        rx.unprotect_rtcp(&a).unwrap(),
        rtcp,
        "older index inside the window"
    );
}

#[test]
fn bounded_number_of_streams() {
    let mut tx = Context::new(&[1; 16], &[2; 14], Some(0));
    let mut rx = Context::new(&[1; 16], &[2; 14], Some(0));
    for ssrc in 0..MAX_STREAMS as u32 {
        let p = tx.protect_rtp(&rtp_packet(1, ssrc, &[0; 4])).unwrap();
        rx.unprotect_rtp(&p).unwrap();
    }
    let extra = tx.protect_rtp(&rtp_packet(1, 999, &[0; 4]));
    assert_eq!(extra, Err(SrtpError::TooManyStreams));
}

/// One SSRTP wire packet (§2.2.1): header ‖ encrypted payload ‖ ESN ‖ MKI ‖ tag, built with the
/// transform that reproduces the §4.2 vector.
fn ssrtp_wire(header: &[u8], payload: &[u8], esn: u64, roc: u32) -> Vec<u8> {
    let keys = SessionKeys::derive(&arr(MASTER_KEY), &arr(MASTER_SALT), false);
    let p = ssrtp_protect(&keys, header, payload, esn, roc).unwrap();
    let mut w = header.to_vec();
    w.extend(p.encrypted_payload);
    w.extend(&esn.to_be_bytes()[2..]);
    w.push(1);
    w.extend(p.tag);
    w
}

/// [MS-SSRTP] §3.1.5.1.3.2 (SS-06): receive, then refuse tampering, replay, a wrong MKI and a
/// header extension; ESN, MKI and tag are removed.
#[test]
fn ssrtp_receive() {
    let mut rx = Context::new(&arr(MASTER_KEY), &arr(MASTER_SALT), Some(1));
    let header = hex("80728001AE773346DE1A3236");
    let payload = hex(PAYLOAD);
    let wire = ssrtp_wire(&header, &payload, 0x5E1A_3236_8001, 0);
    let plain = rx.unprotect_ssrtp(&wire).unwrap();
    assert_eq!(&plain[..12], &header[..]);
    assert_eq!(&plain[12..], &payload[..]);
    assert_eq!(
        rx.unprotect_ssrtp(&wire),
        Err(SrtpError::Replay),
        "same RTP index"
    );
    // The next packet (ESN not contiguous, §2.2.1) is accepted.
    let next = hex("80728002AE773346DE1A3236");
    assert!(rx
        .unprotect_ssrtp(&ssrtp_wire(&next, &payload, 0x5E1A_3236_9001, 0))
        .is_ok());
    let mut bad = ssrtp_wire(
        &hex("80728003AE773346DE1A3236"),
        &payload,
        0x5E1A_3236_9101,
        0,
    );
    let n = bad.len();
    bad[n - 12] ^= 1; // the ESN
    assert_eq!(rx.unprotect_ssrtp(&bad), Err(SrtpError::Authentication));
    let mut wrong_mki = ssrtp_wire(
        &hex("80728004AE773346DE1A3236"),
        &payload,
        0x5E1A_3236_9201,
        0,
    );
    wrong_mki[n - 11] = 2;
    assert_eq!(rx.unprotect_ssrtp(&wrong_mki), Err(SrtpError::UnknownMki));
    let with_ext = hex("90728005AE773346DE1A3236BEDE000100000000");
    assert_eq!(
        rx.unprotect_ssrtp(&ssrtp_wire(&hex("80728005AE773346DE1A3236"), &payload, 1, 0)[..0]),
        Err(SrtpError::MalformedHeader)
    );
    let mut ext_packet = with_ext.clone();
    ext_packet.extend(vec![0u8; 17]);
    assert_eq!(
        rx.unprotect_ssrtp(&ext_packet),
        Err(SrtpError::MalformedHeader),
        "header extension refused"
    );
    assert_eq!(rx.failures, 5);
}

/// Issue #321: after the last SRTCP index the key protects no more RTCP (no wrap to 0).
#[test]
fn srtcp_index_is_never_reused() {
    // Any key will do: taken from the process ID, not written into the test.
    let seed = std::process::id().to_le_bytes();
    let key: [u8; 16] = std::array::from_fn(|i| seed[i % 4] ^ (i as u8));
    let salt: [u8; 14] = std::array::from_fn(|i| seed[(i + 1) % 4].wrapping_add(i as u8));
    let mut tx = Context::new(&key, &salt, Some(1));
    let rtcp = hex("81C8000BCAFEBABE ABABABABABABABABABABABABABABABAB");
    tx.set_rtcp_index(0x7FFF_FFFE);
    assert!(tx.protect_rtcp(&rtcp).is_ok());
    let last = tx.protect_rtcp(&rtcp).unwrap();
    // The E bit and index 2^31 − 1 are in the trailer.
    let n = last.len();
    assert_eq!(
        last.get(n - 15..n - 11),
        Some(&[0xFF, 0xFF, 0xFF, 0xFF][..])
    );
    assert_eq!(tx.protect_rtcp(&rtcp), Err(SrtpError::KeyExhausted));
    assert_eq!(tx.protect_rtcp(&rtcp), Err(SrtpError::KeyExhausted));
}

fn hexv(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

const GALLIA: &str = "8040f17b 8041f8d3 5501a0b2 47616c6c 69612065 7374206f 6d6e6973 20646976
                      69736120 696e2070 61727465 73207472 6573";
const QUID: [u8; 12] = *b"Quid pro quo";
const RTCP_PLAIN: &str = "81c8000d 4d617273 4e545031 4e545032 52545020 0000042a 0000e930 4c756e61
                          deadbeef deadbeef deadbeef deadbeef deadbeef";

/// SR-85: RFC 7714 §16.1.1/§16.1.2 and §16.2.1/§16.2.2 – SRTP with AEAD_AES_128_GCM and
/// AEAD_AES_256_GCM, encrypted, tagged and back.
#[test]
fn rfc7714_srtp_vectors() {
    let key128: Vec<u8> = (0u8..16).collect();
    let key256: Vec<u8> = (0u8..32).collect();
    for (suite, key, expect) in [
        (
            crate::AeadSuite::Aes128Gcm,
            &key128,
            "8040f17b 8041f8d3 5501a0b2 f24de3a3 fb34de6c acba861c 9d7e4bca be633bd5
             0d294e6f 42a5f47a 51c7d19b 36de3adf 8833899d 7f27beb1 6a9152cf 765ee439 0cce",
        ),
        (
            crate::AeadSuite::Aes256Gcm,
            &key256,
            "8040f17b 8041f8d3 5501a0b2 32b1de78 a822fe12 ef9f78fa 332e33aa b1801238
             9a58e2f3 b50b2a02 76ffae0f 1ba63799 b87b7aa3 db36dfff d6b0f9bb 7878d7a7 6c13",
        ),
    ] {
        let mut tx = Context::gcm_session(suite, key, QUID);
        let sealed = tx.protect_rtp(&hexv(GALLIA)).unwrap();
        assert_eq!(sealed, hexv(expect), "{suite:?}");
        let mut rx = Context::gcm_session(suite, key, QUID);
        assert_eq!(rx.unprotect_rtp(&sealed).unwrap(), hexv(GALLIA));
        // The same packet again: a replay.
        assert_eq!(rx.unprotect_rtp(&sealed), Err(SrtpError::Replay));
        // One flipped bit in the header (AAD), the cipher or the tag: refused.
        for at in [1, 20, sealed.len() - 1] {
            let mut bad = sealed.clone();
            bad[at] ^= 1;
            let mut rx = Context::gcm_session(suite, key, QUID);
            assert_eq!(rx.unprotect_rtp(&bad), Err(SrtpError::Authentication));
        }
    }
}

/// SR-85: RFC 7714 §17.1 (SRTCP AEAD_AES_128_GCM encryption, index 0x5d4) and §17.2
/// (AEAD_AES_256_GCM verification and decryption); a tag-only packet (E = 0) is refused.
#[test]
fn rfc7714_srtcp_vectors() {
    let key128: Vec<u8> = (0u8..16).collect();
    let key256: Vec<u8> = (0u8..32).collect();
    let mut tx = Context::gcm_session(crate::AeadSuite::Aes128Gcm, &key128, QUID);
    tx.set_rtcp_index(0x5d4);
    let sealed = tx.protect_rtcp(&hexv(RTCP_PLAIN)).unwrap();
    assert_eq!(
        sealed,
        hexv(
            "81c8000d 4d617273 63e94885 dcdab67c a727d766 2f6b7e99 7ff5c0f7 6c06f32d
             c676a5f1 730d6fda 4ce09b46 86303ded 0bb9275b c84aa458 96cf4d2f c5abf872
             45d9eade 800005d4"
        )
    );
    let mut rx = Context::gcm_session(crate::AeadSuite::Aes256Gcm, &key256, QUID);
    let received = hexv(
        "81c8000d 4d617273 d50ae4d1 f5ce5d30 4ba297e4 7d470c28 2c3ece5d bffe0a50
         a2eaa5c1 110555be 8415f658 c61de047 6f1b6fad 1d1eb30c 4446839f 57ff6f6c
         b26ac3be 800005d4",
    );
    assert_eq!(rx.unprotect_rtcp(&received).unwrap(), hexv(RTCP_PLAIN));
    assert_eq!(rx.unprotect_rtcp(&received), Err(SrtpError::Replay));
    let mut tag_only = received.clone();
    let n = tag_only.len();
    tag_only[n - 4] &= 0x7f;
    let mut rx = Context::gcm_session(crate::AeadSuite::Aes256Gcm, &key256, QUID);
    assert_eq!(rx.unprotect_rtcp(&tag_only), Err(SrtpError::Authentication));
}

/// SR-85: RFC 6188 §7.2 – the AES_256_CM_PRF session cipher key and salt; master keys and
/// salts from DTLS-SRTP give working contexts in both directions.
#[test]
fn rfc6188_prf_and_derived_gcm_contexts() {
    let mk: [u8; 32] = hexv("f0f04914b513f2763a1b1fa130f10e29 98f6f6e43e4309d1e622a0e332b9f1b6")
        .try_into()
        .unwrap();
    let ms: [u8; 14] = hexv("3b04803de51ee7c96423ab5b78d2").try_into().unwrap();
    assert_eq!(
        crate::gcm::derive256(&mk, &ms, Label::RtpEncryption, 32),
        hexv("5ba1064e30ec51613cad926c5a28ef73 1ec7fb397f70a960653caf06554cd8c4")
    );
    assert_eq!(
        crate::gcm::derive256(&mk, &ms, Label::RtpSalt, 14),
        hexv("fa31791685ca444a9e07c6c64e93")
    );
    for suite in [crate::AeadSuite::Aes128Gcm, crate::AeadSuite::Aes256Gcm] {
        let key = vec![7u8; suite.key_len()];
        let salt = [9u8; 12];
        let mut tx = Context::new_gcm(suite, &key, &salt).unwrap();
        let mut rx = Context::new_gcm(suite, &key, &salt).unwrap();
        let p = tx.protect_rtp(&hexv(GALLIA)).unwrap();
        assert_eq!(rx.unprotect_rtp(&p).unwrap(), hexv(GALLIA));
        let c = tx.protect_rtcp(&hexv(RTCP_PLAIN)).unwrap();
        assert_eq!(rx.unprotect_rtcp(&c).unwrap(), hexv(RTCP_PLAIN));
        // Another key: nothing passes.
        let mut other = Context::new_gcm(suite, &vec![8u8; suite.key_len()], &salt).unwrap();
        assert!(other.unprotect_rtp(&p).is_err());
        assert!(Context::new_gcm(suite, &[0u8; 5], &salt).is_err());
    }
}

/// The test vectors of RFC 9335 Appendix A (AES-CTR with HMAC-SHA1 A.1, AES-GCM A.2): with
/// Cryptex every packet encrypts to the published one and decrypts back; one- and two-byte
/// extensions, CSRCs, an empty extension. Recomputed.
#[test]
fn cryptex_test_vectors() {
    let vectors: [(&str, &str); 12] = [
    // A.1.1.  RTP Packet with One-Byte Header Extension
    ("900f1235decafbadcafebabebede000151000200abababababababababababababababab",
     "900f1235decafbadcafebabec0de0001eb92365251c3e036f8de27e9c27ee3e0b4651d9fbc4218a70244522f34a5"),
    // A.1.2.  RTP Packet with Two-Byte Header Extension
    ("900f1236decafbadcafebabe1000000105020002abababababababababababababababab",
     "900f1236decafbadcafebabec2de00014ed9cc4e6a712b3096c5ca77339d4204ce0d77396cab69585fbce38194a5"),
    // A.1.3.  RTP Packet with One-Byte Header Extension and CSRC Fields
    ("920f1238decafbadcafebabe0001e2400000b26ebede000151000200abababababababababababababababab",
     "920f1238decafbadcafebabe8bb6e12b5cff16ddc0de000192838c8c09e58393e1de3a9a74734d6745671338c3acf11da2df8423bee0"),
    // A.1.4.  RTP Packet with Two-Byte Header Extension and CSRC Fields
    ("920f1239decafbadcafebabe0001e2400000b26e1000000105020002abababababababababababababababab",
     "920f1239decafbadcafebabef70e513eb90b9b25c2de0001bbed4848faa644665f3d7f34125914e9f4d0ae923c6f479b95a0f7b53133"),
    // A.1.5.  RTP Packet with Empty One-Byte Header Extension and CSRC Fields
    ("920f123adecafbadcafebabe0001e2400000b26ebede0000abababababababababababababababab",
     "920f123adecafbadcafebabe7130b6abfe2ab0e3c0de0000e3d9f64b25c9e74cb4cf8e43fb92e3781c2c0ceab6b3a499a14c"),
    // A.1.6.  RTP Packet with Empty Two-Byte Header Extension and CSRC Fields
    ("920f123bdecafbadcafebabe0001e2400000b26e10000000abababababababababababababababab",
     "920f123bdecafbadcafebabecbf24c124330e1c8c2de0000599dd45bc9d687b603e8b59d771fd38e88b170e0cd31e125eabe"),
    // A.2.1.  RTP Packet with One-Byte Header Extension
    ("900f1235decafbadcafebabebede000151000200abababababababababababababababab",
     "900f1235decafbadcafebabec0de000139972dc9572c4d99e8fc355de743fb2e94f9d8ff54e72f4193bbc5c74ffab0fa9fa0fbeb"),
    // A.2.2.  RTP Packet with Two-Byte Header Extension
    ("900f1236decafbadcafebabe1000000105020002abababababababababababababababab",
     "900f1236decafbadcafebabec2de0001bb75a4c545cd1f413bdb7daa2b1e3263de313667c963249081b35a65f5cb6c88b394235f"),
    // A.2.3.  RTP Packet with One-Byte Header Extension and CSRC Fields
    ("920f1238decafbadcafebabe0001e2400000b26ebede000151000200abababababababababababababababab",
     "920f1238decafbadcafebabe63bbccc4a7f695c4c0de00018ad7c71fac70a80c92866b4c6ba98546ef913586e95ffaaffe956885bb0647a8bc094ac8"),
    // A.2.4.  RTP Packet with Two-Byte Header Extension and CSRC Fields
    ("920f1239decafbadcafebabe0001e2400000b26e1000000105020002abababababababababababababababab",
     "920f1239decafbadcafebabe3680524f8d312b00c2de0001c78d120038422bc111a7187a18246f980c059cc6bc9df8b626394eca344e4b05d80fea83"),
    // A.2.5.  RTP Packet with Empty One-Byte Header Extension and CSRC Fields
    ("920f123adecafbadcafebabe0001e2400000b26ebede0000abababababababababababababababab",
     "920f123adecafbadcafebabe15b6bb4337906fffc0de0000b7b964537a2b03ab7ba5389ce93317126b5d974df30c6884dcb651c5e120c1da"),
    // A.2.6.  RTP Packet with Empty Two-Byte Header Extension and CSRC Fields
    ("920f123bdecafbadcafebabe0001e2400000b26e10000000abababababababababababababababab",
     "920f123bdecafbadcafebabedcb38c9e48bf95f4c2de000061ee432cf920317076613258d3ce4236c06ac429681ad08413512dc98b5207d8"),
    ];
    let cm = || {
        let key: [u8; 16] = hex("e1f97a0d3e018be0d64fa32c06de4139").try_into().unwrap();
        let salt: [u8; 14] = hex("0ec675ad498afeebb6960b3aabe6").try_into().unwrap();
        let mut c = Context::new(&key, &salt, None);
        c.set_cryptex();
        c
    };
    let gcm = || {
        let salt: [u8; 12] = hex("a0a1a2a3a4a5a6a7a8a9aaab").try_into().unwrap();
        let mut c = Context::new_gcm(
            AeadSuite::Aes128Gcm,
            &hex("000102030405060708090a0b0c0d0e0f"),
            &salt,
        )
        .unwrap();
        c.set_cryptex();
        c
    };
    for (n, (plain, sealed)) in vectors.iter().enumerate() {
        let (mut tx, mut rx) = if n < 6 { (cm(), cm()) } else { (gcm(), gcm()) };
        let (plain, sealed) = (hex(plain), hex(sealed));
        assert_eq!(tx.protect_rtp(&plain).unwrap(), sealed, "vector {n}");
        assert_eq!(rx.unprotect_rtp(&sealed).unwrap(), plain, "vector {n}");
    }
}

/// RFC 9335 §5.1–5.2: CSRCs without an extension get an empty encrypted extension (and keep
/// it after decryption); a packet without either is protected as before; with Cryptex
/// negotiated, a received packet with a clear extension or clear CSRCs is refused, and so is
/// an extension form other than RFC 8285's.
#[test]
fn cryptex_marks_and_refuses() {
    let new = || {
        let mut c = Context::new(&[3; 16], &[4; 14], Some(1));
        c.set_cryptex();
        c
    };
    let (mut tx, mut rx) = (new(), new());
    // CC = 1, no extension.
    let csrc = hex("810f00010000000a00000001cafebabe0102030405");
    let sealed = tx.protect_rtp(&csrc).unwrap();
    assert_eq!(sealed[0], 0x91, "X bit set");
    assert_eq!(&sealed[16..20], &[0xc0, 0xde, 0, 0]);
    assert_ne!(&sealed[12..16], &csrc[12..16], "the CSRC is encrypted");
    let opened = rx.unprotect_rtp(&sealed).unwrap();
    assert_eq!(&opened[16..20], &[0xbe, 0xde, 0, 0]);
    assert_eq!(&opened[12..16], &csrc[12..16]);
    assert_eq!(&opened[20..], &csrc[16..]);
    // Neither: as plain SRTP, and accepted.
    let bare = hex("800f00020000001400000001aabbccdd");
    let mut plain_tx = Context::new(&[3; 16], &[4; 14], Some(1));
    let sealed = tx.protect_rtp(&bare).unwrap();
    assert_eq!(sealed, plain_tx.protect_rtp(&bare).unwrap());
    assert_eq!(rx.unprotect_rtp(&sealed).unwrap(), bare);
    // A clear extension from a sender without Cryptex is refused.
    let ext = hex("900f00030000001e00000001bede000110aa0000ddeeff00");
    let clear = plain_tx.protect_rtp(&ext).unwrap();
    assert!(rx.unprotect_rtp(&clear).is_err());
    // Another extension form cannot be sent with Cryptex.
    let other = hex("900f00040000002800000001abcd000100000000ddeeff00");
    assert!(tx.protect_rtp(&other).is_err());
}
