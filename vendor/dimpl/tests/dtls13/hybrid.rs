//! CommSCraft patch tests: hybrid post-quantum key exchange in DTLS 1.3 (draft-ietf-tls-ecdhe-mlkem-03).
//!
//! Each hybrid group completes a handshake with the same SRTP keying material on both sides,
//! carries the key share lengths of the draft's §4.1/§4.2 on the wire, is reached through a
//! HelloRetryRequest, and falls back to a classical group when the peer has no hybrid group.

use std::sync::Arc;
use std::time::{Duration, Instant};

use dimpl::certificate::generate_self_signed_certificate;
use dimpl::crypto::NamedGroup;
use dimpl::{Config, Dtls};

use crate::common::*;

/// Client share and server share lengths (draft §4.1, §4.2).
fn share_lengths(group: NamedGroup) -> (u16, u16) {
    match group {
        NamedGroup::SecP384r1MLKEM1024 => (97 + 1568, 97 + 1568),
        NamedGroup::SecP256r1MLKEM768 => (65 + 1184, 65 + 1088),
        NamedGroup::X25519MLKEM768 => (1184 + 32, 1088 + 32),
        _ => (0, 0),
    }
}

fn config(groups: Option<&[NamedGroup]>, mtu: usize) -> Arc<Config> {
    let mut b = Config::builder().mtu(mtu).dtls12_cipher_suites(&[]);
    if let Some(g) = groups {
        b = b.kx_groups(g);
    }
    Arc::new(b.build().expect("config"))
}

struct Run {
    client_packets: Vec<Vec<u8>>,
    server_packets: Vec<Vec<u8>>,
    client_keys: Option<Vec<u8>>,
    server_keys: Option<Vec<u8>>,
    groups: (Option<NamedGroup>, Option<NamedGroup>),
}

/// A full handshake; every packet of both sides is kept for inspection.
fn handshake(client_config: Arc<Config>, server_config: Arc<Config>) -> Run {
    let mut now = Instant::now();
    let mut client = Dtls::new_13(
        client_config,
        generate_self_signed_certificate().unwrap(),
        now,
    );
    client.set_active(true);
    let mut server = Dtls::new_13(
        server_config,
        generate_self_signed_certificate().unwrap(),
        now,
    );
    server.set_active(false);
    let mut run = Run {
        client_packets: Vec::new(),
        server_packets: Vec::new(),
        client_keys: None,
        server_keys: None,
        groups: (None, None),
    };
    let (mut c_up, mut s_up) = (false, false);
    for _ in 0..60 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");
        let c = drain_outputs(&mut client);
        let s = drain_outputs(&mut server);
        c_up |= c.connected;
        s_up |= s.connected;
        if let Some((k, _)) = c.keying_material {
            run.client_keys = Some(k);
        }
        if let Some((k, _)) = s.keying_material {
            run.server_keys = Some(k);
        }
        deliver_packets(&c.packets, &mut server);
        deliver_packets(&s.packets, &mut client);
        run.client_packets.extend(c.packets);
        run.server_packets.extend(s.packets);
        if c_up && s_up {
            run.groups = (client.kx_group(), server.kx_group());
            return run;
        }
        now += Duration::from_millis(10);
    }
    panic!("handshake did not complete");
}

/// A key share entry: group then a two-octet length (RFC 8446 §4.2.8).
fn has_share(packets: &[Vec<u8>], group: NamedGroup, len: u16) -> bool {
    let mut needle = group.as_u16().to_be_bytes().to_vec();
    needle.extend_from_slice(&len.to_be_bytes());
    packets
        .iter()
        .any(|p| p.windows(4).any(|w| w == needle.as_slice()))
}

fn assert_hybrid(group: NamedGroup) {
    // The default MTU: the share is fragmented, its entry header (group, length) leads the
    // first fragment of the key_share extension.
    let cfg = config(Some(&[group]), 1150);
    let run = handshake(Arc::clone(&cfg), cfg);
    let (client_len, server_len) = share_lengths(group);
    assert!(
        has_share(&run.client_packets, group, client_len),
        "{group:?} client share"
    );
    assert!(
        has_share(&run.server_packets, group, server_len),
        "{group:?} server share"
    );
    let keys = run.client_keys.expect("client keying material");
    assert!(!keys.is_empty());
    assert_eq!(Some(keys), run.server_keys, "{group:?}: same SRTP keys");
    assert_eq!(
        run.groups,
        (Some(group), Some(group)),
        "kx_group() on both sides"
    );
}

#[test]
fn hybrid_secp384r1_mlkem1024_handshake() {
    assert_hybrid(NamedGroup::SecP384r1MLKEM1024);
}

#[test]
fn hybrid_secp256r1_mlkem768_handshake() {
    assert_hybrid(NamedGroup::SecP256r1MLKEM768);
}

#[test]
fn hybrid_x25519_mlkem768_handshake() {
    assert_hybrid(NamedGroup::X25519MLKEM768);
}

#[test]
fn default_prefers_secp384r1_mlkem1024_and_fragments() {
    // The default group list starts with the strongest hybrid; at the default MTU (1150) the
    // 1665-octet share needs a fragmented ClientHello.
    let cfg = config(None, 1150);
    let first = cfg.kx_groups().next().map(|g| g.name());
    assert_eq!(first, Some(NamedGroup::SecP384r1MLKEM1024));
    let run = handshake(Arc::clone(&cfg), cfg);
    assert!(run.client_packets.iter().all(|p| p.len() <= 1150));
    assert_eq!(
        run.client_keys.as_ref().map(Vec::len),
        run.server_keys.as_ref().map(Vec::len)
    );
    assert_eq!(run.client_keys, run.server_keys);
}

#[test]
fn hello_retry_moves_a_classical_client_share_to_the_hybrid() {
    // The client sends an X25519 share first but also lists the hybrid; the server prefers
    // the hybrid and asks for it with a HelloRetryRequest. `kx_groups` keeps the provider's
    // order, so the client's preference comes from a reordered provider.
    let default = dimpl::crypto::aws_lc_rs::default_provider();
    let mut groups: Vec<_> = default
        .kx_groups
        .iter()
        .copied()
        .filter(|g| {
            matches!(
                g.name(),
                NamedGroup::X25519 | NamedGroup::SecP384r1MLKEM1024
            )
        })
        .collect();
    groups.sort_by_key(|g| g.name() != NamedGroup::X25519);
    let provider = dimpl::crypto::CryptoProvider {
        kx_groups: Box::leak(groups.into_boxed_slice()),
        ..default
    };
    let client = Arc::new(
        Config::builder()
            .with_crypto_provider(provider)
            .dtls12_cipher_suites(&[])
            .build()
            .expect("client config"),
    );
    let server = config(
        Some(&[NamedGroup::SecP384r1MLKEM1024, NamedGroup::X25519]),
        1150,
    );
    let run = handshake(client, server);
    let (client_len, server_len) = share_lengths(NamedGroup::SecP384r1MLKEM1024);
    assert!(has_share(&run.client_packets, NamedGroup::X25519, 32));
    assert!(has_share(
        &run.client_packets,
        NamedGroup::SecP384r1MLKEM1024,
        client_len
    ));
    assert!(has_share(
        &run.server_packets,
        NamedGroup::SecP384r1MLKEM1024,
        server_len
    ));
    assert_eq!(run.client_keys, run.server_keys);
}

#[test]
fn classical_peer_still_connects() {
    // A peer without hybrid groups gets a classical group (no silent failure).
    let client = config(Some(&[NamedGroup::X25519]), 1150);
    let server = config(None, 1150);
    let run = handshake(client, server);
    assert!(has_share(&run.server_packets, NamedGroup::X25519, 32));
    assert_eq!(run.client_keys, run.server_keys);
}

/// A default (hybrid) handshake where `mangle` changes each side's packets before delivery;
/// time moves a second per round so retransmission can repair losses.
fn handshake_mangled(mut mangle: impl FnMut(bool, &mut Vec<Vec<u8>>)) -> bool {
    let _ = env_logger::try_init();
    let cfg = config(None, 1150);
    let mut now = Instant::now();
    let mut client = Dtls::new_13(
        Arc::clone(&cfg),
        generate_self_signed_certificate().unwrap(),
        now,
    );
    client.set_active(true);
    let mut server = Dtls::new_13(cfg, generate_self_signed_certificate().unwrap(), now);
    server.set_active(false);
    let (mut c_up, mut s_up) = (false, false);
    for _ in 0..60 {
        client.handle_timeout(now).expect("client timeout");
        server.handle_timeout(now).expect("server timeout");
        let mut c = drain_outputs(&mut client);
        let mut s = drain_outputs(&mut server);
        c_up |= c.connected;
        s_up |= s.connected;
        if c_up && s_up {
            return true;
        }
        mangle(true, &mut c.packets);
        mangle(false, &mut s.packets);
        deliver_packets(&c.packets, &mut server);
        deliver_packets(&s.packets, &mut client);
        now += Duration::from_secs(1);
    }
    false
}

#[test]
fn hybrid_handshake_survives_reversed_packets() {
    // Every flight arrives in reverse order: the ClientHello fragments are reassembled, and
    // encrypted records that came before the ServerHello are repaired by retransmission.
    assert!(handshake_mangled(|_, packets| packets.reverse()));
}

#[test]
fn hybrid_handshake_survives_a_corrupted_fragment() {
    // One ClientHello fragment has its handshake length field damaged.
    let mut done = false;
    assert!(handshake_mangled(|from_client, packets| {
        if from_client
            && !done
            && let Some(p) = packets.first_mut().filter(|p| p.len() > 20)
        {
            p[15] ^= 0xFF;
            p[16] ^= 0xFF;
            done = true;
        }
    }));
}

#[test]
fn hybrid_handshake_survives_a_lost_fragment() {
    // The second ClientHello fragment is lost once.
    let mut dropped = false;
    assert!(handshake_mangled(|from_client, packets| {
        if from_client && !dropped && packets.len() > 1 {
            packets.remove(1);
            dropped = true;
        }
    }));
}
