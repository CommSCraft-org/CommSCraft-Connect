use super::*;

#[test]
fn bad_inputs_are_refused() {
    assert!(matches!(
        TlsClient::new(Some(b"not a certificate")),
        Err(NetError::BadCaFile(_))
    ));
    assert!(matches!(
        TlsClient::with_roots(RootCertStore::empty()),
        Err(NetError::NoTrustAnchors)
    ));
    if let Ok(client) = TlsClient::new(None) {
        let t = Duration::from_millis(200);
        for host in ["192.0.2.1", "localhost", "a b.example", "[::1]"] {
            assert!(
                matches!(client.connect(host, 5061, t), Err(NetError::BadHostName)),
                "{host}"
            );
        }
        let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        assert!(matches!(
            client.connect_addr(addr, "10.0.0.1", t),
            Err(NetError::BadHostName)
        ));
    }
}

#[test]
fn os_random_works() {
    use commscraft_register::Random;
    let mut r = OsRandom::new().unwrap();
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    r.fill(&mut a);
    r.fill(&mut b);
    assert_ne!(a, b);
}

/// The route lookup names the address the system sends from (loopback to loopback).
#[test]
fn route_source_of_loopback() {
    let peer: std::net::SocketAddr = "127.0.0.1:5061".parse().unwrap();
    assert_eq!(
        crate::route_source(peer),
        Some("127.0.0.1".parse::<std::net::IpAddr>().unwrap())
    );
}

/// Hybrid post-quantum groups first (TR-02102-2 2026-01 p. 13 announces the two NIST-curve
/// hybrids), the classical groups after them so Skype for Business keeps working.
#[test]
fn post_quantum_groups_come_first() {
    let groups: Vec<String> = crate::crypto_provider()
        .kx_groups
        .iter()
        .map(|g| format!("{:?}", g.name()))
        .collect();
    assert_eq!(
        groups,
        [
            "secp384r1MLKEM1024",
            "secp256r1MLKEM768",
            "X25519MLKEM768",
            "X25519",
            "secp256r1",
            "secp384r1"
        ]
    );
}
