//! MS-ICE2 helpers.
//!
//! Evidence: `docs/protocol/evidence/13-ice-connectivity.md` (IC-12, IC-14),
//! `docs/protocol/evidence/38-ietf-foundations-and-archive-sources.md` (IE-03, IE-04, IE-05) and
//! `docs/protocol/evidence/39-evidence-for-open-points.md` (OB-09, secondary).

#![warn(missing_docs)]

/// XOR value of the STUN FINGERPRINT attribute (IE-03).
pub const FINGERPRINT_XOR: u32 = 0x5354_554e;

/// Index and value of the misprinted entry in the CRC table printed in [MS-ICE2] §3.1.4.8.2
/// (pp. 25–26): entry 90 reads `8BBE8EA` instead of `8BBEB8EA` (IC-14).
pub const MS_ICE2_MISPRINT_INDEX: usize = 90;
/// The misprinted value of that entry.
pub const MS_ICE2_MISPRINT_VALUE: u32 = 0x08bb_e8ea;

/// Standard reflected CRC-32 table (polynomial 0xEDB88320, ITU V.42).
#[allow(clippy::indexing_slicing)] // n < 256 by the loop condition
pub const fn crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut n = 0;
    while n < 256 {
        let mut c = n as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[n] = c;
        n += 1;
    }
    table
}

/// The table as printed in [MS-ICE2] (standard table with the misprint at index 90).
pub const fn ms_ice2_table() -> [u32; 256] {
    let mut t = crc32_table();
    t[MS_ICE2_MISPRINT_INDEX] = MS_ICE2_MISPRINT_VALUE;
    t
}

const STANDARD: [u32; 256] = crc32_table();
const MS_ICE2: [u32; 256] = ms_ice2_table();

fn crc32_with(table: &[u32; 256], data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for b in data {
        let idx = ((crc ^ u32::from(*b)) & 0xff) as u8;
        let entry = table.get(usize::from(idx)).copied().unwrap_or(0);
        crc = entry ^ (crc >> 8);
    }
    !crc
}

/// Standard CRC-32.
pub fn crc32(data: &[u8]) -> u32 {
    crc32_with(&STANDARD, data)
}

/// FINGERPRINT value per RFC 5389 / ice-19: CRC-32 of the message up to the attribute, XORed
/// with 0x5354554E (IE-03).
pub fn fingerprint(message_before_attribute: &[u8]) -> u32 {
    crc32(message_before_attribute) ^ FINGERPRINT_XOR
}

/// FINGERPRINT of the MS-ICE2 duplicate connectivity check: computed with the misprinted table
/// and XORed with 0x5354554E (IC-14; the XOR is confirmed only by a secondary source, OB-09).
pub fn fingerprint_ms_ice2_duplicate(message_before_attribute: &[u8]) -> u32 {
    crc32_with(&MS_ICE2, message_before_attribute) ^ FINGERPRINT_XOR
}

/// Candidate priority (IE-04): 2^24·type preference + 2^8·local preference + (256 − component).
pub fn candidate_priority(type_preference: u8, local_preference: u16, component: u8) -> u32 {
    (u32::from(type_preference) << 24)
        + (u32::from(local_preference) << 8)
        + (256 - u32::from(component))
}

/// Local preference for TCP candidates (ice-tcp-07 §3.2, IE-04):
/// 2^12·transport + 2^9·direction + other, each field masked to its width.
pub fn tcp_local_preference(transport: u8, direction: u8, other: u16) -> u16 {
    (u16::from(transport & 0x0f) << 12) | (u16::from(direction & 0x07) << 9) | (other & 0x01ff)
}

/// The kind of a peer's address for the ICE destination policy (issues #42, #484).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Destination {
    /// Never a destination: unspecified, "this network" (0.0.0.0/8), multicast, broadcast,
    /// reserved (240.0.0.0/4), the IPv6 discard prefix (100::/64, RFC 6666), deprecated
    /// IPv4-compatible IPv6 addresses (RFC 4291 §2.5.5.1), and NAT64 addresses (64:ff9b::/96,
    /// RFC 6052) whose IPv4 address is not private or global.
    Never,
    /// Loopback (127.0.0.0/8, ::1).
    Loopback,
    /// Link-local (169.254.0.0/16, fe80::/10).
    LinkLocal,
    /// Private networks: 10/8, 172.16/12, 192.168/16, shared address space 100.64/10
    /// (RFC 6598) and unique local IPv6 fc00::/7 (RFC 4193). Allowed: calls inside a company
    /// network go there.
    Private,
    /// Everything else, including relay addresses of the peer's TURN server.
    Global,
}

/// IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) as IPv4: the socket sends them as IPv4.
pub fn canonical(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v) => v.to_ipv4_mapped().map_or(ip, std::net::IpAddr::V4),
        v4 => v4,
    }
}

fn classify_v4(v: std::net::Ipv4Addr) -> Destination {
    let [a, b, ..] = v.octets();
    if a == 0 || a >= 224 {
        // 0.0.0.0/8, multicast 224/4, reserved 240/4 and broadcast.
        Destination::Never
    } else if v.is_loopback() {
        Destination::Loopback
    } else if v.is_link_local() {
        Destination::LinkLocal
    } else if v.is_private() || (a == 100 && (64..128).contains(&b)) {
        Destination::Private
    } else {
        Destination::Global
    }
}

/// The kind of `ip` (IPv4-mapped addresses judged as IPv4).
pub fn classify(ip: std::net::IpAddr) -> Destination {
    match canonical(ip) {
        std::net::IpAddr::V4(v) => classify_v4(v),
        std::net::IpAddr::V6(v) => {
            let s = v.segments();
            if v.is_unspecified() || v.is_multicast() {
                Destination::Never
            } else if v.is_loopback() {
                Destination::Loopback
            } else if s[..4] == [0x0100, 0, 0, 0] {
                Destination::Never
            } else if s[..6] == [0; 6] {
                // IPv4-compatible (deprecated); :: and ::1 are handled above.
                Destination::Never
            } else if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                let [hi, lo] = [s[6].to_be_bytes(), s[7].to_be_bytes()];
                match classify_v4(std::net::Ipv4Addr::new(hi[0], hi[1], lo[0], lo[1])) {
                    Destination::Global => Destination::Global,
                    _ => Destination::Never,
                }
            } else if s[0] & 0xffc0 == 0xfe80 {
                Destination::LinkLocal
            } else if s[0] & 0xfe00 == 0xfc00 {
                Destination::Private
            } else {
                Destination::Global
            }
        }
    }
}

/// Whether media or connectivity checks may go to `remote` (issues #42, #484): see
/// [`usable_destination`]; here only `ours` tells which addresses are this host's.
pub fn usable_peer_address(remote: std::net::SocketAddr, ours: &[std::net::IpAddr]) -> bool {
    usable_destination(remote, ours, &|_| false)
}

/// Whether a mapped address in a STUN answer is plausible (issue #42): our own address as the
/// peer or a relay saw it, so it may well be one of `ours`; never a [`Destination::Never`]
/// address or port 0, loopback or link-local only when we use such ourselves.
pub fn plausible_mapped_address(mapped: std::net::SocketAddr, ours: &[std::net::IpAddr]) -> bool {
    let we_use = |kind: Destination| ours.iter().any(|&o| classify(o) == kind);
    mapped.port() != 0
        && match classify(mapped.ip()) {
            Destination::Never => false,
            Destination::Loopback => we_use(Destination::Loopback),
            Destination::LinkLocal => we_use(Destination::LinkLocal),
            Destination::Private | Destination::Global => true,
        }
}

/// Whether media or connectivity checks may go to `remote` (issues #42, #484, design), so a
/// peer's SDP or a forged check cannot point our STUN and RTP traffic at services on this host
/// or the local link:
/// - never to a [`Destination::Never`] address or port 0;
/// - to loopback, or to an address of this host (one of `ours`, or one `on_this_host` names –
///   the adapter checks it against all local interfaces), only when one of `ours` is loopback
///   (a local test);
/// - to link-local addresses only when one of `ours` is link-local;
/// - to private and global addresses, relay addresses included.
pub fn usable_destination(
    remote: std::net::SocketAddr,
    ours: &[std::net::IpAddr],
    on_this_host: &dyn Fn(std::net::IpAddr) -> bool,
) -> bool {
    let ip = canonical(remote.ip());
    let we_use = |kind: Destination| ours.iter().any(|&o| classify(o) == kind);
    if remote.port() == 0 {
        return false;
    }
    match classify(ip) {
        Destination::Never => false,
        Destination::Loopback => we_use(Destination::Loopback),
        Destination::LinkLocal => we_use(Destination::LinkLocal),
        Destination::Private | Destination::Global => {
            let local = ours.iter().any(|&o| canonical(o) == ip) || on_this_host(ip);
            !local || we_use(Destination::Loopback)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_check_value() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn misprint_differs_only_at_index_90() {
        let differing: Vec<usize> = (0..256).filter(|&i| STANDARD[i] != MS_ICE2[i]).collect();
        assert_eq!(differing, vec![90]);
        assert_eq!(STANDARD[90], 0x8bbe_b8ea);
    }

    #[test]
    fn duplicate_fingerprint_differs_when_entry_90_is_used() {
        // A single byte whose table lookup hits index 90 on the first step: 0xff ^ b == 90.
        let data = [0xffu8 ^ 90];
        assert_ne!(fingerprint(&data), fingerprint_ms_ice2_duplicate(&data));
        // Data that never touches index 90 gives identical values.
        assert_eq!(fingerprint(b""), fingerprint_ms_ice2_duplicate(b""));
    }

    /// Priorities from SfB example SDPs, decomposed in IE-05.
    #[test]
    fn priorities_from_sfb_examples() {
        assert_eq!(candidate_priority(126, 0xffff, 1), 2_130_706_431);
        assert_eq!(
            candidate_priority(0, tcp_local_preference(15, 7, 9), 1),
            16_648_703
        );
        assert_eq!(
            candidate_priority(0, tcp_local_preference(6, 5, 505), 1),
            7_076_351
        );
        assert_eq!(
            candidate_priority(100, tcp_local_preference(6, 5, 505), 1),
            1_684_797_951
        );
        assert_eq!(
            candidate_priority(0, tcp_local_preference(6, 2, 9), 1),
            6_556_159
        );
    }

    /// Issue #42.
    #[test]
    fn peer_address_rules() {
        let public: std::net::IpAddr = "192.0.2.5".parse().unwrap();
        let lo: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let ok = |a: &str, ours: &[std::net::IpAddr]| usable_peer_address(a.parse().unwrap(), ours);
        assert!(ok("198.51.100.7:5000", &[public]));
        assert!(ok("[2001:db8::1]:5000", &[public]));
        for bad in [
            "127.0.0.1:5000",
            "127.9.9.9:5000",
            "[::1]:5000",
            "[::ffff:127.0.0.1]:5000",
            "169.254.1.1:5000",
            "[fe80::1]:5000",
            "0.0.0.0:5000",
            "255.255.255.255:5000",
            "224.0.0.1:5000",
            "[ff02::1]:5000",
            "198.51.100.7:0",
        ] {
            assert!(!ok(bad, &[public]), "{bad}");
        }
        assert!(ok("127.0.0.1:5000", &[lo]), "local test on loopback");
        assert!(!ok("0.0.0.0:5000", &[lo]));
    }

    /// Issue #484: normalised destinations against this host's addresses.
    #[test]
    fn destinations_are_normalised_and_this_host_is_refused() {
        use std::net::IpAddr;
        let ours: IpAddr = "192.0.2.5".parse().unwrap();
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let host = |ip: IpAddr| ip == "198.51.100.9".parse::<IpAddr>().unwrap();
        let ok = |a: &str, mine: &[IpAddr]| usable_destination(a.parse().unwrap(), mine, &host);
        for bad in [
            "0.1.2.3:5000",
            "240.0.0.1:5000",
            "[::ffff:0.0.0.1]:5000",
            "[::ffff:169.254.0.1]:5000",
            "[::7f00:1]:5000",
            "[::c000:205]:5000",
            "[100::1]:5000",
            "[64:ff9b::7f00:1]:5000",
            "[64:ff9b::a00:1]:5000",
            "192.0.2.5:6000",
            "[::ffff:192.0.2.5]:6000",
            "198.51.100.9:5000",
            "[::ffff:198.51.100.9]:5000",
        ] {
            assert!(!ok(bad, &[ours]), "{bad}");
        }
        for good in [
            "10.1.2.3:5000",
            "172.16.0.1:5000",
            "192.168.1.1:5000",
            "100.64.0.1:5000",
            "[fd00::1]:5000",
            "203.0.113.7:3478",
            "[2001:db8::7]:5000",
            "[64:ff9b::cb00:7107]:5000",
        ] {
            assert!(ok(good, &[ours]), "{good}");
        }
        // A local test on loopback may reach this host's other addresses.
        assert!(ok("198.51.100.9:5000", &[lo]));
        assert_eq!(
            classify("100.64.1.1".parse().unwrap()),
            Destination::Private
        );
        assert_eq!(
            classify("100.128.0.1".parse().unwrap()),
            Destination::Global
        );
        assert_eq!(
            classify("[fe80::1]".trim_matches(['[', ']']).parse().unwrap()),
            Destination::LinkLocal
        );
    }
}
