//! Windows: the DNS servers of the network adapters that are up, for the SRV lookups of
//! [`crate::dns`] (Windows has no `/etc/resolv.conf`). The one module of this crate that may use
//! `unsafe` (owner decision); every block says why it is sound, no pointer leaves the module.
//!
//! GetAdaptersAddresses (iphlpapi) fills a buffer of ours with a linked list of adapters, each
//! with a linked list of its DNS server addresses (Microsoft Learn, "GetAdaptersAddresses
//! function", "IP_ADAPTER_ADDRESSES_LH structure", "IP_ADAPTER_DNS_SERVER_ADDRESS_XP
//! structure"). Every pointer in that list is checked to lie, with the whole structure it points
//! to, inside the buffer before it is read; only the octets of each socket address are copied
//! out, into a local array, and [`crate::dns::windows_sockaddr`] reads the address from them in safe code.
#![allow(unsafe_code)]

use std::net::IpAddr;

use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME,
    GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, IP_ADAPTER_ADDRESSES_LH,
    IP_ADAPTER_DNS_SERVER_ADDRESS_XP,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

/// The first buffer (Microsoft Learn recommends 15 KB) and the largest one asked for.
const FIRST_SIZE: usize = 16 * 1024;
const MAX_SIZE: usize = 1024 * 1024;
/// Bounds of the walk, so a broken list cannot keep it going.
const MAX_ADAPTERS: usize = 256;
const MAX_SERVERS: usize = 16;
/// The largest socket address copied (SOCKADDR_IN6: 28 octets).
const MAX_SOCKADDR: usize = 28;

/// The DNS servers of the adapters that are up; empty when they cannot be read. The adapters
/// come in the order of their interface metric, lowest first: the list itself has no
/// meaningful order, and Windows prefers the interface with the lowest metric (Microsoft Learn,
/// "The Automatic Metric feature for IPv4 routes"), so a VPN's servers come before those of the
/// network beneath it (inference: the resolver's own rules, such as the name resolution policy
/// table, are not read here).
pub(crate) fn servers() -> Vec<IpAddr> {
    let Some(buf) = adapters() else {
        return Vec::new();
    };
    // (metric, the adapter's servers), sorted at the end.
    let mut found: Vec<(u32, Vec<IpAddr>)> = Vec::new();
    let mut adapter = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    for _ in 0..MAX_ADAPTERS {
        if !inside(&buf, adapter) {
            break;
        }
        // SAFETY: `adapter` points into `buf` with room for the whole structure and is aligned
        // (checked by `inside`); GetAdaptersAddresses wrote it there.
        let (next, up, first, metric) = unsafe {
            (
                (*adapter).Next,
                (*adapter).OperStatus == IfOperStatusUp,
                (*adapter).FirstDnsServerAddress,
                (*adapter).Ipv4Metric.min((*adapter).Ipv6Metric),
            )
        };
        if up {
            let servers = adapter_servers(&buf, first);
            if !servers.is_empty() {
                found.push((metric, servers));
            }
        }
        adapter = next;
    }
    // Stable: adapters of the same metric keep the list's order.
    found.sort_by_key(|(metric, _)| *metric);
    found.into_iter().flat_map(|(_, s)| s).collect()
}

/// The servers of one adapter's list, starting at `server`.
fn adapter_servers(
    buf: &[u64],
    mut server: *const IP_ADAPTER_DNS_SERVER_ADDRESS_XP,
) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for _ in 0..MAX_SERVERS {
        if !inside(buf, server) {
            break;
        }
        // SAFETY: `server` points into `buf` with room for the whole structure and is aligned
        // (checked by `inside`); GetAdaptersAddresses wrote it there.
        let (next, address, length) = unsafe {
            (
                (*server).Next,
                (*server).Address.lpSockaddr,
                (*server).Address.iSockaddrLength,
            )
        };
        let length = usize::try_from(length).unwrap_or(0).min(MAX_SOCKADDR);
        if length > 0 && inside_octets(buf, address.cast::<u8>(), length) {
            let mut octets = [0u8; MAX_SOCKADDR];
            // SAFETY: `length` octets from `address` lie inside `buf` (checked above), and
            // `length` is at most the size of `octets`, a local array that does not overlap.
            unsafe {
                std::ptr::copy_nonoverlapping(address.cast::<u8>(), octets.as_mut_ptr(), length);
            }
            if let Some(ip) = octets.get(..length).and_then(crate::dns::windows_sockaddr) {
                out.push(ip);
            }
        }
        server = next;
    }
    out
}

/// The adapter list in a buffer of ours, 8-byte aligned for its pointers; asked for again with
/// the size Windows names while it is too small (adapters may appear in between).
fn adapters() -> Option<Vec<u64>> {
    let flags = GAA_FLAG_SKIP_UNICAST
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_FRIENDLY_NAME;
    let mut size = FIRST_SIZE;
    for _ in 0..4 {
        let mut buf = vec![0u64; size.div_ceil(8)];
        let mut len = u32::try_from(buf.len() * 8).ok()?;
        // SAFETY: `buf` is writable for `len` octets and aligned for the structures; the
        // reserved pointer is null as documented; `len` receives the size needed.
        let r = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                flags,
                std::ptr::null(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut len,
            )
        };
        match r {
            ERROR_SUCCESS => return Some(buf),
            ERROR_BUFFER_OVERFLOW => {
                size = usize::try_from(len).ok()?;
                if size > MAX_SIZE {
                    return None;
                }
            }
            _ => return None,
        }
    }
    None
}

/// Whether `p` is a non-null, aligned pointer to a whole `T` inside `buf`.
fn inside<T>(buf: &[u64], p: *const T) -> bool {
    !p.is_null() && p.is_aligned() && inside_octets(buf, p.cast::<u8>(), std::mem::size_of::<T>())
}

/// Whether the `len` octets from `p` lie inside `buf`.
fn inside_octets(buf: &[u64], p: *const u8, len: usize) -> bool {
    let start = buf.as_ptr() as usize;
    let end = start + buf.len() * 8;
    let at = p as usize;
    at >= start && at.checked_add(len).is_some_and(|e| e <= end)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The adapters of the test machine are read without error, and at least one usable name
    /// server remains after the filter (the runner has one, as it resolves names). The raw list
    /// may hold placeholders such as `fec0:0:0:ffff::1`; the filter of `dns` drops them.
    #[test]
    fn the_adapters_name_servers_are_read() {
        assert!(!servers().is_empty(), "no DNS server of an adapter");
        let usable = crate::dns::system_nameservers();
        assert!(!usable.is_empty(), "no usable DNS server");
        assert!(usable.iter().all(|ip| crate::dns::usable_server(*ip)));
    }

    /// The pointer check refuses what lies outside or runs past the buffer.
    #[test]
    fn pointers_outside_the_buffer_are_refused() {
        let buf = vec![0u64; 4];
        let p = buf.as_ptr().cast::<u8>();
        assert!(inside_octets(&buf, p, 32));
        assert!(!inside_octets(&buf, p, 33));
        assert!(!inside_octets(&buf, p.wrapping_add(40), 1));
        assert!(!inside::<u64>(&buf, std::ptr::null()));
        assert!(
            !inside::<u64>(&buf, p.wrapping_add(1).cast::<u64>()),
            "unaligned"
        );
    }
}
