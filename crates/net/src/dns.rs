//! A minimal DNS client for SRV records (RFC 1035, RFC 2782), used for the MS-CONMGMT fallback when
//! Autodiscover gives no SIP access point.
//!
//! Security by design: DNS without DNSSEC can be spoofed, so the results are only hints – the
//! discovery layer keeps only targets inside the user's SIP domain (CON-16) and TLS verifies the
//! host name. Here: a random 16-bit ID, the answer must come from the queried server, carry the same
//! ID and the same question; parsing is bounded (packet size, record count, compression pointer
//! jumps); truncated UDP answers are retried over TCP.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use crate::NetError;

const TYPE_SRV: u16 = 33;
const CLASS_IN: u16 = 1;
const MAX_ANSWERS: usize = 64;
/// The least time a name server is given within a lookup (design).
const MIN_SHARE: Duration = Duration::from_secs(1);
/// The longest lookup (design).
const MAX_LOOKUP: Duration = Duration::from_secs(60);
/// Most name servers asked in one lookup (design; the system gives at most three).
const MAX_SERVERS: usize = 8;

/// One SRV answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Srv {
    /// The priority (lower first, RFC 2782).
    pub priority: u16,
    /// The weight among records of the same priority.
    pub weight: u16,
    /// The port.
    pub port: u16,
    /// The target host.
    pub target: String,
}

fn bad(what: &str) -> NetError {
    NetError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("DNS: {what}"),
    ))
}

/// Name servers from `/etc/resolv.conf` content (at most three, like the C library).
pub fn nameservers(resolv_conf: &str) -> Vec<IpAddr> {
    resolv_conf
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            (it.next() == Some("nameserver"))
                .then(|| it.next())
                .flatten()
        })
        .filter_map(|a| a.parse().ok())
        .take(3)
        .collect()
}

/// The system's name servers (at most three, no duplicates, only those [`usable_server`] takes): on Windows those of the network adapters that
/// are up, elsewhere those of `/etc/resolv.conf`; empty when there are none.
pub fn system_nameservers() -> Vec<IpAddr> {
    #[cfg(windows)]
    let servers = crate::dns_win::servers();
    #[cfg(not(windows))]
    let servers = std::fs::read_to_string("/etc/resolv.conf")
        .map(|c| nameservers(&c))
        .unwrap_or_default();
    let mut out: Vec<IpAddr> = Vec::new();
    for ip in servers.into_iter().filter(|ip| usable_server(*ip)) {
        if out.len() == 3 {
            break;
        }
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

/// Whether `ip` can be asked as a name server: not unspecified, multicast or broadcast, no IPv6
/// link-local address (it needs the adapter's zone, which an `IpAddr` lacks), not one of the
/// placeholders `fec0:0:0:ffff::1` to `::3` Windows lists when no IPv6 server is configured
/// (Microsoft Learn, "IPv6 DNS client: well-known site-local addresses", RFC 3879 deprecates
/// the prefix).
pub(crate) fn usable_server(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_multicast() && !v4.is_broadcast(),
        IpAddr::V6(v6) => {
            let placeholder =
                (1..=3).any(|n| v6 == std::net::Ipv6Addr::new(0xfec0, 0, 0, 0xffff, 0, 0, 0, n));
            !v6.is_unspecified()
                && !v6.is_multicast()
                && !v6.is_unicast_link_local()
                && !placeholder
        }
    }
}

/// The IP address in the octets of a Windows socket address (SOCKADDR_IN: 16 octets, family 2,
/// the address at offset 4; SOCKADDR_IN6: 28 octets, family 23, the address at offset 8; the family in host
/// order, little-endian on Windows), `None` for anything else or too short.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn windows_sockaddr(o: &[u8]) -> Option<IpAddr> {
    let family = u16::from_le_bytes([*o.first()?, *o.get(1)?]);
    match family {
        2 if o.len() >= 16 => {
            let a: [u8; 4] = o.get(4..8)?.try_into().ok()?;
            Some(IpAddr::from(a))
        }
        23 if o.len() >= 28 => {
            let a: [u8; 16] = o.get(8..24)?.try_into().ok()?;
            Some(IpAddr::from(a))
        }
        _ => None,
    }
}

/// Encodes the query for `name` (absolute, without trailing dot needed).
pub fn build_query(id: u16, name: &str) -> Result<Vec<u8>, NetError> {
    let mut q = Vec::with_capacity(32 + name.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // RD; QDCOUNT 1
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.len() > 253 {
        return Err(bad("name too long"));
    }
    for label in name.split('.') {
        let len = u8::try_from(label.len())
            .ok()
            .filter(|l| (1..=63).contains(l))
            .ok_or_else(|| bad("label"))?;
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(bad("label characters"));
        }
        q.push(len);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&TYPE_SRV.to_be_bytes());
    q.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok(q)
}

fn u16_at(p: &[u8], at: usize) -> Result<u16, NetError> {
    match p.get(at..at + 2) {
        Some(&[a, b]) => Ok(u16::from_be_bytes([a, b])),
        _ => Err(bad("truncated")),
    }
}

/// Reads a (possibly compressed) name; returns it and the offset after it in the original
/// position.
fn read_name(p: &[u8], mut at: usize) -> Result<(String, usize), NetError> {
    let mut labels: Vec<String> = Vec::new();
    let mut end = None;
    let mut jumps = 0;
    let mut total = 0;
    loop {
        let len = *p.get(at).ok_or_else(|| bad("truncated name"))?;
        match len {
            0 => {
                return Ok((labels.join("."), end.unwrap_or(at + 1)));
            }
            l if l & 0xc0 == 0xc0 => {
                let target = usize::from(u16_at(p, at)? & 0x3fff);
                jumps += 1;
                if jumps > 16 || target >= at {
                    // Only backward pointers: no loops.
                    return Err(bad("compression pointer"));
                }
                end.get_or_insert(at + 2);
                at = target;
            }
            l if l & 0xc0 == 0 => {
                let l = usize::from(l);
                let label = p
                    .get(at + 1..at + 1 + l)
                    .ok_or_else(|| bad("truncated label"))?;
                total += l + 1;
                if total > 255 {
                    return Err(bad("name too long"));
                }
                labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
                at += 1 + l;
            }
            _ => return Err(bad("label type")),
        }
    }
}

/// Parses an answer to `query`; `Ok(None)` if the answer is truncated (retry over TCP).
pub fn parse_answer(query: &[u8], p: &[u8]) -> Result<Option<Vec<Srv>>, NetError> {
    if p.len() < 12 || p.len() > 65535 {
        return Err(bad("size"));
    }
    if p.get(..2) != query.get(..2) {
        return Err(bad("ID mismatch"));
    }
    let flags = u16_at(p, 2)?;
    if flags & 0x8000 == 0 {
        return Err(bad("not a response"));
    }
    if flags & 0x0200 != 0 {
        return Ok(None);
    }
    let rcode = flags & 0x000f;
    if rcode == 3 {
        return Ok(Some(Vec::new())); // NXDOMAIN
    }
    if rcode != 0 {
        return Err(bad("server error"));
    }
    if u16_at(p, 4)? != 1 {
        return Err(bad("question count"));
    }
    let question = query.get(12..).ok_or_else(|| bad("query"))?;
    if p.get(12..12 + question.len())
        .map(|q| q.to_ascii_lowercase())
        != Some(question.to_ascii_lowercase())
    {
        return Err(bad("question mismatch"));
    }
    let ancount = usize::from(u16_at(p, 6)?);
    if ancount > MAX_ANSWERS {
        return Err(bad("too many answers"));
    }
    let mut at = 12 + question.len();
    let mut out = Vec::new();
    for _ in 0..ancount {
        let (_, after) = read_name(p, at)?;
        let rtype = u16_at(p, after)?;
        let class = u16_at(p, after + 2)?;
        let rdlen = usize::from(u16_at(p, after + 8)?);
        let rdata = after + 10;
        if p.len() < rdata + rdlen {
            return Err(bad("truncated record"));
        }
        if rtype == TYPE_SRV && class == CLASS_IN {
            if rdlen < 7 {
                return Err(bad("SRV record"));
            }
            let (target, _) = read_name(p, rdata + 6)?;
            out.push(Srv {
                priority: u16_at(p, rdata)?,
                weight: u16_at(p, rdata + 2)?,
                port: u16_at(p, rdata + 4)?,
                target,
            });
        }
        at = rdata + rdlen;
    }
    Ok(Some(out))
}

/// Looks up SRV records of `name` at the given name servers. `id` comes from the CSPRNG.
///
/// `timeout` bounds the whole lookup, not each server. The servers are asked in their order, each
/// in a thread of its own that may answer until the deadline: the next one is asked as well once
/// the one before has failed or has had its share of the time left (that time over the servers
/// still to ask, at least [`MIN_SHARE`]). So a server that does not answer – say of a VPN adapter
/// that is up but unreachable – costs only its share, a slow but working first server still
/// counts when it answers late, and the lookup ends by the deadline whatever the servers do.
///
/// The order is kept within each server's share: a later server is asked only after the one before
/// failed or had its share, and an empty answer (NXDOMAIN) counts only once every server before it
/// is done. Records from a later server win over a first server that is still silent after its
/// share – a silent and a slow server cannot be told apart, and waiting for the deadline would
/// cost what a dead server costs. That only chooses the way in: every target must lie in the
/// user's SIP domain (SR-16) and TLS verifies the host.
pub fn lookup_srv(
    servers: &[IpAddr],
    name: &str,
    id: u16,
    timeout: Duration,
) -> Result<Vec<Srv>, NetError> {
    let at: Vec<SocketAddr> = servers.iter().map(|ip| SocketAddr::new(*ip, 53)).collect();
    lookup_srv_at(&at, name, id, timeout)
}

fn lookup_srv_at(
    servers: &[SocketAddr],
    name: &str,
    id: u16,
    timeout: Duration,
) -> Result<Vec<Srv>, NetError> {
    let query = std::sync::Arc::new(build_query(id, name)?);
    let servers = servers
        .get(..servers.len().min(MAX_SERVERS))
        .unwrap_or_default();
    // The deadline as an instant (the time bounded, so the addition cannot overflow).
    let start = Instant::now();
    let end = start.checked_add(timeout.min(MAX_LOOKUP)).unwrap_or(start);
    let (tx, rx) = std::sync::mpsc::channel();
    // Which servers are done (answered or failed), and an empty answer kept back while a server
    // before it in the order may still name records (split DNS: the internal server first).
    let mut done = vec![false; servers.len()];
    let mut empty: Option<usize> = None;
    let (mut asked, mut failed) = (0, 0);
    let mut next = start;
    let mut last = bad("no name server");
    loop {
        let now = Instant::now();
        let finished = done.iter().filter(|d| **d).count();
        // An empty answer counts once every server before it is done.
        if let Some(at) = empty {
            if done.get(..at).is_some_and(|d| d.iter().all(|d| *d)) || finished == servers.len() {
                return Ok(Vec::new());
            }
        }
        if now >= end {
            if empty.is_some() {
                return Ok(Vec::new());
            }
            // A server's own error says more than the deadline.
            return Err(if failed > 0 {
                last
            } else {
                bad("no answer in time")
            });
        }
        // Ask the next server once the ones before are done or the last had its share.
        if let Some(&addr) = servers
            .get(asked)
            .filter(|_| now >= next || finished == asked)
        {
            let (query, tx, n) = (query.clone(), tx.clone(), asked);
            let spawned = std::thread::Builder::new()
                .name("dns".into())
                .spawn(move || {
                    let _ = tx.send((n, ask(addr, &query, end)));
                });
            if let Some(d) = done.get_mut(asked).filter(|_| spawned.is_err()) {
                *d = true;
                failed += 1;
                last = bad("no thread for the lookup");
            }
            asked += 1;
            let rest = u32::try_from(servers.len() - asked + 1).unwrap_or(u32::MAX);
            let share = (end.saturating_duration_since(now) / rest).max(MIN_SHARE);
            next = now.checked_add(share).map_or(end, |n| n.min(end));
            continue;
        }
        if finished == asked && asked == servers.len() {
            return Err(last); // every server failed (or there is none)
        }
        let until = if asked < servers.len() { next } else { end };
        // A timeout only means it is time to look again.
        if let Ok((n, result)) = rx.recv_timeout(until.saturating_duration_since(now)) {
            if let Some(d) = done.get_mut(n) {
                *d = true;
            }
            match result {
                Ok(r) if !r.is_empty() => return Ok(r),
                Ok(_) => empty = Some(empty.map_or(n, |e| e.min(n))),
                Err(e) => {
                    failed += 1;
                    last = e;
                }
            }
        }
    }
}

/// One server's answer by `stop`: over UDP, over TCP when that is truncated.
fn ask(addr: SocketAddr, query: &[u8], stop: Instant) -> Result<Vec<Srv>, NetError> {
    match udp(addr, query, stop)? {
        Some(r) => Ok(r),
        None => {
            parse_answer(query, &tcp(addr, query, stop)?)?.ok_or_else(|| bad("truncated over TCP"))
        }
    }
}

/// Whether `p` is a response to `query` at all (same ID and question), right or wrong; what is
/// not is a stray or forged datagram.
fn responds_to(query: &[u8], p: &[u8]) -> bool {
    let question = query.get(12..).unwrap_or_default();
    let echoed = p
        .get(12..12 + question.len())
        .is_some_and(|q| q.eq_ignore_ascii_case(question));
    // An error answer often comes without the question (REFUSED, FORMERR): it still is the
    // server's answer.
    let bare_error = p.get(3).is_some_and(|f| f & 0x0f != 0) && p.get(4..6) == Some(&[0, 0][..]);
    p.len() >= 12
        && p.get(..2) == query.get(..2)
        && p.get(2).is_some_and(|f| f & 0x80 != 0)
        && (echoed || bare_error)
}

/// What is left until `stop`, or an error once it has passed.
fn until(stop: Instant) -> Result<Duration, NetError> {
    let wait = stop.saturating_duration_since(Instant::now());
    if wait.is_zero() {
        return Err(bad("no answer in time"));
    }
    Ok(wait)
}

/// The server's answer over UDP by `stop`: `None` when it is truncated (ask over TCP). A datagram
/// that is not the answer to our query (another ID or question – a stray or forged one) does not
/// end the wait: the next one is read until `stop`.
fn udp(addr: SocketAddr, query: &[u8], stop: Instant) -> Result<Option<Vec<Srv>>, NetError> {
    let bind: SocketAddr = if addr.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        ([0u16; 8], 0).into()
    };
    let sock = UdpSocket::bind(bind).map_err(NetError::Io)?;
    sock.connect(addr).map_err(NetError::Io)?; // only datagrams from this server are accepted
    sock.send(query).map_err(NetError::Io)?;
    let mut buf = vec![0u8; 4096];
    let mut last = bad("no answer in time");
    loop {
        let Ok(wait) = until(stop) else {
            return Err(last);
        };
        sock.set_read_timeout(Some(wait)).map_err(NetError::Io)?;
        let n = match sock.recv(&mut buf) {
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(last)
            }
            Err(e) => return Err(NetError::Io(e)),
        };
        let p = buf.get(..n).unwrap_or_default();
        if responds_to(query, p) {
            // The server's answer, an error too (REFUSED, SERVFAIL …): the next server's turn.
            return parse_answer(query, p);
        }
        last = bad("not an answer to the query");
    }
}

/// The server's answer over TCP by `stop`: the connection and every read get only what is left,
/// so a server sending slowly cannot hold the lookup beyond it.
fn tcp(addr: SocketAddr, query: &[u8], stop: Instant) -> Result<Vec<u8>, NetError> {
    let mut s = TcpStream::connect_timeout(&addr, until(stop)?).map_err(NetError::Connect)?;
    let len = u16::try_from(query.len()).map_err(|_| bad("query too long"))?;
    s.set_write_timeout(Some(until(stop)?))
        .map_err(NetError::Io)?;
    s.write_all(&len.to_be_bytes()).map_err(NetError::Io)?;
    s.write_all(query).map_err(NetError::Io)?;
    let mut l = [0u8; 2];
    read_by(&mut s, &mut l, stop)?;
    let mut buf = vec![0u8; usize::from(u16::from_be_bytes(l))];
    read_by(&mut s, &mut buf, stop)?;
    Ok(buf)
}

/// Fills `buf` from `s` by `stop`, each read waiting only for what is left.
fn read_by(s: &mut TcpStream, buf: &mut [u8], stop: Instant) -> Result<(), NetError> {
    let mut at = 0;
    while let Some(rest) = buf.get_mut(at..).filter(|r| !r.is_empty()) {
        s.set_read_timeout(Some(until(stop)?))
            .map_err(NetError::Io)?;
        match s.read(rest) {
            Ok(0) => return Err(bad("connection closed")),
            Ok(n) => at += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(NetError::Io(e)),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A UDP and a TCP socket on the same local port. Windows may refuse TCP on a port UDP got
    /// (a range it reserves for itself: WSAEACCES), so ports are tried until one takes both.
    fn udp_and_tcp_on_one_port() -> (UdpSocket, std::net::TcpListener) {
        for _ in 0..50 {
            let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
            if let Ok(tcp) = std::net::TcpListener::bind(udp.local_addr().unwrap()) {
                return (udp, tcp);
            }
        }
        panic!("no local port took both UDP and TCP");
    }

    /// An answer as a server would build it: the question, then SRV records whose owner name is a
    /// compression pointer to the question (0xc00c).
    fn answer(query: &[u8], records: &[(u16, u16, u16, &str)], flags: u16) -> Vec<u8> {
        let mut p = query.to_vec();
        p[2..4].copy_from_slice(&flags.to_be_bytes());
        p[6..8].copy_from_slice(&(records.len() as u16).to_be_bytes());
        for (prio, weight, port, target) in records {
            let mut rdata = Vec::new();
            rdata.extend(prio.to_be_bytes());
            rdata.extend(weight.to_be_bytes());
            rdata.extend(port.to_be_bytes());
            for l in target.split('.') {
                rdata.push(l.len() as u8);
                rdata.extend(l.as_bytes());
            }
            rdata.push(0);
            p.extend([0xc0, 0x0c]);
            p.extend(TYPE_SRV.to_be_bytes());
            p.extend(CLASS_IN.to_be_bytes());
            p.extend(300u32.to_be_bytes());
            p.extend((rdata.len() as u16).to_be_bytes());
            p.extend(rdata);
        }
        p
    }

    #[test]
    fn query_and_answer() {
        let q = build_query(0x1234, "_sipinternaltls._tcp.contoso.com").unwrap();
        assert_eq!(&q[..2], &[0x12, 0x34]);
        assert_eq!(q[12], 15, "first label length");
        let a = answer(
            &q,
            &[
                (0, 0, 5061, "pool1.contoso.com"),
                (10, 5, 5061, "pool2.contoso.com"),
            ],
            0x8180,
        );
        let r = parse_answer(&q, &a).unwrap().unwrap();
        assert_eq!(
            r,
            vec![
                Srv {
                    priority: 0,
                    weight: 0,
                    port: 5061,
                    target: "pool1.contoso.com".into()
                },
                Srv {
                    priority: 10,
                    weight: 5,
                    port: 5061,
                    target: "pool2.contoso.com".into()
                },
            ]
        );
        assert_eq!(
            nameservers("# x\nnameserver 127.0.0.53\noptions edns0\nnameserver ::1\n"),
            vec![
                "127.0.0.53".parse::<IpAddr>().unwrap(),
                "::1".parse::<IpAddr>().unwrap(),
            ]
        );
    }

    /// A server that does not answer costs only its share of the lookup's time: the next one is
    /// asked and answers in time; with silent servers only, the lookup ends by its deadline.
    #[test]
    fn a_silent_server_costs_only_its_share() {
        let silent = || UdpSocket::bind("127.0.0.1:0").unwrap();
        let (dead1, dead2) = (silent(), silent());
        let good = UdpSocket::bind("127.0.0.1:0").unwrap();
        let good_at = good.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, from) = good.recv_from(&mut buf).unwrap();
            let reply = answer(&buf[..n], &[(0, 0, 5061, "pool1.contoso.test")], 0x8180);
            good.send_to(&reply, from).unwrap();
        });
        // The lookup's result and how long it took.
        let timed = |servers: &[SocketAddr], id: u16, secs: u64| {
            let t = Instant::now();
            let r = lookup_srv_at(
                servers,
                "_sip._tls.contoso.test",
                id,
                Duration::from_secs(secs),
            );
            (r, t.elapsed())
        };
        let (r, took) = timed(&[dead1.local_addr().unwrap(), good_at], 7, 4);
        assert_eq!(r.unwrap()[0].target, "pool1.contoso.test");
        assert!(
            took >= Duration::from_secs(2) && took < Duration::from_secs(3),
            "{took:?}"
        );
        let dead = [dead1.local_addr().unwrap(), dead2.local_addr().unwrap()];
        let (r, took) = timed(&dead, 8, 2);
        assert!(r.is_err() && took < Duration::from_millis(2500), "{took:?}");
        // Fewer seconds than servers: each still gets a second, the deadline ends it.
        let (r, took) = timed(&[dead[0], dead[1], dead[0]], 9, 2);
        assert!(r.is_err() && took < Duration::from_millis(2500), "{took:?}");
    }

    /// Time a failing server did not use goes to the next one; a stray datagram (another ID) does
    /// not drop a server whose answer follows; a server sending over TCP one byte at a time is
    /// cut off at the deadline.
    #[test]
    fn time_is_handed_on_and_strays_are_skipped() {
        let quick_fail = UdpSocket::bind("127.0.0.1:0").unwrap();
        let fail_at = quick_fail.local_addr().unwrap();
        drop(quick_fail); // nothing listens: refused at once (or silent, then its share)
        let good = UdpSocket::bind("127.0.0.1:0").unwrap();
        let good_at = good.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, from) = good.recv_from(&mut buf).unwrap();
            // A stray datagram first, then the answer after the share of an even split.
            let mut stray = answer(&buf[..n], &[(0, 0, 5061, "evil.example.test")], 0x8180);
            stray[0] ^= 0xff;
            good.send_to(&stray, from).unwrap();
            std::thread::sleep(Duration::from_millis(1300));
            let reply = answer(&buf[..n], &[(0, 0, 5061, "pool1.contoso.test")], 0x8180);
            good.send_to(&reply, from).unwrap();
        });
        let r = lookup_srv_at(
            &[fail_at, good_at],
            "_sip._tls.contoso.test",
            5,
            Duration::from_secs(2),
        );
        assert_eq!(r.unwrap()[0].target, "pool1.contoso.test");

        // TCP: a truncated UDP answer, then one byte every 300 ms over TCP.
        let (udp_srv, tcp_srv) = udp_and_tcp_on_one_port();
        let at = udp_srv.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, from) = udp_srv.recv_from(&mut buf).unwrap();
            udp_srv
                .send_to(&answer(&buf[..n], &[], 0x8380), from)
                .unwrap();
        });
        std::thread::spawn(move || {
            let (mut c, _) = tcp_srv.accept().unwrap();
            for _ in 0..100 {
                std::thread::sleep(Duration::from_millis(300));
                if c.write_all(&[0]).is_err() {
                    return;
                }
            }
        });
        let t = Instant::now();
        assert!(lookup_srv_at(&[at], "_sip._tls.contoso.test", 6, Duration::from_secs(2)).is_err());
        assert!(
            t.elapsed() < Duration::from_millis(2500),
            "{:?}",
            t.elapsed()
        );
    }

    /// A server's own error answer (REFUSED, also without the question) hands on to the next server
    /// at once; a slow first server that answers after its share still counts while the next one is
    /// asked as well, and a later server's empty answer does not win over its records (split DNS).
    #[test]
    fn errors_move_on_and_late_answers_count() {
        // A server answering after `delay` with `flags` and the given target.
        let server = |delay: u64, flags: u16, target: &'static str| {
            let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            let at = sock.local_addr().unwrap();
            std::thread::spawn(move || {
                let mut buf = [0u8; 512];
                let (n, from) = sock.recv_from(&mut buf).unwrap();
                std::thread::sleep(Duration::from_millis(delay));
                let records: &[(u16, u16, u16, &str)] = &[(0, 0, 5061, target)];
                sock.send_to(&answer(&buf[..n], records, flags), from)
                    .unwrap();
            });
            at
        };
        let refusing = server(0, 0x8185, "refused.contoso.test");
        let good = server(0, 0x8180, "pool1.contoso.test");
        let t = Instant::now();
        let r = lookup_srv_at(
            &[refusing, good],
            "_sip._tls.contoso.test",
            3,
            Duration::from_secs(4),
        );
        assert_eq!(r.unwrap()[0].target, "pool1.contoso.test");
        assert!(
            t.elapsed() < Duration::from_millis(500),
            "{:?}",
            t.elapsed()
        );

        // REFUSED without the question section (a bare header) hands on at once as well.
        let bare = UdpSocket::bind("127.0.0.1:0").unwrap();
        let bare_at = bare.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (_, from) = bare.recv_from(&mut buf).unwrap();
            let mut header = [0u8; 12];
            header[..2].copy_from_slice(&buf[..2]);
            header[2..4].copy_from_slice(&0x8185u16.to_be_bytes());
            bare.send_to(&header, from).unwrap();
        });
        let good = server(0, 0x8180, "pool1.contoso.test");
        let t = Instant::now();
        let r = lookup_srv_at(
            &[bare_at, good],
            "_sip._tls.contoso.test",
            2,
            Duration::from_secs(4),
        );
        assert_eq!(r.unwrap()[0].target, "pool1.contoso.test");
        assert!(
            t.elapsed() < Duration::from_millis(500),
            "{:?}",
            t.elapsed()
        );

        // Split DNS: the second server's NXDOMAIN does not win over the slower first server's
        // records.
        let internal = server(2000, 0x8180, "pool1.contoso.test");
        let public = server(0, 0x8183, "ignored.contoso.test");
        let r = lookup_srv_at(
            &[internal, public],
            "_sip._tls.contoso.test",
            1,
            Duration::from_secs(3),
        );
        assert_eq!(r.unwrap()[0].target, "pool1.contoso.test");
        // Only empty answers: empty, not an error.
        let (a, b) = (server(0, 0x8183, "x.test"), server(0, 0x8183, "y.test"));
        assert_eq!(
            lookup_srv_at(&[a, b], "_sip._tls.contoso.test", 0, Duration::from_secs(3)).unwrap(),
            vec![]
        );

        let slow = server(2000, 0x8180, "slow.contoso.test");
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let t = Instant::now();
        let r = lookup_srv_at(
            &[slow, silent.local_addr().unwrap()],
            "_sip._tls.contoso.test",
            4,
            Duration::from_secs(3),
        );
        assert_eq!(r.unwrap()[0].target, "slow.contoso.test");
        let took = t.elapsed();
        assert!(
            took >= Duration::from_secs(2) && took < Duration::from_millis(2800),
            "{took:?}"
        );
    }

    /// The Windows socket addresses and which name servers are asked.
    #[test]
    fn windows_name_servers_are_read_and_filtered() {
        let mut v4 = vec![2, 0, 0, 53, 192, 0, 2, 53];
        v4.extend([0; 8]);
        assert_eq!(windows_sockaddr(&v4), "192.0.2.53".parse().ok());
        assert_eq!(windows_sockaddr(&v4[..15]), None, "too short");
        let mut v6 = vec![23, 0, 0, 53, 0, 0, 0, 0];
        v6.extend([0x20, 0x01, 0x0d, 0xb8]);
        v6.extend([0; 11]);
        v6.push(0x35);
        v6.extend([0; 4]);
        assert_eq!(windows_sockaddr(&v6), "2001:db8::35".parse().ok());
        assert_eq!(windows_sockaddr(&v6[..27]), None, "too short");
        assert_eq!(windows_sockaddr(&[2, 0, 0]), None);
        assert_eq!(
            windows_sockaddr(&[17, 0, 0, 0, 1, 2, 3, 4]),
            None,
            "other family"
        );
        for ok in ["192.0.2.1", "2001:db8::1", "127.0.0.53"] {
            assert!(usable_server(ok.parse().unwrap()), "{ok}");
        }
        for bad in [
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "ff02::1",
            "fe80::1",
            "fec0:0:0:ffff::1",
            "fec0:0:0:ffff::3",
        ] {
            assert!(!usable_server(bad.parse().unwrap()), "{bad}");
        }
        assert!(usable_server("fec0:0:0:ffff::4".parse().unwrap()));
    }

    #[test]
    fn spoofed_or_broken_answers_are_refused() {
        let q = build_query(0x1234, "_sip._tls.contoso.com").unwrap();
        let good = answer(&q, &[(0, 0, 443, "sip.contoso.com")], 0x8180);
        let mut wrong_id = good.clone();
        wrong_id[1] ^= 1;
        assert!(parse_answer(&q, &wrong_id).is_err());
        let mut other_question = good.clone();
        other_question[13] = b'x';
        assert!(parse_answer(&q, &other_question).is_err());
        let mut not_response = good.clone();
        not_response[2] = 0x01;
        assert!(parse_answer(&q, &not_response).is_err());
        let mut servfail = good.clone();
        servfail[3] = 0x82;
        assert!(parse_answer(&q, &servfail).is_err());
        assert_eq!(
            parse_answer(&q, &answer(&q, &[], 0x8183)).unwrap(),
            Some(vec![]),
            "NXDOMAIN"
        );
        assert_eq!(
            parse_answer(&q, &answer(&q, &[], 0x8380)).unwrap(),
            None,
            "truncated"
        );
        let mut loop_ptr = good.clone();
        let n = q.len();
        loop_ptr[n] = 0xc0;
        loop_ptr[n + 1] = n as u8; // points to itself
        assert!(parse_answer(&q, &loop_ptr).is_err());
        assert!(parse_answer(&q, &good[..good.len() - 3]).is_err());
        assert!(build_query(1, "a..b").is_err());
        assert!(build_query(1, "a b.c").is_err());
    }

    #[test]
    fn mutated_answers_never_panic() {
        let q = build_query(7, "_sip._tls.contoso.com").unwrap();
        let good = answer(
            &q,
            &[
                (0, 0, 443, "sip.contoso.com"),
                (1, 1, 5061, "pool.contoso.com"),
            ],
            0x8180,
        );
        let mut s: u64 = 0xdead_beef_cafe_f00d;
        for _ in 0..20_000 {
            let mut p = good.clone();
            for _ in 0..4 {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                let i = (s as usize) % p.len();
                p[i] = (s >> 32) as u8;
            }
            let _ = parse_answer(&q, &p);
        }
    }
}
