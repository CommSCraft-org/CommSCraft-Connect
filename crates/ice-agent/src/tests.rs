use super::*;

fn rng(seed: u8) -> Random {
    // xorshift64: deterministic test randomness without short cycles.
    let mut s = 0x9E37_79B9_7F4A_7C15u64 ^ u64::from(seed);
    Box::new(move |b: &mut [u8]| {
        for x in b.iter_mut() {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            *x = (s >> 24) as u8;
        }
    })
}

fn host(foundation: &str, component: u8, addr: &str) -> Local {
    let a: SocketAddr = addr.parse().unwrap();
    Local {
        foundation: foundation.into(),
        component,
        transport: Transport::Udp,
        kind: Kind::Host,
        address: a,
        base: a,
        priority: commscraft_ice::candidate_priority(126, 0xffff, component),
    }
}

fn remote_of(l: &Local) -> Remote {
    Remote {
        foundation: l.foundation.clone(),
        component: l.component,
        kind: l.kind,
        transport: l.transport,
        address: l.address,
        priority: l.priority,
    }
}

fn pair_of_agents() -> (Agent, Agent) {
    let mut a = Agent::new(
        true,
        "AUFR".into(),
        "apassword-0123456789abcdef".into(),
        rng(1),
    );
    let mut b = Agent::new(
        false,
        "BUFR".into(),
        "bpassword-0123456789abcdef".into(),
        rng(2),
    );
    a.add_local(host("1", 1, "10.0.0.1:5000"));
    a.add_local(host("1", 2, "10.0.0.1:5001"));
    b.add_local(host("7", 1, "10.0.0.2:6000"));
    b.add_local(host("7", 2, "10.0.0.2:6001"));
    let (ra, rb): (Vec<Remote>, Vec<Remote>) = (
        a.locals().iter().map(remote_of).collect(),
        b.locals().iter().map(remote_of).collect(),
    );
    a.set_remote("BUFR", "bpassword-0123456789abcdef", rb, 0);
    b.set_remote("AUFR", "apassword-0123456789abcdef", ra, 0);
    (a, b)
}

/// Delivers packets between the two agents by base address.
fn deliver(
    from: &Agent,
    to: &mut Agent,
    packets: Vec<Transmit>,
    now: u64,
    drop: &dyn Fn(&Transmit) -> bool,
) -> (Vec<Transmit>, Vec<Event>) {
    let mut out = Vec::new();
    let mut events = Vec::new();
    for t in packets {
        if drop(&t) {
            continue;
        }
        let src = from.locals()[t.local].base;
        if let Some(i) = to.locals().iter().position(|l| l.base == t.to) {
            let (o, e) = to.on_stun(i, src, &t.data, now);
            out.extend(o);
            events.extend(e);
        }
    }
    (out, events)
}

fn run(
    a: &mut Agent,
    b: &mut Agent,
    until: u64,
    drop: &dyn Fn(&Transmit) -> bool,
) -> (Vec<Event>, Vec<Event>) {
    let (mut ea, mut eb) = (Vec::new(), Vec::new());
    let (mut to_b, mut to_a) = (Vec::new(), Vec::new());
    let mut now = 0;
    while now <= until {
        let (o, e) = a.on_tick(now);
        to_b.extend(o);
        ea.extend(e);
        let (o, e) = b.on_tick(now);
        to_a.extend(o);
        eb.extend(e);
        for _ in 0..4 {
            let (o, e) = deliver(a, b, std::mem::take(&mut to_b), now, drop);
            to_a.extend(o);
            eb.extend(e);
            let (o, e) = deliver(b, a, std::mem::take(&mut to_a), now, drop);
            to_b.extend(o);
            ea.extend(e);
        }
        now += 10;
    }
    (ea, eb)
}

/// ice-19 §5.7.2 with the values of IE-05.
#[test]
fn pair_priority_formula() {
    assert_eq!(
        pair_priority(2130706431, 16648703),
        (16648703u64 << 32) + 2 * 2130706431 + 1
    );
    assert_eq!(pair_priority(1, 2), (1u64 << 32) + 4);
}

/// Controlling and controlled agent find, check and nominate the host pairs for RTP and RTCP.
#[test]
fn two_agents_select_both_components() {
    let (mut a, mut b) = pair_of_agents();
    let (ea, eb) = run(&mut a, &mut b, 12_000, &|_| false);
    let rtp_a: SocketAddr = "10.0.0.2:6000".parse().unwrap();
    assert!(
        ea.contains(&Event::Usable {
            local: 0,
            remote: rtp_a
        }),
        "{ea:?}"
    );
    assert!(
        ea.contains(&Event::Selected {
            rtp: (0, rtp_a),
            rtcp: Some((1, "10.0.0.2:6001".parse().unwrap()))
        }),
        "{ea:?}"
    );
    assert!(
        eb.contains(&Event::Selected {
            rtp: (0, "10.0.0.1:5000".parse().unwrap()),
            rtcp: Some((1, "10.0.0.1:5001".parse().unwrap()))
        }),
        "{eb:?}"
    );
    // Both announced version 3: the peers switched to RFC 5389 and consent freshness runs.
    assert_eq!(a.format, PeerFormat::Rfc5389);
    let (o, e) = a.on_tick(12_000 + CONSENT_INTERVAL_MS);
    assert!(e.is_empty());
    assert!(o
        .iter()
        .all(|t| t.data.get(4..8) == Some(&stun::MAGIC_COOKIE.to_be_bytes()[..])));
}

#[test]
fn no_peer_means_failure_after_the_check_phase() {
    let (mut a, mut b) = pair_of_agents();
    let (ea, _) = run(&mut a, &mut b, 11_000, &|_| true);
    assert_eq!(ea, vec![Event::Failed("no valid candidate pair")]);
    // The diagnosis for the log names the candidates and the failed pairs, no credentials.
    let d = a.diagnosis();
    assert!(d.contains("local 0: c1 Host Udp 10.0.0.1:5000"), "{d}");
    assert!(d.contains("remote 0: c1 Host Udp"), "{d}");
    assert!(d.contains("Failed"), "{d}");
    assert!(!d.to_ascii_lowercase().contains("pwd"), "{d}");
}

/// The first checks go out in STUN-02 format plus an RFC 5389 duplicate (§3.1.5.2, IC-03), with
/// the MS-ICE2 attributes.
#[test]
fn first_checks_in_both_formats() {
    let (mut a, _) = pair_of_agents();
    let (o, _) = a.on_tick(0);
    assert_eq!(o.len(), 2);
    let legacy = Message::decode(&o[0].data).unwrap();
    let modern = Message::decode(&o[1].data).unwrap();
    assert_eq!(
        (legacy.format(), modern.format()),
        (stun::Format::Legacy, stun::Format::Rfc5389)
    );
    assert_eq!(legacy.get(stun::USERNAME), Some(&b"BUFR:AUFR"[..]));
    assert_eq!(
        legacy.get(stun::CANDIDATE_IDENTIFIER),
        Some(&b"1\0\0\0"[..])
    );
    assert!(legacy.get(stun::ICE_CONTROLLING).is_some() && legacy.get(stun::PRIORITY).is_some());
    let key = b"bpassword-0123456789abcdef";
    stun::verify_integrity(&o[0].data, Integrity::LegacySha1(key)).unwrap();
    stun::verify_fingerprint(&o[0].data).unwrap();
    stun::verify_integrity(&o[1].data, Integrity::Rfc5389(key)).unwrap();
}

fn request_from_peer(tid: [u8; 16], user: &[u8], with_mi: Option<&[u8]>, version: u32) -> Vec<u8> {
    let mut m = Message::new(BINDING_REQUEST, tid);
    m.push(stun::USERNAME, user.to_vec());
    m.push(stun::PRIORITY, 1u32.to_be_bytes().to_vec());
    m.push(stun::IMPLEMENTATION_VERSION, version.to_be_bytes().to_vec());
    let mut raw = m.encode().unwrap();
    if let Some(k) = with_mi {
        raw = stun::with_integrity(raw, Integrity::LegacySha1(k)).unwrap();
    }
    stun::with_fingerprint(raw).unwrap()
}

/// §3.1.5.2.2 / §3.1.5.2.3: validation of incoming requests and the response.
#[test]
fn incoming_request_validation() {
    let (_, mut b) = pair_of_agents();
    let from: SocketAddr = "10.0.0.1:5000".parse().unwrap();
    let pw = b"bpassword-0123456789abcdef";
    // Wrong ufrag or no fingerprint: discarded silently.
    assert!(b
        .on_stun(
            0,
            from,
            &request_from_peer([1; 16], b"XXXX:AUFR", Some(pw), 2),
            0
        )
        .0
        .is_empty());
    let mut no_fp = Message::new(BINDING_REQUEST, [2; 16]);
    no_fp.push(stun::USERNAME, b"BUFR:AUFR".to_vec());
    assert!(b.on_stun(0, from, &no_fp.encode().unwrap(), 0).0.is_empty());
    // No MI → 401, wrong MI → 431, both with USERNAME.
    for (mi, code) in [(None, 401), (Some(&b"wrong"[..]), 431)] {
        let (o, _) = b.on_stun(0, from, &request_from_peer([3; 16], b"BUFR:AUFR", mi, 2), 0);
        let r = Message::decode(&o[0].data).unwrap();
        assert_eq!(r.kind, BINDING_ERROR);
        assert_eq!(
            stun::decode_error(r.get(stun::ERROR_CODE).unwrap())
                .unwrap()
                .0,
            code
        );
        assert_eq!(r.get(stun::USERNAME), Some(&b"BUFR:AUFR"[..]));
    }
    // Valid legacy request (peer version 2): legacy response with the required attributes.
    let (o, _) = b.on_stun(
        0,
        from,
        &request_from_peer([4; 16], b"BUFR:AUFR", Some(pw), 2),
        0,
    );
    let r = Message::decode(&o[0].data).unwrap();
    assert_eq!(
        (r.kind, r.format()),
        (BINDING_RESPONSE, stun::Format::Legacy)
    );
    assert_eq!(
        stun::decode_xor_address(r.get(stun::XOR_MAPPED_ADDRESS).unwrap(), &r.transaction).unwrap(),
        from
    );
    stun::verify_integrity(&o[0].data, Integrity::LegacySha1(pw)).unwrap();
    stun::verify_fingerprint(&o[0].data).unwrap();
    assert_eq!(
        b.format,
        PeerFormat::Legacy,
        "IMPLEMENTATION-VERSION 2 ⇒ STUN-02 only"
    );
    // From now on only legacy checks, no RFC 5389 duplicates.
    let (o, _) = b.on_tick(10);
    assert!(o
        .iter()
        .all(|t| Message::decode(&t.data).unwrap().format() == stun::Format::Legacy));
}

/// §3.1.5.3.1 and ice-19 §7.1.2.1: forged or misrouted responses are ignored.
#[test]
fn response_validation() {
    let (mut a, _) = pair_of_agents();
    let (o, _) = a.on_tick(0);
    let req = Message::decode(&o[0].data).unwrap();
    let respond = |mapped: &str, key: &[u8]| {
        let mut r = Message::new(BINDING_RESPONSE, req.transaction);
        r.push(
            stun::XOR_MAPPED_ADDRESS,
            stun::encode_xor_address(mapped.parse().unwrap(), &req.transaction),
        );
        r.push(stun::USERNAME, b"BUFR:AUFR".to_vec());
        let raw = stun::with_integrity(r.encode().unwrap(), Integrity::LegacySha1(key)).unwrap();
        stun::with_fingerprint(raw).unwrap()
    };
    let key = b"bpassword-0123456789abcdef";
    let peer: SocketAddr = "10.0.0.2:6000".parse().unwrap();
    // Wrong password, wrong source address, 0.0.0.0: nothing happens.
    assert!(a
        .on_stun(0, peer, &respond("10.0.0.1:5000", b"nope"), 1)
        .1
        .is_empty());
    assert!(a
        .on_stun(
            0,
            "10.0.0.9:6000".parse().unwrap(),
            &respond("10.0.0.1:5000", key),
            1
        )
        .1
        .is_empty());
    assert!(a
        .on_stun(0, peer, &respond("0.0.0.0:5000", key), 1)
        .1
        .is_empty());
    assert!(a.pairs.iter().all(|p| p.state != State::Succeeded));
    // The genuine response makes the pair usable.
    let (_, e) = a.on_stun(0, peer, &respond("10.0.0.1:5000", key), 1);
    assert_eq!(
        e,
        vec![Event::Usable {
            local: 0,
            remote: peer
        }]
    );
}

#[test]
fn bounds() {
    let mut a = Agent::new(
        true,
        "AUFR".into(),
        "apassword-0123456789abcdef".into(),
        rng(3),
    );
    for i in 0..50 {
        a.add_local(host(
            &i.to_string(),
            1,
            &format!("10.0.1.{}:{}", i, 5000 + i),
        ));
    }
    assert_eq!(a.locals().len(), MAX_CANDIDATES);
    let remotes: Vec<Remote> = (0..50)
        .map(|i| Remote {
            foundation: format!("r{i}"),
            component: 1,
            kind: Kind::Host,
            transport: Transport::Udp,
            address: format!("10.0.2.{i}:7000").parse().unwrap(),
            priority: 1,
        })
        .collect();
    a.set_remote("BUFR", "bpassword-0123456789abcdef", remotes, 0);
    assert_eq!(a.pairs.len(), MAX_PAIRS);
    // Unusable remote addresses are not paired.
    let mut c = Agent::new(
        true,
        "AUFR".into(),
        "apassword-0123456789abcdef".into(),
        rng(4),
    );
    c.add_local(host("1", 1, "10.0.0.1:5000"));
    c.set_remote(
        "X",
        "y",
        vec![Remote {
            foundation: "z".into(),
            component: 1,
            kind: Kind::Host,
            transport: Transport::Udp,
            address: "0.0.0.0:1".parse().unwrap(),
            priority: 1,
        }],
        0,
    );
    assert!(c.pairs.is_empty());
}

/// ice-tcp-07 §4.2: TCP pairing rules and pruning of passive local candidates.
#[test]
fn tcp_pairing_rules() {
    let mut a = Agent::new(
        true,
        "AUFR".into(),
        "apassword-0123456789abcdef".into(),
        rng(5),
    );
    let mut act = host("2", 1, "10.0.0.1:443");
    act.transport = Transport::TcpActive;
    let mut pass = host("2", 1, "10.0.0.1:443");
    pass.transport = Transport::TcpPassive;
    let udp = host("1", 1, "10.0.0.1:5000");
    a.add_local(act);
    a.add_local(pass);
    a.add_local(udp);
    let remote = |t: Transport, port: u16| Remote {
        foundation: format!("r{port}"),
        component: 1,
        kind: Kind::Host,
        transport: t,
        address: format!("10.0.0.2:{port}").parse().unwrap(),
        priority: 1,
    };
    a.set_remote(
        "BUFR",
        "bpassword-0123456789abcdef",
        vec![
            remote(Transport::TcpPassive, 1),
            remote(Transport::TcpActive, 2),
            remote(Transport::Udp, 3),
        ],
        0,
    );
    let pairs: Vec<(usize, u16)> = a
        .pairs
        .iter()
        .map(|p| (p.local, a.remotes[p.remote].address.port()))
        .collect();
    assert!(pairs.contains(&(0, 1)), "tcp-act → tcp-pass");
    assert!(pairs.contains(&(2, 3)), "udp → udp");
    assert_eq!(
        pairs.len(),
        2,
        "no tcp-pass local pairs, no mixed transports: {pairs:?}"
    );
}

/// Issue #42: a peer cannot point checks at this host or the local link.
#[test]
fn loopback_and_link_local_remotes_ignored() {
    let mut a = Agent::new(
        true,
        "AUFR".into(),
        "apassword-0123456789abcdef".into(),
        rng(9),
    );
    a.add_local(host("1", 1, "10.0.0.1:5000"));
    let remote = |addr: &str| Remote {
        foundation: addr.into(),
        component: 1,
        kind: Kind::Host,
        transport: Transport::Udp,
        address: addr.parse().unwrap(),
        priority: 1,
    };
    a.set_remote(
        "X",
        "y",
        vec![
            remote("127.0.0.1:7000"),
            remote("169.254.3.4:7000"),
            remote("[::1]:7000"),
            remote("192.0.2.9:7000"),
        ],
        0,
    );
    assert_eq!(a.pairs.len(), 1, "only the routable candidate is paired");
}

/// [MS-ICE2BWM] §3.1.4.8.2.1, §3.1.5.2 (BW-03, BW-04): the bandwidth-managing callee refuses the
/// caller's site: it checks nothing, answers the caller's checks with 274, the caller fails
/// those pairs; no pair is selected and both sides fail.
#[test]
fn bandwidth_policy_274() {
    let (mut a, mut b) = pair_of_agents();
    b.set_restrictions(Restrictions {
        remote_site: true,
        ..Restrictions::default()
    });
    assert!(b.pairs.iter().all(|p| p.state == State::Failed));
    let saw_274 = std::cell::Cell::new(false);
    let watch = |t: &Transmit| {
        if let Ok(m) = Message::decode(&t.data) {
            if m.kind == BINDING_ERROR
                && m.get(stun::ERROR_CODE)
                    .and_then(|v| stun::decode_error(v).ok())
                    .map(|(c, _)| c)
                    == Some(274)
            {
                saw_274.set(true);
            }
        }
        false
    };
    let (ea, eb) = run(&mut a, &mut b, 40_000, &watch);
    assert!(saw_274.get(), "274 Disable Candidate sent");
    assert!(a.pairs.iter().all(|p| p.state == State::Failed));
    assert!(ea.iter().any(|e| matches!(e, Event::Failed(_))), "{ea:?}");
    assert!(!eb.iter().any(|e| matches!(e, Event::Selected { .. })));
}

/// 275: our own candidate is refused, the peer's is not – only that pair fails at the peer.
#[test]
fn bandwidth_policy_275() {
    let (mut a, mut b) = pair_of_agents();
    b.set_restrictions(Restrictions {
        local_site: true,
        ..Restrictions::default()
    });
    let codes = std::cell::RefCell::new(Vec::new());
    let watch = |t: &Transmit| {
        if let Ok(m) = Message::decode(&t.data) {
            if let Some((c, _)) = m
                .get(stun::ERROR_CODE)
                .and_then(|v| stun::decode_error(v).ok())
            {
                codes.borrow_mut().push(c);
            }
        }
        false
    };
    run(&mut a, &mut b, 40_000, &watch);
    assert!(codes.borrow().contains(&275));
    assert!(!codes.borrow().contains(&274));
    assert!(a.pairs.iter().all(|p| p.state == State::Failed));
}

/// Issue #484: a peer candidate on this host – one of our own addresses or one the adapter's
/// interface check names – is never paired, unless we test on loopback ourselves.
#[test]
fn candidates_on_this_host_are_not_paired() {
    let mut a = Agent::new(
        true,
        "AUFR".into(),
        "apassword-0123456789abcdef".into(),
        rng(1),
    );
    a.add_local(host("1", 1, "10.0.0.1:5000"));
    let here: std::net::IpAddr = "10.0.0.9".parse().unwrap();
    a.set_this_host(std::sync::Arc::new(move |ip| ip == here));
    let peer = |f: &str, addr: &str| remote_of(&host(f, 1, addr));
    a.set_remote(
        "BUFR",
        "bpassword-0123456789abcdef",
        vec![
            peer("2", "10.0.0.9:7000"),
            peer("3", "[::ffff:10.0.0.9]:7000"),
            peer("4", "10.0.0.1:7001"),
            peer("5", "127.0.0.1:7002"),
            peer("6", "10.0.0.2:6000"),
        ],
        0,
    );
    let kept: Vec<SocketAddr> = a.remotes.iter().map(|r| r.address).collect();
    assert_eq!(kept, vec!["10.0.0.2:6000".parse::<SocketAddr>().unwrap()]);

    // A local test on loopback keeps them.
    let mut t = Agent::new(
        true,
        "AUFR".into(),
        "apassword-0123456789abcdef".into(),
        rng(1),
    );
    t.add_local(host("1", 1, "127.0.0.1:5000"));
    t.set_this_host(std::sync::Arc::new(move |ip| ip == here));
    t.set_remote(
        "BUFR",
        "bpassword-0123456789abcdef",
        vec![peer("2", "10.0.0.9:7000"), peer("5", "127.0.0.1:7002")],
        0,
    );
    assert_eq!(t.remotes.len(), 2);
}

/// Two agents with the given roles; `rfc8445` per agent is set before the candidates arrive.
fn agents_with(roles: (bool, bool), rfc8445: (bool, bool)) -> (Agent, Agent) {
    let mut a = Agent::new(
        roles.0,
        "AUFR".into(),
        "apassword-0123456789abcdef".into(),
        rng(1),
    );
    let mut b = Agent::new(
        roles.1,
        "BUFR".into(),
        "bpassword-0123456789abcdef".into(),
        rng(2),
    );
    if rfc8445.0 {
        a.set_rfc8445();
    }
    if rfc8445.1 {
        b.set_rfc8445();
    }
    a.add_local(host("1", 1, "10.0.0.1:5000"));
    a.add_local(host("1", 2, "10.0.0.1:5001"));
    b.add_local(host("7", 1, "10.0.0.2:6000"));
    b.add_local(host("7", 2, "10.0.0.2:6001"));
    let (ra, rb): (Vec<Remote>, Vec<Remote>) = (
        a.locals().iter().map(remote_of).collect(),
        b.locals().iter().map(remote_of).collect(),
    );
    a.set_remote("BUFR", "bpassword-0123456789abcdef", rb, 0);
    b.set_remote("AUFR", "apassword-0123456789abcdef", ra, 0);
    (a, b)
}

fn selected(events: &[Event]) -> bool {
    events.iter().any(|e| matches!(e, Event::Selected { .. }))
}

/// RFC 8445 mode (both sides announced `ice2`): every check, response and consent request is
/// RFC 5389 STUN without the MS-ICE2 attributes (IMPLEMENTATION-VERSION, CANDIDATE-IDENTIFIER),
/// and the agents still select a pair for both components.
#[test]
fn rfc8445_checks_are_plain_rfc5389() {
    let (mut a, mut b) = agents_with((true, false), (true, true));
    let seen = std::cell::RefCell::new(Vec::new());
    let (ea, eb) = run(&mut a, &mut b, 12_000, &|t| {
        seen.borrow_mut().push(t.data.clone());
        false
    });
    assert!(selected(&ea) && selected(&eb), "{ea:?} {eb:?}");
    let seen = seen.into_inner();
    assert!(!seen.is_empty());
    for p in &seen {
        let m = Message::decode(p).unwrap();
        assert_eq!(m.format(), stun::Format::Rfc5389);
        assert!(m.get(stun::IMPLEMENTATION_VERSION).is_none());
        assert!(m.get(stun::CANDIDATE_IDENTIFIER).is_none());
    }
    assert!(a.rfc8445() && a.diagnosis().contains("RFC 8445"));
}

/// RFC 8445 mode discards the 2007 STUN format: towards a peer that still sends both formats,
/// only the RFC 5389 copies are answered, and the call connects over them.
#[test]
fn rfc8445_ignores_the_legacy_format() {
    let (mut a, mut b) = agents_with((true, false), (false, true));
    let (ea, eb) = run(&mut a, &mut b, 12_000, &|_| false);
    assert!(selected(&ea) && selected(&eb), "{ea:?} {eb:?}");
    // A legacy request straight to b is not answered.
    let (mut c, _) = agents_with((true, false), (false, false));
    let (out, _) = c.on_tick(0);
    let legacy: Vec<&Transmit> = out
        .iter()
        .filter(|t| Message::decode(&t.data).unwrap().format() == stun::Format::Legacy)
        .collect();
    assert!(!legacy.is_empty());
    let (_, mut d) = agents_with((true, false), (true, true));
    let src = c.locals()[legacy[0].local].base;
    let i = d
        .locals()
        .iter()
        .position(|l| l.base == legacy[0].to)
        .unwrap();
    let (o, _) = d.on_stun(i, src, &legacy[0].data, 0);
    assert!(o.is_empty(), "a legacy request is discarded");
    // The RFC 5389 copy of the same check is answered.
    let modern = out
        .iter()
        .find(|t| {
            t.to == legacy[0].to
                && Message::decode(&t.data).unwrap().format() == stun::Format::Rfc5389
        })
        .unwrap();
    let (o, _) = d.on_stun(i, src, &modern.data, 0);
    assert!(!o.is_empty());
}

/// RFC 8445 §7.3.1.1: two agents in the same role resolve the conflict by the tie-breaker – one
/// switches (by 487 or by itself), the pair priorities follow the new role, and a pair is
/// selected. Both controlling and both controlled, in both modes.
#[test]
fn role_conflicts_are_resolved() {
    for roles in [(true, true), (false, false)] {
        for mode in [(false, false), (true, true)] {
            let (mut a, mut b) = agents_with(roles, mode);
            let (ea, eb) = run(&mut a, &mut b, 15_000, &|_| false);
            assert_ne!(a.controlling, b.controlling, "{roles:?} {mode:?}");
            assert!(selected(&ea) && selected(&eb), "{roles:?} {mode:?}");
            for agent in [&a, &b] {
                for p in &agent.pairs {
                    let (l, r) = (&agent.locals[p.local], &agent.remotes[p.remote]);
                    assert_eq!(
                        p.priority,
                        agent.pair_prio(l, r),
                        "priorities follow the role"
                    );
                }
            }
        }
    }
}

/// RFC 8445 §14.3: a check is retransmitted no sooner than 500 ms (MS-ICE2 design: 100 ms), and
/// the check phase is not shortened to 5 s.
#[test]
fn rfc8445_retransmission_timeout() {
    for (mode, rto) in [(false, RTO_MS), (true, RTO_RFC8445_MIN_MS)] {
        let (mut a, _) = agents_with((true, false), (mode, mode));
        let mut first: HashMap<Vec<u8>, u64> = HashMap::new();
        let mut gap = u64::MAX;
        let mut now = 0;
        while now <= 3_000 {
            let (out, _) = a.on_tick(now);
            for t in out {
                let m = Message::decode(&t.data).unwrap();
                let key = m.transaction.to_vec();
                match first.get(&key) {
                    Some(t0) => gap = gap.min(now - t0),
                    None => {
                        first.insert(key, now);
                    }
                }
            }
            now += 10;
        }
        assert!(gap >= rto && gap < rto + 20, "mode {mode}: first gap {gap}");
    }
}

/// Both peers relay through the same TURN server: the peer's relayed candidate has the address
/// of our own allocation (another port). It is a destination like any other, not this host, so
/// the relayed pair is formed (a regression of the this-host rule found in the lab).
#[test]
fn a_relay_on_the_same_turn_server_is_paired() {
    let mut a = Agent::new(
        true,
        "AUFR".into(),
        "apassword-0123456789abcdef".into(),
        rng(1),
    );
    a.set_this_host(Arc::new(|ip: IpAddr| {
        ip == "10.0.0.1".parse::<IpAddr>().unwrap()
    }));
    a.add_local(host("1", 1, "10.0.0.1:5000"));
    let relay: SocketAddr = "203.0.113.5:40000".parse().unwrap();
    a.add_local(Local {
        foundation: "3".into(),
        component: 1,
        transport: Transport::Udp,
        kind: Kind::Relayed,
        address: relay,
        base: relay,
        priority: commscraft_ice::candidate_priority(0, 0xffff, 1),
    });
    let peer_relay: SocketAddr = "203.0.113.5:40002".parse().unwrap();
    a.set_remote(
        "BUFR",
        "bpassword-0123456789abcdef",
        vec![
            Remote {
                foundation: "9".into(),
                component: 1,
                kind: Kind::Relayed,
                transport: Transport::Udp,
                address: peer_relay,
                priority: 5,
            },
            // A host candidate of this host stays refused.
            Remote {
                foundation: "8".into(),
                component: 1,
                kind: Kind::Host,
                transport: Transport::Udp,
                address: "10.0.0.1:6000".parse().unwrap(),
                priority: 6,
            },
        ],
        0,
    );
    assert!(!a.pairs.is_empty(), "the relayed candidate is paired");
    assert!(a
        .pairs
        .iter()
        .all(|p| a.remotes[p.remote].address == peer_relay));
}

/// Media is taken from the peer's end of any pair that passed an authenticated check: before
/// the nomination each side may send on its own first valid pair. An address no check validated
/// is not the peer's.
#[test]
fn validated_addresses_are_the_peers() {
    let (mut a, mut b) = agents_with((true, false), (true, true));
    assert!(!a.validated("10.0.0.2:6000".parse().unwrap()));
    let (ea, _) = run(&mut a, &mut b, 12_000, &|_| false);
    assert!(selected(&ea));
    assert!(a.validated("10.0.0.2:6000".parse().unwrap()));
    assert!(!a.validated("10.0.0.2:7000".parse().unwrap()));
    assert!(!a.validated("192.0.2.9:6000".parse().unwrap()));
}

/// A valid legacy request from the peer with USE-CANDIDATE (ice-19 §7.2.1.5).
fn nominating_request(tid: [u8; 16], user: &[u8], key: &[u8]) -> Vec<u8> {
    let mut m = Message::new(BINDING_REQUEST, tid);
    m.push(stun::USERNAME, user.to_vec());
    m.push(stun::PRIORITY, 1u32.to_be_bytes().to_vec());
    m.push(stun::USE_CANDIDATE, Vec::new());
    m.push(stun::IMPLEMENTATION_VERSION, 2u32.to_be_bytes().to_vec());
    let raw = stun::with_integrity(m.encode().unwrap(), Integrity::LegacySha1(key)).unwrap();
    stun::with_fingerprint(raw).unwrap()
}

/// SR-71: every valid request is answered, but a flood of senders adds peer-reflexive
/// candidates only up to MAX_CANDIDATES (ice-19 §7.2.1.3), a known sender is no new
/// candidate, and a learned candidate is peer-reflexive on the local candidate's transport.
#[test]
fn peer_reflexive_learning_is_bounded() {
    let (_, mut b) = pair_of_agents();
    let pw = b"bpassword-0123456789abcdef";
    let known = b.remotes.len();
    for i in 0..60u8 {
        let from: SocketAddr = format!("192.0.2.{}:7000", i + 10).parse().unwrap();
        let (o, _) = b.on_stun(
            0,
            from,
            &request_from_peer([i; 16], b"BUFR:AUFR", Some(pw), 2),
            0,
        );
        let r = Message::decode(&o[0].data).unwrap();
        assert_eq!(r.kind, BINDING_RESPONSE, "request {i} answered");
    }
    assert_eq!(b.remotes.len(), MAX_CANDIDATES);
    assert!(b.pairs.len() <= MAX_PAIRS);
    let learned = b.remotes.get(known).unwrap();
    assert_eq!(
        (learned.kind, learned.transport, learned.component),
        (Kind::PeerReflexive, Transport::Udp, 1)
    );
    // Once full, a known sender is still answered and adds nothing.
    let again: SocketAddr = "192.0.2.15:7000".parse().unwrap();
    let (o, _) = b.on_stun(
        0,
        again,
        &request_from_peer([99; 16], b"BUFR:AUFR", Some(pw), 2),
        0,
    );
    assert!(!o.is_empty());
    assert_eq!(b.remotes.len(), MAX_CANDIDATES);
}

/// ice-19 §7.2.1.5: USE-CANDIDATE counts only at the controlled agent; a controlling agent
/// ignores it (the nomination is its own).
#[test]
fn use_candidate_counts_only_when_controlled() {
    let (mut a, mut b) = pair_of_agents();
    let to_b: SocketAddr = "10.0.0.1:5000".parse().unwrap();
    b.on_stun(
        0,
        to_b,
        &nominating_request([5; 16], b"BUFR:AUFR", b"bpassword-0123456789abcdef"),
        0,
    );
    assert!(b.pairs.iter().any(|p| p.use_candidate_received));
    let to_a: SocketAddr = "10.0.0.2:6000".parse().unwrap();
    a.on_stun(
        0,
        to_a,
        &nominating_request([6; 16], b"AUFR:BUFR", b"apassword-0123456789abcdef"),
        0,
    );
    assert!(a
        .pairs
        .iter()
        .all(|p| !p.use_candidate_received && !p.nominated));
}
