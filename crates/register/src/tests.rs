//! Offline sign-in against a test registrar that follows MS-SIPAE §4.1 and MS-SIPREGE §4.1.1.
//! The test registrar runs the server side of NTLM with the same primitives (NTProofStr check,
//! session key decryption) and signs its responses with the server keys.

use super::*;
use crate::testing::*;
use commscraft_sipae::parse_auth_params;

fn only_send(events: Vec<Event>) -> Message {
    match events.as_slice() {
        [Event::Send(m)] => m.clone(),
        other => panic!("expected one Send, got {other:?}"),
    }
}

/// Runs the handshake up to the event after the final response.
fn sign_in(reg: &mut Registrar<Counter>, server: &mut Server) -> Vec<Event> {
    let r1 = reg.start(NOW);
    let r2 = only_send(reg.on_message(&server.handle(&r1), NOW));
    let r3 = only_send(reg.on_message(&server.handle(&r2), NOW));
    reg.on_message(&server.handle(&r3), NOW)
}

#[test]
fn full_sign_in_refresh_and_sign_out() {
    let mut reg = registrar();
    let mut server = Server::new();

    let r1 = reg.start(NOW);
    assert_eq!(r1.header_values("Authorization").count(), 0, "AE-20");
    let from = r1.from().unwrap().unwrap();
    assert_eq!(from.param("epid"), Some("8248ca9ebb"), "RE-03");
    let contact = r1.single("Contact").unwrap().unwrap();
    assert!(
        contact.contains(&format!("+sip.instance=\"<urn:uuid:{}>\"", reg.instance())),
        "RE-06"
    );
    assert_eq!(r1.single("ms-subnet").unwrap(), Some("192.0.2.0"));
    assert_eq!(
        r1.single("ms-keep-alive").unwrap(),
        Some("UAC;hop-hop=yes"),
        "CON-30"
    );
    assert!(r1
        .single("Via")
        .unwrap()
        .unwrap()
        .contains(";branch=z9hG4bK"));

    let r2 = only_send(reg.on_message(&server.handle(&r1), NOW));
    let a2 = r2.single("Authorization").unwrap().unwrap().to_string();
    assert!(
        a2.contains("gssapi-data=\"\"") && a2.contains("version=3"),
        "AE-24: {a2}"
    );
    assert_eq!(r2.cseq().unwrap().unwrap().number, 2);

    let r3 = only_send(reg.on_message(&server.handle(&r2), NOW));
    let a3 = r3.single("Authorization").unwrap().unwrap().to_string();
    assert!(
        a3.starts_with("NTLM opaque=\"BCDC0C9D\", qop=\"auth\""),
        "{a3}"
    );
    let (_, p) = parse_auth_params(&a3).unwrap();
    let token = base64::decode(&p.iter().find(|(k, _)| k == "gssapi-data").unwrap().1).unwrap();
    let flags = u32::from_le_bytes(token[60..64].try_into().unwrap());
    assert_ne!(flags & ntlm::flags::DATAGRAM, 0);
    assert_ne!(flags & ntlm::flags::EXTENDED_SESSIONSECURITY, 0);

    let events = reg.on_message(&server.handle(&r3), NOW);
    let expected = Registration {
        gruu: Some("sip:alice@contoso.com;opaque=user:epid:Qf0zQjsJ1l10mUe1Vlp5gAA;gruu".into()),
        expires: 7200,
        refresh_at: NOW + 5760,
        keepalive_timeout: Some(300),
    };
    assert_eq!(events, vec![Event::Registered(expected)]);
    assert!(reg.is_registered());

    assert!(reg.on_tick(NOW + 5759).is_empty());
    let refresh = only_send(reg.on_tick(NOW + 5760));
    assert!(refresh
        .single("Authorization")
        .unwrap()
        .unwrap()
        .contains("cnum=\"1\""));
    let events = reg.on_message(&server.handle(&refresh), NOW + 5760);
    assert!(
        matches!(events.as_slice(), [Event::Registered(r)] if r.refresh_at == NOW + 5760 + 5760)
    );

    let bye = reg.unregister(NOW + 6000).unwrap();
    assert_eq!(bye.expires().unwrap(), Some("0"), "RG-29");
    assert!(bye
        .single("Authorization")
        .unwrap()
        .unwrap()
        .contains("cnum=\"2\""));
    assert_eq!(
        reg.on_message(&server.handle(&bye), NOW + 6000),
        vec![Event::Unregistered]
    );
    assert!(!reg.is_registered());
}

#[test]
fn wrong_password_is_rejected() {
    let mut reg = registrar();
    let mut server = Server {
        password: "Other",
        ..Server::new()
    };
    assert_eq!(
        sign_in(&mut reg, &mut server),
        vec![Event::Failed(Failure::AuthenticationRejected)]
    );
}

#[test]
fn unauthenticated_success_is_refused() {
    let mut reg = registrar();
    let r1 = reg.start(NOW);
    let ok = Server::reply(&r1, 200, "OK");
    assert_eq!(
        reg.on_message(&ok, NOW),
        vec![Event::Failed(Failure::BadResponse(
            "registration without authentication"
        ))]
    );
}

#[test]
fn forged_final_response_is_dropped_and_times_out() {
    let mut reg = registrar();
    let mut server = Server::new();
    let r1 = reg.start(NOW);
    let r2 = only_send(reg.on_message(&server.handle(&r1), NOW));
    let r3 = only_send(reg.on_message(&server.handle(&r2), NOW));
    let _ = server.handle(&r3); // the real server would answer; an attacker answers instead:
    let mut forged = server.ok(&r3);
    for h in forged.headers.iter_mut().filter(|h| h.name == "Expires") {
        h.value = "60".into();
    }
    assert!(
        reg.on_message(&forged, NOW).is_empty(),
        "bad signature dropped"
    );
    let mut unsigned = server.ok(&r3);
    unsigned.headers.retain(|h| h.name != "Authentication-Info");
    assert!(
        reg.on_message(&unsigned, NOW).is_empty(),
        "unsigned 200 dropped"
    );
    assert!(!reg.is_registered());
    assert!(reg.on_tick(NOW + TRANSACTION_TIMEOUT - 1).is_empty());
    assert_eq!(
        reg.on_tick(NOW + TRANSACTION_TIMEOUT),
        vec![Event::Failed(Failure::Timeout)]
    );
}

#[test]
fn stray_responses_are_ignored() {
    let mut reg = registrar();
    let mut server = Server::new();
    let r1 = reg.start(NOW);
    let good = server.handle(&r1);
    let mut tweak = |name: &str, value: &str| {
        let mut m = good.clone();
        for h in m.headers.iter_mut().filter(|h| h.name == name) {
            h.value = value.to_string();
        }
        assert!(reg.on_message(&m, NOW).is_empty(), "{name}");
    };
    tweak("Call-ID", "other");
    tweak("CSeq", "7 REGISTER");
    tweak("Via", "SIP/2.0/TLS 192.0.2.1:4320;branch=z9hG4bKforged");
    tweak("From", "<sip:alice@contoso.com>;tag=forged");
    assert!(
        reg.on_message(&r1, NOW).is_empty(),
        "a request is not a response"
    );
    assert_eq!(reg.on_message(&good, NOW).len(), 1);
}

#[test]
fn weak_or_missing_challenges_fail_closed() {
    // Kerberos only: no supported challenge (Kerberos needs its adapter).
    let mut reg = registrar();
    let r1 = reg.start(NOW);
    let mut r = Server::reply(&r1, 401, "Unauthorized");
    r.push_header(
        "WWW-Authenticate",
        &format!("Kerberos realm=\"{REALM}\", targetname=\"sip/{TARGET}\", version=3"),
    );
    assert_eq!(
        reg.on_message(&r, NOW),
        vec![Event::Failed(Failure::NoSupportedChallenge)]
    );

    // No version parameter: version 2 is refused (downgrade protection).
    let mut reg = registrar();
    let r1 = reg.start(NOW);
    let mut r = Server::reply(&r1, 401, "Unauthorized");
    r.push_header(
        "WWW-Authenticate",
        &format!("NTLM realm=\"{REALM}\", targetname=\"{TARGET}\""),
    );
    assert_eq!(
        reg.on_message(&r, NOW),
        vec![Event::Failed(Failure::Auth(
            commscraft_sipae::Error::VersionTooLow(None)
        ))]
    );

    // NTLM without extended session security.
    let mut reg = registrar();
    let mut server = Server {
        flags: GOOD_FLAGS & !ntlm::flags::EXTENDED_SESSIONSECURITY,
        ..Server::new()
    };
    let r1 = reg.start(NOW);
    let r2 = only_send(reg.on_message(&server.handle(&r1), NOW));
    assert_eq!(
        reg.on_message(&server.handle(&r2), NOW),
        vec![Event::Failed(Failure::Ntlm(ntlm::Error::MissingFlag(
            ntlm::flags::EXTENDED_SESSIONSECURITY
        )))]
    );
}

#[test]
fn refresh_reporting_a_new_registration_means_lost() {
    let mut reg = registrar();
    let mut server = Server::new();
    assert!(matches!(
        sign_in(&mut reg, &mut server).as_slice(),
        [Event::Registered(_)]
    ));
    server.presence_action = "added";
    let refresh = only_send(reg.on_tick(NOW + 5760));
    assert_eq!(
        reg.on_message(&server.handle(&refresh), NOW + 5760),
        vec![Event::Failed(Failure::RegistrationLost)]
    );
}

#[test]
fn challenge_on_refresh_starts_over() {
    let mut reg = registrar();
    let mut server = Server::new();
    assert!(matches!(
        sign_in(&mut reg, &mut server).as_slice(),
        [Event::Registered(_)]
    ));
    let refresh = only_send(reg.on_tick(NOW + 5760));
    let mut r = Server::reply(&refresh, 401, "Unauthorized");
    r.push_header(
        "WWW-Authenticate",
        &format!("NTLM realm=\"{REALM}\", targetname=\"{TARGET}\", version=3"),
    );
    let again = only_send(reg.on_message(&r, NOW + 5760));
    assert_eq!(
        again.header_values("Authorization").count(),
        0,
        "AE-23: new SA"
    );
    assert!(!reg.is_registered());
}

/// [MS-SIPREGE] 20250819 §4.1.1 (p. 94): the REGISTER of the example carries a real NTLM
/// AUTHENTICATE_MESSAGE. It is NTLMv1 without extended session security or 128-bit keys
/// (24-byte LM and NT responses, flags 0x42908255, Windows version 5.2.3790). The CommSCraft
/// policy refuses such a server offer (OB-43; interop test IT-14).
#[test]
fn siprege_example_authenticate_is_ntlm_v1() {
    let b64 = "TlRMTVNTUAADAAAAGAAYAHoAAAAYABgAkgAAAAoACgBIAAAAEAAQAFIAAAAYABgAYgAAABAAEACqAAAAVYK\
               QQgUCzg4AAAAPTgBUAEQARQBWAHMAVQBuAGsAYQByAGEAbgBTAEEATgBLAEEAUgBBAE4ALQBEAEUAVgDnJVs84fE5\
               9ziCDecY7XprbBXcdABFbpbnJVs84fE59ziCDecY7XprbBXcdABFbpZwMLke/elE9fi69enePNxU";
    let m = base64::decode(b64).unwrap();
    assert_eq!(m.len(), 186);
    assert_eq!(&m[..12], b"NTLMSSP\0\x03\0\0\0");
    let flags = u32::from_le_bytes(m[60..64].try_into().unwrap());
    assert_eq!(flags, 0x4290_8255);
    assert_eq!(&m[12..14], &[0x18, 0x00], "24-byte LM response");
    assert_eq!(&m[20..22], &[0x18, 0x00], "24-byte NT response: NTLMv1");
    assert_eq!(flags & ntlm::flags::EXTENDED_SESSIONSECURITY, 0);
    assert!(ntlm::choose_flags(flags).is_err());
}

#[test]
fn configuration_is_validated() {
    let bad = |f: fn(&mut Config)| {
        let mut c = config();
        f(&mut c);
        Registrar::new(c, Password::new("x".into()), Counter(0)).unwrap_err()
    };
    assert_eq!(
        bad(|c| c.aor = "sip:alice@contoso.com>\r\nX: y".into()),
        ConfigError::Aor
    );
    assert_eq!(bad(|c| c.aor = "tel:+4930123".into()), ConfigError::Aor);
    assert_eq!(bad(|c| c.epid = "not-hex".into()), ConfigError::Epid);
    assert_eq!(bad(|c| c.local_host = "a;b".into()), ConfigError::LocalHost);
    assert_eq!(
        bad(|c| c.user_agent = "x\r\n".into()),
        ConfigError::UserAgent
    );
    assert_eq!(
        format!("{:?}", Password::new("secret".into())),
        "Password(<redacted>)"
    );
    assert!(!format!("{:?}", registrar()).contains("Password"));
}

/// The MS-SIPAE signature does not cover the Contact header (§3.2.4.1 step 2): a changed Contact
/// `expires` still verifies. The client therefore takes the expiry from the signed Expires header;
/// the GRUU in the Contact is only protected by TLS (documented in docs/security.md).
#[test]
fn expiry_comes_from_the_signed_header() {
    let mut reg = registrar();
    let mut server = Server::new();
    let r1 = reg.start(NOW);
    let r2 = only_send(reg.on_message(&server.handle(&r1), NOW));
    let r3 = only_send(reg.on_message(&server.handle(&r2), NOW));
    let mut ok = server.handle(&r3);
    for h in ok.headers.iter_mut().filter(|h| h.name == "Contact") {
        h.value = h.value.replace("expires=7200", "expires=60");
    }
    let events = reg.on_message(&ok, NOW);
    assert!(
        matches!(events.as_slice(), [Event::Registered(r)] if r.expires == 7200),
        "{events:?}"
    );
}

/// RG-50: the client version filter answers 403 with Warning 311 ([MS-SIPREGE] §3.4.2.5).
#[test]
fn client_version_block_is_reported() {
    let mut reg = registrar();
    let r1 = reg.start(NOW);
    let mut r = Server::reply(&r1, 403, "Forbidden");
    r.push_header(
        "Warning",
        "311 lcs.microsoft.com \"http://example.invalid/update\"",
    );
    assert_eq!(
        reg.on_message(&r, NOW),
        vec![Event::Failed(Failure::VersionBlocked(311))]
    );
}

/// A NOTIFY from the registrar in the registration dialog, signed with the server keys
/// (layout of MS-SIPREGE §4.1.3–4.1.5, pp. 96–97, with a well-formed To header: K-RG-4).
fn registrar_notify(
    server: &mut Server,
    reg_request: &Message,
    body: &str,
    extra: &[(&str, &str)],
) -> Message {
    let mut n = Message::request("NOTIFY", "sip:192.0.2.1:4320;transport=tls");
    n.push_header(
        "Via",
        "SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bKD948963B.BFDD97BF",
    );
    n.push_header("Max-Forwards", "70");
    n.push_header(
        "From",
        "<sip:alice@contoso.com>;tag=25498F391570ACE435E286F873E6AACC",
    );
    let tag = reg_request
        .from()
        .unwrap()
        .unwrap()
        .param("tag")
        .unwrap()
        .to_string();
    n.push_header(
        "To",
        &format!("<sip:alice@contoso.com>;tag={tag};epid=8248ca9ebb"),
    );
    n.push_header("Call-ID", reg_request.call_id().unwrap().unwrap());
    n.push_header("CSeq", "1 NOTIFY");
    n.push_header("Content-Type", "text/registration-event");
    n.push_header("Event", "registration-notify");
    n.push_header("subscription-state", "terminated;expires=0");
    for (k, v) in extra {
        n.push_header(k, v);
    }
    n.body = body.as_bytes().to_vec();
    server.sign(n)
}

fn registered() -> (Registrar<Counter>, Server, Message) {
    let mut reg = registrar();
    let mut server = Server::new();
    let r1 = reg.start(NOW);
    let r2 = only_send(reg.on_message(&server.handle(&r1), NOW));
    let r3 = only_send(reg.on_message(&server.handle(&r2), NOW));
    assert!(matches!(
        reg.on_message(&server.handle(&r3), NOW).as_slice(),
        [Event::Registered(_)]
    ));
    (reg, server, r3)
}

#[test]
fn deregister_notify_ends_the_registration() {
    let (mut reg, mut server, r3) = registered();
    let n = registrar_notify(
        &mut server,
        &r3,
        "deregistered;event=rejected",
        &[("ms-diagnostics-public", "4141;reason=\"User disabled\"")],
    );
    let events = reg.on_message(&n, NOW + 10);
    assert_eq!(events.len(), 2);
    match &events[0] {
        Event::Send(ok) => {
            assert_eq!(ok.status_code(), Some(200));
            assert_eq!(ok.cseq().unwrap().unwrap().method, "NOTIFY");
            assert!(
                ok.single("Authorization").unwrap().is_some(),
                "answer is signed"
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(events[1], Event::Deregistered(Deregistration::Rejected));
    assert!(!reg.is_registered());
}

#[test]
fn survivable_mode_keeps_the_registration() {
    let (mut reg, mut server, r3) = registered();
    let n = registrar_notify(
        &mut server,
        &r3,
        "  registered;event=userservices-unavailable\r\n",
        &[],
    );
    let events = reg.on_message(&n, NOW + 10);
    assert_eq!(events.last(), Some(&Event::SurvivableMode));
    assert!(reg.is_registered());
}

#[test]
fn preferred_registrar_is_reported_validated() {
    let (mut reg, mut server, r3) = registered();
    let n = registrar_notify(
        &mut server,
        &r3,
        "deregistered;event=preferred-registrar-change",
        &[(
            "P-Preferred-Registrar",
            "<sip:server1.contoso.com:5061;transport=tls>",
        )],
    );
    assert_eq!(
        reg.on_message(&n, NOW + 10).last(),
        Some(&Event::Deregistered(
            Deregistration::PreferredRegistrarChange(Some(
                "sip:server1.contoso.com:5061;transport=tls".into()
            ))
        ))
    );
}

#[test]
fn forged_or_foreign_notifies_are_dropped() {
    let (mut reg, mut server, r3) = registered();
    // Unsigned.
    let mut n = registrar_notify(&mut server, &r3, "deregistered;event=rejected", &[]);
    n.headers.retain(|h| h.name != "Authentication-Info");
    assert!(reg.on_message(&n, NOW).is_empty());
    // Wrong dialog: other Call-ID.
    let mut n = registrar_notify(&mut server, &r3, "deregistered;event=rejected", &[]);
    for h in n.headers.iter_mut().filter(|h| h.name == "Call-ID") {
        h.value = "other".into();
    }
    assert!(reg.on_message(&n, NOW).is_empty());
    // Wrong event package.
    let mut n = registrar_notify(&mut server, &r3, "deregistered;event=rejected", &[]);
    for h in n.headers.iter_mut().filter(|h| h.name == "Event") {
        h.value = "presence".into();
    }
    assert!(reg.on_message(&n, NOW).is_empty());
    // The example form "To: sip:alice@fabrikam.com>" (K-RG-4) is malformed and dropped.
    let mut n = registrar_notify(&mut server, &r3, "deregistered;event=rejected", &[]);
    for h in n.headers.iter_mut().filter(|h| h.name == "To") {
        h.value = h.value.replacen('<', "", 1);
    }
    assert!(reg.on_message(&n, NOW).is_empty());
    // Unknown body.
    let n = registrar_notify(&mut server, &r3, "deregistered;event=whatever", &[]);
    assert!(reg.on_message(&n, NOW).is_empty());
    assert!(reg.is_registered());
}

/// O-RG-1: a signed 301 after the handshake sends the client to its home pool.
#[test]
fn signed_redirect_to_home_pool() {
    let mut reg = registrar();
    let mut server = Server::new();
    let r1 = reg.start(NOW);
    let r2 = only_send(reg.on_message(&server.handle(&r1), NOW));
    let r3 = only_send(reg.on_message(&server.handle(&r2), NOW));
    assert!(
        matches!(server.handle(&r3).status_code(), Some(200)),
        "server learns the key"
    );
    let redirect = |contact: &str, server: &mut Server| {
        let mut r = Server::reply(&r3, 301, "Moved Permanently");
        r.push_header("Contact", contact);
        server.sign(r)
    };
    // Unsigned: dropped.
    let mut unsigned = redirect("<sip:pool2.contoso.com:5061;transport=tls>", &mut server);
    unsigned.headers.retain(|h| h.name != "Authentication-Info");
    assert!(reg.on_message(&unsigned, NOW).is_empty());
    // Plain TCP target: refused.
    let mut reg2 = registrar();
    let mut s2 = Server::new();
    let a = reg2.start(NOW);
    let b = only_send(reg2.on_message(&s2.handle(&a), NOW));
    let c = only_send(reg2.on_message(&s2.handle(&b), NOW));
    let _ = s2.handle(&c);
    let mut tcp = Server::reply(&c, 301, "Moved Permanently");
    tcp.push_header("Contact", "<sip:pool2.contoso.com:5060;transport=tcp>");
    let tcp = s2.sign(tcp);
    assert_eq!(
        reg2.on_message(&tcp, NOW),
        vec![Event::Failed(Failure::BadResponse("unusable redirect"))]
    );
    // Signed, TLS, in the domain.
    let ok = redirect("<sip:pool2.contoso.com:5061;transport=tls>", &mut server);
    assert_eq!(
        reg.on_message(&ok, NOW),
        vec![Event::Redirected(RedirectTarget {
            host: "pool2.contoso.com".into(),
            port: 5061,
            in_user_domain: true
        })]
    );
}

#[test]
fn ntlm_diagnostics_and_legacy_mode() {
    for legacy in [false, true] {
        let mut cfg = config();
        cfg.ntlm_legacy = legacy;
        let mut reg = Registrar::new(cfg, Password::new("Password".into()), Counter(1)).unwrap();
        let mut server = Server::new();
        let r1 = reg.start(NOW);
        let r2 = only_send(reg.on_message(&server.handle(&r1), NOW));
        let r3 = only_send(reg.on_message(&server.handle(&r2), NOW));
        let info = reg.ntlm_info().unwrap().clone();
        assert_eq!(info.sipae_version, Some(3));
        assert!(info.has_timestamp);
        assert_eq!(info.modern, !legacy);
        assert!(info
            .names
            .contains(&("NetBIOS domain", "Domain".to_string())));
        assert!(NtlmInfo::flag_names(info.chosen_flags.unwrap()).contains(&"DATAGRAM"));
        // Both variants are accepted by the test registrar.
        assert!(
            matches!(
                reg.on_message(&server.handle(&r3), NOW).as_slice(),
                [Event::Registered(_)]
            ),
            "legacy={legacy}"
        );
        let a3 = r3.single("Authorization").unwrap().unwrap().to_string();
        let (_, p) = parse_auth_params(&a3).unwrap();
        let token = base64::decode(&p.iter().find(|(k, _)| k == "gssapi-data").unwrap().1).unwrap();
        let lm_len = u16::from_le_bytes([token[12], token[13]]);
        assert_eq!(lm_len, if legacy { 24 } else { 0 });
    }
}

/// MS-SIPAE §3.2.5.1 step 6.8 (p. 26): a version 4 server gets a signed AUTHENTICATE request
/// (crand, cnum 1, response) and later requests continue with cnum 2.
#[test]
fn version_4_signs_the_authentication_request() {
    let mut reg = registrar();
    let mut server = Server {
        version: 4,
        ..Server::new()
    };
    let r1 = reg.start(NOW);
    let r2 = only_send(reg.on_message(&server.handle(&r1), NOW));
    let r3 = only_send(reg.on_message(&server.handle(&r2), NOW));
    let a3 = r3.single("Authorization").unwrap().unwrap().to_string();
    assert!(
        a3.contains("version=4") && a3.contains("cnum=\"1\"") && a3.contains("response=\""),
        "{a3}"
    );
    assert!(matches!(
        reg.on_message(&server.handle(&r3), NOW).as_slice(),
        [Event::Registered(_)]
    ));
    let refresh = only_send(reg.on_tick(NOW + 5760));
    assert!(refresh
        .single("Authorization")
        .unwrap()
        .unwrap()
        .contains("cnum=\"2\""));
    assert!(matches!(
        reg.on_message(&server.handle(&refresh), NOW + 5760)
            .as_slice(),
        [Event::Registered(_)]
    ));
}

/// A server version above 4 is answered with 4 (§3.2.5.1 step 6.8).
#[test]
fn higher_server_versions_are_answered_with_4() {
    let mut reg = registrar();
    let r1 = reg.start(NOW);
    let mut r = Server::reply(&r1, 401, "Unauthorized");
    r.push_header(
        "WWW-Authenticate",
        &format!("NTLM realm=\"{REALM}\", targetname=\"{TARGET}\", version=\"7\""),
    );
    let r2 = only_send(reg.on_message(&r, NOW));
    assert!(r2
        .single("Authorization")
        .unwrap()
        .unwrap()
        .ends_with("version=4"));
}

/// A Kerberos context of the test: a fixed AP-REQ and, as its GSS_GetMIC, NTLM signing with a
/// fixed key (any shared-key MIC serves to test the registrar's use of it).
struct FakeKerberos {
    fail: Option<&'static str>,
    lifetime: Option<u64>,
}

const KRB_KEY: [u8; 16] = [7; 16];
const AP_REQ: &[u8] = b"KRB_AP_REQ of the test";

impl KerberosProvider for FakeKerberos {
    fn context(&mut self, target: &str) -> Result<KerberosContext, String> {
        assert_eq!(
            target,
            format!("sip/{TARGET}"),
            "the challenge's targetname"
        );
        if let Some(why) = self.fail {
            return Err(why.into());
        }
        Ok(KerberosContext {
            token: AP_REQ.to_vec(),
            mic: Box::new(NtlmMic::client(&KRB_KEY)),
            lifetime: self.lifetime,
        })
    }

    /// The token carries the host and the channel binding it was made with.
    fn http_token(
        &mut self,
        host: &str,
        channel_binding: Option<&[u8]>,
    ) -> Result<Vec<u8>, String> {
        let mut t = format!("HTTP/{host}|").into_bytes();
        t.extend_from_slice(channel_binding.unwrap_or(b"none"));
        Ok(t)
    }
}

/// The Kerberos token for a web service is bound to the TLS connection it goes over: the
/// provider gets `tls-server-end-point:` and the hash of that connection's certificate (RFC 5929
/// §4), as NTLM does; without a certificate, or one RFC 5929 defines no binding for, none. A
/// sign-in without Kerberos, or a policy without Kerberos for the web services, makes no token.
#[test]
fn http_kerberos_is_bound_to_the_connection() {
    use sha2::Digest;
    // A synthetic certificate signed with sha256WithRSAEncryption (only the DER shape matters).
    let der = |tag: u8, body: &[u8]| {
        let mut v = vec![tag, body.len() as u8];
        v.extend_from_slice(body);
        v
    };
    let mut alg = der(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b],
    );
    alg.extend_from_slice(&[5, 0]);
    let mut body = der(0x30, &der(0x02, &[1]));
    body.extend(der(0x30, &alg));
    body.extend(der(0x03, &[0, 1]));
    let cert = der(0x30, &body);

    let mut reg = registrar().with_kerberos(Box::new(FakeKerberos {
        fail: None,
        lifetime: None,
    }));
    assert!(reg.uses_http_kerberos());
    let token = reg
        .http_kerberos("web.contoso.com", Some(&cert))
        .unwrap()
        .unwrap();
    let mut expect = b"HTTP/web.contoso.com|tls-server-end-point:".to_vec();
    expect.extend_from_slice(&sha2::Sha256::digest(&cert));
    assert_eq!(token, expect);
    // No certificate, or one without a defined binding: no channel binding.
    let token = reg.http_kerberos("web.contoso.com", None).unwrap().unwrap();
    assert_eq!(token, b"HTTP/web.contoso.com|none");
    let token = reg
        .http_kerberos("web.contoso.com", Some(b"not a certificate"))
        .unwrap()
        .unwrap();
    assert_eq!(token, b"HTTP/web.contoso.com|none");
    // Without Kerberos nothing is tried.
    let mut plain = registrar();
    assert!(!plain.uses_http_kerberos());
    assert!(plain
        .http_kerberos("web.contoso.com", Some(&cert))
        .is_none());
}

/// The server side of the Kerberos sign-in (MS-SIPAE §4.2/§4.3): checks the AP-REQ and, with
/// version 4, the client's signature; answers with a signed 200 OK.
fn kerberos_server(req: &Message, version: u32, server: &mut Server) -> Message {
    use commscraft_sipae::{signature_buffer, BufferParams, Direction};
    let auth = req.header_values("Authorization").next().unwrap();
    assert!(auth.starts_with("Kerberos "), "{auth}");
    let (_, params) = parse_auth_params(auth).unwrap();
    let get = |n: &str| params.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
    let target = format!("sip/{TARGET}");
    assert_eq!(get("targetname").as_deref(), Some(target.as_str()));
    assert_eq!(
        base64::decode(&get("gssapi-data").unwrap()).unwrap(),
        AP_REQ
    );
    if version >= 4 {
        let mut unsigned = req.clone();
        unsigned.headers.retain(|h| h.name != "Authorization");
        let buf = signature_buffer(
            &BufferParams {
                scheme: Scheme::Kerberos,
                rand: &get("crand").unwrap(),
                num: &get("cnum").unwrap(),
                realm: REALM,
                targetname: &target,
                version: Some(version),
            },
            &unsigned,
            Direction::Outgoing,
        )
        .unwrap();
        let response = get("response").unwrap();
        let token: Vec<u8> = (0..response.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&response[i..i + 2], 16).unwrap())
            .collect();
        assert!(
            NtlmMic::server(&KRB_KEY).verify_mic(buf.as_bytes(), &token),
            "the AP-REQ request is signed (§4.3 step 4)"
        );
    }
    // A 200 OK signed with the Kerberos context.
    let mut r = server.ok(req);
    r.headers.retain(|h| h.name != "Authentication-Info");
    let buf = signature_buffer(
        &BufferParams {
            scheme: Scheme::Kerberos,
            rand: "211639C4",
            num: "1",
            realm: REALM,
            targetname: &target,
            version: Some(version),
        },
        &r,
        Direction::Incoming,
    )
    .unwrap();
    let mic = NtlmMic::server(&KRB_KEY).get_mic(buf.as_bytes()).unwrap();
    let hex: String = mic.iter().map(|b| format!("{b:02x}")).collect();
    r.push_header(
        "Authentication-Info",
        &format!("Kerberos rspauth=\"{hex}\", srand=\"211639C4\", snum=\"1\", opaque=\"A9A0BB9C\", qop=\"auth\", targetname=\"{target}\", realm=\"{REALM}\""),
    );
    r
}

/// AE-25 (§4.2, §4.3): with a Kerberos provider the client answers the Kerberos challenge with one
/// REGISTER carrying the AP-REQ – signed from version 4 on – and the signed 200 OK registers.
#[test]
fn kerberos_sign_in() {
    for version in [3, 4] {
        let mut server = Server::new();
        server.version = version;
        server.key = Some([0; 16]);
        let mut reg = registrar().with_kerberos(Box::new(FakeKerberos {
            fail: None,
            lifetime: Some(36_000),
        }));
        let r1 = reg.start(NOW);
        let events = reg.on_message(&server.challenge_401(&r1), NOW);
        assert!(matches!(
            events.first(),
            Some(Event::Authentication {
                scheme: Scheme::Kerberos,
                fallback: None
            })
        ));
        let Some(Event::Send(r2)) = events.last() else {
            panic!("{events:?}")
        };
        let done = reg.on_message(&kerberos_server(r2, version, &mut server), NOW);
        assert!(
            matches!(done.as_slice(), [Event::Registered(_)]),
            "version {version}: {done:?}"
        );
        // Later requests are signed with the Kerberos context and carry the opaque value of the
        // first signed answer (Kerberos has no second challenge, §4.2 step 6).
        let mut m = Message::request("SUBSCRIBE", "sip:alice@contoso.com");
        reg.sign_request(&mut m).unwrap();
        let auth = m.header_values("Authorization").next().unwrap();
        assert!(auth.starts_with("Kerberos qop=\"auth\""), "{auth}");
        assert!(auth.contains("opaque=\"A9A0BB9C\""), "{auth}");
    }
}

/// Kerberos wanted but not possible (no ticket, no KDC): NTLM, and the reason is reported.
#[test]
fn kerberos_failure_falls_back_to_ntlm() {
    let mut server = Server::new();
    let mut reg = registrar().with_kerberos(Box::new(FakeKerberos {
        fail: Some("no credentials cache"),
        lifetime: None,
    }));
    let r1 = reg.start(NOW);
    let events = reg.on_message(&server.handle(&r1), NOW);
    assert!(matches!(
        events.first(),
        Some(Event::Authentication { scheme: Scheme::Ntlm, fallback: Some(why) }) if why == "Kerberos not used (no credentials cache)"
    ));
    let Some(Event::Send(r2)) = events.last() else {
        panic!("{events:?}")
    };
    assert!(r2
        .header_values("Authorization")
        .next()
        .unwrap()
        .starts_with("NTLM "));
    let r3 = only_send(reg.on_message(&server.handle(r2), NOW));
    let done = reg.on_message(&server.handle(&r3), NOW);
    assert!(
        matches!(done.as_slice(), [Event::Registered(_)]),
        "{done:?}"
    );
}

/// A registrar whose policy allows Kerberos only (SR-90).
fn strict_registrar() -> Registrar<Counter> {
    let mut cfg = crate::testing::config();
    cfg.auth = crate::AuthPolicy {
        sip: crate::Mechanisms::KERBEROS_ONLY,
        web: crate::Mechanisms::KERBEROS_ONLY,
    };
    Registrar::new(cfg, Password::new("Password".into()), Counter(1)).unwrap()
}

/// SR-90 (issue #488): under a Kerberos-only policy a working Kerberos signs in as before.
#[test]
fn kerberos_only_signs_in_with_kerberos() {
    let mut server = Server::new();
    server.version = 4;
    server.key = Some([0; 16]);
    let mut reg = strict_registrar().with_kerberos(Box::new(FakeKerberos {
        fail: None,
        lifetime: Some(36_000),
    }));
    let r1 = reg.start(NOW);
    let events = reg.on_message(&server.challenge_401(&r1), NOW);
    let Some(Event::Send(r2)) = events.last() else {
        panic!("{events:?}")
    };
    let done = reg.on_message(&kerberos_server(r2, 4, &mut server), NOW);
    assert!(
        matches!(done.as_slice(), [Event::Registered(_)]),
        "{done:?}"
    );
}

/// SR-90: under a Kerberos-only policy a failing Kerberos, a server without Kerberos or a
/// sign-in without Kerberos set up ends the sign-in – no NTLM REGISTER is sent – and says why.
#[test]
fn kerberos_only_fails_closed() {
    let refused = |events: Vec<Event>, why: &str| match events.as_slice() {
        [Event::Failed(Failure::PolicyRefused(r))] => {
            assert!(r.contains(why), "{r}");
            assert!(
                r.ends_with("the authentication policy allows no NTLM"),
                "{r}"
            );
        }
        other => panic!("{other:?}"),
    };
    let mut server = Server::new();
    let mut reg = strict_registrar().with_kerberos(Box::new(FakeKerberos {
        fail: Some("no credentials cache"),
        lifetime: None,
    }));
    let r1 = reg.start(NOW);
    refused(
        reg.on_message(&server.handle(&r1), NOW),
        "no credentials cache",
    );
    // The server offers NTLM only.
    let mut server = Server::new();
    let mut reg = strict_registrar().with_kerberos(Box::new(FakeKerberos {
        fail: None,
        lifetime: None,
    }));
    let r1 = reg.start(NOW);
    let mut ntlm_only = server.handle(&r1);
    ntlm_only
        .headers
        .retain(|h| !(h.name == "WWW-Authenticate" && h.value.starts_with("Kerberos")));
    refused(
        reg.on_message(&ntlm_only, NOW),
        "the server offers no Kerberos",
    );
    // No Kerberos provider at all.
    let mut server = Server::new();
    let mut reg = strict_registrar();
    let r1 = reg.start(NOW);
    refused(
        reg.on_message(&server.handle(&r1), NOW),
        "Kerberos is not set up",
    );
    // And the web services get no NTLM answer.
    let mut reg = strict_registrar();
    assert!(matches!(
        reg.http_ntlm(b"negotiate", b"challenge", NOW, None),
        Err(Failure::PolicyRefused(_))
    ));
}

/// SR-90: the compatibility policy (the default) keeps the fallback to NTLM, and a policy that
/// allows NTLM but not Kerberos never asks the Kerberos provider; the web services keep NTLM.
#[test]
fn compatibility_policy_keeps_ntlm() {
    let mut cfg = crate::testing::config();
    assert_eq!(cfg.auth, crate::AuthPolicy::default());
    cfg.auth.sip.kerberos = false;
    let mut server = Server::new();
    let mut reg = Registrar::new(cfg, Password::new("Password".into()), Counter(1))
        .unwrap()
        .with_kerberos(Box::new(FakeKerberos {
            fail: Some("must not be asked"),
            lifetime: None,
        }));
    let r1 = reg.start(NOW);
    let events = reg.on_message(&server.handle(&r1), NOW);
    let Some(Event::Send(r2)) = events.last() else {
        panic!("{events:?}")
    };
    assert!(r2
        .header_values("Authorization")
        .next()
        .unwrap()
        .starts_with("NTLM "));
    let r3 = only_send(reg.on_message(&server.handle(r2), NOW));
    let done = reg.on_message(&server.handle(&r3), NOW);
    assert!(
        matches!(done.as_slice(), [Event::Registered(_)]),
        "{done:?}"
    );
    let mut narrowed = crate::AuthPolicy::default();
    narrowed.web.kerberos = false;
    assert_eq!(
        crate::AuthPolicy::default().narrow(narrowed).web,
        crate::Mechanisms {
            kerberos: false,
            ..crate::Mechanisms::ALL
        }
    );
}

/// AE-35: before the ticket ends the client authenticates anew instead of refreshing.
#[test]
fn kerberos_context_is_renewed_before_the_ticket_ends() {
    let mut server = Server::new();
    server.key = Some([0; 16]);
    let mut reg = registrar().with_kerberos(Box::new(FakeKerberos {
        fail: None,
        lifetime: Some(3_000),
    }));
    let r1 = reg.start(NOW);
    let events = reg.on_message(&server.challenge_401(&r1), NOW);
    let Some(Event::Send(r2)) = events.last() else {
        panic!("{events:?}")
    };
    let done = reg.on_message(&kerberos_server(r2, 3, &mut server), NOW);
    let [Event::Registered(r)] = done.as_slice() else {
        panic!("{done:?}")
    };
    // The refresh (4/5 of 7200 s) comes after the ticket's end minus 5 minutes (2700 s).
    assert!(r.refresh_at > NOW + 2_700);
    let renew = reg.on_tick(r.refresh_at);
    let [Event::Send(m)] = renew.as_slice() else {
        panic!("{renew:?}")
    };
    assert_eq!(
        m.header_values("Authorization").count(),
        0,
        "a new unauthenticated REGISTER (AE-20)"
    );
}

/// A TLS-DSK handshake of the test: fixed tokens, two server flights, then NTLM signing with a
/// fixed key as the MIC (any shared-key MIC serves to test the registrar).
struct FakeTls {
    steps: u8,
    fail_at: Option<u8>,
}

const TLS_KEY: [u8; 16] = [9; 16];

impl TlsDskHandshake for FakeTls {
    fn hello(&mut self) -> Result<Vec<u8>, String> {
        Ok(b"client_hello".to_vec())
    }

    fn step(&mut self, token: &[u8]) -> Result<TlsDskStep, String> {
        self.steps += 1;
        if self.fail_at == Some(self.steps) {
            return Err("bad server certificate".into());
        }
        match self.steps {
            1 => {
                assert_eq!(token, b"server_hello..done");
                Ok(TlsDskStep::Send(b"certificate..finished".to_vec()))
            }
            _ => {
                assert_eq!(token, b"ccs+finished");
                Ok(TlsDskStep::Done {
                    mic: Box::new(NtlmMic::client(&TLS_KEY)),
                    lifetime: Some(180 * 86_400),
                })
            }
        }
    }
}

struct FakeTlsProvider {
    certificate: bool,
    fail_at: Option<u8>,
    /// How often the registrar discarded the certificate (SR-113).
    discarded: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl TlsDskProvider for FakeTlsProvider {
    fn start(&mut self, target: &str) -> Result<TlsDskStart, String> {
        assert_eq!(target, TARGET);
        Ok(if self.certificate {
            TlsDskStart::Handshake(Box::new(FakeTls {
                steps: 0,
                fail_at: self.fail_at,
            }))
        } else {
            TlsDskStart::NeedCertificate
        })
    }

    fn discard(&mut self) {
        self.discarded
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

fn tls_challenge(req: &Message, gssapi: Option<&[u8]>) -> Message {
    let mut r = Server::reply(req, 401, "Unauthorized");
    let mut v = format!("TLS-DSK realm=\"{REALM}\", targetname=\"{TARGET}\", version=4, sts-uri=\"https://{TARGET}/CertProv/CertProvisioningService.svc\"");
    if let Some(g) = gssapi {
        v = format!("TLS-DSK opaque=\"72118CF0\", gssapi-data=\"{}\", targetname=\"{TARGET}\", realm=\"{REALM}\", version=4", base64::encode(g));
    }
    r.push_header("WWW-Authenticate", &v);
    if gssapi.is_none() {
        r.push_header(
            "WWW-Authenticate",
            &format!("NTLM realm=\"{REALM}\", targetname=\"{TARGET}\", version=4"),
        );
    }
    r
}

fn send_of(events: &[Event]) -> Message {
    match events.last() {
        Some(Event::Send(m)) => m.clone(),
        other => panic!("expected a Send, got {other:?}"),
    }
}

fn param(m: &Message, name: &str) -> Option<String> {
    let auth = m.header_values("Authorization").next()?;
    let (_, params) = parse_auth_params(auth).ok()?;
    params.into_iter().find(|(k, _)| k == name).map(|(_, v)| v)
}

/// AE-26/AE-27 (§4.4): client_hello, the client's flight after the server's, then – after the
/// server's finished – a signed REGISTER without a token; the signed 200 OK registers.
#[test]
fn tls_dsk_sign_in() {
    use commscraft_sipae::{signature_buffer, BufferParams, Direction};
    let mut server = Server::new();
    server.version = 4;
    let mut reg = registrar().with_tls_dsk(Box::new(FakeTlsProvider {
        certificate: true,
        fail_at: None,
        discarded: Default::default(),
    }));
    let r1 = reg.start(NOW);
    let e = reg.on_message(&tls_challenge(&r1, None), NOW);
    assert!(matches!(
        e.first(),
        Some(Event::Authentication {
            scheme: Scheme::TlsDsk,
            fallback: None
        })
    ));
    let r2 = send_of(&e);
    assert_eq!(
        base64::decode(&param(&r2, "gssapi-data").unwrap()).unwrap(),
        b"client_hello"
    );
    let r3 = send_of(&reg.on_message(&tls_challenge(&r2, Some(b"server_hello..done")), NOW));
    assert_eq!(param(&r3, "opaque").as_deref(), Some("72118CF0"));
    assert_eq!(
        base64::decode(&param(&r3, "gssapi-data").unwrap()).unwrap(),
        b"certificate..finished"
    );
    let r4 = send_of(&reg.on_message(&tls_challenge(&r3, Some(b"ccs+finished")), NOW));
    // Step 8: no token, but crand/cnum/response with the client key.
    assert_eq!(param(&r4, "gssapi-data"), None);
    let mut unsigned = r4.clone();
    unsigned.headers.retain(|h| h.name != "Authorization");
    let buf = signature_buffer(
        &BufferParams {
            scheme: Scheme::TlsDsk,
            rand: &param(&r4, "crand").unwrap(),
            num: &param(&r4, "cnum").unwrap(),
            realm: REALM,
            targetname: TARGET,
            version: Some(4),
        },
        &unsigned,
        Direction::Outgoing,
    )
    .unwrap();
    let response = param(&r4, "response").unwrap();
    let token: Vec<u8> = (0..response.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&response[i..i + 2], 16).unwrap())
        .collect();
    assert!(NtlmMic::server(&TLS_KEY).verify_mic(buf.as_bytes(), &token));
    // The signed 200 OK.
    server.key = Some([0; 16]);
    let mut ok = server.ok(&r4);
    ok.headers.retain(|h| h.name != "Authentication-Info");
    let buf = signature_buffer(
        &BufferParams {
            scheme: Scheme::TlsDsk,
            rand: "211639C4",
            num: "1",
            realm: REALM,
            targetname: TARGET,
            version: Some(4),
        },
        &ok,
        Direction::Incoming,
    )
    .unwrap();
    let mic = NtlmMic::server(&TLS_KEY).get_mic(buf.as_bytes()).unwrap();
    let hex: String = mic.iter().map(|b| format!("{b:02x}")).collect();
    ok.push_header(
        "Authentication-Info",
        &format!("TLS-DSK rspauth=\"{hex}\", srand=\"211639C4\", snum=\"1\", opaque=\"72118CF0\", qop=\"auth\", targetname=\"{TARGET}\", realm=\"{REALM}\", version=4"),
    );
    let done = reg.on_message(&ok, NOW);
    assert!(
        matches!(done.as_slice(), [Event::Registered(_)]),
        "{done:?}"
    );
}

/// Client hello, the client's flight and the signed REGISTER of the third round trip (the
/// steps of `tls_dsk_sign_in`).
fn tls_dsk_to_final(reg: &mut Registrar<Counter>) -> Message {
    let r1 = reg.start(NOW);
    let r2 = send_of(&reg.on_message(&tls_challenge(&r1, None), NOW));
    let r3 = send_of(&reg.on_message(&tls_challenge(&r2, Some(b"server_hello..done")), NOW));
    send_of(&reg.on_message(&tls_challenge(&r3, Some(b"ccs+finished")), NOW))
}

/// SR-113: a 403 to the signed REGISTER after a complete handshake (the certificate refused,
/// e.g. revoked) discards the certificate and asks for a new one at the first challenge's
/// sts-uri – once; a second refusal ends the sign-in. A 403 to another scheme does not.
#[test]
fn a_refused_certificate_is_replaced_once() {
    let discarded = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut reg = registrar().with_tls_dsk(Box::new(FakeTlsProvider {
        certificate: true,
        fail_at: None,
        discarded: discarded.clone(),
    }));
    let r4 = tls_dsk_to_final(&mut reg);
    let e = reg.on_message(&Server::reply(&r4, 403, "Forbidden"), NOW);
    assert!(
        matches!(e.as_slice(), [Event::CertificateNeeded { sts_uri }] if sts_uri == &format!("https://{TARGET}/CertProv/CertProvisioningService.svc")),
        "{e:?}"
    );
    assert_eq!(discarded.load(std::sync::atomic::Ordering::Relaxed), 1);
    // The new certificate is refused as well: the sign-in ends.
    let r4 = tls_dsk_to_final(&mut reg);
    let e = reg.on_message(&Server::reply(&r4, 403, "Forbidden"), NOW);
    assert!(
        matches!(
            e.as_slice(),
            [Event::Failed(Failure::AuthenticationRejected)]
        ),
        "{e:?}"
    );
    assert_eq!(discarded.load(std::sync::atomic::Ordering::Relaxed), 1);
}

/// Without a certificate the registrar asks for one at the challenge's sts-uri and stops.
#[test]
fn tls_dsk_needs_a_certificate() {
    let mut reg = registrar().with_tls_dsk(Box::new(FakeTlsProvider {
        certificate: false,
        fail_at: None,
        discarded: Default::default(),
    }));
    let r1 = reg.start(NOW);
    let e = reg.on_message(&tls_challenge(&r1, None), NOW);
    assert!(
        matches!(e.as_slice(), [Event::CertificateNeeded { sts_uri }] if sts_uri == &format!("https://{TARGET}/CertProv/CertProvisioningService.svc")),
        "{e:?}"
    );
}

/// A TLS failure (e.g. the server certificate) starts the sign-in again with NTLM.
#[test]
fn tls_dsk_failure_falls_back() {
    let mut server = Server::new();
    server.version = 4;
    let mut reg = registrar().with_tls_dsk(Box::new(FakeTlsProvider {
        certificate: true,
        discarded: Default::default(),
        fail_at: Some(1),
    }));
    let r1 = reg.start(NOW);
    let r2 = send_of(&reg.on_message(&tls_challenge(&r1, None), NOW));
    let restart = send_of(&reg.on_message(&tls_challenge(&r2, Some(b"server_hello..done")), NOW));
    assert_eq!(
        restart.header_values("Authorization").count(),
        0,
        "AE-20 again"
    );
    let e = reg.on_message(&server.challenge_401(&restart), NOW);
    assert!(
        matches!(
            e.first(),
            Some(Event::Authentication { scheme: Scheme::Ntlm, fallback: Some(why) }) if why.contains("bad server certificate")
        ),
        "{e:?}"
    );
}

/// The password grant's credentials: `DOMAIN\user` when the name has no domain; none without
/// a password.
#[test]
fn credentials_for_a_form() {
    let mut c = config();
    c.user = "alice".into();
    c.domain = "CONTOSO".into();
    let reg = Registrar::new(c.clone(), Password::new("geheim".into()), Counter(0)).unwrap();
    assert_eq!(
        reg.with_credentials(|u, p| format!("{u}|{p}")).as_deref(),
        Some("CONTOSO\\alice|geheim")
    );
    c.user = "alice@contoso.com".into();
    let reg = Registrar::new(c.clone(), Password::new("geheim".into()), Counter(0)).unwrap();
    assert_eq!(
        reg.with_credentials(|u, _| u.to_string()).as_deref(),
        Some("alice@contoso.com")
    );
    let reg = Registrar::new(c, Password::new(String::new()), Counter(0)).unwrap();
    assert!(reg.with_credentials(|u, _| u.to_string()).is_none());
}

/// RFC 7118 §5.1/§5.2: over secure WebSocket the REGISTER names `WSS` in the Via and
/// `transport=ws` in the Contact; over TLS it stays as before.
#[test]
fn the_transport_names_wss_or_tls() {
    let mut c = config();
    c.transport = Transport::Wss;
    let mut r = Registrar::new(c, Password::new("Password".into()), Counter(1)).unwrap();
    assert_eq!(r.transport(), Transport::Wss);
    let m = r.start(NOW);
    let via = m.header_values("Via").next().unwrap();
    assert!(
        via.starts_with("SIP/2.0/WSS 192.0.2.1:4320;branch="),
        "{via}"
    );
    let contact = m.header_values("Contact").next().unwrap();
    assert!(
        contact.starts_with("<sip:192.0.2.1:4320;transport=ws>"),
        "{contact}"
    );
    let m = registrar().start(NOW);
    assert!(m
        .header_values("Via")
        .next()
        .unwrap()
        .starts_with("SIP/2.0/TLS "));
    assert!(m
        .header_values("Contact")
        .next()
        .unwrap()
        .contains(";transport=tls>"));
}

/// SR-84: a connection signed in by an access token in its WebSocket handshake registers without
/// MS-SIPAE; a challenge then means the binding is gone, never a fallback to NTLM.
#[test]
fn transport_bound_registration() {
    let ok = |req: &Message| {
        let mut r = Server::reply(req, 200, "OK");
        r.push_header(
            "Contact",
            &format!(
                "<sip:192.0.2.1:4320;transport=ws>;expires=600;+sip.instance=\"<urn:uuid:{}>\"",
                commscraft_sip_identity::instance_uuid_from_epid("8248ca9ebb").unwrap()
            ),
        );
        r.push_header("Expires", "600");
        r
    };
    let mut reg = registrar().with_transport_binding();
    let r1 = reg.start(NOW);
    assert_eq!(r1.header_values("Authorization").count(), 0);
    let events = reg.on_message(&ok(&r1), NOW);
    assert!(
        matches!(events.as_slice(), [Event::Registered(r)] if r.expires == 600),
        "{events:?}"
    );
    // Requests go unsigned.
    let mut sub = Message::request("SUBSCRIBE", "sip:alice@contoso.com");
    reg.sign_request(&mut sub).unwrap();
    assert_eq!(sub.header_values("Proxy-Authorization").count(), 0);
    // Refresh, then a challenge on the next refresh ends the sign-in.
    let r2 = only_send(reg.on_tick(NOW + 480));
    let events = reg.on_message(&ok(&r2), NOW + 480);
    assert!(
        matches!(events.as_slice(), [Event::Registered(_)]),
        "{events:?}"
    );
    let r3 = only_send(reg.on_tick(NOW + 960));
    let challenge = Server::new().challenge_401(&r3);
    assert_eq!(
        reg.on_message(&challenge, NOW + 960),
        vec![Event::Failed(Failure::AuthenticationRejected)]
    );
    // The first REGISTER challenged: no NTLM.
    let mut reg = registrar().with_transport_binding();
    let r1 = reg.start(NOW);
    assert_eq!(
        reg.on_message(&Server::new().challenge_401(&r1), NOW),
        vec![Event::Failed(Failure::AuthenticationRejected)]
    );
}
