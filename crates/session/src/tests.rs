//! The engine against the test registrar of `commscraft-register` (feature `testing`), which
//! runs the server side of NTLM and signs its messages.

use super::*;
use commscraft_register::testing::{registrar, Counter, Server, NOW};

const AOR: &str = "sip:alice@contoso.com";

fn config() -> Config {
    Config {
        aor: AOR.into(),
        epid: "8248ca9ebb".into(),
        via_host: "192.0.2.1:4320".into(),
        local_ip: "192.0.2.1".parse().unwrap(),
        user_agent: "CommSCraft/test".into(),
        machine_name: "linux".into(),
    }
}

fn sends(out: &[Output]) -> Vec<Message> {
    out.iter()
        .filter_map(|o| match o {
            Output::Send(m) => Some(m.clone()),
            _ => None,
        })
        .collect()
}

fn events(out: &[Output]) -> Vec<Event> {
    out.iter()
        .filter_map(|o| match o {
            Output::Event(e) => Some(e.clone()),
            _ => None,
        })
        .collect()
}

/// An answer of the server to `req`, signed with the server keys.
fn answer(
    server: &mut Server,
    req: &Message,
    code: u16,
    ct: Option<&str>,
    body: &str,
    extra: &[(&str, &str)],
) -> Message {
    answer_bytes(server, req, code, ct, body.as_bytes(), extra)
}

fn answer_bytes(
    server: &mut Server,
    req: &Message,
    code: u16,
    ct: Option<&str>,
    body: &[u8],
    extra: &[(&str, &str)],
) -> Message {
    let mut r = Message::response(code, "X");
    for name in ["Via", "From", "Call-ID", "CSeq"] {
        for v in req.header_values(name) {
            r.push_header(name, v);
        }
    }
    let to = req.single("To").unwrap().unwrap();
    let to = if to.contains(";tag=") {
        to.to_string()
    } else {
        format!("{to};tag=srv1")
    };
    r.push_header("To", &to);
    r.push_header("Contact", "<sip:pool.contoso.com:5061;transport=tls>");
    for (k, v) in extra {
        r.push_header(k, v);
    }
    if let Some(ct) = ct {
        r.push_header("Content-Type", ct);
    }
    r.body = body.to_vec();
    server.sign(r)
}

/// A request of a peer in the dialog that `ours` (our request) and `theirs` (its 2xx) created.
fn peer_request(
    server: &mut Server,
    ours: &Message,
    method: &str,
    cseq: u32,
    ct: Option<&str>,
    body: &str,
    extra: &[(&str, &str)],
) -> Message {
    peer_request_bytes(server, ours, method, cseq, ct, body.as_bytes(), extra)
}

fn peer_request_bytes(
    server: &mut Server,
    ours: &Message,
    method: &str,
    cseq: u32,
    ct: Option<&str>,
    body: &[u8],
    extra: &[(&str, &str)],
) -> Message {
    let mut m = Message::request(method, "sip:alice@contoso.com;opaque=user:epid:x;gruu");
    m.push_header("Via", "SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bKsrv");
    let local = ours.from().unwrap().unwrap();
    let remote = ours.single("To").unwrap().unwrap();
    let remote = if remote.contains(";tag=") {
        remote.to_string()
    } else {
        format!("{remote};tag=srv1")
    };
    m.push_header("From", &remote);
    m.push_header(
        "To",
        &format!("<{}>;tag={}", local.uri, local.param("tag").unwrap()),
    );
    m.push_header("Call-ID", ours.call_id().unwrap().unwrap());
    m.push_header("CSeq", &format!("{cseq} {method}"));
    for (k, v) in extra {
        m.push_header(k, v);
    }
    if let Some(ct) = ct {
        m.push_header("Content-Type", ct);
    }
    m.body = body.to_vec();
    server.sign(m)
}

/// Signs in through the test registrar and returns the bootstrap output.
fn signed_in() -> (Engine<Counter>, Server, Vec<Output>) {
    let mut server = Server::new();
    let mut e = Engine::new(config(), registrar());
    let mut out = e.start(NOW);
    for _ in 0..3 {
        let req = sends(&out).pop().unwrap();
        out = e.on_message(&server.handle(&req), NOW);
    }
    assert!(e.is_registered());
    assert!(matches!(events(&out).first(), Some(Event::Registered(_))));
    (e, server, out)
}

const CONTACTS: &str = r#"<contactList deltaNum="7"><group id="1" name="~"/><contact uri="sip:john@contoso.com" name="John" groups="1"/><contact uri="bob@contoso.com" name="" groups="1"/></contactList>"#;

fn presence_doc(availability: u32) -> String {
    format!(
        "--b1\r\nContent-Type: application/rlmi+xml\r\n\r\n<list xmlns=\"urn:ietf:params:xml:ns:rlmi\" uri=\"sip:alice@contoso.com\" version=\"0\" fullState=\"false\">\
<resource uri=\"sip:bob@contoso.com\"><instance id=\"0\" state=\"resubscribe\" cid=\"bob@contoso.com\" poolFqdn=\"sip:pool2.contoso.com@contoso.com;gruu;opaque=srvr:HomeServer:abc\"/></resource></list>\r\n\
--b1\r\nContent-Type: application/msrtc-event-categories+xml\r\n\r\n<categories xmlns=\"http://schemas.microsoft.com/2006/09/sip/categories\" uri=\"sip:john@contoso.com\">\
<category name=\"state\"><state xsi:type=\"aggregateState\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xmlns=\"http://schemas.microsoft.com/2006/09/sip/state\"><availability>{availability}</availability></state></category></categories>\r\n--b1--\r\n"
    )
}

const MULTIPART: &str =
    "multipart/related; type=\"application/rlmi+xml\";start=resourceList; boundary=b1";

#[test]
fn bootstrap_contacts_presence_and_notify() {
    let (mut e, mut server, out) = signed_in();
    let sent = sends(&out);
    let publish = sent.iter().find(|m| m.method() == Some("SERVICE")).unwrap();
    assert!(server.verify_client(publish), "signed");
    assert!(
        String::from_utf8_lossy(&publish.body).contains("categoryName=\"device\""),
        "PR-33"
    );
    let contacts_sub = sent
        .iter()
        .find(|m| m.single("Event").unwrap() == Some("vnd-microsoft-roaming-contacts"))
        .unwrap();
    assert_eq!(contacts_sub.expires().unwrap(), None, "a real subscription");

    let out = e.on_message(&answer(&mut server, publish, 200, None, "", &[]), NOW);
    assert!(out.is_empty());
    let out = e.on_message(
        &answer(
            &mut server,
            contacts_sub,
            200,
            Some("application/vnd-microsoft-roaming-contacts+xml"),
            CONTACTS,
            &[("Expires", "600")],
        ),
        NOW,
    );
    let ev = events(&out);
    assert!(matches!(ev.first(), Some(Event::ContactList(l)) if l.contacts.len() == 2));
    let batch = sends(&out)
        .into_iter()
        .find(|m| m.single("Event").unwrap() == Some("presence"))
        .unwrap();
    assert_eq!(batch.expires().unwrap(), None);
    assert!(String::from_utf8_lossy(&batch.body).contains("sip:bob@contoso.com"));

    // 200 with the first document: John busy; Bob must be asked at his pool.
    let out = e.on_message(
        &answer(
            &mut server,
            &batch,
            200,
            Some(MULTIPART),
            &presence_doc(6500),
            &[("Expires", "900")],
        ),
        NOW,
    );
    assert!(events(&out).iter().any(|ev| matches!(ev, Event::Presence(p) if p.uri == "sip:john@contoso.com" && p.availability == Some(6500))));
    let pool_sub = sends(&out)
        .into_iter()
        .find(|m| Engine::<Counter>::request_uri(m).is_some_and(|u| u.contains("pool2")))
        .unwrap();
    assert_eq!(
        pool_sub.single("To").unwrap(),
        Some("<sip:alice@contoso.com>")
    );

    // A later NOTIFY in the batch dialog: answered (signed) and reported.
    let notify = peer_request(
        &mut server,
        &batch,
        "NOTIFY",
        2,
        Some(MULTIPART),
        &presence_doc(3500),
        &[
            ("Event", "presence"),
            ("subscription-state", "active;expires=800"),
        ],
    );
    let out = e.on_message(&notify, NOW + 5);
    let ok = sends(&out)
        .into_iter()
        .find(|m| m.status_code() == Some(200))
        .unwrap();
    assert!(server.verify_client(&ok));
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::Presence(p) if p.availability == Some(3500))));

    // An unsigned NOTIFY is dropped without an answer.
    let mut forged = notify.clone();
    forged.headers.retain(|h| h.name != "Authentication-Info");
    assert!(e.on_message(&forged, NOW + 6).is_empty());

    // Refresh at 4/5 of the expiry (in the dialog, with To tag).
    let out = e.on_tick(NOW + 720);
    let refresh = sends(&out)
        .into_iter()
        .find(|m| m.single("Event").unwrap() == Some("presence"))
        .unwrap();
    assert!(refresh.single("To").unwrap().unwrap().contains("tag=srv1"));
    assert_eq!(refresh.cseq().unwrap().unwrap().number, 2);
}

#[test]
fn incoming_conversation() {
    let (mut e, mut server, _) = signed_in();
    let mut invite = Message::request("INVITE", "sip:alice@contoso.com;opaque=user:epid:x;gruu");
    invite.push_header("Via", "SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bKinv");
    invite.push_header("From", "<sip:bob@contoso.com>;tag=bob1;epid=123");
    invite.push_header("To", "<sip:alice@contoso.com>");
    invite.push_header("Call-ID", "inc1");
    invite.push_header("CSeq", "1 INVITE");
    invite.push_header("Contact", "<sip:bob@contoso.com;opaque=user:epid:y;gruu>");
    invite.push_header("Content-Type", "application/sdp");
    invite.body =
        b"v=0\r\nm=message 5060 sip null\r\na=accept-types:text/plain text/html\r\n".to_vec();
    let invite = server.sign(invite);
    let out = e.on_message(&invite, NOW);
    let ok = sends(&out).pop().unwrap();
    assert_eq!(ok.status_code(), Some(200));
    assert!(ok.single("To").unwrap().unwrap().contains(";tag="));
    assert!(String::from_utf8_lossy(&ok.body).contains("m=message"));
    assert!(server.verify_client(&ok));
    let Some(Event::ConversationStarted {
        conversation,
        peer,
        incoming: true,
    }) = events(&out).pop()
    else {
        panic!()
    };
    assert_eq!(peer, "sip:bob@contoso.com");
    let local_tag = ok.to().unwrap().unwrap().param("tag").unwrap().to_string();

    let in_dialog = |server: &mut Server, method: &str, ct: &str, body: &str, cseq: u32| {
        let mut m = Message::request(method, "sip:alice@contoso.com;opaque=user:epid:x;gruu");
        m.push_header("Via", "SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bKm");
        m.push_header("From", "<sip:bob@contoso.com>;tag=bob1");
        m.push_header("To", &format!("<sip:alice@contoso.com>;tag={local_tag}"));
        m.push_header("Call-ID", "inc1");
        m.push_header("CSeq", &format!("{cseq} {method}"));
        m.push_header("Content-Type", ct);
        m.body = body.as_bytes().to_vec();
        server.sign(m)
    };
    let out = e.on_message(
        &in_dialog(
            &mut server,
            "MESSAGE",
            "text/plain; charset=UTF-8",
            "Hallo Alice",
            2,
        ),
        NOW,
    );
    assert_eq!(
        events(&out),
        vec![Event::Text {
            conversation,
            sender: None,
            text: "Hallo Alice".into(),
            spans: Vec::new(),
            urgent: false,
        }]
    );
    // A formatted message (the Windows client's text/html): its text and runs.
    let out = e.on_message(
        &in_dialog(&mut server, "MESSAGE", "text/html", "<b>x</b> y", 3),
        NOW,
    );
    assert_eq!(sends(&out).pop().unwrap().status_code(), Some(200));
    match events(&out).as_slice() {
        [Event::Text { text, spans, .. }] => {
            assert_eq!(text, "x y");
            assert!(spans.first().is_some_and(|s| s.bold && s.text == "x"));
        }
        other => panic!("{other:?}"),
    }
    let out = e.on_message(&in_dialog(&mut server, "BYE", "text/plain", "", 4), NOW);
    assert_eq!(
        events(&out),
        vec![Event::ConversationEnded { conversation }]
    );
    // Afterwards the dialog is unknown: 481.
    let out = e.on_message(
        &in_dialog(&mut server, "MESSAGE", "text/plain", "late", 5),
        NOW,
    );
    assert_eq!(sends(&out).pop().unwrap().status_code(), Some(481));
}

#[test]
fn outgoing_conversation_with_queued_text() {
    let (mut e, mut server, _) = signed_in();
    let out = e.command(
        Command::StartConversation {
            to: "bob@contoso.com".into(),
            first: None,
        },
        NOW,
    );
    let invite = sends(&out).pop().unwrap();
    assert_eq!(
        Engine::<Counter>::request_uri(&invite),
        Some("sip:bob@contoso.com")
    );
    assert!(server.verify_client(&invite));
    // 1:1 sessions offer plain text only (CI-14 applies to IM MCU sessions).
    assert!(
        String::from_utf8_lossy(&invite.body).contains("a=accept-types:text/plain text/html\r\n")
    );
    // Written before the session is accepted: queued.
    assert!(e
        .command(
            Command::SendText {
                conversation: 1,
                text: "Hi Bob".into()
            },
            NOW
        )
        .is_empty());
    let ok = answer(
        &mut server,
        &invite,
        200,
        Some("application/sdp"),
        "v=0\r\nm=message 5060 sip null\r\n",
        &[],
    );
    let out = e.on_message(&ok, NOW);
    let sent = sends(&out);
    assert_eq!(sent[0].method(), Some("ACK"));
    assert_eq!(sent[1].method(), Some("MESSAGE"));
    assert_eq!(sent[1].body, b"Hi Bob");
    assert!(events(&out).contains(&Event::ConversationStarted {
        conversation: 1,
        peer: "sip:bob@contoso.com".into(),
        incoming: false
    }));
    let out = e.on_message(&answer(&mut server, &sent[1], 200, None, "", &[]), NOW);
    assert_eq!(events(&out), vec![Event::Delivered { conversation: 1 }]);
    let out = e.command(Command::EndConversation { conversation: 1 }, NOW);
    assert_eq!(sends(&out).pop().unwrap().method(), Some("BYE"));
}

#[test]
fn failures_and_refusals() {
    let (mut e, mut server, _) = signed_in();
    // Busy peer: ACK with the INVITE's branch, conversation failed.
    let out = e.command(
        Command::StartConversation {
            to: "sip:bob@contoso.com".into(),
            first: None,
        },
        NOW,
    );
    let invite = sends(&out).pop().unwrap();
    let out = e.on_message(&answer(&mut server, &invite, 480, None, "", &[]), NOW);
    assert_eq!(sends(&out).pop().unwrap().method(), Some("ACK"));
    assert_eq!(
        events(&out),
        vec![Event::ConversationFailed {
            conversation: 1,
            status: 480
        }]
    );
    // No answer at all: 408 after the INVITE timeout.
    let out = e.command(
        Command::StartConversation {
            to: "sip:carol@contoso.com".into(),
            first: None,
        },
        NOW,
    );
    assert_eq!(sends(&out).len(), 1);
    // At 179 s only the unanswered bootstrap requests have timed out, not the INVITE.
    assert!(!events(&e.on_tick(NOW + 179))
        .iter()
        .any(|ev| matches!(ev, Event::ConversationFailed { .. })));
    assert!(
        events(&e.on_tick(NOW + 181)).contains(&Event::ConversationFailed {
            conversation: 2,
            status: 408
        })
    );
    // A video-only or other non-audio, non-IM session is refused with 488.
    let mut call = Message::request("INVITE", "sip:alice@contoso.com");
    call.push_header("Via", "SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bKa");
    call.push_header("From", "<sip:bob@contoso.com>;tag=b9");
    call.push_header("To", "<sip:alice@contoso.com>");
    call.push_header("Call-ID", "call1");
    call.push_header("CSeq", "1 INVITE");
    call.push_header("Contact", "<sip:bob@contoso.com>");
    call.push_header("Content-Type", "application/sdp");
    call.body = b"v=0\r\nm=video 5000 RTP/SAVP 122\r\n".to_vec();
    let out = e.on_message(&server.sign(call), NOW);
    assert_eq!(sends(&out).pop().unwrap().status_code(), Some(488));
    // Bad address.
    assert!(matches!(
        events(&e.command(
            Command::StartConversation {
                to: "javascript:x".into(),
                first: None,
            },
            NOW
        ))
        .pop(),
        Some(Event::Notice(_))
    ));
}

#[test]
fn own_status_with_version_conflict() {
    let (mut e, mut server, _) = signed_in();
    let out = e.command(Command::SetStatus(pres::UserStatus::Busy), NOW);
    let first = sends(&out).pop().unwrap();
    assert!(String::from_utf8_lossy(&first.body).contains("version=\"0\""));
    let fault = r#"<Fault><Faultcode>Client.BadCall.WrongDelta</Faultcode><details><operation index="1" version="0" curVersion="3"/><operation index="2" version="0" curVersion="5"/></details></Fault>"#;
    let out = e.on_message(
        &answer(
            &mut server,
            &first,
            409,
            Some("application/msrtc-fault+xml"),
            fault,
            &[(
                "ms-diagnostics",
                "1012;reason=\"Publication version out of date\";source=\"fe01.contoso.com\"",
            )],
        ),
        NOW,
    );
    // Retried with the server's versions: nothing reaches the user (no diagnostics notice).
    assert!(events(&out).is_empty(), "{:?}", events(&out));
    let retry = sends(&out).pop().unwrap();
    let body = String::from_utf8_lossy(&retry.body).to_string();
    assert!(
        body.contains("container=\"2\" version=\"3\"")
            && body.contains("container=\"3\" version=\"5\""),
        "{body}"
    );
    let out = e.on_message(&answer(&mut server, &retry, 200, None, "", &[]), NOW);
    assert_eq!(events(&out), vec![Event::OwnStatus(pres::UserStatus::Busy)]);
    // A second conflict with the same versions is not retried forever.
    let out = e.command(Command::SetStatus(pres::UserStatus::Away), NOW);
    let again = sends(&out).pop().unwrap();
    let fault = r#"<Fault><Faultcode>Client.BadCall.WrongDelta</Faultcode><details><operation index="1" version="4" curVersion="4"/></details></Fault>"#;
    let out = e.on_message(
        &answer(
            &mut server,
            &again,
            409,
            Some("application/msrtc-fault+xml"),
            fault,
            &[],
        ),
        NOW,
    );
    assert_eq!(events(&out), vec![Event::OwnStatusFailed(409)]);
}

#[test]
fn sign_out_ends_everything() {
    let (mut e, mut server, out) = signed_in();
    let contacts_sub = sends(&out)
        .into_iter()
        .find(|m| m.single("Event").unwrap() == Some("vnd-microsoft-roaming-contacts"))
        .unwrap();
    e.on_message(
        &answer(
            &mut server,
            &contacts_sub,
            200,
            Some("application/vnd-microsoft-roaming-contacts+xml"),
            "<contactList deltaNum=\"1\"/>",
            &[("Expires", "600")],
        ),
        NOW,
    );
    let out = e.command(Command::SignOut, NOW);
    let sent = sends(&out);
    assert!(
        sent.iter()
            .any(|m| m.method() == Some("SUBSCRIBE") && m.expires().unwrap() == Some("0")),
        "unsubscribe"
    );
    let reg = sent
        .iter()
        .find(|m| m.method() == Some("REGISTER"))
        .unwrap();
    assert_eq!(reg.expires().unwrap(), Some("0"));
    let out = e.on_message(&server.handle(reg), NOW);
    assert_eq!(events(&out), vec![Event::SignedOut]);
    assert!(!e.is_registered());
}

/// RG-40/RG-41: provisioning is fetched at bootstrap; the piggybacked document is checked and
/// web service URLs outside the user's domain are marked.
#[test]
fn provisioning_at_bootstrap() {
    let (mut e, mut server, out) = signed_in();
    let sub = sends(&out)
        .into_iter()
        .find(|m| m.single("Event").unwrap() == Some("vnd-microsoft-provisioning-v2"))
        .unwrap();
    assert_eq!(sub.expires().unwrap(), Some("0"), "piggyback");
    assert!(server.verify_client(&sub));
    let doc = r#"<provisionGroupList xmlns="http://schemas.microsoft.com/2006/09/sip/provisiongrouplist-notification"><provisionGroup name="ServerConfiguration"><absInternalServerUrl>https://pool.contoso.com/abs/int/handler</absInternalServerUrl><dlxInternalUrl>https://pool.contoso.com/groupexpansion/service.svc</dlxInternalUrl><abwqExternalURL>https://evil.example/x</abwqExternalURL></provisionGroup></provisionGroupList>"#;
    let out = e.on_message(
        &answer(
            &mut server,
            &sub,
            200,
            Some("application/vnd-microsoft-roaming-provisioning-v2+xml"),
            doc,
            &[("Event", "vnd-microsoft-provisioning-v2")],
        ),
        NOW,
    );
    let ev = events(&out);
    let Some(Event::Provisioned(c)) = ev.first() else {
        panic!("{ev:?}")
    };
    let dlx = c.dlx_internal.as_ref().unwrap();
    assert_eq!(
        dlx.url,
        "https://pool.contoso.com/groupexpansion/service.svc"
    );
    assert!(dlx.in_user_domain);
    assert!(!c.abwq_external.as_ref().unwrap().in_user_domain);
}

const FOCUS: &str =
    "sip:alice@contoso.com;gruu;opaque=app:conf:focus:id:FC275ECD12493E4E9C27C894FE91E104";
const CHAT: &str =
    "sip:alice@contoso.com;gruu;opaque=app:conf:chat:id:FC275ECD12493E4E9C27C894FE91E104";

fn provisioned(e: &mut Engine<Counter>, server: &mut Server, out: &[Output]) {
    let sub = sends(out)
        .into_iter()
        .find(|m| m.single("Event").unwrap() == Some("vnd-microsoft-provisioning-v2"))
        .unwrap();
    let doc = r#"<provisionGroupList xmlns="http://schemas.microsoft.com/2006/09/sip/provisiongrouplist-notification"><provisionGroup name="ServerConfiguration"><focusFactoryUri>sip:alice@contoso.com;gruu;opaque=app:conf:focusfactory</focusFactoryUri></provisionGroup></provisionGroupList>"#;
    e.on_message(
        &answer(
            server,
            &sub,
            200,
            Some("application/vnd-microsoft-roaming-provisioning-v2+xml"),
            doc,
            &[("Event", "vnd-microsoft-provisioning-v2")],
        ),
        NOW,
    );
}

fn find(out: &[Output], method: &str) -> Message {
    sends(out)
        .into_iter()
        .find(|m| m.method() == Some(method))
        .unwrap_or_else(|| panic!("no {method}"))
}

fn roster(version: u32, state: &str, users: &str) -> String {
    format!(
        r#"<conference-info xmlns="urn:ietf:params:xml:ns:conference-info" xmlns:msci="http://schemas.microsoft.com/rtc/2005/08/confinfoextensions" entity="{FOCUS}" state="{state}" version="{version}"><conference-description><conf-uris><entry><uri>{CHAT}</uri><purpose>chat</purpose></entry></conf-uris></conference-description><users>{users}</users></conference-info>"#
    )
}

/// PV-12 ([MS-CONFPRO] §2.2.3.1, p. 23): a focus factory without the A/V MCU refuses with
/// `mcuTypeNotAvailable`; the conference is created once more with the IM MCU only, and a second
/// refusal ends the attempt (no loop).
#[test]
fn group_without_av_mcu_falls_back_to_chat_once() {
    let (mut e, mut server, out) = signed_in();
    provisioned(&mut e, &mut server, &out);
    let out = e.command(
        Command::StartGroup {
            invite: vec!["sip:bob@contoso.com".into()],
        },
        NOW,
    );
    let first = find(&out, "SERVICE");
    let body = String::from_utf8_lossy(&first.body).to_string();
    assert!(
        body.contains("entity=\"audio-video\"") && body.contains("entity=\"applicationsharing\"")
    );
    assert!(body.contains("entity=\"data-conf\""));
    // First refusal: once more without data conferencing (a CommSCraft Core shares screens but
    // has no data conferencing).
    let refused_data = r#"<response xmlns="urn:ietf:params:xml:ns:cccp" C3PVersion="1" requestId="1" code="failure"><addConference reason="mcuTypeNotAvailable"/></response>"#;
    let out = e.on_message(
        &answer(
            &mut server,
            &first,
            200,
            Some("application/cccp+xml"),
            refused_data,
            &[],
        ),
        NOW,
    );
    let first = find(&out, "SERVICE");
    let body = String::from_utf8_lossy(&first.body).to_string();
    assert!(
        body.contains("entity=\"applicationsharing\"") && !body.contains("data-conf"),
        "{body}"
    );
    // Second refusal: once more without application sharing.
    let refused0 = r#"<response xmlns="urn:ietf:params:xml:ns:cccp" C3PVersion="1" requestId="2" code="failure"><addConference reason="mcuTypeNotAvailable"/></response>"#;
    let out = e.on_message(
        &answer(
            &mut server,
            &first,
            200,
            Some("application/cccp+xml"),
            refused0,
            &[],
        ),
        NOW,
    );
    let first = find(&out, "SERVICE");
    let body = String::from_utf8_lossy(&first.body).to_string();
    assert!(body.contains("entity=\"audio-video\"") && !body.contains("applicationsharing"));
    let refused = r#"<response xmlns="urn:ietf:params:xml:ns:cccp" C3PVersion="1" requestId="3" code="failure"><addConference reason="mcuTypeNotAvailable"/></response>"#;
    let out = e.on_message(
        &answer(
            &mut server,
            &first,
            200,
            Some("application/cccp+xml"),
            refused,
            &[],
        ),
        NOW,
    );
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::Notice(n) if n.contains("no conference audio"))));
    let second = find(&out, "SERVICE");
    let body = String::from_utf8_lossy(&second.body).to_string();
    assert!(body.contains("entity=\"chat\"") && !body.contains("audio-video"));
    let refused2 = r#"<response xmlns="urn:ietf:params:xml:ns:cccp" C3PVersion="1" requestId="4" code="failure"><addConference reason="mcuTypeNotAvailable"/></response>"#;
    let out = e.on_message(
        &answer(
            &mut server,
            &second,
            200,
            Some("application/cccp+xml"),
            refused2,
            &[],
        ),
        NOW,
    );
    assert!(!out
        .iter()
        .any(|o| matches!(o, Output::Send(m) if m.method() == Some("SERVICE"))));
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::Notice(n) if n.contains("conference not created"))));
}

/// [MS-CONFIM] §4.1.1/§4.1.2/§4.2: create, join focus and IM MCU, invite by dial-out, send with
/// 202 + IMDN, receive with Ms-Sender, refresh the focus dialog, leave.
#[test]
fn group_conversation_flow() {
    let (mut e, mut server, out) = signed_in();
    provisioned(&mut e, &mut server, &out);
    let out = e.command(
        Command::StartGroup {
            invite: vec!["sip:bob@contoso.com".into(), "bad\"uri".into()],
        },
        NOW,
    );
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::Notice(n) if n.contains("not a usable"))));
    let service = find(&out, "SERVICE");
    assert_eq!(
        Engine::<Counter>::request_uri(&service),
        Some("sip:alice@contoso.com;gruu;opaque=app:conf:focusfactory")
    );
    assert!(server.verify_client(&service));
    let body = String::from_utf8(service.body.clone()).unwrap();
    assert!(body.contains("<addConference>") && body.contains("entity=\"chat\""));
    // PV-12: the A/V MCU is allocated with the conference, so audio can be added later.
    assert!(body.contains("entity=\"audio-video\""));
    let created = format!(
        r#"<response xmlns="urn:ietf:params:xml:ns:cccp" C3PVersion="1" requestId="1" code="success"><addConference><conference-info xmlns="urn:ietf:params:xml:ns:conference-info" entity="{FOCUS}" state="partial" version="1"/></addConference></response>"#
    );
    let out = e.on_message(
        &answer(
            &mut server,
            &service,
            200,
            Some("application/cccp+xml"),
            &created,
            &[],
        ),
        NOW,
    );
    let focus_invite = find(&out, "INVITE");
    assert_eq!(Engine::<Counter>::request_uri(&focus_invite), Some(FOCUS));
    assert!(String::from_utf8_lossy(&focus_invite.body).contains("<ci:entry>presenter</ci:entry>"));

    let granted = format!(
        r#"<response xmlns="urn:ietf:params:xml:ns:cccp" xmlns:ci="urn:ietf:params:xml:ns:conference-info" requestId="2" C3PVersion="1" code="success"><addUser><conferenceKeys confEntity="{FOCUS}"/><ci:user entity="sip:alice@contoso.com"><ci:roles><ci:entry>presenter</ci:entry></ci:roles></ci:user></addUser></response>"#
    );
    let out = e.on_message(
        &answer(
            &mut server,
            &focus_invite,
            200,
            Some("application/cccp+xml"),
            &granted,
            &[
                ("Session-Expires", "7200;refresher=uac"),
                ("Require", "timer"),
            ],
        ),
        NOW,
    );
    assert_eq!(
        find(&out, "ACK").call_id().unwrap(),
        focus_invite.call_id().unwrap()
    );
    let roster_sub = find(&out, "SUBSCRIBE");
    assert_eq!(roster_sub.single("Event").unwrap(), Some("conference"));

    let users = r#"<user entity="sip:alice@contoso.com" state="full"><display-text>Alice</display-text><endpoint entity="{A}" msci:session-type="focus"/></user>"#;
    let out = e.on_message(
        &answer(
            &mut server,
            &roster_sub,
            200,
            Some("application/conference-info+xml"),
            &roster(1, "full", users),
            &[("Expires", "3348")],
        ),
        NOW,
    );
    assert!(events(&out).iter().any(
        |ev| matches!(ev, Event::Participants { participants, .. } if participants.len() == 1)
    ));
    let chat_invite = find(&out, "INVITE");
    assert_eq!(Engine::<Counter>::request_uri(&chat_invite), Some(CHAT));
    // CI-14: towards the IM MCU the IMDN type is announced (the 202 + IMDN path of CI-05).
    assert!(String::from_utf8_lossy(&chat_invite.body)
        .contains("a=accept-types:text/plain text/html application/ms-imdn+xml"));
    assert!(chat_invite
        .header_values("Supported")
        .any(|v| v == "ms-sender"));

    let out = e.on_message(
        &answer(
            &mut server,
            &chat_invite,
            200,
            Some("application/sdp"),
            "v=0\r\nm=message 5060 sip null\r\na=accept-types:*\r\n",
            &[],
        ),
        NOW,
    );
    let Some(Event::ConversationStarted {
        conversation, peer, ..
    }) = events(&out).into_iter().next()
    else {
        panic!()
    };
    assert_eq!(peer, FOCUS);
    // No dial-out of the IM MCU: the Windows client rejects it once it has the invitation.
    assert!(
        !sends(&out).iter().any(|m| m.method() == Some("INFO")),
        "no addUser dial-out"
    );
    // CI-30: the invitation to bob himself, naming the focus; accepted, it is acknowledged
    // and ended at once.
    let invitation = sends(&out)
        .into_iter()
        .find(|m| {
            m.method() == Some("INVITE")
                && m.single("Content-Type").unwrap() == Some("application/ms-conf-invite+xml")
        })
        .unwrap();
    assert!(
        matches!(&invitation.start, commscraft_sip_msg::StartLine::Request { uri, .. } if uri == "sip:bob@contoso.com")
    );
    let ib = String::from_utf8(invitation.body.clone()).unwrap();
    assert!(
        ib.contains(&format!("<focus-uri>{FOCUS}</focus-uri>")),
        "{ib}"
    );
    assert!(invitation
        .header_values("Supported")
        .any(|v| v == "ms-sender"));
    let accepted = e.on_message(&answer(&mut server, &invitation, 200, None, "", &[]), NOW);
    let acked: Vec<String> = sends(&accepted)
        .iter()
        .filter_map(|m| m.method().map(str::to_string))
        .collect();
    assert_eq!(acked, ["ACK", "BYE"]);
    assert!(events(&accepted).is_empty());
    // An invitation the invitee refuses is reported with its status.
    let out = e.command(
        Command::InviteToGroup {
            conversation,
            to: "sip:carol@contoso.com".into(),
        },
        NOW,
    );
    let carol = find(&out, "INVITE");
    assert_eq!(
        carol.single("Content-Type").unwrap(),
        Some("application/ms-conf-invite+xml")
    );
    let refused = e.on_message(&answer(&mut server, &carol, 603, None, "", &[]), NOW);
    assert!(events(&refused).iter().any(|ev| matches!(ev,
        Event::Notice(n) if n == "invitation of sip:carol@contoso.com failed (603)")));
    // The final C3P answer as INFO of the focus: failure is reported.
    let fail = r#"<response xmlns="urn:ietf:params:xml:ns:cccp" xmlns:ci="urn:ietf:params:xml:ns:conference-info" requestId="3" C3PVersion="1" code="failure" reason="userDoesntExist"><addUser><ci:user entity="sip:bob@contoso.com"/></addUser></response>"#;
    let info = peer_request(
        &mut server,
        &focus_invite,
        "INFO",
        7,
        Some("application/cccp+xml"),
        fail,
        &[],
    );
    let out = e.on_message(&info, NOW);
    assert_eq!(sends(&out)[0].status_code(), Some(200));
    assert!(matches!(&events(&out)[0], Event::Notice(n) if n.contains("userDoesntExist")));

    // Send: 202 with Message-Id, then the IMDN with one failed recipient.
    let out = e.command(
        Command::SendText {
            conversation,
            text: "Hallo".into(),
        },
        NOW,
    );
    let msg = find(&out, "MESSAGE");
    assert!(e
        .on_message(
            &answer(&mut server, &msg, 202, None, "", &[("Message-Id", "2")]),
            NOW
        )
        .is_empty());
    let imdn = r#"<imdn xmlns="http://schemas.microsoft.com/rtc/2005/08/imdn"><message-id>2</message-id><recipient uri="&lt;sip:bob@contoso.com;gruu&gt;"><status>408</status></recipient></imdn>"#;
    let benotify = peer_request(
        &mut server,
        &chat_invite,
        "BENOTIFY",
        1,
        Some("application/ms-imdn+xml"),
        imdn,
        &[],
    );
    let out = e.on_message(&benotify, NOW);
    assert!(sends(&out).is_empty(), "BENOTIFY is never answered");
    assert_eq!(
        events(&out),
        vec![Event::NotDeliveredTo {
            conversation,
            recipient: "sip:bob@contoso.com".into(),
            status: 408
        }]
    );
    // A second message without IMDN: 408 after 10 s (CI-05).
    let out = e.command(
        Command::SendText {
            conversation,
            text: "Noch da?".into(),
        },
        NOW,
    );
    let msg = find(&out, "MESSAGE");
    e.on_message(
        &answer(&mut server, &msg, 202, None, "", &[("Message-Id", "3")]),
        NOW,
    );
    let out = e.on_tick(NOW + 11);
    assert!(events(&out).contains(&Event::NotDelivered {
        conversation,
        status: 408
    }));

    // Receive: the sender comes from Ms-Sender.
    let fwd = peer_request(
        &mut server,
        &chat_invite,
        "MESSAGE",
        2,
        Some("text/plain; charset=UTF-8;msgr=WAAtAE0A"),
        "Hi all",
        &[(
            "Ms-Sender",
            "\"Bob\"<sip:bob@contoso.com;opaque=user:epid:x;gruu>",
        )],
    );
    let out = e.on_message(&fwd, NOW);
    assert_eq!(
        events(&out),
        vec![Event::Text {
            conversation,
            sender: Some("sip:bob@contoso.com".into()),
            text: "Hi all".into(),
            spans: Vec::new(),
            urgent: false,
        }]
    );

    // Session refresh of the focus dialog after half of 7200 s.
    let out = e.on_tick(NOW + 3601);
    let update = find(&out, "UPDATE");
    assert_eq!(update.call_id().unwrap(), focus_invite.call_id().unwrap());

    // Leave: BYE to the IM MCU, unsubscribe, BYE to the focus.
    let out = e.command(Command::EndConversation { conversation }, NOW + 3602);
    let s = sends(&out);
    let byes: Vec<_> = s.iter().filter(|m| m.method() == Some("BYE")).collect();
    assert_eq!(byes.len(), 2);
    assert!(s
        .iter()
        .any(|m| m.method() == Some("SUBSCRIBE") && m.expires().unwrap() == Some("0")));
    assert!(events(&out).contains(&Event::ConversationEnded { conversation }));
}

/// Function 40 (PV-06, PV-09, PV-13; [MS-CONFPRO] §2.2.2, examples §4.1–§4.5): schedule a
/// meeting, read its details (join URL), list, cancel; refusals and bad input are reported.
#[test]
fn schedule_list_show_cancel_meeting() {
    use commscraft_conf::schedule::Admission;
    let (mut e, mut server, out) = signed_in();
    provisioned(&mut e, &mut server, &out);
    let ff = "sip:alice@contoso.com;gruu;opaque=app:conf:focusfactory";
    // A lifetime of zero minutes is refused locally.
    let out = e.command(
        Command::ScheduleMeeting {
            subject: "Plan".into(),
            minutes: 0,
            admission: Admission::OpenAuthenticated,
            extras: conf::schedule::Extras::default(),
        },
        NOW,
    );
    assert!(sends(&out).is_empty());
    let out = e.command(
        Command::ScheduleMeeting {
            subject: "Plan Q4".into(),
            minutes: 60,
            admission: Admission::ClosedAuthenticated,
            extras: conf::schedule::Extras::default(),
        },
        NOW,
    );
    let add = find(&out, "SERVICE");
    assert_eq!(Engine::<Counter>::request_uri(&add), Some(ff));
    let body = String::from_utf8(add.body.clone()).unwrap();
    assert!(body.contains("<addConference>") && body.contains("<ci:subject>Plan Q4</ci:subject>"));
    assert!(body.contains("closedAuthenticated") && body.contains("entity=\"audio-video\""));
    let id = body
        .split("<msci:conference-id>")
        .nth(1)
        .and_then(|r| r.split('<').next())
        .unwrap()
        .to_string();
    assert_eq!(id.len(), 32);
    let created = format!(
        r#"<response xmlns="urn:ietf:params:xml:ns:cccp" C3PVersion="1" requestId="1" code="success"><addConference><conference-info xmlns="urn:ietf:params:xml:ns:conference-info" entity="sip:alice@contoso.com;gruu;opaque=app:conf:focus:id:{id}" state="partial" version="1"/></addConference></response>"#
    );
    let out = e.on_message(
        &answer(
            &mut server,
            &add,
            200,
            Some("application/cccp+xml"),
            &created,
            &[],
        ),
        NOW,
    );
    let Some(Event::MeetingScheduled(m)) = events(&out)
        .into_iter()
        .find(|ev| matches!(ev, Event::MeetingScheduled(_)))
    else {
        panic!("no MeetingScheduled")
    };
    assert_eq!(m.conference_id, id);
    assert!(m
        .focus
        .as_deref()
        .unwrap()
        .ends_with(&format!("focus:id:{id}")));
    assert_eq!(m.admission, Some(Admission::ClosedAuthenticated));
    // The details are asked for right away (join URL).
    let get = find(&out, "SERVICE");
    assert!(String::from_utf8_lossy(&get.body).contains("<getConference>"));
    let details = format!(
        r#"<response xmlns="urn:ietf:params:xml:ns:cccp" xmlns:msci="http://schemas.microsoft.com/rtc/2005/08/confinfoextensions" C3PVersion="1" requestId="2" code="success"><getConference><conference-info xmlns="urn:ietf:params:xml:ns:conference-info" entity="" version="1"><conference-description><subject>Plan Q4</subject><msci:conference-id>{id}</msci:conference-id><msci:join-url>https://meet.contoso.com/alice/{id}</msci:join-url></conference-description></conference-info></getConference></response>"#
    );
    let out = e.on_message(
        &answer(
            &mut server,
            &get,
            200,
            Some("application/cccp+xml"),
            &details,
            &[],
        ),
        NOW,
    );
    let url = format!("https://meet.contoso.com/alice/{id}");
    assert!(events(&out).iter().any(|ev| matches!(ev,
        Event::MeetingDetails(m) if m.join_url.as_deref() == Some(url.as_str()))));

    let out = e.command(
        Command::ListMeetings {
            static_meetings: false,
        },
        NOW,
    );
    let list = find(&out, "SERVICE");
    assert!(String::from_utf8_lossy(&list.body).contains("<getConferences/>"));
    let listed = format!(
        r#"<response xmlns="urn:ietf:params:xml:ns:cccp" xmlns:msci="http://schemas.microsoft.com/rtc/2005/08/confinfoextensions" requestId="3" code="success"><getConferences><conferences><conference-info xmlns="urn:ietf:params:xml:ns:conference-info" entity="sip:alice@contoso.com;gruu;opaque=app:conf:focus:id:{id}"><conference-description><subject>Plan Q4</subject><msci:conference-id>{id}</msci:conference-id></conference-description></conference-info></conferences></getConferences></response>"#
    );
    let out = e.on_message(
        &answer(
            &mut server,
            &list,
            200,
            Some("application/cccp+xml"),
            &listed,
            &[],
        ),
        NOW,
    );
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::Meetings(l) if l.len() == 1)));

    // PV-16: the static meeting is asked for on its own and reported as such; none yet.
    let out = e.command(
        Command::ListMeetings {
            static_meetings: true,
        },
        NOW,
    );
    let list = find(&out, "SERVICE");
    assert!(String::from_utf8_lossy(&list.body).contains("<getConferences static=\"true\"/>"));
    let none = r#"<response xmlns="urn:ietf:params:xml:ns:cccp" requestId="4" code="success"><getConferences static="true"><conferences/></getConferences></response>"#;
    let out = e.on_message(
        &answer(
            &mut server,
            &list,
            200,
            Some("application/cccp+xml"),
            none,
            &[],
        ),
        NOW,
    );
    assert!(events(&out).contains(&Event::StaticMeeting(None)));

    // Dial-in numbers and scheduling defaults (getConferencingCapabilities, [MS-CONFPRO] §2.2.2.8).
    let out = e.command(Command::ConferencingCapabilities, NOW);
    let caps = find(&out, "SERVICE");
    assert!(String::from_utf8_lossy(&caps.body).contains("<getConferencingCapabilities/>"));
    let answered = r#"<response xmlns="urn:ietf:params:xml:ns:cccp" xmlns:msci="http://schemas.microsoft.com/rtc/2005/08/confinfoextensions" requestId="9" code="success"><getConferencingCapabilities capability-version="0"><mcu-types/><pstn-bridging><enabled>true</enabled><access-numbers><msci:region name="Hamburg"><msci:access-number><msci:language tag="de-DE" lcid="1031"/><msci:number>+49 40 1234</msci:number></msci:access-number></msci:region></access-numbers></pstn-bridging><anonymous-scheduling>false</anonymous-scheduling></getConferencingCapabilities></response>"#;
    let out = e.on_message(
        &answer(
            &mut server,
            &caps,
            200,
            Some("application/cccp+xml"),
            answered,
            &[],
        ),
        NOW,
    );
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::ConferencingCapabilities(_))));

    let out = e.command(
        Command::CancelMeeting {
            conference_id: id.clone(),
            static_meeting: false,
        },
        NOW,
    );
    let del = find(&out, "SERVICE");
    assert!(String::from_utf8_lossy(&del.body).contains("<deleteConference>"));
    // Example §4.3 (p. 46): 404 with the C3P failure answer; the reason is shown.
    let refused = r#"<response xmlns="urn:ietf:params:xml:ns:cccp" requestId="4" code="failure"><deleteConference reason="conferenceDoesNotExist"/></response>"#;
    let out = e.on_message(
        &answer(
            &mut server,
            &del,
            404,
            Some("application/cccp+xml"),
            refused,
            &[],
        ),
        NOW,
    );
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::Notice(n) if n.contains("conferenceDoesNotExist"))));
    let out = e.command(
        Command::CancelMeeting {
            conference_id: id.clone(),
            static_meeting: false,
        },
        NOW,
    );
    let del = find(&out, "SERVICE");
    let ok = r#"<response xmlns="urn:ietf:params:xml:ns:cccp" requestId="5" code="success"><deleteConference/></response>"#;
    let out = e.on_message(
        &answer(
            &mut server,
            &del,
            200,
            Some("application/cccp+xml"),
            ok,
            &[],
        ),
        NOW,
    );
    assert!(events(&out).contains(&Event::MeetingCancelled { conference_id: id }));
    // A malformed conference ID never leaves the client.
    let out = e.command(
        Command::ShowMeeting {
            conference_id: "x\"/><evil".into(),
        },
        NOW,
    );
    assert!(sends(&out).is_empty());
}

/// PV-09/PV-14 ([MS-CONFPRO] §3.1.4.3, p. 33; §2.2.2.2, p. 20): a change first reads the
/// meeting, then sends modifyConference with the current version; without a version nothing is
/// changed.
#[test]
fn change_meeting_uses_current_version() {
    use commscraft_conf::schedule::Admission;
    let (mut e, mut server, out) = signed_in();
    provisioned(&mut e, &mut server, &out);
    let change = |e: &mut Engine<Counter>| {
        e.command(
            Command::ChangeMeeting {
                conference_id: "SDFBSD12".into(),
                subject: "New subject".into(),
                minutes: 30,
                admission: Admission::Anonymous,
                extras: conf::schedule::Extras::default(),
            },
            NOW,
        )
    };
    let out = change(&mut e);
    let get = find(&out, "SERVICE");
    assert!(String::from_utf8_lossy(&get.body).contains("<getConference>"));
    let details = r#"<response xmlns="urn:ietf:params:xml:ns:cccp" xmlns:msci="http://schemas.microsoft.com/rtc/2005/08/confinfoextensions" requestId="1" code="success"><getConference><conference-info xmlns="urn:ietf:params:xml:ns:conference-info" entity="" version="3"><conference-description><msci:conference-id>SDFBSD12</msci:conference-id></conference-description></conference-info></getConference></response>"#;
    let out = e.on_message(
        &answer(
            &mut server,
            &get,
            200,
            Some("application/cccp+xml"),
            details,
            &[],
        ),
        NOW,
    );
    let modify = find(&out, "SERVICE");
    let b = String::from_utf8_lossy(&modify.body).to_string();
    assert!(
        b.contains("<modifyConference>") && b.contains("version=\"3\""),
        "{b}"
    );
    assert!(b.contains("New subject") && b.contains("anonymous"));
    // Without a version in the answer the meeting is not changed.
    let out = change(&mut e);
    let get = find(&out, "SERVICE");
    let no_version = r#"<response xmlns="urn:ietf:params:xml:ns:cccp" xmlns:msci="http://schemas.microsoft.com/rtc/2005/08/confinfoextensions" requestId="3" code="success"><getConference><conference-info xmlns="urn:ietf:params:xml:ns:conference-info" entity=""><conference-description><msci:conference-id>SDFBSD12</msci:conference-id></conference-description></conference-info></getConference></response>"#;
    let out = e.on_message(
        &answer(
            &mut server,
            &get,
            200,
            Some("application/cccp+xml"),
            no_version,
            &[],
        ),
        NOW,
    );
    assert!(sends(&out).is_empty());
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::Notice(n) if n.contains("not changed"))));
}

/// CI-13: a Ms-Focus-Uri of another conference than the calling MCU's is not followed.
#[test]
fn dialed_out_foreign_focus_is_not_joined() {
    let (mut e, mut server, _) = signed_in();
    let mut invite = Message::request("INVITE", "sip:alice@contoso.com;opaque=user:epid:x;gruu");
    invite.push_header("Via", "SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bKmcu2");
    invite.push_header("From", &format!("<{CHAT}>;tag=d52f12304e"));
    invite.push_header("To", "<sip:alice@contoso.com>;epid=8248ca9ebb");
    invite.push_header("Call-ID", "mcu2");
    invite.push_header("CSeq", "5 INVITE");
    invite.push_header("Contact", "<sip:pool.contoso.com:5062;transport=tls>");
    invite.push_header(
        "Ms-Focus-Uri",
        "<sip:mallory@contoso.com;gruu;opaque=app:conf:focus:id:0123456789ABCDEF>",
    );
    invite.push_header("Content-Type", "application/sdp");
    invite.body = b"v=0\r\no=- 0 0 IN IP4 0.0.0.0\r\ns=session\r\nc=IN IP4 0.0.0.0\r\nt=0 0\r\nm=message 5060 sip null\r\na=accept-types:*\r\n".to_vec();
    let out = e.on_message(&server.sign(invite), NOW);
    assert!(sends(&out).iter().any(|m| m.status_code() == Some(200)));
    assert!(!sends(&out).iter().any(|m| m.method() == Some("INVITE")));
}

/// CI-01: the IM MCU calls us (dial-out) with Ms-Focus-Uri and a session timer we refresh;
/// an invitation (secondary evidence) is only reported, joining is a command.
#[test]
fn dialed_out_to_us_and_invitation() {
    let (mut e, mut server, _) = signed_in();
    let mut invite = Message::request("INVITE", "sip:alice@contoso.com;opaque=user:epid:x;gruu");
    invite.push_header("Via", "SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bKmcu");
    invite.push_header("From", &format!("<{CHAT}>;tag=d52f12304d"));
    invite.push_header("To", "<sip:alice@contoso.com>;epid=8248ca9ebb");
    invite.push_header("Call-ID", "mcu1");
    invite.push_header("CSeq", "5 INVITE");
    invite.push_header("Contact", "<sip:pool.contoso.com:5062;transport=tls>");
    invite.push_header("Referred-By", "<sip:bob@contoso.com>");
    invite.push_header("Ms-Focus-Uri", &format!("<{FOCUS}>"));
    invite.push_header("Supported", "timer");
    invite.push_header("Session-Expires", "600;refresher=uas");
    invite.push_header("Content-Type", "application/sdp");
    invite.body = b"v=0\r\no=- 0 0 IN IP4 0.0.0.0\r\ns=session\r\nc=IN IP4 0.0.0.0\r\nt=0 0\r\nm=message 5060 sip null\r\na=accept-types:*\r\n".to_vec();
    let out = e.on_message(&server.sign(invite.clone()), NOW);
    let ok = sends(&out)
        .into_iter()
        .find(|m| m.status_code() == Some(200))
        .unwrap();
    // CI-13: the focus of the same conference is joined as attendee for the roster.
    let focus_join = find(&out, "INVITE");
    assert_eq!(Engine::<Counter>::request_uri(&focus_join), Some(FOCUS));
    assert!(String::from_utf8_lossy(&focus_join.body).contains("<ci:entry>attendee</ci:entry>"));
    assert_eq!(
        ok.single("Session-Expires").unwrap(),
        Some("600;refresher=uas")
    );
    assert!(ok.header_values("Supported").any(|v| v == "ms-sender"));
    let Some(Event::ConversationStarted {
        conversation,
        peer,
        incoming: true,
    }) = events(&out).pop()
    else {
        panic!()
    };
    assert_eq!(peer, FOCUS);
    // The focus refuses: the chat goes on (no ConversationFailed).
    let out = e.on_message(&answer(&mut server, &focus_join, 403, None, "", &[]), NOW);
    assert!(!events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::ConversationFailed { .. })));
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::Notice(n) if n.contains("the chat goes on"))));
    let update = find(&e.on_tick(NOW + 300), "UPDATE");
    assert_eq!(update.call_id().unwrap(), Some("mcu1"));
    // No focus dialog: no invitations from here.
    let out = e.command(
        Command::InviteToGroup {
            conversation,
            to: "sip:carol@contoso.com".into(),
        },
        NOW,
    );
    assert!(sends(&out).is_empty());

    let mut inv = Message::request("INVITE", "sip:alice@contoso.com;opaque=user:epid:x;gruu");
    inv.push_header("Via", "SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bKci");
    inv.push_header("From", "<sip:bob@contoso.com>;tag=b1");
    inv.push_header("To", "<sip:alice@contoso.com>");
    inv.push_header("Call-ID", "ci1");
    inv.push_header("CSeq", "1 INVITE");
    inv.push_header("Content-Type", "application/ms-conf-invite+xml");
    inv.body = format!("<Conferencing version=\"2.0\"><focus-uri>{FOCUS}</focus-uri><subject>Plan</subject><im available=\"true\"><first-im/></im></Conferencing>").into_bytes();
    let out = e.on_message(&server.sign(inv), NOW);
    assert_eq!(sends(&out)[0].status_code(), Some(200));
    let Some(Event::ConferenceInvitation { from, invitation }) = events(&out).pop() else {
        panic!()
    };
    assert_eq!(
        (from.as_str(), invitation.focus.as_str()),
        ("sip:bob@contoso.com", FOCUS)
    );
    let out = e.command(
        Command::JoinConference {
            focus: invitation.focus,
        },
        NOW,
    );
    let join = find(&out, "INVITE");
    assert_eq!(Engine::<Counter>::request_uri(&join), Some(FOCUS));
    assert!(String::from_utf8_lossy(&join.body).contains("<ci:entry>attendee</ci:entry>"));
    // A hostile invitation is refused.
    let mut bad = Message::request("INVITE", "sip:alice@contoso.com");
    bad.push_header("Via", "SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bKbad");
    bad.push_header("From", "<sip:bob@contoso.com>;tag=b2");
    bad.push_header("To", "<sip:alice@contoso.com>");
    bad.push_header("Call-ID", "ci2");
    bad.push_header("CSeq", "1 INVITE");
    bad.push_header("Content-Type", "application/ms-conf-invite+xml");
    bad.body = b"<!DOCTYPE x><Conferencing/>".to_vec();
    let out = e.on_message(&server.sign(bad), NOW);
    assert_eq!(sends(&out)[0].status_code(), Some(488));
}

/// AV-01/AV-09: after provisioning the engine fetches media relay credentials from the MRAS URI
/// and keeps them; the event carries no secrets.
#[test]
fn media_relay_credentials_at_bootstrap() {
    let (mut e, mut server, out) = signed_in();
    let sub = sends(&out)
        .into_iter()
        .find(|m| m.single("Event").unwrap() == Some("vnd-microsoft-provisioning-v2"))
        .unwrap();
    let mras = "sip:relay.contoso.com@contoso.com;gruu;opaque=srvr:MRAS:OKPDbAVxIEKtPh2g624vPAAA";
    let doc = format!(
        r#"<provisionGroupList xmlns="http://schemas.microsoft.com/2006/09/sip/provisiongrouplist-notification"><provisionGroup name="ServerConfiguration"><mrasUri>{mras}</mrasUri></provisionGroup></provisionGroupList>"#
    );
    let out = e.on_message(
        &answer(
            &mut server,
            &sub,
            200,
            Some("application/vnd-microsoft-roaming-provisioning-v2+xml"),
            &doc,
            &[("Event", "vnd-microsoft-provisioning-v2")],
        ),
        NOW,
    );
    let service = find(&out, "SERVICE");
    assert_eq!(Engine::<Counter>::request_uri(&service), Some(mras));
    assert_eq!(
        service.single("Content-Type").unwrap(),
        Some("application/msrtc-media-relay-auth+xml")
    );
    let body = String::from_utf8(service.body.clone()).unwrap();
    let id = body
        .split("requestID=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let resp = format!(
        r#"<response requestID="{id}" version="2.0" serverVersion="3.0" reasonPhrase="OK" xmlns="http://schemas.microsoft.com/2006/09/sip/mrasp"><credentialsResponse credentialsRequestID="{id}"><credentials><username>dXNlcg==</username><password>cGFzcw==</password><duration>480</duration></credentials><mediaRelayList><mediaRelay><location>internet</location><hostName>edge.contoso.com</hostName><udpPort>3478</udpPort><tcpPort>443</tcpPort></mediaRelay></mediaRelayList></credentialsResponse></response>"#
    );
    let out = e.on_message(
        &answer(
            &mut server,
            &service,
            200,
            Some("application/msrtc-media-relay-auth+xml"),
            &resp,
            &[],
        ),
        NOW,
    );
    assert_eq!(
        events(&out),
        vec![Event::MediaRelayReady {
            relays: 1,
            minutes: 480
        }]
    );
    assert_eq!(&*e.media_relay().unwrap().password, "cGFzcw==");
    // Refreshed at 90 % of the lifetime (the registration itself would need refreshing first in
    // this test, so the timer is checked directly).
    assert_eq!(e.media_relay_refresh_at, Some(NOW + 480 * 54));
}

fn media_local(port: u16, key_byte: u8) -> commscraft_sdp::Local {
    commscraft_sdp::Local {
        gcm: None,
        sfu: None,
        sframe: false,
        dtls: None,
        address: "192.0.2.1".parse().unwrap(),
        rtp_port: port,
        rtcp_port: port + 1,
        key: Some(commscraft_sdp::Key::new(1, [key_byte; 30])),
        ice: None,
        direction: commscraft_sdp::Direction::SendRecv,
        remote_candidates: Vec::new(),
        ssrtp: false,
        music_on_hold: false,
        opus: false,
    }
}

fn peer_sdp(key_byte: u8, proto: &str) -> String {
    let k = commscraft_sdp::Key::new(1, [key_byte; 30]);
    format!("v=0\r\no=- 0 0 IN IP4 198.51.100.7\r\ns=session\r\nc=IN IP4 198.51.100.7\r\nt=0 0\r\nm=audio 7000 {proto} 9 0 101\r\na=crypto:{}\r\na=rtcp:7001\r\na=rtpmap:9 G722/8000\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-16\r\n", k.attribute())
}

/// OCS-UC12 / MS-SIPRE §3.15: outgoing call with multipart offer, ringing, answer, final offer
/// (re-INVITE keeping the key), hang-up.
#[test]
fn outgoing_call_flow() {
    let (mut e, mut server, _) = signed_in();
    let out = e.command(
        Command::Call {
            to: "sip:bob@contoso.com".into(),
            local: Box::new(media_local(40000, 7)),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    let invite = find(&out, "INVITE");
    assert!(server.verify_client(&invite));
    assert!(invite
        .single("Content-Type")
        .unwrap()
        .unwrap()
        .starts_with("multipart/alternative"));
    let offer = call::audio_sdp(&invite).expect("ICE-19 SDP as the last part");
    assert!(String::from_utf8(offer)
        .unwrap()
        .contains("m=audio 40000 RTP/SAVP 9 0 8 97 101"));

    let out = e.on_message(&answer(&mut server, &invite, 180, None, "", &[]), NOW);
    assert_eq!(events(&out), vec![Event::CallRinging { call: 1 }]);
    let out = e.on_message(
        &answer(
            &mut server,
            &invite,
            200,
            Some("application/sdp"),
            &peer_sdp(9, "RTP/SAVP"),
            &[],
        ),
        NOW,
    );
    assert_eq!(
        find(&out, "ACK").call_id().unwrap(),
        invite.call_id().unwrap()
    );
    let Some(Event::CallAnswered { call: 1, media, .. }) = events(&out).pop() else {
        panic!()
    };
    assert_eq!(media.payload_type, 9);
    assert_eq!(media.remote_rtp, ("198.51.100.7".parse().unwrap(), 7000));

    // Final offer: a re-INVITE in the dialog; a different key in the update is replaced (SD-13).
    let mut fin = media_local(40000, 99);
    fin.remote_candidates = vec![(1, "198.51.100.7:7000".parse().unwrap())];
    let out = e.command(
        Command::UpdateCall {
            call: 1,
            local: Box::new(fin),
        },
        NOW,
    );
    let reinvite = find(&out, "INVITE");
    assert_eq!(reinvite.call_id().unwrap(), invite.call_id().unwrap());
    let body = String::from_utf8(reinvite.body.clone()).unwrap();
    assert!(body.contains("a=remote-candidates:1 198.51.100.7 7000"));
    assert!(
        body.contains(&commscraft_sdp::Key::new(1, [7; 30]).attribute()),
        "original key kept"
    );
    let out = e.on_message(
        &answer(
            &mut server,
            &reinvite,
            200,
            Some("application/sdp"),
            &peer_sdp(9, "RTP/SAVP"),
            &[],
        ),
        NOW,
    );
    assert!(matches!(
        events(&out).pop(),
        Some(Event::CallUpdated { call: 1, .. })
    ));

    // Hold (MS-SDPEXT §3.1.5.23.1): inactive, sip.rendering="no", same key; then resume.
    let out = e.command(
        Command::Hold {
            call: 1,
            hold: true,
            music: false,
        },
        NOW,
    );
    let hold = find(&out, "INVITE");
    let body = String::from_utf8(hold.body.clone()).unwrap();
    assert!(body.contains("a=inactive"), "{body}");
    assert!(body.contains(&commscraft_sdp::Key::new(1, [7; 30]).attribute()));
    assert!(hold
        .single("Contact")
        .unwrap()
        .unwrap()
        .ends_with(";+sip.rendering=\"no\""));
    e.on_message(
        &answer(
            &mut server,
            &hold,
            200,
            Some("application/sdp"),
            &peer_sdp(9, "RTP/SAVP"),
            &[],
        ),
        NOW,
    );
    let out = e.command(
        Command::Hold {
            call: 1,
            hold: false,
            music: false,
        },
        NOW,
    );
    let resume = find(&out, "INVITE");
    let body = String::from_utf8(resume.body.clone()).unwrap();
    assert!(
        body.contains("a=sendrecv") && !body.contains("a=inactive"),
        "{body}"
    );
    assert!(!resume
        .single("Contact")
        .unwrap()
        .unwrap()
        .contains("sip.rendering"));
    e.on_message(
        &answer(
            &mut server,
            &resume,
            200,
            Some("application/sdp"),
            &peer_sdp(9, "RTP/SAVP"),
            &[],
        ),
        NOW,
    );

    let out = e.command(Command::Hangup { call: 1 }, NOW);
    assert!(sends(&out).iter().any(|m| m.method() == Some("BYE")));
    assert_eq!(events(&out), vec![Event::CallEnded { call: 1, status: 0 }]);
}

/// Security by design: a plaintext answer to a required-encryption offer ends the call with BYE.
#[test]
fn plaintext_answer_is_refused() {
    let (mut e, mut server, _) = signed_in();
    let out = e.command(
        Command::Call {
            to: "sip:bob@contoso.com".into(),
            local: Box::new(media_local(40000, 7)),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    let invite = find(&out, "INVITE");
    let plain = "v=0\r\nc=IN IP4 198.51.100.7\r\nm=audio 7000 RTP/AVP 0\r\n";
    let out = e.on_message(
        &answer(
            &mut server,
            &invite,
            200,
            Some("application/sdp"),
            plain,
            &[],
        ),
        NOW,
    );
    assert!(sends(&out).iter().any(|m| m.method() == Some("BYE")));
    assert!(events(&out).contains(&Event::CallEnded {
        call: 1,
        status: 488
    }));
}

/// Outgoing call cancelled while ringing (RFC 3261 §9.1): CANCEL with the INVITE's Via, then
/// the 487 ends the call.
#[test]
fn cancel_while_ringing() {
    let (mut e, mut server, _) = signed_in();
    let out = e.command(
        Command::Call {
            to: "sip:bob@contoso.com".into(),
            local: Box::new(media_local(40000, 7)),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    let invite = find(&out, "INVITE");
    let out = e.command(Command::Hangup { call: 1 }, NOW);
    let cancel = find(&out, "CANCEL");
    assert_eq!(cancel.single("Via").unwrap(), invite.single("Via").unwrap());
    assert_eq!(
        cancel.cseq().unwrap().unwrap().number,
        invite.cseq().unwrap().unwrap().number
    );
    let out = e.on_message(&answer(&mut server, &invite, 487, None, "", &[]), NOW);
    assert!(find(&out, "ACK").method() == Some("ACK"));
    assert_eq!(
        events(&out),
        vec![Event::CallEnded {
            call: 1,
            status: 487
        }]
    );
}

fn incoming_invite(server: &mut Server, body: &str, multipart: bool) -> Message {
    let mut invite = Message::request("INVITE", "sip:alice@contoso.com;opaque=user:epid:x;gruu");
    invite.push_header("Via", "SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bKcall");
    invite.push_header("From", "<sip:bob@contoso.com>;tag=bobcall");
    invite.push_header("To", "<sip:alice@contoso.com>");
    invite.push_header("Call-ID", "call1");
    invite.push_header("CSeq", "1 INVITE");
    invite.push_header("Contact", "<sip:bob@contoso.com;opaque=user:epid:y;gruu>");
    if multipart {
        // MS-SIPRE §4.12.1 structure: ICEv6 part with ms-proxy-2007fallback, ICEv19 part last.
        invite.push_header("Content-Type", "multipart/alternative;boundary=\"b\"");
        invite.body = format!(
            "--b\r\nContent-Type: application/sdp\r\nContent-Disposition: session; handling=optional; ms-proxy-2007fallback\r\n\r\nv=0\r\nc=IN IP4 198.51.100.66\r\nm=audio 1 RTP/AVP 0\r\n\r\n--b\r\nContent-Type: application/sdp\r\nContent-Disposition: session; handling=optional\r\n\r\n{body}\r\n--b--\r\n"
        )
        .into_bytes();
    } else {
        invite.push_header("Content-Type", "application/sdp");
        invite.body = body.as_bytes().to_vec();
    }
    server.sign(invite)
}

fn incoming_invite_100rel(server: &mut Server, body: &str, multipart: bool) -> Message {
    let mut invite = Message::request("INVITE", "sip:alice@contoso.com;opaque=user:epid:x;gruu");
    invite.push_header("Via", "SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bKcall");
    invite.push_header("From", "<sip:bob@contoso.com>;tag=bobcall");
    invite.push_header("To", "<sip:alice@contoso.com>");
    invite.push_header("Call-ID", "call1");
    invite.push_header("CSeq", "1 INVITE");
    invite.push_header("Contact", "<sip:bob@contoso.com;opaque=user:epid:y;gruu>");
    if multipart {
        // MS-SIPRE §4.12.1 structure: ICEv6 part with ms-proxy-2007fallback, ICEv19 part last.
        invite.push_header("Content-Type", "multipart/alternative;boundary=\"b\"");
        invite.body = format!(
            "--b\r\nContent-Type: application/sdp\r\nContent-Disposition: session; handling=optional; ms-proxy-2007fallback\r\n\r\nv=0\r\nc=IN IP4 198.51.100.66\r\nm=audio 1 RTP/AVP 0\r\n\r\n--b\r\nContent-Type: application/sdp\r\nContent-Disposition: session; handling=optional\r\n\r\n{body}\r\n--b--\r\n"
        )
        .into_bytes();
    } else {
        invite.push_header("Content-Type", "application/sdp");
        invite.body = body.as_bytes().to_vec();
    }
    invite.push_header("Supported", "100rel");
    server.sign(invite)
}

/// Incoming call: 180, the user accepts, 200 with the answer to the ICE-19 part; BYE ends it.
#[test]
fn incoming_call_flow() {
    let (mut e, mut server, _) = signed_in();
    let out = e.on_message(
        &incoming_invite(&mut server, &peer_sdp(9, "RTP/AVP"), true),
        NOW,
    );
    let ringing = sends(&out).pop().unwrap();
    assert_eq!(ringing.status_code(), Some(180));
    // The callee's bandwidth check needs Call-ID and offer while it rings ([MS-ICE2BWM] §3.1.4.2).
    let (call_id, offer) = e.incoming_offer(1).unwrap();
    assert_eq!(call_id, "call1");
    assert!(String::from_utf8_lossy(offer).contains("m=audio"));
    assert!(ringing.single("To").unwrap().unwrap().contains(";tag="));
    assert_eq!(
        events(&out),
        vec![Event::IncomingCall {
            call: 1,
            from: "sip:bob@contoso.com".into()
        }]
    );
    let out = e.command(
        Command::AcceptCall {
            call: 1,
            local: Box::new(media_local(42000, 3)),
            policy: commscraft_sdp::Encryption::Optional {
                allow_plaintext: false,
            },
        },
        NOW,
    );
    let ok = sends(&out).pop().unwrap();
    assert_eq!(ok.status_code(), Some(200));
    let body = String::from_utf8(ok.body.clone()).unwrap();
    assert!(
        body.contains("RTP/SAVP"),
        "optional offer answered encrypted (SD-11)"
    );
    assert!(!body.contains("198.51.100.66"));
    let Some(Event::CallAnswered { call: 1, media, .. }) = events(&out).pop() else {
        panic!()
    };
    assert_eq!(
        media.remote_rtp,
        ("198.51.100.7".parse().unwrap(), 7000),
        "the ICE-19 part was used"
    );
    let tag = ok.to().unwrap().unwrap().param("tag").unwrap().to_string();
    let mut bye = Message::request("BYE", "sip:alice@contoso.com;opaque=user:epid:x;gruu");
    bye.push_header("Via", "SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bKbye");
    bye.push_header("From", "<sip:bob@contoso.com>;tag=bobcall");
    bye.push_header("To", &format!("<sip:alice@contoso.com>;tag={tag}"));
    bye.push_header("Call-ID", "call1");
    bye.push_header("CSeq", "2 BYE");
    let out = e.on_message(&server.sign(bye), NOW);
    assert_eq!(sends(&out)[0].status_code(), Some(200));
    assert_eq!(events(&out), vec![Event::CallEnded { call: 1, status: 0 }]);
}

#[test]
fn incoming_call_cancel_and_timeout() {
    let (mut e, mut server, _) = signed_in();
    e.on_message(
        &incoming_invite(&mut server, &peer_sdp(9, "RTP/SAVP"), false),
        NOW,
    );
    let mut cancel = Message::request("CANCEL", "sip:alice@contoso.com;opaque=user:epid:x;gruu");
    cancel.push_header("Via", "SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bKcall");
    cancel.push_header("From", "<sip:bob@contoso.com>;tag=bobcall");
    cancel.push_header("To", "<sip:alice@contoso.com>");
    cancel.push_header("Call-ID", "call1");
    cancel.push_header("CSeq", "1 CANCEL");
    let out = e.on_message(&server.sign(cancel), NOW);
    let codes: Vec<_> = sends(&out).iter().map(|m| m.status_code()).collect();
    assert_eq!(codes, vec![Some(200), Some(487)]);
    assert_eq!(
        events(&out),
        vec![Event::CallEnded {
            call: 1,
            status: 487
        }]
    );
    // An unanswered call ends after 60 s with 480.
    e.on_message(
        &incoming_invite(&mut server, &peer_sdp(9, "RTP/SAVP"), false),
        NOW,
    );
    let out = e.on_tick(NOW + call::RING_TIMEOUT);
    assert!(sends(&out).iter().any(|m| m.status_code() == Some(480)));
    assert!(events(&out).contains(&Event::CallEnded {
        call: 2,
        status: 480
    }));
}

fn peer_sdp_ice() -> String {
    peer_sdp(9, "RTP/SAVP")
        + "a=ice-ufrag:PEER\r\na=ice-pwd:peerpassword0123456789ab\r\na=candidate:1 1 UDP 2130706431 198.51.100.7 7000 typ host\r\n"
}

/// MS-SDPEXT §3.1.5.12/§3.1.5.13 and RFC 3262 (SD-50, SD-51): a reliable 183 with an SDP
/// answer starts early media and is acknowledged with PRACK (RAck, no SDP); a retransmission is
/// not acknowledged again; the 200 of the same fork continues the early media; CSeq keeps rising.
#[test]
fn early_media_with_prack() {
    let (mut e, mut server, _) = signed_in();
    let out = e.command(
        Command::Call {
            to: "sip:bob@contoso.com".into(),
            local: Box::new(media_local(40000, 7)),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    let invite = find(&out, "INVITE");
    let supported: Vec<&str> = invite.header_values("Supported").collect();
    assert!(supported.contains(&"100rel") && supported.contains(&"ms-early-media"));
    assert!(
        invite
            .header_values("Require")
            .all(|v| !v.contains("100rel")),
        "SD-51"
    );

    let reliable = [("Require", "100rel"), ("RSeq", "1")];
    let r183 = answer(
        &mut server,
        &invite,
        183,
        Some("application/sdp"),
        &peer_sdp_ice(),
        &reliable,
    );
    let out = e.on_message(&r183, NOW);
    let prack = find(&out, "PRACK");
    assert_eq!(prack.single("RAck").unwrap(), Some("1 1 INVITE"));
    assert!(prack.body.is_empty(), "no SDP in PRACK");
    assert_eq!(prack.cseq().unwrap().unwrap().number, 2);
    assert!(
        prack.single("To").unwrap().unwrap().contains("tag=srv1"),
        "early dialog"
    );
    let ev = events(&out);
    assert!(ev.contains(&Event::CallRinging { call: 1 }));
    assert!(ev
        .iter()
        .any(|e| matches!(e, Event::CallEarlyMedia { call: 1, .. })));

    // Retransmission (same RSeq): neither PRACK nor a second early media event.
    let out = e.on_message(&r183, NOW);
    assert!(sends(&out).iter().all(|m| m.method() != Some("PRACK")));
    assert!(events(&out).is_empty());
    // The next reliable 18x (RSeq 2) is acknowledged; its SDP is ignored (one answer only).
    let r180 = answer(
        &mut server,
        &invite,
        180,
        Some("application/sdp"),
        &peer_sdp_ice(),
        &[("Require", "100rel"), ("RSeq", "2")],
    );
    let out = e.on_message(&r180, NOW);
    assert_eq!(
        find(&out, "PRACK").single("RAck").unwrap(),
        Some("2 1 INVITE")
    );
    assert!(events(&out).is_empty());

    let out = e.on_message(
        &answer(
            &mut server,
            &invite,
            200,
            Some("application/sdp"),
            &peer_sdp_ice(),
            &[],
        ),
        NOW,
    );
    assert!(events(&out).iter().any(|e| matches!(
        e,
        Event::CallAnswered {
            call: 1,
            continues_early: true,
            ..
        }
    )));
    let out = e.command(Command::Hangup { call: 1 }, NOW);
    assert!(
        find(&out, "BYE").cseq().unwrap().unwrap().number > 3,
        "CSeq above the PRACKs"
    );
}

/// SD-50: no early media without ICE; a forked call gets it too; 199 ends the early media of its
/// fork.
#[test]
fn early_media_limits() {
    let (mut e, mut server, _) = signed_in();
    let call = |e: &mut Engine<_>| {
        let out = e.command(
            Command::Call {
                to: "sip:bob@contoso.com".into(),
                local: Box::new(media_local(40000, 7)),
                policy: commscraft_sdp::Encryption::Required,
            },
            NOW,
        );
        find(&out, "INVITE")
    };
    let invite = call(&mut e);
    // Unreliable 183 without ICE: no early media.
    let out = e.on_message(
        &answer(
            &mut server,
            &invite,
            183,
            Some("application/sdp"),
            &peer_sdp(9, "RTP/SAVP"),
            &[],
        ),
        NOW,
    );
    assert!(!events(&out)
        .iter()
        .any(|e| matches!(e, Event::CallEarlyMedia { .. })));
    // Forked: early media as well (§3.1.5.12.2).
    let invite2 = call(&mut e);
    let out = e.on_message(
        &answer(
            &mut server,
            &invite2,
            183,
            Some("application/sdp"),
            &peer_sdp_ice(),
            &[("Ms-Forking", "Active")],
        ),
        NOW,
    );
    assert!(events(&out)
        .iter()
        .any(|e| matches!(e, Event::CallEarlyMedia { .. })));
    // Unreliable 183 with ICE (gateway, PS-06): early media; 199 of that fork ends it.
    let invite3 = call(&mut e);
    let out = e.on_message(
        &answer(
            &mut server,
            &invite3,
            183,
            Some("application/sdp"),
            &peer_sdp_ice(),
            &[],
        ),
        NOW,
    );
    assert!(
        sends(&out).iter().all(|m| m.method() != Some("PRACK")),
        "unreliable: no PRACK"
    );
    let id = match events(&out).iter().find_map(|e| match e {
        Event::CallEarlyMedia { call, .. } => Some(*call),
        _ => None,
    }) {
        Some(id) => id,
        None => panic!("early media expected"),
    };
    let out = e.on_message(&answer(&mut server, &invite3, 199, None, "", &[]), NOW);
    assert_eq!(events(&out), vec![Event::CallEarlyMediaEnded { call: id }]);
}

/// SD-51 / RFC 3262 §4: an INVITE that requires 100rel is refused with 420 and Unsupported.
#[test]
fn invite_requiring_100rel_refused() {
    let (mut e, mut server, _) = signed_in();
    let mut invite = Message::request("INVITE", "sip:alice@contoso.com;opaque=user:epid:x;gruu");
    invite.push_header("Via", "SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bKrel");
    invite.push_header("From", "<sip:bob@contoso.com>;tag=bobrel");
    invite.push_header("To", "<sip:alice@contoso.com>");
    invite.push_header("Call-ID", "callrel");
    invite.push_header("CSeq", "1 INVITE");
    invite.push_header("Contact", "<sip:bob@contoso.com;opaque=user:epid:y;gruu>");
    invite.push_header("Require", "100rel");
    invite.push_header("Content-Type", "application/sdp");
    invite.body = peer_sdp(9, "RTP/AVP").into_bytes();
    let out = e.on_message(&server.sign(invite), NOW);
    let r = sends(&out).pop().unwrap();
    assert_eq!(r.status_code(), Some(420));
    assert_eq!(r.single("Unsupported").unwrap(), Some("100rel"));
    assert!(events(&out).is_empty(), "no ringing");
}

const AVMCU: &str =
    "sip:alice@contoso.com;gruu;opaque=app:conf:audio-video:id:FC275ECD12493E4E9C27C894FE91E104";

/// MS-CONFBAS §3.4 (lobby, CB-23) and MS-CONFAV (CA-01, CA-02, CA-20): join a meeting by its
/// focus URI as lobby-capable attendee, wait in the lobby, get admitted, join the audio with an
/// INVITE to the A/V MCU, mute ourselves with modifyEndpointMedia, and leave (the audio ends).
#[test]
fn meeting_lobby_audio_and_mute() {
    let (mut e, mut server, _) = signed_in();
    let out = e.command(
        Command::JoinConference {
            focus: FOCUS.into(),
        },
        NOW,
    );
    let focus_invite = find(&out, "INVITE");
    let b = String::from_utf8_lossy(&focus_invite.body).to_string();
    assert!(b.contains("<ci:entry>attendee</ci:entry>") && b.contains("lobby-capable"));
    let granted = format!(
        r#"<response xmlns="urn:ietf:params:xml:ns:cccp" requestId="1" C3PVersion="1" code="success"><addUser><conferenceKeys confEntity="{FOCUS}"/></addUser></response>"#
    );
    let out = e.on_message(
        &answer(
            &mut server,
            &focus_invite,
            200,
            Some("application/cccp+xml"),
            &granted,
            &[],
        ),
        NOW,
    );
    let roster_sub = find(&out, "SUBSCRIBE");
    let lobby_doc = format!(
        r#"<conference-info xmlns="urn:ietf:params:xml:ns:conference-info" xmlns:msci="http://schemas.microsoft.com/rtc/2005/08/confinfoextensions" entity="{FOCUS}" state="full" version="1"><users><user entity="sip:alice@contoso.com" state="full"><endpoint entity="{{F}}" msci:session-type="focus"><status>on-hold</status></endpoint></user></users></conference-info>"#
    );
    let out = e.on_message(
        &answer(
            &mut server,
            &roster_sub,
            200,
            Some("application/conference-info+xml"),
            &lobby_doc,
            &[("Expires", "3600")],
        ),
        NOW,
    );
    let conversation = events(&out)
        .iter()
        .find_map(|ev| match ev {
            Event::ConferenceLobby {
                conversation,
                waiting: true,
            } => Some(*conversation),
            _ => None,
        })
        .expect("lobby reported");
    let out = e.command(
        Command::JoinConferenceAudio {
            conversation,
            local: Box::new(media_local(40000, 7)),
            policy: commscraft_sdp::Encryption::Required,
            language: None,
        },
        NOW,
    );
    assert_eq!(
        events(&out),
        vec![Event::Notice("still in the lobby".into())]
    );

    // Admitted: full document with the MCU URIs and our A/V endpoint.
    let admitted = format!(
        r#"<conference-info xmlns="urn:ietf:params:xml:ns:conference-info" xmlns:msci="http://schemas.microsoft.com/rtc/2005/08/confinfoextensions" entity="{FOCUS}" state="full" version="2"><conference-description><conf-uris><entry><uri>{AVMCU}</uri><purpose>audio-video</purpose></entry></conf-uris></conference-description><users><user entity="sip:alice@contoso.com" state="full"><endpoint entity="{{F}}" msci:session-type="focus"><status>connected</status></endpoint></user></users></conference-info>"#
    );
    let notify = peer_request(
        &mut server,
        &roster_sub,
        "BENOTIFY",
        2,
        Some("application/conference-info+xml"),
        &admitted,
        &[("Event", "conference")],
    );
    let out = e.on_message(&notify, NOW);
    assert!(events(&out).contains(&Event::ConferenceLobby {
        conversation,
        waiting: false
    }));

    let out = e.command(
        Command::JoinConferenceAudio {
            conversation,
            local: Box::new(media_local(40000, 7)),
            policy: commscraft_sdp::Encryption::Required,
            language: Some("de-DE".into()),
        },
        NOW,
    );
    let av_invite = find(&out, "INVITE");
    assert_eq!(
        av_invite
            .header_values("Accept-Language")
            .collect::<Vec<_>>(),
        vec!["de-DE"],
        "CA-24: one language for the announcements"
    );
    assert_eq!(
        Engine::<Counter>::request_uri(&av_invite),
        Some(AVMCU),
        "CA-02: INVITE to the A/V MCU"
    );
    assert!(
        String::from_utf8_lossy(&av_invite.body).contains("a=cryptoscale:2 client"),
        "SD-12: SRTP and client SSRTP offered to the MCU"
    );
    let call = events(&out)
        .iter()
        .find_map(|ev| match ev {
            Event::ConferenceAudio { call, .. } => Some(*call),
            _ => None,
        })
        .expect("conference audio call");

    // Our A/V endpoint appears; mute.
    let with_av = format!(
        r#"<conference-info xmlns="urn:ietf:params:xml:ns:conference-info" xmlns:msci="http://schemas.microsoft.com/rtc/2005/08/confinfoextensions" entity="{FOCUS}" state="partial" version="3"><users><user entity="sip:alice@contoso.com" state="partial"><endpoint entity="{{AV1}}" msci:session-type="audio-video"><status>connected</status><media id="1"><type>audio</type><label>main-audio</label><status>sendrecv</status><msci:media-ingress-filter>unblock</msci:media-ingress-filter></media></endpoint></user></users></conference-info>"#
    );
    e.on_message(
        &peer_request(
            &mut server,
            &roster_sub,
            "BENOTIFY",
            3,
            Some("application/conference-info+xml"),
            &with_av,
            &[("Event", "conference")],
        ),
        NOW,
    );
    let out = e.command(
        Command::ConferenceMute {
            conversation,
            mute: true,
        },
        NOW,
    );
    let info = find(&out, "INFO");
    assert_eq!(
        info.call_id().unwrap(),
        focus_invite.call_id().unwrap(),
        "in the focus dialog"
    );
    let b = String::from_utf8(info.body.clone()).unwrap();
    assert!(
        b.contains("<modifyEndpointMedia")
            && b.contains("endpointEntity=\"{AV1}\"")
            && b.contains(">block<"),
        "{b}"
    );

    // Leaving ends the conference audio too (CANCEL, as it is not answered yet).
    let out = e.command(Command::EndConversation { conversation }, NOW);
    assert!(sends(&out)
        .iter()
        .any(|m| m.method() == Some("CANCEL")
            && m.call_id().unwrap() == av_invite.call_id().unwrap()));
    assert!(call > 0);
}

/// Joins FOCUS and delivers `users` as the full roster (with the A/V MCU); returns the engine,
/// the server, the focus INVITE and the conversation.
fn joined_meeting(users: &str) -> (Engine<Counter>, Server, Message, ConversationId) {
    joined_meeting_with(users, "")
}

/// As [`joined_meeting`], with more conference-description content and a conference-view.
fn joined_meeting_with(
    users: &str,
    description: &str,
) -> (Engine<Counter>, Server, Message, ConversationId) {
    let (e, server, _) = signed_in();
    join_meeting(e, server, users, description)
}

/// Joins the meeting at [`FOCUS`] with the given roster, as [`joined_meeting_with`].
fn join_meeting(
    e: Engine<Counter>,
    server: Server,
    users: &str,
    description: &str,
) -> (Engine<Counter>, Server, Message, ConversationId) {
    join_meeting_at(e, server, users, description, NOW)
}

/// As [`join_meeting`], at `now`.
fn join_meeting_at(
    mut e: Engine<Counter>,
    mut server: Server,
    users: &str,
    description: &str,
    now: u64,
) -> (Engine<Counter>, Server, Message, ConversationId) {
    let out = e.command(
        Command::JoinConference {
            focus: FOCUS.into(),
        },
        now,
    );
    let focus_invite = find(&out, "INVITE");
    let granted = format!(
        r#"<response xmlns="urn:ietf:params:xml:ns:cccp" requestId="1" C3PVersion="1" code="success"><addUser><conferenceKeys confEntity="{FOCUS}"/></addUser></response>"#
    );
    let out = e.on_message(
        &answer(
            &mut server,
            &focus_invite,
            200,
            Some("application/cccp+xml"),
            &granted,
            &[],
        ),
        now,
    );
    let roster_sub = find(&out, "SUBSCRIBE");
    let doc = format!(
        r#"<conference-info xmlns="urn:ietf:params:xml:ns:conference-info" xmlns:msci="http://schemas.microsoft.com/rtc/2005/08/confinfoextensions" entity="{FOCUS}" state="full" version="1"><conference-description><conf-uris><entry><uri>{AVMCU}</uri><purpose>audio-video</purpose></entry></conf-uris>{description}</conference-description><users>{users}</users></conference-info>"#
    );
    let out = e.on_message(
        &answer(
            &mut server,
            &roster_sub,
            200,
            Some("application/conference-info+xml"),
            &doc,
            &[("Expires", "3600")],
        ),
        now,
    );
    let conversation = events(&out)
        .iter()
        .find_map(|ev| match ev {
            Event::Participants { conversation, .. } => Some(*conversation),
            _ => None,
        })
        .unwrap();
    (e, server, focus_invite, conversation)
}

/// SD-13 / SD-12 ([MS-SDPEXT] §3.1.5.2.2, p. 22): the A/V MCU answers our offer with server
/// SSRTP; the final offer after ICE keeps the same crypto and cryptoscale lines and the same key
/// (a re-INVITE must not renegotiate any parameter of these lines).
#[test]
fn conference_audio_final_offer_keeps_ssrtp() {
    let (mut e, mut server, _, conversation) = joined_meeting(PRESENTER_ROSTER);
    let out = e.command(
        Command::JoinConferenceAudio {
            conversation,
            local: Box::new(media_local(40000, 7)),
            policy: commscraft_sdp::Encryption::Required,
            language: None,
        },
        NOW,
    );
    let av_invite = find(&out, "INVITE");
    let call = events(&out)
        .iter()
        .find_map(|ev| match ev {
            Event::ConferenceAudio { call, .. } => Some(*call),
            _ => None,
        })
        .expect("conference audio call");
    let server_key = commscraft_sdp::Key::new(2, [9; 30]);
    let mcu = format!(
        "v=0\r\no=- 0 0 IN IP4 198.51.100.9\r\ns=session\r\nc=IN IP4 198.51.100.9\r\nt=0 0\r\nm=audio 7000 RTP/SAVP 9 101\r\na=cryptoscale:{} server {}\r\na=rtcp:7001\r\na=rtpmap:9 G722/8000\r\na=rtpmap:101 telephone-event/8000\r\n",
        server_key.attribute().split_once(' ').unwrap().0,
        server_key.attribute().split_once(' ').unwrap().1
    );
    let out = e.on_message(
        &answer(
            &mut server,
            &av_invite,
            200,
            Some("application/sdp"),
            &mcu,
            &[],
        ),
        NOW,
    );
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::CallAnswered { .. })));
    let mut fin = media_local(40000, 99);
    fin.remote_candidates = vec![(1, "198.51.100.9:7000".parse().unwrap())];
    let out = e.command(
        Command::UpdateCall {
            call,
            local: Box::new(fin),
        },
        NOW,
    );
    let reinvite = find(&out, "INVITE");
    assert_eq!(reinvite.call_id().unwrap(), av_invite.call_id().unwrap());
    let body = String::from_utf8(reinvite.body.clone()).unwrap();
    let ours = commscraft_sdp::Key::new(1, [7; 30]).attribute();
    let (_, rest) = ours.split_once(' ').unwrap();
    assert!(body.contains(&format!("a=crypto:{ours}")), "{body}");
    assert!(
        body.contains(&format!("a=cryptoscale:2 client {rest}")),
        "same SSRTP offer as at first: {body}"
    );
}

const PRESENTER_ROSTER: &str = r#"<user entity="sip:alice@contoso.com" state="full"><roles><entry>presenter</entry></roles><endpoint entity="{A}" msci:session-type="focus"><status>connected</status></endpoint></user><user entity="sip:bob@fabrikam.com" state="full"><roles><entry>attendee</entry></roles><endpoint entity="{B}" msci:session-type="focus"><status>on-hold</status></endpoint></user><user entity="sip:carol@fabrikam.com" state="full"><roles><entry>attendee</entry></roles><endpoint entity="{C}" msci:session-type="focus"><status>connected</status></endpoint><endpoint entity="{CAV}" msci:session-type="audio-video"><status>connected</status><media id="1"><type>audio</type><status>sendrecv</status></media></endpoint></user>"#;

/// CB-35 / CA-20 / CA-22: a presenter admits everyone waiting, mutes a participant and the
/// audience over INFO in the focus dialog; a refusal of the focus is reported.
#[test]
fn presenter_commands_in_the_focus_dialog() {
    let (mut e, mut server, focus_invite, conversation) = joined_meeting(PRESENTER_ROSTER);
    let control = |e: &mut Engine<Counter>, action| {
        let out = e.command(
            Command::ConferenceControl {
                conversation,
                action,
            },
            NOW,
        );
        let info = find(&out, "INFO");
        assert_eq!(info.call_id().unwrap(), focus_invite.call_id().unwrap());
        String::from_utf8(info.body.clone()).unwrap()
    };
    let b = control(
        &mut e,
        ConferenceAction::Lobby {
            users: Vec::new(),
            admit: true,
        },
    );
    assert!(
        b.contains("<userEntity>sip:bob@fabrikam.com</userEntity><access>granted</access>"),
        "{b}"
    );
    let b = control(
        &mut e,
        ConferenceAction::MuteUser {
            user: "sip:carol@fabrikam.com".into(),
            mute: true,
        },
    );
    assert!(
        b.contains("userEntity=\"sip:carol@fabrikam.com\" endpointEntity=\"{CAV}\"")
            && b.contains(">block<")
    );
    let b = control(&mut e, ConferenceAction::MuteAudience(true));
    assert!(b.contains("<modifyConference") && b.contains(AVMCU));
    let b = control(&mut e, ConferenceAction::Lock(true));
    assert!(b.contains("<locked>true</locked>"));
    let out = e.command(
        Command::ConferenceControl {
            conversation,
            action: ConferenceAction::MuteUser {
                user: "sip:bob@fabrikam.com".into(),
                mute: true,
            },
        },
        NOW,
    );
    assert_eq!(
        events(&out),
        vec![Event::Notice("that participant has no audio".into())]
    );
    // The focus refuses: shown.
    let fail = r#"<response xmlns="urn:ietf:params:xml:ns:cccp" requestId="9" C3PVersion="1" code="failure" reason="unauthorized"><modifyConferenceLock/></response>"#;
    let info = peer_request(
        &mut server,
        &focus_invite,
        "INFO",
        9,
        Some("application/cccp+xml"),
        fail,
        &[],
    );
    let out = e.on_message(&info, NOW);
    assert!(events(&out).iter().any(|ev| matches!(ev, Event::Notice(n) if n.contains("modifyConferenceLock refused (unauthorized)"))));
}

/// CB-33: an attendee gets a hint instead of a request.
#[test]
fn attendees_cannot_control() {
    let users = PRESENTER_ROSTER.replacen("<entry>presenter</entry>", "<entry>attendee</entry>", 1);
    let (mut e, _, _, conversation) = joined_meeting(&users);
    let out = e.command(
        Command::ConferenceControl {
            conversation,
            action: ConferenceAction::Lock(true),
        },
        NOW,
    );
    assert!(sends(&out).is_empty());
    assert_eq!(
        events(&out),
        vec![Event::Notice("only presenters can do that".into())]
    );
}

/// PS-05 (605 for a loop call while ringing), PS-02/PS-04/PS-07 (asserted number, gateway,
/// anonymous), PS-09 (ms-accepted-content-id names the answered part).
#[test]
fn pstn_incoming_calls() {
    let (mut e, mut server, _) = signed_in();
    let gw_invite = |server: &mut Server, call_id: &str, from: &str, extra: &[(&str, &str)]| {
        let mut m = Message::request("INVITE", "sip:alice@contoso.com;opaque=user:epid:x;gruu");
        m.push_header(
            "Via",
            &format!("SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bK{call_id}"),
        );
        m.push_header("From", &format!("<{from}>;tag=gw{call_id}"));
        m.push_header("To", "<sip:alice@contoso.com>");
        m.push_header("Call-ID", call_id);
        m.push_header("CSeq", "1 INVITE");
        m.push_header(
            "Contact",
            "<sip:gw.contoso.com:5068;transport=tls>;isGateway",
        );
        for (k, v) in extra {
            m.push_header(k, v);
        }
        m.push_header("Content-Type", "multipart/alternative;boundary=\"b\"");
        m.body = format!("--b\r\nContent-Type: application/sdp\r\nContent-ID: <gw-part-1@gw.contoso.com>\r\n\r\n{}\r\n--b--\r\n", peer_sdp(9, "RTP/AVP")).into_bytes();
        server.sign(m)
    };
    let out = e.on_message(
        &gw_invite(
            &mut server,
            "pstn1",
            "sip:+4940555@contoso.com;user=phone",
            &[("P-Asserted-Identity", "<tel:+4940555>")],
        ),
        NOW,
    );
    assert_eq!(sends(&out).pop().unwrap().status_code(), Some(180));
    let who = e.caller(1).unwrap();
    assert_eq!(
        (who.number.as_deref(), who.gateway, who.anonymous),
        (Some("+4940555"), true, false)
    );
    // No telephony: a caller from the phone network is not called back.
    assert_eq!(e.callback_uri(1), None);

    // A loop call while call 1 rings: 605.
    let out = e.on_message(
        &gw_invite(
            &mut server,
            "pstn2",
            "sip:+4940666@contoso.com;user=phone",
            &[("Ms-Call-Source", "ms-rtc")],
        ),
        NOW,
    );
    assert_eq!(sends(&out).pop().unwrap().status_code(), Some(605));

    // Anonymous caller: shown so, no call back.
    e.on_message(
        &gw_invite(
            &mut server,
            "pstn3",
            "sip:anonymous@contoso.com;user=phone",
            &[],
        ),
        NOW,
    );
    let anon = e.caller(2).unwrap();
    assert!(anon.anonymous);
    assert_eq!(e.callback_uri(2), None);

    // Answering call 1 names the accepted part.
    let out = e.command(
        Command::AcceptCall {
            call: 1,
            local: Box::new(media_local(42000, 3)),
            policy: commscraft_sdp::Encryption::Optional {
                allow_plaintext: true,
            },
        },
        NOW,
    );
    let ok = sends(&out).pop().unwrap();
    assert_eq!(ok.status_code(), Some(200));
    assert_eq!(
        ok.single("ms-accepted-content-id").unwrap(),
        Some("<gw-part-1@gw.contoso.com>")
    );
}

/// An outgoing call to `to`, answered: returns our INVITE (the dialog's request).
fn active_call(e: &mut Engine<Counter>, server: &mut Server, to: &str) -> Message {
    let out = e.command(
        Command::Call {
            to: to.into(),
            local: Box::new(media_local(40000, 7)),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    let invite = find(&out, "INVITE");
    assert!(
        invite
            .header_values("Supported")
            .any(|v| v == "ms-safe-transfer"),
        "RE-64"
    );
    e.on_message(
        &answer(
            server,
            &invite,
            200,
            Some("application/sdp"),
            &peer_sdp(9, "RTP/SAVP"),
            &[],
        ),
        NOW,
    );
    invite
}

fn our_tag(m: &Message) -> String {
    m.from().unwrap().unwrap().param("tag").unwrap().to_string()
}

const QOS: &str = "sip:fe.contoso.com@contoso.com;gruu;opaque=srvr:QoS:jcH1fn2RSB6uyC59R-IH8QAA";

fn audio_line() -> commscraft_qoe::AudioLine {
    commscraft_qoe::AudioLine {
        encrypted: true,
        offerer: true,
        tcp: false,
        local: "192.0.2.1:40000".parse().unwrap(),
        remote: "198.51.100.7:7000".parse().unwrap(),
        inbound: Some(commscraft_qoe::Stream {
            ssrc: 7,
            packets: 100,
            jitter_avg_ms: Some(3),
            ..Default::default()
        }),
        outbound: None,
        codec: "G722".into(),
        sample_rate: 16000,
    }
}

/// Function 45 (QE-01 … QE-04; [MS-QoE] §1.3, §2.2.1, §3.2): after a call the report goes in a
/// SERVICE to qosUri with the call's dialog data and LocalPAI = our address; a 202 is quiet, an
/// error is reported; the rating goes the same way, a bad rating is not sent.
#[test]
fn quality_report_and_rating() {
    let (mut e, mut server, out) = signed_in();
    let sub = sends(&out)
        .into_iter()
        .find(|m| m.single("Event").unwrap() == Some("vnd-microsoft-provisioning-v2"))
        .unwrap();
    // Without qosUri nothing is sent.
    active_call(&mut e, &mut server, "sip:carol@contoso.com");
    let none = e.command(
        Command::ReportQuality {
            call: 1,
            audio: Box::new(audio_line()),
        },
        NOW,
    );
    assert!(sends(&none).is_empty());
    let doc = format!(
        r#"<provisionGroupList xmlns="http://schemas.microsoft.com/2006/09/sip/provisiongrouplist-notification"><provisionGroup name="ServerConfiguration"><qosUri>{QOS}</qosUri></provisionGroup></provisionGroupList>"#
    );
    e.on_message(
        &answer(
            &mut server,
            &sub,
            200,
            Some("application/vnd-microsoft-roaming-provisioning-v2+xml"),
            &doc,
            &[("Event", "vnd-microsoft-provisioning-v2")],
        ),
        NOW,
    );
    let invite = active_call(&mut e, &mut server, "sip:bob@contoso.com");
    let out = e.command(
        Command::ReportQuality {
            call: 2,
            audio: Box::new(audio_line()),
        },
        NOW + 60,
    );
    let service = find(&out, "SERVICE");
    assert_eq!(Engine::<Counter>::request_uri(&service), Some(QOS));
    assert_eq!(
        service.single("Content-Type").unwrap(),
        Some("application/vq-rtcpxr+xml")
    );
    let b = String::from_utf8(service.body.clone()).unwrap();
    assert!(b.contains(&format!(
        "CallId=\"{}\"",
        invite.call_id().unwrap().unwrap()
    )));
    assert!(
        b.contains(&format!("FromTag=\"{}\"", our_tag(&invite))) && b.contains("ToTag=\"srv1\"")
    );
    assert!(
        b.contains("<Caller>true</Caller>")
            && b.contains("<LocalPAI>sip:alice@contoso.com</LocalPAI>")
    );
    assert!(b.contains("<ToURI>sip:bob@contoso.com</ToURI>"));
    let quiet = e.on_message(&answer(&mut server, &service, 202, None, "", &[]), NOW + 60);
    assert!(events(&quiet).is_empty());
    let out = e.command(
        Command::RateCall {
            call: 2,
            stars: 4,
            feedback: Some("fine".into()),
        },
        NOW + 70,
    );
    let rating = find(&out, "SERVICE");
    assert_eq!(
        rating.single("Content-Type").unwrap(),
        Some("application/ms-cqf+xml")
    );
    assert!(String::from_utf8_lossy(&rating.body).contains("<Rating>4</Rating>"));
    let refused = e.on_message(&answer(&mut server, &rating, 400, None, "", &[]), NOW + 70);
    assert!(events(&refused)
        .iter()
        .any(|ev| matches!(ev, Event::Notice(n) if n.contains("not accepted (400)"))));
    let bad = e.command(
        Command::RateCall {
            call: 2,
            stars: 9,
            feedback: None,
        },
        NOW,
    );
    assert!(sends(&bad).is_empty());
}

/// RFC 3515 / RFC 5589 §6, OB-25: unattended transfer – REFER with Refer-To and Referred-By;
/// after 202 our call ends.
#[test]
fn unattended_transfer() {
    let (mut e, mut server, _) = signed_in();
    let invite = active_call(&mut e, &mut server, "sip:bob@contoso.com");
    let out = e.command(
        Command::Transfer {
            call: 1,
            to: TransferTarget::Address("sip:carol@contoso.com".into()),
        },
        NOW,
    );
    let refer = find(&out, "REFER");
    assert_eq!(
        refer.call_id().unwrap(),
        invite.call_id().unwrap(),
        "in the call dialog"
    );
    assert_eq!(
        refer.single("Refer-To").unwrap(),
        Some("<sip:carol@contoso.com>")
    );
    assert_eq!(
        refer.single("Referred-By").unwrap(),
        Some("<sip:alice@contoso.com>")
    );
    let out = e.on_message(&answer(&mut server, &refer, 202, None, "", &[]), NOW);
    assert!(events(&out).contains(&Event::TransferResult {
        call: 1,
        status: 202
    }));
    assert!(sends(&out).iter().any(|m| m.method() == Some("BYE")));
}

/// RFC 5589 §7 / RFC 3891 §3: attended transfer – Refer-To the consultation peer with Replaces
/// (to-tag = its tag, from-tag = ours); completed by NOTIFY 200, then our call ends.
#[test]
fn attended_transfer() {
    let (mut e, mut server, _) = signed_in();
    let first = active_call(&mut e, &mut server, "sip:bob@contoso.com");
    let consult = active_call(&mut e, &mut server, "sip:carol@contoso.com");
    let out = e.command(
        Command::Transfer {
            call: 1,
            to: TransferTarget::Call(2),
        },
        NOW,
    );
    let refer = find(&out, "REFER");
    let rt = refer.single("Refer-To").unwrap().unwrap().to_string();
    let cid = consult.call_id().unwrap().unwrap().replace('@', "%40");
    assert!(
        rt.contains(&format!(
            "?Replaces={cid}%3Bto-tag%3Dsrv1%3Bfrom-tag%3D{}",
            our_tag(&consult)
        )),
        "{rt}"
    );
    let out = e.on_message(&answer(&mut server, &refer, 202, None, "", &[]), NOW);
    assert!(
        sends(&out).iter().all(|m| m.method() != Some("BYE")),
        "waits for the NOTIFY"
    );
    let trying = peer_request(
        &mut server,
        &first,
        "NOTIFY",
        5,
        Some("message/sipfrag;version=2.0"),
        "SIP/2.0 100 Trying\r\n",
        &[("Event", "refer"), ("Subscription-State", "active")],
    );
    let out = e.on_message(&trying, NOW);
    assert_eq!(sends(&out).pop().unwrap().status_code(), Some(200));
    assert!(events(&out).is_empty());
    let done = peer_request(
        &mut server,
        &first,
        "NOTIFY",
        6,
        Some("message/sipfrag;version=2.0"),
        "SIP/2.0 200 OK\r\n",
        &[
            ("Event", "refer"),
            ("Subscription-State", "terminated;reason=noresource"),
        ],
    );
    let out = e.on_message(&done, NOW);
    assert!(events(&out).contains(&Event::TransferResult {
        call: 1,
        status: 200
    }));
    assert!(sends(&out)
        .iter()
        .any(|m| m.method() == Some("BYE") && m.call_id().unwrap() == first.call_id().unwrap()));
}

/// RFC 3515 §2.4 / RFC 3892 / RE-64: we are transferred – 202, NOTIFY 100, the new call carries
/// Referred-By, Replaces and Ms-Sensitivity; its answer is reported with NOTIFY 200 (terminated).
#[test]
fn transferee_follows_refer() {
    let (mut e, mut server, _) = signed_in();
    let first = active_call(&mut e, &mut server, "sip:bob@contoso.com");
    let refer = peer_request(
        &mut server,
        &first,
        "REFER",
        4,
        None,
        "",
        &[
            ("Refer-To", "<sip:carol@contoso.com?Replaces=x1%40h%3Bto-tag%3Da%3Bfrom-tag%3Db&Ms-Sensitivity=private&Route=evil>"),
            ("Referred-By", "<sip:bob@contoso.com>"),
        ],
    );
    let out = e.on_message(&refer, NOW);
    let s = sends(&out);
    assert_eq!(s[0].status_code(), Some(202));
    let notify = s.iter().find(|m| m.method() == Some("NOTIFY")).unwrap();
    assert_eq!(notify.single("Event").unwrap(), Some("refer"));
    assert_eq!(
        String::from_utf8_lossy(&notify.body),
        "SIP/2.0 100 Trying\r\n"
    );
    assert!(events(&out).contains(&Event::TransferRequested {
        call: 1,
        to: "sip:carol@contoso.com".into()
    }));

    let out = e.command(
        Command::FollowTransfer {
            call: 1,
            local: Box::new(media_local(41000, 8)),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    let invite = find(&out, "INVITE");
    assert_eq!(
        Engine::<Counter>::request_uri(&invite),
        Some("sip:carol@contoso.com")
    );
    assert_eq!(
        invite.single("Referred-By").unwrap(),
        Some("<sip:bob@contoso.com>")
    );
    assert_eq!(
        invite.single("Replaces").unwrap(),
        Some("x1@h;to-tag=a;from-tag=b")
    );
    assert_eq!(invite.single("Ms-Sensitivity").unwrap(), Some("private"));
    assert!(
        invite.headers.iter().all(|h| !h.value.contains("evil")),
        "only Replaces and Ms-Sensitivity are taken from the Refer-To URI"
    );
    let out = e.on_message(
        &answer(
            &mut server,
            &invite,
            200,
            Some("application/sdp"),
            &peer_sdp(9, "RTP/SAVP"),
            &[],
        ),
        NOW,
    );
    let notify = sends(&out)
        .into_iter()
        .find(|m| m.method() == Some("NOTIFY"))
        .expect("result NOTIFY");
    assert_eq!(String::from_utf8_lossy(&notify.body), "SIP/2.0 200 OK\r\n");
    assert_eq!(
        notify.single("Subscription-State").unwrap(),
        Some("terminated;reason=noresource")
    );

    // A REFER to something that is not a SIP URI is refused.
    let second = active_call(&mut e, &mut server, "sip:dave@contoso.com");
    let bad = peer_request(
        &mut server,
        &second,
        "REFER",
        4,
        None,
        "",
        &[("Refer-To", "<tel:+491234>")],
    );
    assert_eq!(
        sends(&e.on_message(&bad, NOW)).pop().unwrap().status_code(),
        Some(400)
    );
}

/// RFC 3891 §3: an INVITE with Replaces naming our established call replaces it (answered, the
/// old call ends); one naming no dialog of ours gets 481.
#[test]
fn transfer_target_replaces() {
    let (mut e, mut server, _) = signed_in();
    let first = active_call(&mut e, &mut server, "sip:bob@contoso.com");
    let replaces = format!(
        "{};to-tag={};from-tag=srv1",
        first.call_id().unwrap().unwrap(),
        our_tag(&first)
    );
    let mut invite = Message::request("INVITE", "sip:alice@contoso.com;opaque=user:epid:x;gruu");
    invite.push_header("Via", "SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bKrep");
    invite.push_header("From", "<sip:carol@contoso.com>;tag=carol1");
    invite.push_header("To", "<sip:alice@contoso.com>");
    invite.push_header("Call-ID", "replacing1");
    invite.push_header("CSeq", "1 INVITE");
    invite.push_header("Contact", "<sip:carol@contoso.com;opaque=user:epid:c;gruu>");
    invite.push_header("Content-Type", "application/sdp");
    invite.body = peer_sdp(9, "RTP/SAVP").into_bytes();
    let mut good = invite.clone();
    good.push_header("Replaces", &replaces);
    e.on_message(&server.sign(good), NOW);
    assert_eq!(e.replaces(2), Some(1));
    let out = e.command(
        Command::AcceptCall {
            call: 2,
            local: Box::new(media_local(42000, 3)),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    assert!(sends(&out).iter().any(|m| m.status_code() == Some(200)));
    assert!(sends(&out)
        .iter()
        .any(|m| m.method() == Some("BYE") && m.call_id().unwrap() == first.call_id().unwrap()));

    // Replaces naming no dialog of ours: 481.
    let mut unknown = Message::request("INVITE", "sip:alice@contoso.com;opaque=user:epid:x;gruu");
    for h in invite.headers.iter().filter(|h| h.name != "Call-ID") {
        unknown.push_header(&h.name, &h.value);
    }
    unknown.push_header("Call-ID", "replacing2");
    unknown.push_header("Replaces", "unknown@x;to-tag=1;from-tag=2");
    unknown.body = invite.body.clone();
    let out = e.on_message(&server.sign(unknown), NOW);
    assert_eq!(sends(&out).pop().unwrap().status_code(), Some(481));
}

/// RE-50 / [MS-PRES] §2.2.2.7.7, PR-05: forwarding is published as routing preamble to the five
/// containers; a version conflict is retried with the server's versions; success is reported.
#[test]
fn forwarding_publication() {
    let (mut e, mut server, _) = signed_in();
    let rules = pres::Forwarding {
        forward_to: Some("sip:bob@contoso.com".into()),
        immediate: false,
        simultaneous_ring: None,
        ring_seconds: Some(15),
        e911_active: false,
        ..pres::Forwarding::default()
    };
    let out = e.command(Command::SetForwarding(rules.clone()), NOW);
    let first = sends(&out).pop().unwrap();
    assert_eq!(first.method(), Some("SERVICE"));
    let body = String::from_utf8_lossy(&first.body).to_string();
    assert!(
        body.contains("categoryName=\"routing\" instance=\"0\" container=\"400\" version=\"0\""),
        "{body}"
    );
    assert!(
        body.contains("<target uri=\"sip:bob@contoso.com\"/>")
            && body.contains("value=\"enablecf\"")
            && body.contains("seconds=\"15\"")
    );
    let fault = r#"<Fault><Faultcode>Client.BadCall.WrongDelta</Faultcode><details><operation index="5" version="0" curVersion="7"/></details></Fault>"#;
    let out = e.on_message(
        &answer(
            &mut server,
            &first,
            409,
            Some("application/msrtc-fault+xml"),
            fault,
            &[],
        ),
        NOW,
    );
    let retry = sends(&out).pop().unwrap();
    assert!(String::from_utf8_lossy(&retry.body).contains("container=\"400\" version=\"7\""));
    let out = e.on_message(&answer(&mut server, &retry, 200, None, "", &[]), NOW);
    assert_eq!(events(&out), vec![Event::Forwarding(rules)]);
    // An unsafe target never reaches the server.
    let bad = pres::Forwarding {
        simultaneous_ring: Some("sip:x@y\"/>".into()),
        ..pres::Forwarding::default()
    };
    let out = e.command(Command::SetForwarding(bad), NOW);
    assert!(sends(&out).is_empty());
}

/// RE-72 (inference from RFC 3892 §3): a call that reaches us through team or delegate ringing
/// carries Referred-By with the address it was meant for; it is reported checked, never our own.
#[test]
fn incoming_call_on_behalf_of() {
    let (mut e, mut server, _) = signed_in();
    let invite = |to: &str, referred: &str, id: &str| {
        let mut m = Message::request("INVITE", "sip:alice@contoso.com;opaque=user:epid:x;gruu");
        m.push_header(
            "Via",
            &format!("SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bK{id}"),
        );
        m.push_header("From", "<sip:carol@contoso.com>;tag=c1");
        m.push_header("To", to);
        m.push_header("Call-ID", id);
        m.push_header("CSeq", "1 INVITE");
        m.push_header("Contact", "<sip:carol@contoso.com;opaque=user:epid:c;gruu>");
        m.push_header("Referred-By", referred);
        m.push_header("Content-Type", "application/sdp");
        m.body = peer_sdp(9, "RTP/SAVP").into_bytes();
        m
    };
    e.on_message(
        &server.sign(invite(
            "<sip:bob@contoso.com>",
            "<sip:bob@contoso.com>;ms-identity=\"x\"",
            "t1",
        )),
        NOW,
    );
    assert_eq!(
        e.caller(1).unwrap().on_behalf_of.as_deref(),
        Some("sip:bob@contoso.com")
    );
    e.on_message(
        &server.sign(invite(
            "<sip:bob@contoso.com>",
            "<sip:bob@contoso.com\"><x>",
            "t2",
        )),
        NOW,
    );
    assert_eq!(e.caller(2).unwrap().on_behalf_of, None);
    e.on_message(
        &server.sign(invite(
            "<sip:alice@contoso.com>",
            "<sip:alice@contoso.com>",
            "t3",
        )),
        NOW,
    );
    assert_eq!(
        e.caller(3).unwrap().on_behalf_of,
        None,
        "never our own address"
    );
    // Issue #67: a transferred call (addressed to us, Referred-By = the transferor) is not
    // somebody else's call.
    e.on_message(
        &server.sign(invite(
            "<sip:alice@contoso.com>",
            "<sip:bob@contoso.com>",
            "t4",
        )),
        NOW,
    );
    assert_eq!(e.caller(4).unwrap().on_behalf_of, None);
}

/// CB-42/CB-43: the reported settings arrive as an event; options the focus does not allow are
/// refused locally; allowed options go out with the current lock state; locking keeps the known
/// options.
#[test]
fn meeting_options_follow_the_focus() {
    let description = "<msci:admission-policy>openAuthenticated</msci:admission-policy><msci:lobby-capable>true</msci:lobby-capable><msci:anonymous-type-allowed>false</msci:anonymous-type-allowed><msci:autopromote>0</msci:autopromote><msci:autopromote-allowed>32768</msci:autopromote-allowed><msci:pstn-lobby-bypass>false</msci:pstn-lobby-bypass><msci:pstn-lobby-bypass-allowed>false</msci:pstn-lobby-bypass-allowed>";
    let (mut e, _, _, conversation) = joined_meeting_with(PRESENTER_ROSTER, description);
    let options = |admission, autopromote, pstn_lobby_bypass| {
        ConferenceAction::Options(conf::MeetingOptions {
            admission,
            autopromote,
            pstn_lobby_bypass,
        })
    };
    use conf::schedule::Admission;
    for (action, why) in [
        (
            options(Admission::Anonymous, 0, false),
            "anonymous admission",
        ),
        (
            options(
                Admission::ClosedAuthenticated,
                conf::AUTOPROMOTE_EVERYONE,
                false,
            ),
            "automatic promotion",
        ),
        (
            options(Admission::ClosedAuthenticated, 0, true),
            "bypass the lobby",
        ),
    ] {
        let out = e.command(
            Command::ConferenceControl {
                conversation,
                action,
            },
            NOW,
        );
        assert!(sends(&out).is_empty());
        assert!(
            events(&out)
                .iter()
                .any(|ev| matches!(ev, Event::Notice(n) if n.contains(why))),
            "{why}"
        );
    }
    let out = e.command(
        Command::ConferenceControl {
            conversation,
            action: options(
                Admission::ClosedAuthenticated,
                conf::AUTOPROMOTE_COMPANY,
                false,
            ),
        },
        NOW,
    );
    let b = String::from_utf8(find(&out, "INFO").body.clone()).unwrap();
    assert!(
        b.contains("<locked>false</locked>")
            && b.contains(">closedAuthenticated<")
            && b.contains(">32768<"),
        "{b}"
    );
    let out = e.command(
        Command::ConferenceControl {
            conversation,
            action: ConferenceAction::Lock(true),
        },
        NOW,
    );
    let b = String::from_utf8(find(&out, "INFO").body.clone()).unwrap();
    assert!(
        b.contains("<locked>true</locked>") && b.contains(">openAuthenticated<"),
        "{b}"
    );
}

/// CA-21: the announcements command goes to the focus as INFO for the A/V MCU.
#[test]
fn announcements_command() {
    let (mut e, _, focus_invite, conversation) = joined_meeting(PRESENTER_ROSTER);
    let send = |e: &mut Engine<Counter>, action| {
        e.command(
            Command::ConferenceControl {
                conversation,
                action,
            },
            NOW,
        )
    };
    let out = send(&mut e, ConferenceAction::Announcements(false));
    let info = find(&out, "INFO");
    assert_eq!(info.call_id().unwrap(), focus_invite.call_id().unwrap());
    let b = String::from_utf8(info.body.clone()).unwrap();
    assert!(
        b.contains("<modifyConferenceAnnouncements")
            && b.contains(AVMCU)
            && b.contains("<enabled>false</enabled>")
    );
}

/// The own picture choice (the Windows client's My Picture option): kept until the first self
/// document says whether a picture card exists; published in the observed instance and
/// containers at the card's versions; nothing when the card already says so.
#[test]
fn own_picture_choice() {
    let (mut e, mut server, out) = signed_in();
    let self_sub = sends(&out)
        .into_iter()
        .find(|m| m.single("Event").unwrap() == Some("vnd-microsoft-roaming-self"))
        .expect("self SUBSCRIBE");
    // Before the self document: kept, nothing sent.
    assert!(sends(&e.command(Command::ShowPicture(false), NOW)).is_empty());
    let card = |shown: bool, version: u32| {
        let cats: String = pres::PICTURE_CARD_CONTAINERS
            .iter()
            .map(|c| format!("<category name=\"contactCard\" instance=\"6\" container=\"{c}\" version=\"{version}\" expireType=\"static\"><contactCard xmlns=\"http://schemas.microsoft.com/2006/09/sip/contactcard\"><displayADPhoto>{shown}</displayADPhoto></contactCard></category>"))
            .collect();
        format!("<roamingData xmlns=\"http://schemas.microsoft.com/2006/09/sip/roaming-self\"><categories xmlns=\"http://schemas.microsoft.com/2006/09/sip/categories\" uri=\"sip:alice@contoso.com\">{cats}</categories></roamingData>")
    };
    let out = e.on_message(
        &answer(
            &mut server,
            &self_sub,
            200,
            Some("application/vnd-microsoft-roaming-self+xml"),
            &card(true, 5),
            &[("Expires", "600")],
        ),
        NOW,
    );
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::OwnPictureCard(c) if c.shown == Some(true) && c.versions.get(&32000) == Some(&5))));
    let publish = sends(&out)
        .into_iter()
        .find(|m| m.method() == Some("SERVICE"))
        .expect("the picture choice is published");
    let body = String::from_utf8_lossy(&publish.body).to_string();
    assert_eq!(
        body.matches("categoryName=\"contactCard\" instance=\"6\"")
            .count(),
        5
    );
    assert!(body.contains("container=\"32000\" version=\"5\""), "{body}");
    assert!(
        body.contains("<displayADPhoto>false</displayADPhoto>"),
        "{body}"
    );
    // The card already says what is wanted: nothing more.
    assert!(sends(&e.command(Command::ShowPicture(true), NOW))
        .iter()
        .all(|m| m.method() != Some("SERVICE")));
}

/// PR-13 / O-RE-3: after sign-in the client subscribes to itself; the routing category of the
/// answer becomes the user's known rules and the versions of the next publication; rules with
/// e911active (an emergency call in progress) are not taken as the user's.
#[test]
fn self_subscription_routing() {
    let (mut e, mut server, out) = signed_in();
    let self_sub = sends(&out)
        .into_iter()
        .find(|m| m.single("Event").unwrap() == Some("vnd-microsoft-roaming-self"))
        .expect("self SUBSCRIBE");
    let routing = |flags: &str, version: u32| {
        format!(
            "<roamingData xmlns=\"http://schemas.microsoft.com/2006/09/sip/roaming-self\"><categories xmlns=\"http://schemas.microsoft.com/2006/09/sip/categories\" uri=\"sip:alice@contoso.com\"><category name=\"routing\" instance=\"0\" container=\"400\" version=\"{version}\" expireType=\"static\"><routing xmlns=\"http://schemas.microsoft.com/02/2006/sip/routing\" name=\"rtcdefault\" version=\"1\"><preamble><list name=\"forwardto\"><target uri=\"sip:carol@contoso.com\"/></list><flags name=\"clientflags\" value=\"{flags}\"/><wait name=\"total\" seconds=\"20\"/></preamble></routing></category></categories></roamingData>"
        )
    };
    let out = e.on_message(
        &answer(
            &mut server,
            &self_sub,
            200,
            Some("application/vnd-microsoft-roaming-self+xml"),
            &routing("enablecf forward_immediate", 6),
            &[("Expires", "600")],
        ),
        NOW,
    );
    assert!(events(&out).iter().any(|ev| matches!(ev, Event::Forwarding(f) if f.forward_to.as_deref() == Some("sip:carol@contoso.com") && f.immediate)));
    // The next publication uses the server's version for container 400.
    let out = e.command(Command::SetForwarding(pres::Forwarding::default()), NOW);
    let body = String::from_utf8_lossy(&sends(&out).pop().unwrap().body).to_string();
    assert!(body.contains("container=\"400\" version=\"6\""), "{body}");
    // An e911active document (emergency call in progress) does not replace the user's rules,
    // its versions are still taken.
    let notify = peer_request(
        &mut server,
        &self_sub,
        "BENOTIFY",
        2,
        Some("application/vnd-microsoft-roaming-self+xml"),
        &routing("e911active", 8),
        &[],
    );
    let out = e.on_message(&notify, NOW);
    assert!(!events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::Forwarding(_))));
    let out = e.command(Command::SetForwarding(pres::Forwarding::default()), NOW);
    let body = String::from_utf8_lossy(&sends(&out).pop().unwrap().body).to_string();
    assert!(body.contains("container=\"400\" version=\"8\""), "{body}");
}

/// A first self document without a routing category: the user has no rules, reported once as
/// "no forwarding" (the settings can then be offered); later documents without it say nothing.
#[test]
fn a_self_document_without_routing_means_no_forwarding() {
    let (mut e, mut server, out) = signed_in();
    let self_sub = sends(&out)
        .into_iter()
        .find(|m| m.single("Event").unwrap() == Some("vnd-microsoft-roaming-self"))
        .expect("self SUBSCRIBE");
    let empty = "<roamingData xmlns=\"http://schemas.microsoft.com/2006/09/sip/roaming-self\"><categories xmlns=\"http://schemas.microsoft.com/2006/09/sip/categories\" uri=\"sip:alice@contoso.com\"/></roamingData>";
    let out = e.on_message(
        &answer(
            &mut server,
            &self_sub,
            200,
            Some("application/vnd-microsoft-roaming-self+xml"),
            empty,
            &[("Expires", "600")],
        ),
        NOW,
    );
    assert_eq!(
        events(&out)
            .into_iter()
            .filter(|ev| matches!(ev, Event::Forwarding(_)))
            .collect::<Vec<_>>(),
        vec![Event::Forwarding(pres::Forwarding::default())]
    );
    let notify = peer_request(
        &mut server,
        &self_sub,
        "BENOTIFY",
        2,
        Some("application/vnd-microsoft-roaming-self+xml"),
        empty,
        &[],
    );
    let out = e.on_message(&notify, NOW);
    assert!(!events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::Forwarding(_))));
}

/// PR-21: setDelegates at the known version; a 409 with curVersion is retried once; the 200's
/// list is reported.
#[test]
fn set_delegate_with_version_retry() {
    let (mut e, mut server, _) = signed_in();
    let out = e.command(
        Command::SetDelegate {
            uri: "sip:john@contoso.com".into(),
            add: true,
        },
        NOW,
    );
    let first = sends(&out).pop().unwrap();
    assert_eq!(
        first.single("Content-Type").unwrap(),
        Some("application/msrtc-setDelegate+xml")
    );
    assert!(String::from_utf8_lossy(&first.body).contains("version=\"0\""));
    let fault = r#"<Fault><Faultcode>Client.BadCall.WrongDelta</Faultcode><details><operation index="1" version="0" curVersion="2"/></details></Fault>"#;
    let out = e.on_message(
        &answer(
            &mut server,
            &first,
            409,
            Some("application/msrtc-fault+xml"),
            fault,
            &[],
        ),
        NOW,
    );
    let retry = sends(&out).pop().unwrap();
    assert!(String::from_utf8_lossy(&retry.body).contains("version=\"2\""));
    let list = r#"<roamingData xmlns="http://schemas.microsoft.com/2006/09/sip/roaming-self"><delegates xmlns="http://schemas.microsoft.com/2007/09/sip/delegates" version="3"><delegate uri="sip:john@contoso.com" publish="false" redelegate="false"/></delegates></roamingData>"#;
    let out = e.on_message(
        &answer(
            &mut server,
            &retry,
            200,
            Some("application/vnd-microsoft-roaming-self+xml"),
            list,
            &[],
        ),
        NOW,
    );
    assert_eq!(
        events(&out),
        vec![Event::Delegates(vec!["sip:john@contoso.com".into()])]
    );
}

/// AE-38 ([MS-SIPAE] §3.2.4.5, §3.2.5.4): a call as delegate carries p-session-on-behalf-of with
/// the boss; a call meant for someone else is answered on their behalf; a delegate's call shows
/// whom it is for. AE-37 (§3.2.4.4): a REFER in a call that reached us under another address
/// names us in ms-referee-uri.
#[test]
fn delegate_calls_and_referee() {
    let (mut e, mut server, _) = signed_in();
    let out = e.command(
        Command::CallOnBehalf {
            to: "sip:carol@contoso.com".into(),
            boss: "sip:boss@contoso.com".into(),
            local: Box::new(media_local(40000, 7)),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    assert_eq!(
        find(&out, "INVITE")
            .single("P-Session-On-Behalf-Of")
            .unwrap(),
        Some("<sip:boss@contoso.com>")
    );
    let bad = e.command(
        Command::CallOnBehalf {
            to: "sip:carol@contoso.com".into(),
            boss: "sip:x@y\"><z".into(),
            local: Box::new(media_local(40000, 7)),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    assert!(sends(&bad).is_empty());

    // An incoming call for the boss (To = boss, Referred-By = boss) from a delegate of someone.
    let mut m = Message::request("INVITE", "sip:alice@contoso.com;opaque=user:epid:x;gruu");
    m.push_header("Via", "SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bKdel1");
    m.push_header("From", "<sip:carol@contoso.com>;tag=c1");
    m.push_header("To", "<sip:boss@contoso.com>");
    m.push_header("Call-ID", "del1");
    m.push_header("CSeq", "1 INVITE");
    m.push_header("Contact", "<sip:carol@contoso.com;opaque=user:epid:c;gruu>");
    m.push_header("Referred-By", "<sip:boss@contoso.com>");
    m.push_header("P-Session-On-Behalf-Of", "<sip:chief@contoso.com>");
    m.push_header("Content-Type", "application/sdp");
    m.body = peer_sdp(9, "RTP/SAVP").into_bytes();
    let out = e.on_message(&server.sign(m), NOW);
    let call = events(&out)
        .iter()
        .find_map(|ev| match ev {
            Event::IncomingCall { call, .. } => Some(*call),
            _ => None,
        })
        .unwrap();
    let who = e.caller(call).unwrap();
    assert_eq!(who.acting_for.as_deref(), Some("sip:chief@contoso.com"));
    let out = e.command(
        Command::AcceptCall {
            call,
            local: Box::new(media_local(42000, 3)),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    let ok = sends(&out).pop().unwrap();
    assert_eq!(ok.status_code(), Some(200));
    assert_eq!(
        ok.single("P-Session-On-Behalf-Of").unwrap(),
        Some("<sip:boss@contoso.com>")
    );
    let out = e.command(
        Command::Transfer {
            call,
            to: TransferTarget::Address("sip:dave@contoso.com".into()),
        },
        NOW,
    );
    assert_eq!(
        find(&out, "REFER").single("Referred-By").unwrap(),
        Some("<sip:alice@contoso.com>;ms-referee-uri=\"sip:alice@contoso.com\"")
    );
}

/// Issue #67, finding 4: a server that keeps answering 409 with new versions gets a bounded
/// number of retries.
#[test]
fn conflict_retries_are_bounded() {
    let (mut e, mut server, _) = signed_in();
    let mut out = e.command(Command::SetForwarding(pres::Forwarding::default()), NOW);
    let mut sent = 1;
    for v in 1..20u32 {
        let Some(req) = sends(&out).pop() else { break };
        let fault = format!(
            r#"<Fault><Faultcode>Client.BadCall.WrongDelta</Faultcode><details><operation index="1" version="0" curVersion="{v}"/></details></Fault>"#
        );
        out = e.on_message(
            &answer(
                &mut server,
                &req,
                409,
                Some("application/msrtc-fault+xml"),
                &fault,
                &[],
            ),
            NOW,
        );
        if sends(&out).iter().any(|m| m.method() == Some("SERVICE")) {
            sent += 1;
        }
    }
    assert_eq!(sent, 1 + 3, "the first request and three retries");
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::Notice(n) if n.contains("forwarding not set (409)"))));
}

/// Issue #67, finding 3: a transfer the user declines ends with NOTIFY 603; our call stays.
#[test]
fn declined_transfer() {
    let (mut e, mut server, _) = signed_in();
    let invite = active_call(&mut e, &mut server, "sip:bob@contoso.com");
    let refer = peer_request(
        &mut server,
        &invite,
        "REFER",
        2,
        None,
        "",
        &[("Refer-To", "<sip:+19005551234@contoso.com;user=phone>")],
    );
    let out = e.on_message(&refer, NOW);
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::TransferRequested { .. })));
    let out = e.command(Command::DeclineTransfer { call: 1 }, NOW);
    let notify = find(&out, "NOTIFY");
    assert!(String::from_utf8_lossy(&notify.body).contains("603"));
    assert!(notify
        .single("Subscription-State")
        .unwrap()
        .unwrap()
        .starts_with("terminated"));
    assert!(!sends(&out).iter().any(|m| m.method() == Some("BYE")));
    let out = e.command(Command::DeclineTransfer { call: 1 }, NOW);
    assert!(sends(&out).is_empty(), "nothing left to decline");
}

/// An unattended transferor hangs up right after 202, before the application has its media ready:
/// the transfer is still followed, for a limited time and number.
#[test]
fn transferor_leaves_before_the_new_call() {
    let (mut e, mut server, _) = signed_in();
    let leave = |e: &mut Engine<Counter>, server: &mut _, first: &Message, now| {
        let refer = peer_request(
            server,
            first,
            "REFER",
            4,
            None,
            "",
            &[("Refer-To", "<sip:carol@contoso.com>")],
        );
        e.on_message(&refer, now);
        let bye = peer_request(server, first, "BYE", 5, None, "", &[]);
        let out = e.on_message(&bye, now);
        assert_eq!(sends(&out)[0].status_code(), Some(200));
    };
    let follow = |e: &mut Engine<Counter>, call, now| {
        e.command(
            Command::FollowTransfer {
                call,
                local: Box::new(media_local(41000, 8)),
                policy: commscraft_sdp::Encryption::Required,
            },
            now,
        )
    };
    let first = active_call(&mut e, &mut server, "sip:bob@contoso.com");
    leave(&mut e, &mut server, &first, NOW);
    let out = follow(&mut e, 1, NOW + 2);
    let invite = find(&out, "INVITE");
    assert_eq!(
        Engine::<Counter>::request_uri(&invite),
        Some("sip:carol@contoso.com")
    );
    assert!(
        !sends(&out).iter().any(|m| m.method() == Some("NOTIFY")),
        "no dialog left to report in"
    );
    // Only once.
    let out = follow(&mut e, 1, NOW + 2);
    assert!(sends(&out).is_empty());

    // Too late.
    let second = active_call(&mut e, &mut server, "sip:dave@contoso.com");
    let id = e.next_call_id() - 1;
    leave(&mut e, &mut server, &second, NOW);
    assert!(sends(&follow(&mut e, id, NOW + 60)).is_empty());

    // Declined after the call ended: nothing is sent and nothing stays.
    let third = active_call(&mut e, &mut server, "sip:erin@contoso.com");
    let id = e.next_call_id() - 1;
    leave(&mut e, &mut server, &third, NOW);
    assert!(sends(&e.command(Command::DeclineTransfer { call: id }, NOW)).is_empty());
    assert!(sends(&follow(&mut e, id, NOW)).is_empty());

    // A peer cannot pile them up.
    for _ in 0..10 {
        let c = active_call(&mut e, &mut server, "sip:frank@contoso.com");
        leave(&mut e, &mut server, &c, NOW);
    }
    assert_eq!(e.left_transfers.len(), 4);
}

/// SIP-08: a change at the list's delta, one at a time; the list fetched after the change carries
/// the next delta; a refused change is not repeated; what must not be changed is not.
#[test]
fn contact_list_changes() {
    const EVENT: &str = "vnd-microsoft-roaming-contacts";
    let (mut e, mut server, out) = signed_in();
    let add = |name: &str| Command::EditContacts(pres::ContactEdit::AddGroup { name: name.into() });
    let notices = |out: &[Output]| {
        events(out)
            .iter()
            .filter(|ev| matches!(ev, Event::Notice(_)))
            .count()
    };
    let subscribe = |out: &[Output]| {
        sends(out)
            .into_iter()
            .find(|m| m.single("Event").unwrap() == Some(EVENT))
            .expect("the list is fetched")
    };
    let list = |e: &mut Engine<Counter>, server: &mut Server, sub: &Message, doc: &str| {
        e.on_message(
            &answer(
                server,
                sub,
                200,
                Some("application/vnd-microsoft-roaming-contacts+xml"),
                doc,
                &[("Expires", "600")],
            ),
            NOW,
        )
    };
    // Not before the list is known.
    let early = e.command(add("Team"), NOW);
    assert!(sends(&early).is_empty());
    assert_eq!(notices(&early), 1);

    let sub = subscribe(&out);
    list(&mut e, &mut server, &sub, CONTACTS);
    assert_eq!(e.contact_list().unwrap().delta_num, Some(7));

    let out = e.command(add("Team"), NOW);
    let service = sends(&out).pop().unwrap();
    assert_eq!(service.method(), Some("SERVICE"));
    assert_eq!(
        service.single("Content-Type").unwrap(),
        Some("application/SOAP+xml")
    );
    let body = String::from_utf8_lossy(&service.body).to_string();
    assert!(
        body.contains("<m:addGroup ") && body.contains("<m:deltaNum>7<"),
        "{body}"
    );
    // One at a time.
    let busy = e.command(add("Other"), NOW);
    assert!(sends(&busy).is_empty());
    assert_eq!(notices(&busy), 1);

    // Accepted, but no notification comes: the list is fetched after a while.
    e.on_message(&answer(&mut server, &service, 200, None, "", &[]), NOW);
    let again = subscribe(&e.on_tick(NOW + 10));
    list(
        &mut e,
        &mut server,
        &again,
        r#"<contactList deltaNum="8"><group id="1" name="~"/><group id="2" name="Team"/></contactList>"#,
    );
    assert_eq!(e.contact_list().unwrap().groups.len(), 2);

    // Refused: told once, not repeated, the list is read again.
    let out = e.command(add("Late"), NOW);
    let service = sends(&out).pop().unwrap();
    assert!(String::from_utf8_lossy(&service.body).contains("<m:deltaNum>8<"));
    let out = e.on_message(&answer(&mut server, &service, 409, None, "", &[]), NOW);
    assert_eq!(notices(&out), 1);
    assert!(sends(&out).iter().all(|m| m.method() != Some("SERVICE")));
    let again = subscribe(&out);

    // An entry with data this client does not keep is not rewritten.
    let out = list(
        &mut e,
        &mut server,
        &again,
        r#"<contactList deltaNum="9"><contact uri="sip:p@contoso.com"><contactExtension/></contact></contactList>"#,
    );
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::ContactList(_))));
    let out = e.command(
        Command::EditContacts(pres::ContactEdit::Set {
            uri: "sip:p@contoso.com".into(),
            name: "P".into(),
            groups: vec![],
            subscribed: true,
        }),
        NOW,
    );
    assert!(sends(&out).is_empty());
    assert_eq!(notices(&out), 1);
    // Bad input does not block the next change.
    let out = e.command(add(" "), NOW);
    assert!(sends(&out).is_empty());
    let out = e.command(add("Ok"), NOW);
    let service = sends(&out).pop().unwrap();
    let out = e.on_message(&answer(&mut server, &service, 500, None, "", &[]), NOW);
    let again = subscribe(&out);

    // A list kept in Exchange is not changed here (PR-51).
    list(
        &mut e,
        &mut server,
        &again,
        r#"<contactList deltaNum="10" ucsMode="migrated"/>"#,
    );
    let out = e.command(add("X"), NOW);
    assert!(sends(&out).is_empty());
    assert_eq!(notices(&out), 1);
}

/// Function 12: moving a user between relationships in one request, blocking with the routing
/// instance; invitations from a blocked user or domain end with the server's answer.
#[test]
fn privacy_and_blocking() {
    let (mut e, mut server, out) = signed_in();
    let set = |uri: &str, r| Command::SetRelationship {
        uri: uri.into(),
        relationship: r,
    };
    let notices = |out: &[Output]| {
        events(out)
            .iter()
            .filter(|ev| matches!(ev, Event::Notice(_)))
            .count()
    };
    let early = e.command(
        set("sip:bob@contoso.com", Some(pres::Relationship::Family)),
        NOW,
    );
    assert!(sends(&early).is_empty());
    assert_eq!(notices(&early), 1);
    let sub = sends(&out)
        .into_iter()
        .find(|m| m.single("Event").unwrap() == Some("vnd-microsoft-roaming-self"))
        .unwrap();
    assert!(String::from_utf8_lossy(&sub.body).contains("<roaming type=\"containers\"/>"));
    let doc = |containers: &str| {
        format!(
            r#"<roamingData xmlns="http://schemas.microsoft.com/2006/09/sip/roaming-self"><containers xmlns="http://schemas.microsoft.com/2006/09/sip/containers">{containers}</containers></roamingData>"#
        )
    };
    e.on_message(
        &answer(
            &mut server,
            &sub,
            200,
            Some("application/vnd-microsoft-roaming-self+xml"),
            &doc(r#"<container id="300" version="4"><member type="user" value="bob@contoso.com"/></container><container id="32000" version="2"><member type="domain" value="spam.example"/></container>"#),
            &[("Expires", "600")],
        ),
        NOW,
    );

    // Blocking: first the routing instance, then out of 300 and into 32000.
    let out = e.command(
        set("sip:Bob@contoso.com", Some(pres::Relationship::Blocked)),
        NOW,
    );
    let sent = sends(&out);
    assert_eq!(sent.len(), 2);
    let publish = String::from_utf8_lossy(&sent[0].body);
    assert!(publish.contains(r#"container="32000" version="0""#) && publish.contains("block"));
    let members = String::from_utf8_lossy(&sent[1].body);
    assert!(members.contains(r#"<container id="300" version="4"><member action="remove" type="user" value="bob@contoso.com"/>"#));
    assert!(members.contains(r#"<container id="32000" version="2"><member action="add" type="user" value="bob@contoso.com"/>"#));
    assert_eq!(
        sent[1].single("Content-Type").unwrap(),
        Some("application/msrtc-setcontainermembers+xml")
    );
    // One at a time.
    let busy = e.command(
        set("sip:c@contoso.com", Some(pres::Relationship::Family)),
        NOW,
    );
    assert!(sends(&busy).is_empty());
    assert_eq!(notices(&busy), 1);
    e.on_message(&answer(&mut server, &sent[0], 200, None, "", &[]), NOW);
    e.on_message(&answer(&mut server, &sent[1], 200, None, "", &[]), NOW);
    // The notification with only the changed containers.
    let selfdoc = doc(
        r#"<container id="300" version="5"/><container id="32000" version="3"><member type="user" value="bob@contoso.com"/><member type="domain" value="spam.example"/></container>"#,
    );
    e.on_containers(pres::parse_containers(&selfdoc).unwrap().unwrap());
    assert_eq!(
        e.relationships()
            .into_iter()
            .find(|(r, _)| *r == pres::Relationship::Blocked)
            .unwrap()
            .1,
        vec!["bob@contoso.com".to_string()]
    );

    // Nothing to do; moving back removes it without publishing again.
    let again = e.command(
        set("sip:bob@contoso.com", Some(pres::Relationship::Blocked)),
        NOW,
    );
    assert!(sends(&again).is_empty());
    let out = e.command(set("sip:bob@contoso.com", None), NOW);
    let sent = sends(&out);
    assert_eq!(
        sent.len(),
        1,
        "the routing instance stays, it only concerns members"
    );
    assert!(String::from_utf8_lossy(&sent[0].body)
        .contains(r#"id="32000" version="3"><member action="remove""#));
    let refused = e.on_message(&answer(&mut server, &sent[0], 409, None, "", &[]), NOW);
    assert_eq!(notices(&refused), 1);
    assert!(sends(&refused)
        .iter()
        .any(|m| m.single("Event").unwrap() == Some("vnd-microsoft-roaming-self")));

    // Invitations of blocked users and domains.
    let invite = |from: &str| {
        let mut m = Message::request("INVITE", "sip:me@contoso.com");
        m.push_header("From", &format!("<{from}>;tag=1"));
        m.push_header("To", "<sip:me@contoso.com>");
        m.push_header("Call-ID", "c1");
        m.push_header("CSeq", "1 INVITE");
        m.push_header("Via", "SIP/2.0/TLS 192.0.2.1;branch=z9hG4bKx");
        m
    };
    assert!(e.invite_is_blocked(&invite("sip:BOB@contoso.com;x=1")));
    assert!(e.invite_is_blocked(&invite("sip:anyone@spam.example")));
    assert!(!e.invite_is_blocked(&invite("sip:carol@contoso.com")));
    let mut out = Vec::new();
    e.on_invite(&invite("sip:bob@contoso.com"), NOW, &mut out);
    assert_eq!(sends(&out)[0].status_code(), Some(480));
    assert!(events(&out).is_empty(), "silently");
}

/// PR-19: a new subscriber is reported once and stays unacknowledged until the user decides; a
/// blocked one is acknowledged without a word.
#[test]
fn new_subscribers_are_reported_once() {
    let (mut e, _, _) = signed_in();
    let list = |users: &[(&str, bool)]| -> Vec<pres::Subscriber> {
        users
            .iter()
            .map(|(u, a)| pres::Subscriber {
                uri: (*u).into(),
                name: "N".into(),
                acknowledged: *a,
                delegator: false,
            })
            .collect()
    };
    e.on_containers(vec![pres::Container {
        id: pres::BLOCKED_CONTAINER,
        version: 1,
        members: vec![pres::Member {
            kind: "user".into(),
            value: Some("spam@contoso.com".into()),
        }],
    }]);
    let mut out = Vec::new();
    let first = list(&[
        ("sip:new@contoso.com", false),
        ("sip:old@contoso.com", true),
        ("sip:spam@contoso.com", false),
    ]);
    e.on_subscribers(first.clone(), NOW, &mut out);
    assert_eq!(
        events(&out),
        vec![Event::NewSubscriber {
            uri: "sip:new@contoso.com".into(),
            name: "N".into()
        }]
    );
    let sent = sends(&out);
    assert_eq!(sent.len(), 1, "only the blocked one is acknowledged");
    assert!(String::from_utf8_lossy(&sent[0].body).contains(r#"user="spam@contoso.com""#));
    // The list always comes complete: nothing is reported twice.
    let mut out = Vec::new();
    e.on_subscribers(first, NOW, &mut out);
    assert!(out.is_empty());
    let out = e.command(
        Command::AcknowledgeSubscriber {
            uri: "sip:new@contoso.com".into(),
        },
        NOW,
    );
    let ack = sends(&out).pop().unwrap();
    assert_eq!(
        ack.single("Content-Type").unwrap(),
        Some("application/msrtc-presence-setsubscriber+xml")
    );
    // Many subscribers cannot flood the user.
    let many: Vec<String> = (0..1000).map(|i| format!("sip:u{i}@contoso.com")).collect();
    let refs: Vec<(&str, bool)> = many.iter().map(|u| (u.as_str(), false)).collect();
    let mut out = Vec::new();
    e.on_subscribers(list(&refs), NOW, &mut out);
    assert!(events(&out).len() <= 256);
}

/// Issue #70, finding 3 (RFC 3261 §17.1.3): a response with the right Call-ID and CSeq but
/// another Via branch or From tag does not complete the transaction.
#[test]
fn responses_match_the_transaction() {
    let (mut e, mut server, _) = signed_in();
    let out = e.command(Command::SetForwarding(pres::Forwarding::default()), NOW);
    let req = sends(&out).pop().unwrap();
    let mut forged = answer(&mut server, &req, 200, None, "", &[]);
    for h in &mut forged.headers {
        if h.name.eq_ignore_ascii_case("Via") {
            h.value = h.value.replace("branch=", "branch=other");
        }
    }
    let forged = server.sign(forged);
    let out = e.on_message(&forged, NOW);
    assert!(
        !events(&out)
            .iter()
            .any(|ev| matches!(ev, Event::Forwarding(_))),
        "other branch"
    );
    let out = e.on_message(&answer(&mut server, &req, 200, None, "", &[]), NOW);
    assert!(
        events(&out)
            .iter()
            .any(|ev| matches!(ev, Event::Forwarding(_))),
        "the real answer"
    );
}

/// Issue #70, finding 5: retry counters are per operation – an exhausted routing publication
/// leaves the delegate change its own retries.
#[test]
fn conflict_retries_per_operation() {
    let (mut e, mut server, _) = signed_in();
    let conflict = |e: &mut Engine<Counter>, server: &mut Server, req: &Message, v: u32| {
        let fault = format!(
            r#"<Fault><Faultcode>Client.BadCall.WrongDelta</Faultcode><details><operation index="1" version="0" curVersion="{v}"/></details></Fault>"#
        );
        e.on_message(
            &answer(
                server,
                req,
                409,
                Some("application/msrtc-fault+xml"),
                &fault,
                &[],
            ),
            NOW,
        )
    };
    let mut out = e.command(Command::SetForwarding(pres::Forwarding::default()), NOW);
    for v in 1..10 {
        let Some(req) = sends(&out).pop() else { break };
        out = conflict(&mut e, &mut server, &req, v);
    }
    let out = e.command(
        Command::SetDelegate {
            uri: "sip:john@contoso.com".into(),
            add: true,
        },
        NOW,
    );
    let req = sends(&out).pop().unwrap();
    let out = conflict(&mut e, &mut server, &req, 5);
    assert!(
        sends(&out).iter().any(|m| m.method() == Some("SERVICE")),
        "the delegate change still has its retries"
    );
}

fn video_local(port: u16, key_byte: u8) -> commscraft_sdp::video::VideoLocal {
    commscraft_sdp::video::VideoLocal {
        codecs: Vec::new(),
        media: media_local(port, key_byte),
        ssrc_range: (5000, 5099),
    }
}

/// The peer's video line (H.264 UC, NI-TC, range 900–999) with key `key_byte`.
fn peer_video(key_byte: u8) -> String {
    let k = commscraft_sdp::Key::new(1, [key_byte; 30]);
    format!("m=video 7002 RTP/SAVP 122\r\na=x-ssrc-range:900-999\r\na=rtcp-fb:* x-message app send:src,x-pli recv:src,x-pli\r\na=rtcp-rsize\r\na=label:main-video\r\na=crypto:{}\r\na=rtcp:7003\r\na=rtpmap:122 X-H264UC/90000\r\na=fmtp:122 packetization-mode=1;mst-mode=NI-TC\r\n", k.attribute())
}

/// Function 28, outgoing: the INVITE offers audio and video; the answer's video line becomes
/// `CallVideo` after `CallAnswered`; re-INVITEs keep the video line with its key and follow
/// hold; a later final description of the video replaces the candidates but not the key.
#[test]
fn outgoing_video_call() {
    let (mut e, mut server, _) = signed_in();
    let out = e.command(
        Command::VideoCall {
            to: "sip:bob@contoso.com".into(),
            local: Box::new(media_local(40000, 7)),
            video: Box::new(video_local(40002, 8)),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    let invite = find(&out, "INVITE");
    let offer = String::from_utf8(call::audio_sdp(&invite).unwrap()).unwrap();
    assert!(
        offer.contains("m=video 40002 RTP/SAVP 122") && offer.contains("a=x-ssrc-range:5000-5099")
    );
    let answer_sdp = format!("{}{}", peer_sdp(9, "RTP/SAVP"), peer_video(10));
    let out = e.on_message(
        &answer(
            &mut server,
            &invite,
            200,
            Some("application/sdp"),
            &answer_sdp,
            &[],
        ),
        NOW,
    );
    let ev = events(&out);
    assert!(matches!(
        ev.first(),
        Some(Event::CallAnswered { call: 1, .. })
    ));
    let Some(Event::CallVideo { call: 1, video }) = ev.get(1) else {
        panic!("{ev:?}")
    };
    assert_eq!(video.ssrc_range, (900, 999));
    assert_eq!(video.remote_rtp.1, 7002);
    // A new video description (final offer) keeps our key.
    e.command(
        Command::SetCallVideo {
            call: 1,
            video: Box::new(video_local(40010, 99)),
        },
        NOW,
    );
    let mut held = media_local(40000, 7);
    held.direction = commscraft_sdp::Direction::Inactive;
    let out = e.command(
        Command::UpdateCall {
            call: 1,
            local: Box::new(held),
        },
        NOW,
    );
    let body = String::from_utf8(find(&out, "INVITE").body.clone()).unwrap();
    let video_part = &body[body.find("m=video").unwrap()..];
    assert!(
        video_part.starts_with("m=video 40010 "),
        "the newer candidates"
    );
    assert!(video_part.contains("a=inactive"), "hold covers video");
    let our_video_key = commscraft_sdp::Key::new(1, [8; 30]).attribute();
    assert!(
        video_part.contains(&format!("a=crypto:{our_video_key}")),
        "SD-13: same key"
    );
}

/// A video line that only receives (no camera) stays so in the re-INVITE after ICE, while the audio
/// line sends and receives: otherwise the MCU lists the participant as sending video.
#[test]
fn receive_only_video_stays_in_the_final_offer() {
    let (mut e, mut server, _) = signed_in();
    let mut receive_only = video_local(40002, 8);
    receive_only.media.direction = commscraft_sdp::Direction::RecvOnly;
    let out = e.command(
        Command::VideoCall {
            to: "sip:bob@contoso.com".into(),
            local: Box::new(media_local(40000, 7)),
            video: Box::new(receive_only.clone()),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    let invite = find(&out, "INVITE");
    let answer_sdp = format!("{}{}", peer_sdp(9, "RTP/SAVP"), peer_video(10));
    e.on_message(
        &answer(
            &mut server,
            &invite,
            200,
            Some("application/sdp"),
            &answer_sdp,
            &[],
        ),
        NOW,
    );
    let out = e.command(
        Command::UpdateCall {
            call: 1,
            local: Box::new(media_local(40000, 7)),
        },
        NOW,
    );
    let body = String::from_utf8(find(&out, "INVITE").body.clone()).unwrap();
    let audio_part = &body[..body.find("m=video").unwrap()];
    let video_part = &body[body.find("m=video").unwrap()..];
    assert!(video_part.contains("a=recvonly"), "{video_part}");
    assert!(!audio_part.contains("a=recvonly"));
}

/// Function 28: an answer without video (port 0) leaves an audio call and a notice.
#[test]
fn video_declined_by_peer() {
    let (mut e, mut server, _) = signed_in();
    let out = e.command(
        Command::VideoCall {
            to: "sip:bob@contoso.com".into(),
            local: Box::new(media_local(40000, 7)),
            video: Box::new(video_local(40002, 8)),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    let invite = find(&out, "INVITE");
    let answer_sdp = format!("{}m=video 0 RTP/SAVP 122\r\n", peer_sdp(9, "RTP/SAVP"));
    let out = e.on_message(
        &answer(
            &mut server,
            &invite,
            200,
            Some("application/sdp"),
            &answer_sdp,
            &[],
        ),
        NOW,
    );
    let ev = events(&out);
    assert!(matches!(ev.first(), Some(Event::CallAnswered { .. })));
    assert!(!ev.iter().any(|e| matches!(e, Event::CallVideo { .. })));
    assert!(ev.iter().any(
        |e| matches!(e, Event::Notice(n) if n.contains("no video (video line rejected (port 0))"))
    ));
    // RFC 3264 §8: a later offer keeps the rejected line with port 0 after the audio line (an
    // A/V MCU refuses a re-INVITE without it with 488).
    let out = e.command(
        Command::Hold {
            call: 1,
            hold: true,
            music: false,
        },
        NOW,
    );
    let body = String::from_utf8(find(&out, "INVITE").body.clone()).unwrap();
    let audio = body.find("m=audio ").unwrap();
    let video = body.find("m=video 0 RTP/SAVP 122\r\n").unwrap();
    assert!(
        audio < video && body.ends_with("m=video 0 RTP/SAVP 122\r\n"),
        "{body}"
    );
    assert_eq!(body.matches("m=").count(), 2, "{body}");
}

/// Function 28, incoming: a video offer is seen before answering; accepting with video answers
/// both lines and reports `CallVideo`; the peer's re-INVITE (its final offer) is answered with
/// video again; accepting without video rejects the video line with port 0.
#[test]
fn incoming_video_call() {
    let (mut e, mut server, _) = signed_in();
    let offer = format!("{}{}", peer_sdp(9, "RTP/SAVP"), peer_video(10));
    let first = incoming_invite(&mut server, &offer, false);
    e.on_message(&first, NOW);
    assert!(e.incoming_video(1));
    let out = e.command(
        Command::AcceptVideoCall {
            call: 1,
            local: Box::new(media_local(42000, 3)),
            video: Box::new(video_local(42002, 4)),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    let ok = sends(&out).pop().unwrap();
    let body = String::from_utf8(ok.body.clone()).unwrap();
    assert!(body.contains("m=audio 42000 ") && body.contains("m=video 42002 RTP/SAVP 122"));
    assert!(events(&out)
        .iter()
        .any(|e| matches!(e, Event::CallVideo { call: 1, .. })));
    // The peer's re-INVITE (same dialog: our To tag, CSeq 2): answered with video again.
    let to = ok.single("To").unwrap().unwrap().to_string();
    let mut re = Message::request("INVITE", "sip:alice@contoso.com;opaque=user:epid:x;gruu");
    re.push_header("Via", "SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bKre");
    re.push_header("From", first.single("From").unwrap().unwrap());
    re.push_header("To", &to);
    re.push_header("Call-ID", first.call_id().unwrap().unwrap());
    re.push_header("CSeq", "2 INVITE");
    re.push_header("Contact", "<sip:bob@contoso.com;opaque=user:epid:b;gruu>");
    re.push_header("Content-Type", "application/sdp");
    re.body = offer.clone().into_bytes();
    let out = e.on_message(&server.sign(re), NOW);
    let ok2 = sends(&out)
        .into_iter()
        .find(|m| m.status_code() == Some(200))
        .expect("200 to the re-INVITE");
    let body = String::from_utf8(ok2.body.clone()).unwrap();
    assert!(body.contains("m=video 42002 RTP/SAVP 122"), "{body}");
    assert!(events(&out)
        .iter()
        .any(|e| matches!(e, Event::CallVideo { call: 1, .. })));
    // Plain accept of a video offer (another engine): video rejected with port 0.
    let (mut e, mut server, _) = signed_in();
    e.on_message(&incoming_invite(&mut server, &offer, false), NOW);
    let out = e.command(
        Command::AcceptCall {
            call: 1,
            local: Box::new(media_local(43000, 5)),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    let ok = sends(&out).pop().unwrap();
    let body = String::from_utf8(ok.body.clone()).unwrap();
    assert!(body.contains("m=video 0 RTP/SAVP 122"), "{body}");
}

/// Function 31 (PL-50): a media control INFO in an active call becomes video control events and
/// is answered with 200 OK – also when the body is broken (no error, nothing echoed); our
/// fast update request is an INFO in the call's dialog.
#[test]
fn picture_control_through_info() {
    let (mut e, mut server, _) = signed_in();
    let invite = active_call(&mut e, &mut server, "sip:bob@contoso.com");
    let freeze = "<media_control><vc_primitive><to_encoder><picture_freeze/></to_encoder></vc_primitive></media_control>";
    let info = peer_request(
        &mut server,
        &invite,
        "INFO",
        2,
        Some("application/media_control+xml"),
        freeze,
        &[],
    );
    let out = e.on_message(&info, NOW);
    assert_eq!(sends(&out)[0].status_code(), Some(200));
    assert!(events(&out).contains(&Event::CallVideoControl {
        call: 1,
        control: media_control::VideoControl::Freeze,
    }));
    let info = peer_request(
        &mut server,
        &invite,
        "INFO",
        3,
        Some("application/media_control+xml"),
        &media_control::fast_update(),
        &[],
    );
    let out = e.on_message(&info, NOW);
    assert!(events(&out).contains(&Event::CallVideoControl {
        call: 1,
        control: media_control::VideoControl::FastUpdate,
    }));
    // Broken body or another type: 200 OK, no event.
    for (ct, body) in [
        (
            "application/media_control+xml",
            "<media_control><vc_primitive>",
        ),
        ("text/plain", "picture_freeze"),
    ] {
        let info = peer_request(&mut server, &invite, "INFO", 4, Some(ct), body, &[]);
        let out = e.on_message(&info, NOW);
        assert_eq!(sends(&out)[0].status_code(), Some(200));
        assert!(!events(&out)
            .iter()
            .any(|ev| matches!(ev, Event::CallVideoControl { .. })));
    }
    // Our request.
    let out = e.command(Command::RequestPictureUpdate { call: 1 }, NOW);
    let req = find(&out, "INFO");
    assert_eq!(
        req.single("Content-Type").unwrap(),
        Some("application/media_control+xml")
    );
    assert_eq!(req.call_id().unwrap(), invite.call_id().unwrap());
    assert_eq!(
        media_control::parse(std::str::from_utf8(&req.body).unwrap()),
        Ok(vec![media_control::VideoControl::FastUpdate])
    );
    // No call, no request.
    assert!(sends(&e.command(Command::RequestPictureUpdate { call: 9 }, NOW)).is_empty());
}

/// RG-45 ([MS-SIPREGE] §2.2.2.5.4, p. 44): the members the server's container manifest
/// requires are added once both the manifest and the containers are known – here
/// `sameEnterprise` into 200 (at its version) and `federated` into 100, so others in the company
/// see the presence; once they are there, nothing more is sent; a refusal reads the containers
/// again and tries once more, never a third time.
#[test]
fn container_manifest_members_are_set_up() {
    let (mut e, mut server, out) = signed_in();
    let prov = sends(&out)
        .into_iter()
        .find(|m| m.single("Event").unwrap() == Some("vnd-microsoft-provisioning-v2"))
        .unwrap();
    let selfsub = sends(&out)
        .into_iter()
        .find(|m| m.single("Event").unwrap() == Some("vnd-microsoft-roaming-self"))
        .unwrap();
    let manifest = r#"<provisionGroupList xmlns="http://schemas.microsoft.com/2006/09/sip/provisiongrouplist-notification"><provisionGroup name="publicationGrammar"><containerManifestList xmlns="http://schemas.microsoft.com/2008/09/sip/ContainerManifest"><containerManifest><containers><container id="100"><visible>true</visible></container><container id="200"><visible>true</visible></container></containers><members><member type="sameEnterprise"><allowedContainers type="visibleContainers"/><defaultContainer id="200"/><occurrenceConstraint type="one"/></member><member type="federated"><allowedContainers type="visibleContainers"/><defaultContainer id="100"/><occurrenceConstraint type="one"/></member></members></containerManifest></containerManifestList></provisionGroup></provisionGroupList>"#;
    let out = e.on_message(
        &answer(
            &mut server,
            &prov,
            200,
            Some("application/vnd-microsoft-roaming-provisioning-v2+xml"),
            manifest,
            &[("Event", "vnd-microsoft-provisioning-v2")],
        ),
        NOW,
    );
    let members_sent = |out: &[Output]| -> Vec<String> {
        sends(out)
            .into_iter()
            .filter(|m| {
                m.single("Content-Type").unwrap()
                    == Some("application/msrtc-setcontainermembers+xml")
            })
            .map(|m| String::from_utf8_lossy(&m.body).into_owned())
            .collect()
    };
    assert!(members_sent(&out).is_empty(), "containers not known yet");
    let doc = |containers: &str| {
        format!(
            r#"<roamingData xmlns="http://schemas.microsoft.com/2006/09/sip/roaming-self"><containers xmlns="http://schemas.microsoft.com/2006/09/sip/containers">{containers}</containers></roamingData>"#
        )
    };
    let out = e.on_message(
        &answer(
            &mut server,
            &selfsub,
            200,
            Some("application/vnd-microsoft-roaming-self+xml"),
            &doc(r#"<container id="200" version="7"><member type="user" value="dave@contoso.com"/></container>"#),
            &[("Expires", "600")],
        ),
        NOW,
    );
    let sent = members_sent(&out);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert!(sent[0].contains(r#"<container id="200" version="7"><member action="add" type="sameEnterprise"/></container>"#));
    assert!(sent[0].contains(
        r#"<container id="100" version="0"><member action="add" type="federated"/></container>"#
    ));
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::Notice(n) if n.contains("everyone in your company"))));
    // Refused: the containers are read again, then one more try.
    let req = sends(&out)
        .into_iter()
        .find(|m| {
            m.single("Content-Type").unwrap() == Some("application/msrtc-setcontainermembers+xml")
        })
        .unwrap();
    let out = e.on_message(&answer(&mut server, &req, 409, None, "", &[]), NOW);
    let again = sends(&out)
        .into_iter()
        .find(|m| m.single("Event").unwrap() == Some("vnd-microsoft-roaming-self"))
        .unwrap();
    let out = e.on_message(
        &answer(
            &mut server,
            &again,
            200,
            Some("application/vnd-microsoft-roaming-self+xml"),
            &doc(r#"<container id="200" version="8"/>"#),
            &[("Expires", "600")],
        ),
        NOW,
    );
    let sent = members_sent(&out);
    assert_eq!(sent.len(), 1);
    assert!(sent[0].contains(r#"<container id="200" version="8">"#));
    let req = sends(&out)
        .into_iter()
        .find(|m| {
            m.single("Content-Type").unwrap() == Some("application/msrtc-setcontainermembers+xml")
        })
        .unwrap();
    let out = e.on_message(&answer(&mut server, &req, 409, None, "", &[]), NOW);
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::Notice(n) if n.contains("may not see your presence"))));
    let again = sends(&out)
        .into_iter()
        .find(|m| m.single("Event").unwrap() == Some("vnd-microsoft-roaming-self"))
        .unwrap();
    let out = e.on_message(
        &answer(
            &mut server,
            &again,
            200,
            Some("application/vnd-microsoft-roaming-self+xml"),
            &doc(r#"<container id="200" version="9"/>"#),
            &[("Expires", "600")],
        ),
        NOW,
    );
    assert!(members_sent(&out).is_empty(), "no third try");
}

/// RG-45: when the containers already have the required members, nothing is sent.
#[test]
fn container_manifest_already_satisfied() {
    let (mut e, mut server, out) = signed_in();
    let selfsub = sends(&out)
        .into_iter()
        .find(|m| m.single("Event").unwrap() == Some("vnd-microsoft-roaming-self"))
        .unwrap();
    let prov = sends(&out)
        .into_iter()
        .find(|m| m.single("Event").unwrap() == Some("vnd-microsoft-provisioning-v2"))
        .unwrap();
    let out1 = e.on_message(
        &answer(
            &mut server,
            &selfsub,
            200,
            Some("application/vnd-microsoft-roaming-self+xml"),
            r#"<roamingData xmlns="http://schemas.microsoft.com/2006/09/sip/roaming-self"><containers xmlns="http://schemas.microsoft.com/2006/09/sip/containers"><container id="200" version="2"><member type="sameEnterprise"/></container></containers></roamingData>"#,
            &[("Expires", "600")],
        ),
        NOW,
    );
    let out2 = e.on_message(
        &answer(
            &mut server,
            &prov,
            200,
            Some("application/vnd-microsoft-roaming-provisioning-v2+xml"),
            r#"<provisionGroupList xmlns="http://schemas.microsoft.com/2006/09/sip/provisiongrouplist-notification"><provisionGroup name="publicationGrammar"><containerManifestList xmlns="http://schemas.microsoft.com/2008/09/sip/ContainerManifest"><containerManifest><containers><container id="200"><visible>true</visible></container></containers><members><member type="sameEnterprise"><allowedContainers type="visibleContainers"/><defaultContainer id="200"/><occurrenceConstraint type="one"/></member></members></containerManifest></containerManifestList></provisionGroup></provisionGroupList>"#,
            &[("Event", "vnd-microsoft-provisioning-v2")],
        ),
        NOW,
    );
    for out in [&out1, &out2] {
        assert!(!sends(out).iter().any(|m| m.single("Content-Type").unwrap()
            == Some("application/msrtc-setcontainermembers+xml")));
    }
}

/// Function 46: a failed INVITE's ms-diagnostics become an event (ER-01, ER-07) and, with the
/// diagnostics of its progress responses, a reportError SERVICE to our own URI (ER-04); after a
/// 503 without diagnostics to that report no further reports go out (ER-05).
#[test]
fn diagnostics_and_error_reports() {
    let (mut e, mut server, _) = signed_in();
    let start = |e: &mut Engine<Counter>, to: &str| {
        let out = e.command(
            Command::StartConversation {
                to: to.into(),
                first: None,
            },
            NOW,
        );
        sends(&out).pop().unwrap()
    };
    let invite = start(&mut e, "sip:bob@contoso.com");
    let progress = r#"12006;reason="Trying next hop";appName="OutboundRouting""#;
    e.on_message(
        &answer(
            &mut server,
            &invite,
            101,
            None,
            "",
            &[("ms-diagnostics", progress)],
        ),
        NOW,
    );
    let diag = r#"1008;reason="Unable to resolve DNS SRV record";source="pool.contoso.com""#;
    let out = e.on_message(
        &answer(
            &mut server,
            &invite,
            504,
            None,
            "",
            &[("ms-diagnostics", diag)],
        ),
        NOW,
    );
    let shown = events(&out)
        .into_iter()
        .find_map(|ev| match ev {
            Event::Diagnostic {
                method,
                status,
                diagnostic,
            } => Some((method, status, diagnostic)),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        (shown.0.as_str(), shown.1, shown.2.id),
        ("INVITE", 504, 1008)
    );
    assert_eq!(shown.2.source.as_deref(), Some("pool.contoso.com"));
    let report = sends(&out)
        .into_iter()
        .find(|m| m.single("Content-Type").unwrap() == Some("application/msrtc-reporterror+xml"))
        .unwrap();
    assert_eq!(report.method(), Some("SERVICE"));
    let b = String::from_utf8(report.body.clone()).unwrap();
    assert!(
        b.contains(r#"responseCode="504" requestType="INVITE""#),
        "{b}"
    );
    assert!(b.contains("<diagHeader>1008;") && b.contains("<progressReport><diagHeader>12006;"));
    // The server has no error reporting: no more reports in this session.
    e.on_message(&answer(&mut server, &report, 503, None, "", &[]), NOW);
    let invite = start(&mut e, "sip:carol@contoso.com");
    let out = e.on_message(
        &answer(
            &mut server,
            &invite,
            504,
            None,
            "",
            &[("ms-diagnostics", diag)],
        ),
        NOW,
    );
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::Diagnostic { .. })));
    assert!(!sends(&out)
        .iter()
        .any(|m| m.single("Content-Type").unwrap() == Some("application/msrtc-reporterror+xml")));
    // Busy without diagnostics: nothing shown, nothing reported.
    let invite = start(&mut e, "sip:dave@contoso.com");
    let out = e.on_message(&answer(&mut server, &invite, 486, None, "", &[]), NOW);
    assert!(!events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::Diagnostic { .. })));
}

/// PR-51: with Exchange reachable the contact list subscription carries ms-ucs and ms-ucs-ready
/// (§4.14.1); 488 with 2165 (§4.14.3.1) means the list is in Exchange – no more subscription;
/// the list read from Exchange is kept and its contacts' presence subscribed.
#[test]
fn contact_list_moves_to_exchange() {
    const EVENT: &str = "vnd-microsoft-roaming-contacts";
    let (mut e, mut server, out) = signed_in();
    let first = sends(&out)
        .into_iter()
        .find(|m| m.single("Event").unwrap() == Some(EVENT))
        .unwrap();
    assert!(!first.header_values("Supported").any(|v| v == "ms-ucs"));
    let out = e.enable_exchange_contacts(NOW);
    let sub = sends(&out)
        .into_iter()
        .find(|m| m.single("Event").unwrap() == Some(EVENT))
        .expect("subscribed again");
    let supported: Vec<&str> = sub.header_values("Supported").collect();
    assert!(supported.contains(&"ms-ucs") && supported.contains(&"ms-ucs-ready"));
    assert!(e.enable_exchange_contacts(NOW).is_empty(), "once");

    let out = e.on_message(
        &answer(
            &mut server,
            &sub,
            488,
            None,
            "",
            &[("ms-diagnostics", "2165;reason=\"Contact subscription is not allowed as the user's contact list has migrated to Exchange.\";source=\"fe.contoso.com\"")],
        ),
        NOW,
    );
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::ContactsInExchange)));
    assert!(e.contacts_in_exchange());
    // No retry of the contact list subscription.
    let later = e.on_tick(NOW + 3_600);
    assert!(!sends(&later)
        .iter()
        .any(|m| m.single("Event").unwrap() == Some(EVENT)));

    let list = pres::ContactList {
        groups: vec![pres::Group {
            id: 1,
            name: "Team".into(),
            external: String::new(),
        }],
        contacts: vec![pres::Contact {
            uri: "sip:bob@contoso.com".into(),
            name: "Bob".into(),
            groups: vec![1],
            subscribed: true,
            extension: false,
        }],
        ..Default::default()
    };
    let out = e.set_exchange_contacts(list, NOW);
    assert!(events(&out).iter().any(
        |ev| matches!(ev, Event::ContactList(l) if l.ucs_mode.as_deref() == Some("migrated"))
    ));
    assert!(sends(&out)
        .iter()
        .any(|m| m.single("Event").unwrap() == Some("presence")
            && String::from_utf8_lossy(&m.body).contains("sip:bob@contoso.com")));
    // Changes go to Exchange, not to the server.
    let out = e.command(
        Command::EditContacts(pres::ContactEdit::AddGroup { name: "X".into() }),
        NOW,
    );
    assert!(sends(&out).is_empty());
}

/// PR-51 (§4.14.2): the subscription ends with 2186 while signed in – the list moved.
#[test]
fn contact_list_moved_while_signed_in() {
    const EVENT: &str = "vnd-microsoft-roaming-contacts";
    let (mut e, mut server, _) = signed_in();
    let out = e.enable_exchange_contacts(NOW);
    let sub = sends(&out)
        .into_iter()
        .find(|m| m.single("Event").unwrap() == Some(EVENT))
        .unwrap();
    e.on_message(
        &answer(
            &mut server,
            &sub,
            200,
            Some("application/vnd-microsoft-roaming-contacts+xml"),
            r#"<contactList deltaNum="16" ucsMode="allowed"><group id="1" name="~"/></contactList>"#,
            &[("Expires", "600")],
        ),
        NOW,
    );
    assert!(!e.contacts_in_exchange());
    let notify = peer_request(
        &mut server,
        &sub,
        "BENOTIFY",
        3,
        Some("application/vnd-microsoft-roaming-contacts+xml"),
        r#"<contactList deltaNum="16" ucsMode="migrated"><group id="1" name="~"/></contactList>"#,
        &[
            ("Event", EVENT),
            ("subscription-state", "terminated;expires=0"),
            ("ms-diagnostics-public", "2186;reason=\"Contact subscription has been terminated as the user migrated to ucs mode.\""),
        ],
    );
    let out = e.on_message(&notify, NOW);
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::ContactsInExchange)));
    assert!(e.contacts_in_exchange());
}

/// Function 16: calendar publications – only changes, versions per instance, a 409 retried
/// with the versions of the publications it names, a meeting that ended deleted.
#[test]
fn calendar_state_publication() {
    use pres::calendar::{Calendar, Meeting};
    let (mut e, mut server, _) = signed_in();
    let cal = Calendar {
        mailbox: "alice@contoso.com".into(),
        working_hours: None,
        free_busy: Some((NOW - NOW % 86_400, "AAqq".into())),
        meeting: Some(Meeting {
            start: NOW - 600,
            subject: Some("Review".into()),
            location: None,
        }),
        out_of_office: None,
    };
    let out = e.command(Command::PublishCalendar(Box::new(cal.clone())), NOW);
    let first = sends(&out).pop().unwrap();
    let body = String::from_utf8_lossy(&first.body).to_string();
    // Six free/busy publications and the calendarState in containers 2 and 3.
    assert_eq!(body.matches("<publication ").count(), 8, "{body}");
    assert!(body.contains("<meetingSubject>Review</meetingSubject>"));
    // The server already has the third publication (free/busy, container 400) at version 2.
    let fault = r#"<Fault><Faultcode>Client.BadCall.WrongDelta</Faultcode><details><operation index="3" version="0" curVersion="2"/></details></Fault>"#;
    let out = e.on_message(
        &answer(
            &mut server,
            &first,
            409,
            Some("application/msrtc-fault+xml"),
            fault,
            &[],
        ),
        NOW,
    );
    let retry = sends(&out).pop().unwrap();
    let body = String::from_utf8_lossy(&retry.body).to_string();
    assert!(body.contains("container=\"400\" version=\"2\""), "{body}");
    assert_eq!(body.matches("version=\"0\"").count(), 7);
    e.on_message(&answer(&mut server, &retry, 200, None, "", &[]), NOW);
    // The same state again: nothing is sent.
    let out = e.command(Command::PublishCalendar(Box::new(cal.clone())), NOW);
    assert!(sends(&out).is_empty());
    // The meeting ended: its two instances are deleted at version 1.
    let mut ended = cal;
    ended.meeting = None;
    let out = e.command(Command::PublishCalendar(Box::new(ended)), NOW);
    let del = sends(&out).pop().unwrap();
    let body = String::from_utf8_lossy(&del.body).to_string();
    assert_eq!(body.matches("<publication ").count(), 2, "{body}");
    assert_eq!(body.matches("version=\"1\"").count(), 2);
    assert_eq!(body.matches("expires=\"0\"").count(), 2);
}

/// Function 43: the sharer's INVITE in the shape of the Windows client (multipart/alternative,
/// RDP line and screen video line) rings as a shared screen; viewing answers the video line
/// receive-only and rejects the RDP line; the final re-INVITE gets the same answer; hanging up
/// while it rings declines it.
#[test]
fn shared_screen_viewing() {
    let sdp = |version: u32| {
        format!(
            "v=0\r\no=- 0 {version} IN IP4 192.0.2.20\r\ns=session\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\n\
m=applicationsharing 14720 TCP/RTP/AVP 127\r\na=ice-ufrag:aaaa\r\na=ice-pwd:bbbbbbbbbbbbbbbbbbbbbbbb\r\n\
a=candidate:1 1 TCP-PASS 2120613887 192.0.2.20 2447 typ host\r\na=rtpmap:127 x-data/90000\r\n\
a=x-applicationsharing-role:sharer\r\na=x-applicationsharing-media-type:rdp\r\n\
m=video 6612 RTP/AVP 122 123\r\na=x-ssrc-range:2980344164-2980344263\r\na=rtcp-fb:* x-message app send:src,x-pli recv:src,x-pli\r\na=rtcp-rsize\r\n\
a=label:applicationsharing-video\r\na=ice-ufrag:cccc\r\na=ice-pwd:dddddddddddddddddddddddd\r\n\
a=candidate:1 1 UDP 2130706431 192.0.2.20 6612 typ host\r\na=candidate:1 2 UDP 2130705918 192.0.2.20 6613 typ host\r\n\
a=crypto:2 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw|2^31|1:1\r\n\
a=rtcp:6613\r\na=sendonly\r\na=rtpmap:122 X-H264UC/90000\r\na=fmtp:122 packetization-mode=1;mst-mode=NI-TC\r\na=rtpmap:123 x-ulpfecuc/90000\r\n"
        )
    };
    let invite = |server: &mut Server, call_id: &str, cseq: u32, tag: Option<&str>| {
        let mut m = Message::request("INVITE", "sip:alice@contoso.com;opaque=user:epid:x;gruu");
        m.push_header("Via", "SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bKshare");
        m.push_header("From", "<sip:bob@contoso.com>;tag=bobshare");
        m.push_header(
            "To",
            &match tag {
                Some(t) => format!("<sip:alice@contoso.com>;tag={t}"),
                None => "<sip:alice@contoso.com>".into(),
            },
        );
        m.push_header("Call-ID", call_id);
        m.push_header("CSeq", &format!("{cseq} INVITE"));
        m.push_header("Contact", "<sip:bob@contoso.com;opaque=user:epid:y;gruu>");
        m.push_header("Content-Type", "multipart/alternative;boundary=\"b\"");
        m.body = format!(
            "--b\r\nContent-Type: application/sdp\r\nContent-Disposition: session; handling=optional; ms-proxy-2007fallback\r\n\r\n{}\r\n--b\r\nContent-Type: application/sdp\r\nContent-ID: <x1@contoso.com>\r\nContent-Disposition: session; handling=optional\r\n\r\n{}\r\n--b--\r\n",
            sdp(0).replace("m=video 6612 RTP/AVP 122 123", "m=video 0 RTP/AVP 122"),
            sdp(cseq)
        )
        .into_bytes();
        server.sign(m)
    };
    let (mut e, mut server, _) = signed_in();
    let out = e.on_message(&invite(&mut server, "share1", 1, None), NOW);
    assert_eq!(sends(&out).pop().unwrap().status_code(), Some(180));
    assert!(events(&out).contains(&Event::IncomingScreenShare {
        call: 1,
        from: "sip:bob@contoso.com".into(),
        rdp: false
    }));
    let out = e.command(
        Command::AcceptScreenShare {
            call: 1,
            video: Box::new(video_local(42002, 4)),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    let ok = sends(&out).pop().unwrap();
    assert_eq!(ok.status_code(), Some(200));
    assert_eq!(
        ok.single("ms-accepted-content-id").unwrap(),
        Some("<x1@contoso.com>")
    );
    let body = String::from_utf8(ok.body.clone()).unwrap();
    assert!(
        body.contains("m=applicationsharing 0 TCP/RTP/AVP 127\r\n"),
        "{body}"
    );
    assert!(body.contains("m=video 42002 RTP/SAVP 122"));
    assert!(body.contains("a=label:applicationsharing-video\r\n"));
    assert!(body.contains("a=recvonly\r\n"));
    assert!(events(&out)
        .iter()
        .any(|e| matches!(e, Event::CallVideo { call: 1, .. })));
    // The final offer after ICE.
    let tag = ok
        .single("To")
        .unwrap()
        .and_then(|t| t.split("tag=").nth(1))
        .unwrap()
        .to_string();
    let out = e.on_message(&invite(&mut server, "share1", 2, Some(&tag)), NOW);
    let again = sends(&out).pop().unwrap();
    assert_eq!(again.status_code(), Some(200));
    assert!(String::from_utf8_lossy(&again.body).contains("a=recvonly\r\n"));
    // A second shared screen, declined while it rings.
    let out = e.on_message(&invite(&mut server, "share2", 1, None), NOW);
    assert!(events(&out)
        .iter()
        .any(|e| matches!(e, Event::IncomingScreenShare { call: 2, .. })));
    let out = e.command(Command::Hangup { call: 2 }, NOW);
    assert_eq!(sends(&out).pop().unwrap().status_code(), Some(603));
}

/// Function 43 in meetings: join, the roster names the application sharing MCU, the viewer offer
/// goes to it (RDP line disabled, screen video receive-only), its answer gives the screen
/// stream, the final offer after ICE goes out as re-INVITE, and leaving ends the viewing call.
#[test]
fn meeting_screen_viewing() {
    const ASMCU: &str = "sip:alice@contoso.com;gruu;opaque=app:conf:applicationsharing:id:FC275ECD12493E4E9C27C894FE91E104";
    let (mut e, mut server, _) = signed_in();
    let out = e.command(
        Command::JoinConference {
            focus: FOCUS.into(),
        },
        NOW,
    );
    let focus_invite = find(&out, "INVITE");
    let granted = format!(
        r#"<response xmlns="urn:ietf:params:xml:ns:cccp" requestId="1" C3PVersion="1" code="success"><addUser><conferenceKeys confEntity="{FOCUS}"/></addUser></response>"#
    );
    let out = e.on_message(
        &answer(
            &mut server,
            &focus_invite,
            200,
            Some("application/cccp+xml"),
            &granted,
            &[],
        ),
        NOW,
    );
    let roster_sub = find(&out, "SUBSCRIBE");
    let doc = format!(
        r#"<conference-info xmlns="urn:ietf:params:xml:ns:conference-info" xmlns:msci="http://schemas.microsoft.com/rtc/2005/08/confinfoextensions" entity="{FOCUS}" state="full" version="1"><conference-description><conf-uris><entry><uri>{ASMCU}</uri><purpose>applicationsharing</purpose></entry></conf-uris></conference-description><users><user entity="sip:alice@contoso.com" state="full"><endpoint entity="{{F}}" msci:session-type="focus"><status>connected</status></endpoint></user></users></conference-info>"#
    );
    let out = e.on_message(
        &answer(
            &mut server,
            &roster_sub,
            200,
            Some("application/conference-info+xml"),
            &doc,
            &[("Expires", "3600")],
        ),
        NOW,
    );
    let conversation = events(&out)
        .iter()
        .find_map(|ev| match ev {
            Event::Participants { conversation, .. } => Some(*conversation),
            _ => None,
        })
        .or_else(|| {
            events(&out).iter().find_map(|ev| match ev {
                Event::ConversationStarted { conversation, .. } => Some(*conversation),
                _ => None,
            })
        })
        .unwrap_or(1);
    let out = e.command(
        Command::ViewConferenceScreen {
            conversation,
            video: Box::new(video_local(42002, 4)),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    let call = events(&out)
        .iter()
        .find_map(|ev| match ev {
            Event::ConferenceScreen { call, .. } => Some(*call),
            _ => None,
        })
        .expect("viewing call");
    let invite = find(&out, "INVITE");
    assert!(invite
        .single("To")
        .unwrap()
        .unwrap()
        .contains("app:conf:applicationsharing"));
    let body = String::from_utf8_lossy(&invite.body).to_string();
    assert!(body
        .contains("m=applicationsharing 0 TCP/RTP/AVP 127\r\na=x-applicationsharing-role:viewer"));
    assert!(body.contains("m=video 42002 RTP/SAVP 122 123"));
    assert!(
        body.contains("a=label:applicationsharing-video\r\n") && body.contains("a=recvonly\r\n")
    );
    assert!(!body.contains("m=audio"));
    // The MCU's answer: the screen stream sendonly.
    let answer_sdp = "v=0\r\no=- 2 0 IN IP4 192.0.2.20\r\ns=session\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\n\
m=applicationsharing 0 TCP/RTP/AVP 127\r\n\
m=video 51632 RTP/SAVP 122 123\r\na=x-ssrc-range:5000-5099\r\na=rtcp-fb:* x-message app send:src,x-pli recv:src,x-pli\r\na=rtcp-rsize\r\na=label:applicationsharing-video\r\n\
a=ice-ufrag:cccc\r\na=ice-pwd:dddddddddddddddddddddddd\r\na=candidate:1 1 UDP 2130706431 192.0.2.20 51632 typ host\r\n\
a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw|2^31|1:1\r\n\
a=rtcp:51633\r\na=sendonly\r\na=rtpmap:122 X-H264UC/90000\r\na=fmtp:122 packetization-mode=1;mst-mode=NI-TC\r\na=rtpmap:123 x-ulpfecuc/90000\r\n";
    let out = e.on_message(
        &answer(
            &mut server,
            &invite,
            200,
            Some("application/sdp"),
            answer_sdp,
            &[],
        ),
        NOW,
    );
    assert!(sends(&out).iter().any(|m| m.method() == Some("ACK")));
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::CallVideo { call: c, .. } if *c == call)));
    // The final offer after ICE.
    let out = e.command(
        Command::SetCallVideo {
            call,
            video: Box::new(video_local(42002, 9)),
        },
        NOW,
    );
    let reinvite = find(&out, "INVITE");
    let body = String::from_utf8_lossy(&reinvite.body).to_string();
    assert!(body.contains("a=label:applicationsharing-video") && !body.contains("m=audio"));
    // Leaving the conversation ends the viewing call.
    let out = e.command(Command::EndConversation { conversation }, NOW);
    assert!(sends(&out).iter().any(|m| m.method() == Some("BYE")
        && m.single("To")
            .ok()
            .flatten()
            .is_some_and(|t| t.contains("applicationsharing"))));
}

/// Function 43 over RDP: a window-sharing INVITE (RDP only) rings as a shared screen with
/// `rdp`; viewing answers with our TCP data stream and reports the RDP parameters.
#[test]
fn shared_window_over_rdp() {
    let (mut e, mut server, _) = signed_in();
    let mut m = Message::request("INVITE", "sip:alice@contoso.com;opaque=user:epid:x;gruu");
    m.push_header("Via", "SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bKrdp");
    m.push_header("From", "<sip:bob@contoso.com>;tag=bobrdp");
    m.push_header("To", "<sip:alice@contoso.com>");
    m.push_header("Call-ID", "rdp1");
    m.push_header("CSeq", "1 INVITE");
    m.push_header("Contact", "<sip:bob@contoso.com;opaque=user:epid:y;gruu>");
    m.push_header("Content-Type", "application/sdp");
    m.body = "v=0\r\no=- 0 0 IN IP4 192.0.2.20\r\ns=session\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\n\
m=applicationsharing 13635 TCP/RTP/AVP 127\r\na=ice-ufrag:aaaa\r\na=ice-pwd:bbbbbbbbbbbbbbbbbbbbbbbb\r\n\
a=candidate:1 1 TCP-PASS 2120613887 192.0.2.20 28160 typ host\r\n\
a=crypto:2 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw|2^31|1:1\r\n\
a=setup:active\r\na=rtcp:13635\r\na=mid:1\r\na=rtpmap:127 x-data/90000\r\na=rtcp-mux\r\n\
a=x-applicationsharing-session-id:1\r\na=x-applicationsharing-role:sharer\r\na=x-applicationsharing-media-type:rdp\r\n"
        .as_bytes()
        .to_vec();
    let out = e.on_message(&server.sign(m), NOW);
    assert_eq!(sends(&out).pop().unwrap().status_code(), Some(180));
    assert!(events(&out).contains(&Event::IncomingScreenShare {
        call: 1,
        from: "sip:bob@contoso.com".into(),
        rdp: true
    }));
    let mut local = media_local(9, 4);
    if let Some(ice) = local.ice.as_mut() {
        for c in &mut ice.candidates {
            c.transport = commscraft_sdp::Transport::TcpActive;
            c.port = 9;
        }
    }
    let out = e.command(
        Command::AcceptRdpShare {
            call: 1,
            local: Box::new(local),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    let ok = sends(&out).pop().unwrap();
    assert_eq!(ok.status_code(), Some(200));
    let body = String::from_utf8_lossy(&ok.body).to_string();
    assert!(
        body.contains("m=applicationsharing 9 TCP/RTP/SAVP 127") && body.contains("role:viewer")
    );
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::ScreenRdp { call: 1, rdp, controlling: false } if rdp.remote_rtp.1 == 13635)));
}

/// Function 43 in meetings over RDP (a shared window, no screen video): the RDP viewer offer
/// goes to the application sharing MCU, its answer starts the data stream with us as the ICE
/// controlling side, the final offer after ICE is the RDP offer with remote candidates, and
/// leaving ends the viewing call.
#[test]
fn meeting_window_viewing_over_rdp() {
    const ASMCU: &str = "sip:alice@contoso.com;gruu;opaque=app:conf:applicationsharing:id:FC275ECD12493E4E9C27C894FE91E104";
    let (mut e, mut server, _) = signed_in();
    let out = e.command(
        Command::JoinConference {
            focus: FOCUS.into(),
        },
        NOW,
    );
    let focus_invite = find(&out, "INVITE");
    let granted = format!(
        r#"<response xmlns="urn:ietf:params:xml:ns:cccp" requestId="1" C3PVersion="1" code="success"><addUser><conferenceKeys confEntity="{FOCUS}"/></addUser></response>"#
    );
    let out = e.on_message(
        &answer(
            &mut server,
            &focus_invite,
            200,
            Some("application/cccp+xml"),
            &granted,
            &[],
        ),
        NOW,
    );
    let roster_sub = find(&out, "SUBSCRIBE");
    let doc = format!(
        r#"<conference-info xmlns="urn:ietf:params:xml:ns:conference-info" xmlns:msci="http://schemas.microsoft.com/rtc/2005/08/confinfoextensions" entity="{FOCUS}" state="full" version="1"><conference-description><conf-uris><entry><uri>{ASMCU}</uri><purpose>applicationsharing</purpose></entry></conf-uris></conference-description><users><user entity="sip:alice@contoso.com" state="full"><endpoint entity="{{F}}" msci:session-type="focus"><status>connected</status></endpoint></user></users></conference-info>"#
    );
    let out = e.on_message(
        &answer(
            &mut server,
            &roster_sub,
            200,
            Some("application/conference-info+xml"),
            &doc,
            &[("Expires", "3600")],
        ),
        NOW,
    );
    let conversation = events(&out)
        .iter()
        .find_map(|ev| match ev {
            Event::Participants { conversation, .. } => Some(*conversation),
            _ => None,
        })
        .or_else(|| {
            events(&out).iter().find_map(|ev| match ev {
                Event::ConversationStarted { conversation, .. } => Some(*conversation),
                _ => None,
            })
        })
        .unwrap_or(1);
    let mut local = media_local(40000, 4);
    if let Some(ice) = local.ice.as_mut() {
        for c in &mut ice.candidates {
            c.transport = commscraft_sdp::Transport::TcpPassive;
            c.port = 40000;
        }
    }
    let out = e.command(
        Command::ViewConferenceRdp {
            conversation,
            local: Box::new(local.clone()),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    let call = events(&out)
        .iter()
        .find_map(|ev| match ev {
            Event::ConferenceScreen { call, .. } => Some(*call),
            _ => None,
        })
        .expect("viewing call");
    let invite = find(&out, "INVITE");
    assert!(invite
        .single("To")
        .unwrap()
        .unwrap()
        .contains("app:conf:applicationsharing"));
    let body = String::from_utf8_lossy(&invite.body).to_string();
    assert!(
        body.contains("m=applicationsharing 40000 TCP/RTP/SAVP 127\r\n"),
        "{body}"
    );
    assert!(body.contains("a=x-applicationsharing-role:viewer\r\n"));
    assert!(!body.contains("m=video") && !body.contains("m=audio"));
    let answer_sdp = "v=0\r\no=- 2 0 IN IP4 192.0.2.20\r\ns=session\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\n\
m=applicationsharing 5000 TCP/RTP/SAVP 127\r\na=ice-ufrag:cccc\r\na=ice-pwd:dddddddddddddddddddddddd\r\n\
a=candidate:1 1 TCP-PASS 2120613887 192.0.2.20 5000 typ host\r\n\
a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw|2^31|1:1\r\n\
a=rtpmap:127 x-data/90000\r\na=rtcp-mux\r\na=x-applicationsharing-session-id:1\r\n\
a=x-applicationsharing-role:sharer\r\na=x-applicationsharing-media-type:rdp\r\n";
    let out = e.on_message(
        &answer(
            &mut server,
            &invite,
            200,
            Some("application/sdp"),
            answer_sdp,
            &[],
        ),
        NOW,
    );
    assert!(sends(&out).iter().any(|m| m.method() == Some("ACK")));
    assert!(events(&out).iter().any(|ev| matches!(ev,
        Event::ScreenRdp { call: c, rdp, controlling: true } if *c == call && rdp.remote_rtp.1 == 5000)));
    // The final offer after ICE: the RDP offer with the remote candidate.
    let mut fin = local.clone();
    fin.remote_candidates = vec![(1, "192.0.2.20:5000".parse().unwrap())];
    let out = e.command(
        Command::UpdateCall {
            call,
            local: Box::new(fin),
        },
        NOW,
    );
    let reinvite = find(&out, "INVITE");
    let body = String::from_utf8_lossy(&reinvite.body).to_string();
    assert!(
        body.contains("m=applicationsharing")
            && body.contains("a=remote-candidates:1 192.0.2.20 5000"),
        "{body}"
    );
    assert!(!body.contains("m=audio"));
    // Once the viewing call has ended, the conference can be viewed again (the conference
    // kept the ended call and answered "already viewing", observed in the lab).
    let out = e.command(Command::Hangup { call }, NOW);
    assert!(sends(&out).iter().any(|m| m.method() == Some("BYE")));
    let out = e.command(
        Command::ViewConferenceRdp {
            conversation,
            local: Box::new(local),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    assert!(!events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::Notice(n) if n == "already viewing")));
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::ConferenceScreen { call: c, .. } if *c != call)));
    // Leaving the conversation ends the new viewing call, still unanswered.
    let out = e.command(Command::EndConversation { conversation }, NOW);
    assert!(sends(&out)
        .iter()
        .any(|m| matches!(m.method(), Some("BYE" | "CANCEL"))
            && m.single("To")
                .ok()
                .flatten()
                .is_some_and(|t| t.contains("applicationsharing"))));
}

/// Function 44: an attendee joins the web conferencing MCU – addUser dial-in over INFO in the
/// focus dialog with the conference role; the answer's connection-info becomes MeetingContent.
#[test]
fn meeting_content_join() {
    const DATA: &str =
        "sip:alice@contoso.com;gruu;opaque=app:conf:data-conf:id:FC275ECD12493E4E9C27C894FE91E104";
    let (mut e, mut server, _) = signed_in();
    let out = e.command(
        Command::JoinConference {
            focus: FOCUS.into(),
        },
        NOW,
    );
    let focus_invite = find(&out, "INVITE");
    let granted = format!(
        r#"<response xmlns="urn:ietf:params:xml:ns:cccp" requestId="1" C3PVersion="1" code="success"><addUser><conferenceKeys confEntity="{FOCUS}"/></addUser></response>"#
    );
    let out = e.on_message(
        &answer(
            &mut server,
            &focus_invite,
            200,
            Some("application/cccp+xml"),
            &granted,
            &[],
        ),
        NOW,
    );
    let roster_sub = find(&out, "SUBSCRIBE");
    let doc = format!(
        r#"<conference-info xmlns="urn:ietf:params:xml:ns:conference-info" entity="{FOCUS}" state="full" version="1"><conference-description><conf-uris><entry><uri>{DATA}</uri><purpose>data-conf</purpose></entry></conf-uris></conference-description><users><user entity="sip:alice@contoso.com" state="full"><roles><entry>attendee</entry></roles></user></users></conference-info>"#
    );
    let out = e.on_message(
        &answer(
            &mut server,
            &roster_sub,
            200,
            Some("application/conference-info+xml"),
            &doc,
            &[("Expires", "3600")],
        ),
        NOW,
    );
    let conversation = events(&out)
        .iter()
        .find_map(|ev| match ev {
            Event::ConversationStarted { conversation, .. } => Some(*conversation),
            Event::Participants { conversation, .. } => Some(*conversation),
            _ => None,
        })
        .unwrap_or(1);
    // Also an attendee may join the content (the presenter check does not apply).
    let out = e.command(
        Command::ConferenceControl {
            conversation,
            action: ConferenceAction::JoinContent,
        },
        NOW,
    );
    let info = find(&out, "INFO");
    assert_eq!(info.call_id().unwrap(), focus_invite.call_id().unwrap());
    let body = String::from_utf8(info.body.clone()).unwrap();
    assert!(
        body.contains(DATA)
            && body.contains("dialed-in")
            && body.contains("<ci:entry>attendee</ci:entry>"),
        "{body}"
    );
    let answer_body = format!(
        r#"<response xmlns="urn:ietf:params:xml:ns:cccp" requestId="2" C3PVersion="1" code="success"><addUser><conferenceKeys confEntity="{FOCUS}"/><user xmlns="urn:ietf:params:xml:ns:conference-info" entity="sip:alice@contoso.com"/><connection-info xmlns="http://schemas.microsoft.com/rtc/2005/08/cccpextensions"><entry><key>sAuthId</key><value>30000000E36032154C544908</value></entry><entry><key>pwrpc.modes</key><value>tls</value></entry><entry><key>pwrpc.pwsURI</key><value>pool1.contoso.com:8057</value></entry><entry><key>alternativeName</key><value>pool1.contoso.com</value></entry></connection-info></addUser></response>"#
    );
    let out = e.on_message(
        &answer(
            &mut server,
            &info,
            200,
            Some("application/cccp+xml"),
            &answer_body,
            &[],
        ),
        NOW,
    );
    assert!(events(&out).iter().any(|ev| matches!(ev,
        Event::MeetingContent { conversation: c, connection }
            if *c == conversation && connection.port == 8057 && connection.host == "pool1.contoso.com")));
    // Without a web conferencing MCU there is nothing to join.
    let (mut e2, _, _) = signed_in();
    let out = e2.command(
        Command::ConferenceControl {
            conversation: 99,
            action: ConferenceAction::JoinContent,
        },
        NOW,
    );
    assert!(sends(&out).is_empty());
}

/// The envid of an XCCOS body we sent.
fn xccos_envid(m: &Message) -> String {
    let b = String::from_utf8(m.body.clone()).unwrap();
    let start = b.find("envid=\"").unwrap() + 7;
    b[start..].split('"').next().unwrap().to_string()
}

/// Function 20 ([MS-XCCOSIP] §3.1.3–3.1.13): the pool from provisioning, cmd:requri there,
/// BYE and a new dialog with the channel server, getserverinfo and getassociations, joining a
/// room, sending to it and receiving a message – XCCOS in INFO with `text/plain` (OB-17).
#[test]
fn persistent_chat_flow() {
    const POOL: &str =
        "sip:chatpool.contoso.com@contoso.com;gruu;opaque=srvr:GroupChat:k_7TLwJGsVy7jWMyTAtJcwAA";
    const SRV: &str = "sip:chat1.contoso.com@contoso.com;gruu;opaque=srvr:GroupChat:abc";
    const ROOM: &str = "ma-chan://contoso.com/93489432-b6be-4c67-932f-09e39a162072";
    let (mut e, mut server, out) = signed_in();
    // Without the configuration there is no pool.
    let none = e.command(Command::ChatRooms, NOW);
    assert!(sends(&none).is_empty());
    let sub = sends(&out)
        .into_iter()
        .find(|m| m.single("Event").unwrap() == Some("vnd-microsoft-provisioning-v2"))
        .unwrap();
    let doc = format!(
        r#"<provisionGroupList xmlns="http://schemas.microsoft.com/2006/09/sip/provisiongrouplist-notification"><provisionGroup name="persistentChatConfiguration"><propertyEntryList><property name="EnablePersistentChat">true</property><property name="DefaultPersistentChatPoolUri">{POOL}</property></propertyEntryList></provisionGroup></provisionGroupList>"#
    );
    e.on_message(
        &answer(
            &mut server,
            &sub,
            200,
            Some("application/vnd-microsoft-roaming-provisioning-v2+xml"),
            &doc,
            &[("Event", "vnd-microsoft-provisioning-v2")],
        ),
        NOW,
    );
    let out = e.command(Command::ChatRooms, NOW);
    let invite = find(&out, "INVITE");
    assert_eq!(Engine::<Counter>::request_uri(&invite), Some(POOL));
    assert!(String::from_utf8_lossy(&invite.body).contains("m=message"));
    let out = e.on_message(
        &answer(
            &mut server,
            &invite,
            200,
            Some("application/sdp"),
            "v=0\r\nm=message 5060 sip null\r\na=accept-types:text/plain\r\n",
            &[],
        ),
        NOW,
    );
    assert!(sends(&out).iter().any(|m| m.method() == Some("ACK")));
    let requri = find(&out, "INFO");
    assert_eq!(requri.single("Content-Type").unwrap(), Some("text/plain"));
    assert!(String::from_utf8_lossy(&requri.body).contains("cmd:requri"));
    let env = xccos_envid(&requri);
    let reply = format!(
        r#"<xccos ver="1" envid="9" xmlns="urn:parlano:xml:ns:xccos"><rpl id="rpl:requri" seqid="1"><commandid seqid="1" envid="{env}"/><resp code="200">SUCCESS_OK</resp><data><uib uri="{SRV}"/></data></rpl></xccos>"#
    );
    let info = peer_request(
        &mut server,
        &invite,
        "INFO",
        1,
        Some("text/plain"),
        &reply,
        &[],
    );
    let out = e.on_message(&info, NOW);
    assert_eq!(sends(&out)[0].status_code(), Some(200));
    let bye = find(&out, "BYE");
    assert_eq!(
        bye.call_id().unwrap(),
        invite.call_id().unwrap(),
        "BYE on the pool"
    );
    let invite2 = find(&out, "INVITE");
    assert_eq!(Engine::<Counter>::request_uri(&invite2), Some(SRV));
    let out = e.on_message(
        &answer(
            &mut server,
            &invite2,
            200,
            Some("application/sdp"),
            "v=0\r\nm=message 5060 sip null\r\na=accept-types:text/plain\r\n",
            &[],
        ),
        NOW,
    );
    let infos: Vec<_> = sends(&out)
        .into_iter()
        .filter(|m| m.method() == Some("INFO"))
        .collect();
    assert_eq!(infos.len(), 2);
    assert!(String::from_utf8_lossy(&infos[0].body).contains("cmd:getserverinfo"));
    assert!(String::from_utf8_lossy(&infos[1].body)
        .contains("<association domain=\"contoso.com\" type=\"MEMBER\" maxResult=\"100\" />"));
    let env = xccos_envid(&infos[1]);
    let rooms = format!(
        r#"<xccos ver="1" envid="10" xmlns="urn:parlano:xml:ns:xccos"><rpl id="rpl:getassociations" seqid="1"><commandid seqid="1" envid="{env}"/><resp code="200">SUCCESS_OK</resp><data><association domain="contoso.com" type="MEMBER"><chanib name="Projects" description="Public projects" uri="{ROOM}"/></association></data></rpl></xccos>"#
    );
    let info = peer_request(
        &mut server,
        &invite2,
        "INFO",
        1,
        Some("text/plain"),
        &rooms,
        &[],
    );
    let out = e.on_message(&info, NOW);
    assert!(events(&out).iter().any(|ev| matches!(ev,
        Event::ChatRooms(commscraft_xccos::Event::Rooms(r)) if r.len() == 1 && r[0].name == "Projects")));
    // Join and send.
    let out = e.command(
        Command::JoinRooms {
            rooms: vec![ROOM.into()],
        },
        NOW,
    );
    assert!(String::from_utf8_lossy(&find(&out, "INFO").body).contains("cmd:bjoin"));
    let out = e.command(
        Command::SendToRoom {
            room: ROOM.into(),
            text: "Hallo".into(),
        },
        NOW,
    );
    let sent = String::from_utf8(find(&out, "INFO").body.clone()).unwrap();
    assert!(
        sent.contains("<chat>Hallo</chat>") && sent.contains("chatId=\"0\""),
        "{sent}"
    );
    // The server does not take it: the interface hears which room.
    let out = e.on_message(
        &answer(&mut server, &find(&out, "INFO"), 500, None, "", &[]),
        NOW,
    );
    assert!(events(&out).iter().any(|ev| matches!(ev,
        Event::RoomNotSent { room, status: 500 } if room == ROOM)));
    // A message from somebody else.
    let msg = format!(
        r#"<xccos ver="1" envid="11" xmlns="urn:parlano:xml:ns:xccos"><grpchat id="grpchat" seqid="1" chanUri="{ROOM}" author="sip:bob@contoso.com" authdisp="Bob" alert="false" chatId="5" ts="2026-11-16T20:00:00Z"><chat>Moin</chat></grpchat></xccos>"#
    );
    let info = peer_request(
        &mut server,
        &invite2,
        "INFO",
        2,
        Some("text/plain"),
        &msg,
        &[],
    );
    let out = e.on_message(&info, NOW);
    assert!(events(&out).iter().any(|ev| matches!(ev,
        Event::ChatRooms(commscraft_xccos::Event::Message(m)) if m.text == "Moin" && m.author_name == "Bob")));
    // Not a room URI; leaving sends BYE.
    let out = e.command(
        Command::JoinRooms {
            rooms: vec!["http://x".into()],
        },
        NOW,
    );
    assert!(sends(&out).is_empty());
    let out = e.command(Command::LeaveRooms, NOW);
    assert_eq!(
        find(&out, "BYE").call_id().unwrap(),
        invite2.call_id().unwrap()
    );
}

#[test]
fn a_room_message_without_rooms_is_reported_as_not_sent() {
    let (mut e, _server, _out) = signed_in();
    let out = e.command(
        Command::SendToRoom {
            room: "ma-chan://contoso.com/aa-bb".into(),
            text: "Hallo".into(),
        },
        NOW,
    );
    assert!(sends(&out).is_empty());
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::RoomNotSent { status: 0, .. })));
}

#[test]
fn watched_addresses_join_the_presence_subscriptions() {
    let (mut e, _server, _out) = signed_in();
    let out = e.command(
        Command::WatchPresence {
            uris: vec![
                "sip:bob@contoso.com".into(),
                "not a uri".into(),
                "sip:bob@contoso.com".into(),
            ],
        },
        NOW,
    );
    let subs: Vec<_> = sends(&out)
        .into_iter()
        .filter(|m| m.method() == Some("SUBSCRIBE"))
        .collect();
    assert_eq!(subs.len(), 1);
    let body = String::from_utf8_lossy(&subs[0].body);
    assert_eq!(body.matches("sip:bob@contoso.com").count(), 1, "{body}");
    // The same address again (also in other spelling): nothing new.
    let again = e.command(
        Command::WatchPresence {
            uris: vec!["sip:Bob@contoso.com".into()],
        },
        NOW,
    );
    assert!(sends(&again).is_empty());
    // A further address: one more subscription of its own, the existing one is not ended
    // (no SUBSCRIBE with Expires 0, so no late 481 for an ended dialog).
    let more = e.command(
        Command::WatchPresence {
            uris: vec!["sip:carol@contoso.com".into()],
        },
        NOW,
    );
    let subs: Vec<_> = sends(&more)
        .into_iter()
        .filter(|m| m.method() == Some("SUBSCRIBE"))
        .collect();
    assert_eq!(subs.len(), 1);
    assert!(subs[0].single("Expires").ok().flatten() != Some("0"));
    let body = String::from_utf8_lossy(&subs[0].body);
    assert!(body.contains("sip:carol@contoso.com") && !body.contains("sip:bob@contoso.com"));
}

#[test]
fn personal_note_with_version_conflict_and_removal() {
    let (mut e, mut server, _) = signed_in();
    let out = e.command(Command::SetNote(Some("Bis 17 Uhr da".into())), NOW);
    let first = sends(&out).pop().unwrap();
    let body = String::from_utf8_lossy(&first.body).to_string();
    assert!(body.contains("categoryName=\"note\" instance=\"0\" container=\"300\" version=\"0\""));
    assert!(body.contains("<body type=\"personal\" uri=\"\">Bis 17 Uhr da</body>"));
    // Another endpoint published a note before: the versions of the fault, then the retry.
    let fault = r#"<Fault><Faultcode>Client.BadCall.WrongDelta</Faultcode><details><operation index="1" version="0" curVersion="2"/><operation index="2" version="0" curVersion="2"/><operation index="3" version="0" curVersion="2"/></details></Fault>"#;
    let out = e.on_message(
        &answer(
            &mut server,
            &first,
            409,
            Some("application/msrtc-fault+xml"),
            fault,
            &[],
        ),
        NOW,
    );
    let retry = sends(&out).pop().unwrap();
    let body = String::from_utf8_lossy(&retry.body).to_string();
    assert!(
        body.contains("Bis 17 Uhr da") && body.contains("container=\"200\" version=\"2\""),
        "{body}"
    );
    e.on_message(&answer(&mut server, &retry, 200, None, "", &[]), NOW);
    // Removing it: expires="0" with the versions after the publication.
    let out = e.command(Command::SetNote(Some("  ".into())), NOW);
    let clear = sends(&out).pop().unwrap();
    let body = String::from_utf8_lossy(&clear.body).to_string();
    assert!(
        body.contains("container=\"300\" version=\"3\" expireType=\"static\" expires=\"0\""),
        "{body}"
    );
    assert!(!body.contains("<note"));
}

#[test]
fn reset_status_removes_the_manual_state() {
    let (mut e, mut server, _) = signed_in();
    let out = e.command(Command::SetStatus(pres::UserStatus::OffWork), NOW);
    let set = sends(&out).pop().unwrap();
    let body = String::from_utf8_lossy(&set.body).to_string();
    assert!(
        body.contains("<availability>15500</availability><activity token=\"off-work\"/>"),
        "{body}"
    );
    e.on_message(&answer(&mut server, &set, 200, None, "", &[]), NOW);
    let out = e.command(Command::ResetStatus, NOW);
    let reset = sends(&out).pop().unwrap();
    let body = String::from_utf8_lossy(&reset.body).to_string();
    assert!(
        body.contains("container=\"2\" version=\"1\"") && body.contains("expires=\"0\"/>"),
        "{body}"
    );
    let out = e.on_message(&answer(&mut server, &reset, 200, None, "", &[]), NOW);
    assert_eq!(
        events(&out),
        vec![Event::OwnStatus(pres::UserStatus::Online)]
    );
}

#[test]
fn machine_activity_republishes_the_machine_state_on_change_only() {
    let (mut e, _server, _) = signed_in();
    let out = e.command(
        Command::SetMachineActivity(pres::MachineActivity::Idle),
        NOW,
    );
    let m = sends(&out).pop().unwrap();
    let body = String::from_utf8_lossy(&m.body).to_string();
    assert!(
        body.contains("xsi:type=\"machineState\"><availability>5000</availability>"),
        "{body}"
    );
    // The same activity again: nothing is sent.
    let out = e.command(
        Command::SetMachineActivity(pres::MachineActivity::Idle),
        NOW,
    );
    assert!(sends(&out).is_empty());
    let out = e.command(
        Command::SetMachineActivity(pres::MachineActivity::Away),
        NOW,
    );
    let body = String::from_utf8_lossy(&sends(&out).pop().unwrap().body).to_string();
    assert!(body.contains("<availability>15500</availability>"));
}

#[test]
fn machine_activity_before_the_sign_in_is_kept_quietly() {
    let mut server = Server::new();
    let mut e = Engine::new(config(), registrar());
    let mut out = e.start(NOW);
    assert!(e
        .command(
            Command::SetMachineActivity(pres::MachineActivity::Away),
            NOW
        )
        .is_empty());
    // The endpoint publication after the sign-in carries the activity.
    let mut bodies = String::new();
    for _ in 0..3 {
        let req = sends(&out).pop().unwrap();
        out = e.on_message(&server.handle(&req), NOW);
        for m in sends(&out) {
            bodies.push_str(&String::from_utf8_lossy(&m.body));
        }
    }
    assert!(e.is_registered());
    assert!(
        bodies.contains("machineState\"><availability>15500</availability>"),
        "{bodies}"
    );
}

#[test]
fn the_first_message_rides_in_the_invite_and_follows_as_message() {
    let (mut e, _server, _) = signed_in();
    let out = e.command(
        Command::StartConversation {
            to: "sip:bob@contoso.com".into(),
            first: Some("Hallo Bob".into()),
        },
        NOW,
    );
    let inv = sends(&out).pop().unwrap();
    // "Hallo Bob" in base64.
    assert_eq!(
        inv.header_values("Ms-Text-Format").next(),
        Some("text/plain; charset=UTF-8; ms-body=SGFsbG8gQm9i")
    );
    // A conversation without a first message has no such header.
    let out = e.command(
        Command::StartConversation {
            to: "sip:carol@contoso.com".into(),
            first: None,
        },
        NOW,
    );
    assert!(sends(&out)
        .pop()
        .unwrap()
        .header_values("Ms-Text-Format")
        .next()
        .is_none());
}

/// Ending the meeting for everyone: deleteConference to the focus in its dialog ([MS-CONFBAS]
/// §2.2.3.13, §3.9).
#[test]
fn ending_the_meeting_sends_delete_conference_to_the_focus() {
    let (mut e, _, focus_invite, conversation) = joined_meeting(PRESENTER_ROSTER);
    let out = e.command(
        Command::ConferenceControl {
            conversation,
            action: ConferenceAction::End,
        },
        NOW,
    );
    let info = find(&out, "INFO");
    assert_eq!(info.call_id().unwrap(), focus_invite.call_id().unwrap());
    let b = String::from_utf8(info.body.clone()).unwrap();
    assert!(
        b.contains("<deleteConference><conferenceKeys confEntity="),
        "{b}"
    );
}

/// SD-51: the callee answers early in a reliable 183, retransmits it until the PRACK, and sends
/// the 200 with the same answer only after the PRACK, even when the user accepted before.
#[test]
fn callee_early_answer_with_prack() {
    let (mut e, mut server, _) = signed_in();
    e.on_message(
        &incoming_invite_100rel(&mut server, &peer_sdp(9, "RTP/AVP"), false),
        NOW,
    );
    let policy = commscraft_sdp::Encryption::Optional {
        allow_plaintext: false,
    };
    let out = e.command(
        Command::EarlyAnswer {
            call: 1,
            local: Box::new(media_local(42000, 3)),
            policy,
        },
        NOW,
    );
    let early = sends(&out).pop().unwrap();
    assert_eq!(early.status_code(), Some(183));
    assert_eq!(early.single("Require").unwrap(), Some("100rel"));
    assert_eq!(early.single("RSeq").unwrap(), Some("1"));
    let early_body = early.body.clone();
    assert!(String::from_utf8_lossy(&early_body).contains("m=audio"));
    assert!(matches!(
        events(&out).as_slice(),
        [Event::CallEarlyAnswered { call: 1, .. }]
    ));
    // a second EarlyAnswer changes nothing (one offer/answer before acceptance)
    let out = e.command(
        Command::EarlyAnswer {
            call: 1,
            local: Box::new(media_local(43000, 4)),
            policy,
        },
        NOW,
    );
    assert!(sends(&out).is_empty());
    // retransmitted after 1 s, then after 2 s more
    assert_eq!(sends(&e.on_tick(NOW + 1))[0].status_code(), Some(183));
    assert!(sends(&e.on_tick(NOW + 2)).is_empty());
    assert_eq!(sends(&e.on_tick(NOW + 3))[0].status_code(), Some(183));
    // accepted before the PRACK: no 200 yet
    let out = e.command(
        Command::AcceptCall {
            call: 1,
            local: Box::new(media_local(42000, 3)),
            policy,
        },
        NOW + 3,
    );
    assert!(sends(&out).is_empty());
    let tag = early
        .to()
        .unwrap()
        .unwrap()
        .param("tag")
        .unwrap()
        .to_string();
    let prack = |rack: &str, server: &mut Server| {
        let mut p = Message::request("PRACK", "sip:alice@contoso.com;opaque=user:epid:x;gruu");
        p.push_header("Via", "SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bKprack");
        p.push_header("From", "<sip:bob@contoso.com>;tag=bobcall");
        p.push_header("To", &format!("<sip:alice@contoso.com>;tag={tag}"));
        p.push_header("Call-ID", "call1");
        p.push_header("CSeq", "2 PRACK");
        p.push_header("RAck", rack);
        server.sign(p)
    };
    // a PRACK for another response is refused
    let out = e.on_message(&prack("2 1 INVITE", &mut server), NOW + 4);
    assert_eq!(sends(&out)[0].status_code(), Some(481));
    let out = e.on_message(&prack("1 1 INVITE", &mut server), NOW + 4);
    let s = sends(&out);
    assert_eq!(s[0].status_code(), Some(200));
    assert_eq!(s[0].cseq().unwrap().unwrap().method, "PRACK");
    assert_eq!(s[1].status_code(), Some(200));
    assert_eq!(s[1].cseq().unwrap().unwrap().method, "INVITE");
    assert_eq!(s[1].body, early_body, "the 200 repeats the early answer");
    assert!(matches!(
        events(&out).as_slice(),
        [Event::CallAnswered {
            call: 1,
            continues_early: true,
            ..
        }]
    ));
    // no more retransmissions
    assert!(sends(&e.on_tick(NOW + 20)).is_empty());
}

/// SD-51: without 100rel support no early answer; without a PRACK the call fails with 500.
#[test]
fn callee_early_answer_needs_100rel_and_a_prack() {
    let (mut e, mut server, _) = signed_in();
    e.on_message(
        &incoming_invite(&mut server, &peer_sdp(9, "RTP/AVP"), false),
        NOW,
    );
    let early = |e: &mut Engine<Counter>| {
        e.command(
            Command::EarlyAnswer {
                call: 1,
                local: Box::new(media_local(42000, 3)),
                policy: commscraft_sdp::Encryption::Required,
            },
            NOW,
        )
    };
    assert!(sends(&early(&mut e)).is_empty(), "the caller lacks 100rel");
    let (mut e, mut server, _) = signed_in();
    e.on_message(
        &incoming_invite_100rel(&mut server, &peer_sdp(9, "RTP/SAVP"), false),
        NOW,
    );
    assert_eq!(sends(&early(&mut e))[0].status_code(), Some(183));
    let out = e.on_tick(NOW + 32);
    assert!(sends(&out).iter().any(|m| m.status_code() == Some(500)));
    assert!(events(&out).contains(&Event::CallEnded {
        call: 1,
        status: 500
    }));
}

/// [MS-CONFBAS] §4.4.9: recording a meeting – modifyEndpoint with client-recording over INFO
/// in the focus dialog, then `ConferenceRecording`; a conference that does not allow recording
/// is refused by the client (the focus would not check).
#[test]
fn meeting_recording_is_announced_to_the_focus() {
    let (mut e, _server, _, conversation) = joined_meeting(PRESENTER_ROSTER);
    let out = e.command(
        Command::ConferenceRecording {
            conversation,
            recording: true,
        },
        NOW,
    );
    let info = find(&out, "INFO");
    let body = String::from_utf8_lossy(&info.body).to_string();
    assert!(body.contains("<modifyEndpoint>"));
    assert!(body.contains("endpointEntity=\"{A}\""));
    assert!(body.contains("client-recording"));
    assert!(events(&out).contains(&Event::ConferenceRecording {
        conversation,
        recording: true
    }));
    let (mut e, _server, _, conversation) = joined_meeting_with(
        PRESENTER_ROSTER,
        "<msci:recording-allowed>false</msci:recording-allowed>",
    );
    let out = e.command(
        Command::ConferenceRecording {
            conversation,
            recording: true,
        },
        NOW,
    );
    assert!(sends(&out).iter().all(|m| m.method() != Some("INFO")));
    assert!(matches!(events(&out).as_slice(), [Event::Notice(n)] if n.contains("not allowed")));
}

/// Function 43: sharing the own screen 1:1 – the sharer offer (video send-only with the screen
/// label, required, the RDP line disabled), no audio; the viewer's recvonly answer starts the
/// stream.
#[test]
fn sharing_the_own_screen() {
    let (mut e, mut server, _) = signed_in();
    let call = e.next_call_id();
    let out = e.command(
        Command::ShareScreen {
            to: "sip:bob@contoso.com".into(),
            video: Box::new(video_local(42004, 5)),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    let invite = find(&out, "INVITE");
    let body = String::from_utf8_lossy(&invite.body).to_string();
    assert!(body.contains("a=x-mediasettings:applicationsharing-video=required\r\n"));
    assert!(body
        .contains("m=applicationsharing 0 TCP/RTP/AVP 127\r\na=x-applicationsharing-role:sharer"));
    assert!(body.contains("m=video 42004 RTP/SAVP 122 123"));
    assert!(
        body.contains("a=label:applicationsharing-video\r\n") && body.contains("a=sendonly\r\n")
    );
    assert!(!body.contains("m=audio"));
    let answer_sdp = "v=0\r\no=- 2 0 IN IP4 192.0.2.20\r\ns=session\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\n\
m=applicationsharing 0 TCP/RTP/AVP 127\r\n\
m=video 51632 RTP/SAVP 122 123\r\na=x-ssrc-range:5000-5099\r\na=rtcp-fb:* x-message app send:src,x-pli recv:src,x-pli\r\na=rtcp-rsize\r\na=label:applicationsharing-video\r\n\
a=ice-ufrag:cccc\r\na=ice-pwd:dddddddddddddddddddddddd\r\na=candidate:1 1 UDP 2130706431 192.0.2.20 51632 typ host\r\n\
a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw|2^31|1:1\r\n\
a=rtcp:51633\r\na=recvonly\r\na=rtpmap:122 X-H264UC/90000\r\na=fmtp:122 packetization-mode=1;mst-mode=NI-TC\r\na=rtpmap:123 x-ulpfecuc/90000\r\n";
    let out = e.on_message(
        &answer(
            &mut server,
            &invite,
            200,
            Some("application/sdp"),
            answer_sdp,
            &[],
        ),
        NOW,
    );
    assert!(sends(&out).iter().any(|m| m.method() == Some("ACK")));
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::CallVideo { call: c, .. } if *c == call)));
}

/// Function 43, our own share over RDP (the viewer may get control): the RDP sharer offer
/// without audio or video, the viewer's answer starts the data stream as ICE controlling side,
/// the final offer after ICE is again the sharer offer with the remote candidate.
#[test]
fn sharing_the_own_screen_over_rdp() {
    let (mut e, mut server, _) = signed_in();
    let call = e.next_call_id();
    let mut local = media_local(41000, 4);
    if let Some(ice) = local.ice.as_mut() {
        for c in &mut ice.candidates {
            c.transport = commscraft_sdp::Transport::TcpPassive;
            c.port = 41000;
        }
    }
    let out = e.command(
        Command::ShareRdp {
            to: "sip:bob@contoso.com".into(),
            local: Box::new(local.clone()),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    let invite = find(&out, "INVITE");
    let body = String::from_utf8_lossy(&invite.body).to_string();
    assert!(
        body.contains("m=applicationsharing 41000 TCP/RTP/SAVP 127\r\n"),
        "{body}"
    );
    assert!(body.contains("a=x-applicationsharing-role:sharer\r\n"));
    assert!(body.contains("a=x-applicationsharing-contentflow:sendonly\r\n"));
    assert!(!body.contains("m=video") && !body.contains("m=audio"));
    let answer_sdp = "v=0\r\no=- 2 0 IN IP4 192.0.2.20\r\ns=session\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\n\
m=applicationsharing 5000 TCP/RTP/SAVP 127\r\na=ice-ufrag:cccc\r\na=ice-pwd:dddddddddddddddddddddddd\r\n\
a=candidate:1 1 TCP-PASS 2120613887 192.0.2.20 5000 typ host\r\n\
a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw|2^31|1:1\r\n\
a=rtpmap:127 x-data/90000\r\na=rtcp-mux\r\na=x-applicationsharing-session-id:1\r\n\
a=x-applicationsharing-role:viewer\r\na=x-applicationsharing-media-type:rdp\r\na=x-applicationsharing-contentflow:recvonly\r\n";
    let out = e.on_message(
        &answer(
            &mut server,
            &invite,
            200,
            Some("application/sdp"),
            answer_sdp,
            &[],
        ),
        NOW,
    );
    assert!(sends(&out).iter().any(|m| m.method() == Some("ACK")));
    assert!(events(&out).iter().any(|ev| matches!(ev,
        Event::ScreenRdp { call: c, rdp, controlling: true } if *c == call && rdp.remote_rtp.1 == 5000)));
    let mut fin = local;
    fin.remote_candidates = vec![(1, "192.0.2.20:5000".parse().unwrap())];
    let out = e.command(
        Command::UpdateCall {
            call,
            local: Box::new(fin),
        },
        NOW,
    );
    let body = String::from_utf8_lossy(&find(&out, "INVITE").body).to_string();
    assert!(
        body.contains("a=x-applicationsharing-role:sharer")
            && body.contains("a=remote-candidates:1 192.0.2.20 5000"),
        "{body}"
    );
}

/// Function 43, our own share the viewer may ask to control (as the Windows client shares a
/// desktop, observed in the lab): video and RDP in one offer; the viewer's answer starts both
/// streams; the final offers go out one at a time with both lines; the viewer's re-INVITE with
/// RDP alone (once it has control) is answered with our RDP line and the video rejected, and
/// the call becomes an RDP share.
#[test]
fn sharing_the_own_screen_as_video_then_rdp() {
    let (mut e, mut server, _) = signed_in();
    let call = e.next_call_id();
    let mut local = media_local(41000, 4);
    if let Some(ice) = local.ice.as_mut() {
        for c in &mut ice.candidates {
            c.transport = commscraft_sdp::Transport::TcpPassive;
            c.port = 41000;
        }
    }
    let out = e.command(
        Command::ShareHybrid {
            to: "sip:bob@contoso.com".into(),
            local: Box::new(local.clone()),
            video: Box::new(video_local(42004, 5)),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    let invite = find(&out, "INVITE");
    let body = String::from_utf8_lossy(&invite.body).to_string();
    assert!(
        body.contains("m=applicationsharing 41000 TCP/RTP/SAVP 127\r\n"),
        "{body}"
    );
    assert!(body.contains("a=x-applicationsharing-contentflow:sendonly\r\n"));
    assert!(body.contains("m=video 42004 RTP/SAVP 122 123") && body.contains("a=sendonly\r\n"));
    assert!(!body.contains("m=audio"));
    // The Windows viewer's answer: RDP inactive beside the video (observed in the lab).
    let answer_sdp = "v=0\r\no=- 2 0 IN IP4 192.0.2.20\r\ns=session\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\n\
m=applicationsharing 5000 TCP/RTP/SAVP 127\r\na=ice-ufrag:cccc\r\na=ice-pwd:dddddddddddddddddddddddd\r\n\
a=candidate:1 1 TCP-PASS 2120613887 192.0.2.20 5000 typ host\r\n\
a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw|2^31|1:1\r\n\
a=setup:passive\r\na=connection:existing\r\na=rtpmap:127 x-data/90000\r\na=rtcp-mux\r\na=x-applicationsharing-session-id:1\r\n\
a=x-applicationsharing-role:viewer\r\na=x-applicationsharing-media-type:rdp\r\na=x-applicationsharing-contentflow:inactive\r\n\
m=video 51632 RTP/SAVP 122 123\r\na=x-ssrc-range:5000-5099\r\na=rtcp-fb:* x-message app send:src,x-pli recv:src,x-pli\r\na=rtcp-rsize\r\na=label:applicationsharing-video\r\n\
a=ice-ufrag:eeee\r\na=ice-pwd:ffffffffffffffffffffffff\r\na=candidate:1 1 UDP 2130706431 192.0.2.20 51632 typ host\r\n\
a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw|2^31|1:1\r\n\
a=rtcp:51633\r\na=recvonly\r\na=rtpmap:122 X-H264UC/90000\r\na=fmtp:122 packetization-mode=1;mst-mode=NI-TC\r\na=rtpmap:123 x-ulpfecuc/90000\r\n";
    let out = e.on_message(
        &answer(
            &mut server,
            &invite,
            200,
            Some("application/sdp"),
            answer_sdp,
            &[],
        ),
        NOW,
    );
    assert!(sends(&out).iter().any(|m| m.method() == Some("ACK")));
    let ev = events(&out);
    assert!(ev
        .iter()
        .any(|x| matches!(x, Event::CallVideo { call: c, .. } if *c == call)));
    assert!(ev.iter().any(|x| matches!(x,
        Event::ScreenRdp { call: c, rdp, controlling: true } if *c == call && rdp.remote_rtp.1 == 5000)));

    // The data stream's final offer: one re-INVITE with both lines …
    let mut fin = local.clone();
    fin.remote_candidates = vec![(1, "192.0.2.20:5000".parse().unwrap())];
    let out = e.command(
        Command::UpdateCall {
            call,
            local: Box::new(fin),
        },
        NOW,
    );
    let reinvite = find(&out, "INVITE");
    let body = String::from_utf8_lossy(&reinvite.body).to_string();
    assert!(
        body.contains("a=remote-candidates:1 192.0.2.20 5000") && body.contains("m=video 42004"),
        "{body}"
    );
    // … and the video's final offer waits until it is answered.
    let out = e.command(
        Command::SetCallVideo {
            call,
            video: Box::new(video_local(42006, 5)),
        },
        NOW,
    );
    assert!(sends(&out).iter().all(|m| m.method() != Some("INVITE")));
    let out = e.on_message(
        &answer(
            &mut server,
            &reinvite,
            200,
            Some("application/sdp"),
            answer_sdp,
            &[],
        ),
        NOW,
    );
    let next = find(&out, "INVITE");
    let body = String::from_utf8_lossy(&next.body).to_string();
    assert!(
        body.contains("m=video 42006") && body.contains("a=remote-candidates:1 192.0.2.20 5000"),
        "{body}"
    );
    let _ = e.on_message(
        &answer(
            &mut server,
            &next,
            200,
            Some("application/sdp"),
            answer_sdp,
            &[],
        ),
        NOW,
    );

    // The viewer has control: its re-INVITE with RDP alone.
    let switch = "v=0\r\no=- 2 3 IN IP4 192.0.2.20\r\ns=session\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\n\
m=applicationsharing 5000 TCP/RTP/SAVP 127\r\na=ice-ufrag:cccc\r\na=ice-pwd:dddddddddddddddddddddddd\r\n\
a=candidate:1 1 TCP-PASS 2120613887 192.0.2.20 5000 typ host\r\n\
a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw|2^31|1:1\r\n\
a=remote-candidates:1 192.0.2.30 41000 2 192.0.2.30 41000\r\na=setup:passive\r\na=connection:existing\r\n\
a=rtpmap:127 x-data/90000\r\na=rtcp-mux\r\na=x-applicationsharing-session-id:1\r\n\
a=x-applicationsharing-role:viewer\r\na=x-applicationsharing-media-type:rdp\r\na=x-applicationsharing-contentflow:recvonly\r\n\
m=video 0 RTP/SAVP 122\r\n";
    let re = peer_request(
        &mut server,
        &invite,
        "INVITE",
        2,
        Some("application/sdp"),
        switch,
        &[],
    );
    let out = e.on_message(&re, NOW);
    let ok = sends(&out)
        .into_iter()
        .find(|m| m.status_code() == Some(200))
        .expect("200 to the switch");
    let body = String::from_utf8_lossy(&ok.body).to_string();
    assert!(
        body.contains("a=x-applicationsharing-role:sharer\r\n"),
        "{body}"
    );
    assert!(body.contains("a=x-applicationsharing-contentflow:sendonly\r\n"));
    assert!(
        body.contains("a=connection:existing\r\n") && body.contains("m=video 0 "),
        "{body}"
    );
    assert!(events(&out)
        .iter()
        .any(|x| matches!(x, Event::ScreenToRdp { call: c } if *c == call)));
    // From now on an RDP share: a later update has no video line.
    let mut fin = local;
    fin.remote_candidates = vec![(1, "192.0.2.20:5000".parse().unwrap())];
    let out = e.command(
        Command::UpdateCall {
            call,
            local: Box::new(fin),
        },
        NOW,
    );
    let body = String::from_utf8_lossy(&find(&out, "INVITE").body).to_string();
    assert!(
        body.contains("role:sharer") && !body.contains("m=video"),
        "{body}"
    );
}

/// A viewer that takes only the video of our share (CommSCraft's viewer rejects RDP): no control,
/// reported once.
#[test]
fn a_viewer_without_rdp_watches_the_video() {
    let (mut e, mut server, _) = signed_in();
    let call = e.next_call_id();
    let out = e.command(
        Command::ShareHybrid {
            to: "sip:bob@contoso.com".into(),
            local: Box::new(media_local(41000, 4)),
            video: Box::new(video_local(42004, 5)),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    let invite = find(&out, "INVITE");
    let answer_sdp = "v=0\r\no=- 2 0 IN IP4 192.0.2.20\r\ns=session\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\n\
m=applicationsharing 0 TCP/RTP/SAVP 127\r\n\
m=video 51632 RTP/SAVP 122 123\r\na=x-ssrc-range:5000-5099\r\na=rtcp-fb:* x-message app send:src,x-pli recv:src,x-pli\r\na=rtcp-rsize\r\na=label:applicationsharing-video\r\n\
a=ice-ufrag:eeee\r\na=ice-pwd:ffffffffffffffffffffffff\r\na=candidate:1 1 UDP 2130706431 192.0.2.20 51632 typ host\r\n\
a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw|2^31|1:1\r\n\
a=rtcp:51633\r\na=recvonly\r\na=rtpmap:122 X-H264UC/90000\r\na=fmtp:122 packetization-mode=1;mst-mode=NI-TC\r\na=rtpmap:123 x-ulpfecuc/90000\r\n";
    let out = e.on_message(
        &answer(
            &mut server,
            &invite,
            200,
            Some("application/sdp"),
            answer_sdp,
            &[],
        ),
        NOW,
    );
    let ev = events(&out);
    assert!(ev
        .iter()
        .any(|x| matches!(x, Event::CallVideo { call: c, .. } if *c == call)));
    assert!(ev
        .iter()
        .any(|x| matches!(x, Event::ScreenRdpRefused { call: c } if *c == call)));
    assert!(!ev.iter().any(|x| matches!(x, Event::ScreenRdp { .. })));
    assert!(!ev.iter().any(|x| matches!(x, Event::CallEnded { .. })));
}

/// An answer in the sharer role to our RDP share is refused and the call ends.
#[test]
fn an_rdp_share_answered_by_a_sharer_is_refused() {
    let (mut e, mut server, _) = signed_in();
    let call = e.next_call_id();
    let local = media_local(41000, 4);
    let out = e.command(
        Command::ShareRdp {
            to: "sip:bob@contoso.com".into(),
            local: Box::new(local),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    let invite = find(&out, "INVITE");
    let answer_sdp =
        "v=0\r\no=- 2 0 IN IP4 192.0.2.20\r\ns=session\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\n\
m=applicationsharing 5000 TCP/RTP/SAVP 127\r\n\
a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw|2^31|1:1\r\n\
a=rtpmap:127 x-data/90000\r\na=x-applicationsharing-role:sharer\r\n";
    let out = e.on_message(
        &answer(
            &mut server,
            &invite,
            200,
            Some("application/sdp"),
            answer_sdp,
            &[],
        ),
        NOW,
    );
    assert!(sends(&out).iter().any(|m| m.method() == Some("BYE")));
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::CallEnded { call: c, status: 488 } if *c == call)));
}

/// The own message style is a local setting: taken before the sign-in without a refusal
/// (the desktop client sends it at start; a "not signed in" notice stayed in its footer).
#[test]
fn the_message_style_before_the_sign_in_is_kept_quietly() {
    let mut e = Engine::new(config(), registrar());
    let _ = e.start(NOW);
    let style = commscraft_im::html::Style {
        bold: true,
        ..Default::default()
    };
    assert!(e.command(Command::SetMessageStyle(style), NOW).is_empty());
}

/// The user's location goes out in the machineState (`endpointLocation`, [MS-PRES] 20180427
/// §2.2.2.7.1, p. 54), only when it changes.
#[test]
fn user_location_is_published_in_the_machine_state() {
    let (mut e, _server, _) = signed_in();
    let out = e.command(Command::SetUserLocation("Raum 1".into()), NOW);
    let body = String::from_utf8_lossy(&sends(&out).pop().unwrap().body).to_string();
    assert!(
        body.contains("<endpointLocation>Raum 1</endpointLocation>"),
        "{body}"
    );
    assert!(sends(&e.command(Command::SetUserLocation("Raum 1".into()), NOW)).is_empty());
    let out = e.command(Command::SetUserLocation(String::new()), NOW);
    let body = String::from_utf8_lossy(&sends(&out).pop().unwrap().body).to_string();
    assert!(body.contains("<endpointLocation/>"), "{body}");
}

/// Video added to an active audio call: a re-INVITE with the same audio line and a new video
/// line (RFC 3264 §8.2); the answer's video line becomes `CallVideo`. Stopping it keeps the
/// line with its key, inactive (RFC 3264 §8.4: no m-line is removed).
#[test]
fn video_added_to_an_audio_call_and_stopped() {
    let (mut e, mut server, _) = signed_in();
    active_call(&mut e, &mut server, "sip:bob@contoso.com");
    let out = e.command(
        Command::AddCallVideo {
            call: 1,
            video: Some(Box::new(video_local(40002, 8))),
        },
        NOW,
    );
    let reinvite = find(&out, "INVITE");
    let offer = String::from_utf8(reinvite.body.clone()).unwrap();
    assert!(offer.contains("m=audio 40000 "), "{offer}");
    assert!(offer.contains("m=video 40002 RTP/SAVP 122"), "{offer}");
    let answer_sdp = format!("{}{}", peer_sdp(9, "RTP/SAVP"), peer_video(10));
    let out = e.on_message(
        &answer(
            &mut server,
            &reinvite,
            200,
            Some("application/sdp"),
            &answer_sdp,
            &[],
        ),
        NOW,
    );
    let ev = events(&out);
    assert!(
        ev.iter()
            .any(|e| matches!(e, Event::CallUpdated { call: 1, .. })),
        "{ev:?}"
    );
    assert!(
        ev.iter().any(
            |e| matches!(e, Event::CallVideo { call: 1, video } if video.remote_rtp.1 == 7002)
        ),
        "{ev:?}"
    );
    // Audio only again.
    let out = e.command(Command::StopCallVideo { call: 1 }, NOW);
    let body = String::from_utf8(find(&out, "INVITE").body.clone()).unwrap();
    let video_part = &body[body.find("m=video").unwrap()..];
    assert!(video_part.starts_with("m=video 40002 "), "{body}");
    assert!(video_part.contains("a=inactive"), "{body}");
    assert!(video_part.contains(&commscraft_sdp::Key::new(1, [8; 30]).attribute()));
    // And back: the same line, sending and receiving.
    let out = e.command(
        Command::AddCallVideo {
            call: 1,
            video: None,
        },
        NOW,
    );
    let body = String::from_utf8(find(&out, "INVITE").body.clone()).unwrap();
    let video_part = &body[body.find("m=video").unwrap()..];
    assert!(video_part.starts_with("m=video 40002 ") && !video_part.contains("a=inactive"));
}

/// A formatted message goes as `text/rtf` where the peer's session accepts it (the Windows client
/// shows the colour only from RTF, observed in the lab), as `text/html` where only that, plain text
/// otherwise.
#[test]
fn formatted_messages_prefer_rtf() {
    for (accept, kind) in [
        (
            "text/plain multipart/alternative text/rtf text/html",
            Some("text/rtf"),
        ),
        ("text/plain text/html", Some("text/html")),
        ("text/plain", Some("text/plain; charset=UTF-8")),
    ] {
        let (mut e, mut server, _) = signed_in();
        e.command(
            Command::SetMessageStyle(commscraft_im::html::Style {
                bold: true,
                color: Some([255, 0, 0]),
                ..Default::default()
            }),
            NOW,
        );
        let mut invite =
            Message::request("INVITE", "sip:alice@contoso.com;opaque=user:epid:x;gruu");
        invite.push_header("Via", "SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bKinv");
        invite.push_header("From", "<sip:bob@contoso.com>;tag=bob1;epid=123");
        invite.push_header("To", "<sip:alice@contoso.com>");
        invite.push_header("Call-ID", "inc1");
        invite.push_header("CSeq", "1 INVITE");
        invite.push_header("Contact", "<sip:bob@contoso.com;opaque=user:epid:y;gruu>");
        invite.push_header("Content-Type", "application/sdp");
        invite.body =
            format!("v=0\r\nm=message 5060 sip null\r\na=accept-types:{accept}\r\n").into_bytes();
        let out = e.on_message(&server.sign(invite), NOW);
        let Some(Event::ConversationStarted { conversation, .. }) = events(&out).pop() else {
            panic!()
        };
        let out = e.command(
            Command::SendText {
                conversation,
                text: "Rot {x}".into(),
            },
            NOW,
        );
        let m = find(&out, "MESSAGE");
        assert_eq!(m.single("Content-Type").unwrap(), kind, "{accept}");
        let body = String::from_utf8(m.body.clone()).unwrap();
        if kind == Some("text/rtf") {
            assert!(body.contains("\\red255\\green0\\blue0") && body.contains("Rot \\{x\\}"));
        }
    }
}

/// The other side adds video to an audio call (re-INVITE with a video line): the answer waits
/// for our video stream (100 Trying, `CallVideoOffered`), then carries the video line and starts
/// the video; declined, the video line is refused with port 0 and the call goes on.
#[test]
fn video_the_peer_adds_waits_for_our_stream() {
    let reinvite = |server: &mut Server, tag: &str, cseq: u32| {
        let mut m = Message::request("INVITE", "sip:alice@contoso.com;opaque=user:epid:x;gruu");
        m.push_header(
            "Via",
            &format!("SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bKre{cseq}"),
        );
        m.push_header("From", "<sip:bob@contoso.com>;tag=bobcall");
        m.push_header("To", &format!("<sip:alice@contoso.com>;tag={tag}"));
        m.push_header("Call-ID", "call1");
        m.push_header("CSeq", &format!("{cseq} INVITE"));
        m.push_header("Contact", "<sip:bob@contoso.com;opaque=user:epid:y;gruu>");
        m.push_header("Content-Type", "application/sdp");
        m.body = format!("{}{}", peer_sdp(9, "RTP/SAVP"), peer_video(10)).into_bytes();
        server.sign(m)
    };
    for accept in [true, false] {
        let (mut e, mut server, _) = signed_in();
        e.on_message(
            &incoming_invite(&mut server, &peer_sdp(9, "RTP/SAVP"), true),
            NOW,
        );
        let out = e.command(
            Command::AcceptCall {
                call: 1,
                local: Box::new(media_local(42000, 3)),
                policy: commscraft_sdp::Encryption::Required,
            },
            NOW,
        );
        let ok = sends(&out).pop().unwrap();
        let tag = ok.to().unwrap().unwrap().param("tag").unwrap().to_string();
        let out = e.on_message(&reinvite(&mut server, &tag, 2), NOW);
        assert_eq!(sends(&out)[0].status_code(), Some(100));
        assert_eq!(events(&out), vec![Event::CallVideoOffered { call: 1 }]);
        // A second one meanwhile: try again later (RFC 3261 §14.2).
        let out = e.on_message(&reinvite(&mut server, &tag, 3), NOW);
        assert_eq!(sends(&out)[0].status_code(), Some(500));
        let out = if accept {
            e.command(
                Command::AcceptCallVideo {
                    call: 1,
                    video: Box::new(video_local(42002, 4)),
                },
                NOW,
            )
        } else {
            e.command(Command::DeclineCallVideo { call: 1 }, NOW)
        };
        let ok = sends(&out).pop().unwrap();
        assert_eq!(ok.status_code(), Some(200));
        let body = String::from_utf8(ok.body.clone()).unwrap();
        let ev = events(&out);
        if accept {
            assert!(body.contains("m=video 42002 "), "{body}");
            assert!(ev
                .iter()
                .any(|e| matches!(e, Event::CallVideo { call: 1, .. })));
        } else {
            assert!(body.contains("m=video 0 "), "{body}");
            assert!(!ev.iter().any(|e| matches!(e, Event::CallVideo { .. })));
        }
        assert!(ev
            .iter()
            .any(|e| matches!(e, Event::CallUpdated { call: 1, .. })));
    }
}

/// Function 43 in a meeting: our screen to the conference's application sharing MCU – the
/// sharer offer (RDP line port 0 in the sharer role, the screen video send-only with content flow
/// `sendonly`, CS-02, CS-03); the MCU's answer starts the stream; a second share is refused.
#[test]
fn meeting_screen_sharing() {
    const ASMCU: &str = "sip:alice@contoso.com;gruu;opaque=app:conf:applicationsharing:id:FC275ECD12493E4E9C27C894FE91E104";
    let (mut e, mut server, _) = signed_in();
    let out = e.command(
        Command::JoinConference {
            focus: FOCUS.into(),
        },
        NOW,
    );
    let focus_invite = find(&out, "INVITE");
    let granted = format!(
        r#"<response xmlns="urn:ietf:params:xml:ns:cccp" requestId="1" C3PVersion="1" code="success"><addUser><conferenceKeys confEntity="{FOCUS}"/></addUser></response>"#
    );
    let out = e.on_message(
        &answer(
            &mut server,
            &focus_invite,
            200,
            Some("application/cccp+xml"),
            &granted,
            &[],
        ),
        NOW,
    );
    let roster_sub = find(&out, "SUBSCRIBE");
    let doc = format!(
        r#"<conference-info xmlns="urn:ietf:params:xml:ns:conference-info" xmlns:msci="http://schemas.microsoft.com/rtc/2005/08/confinfoextensions" entity="{FOCUS}" state="full" version="1"><conference-description><conf-uris><entry><uri>{ASMCU}</uri><purpose>applicationsharing</purpose></entry></conf-uris></conference-description><users><user entity="sip:alice@contoso.com" state="full"><endpoint entity="{{F}}" msci:session-type="focus"><status>connected</status></endpoint></user></users></conference-info>"#
    );
    let out = e.on_message(
        &answer(
            &mut server,
            &roster_sub,
            200,
            Some("application/conference-info+xml"),
            &doc,
            &[("Expires", "3600")],
        ),
        NOW,
    );
    let conversation = events(&out)
        .iter()
        .find_map(|ev| match ev {
            Event::Participants { conversation, .. } => Some(*conversation),
            _ => None,
        })
        .or_else(|| {
            events(&out).iter().find_map(|ev| match ev {
                Event::ConversationStarted { conversation, .. } => Some(*conversation),
                _ => None,
            })
        })
        .unwrap_or(1);
    let out = e.command(
        Command::ShareConferenceScreen {
            conversation,
            video: Box::new(video_local(42004, 4)),
            policy: commscraft_sdp::Encryption::Required,
            window: false,
        },
        NOW,
    );
    let call = events(&out)
        .iter()
        .find_map(|ev| match ev {
            Event::ConferenceShare { call, .. } => Some(*call),
            _ => None,
        })
        .expect("sharing call");
    let invite = find(&out, "INVITE");
    assert!(invite
        .single("To")
        .unwrap()
        .unwrap()
        .contains("app:conf:applicationsharing"));
    let body = String::from_utf8_lossy(&invite.body).to_string();
    assert!(
        body.contains("a=x-applicationsharing-role:sharer"),
        "{body}"
    );
    assert!(body.contains("m=video 42004 RTP/SAVP 122 123"), "{body}");
    assert!(
        body.contains("a=label:applicationsharing-video\r\n") && body.contains("a=sendonly\r\n")
    );
    assert!(!body.contains("m=audio"));
    let answer_sdp = "v=0\r\no=- 2 0 IN IP4 192.0.2.20\r\ns=session\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\n\
m=applicationsharing 0 TCP/RTP/AVP 127\r\n\
m=video 51632 RTP/SAVP 122 123\r\na=x-ssrc-range:5000-5099\r\na=rtcp-fb:* x-message app send:src,x-pli recv:src,x-pli\r\na=rtcp-rsize\r\na=label:applicationsharing-video\r\n\
a=ice-ufrag:cccc\r\na=ice-pwd:dddddddddddddddddddddddd\r\na=candidate:1 1 UDP 2130706431 192.0.2.20 51632 typ host\r\n\
a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw|2^31|1:1\r\n\
a=rtcp:51633\r\na=recvonly\r\na=rtpmap:122 X-H264UC/90000\r\na=fmtp:122 packetization-mode=1;mst-mode=NI-TC\r\na=rtpmap:123 x-ulpfecuc/90000\r\n";
    let out = e.on_message(
        &answer(
            &mut server,
            &invite,
            200,
            Some("application/sdp"),
            answer_sdp,
            &[],
        ),
        NOW,
    );
    assert!(sends(&out).iter().any(|m| m.method() == Some("ACK")));
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::CallVideo { call: c, .. } if *c == call)));
    let out = e.command(
        Command::ShareConferenceScreen {
            conversation,
            video: Box::new(video_local(42006, 5)),
            policy: commscraft_sdp::Encryption::Required,
            window: false,
        },
        NOW,
    );
    assert!(sends(&out).is_empty(), "already presenting");
}

/// A meeting joined through its focus whose roster reports the application sharing MCU with
/// the given capabilities (CS-11): the engine, the conversation and the roster's events.
fn meeting_with_sharing_caps(caps: &str) -> (Engine<Counter>, ConversationId, Vec<Output>) {
    const ASMCU: &str = "sip:alice@contoso.com;gruu;opaque=app:conf:applicationsharing:id:FC275ECD12493E4E9C27C894FE91E104";
    let (mut e, mut server, _) = signed_in();
    let out = e.command(
        Command::JoinConference {
            focus: FOCUS.into(),
        },
        NOW,
    );
    let focus_invite = find(&out, "INVITE");
    let granted = format!(
        r#"<response xmlns="urn:ietf:params:xml:ns:cccp" requestId="1" C3PVersion="1" code="success"><addUser><conferenceKeys confEntity="{FOCUS}"/></addUser></response>"#
    );
    let out = e.on_message(
        &answer(
            &mut server,
            &focus_invite,
            200,
            Some("application/cccp+xml"),
            &granted,
            &[],
        ),
        NOW,
    );
    let roster_sub = find(&out, "SUBSCRIBE");
    let doc = format!(
        r#"<conference-info xmlns="urn:ietf:params:xml:ns:conference-info" xmlns:msci="http://schemas.microsoft.com/rtc/2005/08/confinfoextensions" xmlns:msas="http://schemas.microsoft.com/rtc/2005/08/asconfinfoextensions" xmlns:msmcu="http://schemas.microsoft.com/rtc/2005/08/mcuconfinfoextensions" entity="{FOCUS}" state="full" version="1"><conference-description><conf-uris><entry><uri>{ASMCU}</uri><purpose>applicationsharing</purpose></entry></conf-uris></conference-description><msci:conference-view><msci:entity-view entity="{ASMCU}"><msci:entity-capabilities><msas:capabilities>{caps}</msas:capabilities></msci:entity-capabilities></msci:entity-view></msci:conference-view><users><user entity="sip:alice@contoso.com" state="full"><endpoint entity="{{F}}" msci:session-type="focus"><status>connected</status></endpoint></user></users></conference-info>"#
    );
    let out = e.on_message(
        &answer(
            &mut server,
            &roster_sub,
            200,
            Some("application/conference-info+xml"),
            &doc,
            &[("Expires", "3600")],
        ),
        NOW,
    );
    let conversation = events(&out)
        .iter()
        .find_map(|ev| match ev {
            Event::Participants { conversation, .. } => Some(*conversation),
            Event::ConversationStarted { conversation, .. } => Some(*conversation),
            _ => None,
        })
        .unwrap_or(1);
    (e, conversation, out)
}

fn first_notice(out: &[Output]) -> Option<String> {
    events(out).iter().find_map(|ev| match ev {
        Event::Notice(n) => Some(n.clone()),
        _ => None,
    })
}

/// CS-11: a server whose application sharing MCU takes no screen shared as video (its
/// `video-screen-sharing-enabled` false) gets no such share; one without RDP no RDP share.
#[test]
fn meeting_sharing_follows_the_server() {
    let (mut e, conversation, _) = meeting_with_sharing_caps(
        "<msas:supports-application-desktop-sharing>desktop</msas:supports-application-desktop-sharing><msmcu:video-screen-sharing-enabled>false</msmcu:video-screen-sharing-enabled><msmcu:rdp-support-enabled>false</msmcu:rdp-support-enabled>",
    );
    let out = e.command(
        Command::ShareConferenceScreen {
            conversation,
            video: Box::new(video_local(42004, 4)),
            policy: commscraft_sdp::Encryption::Required,
            window: true,
        },
        NOW,
    );
    assert!(sends(&out).is_empty());
    assert_eq!(
        first_notice(&out).as_deref(),
        Some("this meeting takes shared screens only over RDP")
    );
    let out = e.command(
        Command::ShareConferenceRdp {
            conversation,
            local: Box::new(tcp_media_local(42008, 6)),
            policy: commscraft_sdp::Encryption::Required,
            window: true,
        },
        NOW,
    );
    assert!(sends(&out).is_empty());
    assert_eq!(
        first_notice(&out).as_deref(),
        Some("this meeting takes no sharing over RDP")
    );
}

/// CS-11, `singleApplication` ([MS-CONFAS] v20250520 §3.3.5.7.3, p. 26: "clients MUST NOT
/// initiate a sharing session to share the desktop"): the roster's limit is reported, a share
/// of the desktop is refused before any INVITE – as video and over RDP –, a single window
/// goes out.
#[test]
fn a_single_application_meeting_takes_no_desktop() {
    let (mut e, conversation, out) = meeting_with_sharing_caps(
        "<msas:supports-application-desktop-sharing>singleApplication</msas:supports-application-desktop-sharing><msmcu:video-screen-sharing-enabled>true</msmcu:video-screen-sharing-enabled><msmcu:rdp-support-enabled>true</msmcu:rdp-support-enabled>",
    );
    assert!(events(&out).iter().any(|ev| matches!(
        ev,
        Event::SharingLimits { conversation: c, caps } if *c == conversation && caps.window_only()
    )));
    assert!(e.conference_window_only(conversation));
    let out = e.command(
        Command::ShareConferenceScreen {
            conversation,
            video: Box::new(video_local(42004, 4)),
            policy: commscraft_sdp::Encryption::Required,
            window: false,
        },
        NOW,
    );
    assert!(sends(&out).is_empty());
    assert_eq!(
        first_notice(&out).as_deref(),
        Some(crate::group::WINDOW_ONLY)
    );
    let out = e.command(
        Command::ShareConferenceRdp {
            conversation,
            local: Box::new(tcp_media_local(42008, 6)),
            policy: commscraft_sdp::Encryption::Required,
            window: false,
        },
        NOW,
    );
    assert!(sends(&out).is_empty());
    assert_eq!(
        first_notice(&out).as_deref(),
        Some(crate::group::WINDOW_ONLY)
    );
    // A single window: the INVITE to the application sharing MCU goes out.
    let out = e.command(
        Command::ShareConferenceScreen {
            conversation,
            video: Box::new(video_local(42006, 5)),
            policy: commscraft_sdp::Encryption::Required,
            window: true,
        },
        NOW,
    );
    assert!(sends(&out).iter().any(|m| m.method() == Some("INVITE")
        && Engine::<Counter>::request_uri(m).is_some_and(|u| u.contains("applicationsharing"))));
}

/// A meeting whose sharing MCU reports the desktop allowed (or nothing) has no window limit.
#[test]
fn a_desktop_meeting_has_no_window_limit() {
    let (mut e, conversation, out) = meeting_with_sharing_caps(
        "<msas:supports-application-desktop-sharing>desktop</msas:supports-application-desktop-sharing>",
    );
    assert!(!e.conference_window_only(conversation));
    assert!(events(&out).iter().any(|ev| matches!(
        ev,
        Event::SharingLimits { caps, .. } if !caps.window_only()
    )));
    let out = e.command(
        Command::ShareConferenceScreen {
            conversation,
            video: Box::new(video_local(42004, 4)),
            policy: commscraft_sdp::Encryption::Required,
            window: false,
        },
        NOW,
    );
    assert!(sends(&out).iter().any(|m| m.method() == Some("INVITE")));
}

fn tcp_media_local(port: u16, key_byte: u8) -> commscraft_sdp::Local {
    let mut local = media_local(port, key_byte);
    if let Some(ice) = local.ice.as_mut() {
        for c in &mut ice.candidates {
            c.transport = commscraft_sdp::Transport::TcpPassive;
        }
    }
    local
}

/// A file offer as the Windows sender writes it (shape observed in the owner's lab; addresses,
/// keys and the file ID replaced): `multipart/mixed` with the SDP and the quoted-printable
/// `publishFile` request.
fn file_invite() -> Message {
    let mut m = Message::request("INVITE", "sip:alice@contoso.com;opaque=user:epid:x;gruu");
    m.push_header("Via", "SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bKft");
    m.push_header("From", "<sip:bob@contoso.com>;tag=bobft");
    m.push_header("To", "<sip:alice@contoso.com>");
    m.push_header("Call-ID", "ft1");
    m.push_header("CSeq", "1 INVITE");
    m.push_header("Contact", "<sip:bob@contoso.com;opaque=user:epid:y;gruu>");
    m.push_header(
        "Content-Type",
        "multipart/mixed;boundary=\"----=_NextPart_000_0001\"",
    );
    m.body = "------=_NextPart_000_0001\r\nContent-Type: application/sdp\r\nContent-Transfer-Encoding: 7bit\r\nContent-ID: <0f05@contoso.com>\r\nContent-Disposition: session; handling=optional; ms-proxy-2007fallback\r\n\r\n\
v=0\r\no=- 0 0 IN IP4 192.0.2.20\r\ns=session\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\n\
m=data 17424 TCP/RTP/SAVP 127\r\na=ice-ufrag:aaaa\r\na=ice-pwd:bbbbbbbbbbbbbbbbbbbbbbbb\r\n\
a=candidate:1 1 TCP-PASS 2120613887 192.0.2.20 17424 typ host\r\n\
a=crypto:2 AES_CM_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkw|2^31|1:1\r\n\
a=setup:passive\r\na=connection:new\r\na=rtcp:17424\r\na=mid:1\r\na=sendonly\r\na=rtpmap:127 x-data/90000\r\na=rtcp-mux\r\n\r\n\
------=_NextPart_000_0001\r\nContent-Type: application/ms-filetransfer+xml\r\nContent-Transfer-Encoding: quoted-printable\r\nContent-Disposition: render; handling=optional\r\n\r\n\
<request xmlns=3D\"http://schemas.microsoft.com/rtc/2009/05/filetransfer\" =\r\nrequestId=3D\"1\">\r\n<publishFile>\r\n<fileInfo embedded=3D\"false\">\r\n<id>{00000000-1111-4222-8333-444444444444}</id>\r\n<name>ft-test.bin</name>\r\n<size>100000</size>\r\n</fileInfo>\r\n</publishFile>\r\n</request>\r\n\
------=_NextPart_000_0001--\r\n"
        .as_bytes()
        .to_vec();
    m
}

/// Receiving a file: the offer is reported with the file, the data stream answered at once
/// (recvonly), the sender's final offer answered again, the control messages in INFO go both
/// ways and BYE ends the call.
#[test]
fn receiving_a_file() {
    let (mut e, mut server, _) = signed_in();
    let out = e.on_message(&server.sign(file_invite()), NOW);
    let file = ft::FileInfo {
        id: "{00000000-1111-4222-8333-444444444444}".into(),
        name: "ft-test.bin".into(),
        size: 100_000,
    };
    assert!(events(&out).contains(&Event::IncomingFile {
        call: 1,
        from: "sip:bob@contoso.com".into(),
        file: file.clone(),
        request: 1,
    }));
    assert!(!events(&out).iter().any(|ev| matches!(
        ev,
        Event::IncomingCall { .. } | Event::IncomingScreenShare { .. }
    )));
    assert_eq!(e.file_transfer(1), Some((&file, false)));
    let out = e.command(
        Command::AnswerFile {
            call: 1,
            local: Box::new(tcp_media_local(40000, 4)),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    let ok = sends(&out).pop().unwrap();
    assert_eq!(ok.status_code(), Some(200));
    let body = String::from_utf8_lossy(&ok.body).to_string();
    assert!(body.contains("m=data 40000 TCP/RTP/SAVP 127") && body.contains("a=recvonly"));
    assert!(events(&out).iter().any(|ev| matches!(ev,
        Event::FileData { call: 1, data, controlling: false } if data.remote_rtp.1 == 17424)));
    // The final offer (re-INVITE in the dialog).
    let mut re = file_invite();
    re.headers
        .retain(|h| !h.name.eq_ignore_ascii_case("To") && !h.name.eq_ignore_ascii_case("CSeq"));
    let tag = ok
        .single("To")
        .ok()
        .flatten()
        .and_then(|t| t.split("tag=").nth(1).map(str::to_string))
        .unwrap();
    re.push_header("To", &format!("<sip:alice@contoso.com>;tag={tag}"));
    re.push_header("CSeq", "2 INVITE");
    let out = e.on_message(&server.sign(re), NOW);
    assert_eq!(sends(&out).pop().unwrap().status_code(), Some(200));
    assert!(events(&out).iter().any(|ev| matches!(
        ev,
        Event::FileData {
            call: 1,
            controlling: false,
            ..
        }
    )));
    // The user accepts: our INFO messages.
    let out = e.command(
        Command::SendFileControl {
            call: 1,
            message: ft::Message::Response {
                request: 1,
                code: ft::Code::Success,
                reason: None,
            },
        },
        NOW,
    );
    let info = find(&out, "INFO");
    assert_eq!(
        info.single("Content-Type").ok().flatten(),
        Some(ft::CONTENT_TYPE)
    );
    assert!(String::from_utf8_lossy(&info.body).contains("code=\"success\""));
    // The sender's answer to our download request.
    let mut i = Message::request("INFO", "sip:alice@contoso.com;opaque=user:epid:x;gruu");
    i.push_header("Via", "SIP/2.0/TLS 192.0.2.10:5061;branch=z9hG4bKft3");
    i.push_header("From", "<sip:bob@contoso.com>;tag=bobft");
    i.push_header("To", &format!("<sip:alice@contoso.com>;tag={tag}"));
    i.push_header("Call-ID", "ft1");
    i.push_header("CSeq", "3 INFO");
    i.push_header("Content-Type", ft::CONTENT_TYPE);
    i.body = ft::response(2, ft::Code::Pending, None).into_bytes();
    let out = e.on_message(&server.sign(i), NOW);
    assert_eq!(sends(&out).pop().unwrap().status_code(), Some(200));
    assert!(events(&out).contains(&Event::FileControl {
        call: 1,
        message: ft::Message::Response {
            request: 2,
            code: ft::Code::Pending,
            reason: None
        }
    }));
}

/// Sending a file: the INVITE carries the data stream offer and the file's `publishFile`
/// request in `multipart/mixed`; the receiver's answer starts the data stream with us
/// controlling; the final offer is the sender offer with remote candidates.
#[test]
fn sending_a_file() {
    let (mut e, mut server, _) = signed_in();
    let file = ft::FileInfo {
        id: ft::file_id([3; 16]),
        name: "Plan.pdf".into(),
        size: 4321,
    };
    let out = e.command(
        Command::SendFile {
            to: "sip:bob@contoso.com".into(),
            local: Box::new(tcp_media_local(40000, 4)),
            file: file.clone(),
            policy: commscraft_sdp::Encryption::Required,
        },
        NOW,
    );
    let invite = find(&out, "INVITE");
    let ct = invite
        .single("Content-Type")
        .ok()
        .flatten()
        .unwrap()
        .to_string();
    assert!(ct.starts_with("multipart/mixed"));
    // Our own offer reads back as a file offer.
    let (offer, offered, request) = super::file::incoming(&invite).unwrap();
    assert_eq!(request, 1);
    assert_eq!(offered, file);
    let offer = String::from_utf8(offer).unwrap();
    assert!(offer.contains("m=data 40000 TCP/RTP/SAVP 127") && offer.contains("a=sendonly"));
    let body = String::from_utf8_lossy(&invite.body).to_string();
    assert!(body.contains("Content-Disposition: render; handling=optional"));
    assert!(body.contains("ms-proxy-2007fallback"));
    let sdp_answer = "v=0\r\no=- 0 0 IN IP4 192.0.2.30\r\ns=session\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\n\
m=data 50000 TCP/RTP/SAVP 127\r\na=ice-ufrag:cccc\r\na=ice-pwd:dddddddddddddddddddddddd\r\n\
a=candidate:1 1 TCP-PASS 2120613887 192.0.2.30 50000 typ host\r\n\
a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXphYmNk|2^31|1:1\r\n\
a=setup:passive\r\na=connection:existing\r\na=mid:1\r\na=recvonly\r\na=rtpmap:127 x-data/90000\r\na=rtcp-mux\r\n";
    let out = e.on_message(
        &answer(
            &mut server,
            &invite,
            200,
            Some("application/sdp"),
            sdp_answer,
            &[],
        ),
        NOW,
    );
    assert!(events(&out).iter().any(|ev| matches!(ev,
        Event::FileData { call: 1, data, controlling: true } if data.remote_rtp.1 == 50000)));
    let mut fin = tcp_media_local(40000, 4);
    fin.remote_candidates = vec![(1, "192.0.2.30:50000".parse().unwrap())];
    let out = e.command(
        Command::UpdateCall {
            call: 1,
            local: Box::new(fin),
        },
        NOW,
    );
    let re = find(&out, "INVITE");
    let body = String::from_utf8_lossy(&re.body).to_string();
    assert!(
        body.contains("m=data") && body.contains("a=remote-candidates:"),
        "{body}"
    );
    assert!(body.contains("a=setup:active"));
}

/// The set relationships go to the interface with the first containers (even when nobody is in
/// them) and again only when a member changes ([MS-PRES] §2.2.2.5.1).
#[test]
fn relationships_are_reported_when_they_change() {
    let (mut e, mut server, out) = signed_in();
    let self_sub = sends(&out)
        .into_iter()
        .find(|m| m.single("Event").unwrap() == Some("vnd-microsoft-roaming-self"))
        .expect("self SUBSCRIBE");
    let doc = |containers: &str| {
        format!(
            r#"<roamingData xmlns="http://schemas.microsoft.com/2006/09/sip/roaming-self"><containers xmlns="http://schemas.microsoft.com/2006/09/sip/containers">{containers}</containers></roamingData>"#
        )
    };
    let told = |out: &[Output]| -> Vec<Vec<(pres::Relationship, Vec<String>)>> {
        events(out)
            .into_iter()
            .filter_map(|ev| match ev {
                Event::Relationships(l) => Some(l.clone()),
                _ => None,
            })
            .collect()
    };
    let first = e.on_message(
        &answer(
            &mut server,
            &self_sub,
            200,
            Some("application/vnd-microsoft-roaming-self+xml"),
            &doc(r#"<container id="200" version="1"><member type="sameEnterprise"/></container>"#),
            &[("Expires", "600")],
        ),
        NOW,
    );
    let t = told(&first);
    assert_eq!(t.len(), 1);
    assert!(t[0].iter().all(|(_, users)| users.is_empty()));
    // A NOTIFY with bob in the workgroup: reported.
    let body = doc(
        r#"<container id="300" version="2"><member type="user" value="bob@contoso.com"/></container>"#,
    );
    let notify = |server: &mut _, cseq: u32, body: &str| {
        peer_request(
            server,
            &self_sub,
            "NOTIFY",
            cseq,
            Some("application/vnd-microsoft-roaming-self+xml"),
            body,
            &[
                ("Event", "vnd-microsoft-roaming-self"),
                ("subscription-state", "active;expires=600"),
            ],
        )
    };
    let out = e.on_message(&notify(&mut server, 2, &body), NOW + 1);
    let t = told(&out);
    assert_eq!(t.len(), 1);
    let workgroup = t[0]
        .iter()
        .find(|(r, _)| *r == pres::Relationship::Workgroup)
        .unwrap();
    assert_eq!(workgroup.1, vec!["bob@contoso.com".to_string()]);
    // The same members again: nothing new for the interface.
    let out = e.on_message(&notify(&mut server, 3, &body), NOW + 2);
    assert!(told(&out).is_empty());
}

/// PR-53: our delegate is subscribed with `delegation` in the context ([MS-PRES] §2.2.2.4.1,
/// p. 42); a subscriber whose context carries it is reported as someone whose calls the user
/// manages and watched; a removed delegate's own subscription ends.
#[test]
fn delegation_is_told_and_seen() {
    let (mut e, mut server, out) = signed_in();
    let self_sub = sends(&out)
        .into_iter()
        .find(|m| m.single("Event").unwrap() == Some("vnd-microsoft-roaming-self"))
        .expect("self SUBSCRIBE");
    let doc = r#"<roamingData xmlns="http://schemas.microsoft.com/2006/09/sip/roaming-self"><subscribers xmlns="http://schemas.microsoft.com/2006/09/sip/presence-subscribers"><subscriber user="boss@contoso.com" displayName="Boss" acknowledged="true"><context><subscriptionContext xmlns="http://schemas.microsoft.com/2008/09/sip/SubscriptionContext" majorVersion="1" minorVersion="0"><watcher><contactList/></watcher><delegation/></subscriptionContext></context></subscriber></subscribers><delegates xmlns="http://schemas.microsoft.com/2007/09/sip/delegates" version="1"><delegate uri="sip:dave@contoso.com" publish="false" redelegate="false"/></delegates></roamingData>"#;
    let out = e.on_message(
        &answer(
            &mut server,
            &self_sub,
            200,
            Some("application/vnd-microsoft-roaming-self+xml"),
            doc,
            &[("Expires", "600")],
        ),
        NOW,
    );
    let ev = events(&out);
    assert!(ev.contains(&Event::Delegates(vec!["sip:dave@contoso.com".into()])));
    assert!(ev.contains(&Event::Delegators(vec![(
        "sip:boss@contoso.com".into(),
        "Boss".into()
    )])));
    let presence: Vec<Message> = sends(&out)
        .into_iter()
        .filter(|m| m.single("Event").unwrap() == Some("presence"))
        .collect();
    let to_dave = presence
        .iter()
        .find(|m| String::from_utf8_lossy(&m.body).contains("sip:dave@contoso.com"))
        .expect("the delegate is subscribed");
    assert!(String::from_utf8_lossy(&to_dave.body)
        .contains("<watcher><contactList/></watcher><delegation/>"));
    let to_boss = presence
        .iter()
        .find(|m| String::from_utf8_lossy(&m.body).contains("sip:boss@contoso.com"))
        .expect("the boss's presence is watched");
    assert!(!String::from_utf8_lossy(&to_boss.body).contains("<delegation/>"));
    // The delegate's subscription gets its dialog; removing the delegate ends it.
    let to_dave = to_dave.clone();
    e.on_message(
        &answer(&mut server, &to_dave, 200, None, "", &[("Expires", "600")]),
        NOW,
    );
    let out = e.command(
        Command::SetDelegate {
            uri: "sip:dave@contoso.com".into(),
            add: false,
        },
        NOW,
    );
    let service = sends(&out).pop().expect("setDelegates");
    let none = r#"<roamingData xmlns="http://schemas.microsoft.com/2006/09/sip/roaming-self"><delegates xmlns="http://schemas.microsoft.com/2007/09/sip/delegates" version="2"/></roamingData>"#;
    let out = e.on_message(
        &answer(
            &mut server,
            &service,
            200,
            Some("application/vnd-microsoft-roaming-self+xml"),
            none,
            &[],
        ),
        NOW,
    );
    let ended = sends(&out)
        .into_iter()
        .find(|m| m.single("Event").unwrap() == Some("presence"))
        .expect("the delegate's subscription ends");
    assert_eq!(ended.expires().unwrap(), Some("0"));
    assert_eq!(ended.call_id().ok(), to_dave.call_id().ok());
}

/// O-RG-1: the registrar's signed 301 after the handshake ends this session with the home pool
/// as the next server, not as a lost connection.
#[test]
fn redirect_to_the_home_pool_is_its_own_event() {
    let mut server = Server::new();
    let mut e = Engine::new(config(), registrar());
    let mut out = e.start(NOW);
    for _ in 0..2 {
        let req = sends(&out).pop().unwrap();
        out = e.on_message(&server.handle(&req), NOW);
    }
    let r3 = sends(&out).pop().unwrap();
    // The server learns the key from the signed REGISTER, then answers with a signed 301.
    let _ = server.handle(&r3);
    let mut r = Message::response(301, "Moved Permanently");
    for name in ["Via", "From", "To", "Call-ID", "CSeq"] {
        for v in r3.header_values(name) {
            r.push_header(name, v);
        }
    }
    r.push_header("Contact", "<sip:pool2.contoso.com:5061;transport=tls>");
    let out = e.on_message(&server.sign(r), NOW);
    assert_eq!(
        events(&out),
        [Event::Redirected {
            host: "pool2.contoso.com".into(),
            port: 5061,
            in_user_domain: true,
        }]
    );
    assert!(!e.is_registered());
}

/// SR-84 make-before-break: a registrar signed in over a new connection takes over; what the
/// engine sends then goes with the new connection's address and its (transport-bound) sign-in.
#[test]
fn hand_over_to_a_new_connection() {
    let (mut e, mut server, out) = signed_in();
    // The bootstrap's requests wait for answers: not the moment to move.
    assert!(!e.is_quiet());
    let mut out = out;
    for _ in 0..20 {
        let reqs = sends(&out);
        if reqs.is_empty() {
            break;
        }
        out = reqs
            .iter()
            .flat_map(|r| e.on_message(&answer(&mut server, r, 200, None, "", &[]), NOW))
            .collect();
    }
    assert!(e.is_quiet());
    let mut reg = registrar().with_transport_binding();
    let r1 = reg.start(NOW);
    let mut ok = Server::reply(&r1, 200, "OK");
    ok.push_header(
        "Contact",
        &format!(
            "<sip:192.0.2.1:4320;transport=ws>;expires=600;+sip.instance=\"<urn:uuid:{}>\";gruu=\"sip:alice@contoso.com;opaque=user:epid:new;gruu\"",
            reg.instance()
        ),
    );
    ok.push_header("Expires", "600");
    let registration = match reg.on_message(&ok, NOW).as_slice() {
        [RegEvent::Registered(r)] => r.clone(),
        other => panic!("{other:?}"),
    };
    e.hand_over(
        reg,
        &registration,
        "192.0.2.9:5000".into(),
        "192.0.2.9".parse().unwrap(),
        NOW,
    );
    assert!(e.is_registered());
    let out = e.command(Command::SetStatus(pres::UserStatus::Busy), NOW);
    let service = find(&out, "SERVICE");
    assert!(service
        .single("Via")
        .unwrap()
        .unwrap()
        .contains("192.0.2.9:5000"));
    assert_eq!(service.header_values("Proxy-Authorization").count(), 0);
}

/// SR-103: end-to-end meetings at a CommSCraft Core – the credential by SERVICE, the group by
/// INFO in the focus dialog, the keys to the media path, the members with safety numbers.
mod e2ee {
    use super::*;
    use commscraft_e2ee::service::{CoreKey, Issuer};
    use commscraft_e2ee::store::Member;
    use commscraft_e2ee::wire::{
        CredentialRequest, DsMessage, CREDENTIAL_REQUEST_TYPE, CREDENTIAL_RESPONSE_TYPE, DS_TYPE,
        MAX_DS_MESSAGE,
    };

    fn issuer() -> Issuer {
        Issuer::new(CoreKey::from_root(&[6; 32]).unwrap(), vec![]).unwrap()
    }

    fn secret(m: &Member) -> Secret {
        Secret(m.encode())
    }

    /// An INFO of the focus in the dialog of `invite` with a delivery-service message.
    fn ds_info(server: &mut Server, invite: &Message, cseq: u32, body: Vec<u8>) -> Message {
        peer_request_bytes(server, invite, "INFO", cseq, Some(DS_TYPE), &body, &[])
    }

    fn ds_sent(out: &[Output]) -> Vec<DsMessage> {
        sends(out)
            .iter()
            .filter(|m| {
                m.method() == Some("INFO") && m.single("Content-Type").unwrap() == Some(DS_TYPE)
            })
            .map(|m| DsMessage::decode(&m.body).unwrap())
            .collect()
    }

    /// Signed in with a member credential the Core issued, valid at `now` (mls-rs checks
    /// credentials against the system clock, so `now` is the system's).
    fn credentialed(now: u64) -> (Engine<Counter>, Server) {
        let (mut e, server, _) = signed_in();
        let issuer = issuer();
        let mut member = Member::generate().unwrap();
        let req = CredentialRequest::new(AOR, &member.secret, &member.public).unwrap();
        let resp = issuer.issue(AOR, &req.encode(), now).unwrap();
        (member.credential, member.core_keys) = resp
            .accept(&issuer.fingerprints(), AOR, &member.public, now)
            .unwrap();
        let out = e.command(
            Command::E2eeSetup {
                member: secret(&member),
                announced: issuer.fingerprints(),
            },
            now,
        );
        assert!(sends(&out).is_empty(), "the credential is valid");
        (e, server)
    }

    fn credential_answer(server: &mut Server, service: &Message, body: Vec<u8>) -> Message {
        answer_bytes(
            server,
            service,
            200,
            Some(CREDENTIAL_RESPONSE_TYPE),
            &body,
            &[],
        )
    }

    #[test]
    fn the_credential_is_requested_and_kept() {
        let (mut e, mut server, _) = signed_in();
        let issuer = issuer();
        let member = Member::generate().unwrap();
        let setup = |m: &Member, announced| Command::E2eeSetup {
            member: secret(m),
            announced,
        };
        let out = e.command(setup(&member, issuer.fingerprints()), NOW);
        let service = find(&out, "SERVICE");
        assert_eq!(
            service.single("Content-Type").unwrap(),
            Some(CREDENTIAL_REQUEST_TYPE)
        );
        CredentialRequest::decode(&service.body)
            .unwrap()
            .verify(AOR)
            .unwrap();
        let body = issuer.issue(AOR, &service.body, NOW).unwrap().encode();
        let out = e.on_message(&credential_answer(&mut server, &service, body), NOW);
        let stored = events(&out)
            .into_iter()
            .find_map(|ev| match ev {
                Event::E2eeMemberChanged(s) => Some(s),
                _ => None,
            })
            .unwrap();
        assert!(!format!("{stored:?}").contains(&format!("{:?}", &stored.0[..8])));
        let stored = Member::decode(&stored.0).unwrap();
        assert!(stored.credential_valid(AOR, NOW, NOW + 3600));
        // Set up again with it: valid for long enough, nothing is requested.
        let out = e.command(setup(&stored, issuer.fingerprints()), NOW);
        assert!(sends(&out).iter().all(|m| m.method() != Some("SERVICE")));
        // An answer signed by a Core key that is not announced is not taken.
        let other = Issuer::new(CoreKey::from_root(&[7; 32]).unwrap(), vec![]).unwrap();
        let out = e.command(setup(&member, issuer.fingerprints()), NOW);
        let service = find(&out, "SERVICE");
        let body = other.issue(AOR, &service.body, NOW).unwrap().encode();
        let out = e.on_message(&credential_answer(&mut server, &service, body), NOW);
        assert!(!events(&out)
            .iter()
            .any(|ev| matches!(ev, Event::E2eeMemberChanged(_))));
        // Without announced keys (a Skype for Business server): nothing at all.
        let out = e.command(setup(&member, vec![]), NOW);
        assert!(sends(&out).is_empty());
    }

    #[test]
    fn a_meeting_is_end_to_end_with_a_credential() {
        // mls-rs checks credentials against the system clock: this test runs on it.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let (e, server) = credentialed(now);
        let (mut e, mut server, invite, conversation) =
            join_meeting_at(e, server, PRESENTER_ROSTER, "", now);
        // The focus answers our join: create the group.
        let out = e.on_message(
            &ds_info(&mut server, &invite, 10, DsMessage::Create.encode()),
            now,
        );
        assert_eq!(sends(&out)[0].status_code(), Some(200));
        assert!(matches!(ds_sent(&out)[..], [DsMessage::Created { .. }]));
        let ev = events(&out);
        let keys = ev
            .iter()
            .find_map(|e| match e {
                Event::E2eeKeys {
                    conversation: c,
                    keys,
                } if *c == conversation => Some(keys.clone()),
                _ => None,
            })
            .unwrap();
        assert_eq!(keys.len(), 1);
        assert!(ev.iter().any(|e| matches!(
            e,
            Event::E2ee { state: E2eeState::Encrypted { members, welcomer: None, .. }, .. } if members.len() == 1
        )));
        assert!(e.conference_e2ee(conversation));
        // SR-108: a message above one SIP message comes in parts, each answered; it is taken
        // once all are in (KeyPackages that do not decode: nothing to commit).
        let add = DsMessage::Add {
            members: vec!["sip:bob@example.com".into()],
            key_packages: vec![vec![0; 3 * MAX_DS_MESSAGE / 2]],
        };
        let parts = add.encode_parts(1).unwrap();
        assert_eq!(parts.len(), 2);
        for (i, p) in parts.into_iter().enumerate() {
            let out = e.on_message(&ds_info(&mut server, &invite, 20 + i as u32, p), now);
            assert_eq!(sends(&out)[0].status_code(), Some(200));
            assert!(ds_sent(&out).is_empty());
            assert!(e.conference_e2ee(conversation), "part {i}");
        }
        // A hostile message (a lone part too) ends end-to-end encryption for this conference,
        // nothing else.
        let mut lone = vec![commscraft_e2ee::wire::PART_KIND];
        lone.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0, 1, 1]);
        let out = e.on_message(&ds_info(&mut server, &invite, 30, lone), now);
        assert!(events(&out).iter().any(|e| matches!(
            e,
            Event::E2ee {
                state: E2eeState::Failed,
                ..
            }
        )));
        assert!(!e.conference_e2ee(conversation));
        // Without a group, the focus's next message is refused.
        let out = e.on_message(
            &ds_info(&mut server, &invite, 12, DsMessage::Wait.encode()),
            now,
        );
        assert_eq!(sends(&out)[0].status_code(), Some(488));
    }

    /// The meeting's content goes as an MLS application message in the focus dialog; a
    /// refusal loses only that message, and without a group nothing is sent.
    #[test]
    fn meeting_content_goes_end_to_end() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let (e, server) = credentialed(now);
        let (mut e, mut server, invite, conversation) =
            join_meeting_at(e, server, PRESENTER_ROSTER, "", now);
        let send = |e: &mut Engine<Counter>| {
            e.command(
                Command::E2eeSend {
                    conversation,
                    data: b"stroke".to_vec(),
                    to: vec![],
                },
                now,
            )
        };
        // Not in the group yet: told, nothing sent.
        let out = send(&mut e);
        assert!(ds_sent(&out).is_empty());
        assert!(events(&out).iter().any(|ev| matches!(ev, Event::Notice(_))));
        let created = e.on_message(
            &ds_info(&mut server, &invite, 10, DsMessage::Create.encode()),
            now,
        );
        let created = find(&created, "INFO");
        e.on_message(&answer(&mut server, &created, 200, None, "", &[]), now);
        let out = send(&mut e);
        let [DsMessage::Application { to, message, .. }] = &ds_sent(&out)[..] else {
            panic!("{out:?}")
        };
        assert!(to.is_empty());
        // The plain data is nowhere in the message.
        assert!(!message.windows(6).any(|w| w == b"stroke"));
        // The focus refuses it for now (its allowance): the group stays, and the same
        // message goes again after a second, two, four, eight and sixteen, then it is lost.
        let mut info = find(&out, "INFO");
        let mut at = now;
        // RFC 3261 §21.5.4: content sent during the pause waits behind it.
        let out = e.on_message(
            &answer(&mut server, &info, 503, None, "", &[("Retry-After", "1")]),
            at,
        );
        assert!(events(&out).is_empty());
        assert!(ds_sent(&send(&mut e)).is_empty());
        assert!(sends(&e.on_tick(at)).is_empty());
        let again = e.on_tick(at + 1);
        let resent: Vec<Message> = sends(&again)
            .into_iter()
            .filter(|m| m.method() == Some("INFO"))
            .collect();
        assert_eq!(resent.len(), 2, "the refused one and the one that waited");
        assert_eq!(resent[0].body, info.body);
        // The one that waited goes through; the first is refused again, five times in all.
        e.on_message(&answer(&mut server, &resent[1], 200, None, "", &[]), at + 1);
        info = resent[0].clone();
        // (Within the 32 seconds the meeting's own unanswered join waits.)
        at += 1;
        for wait in [2, 4, 8, 16] {
            let out = e.on_message(
                &answer(&mut server, &info, 503, None, "", &[("Retry-After", "1")]),
                at,
            );
            assert!(events(&out).is_empty(), "{out:?}");
            assert!(e.conference_e2ee(conversation));
            assert!(sends(&e.on_tick(at + wait - 1)).is_empty());
            at += wait;
            let again = e.on_tick(at);
            let next = find(&again, "INFO");
            assert_eq!(next.body, info.body);
            info = next;
        }
        let out = e.on_message(&answer(&mut server, &info, 503, None, "", &[]), at);
        assert!(events(&out).iter().any(|ev| matches!(ev, Event::Notice(_))));
        assert!(!events(&out)
            .iter()
            .any(|ev| matches!(ev, Event::E2ee { .. })));
        // Refused otherwise: lost at once, the group stays.
        let out = send(&mut e);
        let info = find(&out, "INFO");
        let out = e.on_message(&answer(&mut server, &info, 403, None, "", &[]), at);
        assert!(events(&out).iter().any(|ev| matches!(ev, Event::Notice(_))));
        assert!(e.conference_e2ee(conversation));
    }

    #[test]
    fn a_full_group_is_told_and_a_plain_meeting_stays_plain() {
        // No setup: the meeting takes no delivery-service messages.
        let (mut e, mut server, invite, _) = joined_meeting(PRESENTER_ROSTER);
        let out = e.on_message(
            &ds_info(&mut server, &invite, 10, DsMessage::Create.encode()),
            NOW,
        );
        assert_eq!(sends(&out)[0].status_code(), Some(488));
    }
}

/// RFC 3326 §2: the SIP cause of a BYE's Reason (a lost media node of a CommSCraft Core:
/// 503); other protocols and bad values count as none.
#[test]
fn the_sip_cause_of_a_bye() {
    let with = |values: &[&str]| {
        let mut m = Message::request("BYE", "sip:alice@contoso.com");
        for v in values {
            m.push_header("Reason", v);
        }
        crate::call::bye_cause(&m)
    };
    assert_eq!(with(&["SIP;cause=503;text=\"media node lost\""]), Some(503));
    assert_eq!(with(&["sip ; cause = 503"]), Some(503));
    assert_eq!(with(&["Q.850;cause=16", "SIP;cause=486"]), Some(486));
    assert_eq!(with(&["Q.850;cause=16, SIP;cause=503"]), Some(503));
    assert_eq!(with(&["SIP;text=\"a, b\";cause=503"]), Some(503));
    for none in [
        &[][..],
        &["Q.850;cause=16"],
        &["SIP;text=\"bye\""],
        &["SIP;cause=200"],
        &["SIP;cause=x"],
        &["SIP;cause=99999"],
    ] {
        assert_eq!(with(none), None, "{none:?}");
    }
}

/// The A/V MCU's audio call of `conversation`, answered: (call, the INVITE).
fn answered_meeting_audio(
    e: &mut Engine<Counter>,
    server: &mut Server,
    conversation: ConversationId,
) -> (CallId, Message) {
    let out = e.command(
        Command::JoinConferenceAudio {
            conversation,
            local: Box::new(media_local(40000, 7)),
            policy: commscraft_sdp::Encryption::Required,
            language: None,
        },
        NOW,
    );
    let invite = find(&out, "INVITE");
    let call = events(&out)
        .iter()
        .find_map(|ev| match ev {
            Event::ConferenceAudio { call, .. } => Some(*call),
            _ => None,
        })
        .expect("conference audio call");
    let key = commscraft_sdp::Key::new(2, [9; 30]).attribute();
    let (tag, rest) = key.split_once(' ').unwrap();
    let mcu = format!(
        "v=0\r\no=- 0 0 IN IP4 198.51.100.9\r\ns=session\r\nc=IN IP4 198.51.100.9\r\nt=0 0\r\nm=audio 7000 RTP/SAVP 9\r\na=cryptoscale:{tag} server {rest}\r\na=rtcp:7001\r\na=rtpmap:9 G722/8000\r\n"
    );
    let out = e.on_message(
        &answer(server, &invite, 200, Some("application/sdp"), &mcu, &[]),
        NOW,
    );
    assert!(events(&out)
        .iter()
        .any(|ev| matches!(ev, Event::CallAnswered { .. })));
    (call, invite)
}

/// A BYE with `Reason: SIP;cause=503` (RFC 3326 §2) for a joined meeting's audio: the media
/// server was lost, the meeting's media is joined again; at most once a minute, and never
/// for an ordinary hang-up or a refused join.
#[test]
fn a_lost_media_server_is_reported_once_a_minute() {
    let (mut e, mut server, _, conversation) = joined_meeting(PRESENTER_ROSTER);
    let lost = |out: &[Output]| {
        events(out).iter().find_map(|ev| match ev {
            Event::ConferenceMediaLost { conversation, call } => Some((*conversation, *call)),
            _ => None,
        })
    };
    let ended = |out: &[Output]| {
        events(out).iter().find_map(|ev| match ev {
            Event::CallEnded { call, status } => Some((*call, *status)),
            _ => None,
        })
    };
    let bye = |server: &mut Server, invite: &Message, reason: Option<&str>| {
        let extra: Vec<(&str, &str)> = reason.map(|r| ("Reason", r)).into_iter().collect();
        peer_request(server, invite, "BYE", 2, None, "", &extra)
    };
    let (call, invite) = answered_meeting_audio(&mut e, &mut server, conversation);
    let out = e.on_message(
        &bye(
            &mut server,
            &invite,
            Some("SIP;cause=503;text=\"media node lost\""),
        ),
        NOW,
    );
    assert_eq!(lost(&out), Some((conversation, call)));
    // The call itself ends as a hang-up: status 0, not the cause.
    assert_eq!(ended(&out), Some((call, 0)));
    // Again within the minute: no second report, the meeting's audio just ends.
    let (call2, invite2) = answered_meeting_audio(&mut e, &mut server, conversation);
    let out = e.on_message(
        &bye(&mut server, &invite2, Some("SIP;cause=503")),
        NOW + MEDIA_LOST_GAP - 1,
    );
    assert_eq!((lost(&out), ended(&out)), (None, Some((call2, 0))));
    // An ordinary hang-up of the MCU is no loss.
    let (_, invite3) = answered_meeting_audio(&mut e, &mut server, conversation);
    let out = e.on_message(&bye(&mut server, &invite3, None), NOW + MEDIA_LOST_GAP);
    assert_eq!(lost(&out), None);
    // A join the MCU refuses with 503 ends the call with 503, without a report.
    let out = e.command(
        Command::JoinConferenceAudio {
            conversation,
            local: Box::new(media_local(40000, 7)),
            policy: commscraft_sdp::Encryption::Required,
            language: None,
        },
        NOW + MEDIA_LOST_GAP,
    );
    let invite4 = find(&out, "INVITE");
    let out = e.on_message(
        &answer(&mut server, &invite4, 503, None, "", &[]),
        NOW + MEDIA_LOST_GAP,
    );
    assert_eq!(lost(&out), None);
    assert!(matches!(ended(&out), Some((_, 503))));
}
