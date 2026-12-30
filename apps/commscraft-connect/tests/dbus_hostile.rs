//! Hostile D-Bus input against both zbus versions in Cargo.lock (SR-76).
//!
//! The session bus carries messages from any local program, so one message must not cut
//! CommSCraft off from it. Regression tests of RUSTSEC-2026-0724 (a header field with an unknown
//! code ended the connection; zbus 5 also at an unknown flag) and RUSTSEC-2026-0740 (the peer of
//! a peer-to-peer connection could end it with a message of an unknown type). The D-Bus
//! specification requires all three to be ignored (D-Bus Specification, "Message Format":
//! unknown header fields and flags are ignored; "Message Types": a message of an unknown type is
//! ignored).
//!
//! Each zbus version runs as a peer-to-peer server on one end of a socket pair. The other end is
//! a hand-written client: the ANONYMOUS handshake, the hostile message, then a valid one, then
//! it closes. The test passes only if the valid one still arrives.
#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::panic)] // a test: a failed step is a failed test

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;

use futures_lite::StreamExt;

/// The D-Bus message type of a method call.
const METHOD_CALL: u8 = 1;
/// A message type the specification does not define.
const UNKNOWN_TYPE: u8 = 9;
/// The flag NO_REPLY_EXPECTED, so the server need not answer.
const NO_REPLY: u8 = 0x1;
/// A flag the specification does not define.
const UNKNOWN_FLAG: u8 = 0x80;
/// A header field code the specification does not define.
const UNKNOWN_FIELD: u8 = 200;

/// Pads `buf` with zeros to a multiple of `align`.
fn pad(buf: &mut Vec<u8>, align: usize) {
    while !buf.len().is_multiple_of(align) {
        buf.push(0);
    }
}

/// Appends a header field (a `(yv)` struct) holding a string or an object path.
fn string_field(fields: &mut Vec<u8>, code: u8, sig: u8, value: &str) {
    pad(fields, 8);
    fields.extend_from_slice(&[code, 1, sig, 0]);
    fields.extend_from_slice(&u32::try_from(value.len()).expect("short").to_le_bytes());
    fields.extend_from_slice(value.as_bytes());
    fields.push(0);
}

/// A little-endian message without a body: path `/`, the given member and, if asked, a header
/// field with an unknown code holding a `u`.
fn message(kind: u8, flags: u8, serial: u32, member: &str, unknown_field: bool) -> Vec<u8> {
    // The header fields start at byte 16, a multiple of 8, so aligning within `fields` is
    // aligning within the message.
    let mut fields = Vec::new();
    string_field(&mut fields, 1, b'o', "/");
    string_field(&mut fields, 3, b's', member);
    if unknown_field {
        pad(&mut fields, 8);
        fields.extend_from_slice(&[UNKNOWN_FIELD, 1, b'u', 0]);
        fields.extend_from_slice(&7u32.to_le_bytes());
    }
    let mut msg = vec![b'l', kind, flags, 1];
    msg.extend_from_slice(&0u32.to_le_bytes());
    msg.extend_from_slice(&serial.to_le_bytes());
    msg.extend_from_slice(&u32::try_from(fields.len()).expect("short").to_le_bytes());
    msg.extend_from_slice(&fields);
    pad(&mut msg, 8);
    msg
}

/// The client end: handshake, `hostile`, a valid call to `Valid`, then it closes, so the
/// server's stream ends either way.
fn client(stream: UnixStream, hostile: Vec<u8>) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut writer = stream.try_clone().expect("clone");
        let mut reader = BufReader::new(stream);
        // ANONYMOUS with its trace ("test", hex) as the initial response.
        writer
            .write_all(b"\0AUTH ANONYMOUS 74657374\r\n")
            .expect("auth");
        let mut line = String::new();
        reader.read_line(&mut line).expect("answer");
        assert!(line.starts_with("OK "), "handshake answer: {line:?}");
        writer.write_all(b"BEGIN\r\n").expect("begin");
        writer.write_all(&hostile).expect("hostile");
        let valid = message(METHOD_CALL, NO_REPLY, 2, "Valid", false);
        writer.write_all(&valid).expect("valid");
    })
}

/// The members of the messages zbus 6 delivers after `hostile`, until the client closes.
fn members_zbus6(hostile: Vec<u8>) -> Vec<String> {
    let (server, peer) = UnixStream::pair().expect("socket pair");
    let client = client(peer, hostile);
    let members = futures_lite::future::block_on(async {
        let mut stream = zbus::connection::Builder::unix_stream(server)
            .server(zbus::Guid::generate())
            .p2p()
            .auth_mechanism(zbus::conn::AuthMechanism::Anonymous)
            .build_message_stream()
            .await
            .expect("handshake");
        let mut members = Vec::new();
        while let Some(Ok(msg)) = stream.next().await {
            if let Some(m) = msg.header().member() {
                members.push(m.to_string());
            }
        }
        members
    });
    client.join().expect("client");
    members
}

/// The members of the messages zbus 5 delivers after `hostile`, until the client closes.
fn members_zbus5(hostile: Vec<u8>) -> Vec<String> {
    let (server, peer) = UnixStream::pair().expect("socket pair");
    let client = client(peer, hostile);
    let members = futures_lite::future::block_on(async {
        let conn = zbus5::connection::Builder::async_io_unix_stream(server)
            .server(zbus5::Guid::generate())
            .expect("server")
            .p2p()
            .auth_mechanism(zbus5::AuthMechanism::Anonymous)
            .build()
            .await
            .expect("handshake");
        let mut stream = zbus5::MessageStream::from(&conn);
        drop(conn);
        let mut members = Vec::new();
        while let Some(Ok(msg)) = stream.next().await {
            if let Some(m) = msg.header().member() {
                members.push(m.to_string());
            }
        }
        members
    });
    client.join().expect("client");
    members
}

#[test]
fn zbus6_skips_an_unknown_header_field() {
    let members = members_zbus6(message(METHOD_CALL, NO_REPLY, 1, "Hostile", true));
    assert!(members.iter().any(|m| m == "Valid"), "{members:?}");
}

#[test]
fn zbus5_skips_an_unknown_header_field() {
    let members = members_zbus5(message(METHOD_CALL, NO_REPLY, 1, "Hostile", true));
    assert!(members.iter().any(|m| m == "Valid"), "{members:?}");
}

#[test]
fn zbus5_drops_an_unknown_flag() {
    let flags = NO_REPLY | UNKNOWN_FLAG;
    let members = members_zbus5(message(METHOD_CALL, flags, 1, "Hostile", false));
    assert!(members.iter().any(|m| m == "Valid"), "{members:?}");
}

#[test]
fn zbus6_ignores_a_message_of_an_unknown_type() {
    let members = members_zbus6(message(UNKNOWN_TYPE, NO_REPLY, 1, "Hostile", false));
    assert_eq!(members, ["Valid"]);
}

#[test]
fn zbus5_ignores_a_message_of_an_unknown_type() {
    let members = members_zbus5(message(UNKNOWN_TYPE, NO_REPLY, 1, "Hostile", false));
    assert_eq!(members, ["Valid"]);
}
