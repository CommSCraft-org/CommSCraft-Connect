//! MS-PSOM from the web conferencing server: frames, records, operations, the value encodings,
//! the annotation texts – and the client's state machine fed a server's byte stream.
//! The first byte picks whether the client is first brought to the connected state (signature
//! and a full versioning, so the stream reaches the meeting messages) and how the stream is cut
//! into reads.
#![no_main]
use commscraft_psom::client::{Client, SIGNATURE};
use commscraft_psom::iface::{self, INTERFACES};
use commscraft_psom::wire::{Op, Record};
use commscraft_psom::{encode_generic_int, encode_string};
use std::sync::OnceLock;

/// One server call on channel 0 as a record.
fn call(method: u8, params: Vec<u8>, out: &mut Vec<u8>) -> Option<()> {
    let op = Op::Call {
        proxy: 0,
        method,
        params,
    }
    .encode()
    .ok()?;
    out.extend(Record::Rpc(op).encode().ok()?);
    Some(())
}

/// The server's side of versioning: version, an addProtocol per interface, doneProtocols.
fn versioning() -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut p = Vec::new();
    encode_generic_int(iface::CONNMGR_SERVER_HASH, &mut p);
    call(1, p, &mut out)?;
    for i in INTERFACES {
        let mut p = Vec::new();
        encode_string(i.name, &mut p).ok()?;
        let n = i64::try_from(i.versions.len()).ok()?;
        encode_generic_int(n, &mut p);
        for v in i.versions {
            encode_generic_int(i64::from(v.version), &mut p);
        }
        encode_generic_int(n, &mut p);
        for v in i.versions {
            encode_generic_int(v.sum(), &mut p);
        }
        call(2, p, &mut out)?;
    }
    call(3, Vec::new(), &mut out)?;
    Some(out)
}

static VERSIONING: OnceLock<Option<Vec<u8>>> = OnceLock::new();

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = commscraft_psom::RpcCall::decode(data);
    let _ = Record::decode(data);
    let _ = Op::decode(data);
    let _ = commscraft_psom::decode_generic_int(data);
    let _ = commscraft_psom::decode_string(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = commscraft_psom::annotation::parse_anchor(text);
        let _ = commscraft_psom::annotation::parse_points(text);
        let _ = commscraft_psom::annotation::color_of(text);
        let _ = iface::extended_kind(text);
    }

    let Some((&mode, stream)) = data.split_first() else {
        return;
    };
    let Ok((mut client, _)) = Client::new("fuzz", 0) else {
        return;
    };
    if mode & 1 == 1 {
        let Some(v) = VERSIONING.get_or_init(versioning) else {
            return;
        };
        if client.on_bytes(&SIGNATURE, 0).is_err() || client.on_bytes(v, 0).is_err() {
            return;
        }
        client.take_output();
    }
    // Reads of 1 to 128 bytes, as TLS records may cut the stream anywhere.
    let read = usize::from(mode >> 1) + 1;
    for (n, part) in stream.chunks(read).enumerate() {
        let now = u64::try_from(n).unwrap_or(u64::MAX).saturating_mul(50);
        if client.on_bytes(part, now).is_err() {
            break;
        }
        client.take_output();
    }
});
