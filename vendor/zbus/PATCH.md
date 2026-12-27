# zbus 5.19.0 with a CommSCraft patch: the fix of RUSTSEC-2026-0724

This directory is the published `zbus` crate, version 5.19.0, from crates.io
(<https://github.com/z-galaxy/zbus>), used through `[patch.crates-io]` in the workspace's
`Cargo.toml`. zbus is licensed under MIT, as CommSCraft is (MIT or Apache-2.0); the notice is in
[`LICENSE`](LICENSE). The upstream examples, integration tests and benchmarks are left out
(they need a running bus); the unit tests in `src` are carried and run in CI.

## Why

RUSTSEC-2026-0724 (GHSA-pw6x-mf6v-82h4, published 2026-12-26): zbus before 6.9.0 stops reading
from a connection when a message's header carries a field whose code it does not know, and
versions before 6.0 also at a header flag it does not know. The D-Bus specification requires both
to be ignored. One message from any peer on the bus can thus cut the program off from it
(denial of service; CVSS 3.1 AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H).

The fix exists only in zbus 6.9.0. In CommSCraft Connect zbus 5 comes in only through the screen
reader bridge (eframe's `accesskit` feature: `accesskit_unix`, `atspi`), and the newest releases
of both still use zbus 5. Without the patch a local program could silence the screen reader's
view of CommSCraft with one message. Everything else (keyring, portals, idle time) uses zbus 6,
which is the published 6.9.0. Remove this directory when `accesskit_unix` moves to zbus 6.

## What is changed

Every change is marked `CommSCraft patch` in the code. The upstream fix (z-galaxy/zbus pull
request 2251) rewrote the header parser of zbus 6; zbus 5 reads the header with serde, so the
same behaviour is carried back in its own terms.

| Where | Change |
|---|---|
| `src/message/fields.rs` | Each header field is read as `FieldEntry`: the code as a byte; code 0, which is not valid, is an error. A field with an unknown code is passed over with `IgnoredAny`, so nothing is built for it, however large. A known field is read only with the signature the specification gives it (`o`, `s`, `u`, `g`) and straight into its type instead of a generic `Value`, so a wrong type is refused before its contents are read |
| `src/message/header.rs` | The flags byte of the primary header drops the flags zbus does not know (`BitFlags::from_bits_truncate`) instead of refusing the message |
| `src/connection/socket/mod.rs` | `ReadHalf::receive_message` frames a message from the fixed fields of its first 16 bytes alone (endianness, body length, header fields length), not by parsing the primary header. Once framed, a signal, method call or message of an unknown type that the parser refuses drops only that message and the next one is read: a header it cannot read (this also covers a skipped field that zvariant cannot pass over, such as a file descriptor index without a descriptor) or a size above the 128 MiB limit (its bytes are read and thrown away 64 KiB at a time, never held). Any peer on the bus can send those. As before the patch, the connection still ends: on errors of the stream itself (I/O, an endianness byte other than `l` or `B`), where the framing is lost; on a refused reply (method return or error), so the call waiting for it fails instead of waiting for ever – a reply is delivered only from the peer called (inference: the bus daemons' default policy delivers requested replies only); and while descriptors received with the handshake are pending, which only the other end of the connection can send. In that last path a descriptor count above those received is refused instead of a panic |
| `src/message/header.rs` (`PrimaryHeader::read`) | No longer used by the socket reader; kept, marked `allow(dead_code)` |
| `src/message/mod.rs`, `src/connection/socket/mod.rs` | Regression tests `unknown_header_parts` and `unreadable_message_tests` (below) |
| `Cargo.toml` | The example, test and benchmark targets removed (their files are not carried) |
| `Cargo.lock` | Locks the unit tests' dependencies, so CI runs them with `--locked` |

Tests, and which of them fail without the patch (checked on a copy with all of it taken out):

| Test | Without the change |
|---|---|
| `an_unknown_field_is_skipped`, `an_unknown_field_with_a_nested_value_is_skipped`, `an_unknown_field_of_a_dictionary_is_skipped`, `a_large_unknown_field_is_passed_over`, `unknown_flags_are_dropped` | fail |
| `an_unreadable_message_is_dropped_and_the_next_one_read`, `a_message_of_an_unknown_type_is_dropped`, `a_message_above_the_limit_is_dropped` | fail (the connection ends at the first unreadable message) |
| `field_code_zero_is_refused`, `a_known_field_of_the_wrong_type_is_refused`, `a_broken_stream_still_ends_the_connection`, `an_unreadable_reply_ends_the_connection`, `with_descriptors_from_the_handshake_an_unreadable_message_ends_the_connection`, `known_messages_read_as_before` | pass: they pin what must stay refused or unchanged |

That nothing is built for a skipped field follows from `IgnoredAny`; no test measures it.

## Checking it

```sh
dbus-run-session -- cargo test --locked --manifest-path vendor/zbus/Cargo.toml --lib
```

Some of zbus's own unit tests connect to a session bus, so CI starts a private one with
`dbus-run-session`.
