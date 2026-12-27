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
| `src/message/fields.rs` | The field code is read as a byte. Codes 1–9 are read as before; a field with an unknown code is skipped after its value was read in full as a variant (so it must still be well-formed); code 0, which is not valid, stays an error |
| `src/message/header.rs` | The flags byte of the primary header drops the flags zbus does not know (`BitFlags::from_bits_truncate`) instead of refusing the message |
| `src/message/mod.rs` | Regression tests `unknown_header_parts`: a field with an unknown code (plain and nested value) is skipped, code 0 is refused, unknown flags are dropped, known messages read as before. Without the two changes above the first three fail |
| `Cargo.toml` | The example, test and benchmark targets removed (their files are not carried) |
| `Cargo.lock` | Locks the unit tests' dependencies, so CI runs them with `--locked` |

## Checking it

```sh
cargo test --locked --manifest-path vendor/zbus/Cargo.toml --lib
```
