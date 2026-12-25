# dimpl 0.9.0 with a CommSCraft patch: hybrid post-quantum key exchange

This directory is the published `dimpl` crate, version 0.9.0, from crates.io
(<https://github.com/algesten/dimpl>, Martin Algesten), a Sans-IO DTLS 1.2/1.3 implementation.
dimpl is dual-licensed under MIT or Apache-2.0, as CommSCraft is; the notices are in
[`LICENSE-MIT.txt`](LICENSE-MIT.txt) and [`LICENSE-APACHE.txt`](LICENSE-APACHE.txt).

It is a workspace member under the package name `commscraft-dimpl` (library name `dimpl`) and
reaches `call-media` as a path dependency, not through `[patch.crates-io]`: a patch only acts in
this workspace, while the CommSCraft Core takes `call-media` from git and must get the same
DTLS code. The upstream tests of DTLS 1.3 run with it (`tests/dtls13`); the wolfSSL interop
cases and the RustCrypto backend are left out.

## Why

dimpl 0.9.0 has no ML-KEM key exchange, and its interface lets the server create its key share
before it reads the client's, which a KEM cannot do (the ciphertext needs the client's
encapsulation key). DTLS-SRTP between CommSCraft clients was therefore keyed by classical ECDHE
only. The owner's rule is the strongest post-quantum protection we can get
([`docs/security.md`](../../docs/security.md), SR-97).

## What is changed

Every change is marked `CommSCraft patch` in the code.

| Where | Change |
|---|---|
| `src/types.rs` | `NamedGroup::SecP256r1MLKEM768` (0x11EB), `X25519MLKEM768` (0x11EC), `SecP384r1MLKEM1024` (0x11ED) and `is_hybrid()`; the supported list leads with them |
| `src/crypto/provider.rs` | `SupportedKxGroup::encapsulate`: the server's share and the shared secret from the client's share. The default is the ECDHE order, so the classical groups behave as before |
| `src/crypto/aws_lc_rs/kx_group.rs` | The three hybrid groups on aws-lc-rs (`kem::ML_KEM_768`, `ML_KEM_1024`, ECDH P-256, P-384, X25519), strongest first in the default list |
| `src/dtls13/server.rs` | The server calls `encapsulate`. When both sides support a hybrid group and the client sent only a classical share, it asks once for the strongest common hybrid (HelloRetryRequest, RFC 8446 §4.1.4) |
| `src/dtls12/*` | Hybrid groups are never offered or chosen in DTLS 1.2 (its ServerKeyExchange carries an ECDH point) |
| `src/crypto/validation/mod.rs` | The hybrids pass the provider filter; the provider self-test uses the client/server order (`start_exchange`, `encapsulate`, `complete`) |
| `src/dtls13/engine.rs` | 32 saved records per flight (was 12; overflow is an error, not a panic); a retransmitted handshake fragment with a different total length replaces the stored one, so a damaged fragment of a fragmented ClientHello no longer blocks the handshake; the negotiated group is kept |
| `src/lib.rs`, `src/dtls13/client.rs` | `Dtls::kx_group()`: the negotiated group, for the call's figures |
| `src/config.rs` | `max_queue_tx` 32 by default (was 10): the fragmented hybrid shares at small MTUs |
| `src/certificate.rs` | Self-signed certificates on P-384 with SHA-384 (was P-256): CCN-STIC 807 §4 keeps a protocol with classical authentication "Recommended" only with EC keys of at least 384 bits; BSI TR-02102-2 Table 11 recommends `ecdsa_secp384r1_sha384` |
| `src/dtls12/engine.rs`, `src/dtls13/engine.rs` | A full queue logs the count only, never the queued records (SR-10: nothing of the records reaches a log; CommSCraft installs no `log` backend anyway) |
| `src/lib.rs` | One `needless_bool` rewritten for the workspace's clippy |
| `src/dtls12/message/id.rs`, `src/dtls13/message/id.rs` | `try_from_instead_of_from_str` allowed on the `TryFrom<&str>` impls (Clippy 1.101); the upstream API stays |
| removed | The RustCrypto backend (`src/crypto/rust_crypto`, the `rust-crypto` feature) |

## The hybrid groups (draft-ietf-tls-ecdhe-mlkem-03)

| Group | Client share | Server share | Shared secret |
|---|---|---|---|
| SecP384r1MLKEM1024 | P-384 point (97) ‖ ML-KEM-1024 key (1568) | point (97) ‖ ciphertext (1568) | ECDH (48) ‖ ML-KEM (32) |
| SecP256r1MLKEM768 | P-256 point (65) ‖ ML-KEM-768 key (1184) | point (65) ‖ ciphertext (1088) | ECDH (32) ‖ ML-KEM (32) |
| X25519MLKEM768 | ML-KEM-768 key (1184) ‖ X25519 (32) | ciphertext (1088) ‖ X25519 (32) | ML-KEM (32) ‖ X25519 (32) |

The shares and secrets have exactly these lengths (§4.1–4.3); any other length fails. The server
checks the client's encapsulation key as FIPS 203 §7.2 requires (every 12-bit coefficient below
q = 3329), and the ECDH parts are checked as RFC 8446 §4.2.8.2 and RFC 7748 §6.1 say. All three
groups are registered "DTLS-OK" in the draft's IANA section. The order follows BSI TR-02102-2
§3.4.2, which intends to recommend SecP256r1MLKEM768 and SecP384r1MLKEM1024 (not X25519MLKEM768)
once their RFC is published.

## Tests

`src/crypto/aws_lc_rs/kx_group.rs` (lengths, order of the parts, agreement, FIPS 203 check,
wrong lengths, invalid points, default order) and `tests/dtls13/hybrid.rs` (a handshake per
group with the same SRTP keys on both sides and the shares' lengths on the wire, the default at
MTU 1150 with a fragmented ClientHello, the HelloRetryRequest towards the hybrid, a classical
peer, reversed packets, a corrupted and a lost fragment). Upstream tests that read one
ClientHello packet or rely on compact flights use the classical groups (`CLASSICAL` in
`tests/dtls13/common.rs`).

## Known gaps

- The upstream code keeps its own `unwrap`, `expect`, `panic!` and `unreachable!` (about 175
  places outside tests), as it had as a crates.io dependency; the patched code adds none.
  Reducing them is open.
- No published test vectors exist for the hybrid DTLS handshake; the ML-KEM and ECDH primitives
  are aws-lc-rs's. A handshake against a second implementation is open.

## Updating

Take the new dimpl release, apply the changes above again (search for `CommSCraft patch`), run
`cargo nextest run -p commscraft-dimpl` and the `call-media` DTLS tests.
