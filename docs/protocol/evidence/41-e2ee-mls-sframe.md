# Evidence: end-to-end encrypted conferences – the post-quantum MLS suite and SFrame

Status: 2026-12-23. Building blocks 1 and 2 of end-to-end encrypted media between CommSCraft
Connect clients: an MLS cipher suite whose key exchange and authentication are hybrid
post-quantum (crate `commscraft-mls-suite`), and SFrame (RFC 9605) keyed by that MLS group
(crate `commscraft-sframe`). The delivery of MLS messages and the media path follow; until then
nothing in the client uses either.

Sources: RFC 9420 (MLS), RFC 9180 (HPKE), draft-ietf-hpke-hpke-06, draft-ietf-hpke-pq-05,
draft-irtf-cfrg-hybrid-kems-12, draft-irtf-cfrg-concrete-hybrid-kems-04,
draft-ietf-mls-pq-ciphersuites-09, draft-ietf-avtcore-rtp-sframe-03, RFC 9626 (Video Frame Marking, Experimental), RFC 8285, draft-ietf-lamps-pq-composite-sigs-19 (approved, with the
RFC Editor; no RFC number yet), RFC 9605 (SFrame), FIPS 203, FIPS 204, NIST SP 800-227 (September 2025), NIST SP
800-56C Rev. 2, BSI TR-02102-1 (2026-01), CCN-STIC 807 (November 2026). The drafts are listed in
[`../sources-ietf.tsv`](../sources-ietf.tsv).

| ID | Requirement | Evidence |
|---|---|---|
| E2-01 | Cipher suite values 0xF000–0xFFFF are "Reserved for Private Use"; 0x?A?A values are GREASE | RFC 9420 §17.1 (registry table) and §13.5 |
| E2-02 | The hybrid suite `MLS_192_MLKEM1024P384_AES256GCM_SHA384_P384` (0x0014) uses KEM 0x0051, HKDF-SHA384, AES-256-GCM, SHA-384 and ECDSA P-384; with a classical signature, post-quantum confidentiality holds only against passive attackers | draft-ietf-mls-pq-ciphersuites-09 §3, §7.1 |
| E2-03 | MLKEM1024-P384: seed 32 bytes, SHAKE-256 expands it to the ML-KEM seed (64 bytes) and the P-384 scalar seed (48 bytes, refused when 0 or not below the order); `ek = ek_PQ ‖ ek_T` (1568 + 97 bytes, P-384 uncompressed), `ct = ct_PQ ‖ ct_T`; the P-384 secret is the X coordinate | draft-irtf-cfrg-concrete-hybrid-kems-04 §3.1.1, §3.2.1, §4.3; draft-irtf-cfrg-hybrid-kems-12 §5.5 |
| E2-04 | Hybrid key agreement recommended; key material combined only with CatKDF or with KeyCombine of SP 800-227 §4.6.1 (9) and §4.6.2 equation (15), its H realised by a KDF of the guideline or KMAC; KDFs: Two-Step KDF (SP 800-56C §5) and HKDF | BSI TR-02102-1 §2.2, Table 2.1; Appendix B.1.1, Table B.1 |
| E2-05 | `KeyCombine(K1, K2, c1, c2, ek1, ek2, p) := H(K1, K2, c1, c2, ek1, ek2, domain_sep)`; key combiners from SP 800-56C key derivation over `Z = (S1, S2)` with FixedInfo approved when one secret comes from an approved KEM; two-step derivation extracts from all secrets | NIST SP 800-227 §4.6.1, §4.6.2 (equations 13–15) |
| E2-06 | Authorised key combiners: the NIST KEM combiners of SP 800-227 §4.6, CatKDF, CasKDF; hybridisation combines a PQC with a classical mechanism by an authorised combiner | CCN-STIC 807 §3.1 b), §3.12, Table 3-16 |
| E2-07 | ML-KEM-1024 and ML-DSA (categories III and V) are "R" (recommended); a hybrid signature may concatenate the signatures, valid if and only if all verify | CCN-STIC 807 §3.6 (ML-KEM), §3.7 and Table 3-10 |
| E2-08 | A PQ signature only together with a classical one, preferably by concatenation, valid only if all are valid; key material dedicated to the hybrid; ML-DSA-65 and ML-DSA-87 in the "hedged" variant, the pure version preferred | BSI TR-02102-1 §5.3.4, §5.3.4.2, Table 5.7, Remark 5.10 |
| E2-09 | Composite `id-MLDSA87-ECDSA-P384-SHA512`: `M' = "CompositeAlgorithmSignatures2025" ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M)`, label `COMPSIG-MLDSA87-ECDSA-P384-SHA512`; ML-DSA-87 signs `M'` with the label as its context, ECDSA P-384 with SHA-384 signs `M'`; valid only if both verify; public key `mldsaPK ‖ tradPK` (uncompressed point), private key `seed ‖ ECPrivateKey` (RFC 5915, without `publicKey`), signature `mldsaSig ‖ Ecdsa-Sig-Value` | draft-ietf-lamps-pq-composite-sigs-19 §2.2, §3.2, §3.3, §4, §6 |
| E2-10 | HPKE for hybrid KEMs: `DeriveKeyPair(ikm) = KEM.DeriveKeyPair(SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 32))`, keys serialised as they are, `suite_id = "KEM" ‖ I2OSP(kem_id, 2)`; `LabeledDerive(ikm, label, context, L) = Derive(ikm ‖ "HPKE-v1" ‖ suite_id ‖ lengthPrefixed(label) ‖ I2OSP(L, 2) ‖ context, L)` | draft-ietf-hpke-pq-05 §4; draft-ietf-hpke-hpke-06 §4.4 |
| E2-11 | The HPKE KEM registry lists no private-use range (inference from the registry tables) | RFC 9180 §7.1, §11.1; draft-ietf-hpke-hpke-06 §7.1, §11.2 |
| E2-12 | SFrame header: config byte `X K Y C`; values 0–7 in K or C, larger ones "with the minimum number of bytes required" after it, KID first; each (KID, CTR) used for exactly one encryption | RFC 9605 §4.3 |
| E2-13 | `sframe_secret = HKDF-Extract("", base_key)`; key and salt by HKDF-Expand with the labels `"SFrame 1.0 Secret key " ‖ KID ‖ cipher_suite` and `"SFrame 1.0 Secret salt " ‖ KID ‖ cipher_suite` (KID 8 bytes, suite 2 bytes, big-endian); nonce = salt XOR CTR; AAD = header ‖ metadata | RFC 9605 §4.4.2, §4.4.3 |
| E2-14 | A base key is used by one sender only; each key marked for encryption or decryption, never both; a frame that fails for a reason other than a missing key MUST be discarded, in the same time as a valid one (SHOULD) | RFC 9605 §4.4.1, §4.4.4 |
| E2-15 | `AES_256_GCM_SHA512_128` = 0x0005: Nh 64, Nk 32, Nn 12, Nt 16; the AES-CTR suites have tags of 80, 64 and 32 bits | RFC 9605 §4.5, Table 1; §8.1, Table 2 |
| E2-16 | MLS keying: `base_key = MLS-Exporter("SFrame 1.0 Base Key", "", AEAD.Nk)` per epoch; `KID = (context << (S + E)) + (sender_index << E) + (epoch % (1 << E))`, S the smallest value with `group_size <= 1 << S`; an old epoch MUST be removed when a new one with the same low E bits comes | RFC 9605 §5.2, Figures 8 and 9 |
| E2-17 | Senders MUST refuse to encrypt twice with the same key and nonce; anti-replay at the receiver MAY follow RFC 3711 §3.3.2 with CTR as the counter; keys SHOULD change when members join or leave; no per-sender authentication; KID and CTR are not confidential | RFC 9605 §7.1–§7.4, §9.1, §9.3 |
| E2-18 | GCM: 96-bit IVs; a key changed after at most 2^32 calls of the authenticated encryption; deterministic IVs must provably never repeat over a key's life; tags of at least 96 bits, short GCM tags "dringend" advised against | BSI TR-02102-1 §3.1.2, §5.2 |
| E2-19 | GCM with AES-256 and HKDF (RFC 5869) are "R" | CCN-STIC 807 §3.8, Table 3-12; §3.9, Table 3-13 |
| E2-20 | The application's Authentication Service validates every new credential (KeyPackage for an Add, GroupInfo on joining, Add, Update, Commit with a new leaf credential, external senders): its presented identifiers belong to the leaf's `signature_key` and match the reference identifiers; a replacing credential must be a valid successor | RFC 9420 §5.3.1 |
| E2-21 | Credentials can expire or be revoked; all credentials in a group should be valid at all times; members SHOULD accept Updates and Commits of members with expired credentials if the new credential is valid | RFC 9420 §5.3.2 |
| E2-22 | Credential types 0xF000–0xFFFF are "Reserved for Private Use" | RFC 9420 §17.5 |
| E2-24 | RTP payload: first byte the descriptor `S E T` and five zero bits; S on the first, E on the last fragment of an SFrame ciphertext; T = 0 for a raw media frame, 1 for a packetized payload, the same in all fragments; SSRC, timestamp, marker and CSRCs as the media packetization's | draft-ietf-avtcore-rtp-sframe-03 §4, §5.1 |
| E2-25 | Depacketization: consecutive sequence numbers from an S to an E fragment, the same T bit and payload type, else the frame is discarded; metadata empty by default | draft-ietf-avtcore-rtp-sframe-03 §5.2, §5.3 |
| E2-26 | S, E, T and the payload type are not authenticated; a flipped T bit leads authentic data into the other processing; decoders must take decrypted data as hostile | draft-ietf-avtcore-rtp-sframe-03 §9.2, §9.3 |
| E2-27 | Streams sharing a key and KID with their own counters reuse nonces; without per-SSRC keys, each stream needs a distinct KID; SDP alone cannot enforce SFrame (the signalling operator may be the SFU operator); buffered fragments must be bounded | draft-ietf-avtcore-rtp-sframe-03 §9.5, §9.6, §9.7 |
| E2-28 | Conflicting commits for one epoch MUST be resolved by the application; generating a commit MUST NOT change the client's state; a welcome MUST NOT reach a joiner before its commit is accepted | RFC 9420 §14 |
| E2-29 | Credentials can expire; applications should keep all credentials of a group valid; a member whose credential expires (or will soon) should replace it by an Update or Commit | RFC 9420 §5.3.2 |
| E2-30 | HKDF is a recommended key derivation (Table B.1) | BSI TR-02102-1 §B.1.1 |
| E2-31 | Crypto keys protected throughout their life cycle: generation, transport, safekeeping, archive, destruction | ENS op.exp.10.1 |
| E2-32 | `a=sframe` at media level: media of the section SFrame in both directions; an offerer whose answer lacks it MUST NOT send, MUST NOT fall back to unencrypted RTP and MUST discard RTP received; a re-offer keeps it | draft-ietf-avtcore-rtp-sframe-03 §6 |
| E2-33 | Per-frame sending: the SFrame ciphertext of the media frame, marker and timestamp of the packetizer's output, origin raw (T = 0) | draft-ietf-avtcore-rtp-sframe-03 §5.1.1 |
| E2-34 | SFrame protects the payload only; RTP header, header extensions, CSRCs, descriptor and RTCP need hop-by-hop SRTP and Cryptex; the unit sees headers, sizes and audio levels | draft-ietf-avtcore-rtp-sframe-03 §9.1, §9.4 |
| E2-35 | SDP can be stripped of `a=sframe` by the signalling operator, often the SFU operator; applications that require end-to-end encryption enforce it by their own policy | draft-ietf-avtcore-rtp-sframe-03 §9.6 |
| E2-36 | Video Frame Marking, short form for non-scalable streams: one octet `S E I D 0 0 0 0` (start and end of a frame, independent frame such as an H.264 IDR, discardable frame), URI `urn:ietf:params:rtp-hdrext:framemarking`; most useful when the middlebox has no access to the media keys | RFC 9626 (Experimental) Abstract, §3.2, §3.4 |
| E2-37 | RTP switches are the SRTP peers of endpoints: they read encrypted header extensions but not end-to-end encrypted payloads; endpoints decide whether the frame marking is exposed beyond them (encrypted header extension, RFC 9335) | RFC 9626 §4 |
| E2-38 | The payload type is not authenticated and can be rewritten: receivers cannot expect that decrypted data matches the format the payload type names and handle it as robustly as data from the network | draft-ietf-avtcore-rtp-sframe-03 §9.3 |
| E2-39 | The same identifier MUST be used for the same offered extension in the answer | RFC 8285 §7 |
| E2-23 | Unauthorised participation MUST be prevented, at least by confidential access data, removal by moderators or waiting rooms with identification | MST VK.2.5.04 |
| E2-40 | PrivateMessage is signed and encrypted, PublicMessage only signed; applications MUST use PrivateMessage to encrypt application messages | RFC 9420 §6 |
| E2-41 | Content is authenticated by the sender's signature over FramedContentTBS, with the signature key of the sender's leaf | RFC 9420 §6.1 |
| E2-42 | Application messages MAY be padded against traffic analysis; the ciphertext length can leak the content | RFC 9420 §15.1 |
| E2-43 | 503: the server is temporarily overloaded; it MAY say in Retry-After when to retry; without Retry-After the client MUST act as on 500; a client SHOULD NOT send other requests to that server for the time Retry-After names; Retry-After in delta-seconds | RFC 3261 §21.5.4, p. 191; §20.33, p. 176 |
| E2-44 | The sender's leaf index is carried encrypted in the sender data; a leaf index names a member only within one epoch | RFC 9420 §6.3.2; §5.3.3 (leaf index per epoch) |
| E2-45 | GroupInfo carries the signer's leaf index and its signature; the joiner verifies it with that member's key | RFC 9420 §12.4.3; §12.4.3.1 |
| E2-46 | The AAD of a PrivateMessage's encryption holds group ID, epoch, content type and authenticated data | RFC 9420 §6.3.1 |

## Implementation (2026-12-23)

- `hybrid_kem` (E2-03 … E2-06): keys and ciphertexts as MLKEM1024-P384; the shared secret
  `HKDF-SHA384(salt = "", IKM = ss_PQ ‖ ss_T, info = ct_PQ ‖ ct_T ‖ ek_PQ ‖ ek_T ‖ label)`,
  32 bytes – KeyCombine (15) with the two-step derivation of E2-04/E2-05. **Inference:** this
  meets TR-02102-1 Table 2.1, SP 800-227 §4.6.2 and CCN-STIC 807 Table 3-16 at once; the draft's
  SHA3-256 combiner is not among them. ML-KEM-1024 from libcrux (formally verified, FIPS 203
  input check of every encapsulation key), P-384 from aws-lc-rs; only the uncompressed point form
  is taken.
- `hpke` (E2-10, E2-11): RFC 9180 with that KEM under the unregistered KEM id 0xF051
  (**inference**: domain separation only, the suite is private), HKDF-SHA384, AES-256-GCM; the
  key schedule from `mls-rs-crypto-hpke`.
- `hybrid_sig` (E2-07 … E2-09): the composite signature exactly as E2-09, ML-DSA-87 hedged.
- `provider`: the `mls-rs` crypto provider of the suite 0xF014 (E2-01), the only suite offered.
  **Inference:** 0x0014 (E2-02) with the combiner of E2-04 and the composite signature of E2-09,
  so that authentication is post-quantum too.

- `commscraft-sframe` (E2-12 … E2-19): only `AES_256_GCM_SHA512_128` (E2-15); the header
  parser takes the minimal encoding only (E2-12), so a frame has one header; keys per KID for
  encryption or decryption only (E2-14); the counter of an encryption key advances before the
  frame leaves and stops at 2^32 (E2-17, E2-18; **inference:** the nonce is salt XOR counter, so
  under one key it repeats only if the counter does); a replay window of 128 counters per
  decryption key, a counter recorded only after authentication (E2-17); MLS keying as E2-16,
  frames with this member's own index refused (its keys are for encryption), a key for another
  member kept only after a frame under it authenticates, at most 4096 per epoch (**inference:**
  frames with invented KIDs leave no state). Authentication failures return one error; the
  AEAD comparison is aws-lc's.

- `credential` (E2-20 … E2-23): a private-use credential (0xF0C5) that the CommSCraft Core signs
  with its composite key for the member's SIP URI and composite key, valid at most 31 days
  (**inference:** a short life stands in for revocation, E2-21); every member checks it as
  the MLS Authentication Service: strict decoding, a trusted Core key, the validity at the
  time, the leaf's own key, the same URI for a successor, no external senders. Because a Core
  could sign a false key, clients pin each contact's key (trust on first use, a warning on a
  change) and show a 60-digit safety number to compare (**inference:** this keeps keys away
  from the provider in the sense of MST VK.2.2.01 footnote 23).

- `commscraft-sframe::rtp` (E2-24 … E2-27): per-frame SFrame only (T = 0); fragments with
  T = 1 are refused, so a flipped T bit cannot lead a frame into a depacketizer (E2-26);
  reassembly after §5.2 with at most 1024 fragments and 4 MiB, everything older than a
  completed frame dropped (E2-27).
- `commscraft-e2ee` (E2-27, E2-28): the delivery service the CommSCraft Core runs per conference
  (sans I/O): a commit only on the current epoch, the first wins, the others are told the
  epoch and wait (E2-28); the welcome goes out only with the accepted commit and only to
  participants that asked to join; the earliest member commits joins and leaves, the next one
  takes over when it leaves; at most 100 members (**recomputed** with
  `e2ee::the_most_members_meet`: with the suite a KeyPackage is about 23 KB and a welcome grows
  by about 17 KB per member, 539 KB at 32, about 1.7 MB at 100). A message above one SIP message
  (960 KiB) goes in parts of our own format (**inference:** RFC 6086 §4.2 leaves INFO bodies to
  the package; RFC 9420 §12.4.3.1 lets the welcome carry the ratchet tree), at most 4 MiB in
  five parts, put together by the receiver within those bounds. The
  client engine builds a commit as pending and applies it only when the service accepts it
  (E2-28); KeyPackages the group refuses are dropped; each media stream has its own KID
  context and is bound as SFrame metadata (E2-27).

- Issuing and keeping credentials (E2-29 … E2-31): the Core derives its composite key from a
  256-bit key file with HKDF-SHA384 (E2-30), so pool nodes share one file; a credential is
  valid for a week (**inference** after E2-29: renewed at sign-in, an account removed at the
  Core runs out soon). The answer carries the Core keys; the client takes them only if their
  SHA-384 fingerprints are announced in `/.well-known/commscraft`. The member's key, credential,
  Core keys and pins are one file, 0600, read only if private (E2-31).

- In the client (E2-32 … E2-35): the session asks for the credential by SERVICE, joins the
  meeting's group by INFO in the focus dialog, pins the members' keys and shows safety numbers.
  Whether a meeting is end to end follows from the group, not from SDP (E2-35): from the join
  on, the meeting's audio offers `a=sframe`; an answer without it fails the stream (E2-32).
  Every audio frame is one SFrame packet (E2-33) under SRTP with Cryptex; nothing is sent
  before the keys, no telephone events, no redundancy; a frame that does not decrypt is dropped.
- Video (E2-36 … E2-39): every access unit is one SFrame ciphertext, split by the SFrame
  payload format (E2-33). Every packet carries Video Frame Marking, short form (E2-36), under
  Cryptex (E2-37), with the ID of the offer (E2-39). A video section with `a=sframe` but without
  both of them does not count as SFrame, and the stream fails. The forwarding unit reassembles
  the ciphertext and passes it on with the sender's I bit, without keys. The receiving member
  decrypts and judges a key frame by the decrypted picture, never by the I bit (E2-38). There
  is no FEC and no further simulcast stream. Shared screens (video-based sharing to a
  CommSCraft Core's application sharing MCU) are SFrame the same way, under the member's own
  screen key context (`Stream::Screen`, apart from the camera's: rtp-sframe §9.5, inference
  for the choice of a third context). RDP is not SFrame, so sharing with control and viewing a
  window over RDP stay off in an end-to-end meeting.

**Recomputed:** the keys and ciphertexts of the ten vectors of concrete-hybrid-kems-04 Appendix
B.3, and their shared secrets with the draft's combiner (kept in the tests only);
draft-ietf-hpke-pq-05 Appendix A.6 in full with that KEM (key derivation, encapsulation, ten
encryptions both ways, five exports); the composite test case `id-MLDSA87-ECDSA-P384-SHA512` of
draft-ietf-lamps-pq-composite-sigs-19 Appendix E (both published signatures, the public key from
the private key, a new signature). The suite's combiner is checked against HKDF written out
with HMAC-SHA384. RFC 9605 Appendix C.1 (all 289 headers, both directions, every truncation
refused) and C.3 for `AES_256_GCM_SHA512_128` (labels, `sframe_secret` with HMAC-SHA512,
key, salt, nonce, ciphertext, decryption); the KIDs of §5.2 Figure 9. SFrame keyed by a
three-member group of the suite through `mls-rs` 0.58.2, and closed to a removed member.

**Open:** issuing credentials at the CommSCraft Core (proof of possession of the member key,
the sign-in it rests on) and the pin store in the client with its warning; revocation beyond
the short validity; the size of the group
as the KID layout sees it (the leaf count of the ratchet tree, to be fixed with the delivery);
when a member starts sending under a new epoch (§4.4.1: after the others have its keys);
the RTP payload format of SFrame; the delivery of MLS messages
through the CommSCraft Core; group sizes. ML-DSA with a context string needs aws-lc-rs's
`unstable` feature, and the FIPS build of aws-lc refuses non-empty contexts.
