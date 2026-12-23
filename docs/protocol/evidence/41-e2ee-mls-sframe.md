# Evidence: end-to-end encrypted conferences – the post-quantum MLS suite

Status: 2026-12-23. Building block 1 of end-to-end encrypted media between CommSCraft Connect
clients: an MLS cipher suite whose key exchange and authentication are hybrid post-quantum
(crate `commscraft-mls-suite`). SFrame (RFC 9605), the delivery of MLS messages and the media
path follow; until then nothing in the client uses the suite.

Sources: RFC 9420 (MLS), RFC 9180 (HPKE), draft-ietf-hpke-hpke-06, draft-ietf-hpke-pq-05,
draft-irtf-cfrg-hybrid-kems-12, draft-irtf-cfrg-concrete-hybrid-kems-04,
draft-ietf-mls-pq-ciphersuites-09, draft-ietf-lamps-pq-composite-sigs-19 (approved, with the
RFC Editor; no RFC number yet), FIPS 203, FIPS 204, NIST SP 800-227 (September 2025), NIST SP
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

**Recomputed:** the keys and ciphertexts of the ten vectors of concrete-hybrid-kems-04 Appendix
B.3, and their shared secrets with the draft's combiner (kept in the tests only);
draft-ietf-hpke-pq-05 Appendix A.6 in full with that KEM (key derivation, encapsulation, ten
encryptions both ways, five exports); the composite test case `id-MLDSA87-ECDSA-P384-SHA512` of
draft-ietf-lamps-pq-composite-sigs-19 Appendix E (both published signatures, the public key from
the private key, a new signature). The suite's combiner is checked against HKDF written out
with HMAC-SHA384.

**Open:** identity of the members (credentials and who vouches for them); SFrame keying from
the MLS exporter (RFC 9605 §5.2); the RTP payload format of SFrame; the delivery of MLS messages
through the CommSCraft Core; group sizes. ML-DSA with a context string needs aws-lc-rs's
`unstable` feature, and the FIPS build of aws-lc refuses non-empty contexts.
