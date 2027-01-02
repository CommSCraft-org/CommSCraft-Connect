# Evidence: MS-ICE2 and MS-ICE – connectivity establishment for media

Sources:
- [MS-ICE2] "Interactive Connectivity Establishment (ICE) Extensions 2.0", edition 20250520, 42 pp. – based on **draft-ietf-mmusic-ice-19**, ice-tcp-07, STUN-02, RFC 5389, RFC 4571, RFC 5761, RFC 5766 (§1.2.1, p. 10). From Lync 2010 (OCSPROT <10>/<11>).
- [MS-ICE] "Interactive Connectivity Establishment (ICE) Extensions", edition 20250520, 31 pp. – based on **draft-ietf-mmusic-ice-06**, draft-tcpcice-00, STUN-02. For OCS 2007 peers; SfB still offers it in the multipart SDP (MS-SIPRE §3.15).
The underlying IETF drafts were obtained from the IETF archive (file 38).

## MS-ICE2 (main procedure)

| ID | Requirement | Evidence |
|---|---|---|
| IC-01 | Full ICE implementation, **regular nomination** of the peer only; a lite peer is treated like non-ICE; **no ICE restart**; independent per media stream; exactly 2 components (RTP=1, RTCP=2), not necessarily adjacent ports; over TCP RTP/RTCP multiplexed on the same port; RTCP mux over UDP per RFC 5761 possible | §1.6, p. 15 |
| IC-02 | At most 1500 bytes per message | §2.1, p. 17 |
| IC-03 | STUN format STUN-02 and (from SfB 2016) RFC 5389, chosen by the peer's IMPLEMENTATION-VERSION (≥3 ⇒ RFC 5389; missing ⇒ RFC 5389; <3 ⇒ STUN-02); until detected send both formats in parallel; TCP framing RFC 4571; XOR-MAPPED-ADDRESS type **0x0020** | §2.2.2, p. 17; §3.1.5.2, p. 28; <2> p. 39 |
| IC-04 | Extra attributes: CANDIDATE-IDENTIFIER 0x8054 (foundation of the local candidate, NUL-padded to 4 bytes, requests only); IMPLEMENTATION-VERSION 0x8070 (in all requests/responses; Lync 2010/2013 = 2); APP-ID/SECURE-TAG not for SfB ≤2016 | §2.2.2.1–2.2.2.4, pp. 17–19; <4>–<6> p. 39 |
| IC-05 | Keep-alive = STUN Binding Request with MESSAGE-INTEGRITY only (0 or valid), no other attributes; ≤19 s without media; only the RTP component of the active pair | §2.2.3, p. 19; §3.1, p. 20; §3.1.6.3, pp. 30–31 |
| IC-06 | Timers: gathering 10 s; check phase max. 10 s, after the first request+response of the peer 5 s; USE-CANDIDATE 10 s; consent freshness 30 s (requests every 5 s, RFC 5389 format, from SfB 2016) | §3.1, p. 20; §3.1.6.2–3.1.6.5, pp. 30–31; <18> p. 39 |
| IC-07 | Flow: initial offer (default candidate UDP; TCP-only mode: default TCP) → (provisional) answer → checks → **final offer** of the controlling agent (caller) only with the chosen local+remote candidate (even if = default) → answer; then TURN Set Active Destination and release the other candidates | §3.1.4.1–3.1.4.7, pp. 21–22 |
| IC-08 | At most 20 provisional answers (forking) | §3.1.4.3, p. 21 |
| IC-09 | Peer without ICE/lite: only Binding Requests from the default candidate to open the paths, media over the default | §3.1.4.4.1, p. 22 |
| IC-10 | Candidate types exactly: UDP host/srflx/relay, TCP host active/passive, TCP srflx active, TCP relay active/passive; no simultaneous-open; no null/multicast/broadcast/link-local; ports ≥1024; IPv4 before IPv6; **max. 40 candidates** (Lync 2010: 20), **max. 80 pairs** | §3.1.4.8.1–3.1.4.8.1.1, p. 23; §3.1.4.8.2.1, p. 27; <9>, <14> p. 39 |
| IC-11 | srflx/relay only for the best interface towards the TURN server; TCP-only mode: active+passive host per interface; regular mode without TCP TURN: an artificial active TCP srflx candidate with the IP of a UDP srflx or host | §3.1.4.8.1.2–3.1.4.8.1.3, pp. 23–25 |
| IC-12 | Foundation/priority per ice-19 §4.1.1.3/§4.1.2 or ice-tcp-07 §3.2; pair priority/check list/states per ice-19 §5.7 | §3.1.4.8.1.4, p. 25; §3.1.4.8.2.2–3.1.4.8.2.3, p. 27 |
| IC-13 | Binding Request: USERNAME (ice-19 §7.1.1, new format) + MESSAGE-INTEGRITY (short-term, but **computed with the old STUN format**) + FINGERPRINT + CANDIDATE-IDENTIFIER | §3.1.4.8.2.4, p. 27 |
| IC-14 | Additionally a duplicate per check with FINGERPRINT over a printed CRC table; receiving: first the normal fingerprint check, then the table; stop duplicates as soon as the peer sends IMPLEMENTATION-VERSION | §3.1.4.8.2, pp. 25–26 |
| IC-15 | Checking incoming requests: drop without USERNAME/FINGERPRINT; USERNAME "localUfrag:…"; without MI ⇒ 401; wrong MI ⇒ 431; response only XOR-MAPPED-ADDRESS, USERNAME, MESSAGE-INTEGRITY, IMPLEMENTATION-VERSION | §3.1.5.2.2–3.1.5.2.3, pp. 28–29 |
| IC-16 | Drop responses without FINGERPRINT/MI/XOR-MAPPED or with 0.0.0.0/broadcast/multicast; errors 401/430/431/432/500 ⇒ retry, otherwise pair "Failed" | §3.1.5.3.1–3.1.5.3.3, pp. 29–30 |
| IC-17 | End: no valid pair ⇒ the call fails; controlling ⇒ regular nomination on the best pair; media first over the default, then the first successful pair, finally over the chosen one | §3.1.4.8.2.6, pp. 27–28; §3.1.4.8.3, p. 28 |
| IC-18 | TURN: MS-TURN; additionally RFC 5766 TURN only on Windows 10+ | §3.1.5.1, p. 28; <15> p. 39 |

### Checked (CRC table, IC-14)
Machine comparison of the 256 entries (pp. 25–26) with the standard CRC-32 table (reflected polynomial 0xEDB88320): **255 identical, 1 misprint** – index 90 reads `8BBE8EA` in the document, correct is `8BBEB8EA`. ⇒ The "additional" fingerprint procedure uses the ordinary CRC-32 table.
- O-IC-1: Whether the STUN fingerprint XOR value (0x5354554E) is applied to this duplicate and what exactly differs from the "normal" fingerprint computation per ice-19 §7.1.1 is not stated in the document. Interop test needed.

## MS-ICE (version 1, compatibility)

| ID | Difference to ICE2 | Evidence |
|---|---|---|
| IC-30 | IPv4 only; STUN-02 only; based on ice-06/tcpcice-00 | §1.4, §2.1–2.2, pp. 12–15 |
| IC-31 | Candidates: UDP local/STUN/TURN, TCP STUN/TURN (actpass); max. 20 candidates, 40 pairs; candidate ID 32 characters + password 16 characters random, component 1/2; priority 0…1 | §3.1.4.8.1–3.1.4.8.1.4, pp. 18–19; §3.1.4.8.2.1, p. 20 |
| IC-32 | USERNAME = transport pair identifier from the peer's view; MI with the password of the remote candidate; keep-alive MI = 0 | §3.1.4.8.2.4, p. 20; §2.2.3, p. 15 |
| IC-33 | Provisional answer: the caller sends USERNAME-less requests from TURN candidates only to open permissions | §3.1.4.3, p. 17 |
| IC-34 | The final offer always comes from the initiator of the media session, also for streams added later by the other side | §3.1.4.5, p. 17 |
| IC-35 | Check phase after the first request+response shortened to **3 s** (ICE2: 5 s) | §3.1.6.2, p. 25 |

## Gap
- L-02: draft-ietf-mmusic-ice-19, ice-06, ice-tcp-07 and STUN-02 (basis of MS-ICE/MS-ICE2) were not in the Microsoft package.

- O-IC-2: For connectivity checks in the STUN-02 format with MESSAGE-INTEGRITY **and** a following FINGERPRINT, neither STUN-02 (no FINGERPRINT) nor MS-ICE2 says which value the length field has while the HMAC is computed. Implementation (inference): the length counts up to the end of MESSAGE-INTEGRITY, as RFC 5389 §15.4 prescribes; for MS-TURN (MI last) both readings are identical. Interop test IT-22.

- K-IC-2: §3.1.5.2.3 (p. 29) says a Binding Response "MUST implement only" XOR-MAPPED-ADDRESS, USERNAME, MESSAGE-INTEGRITY and IMPLEMENTATION-VERSION, while §3.1.5.3.1 (p. 29) makes the receiver discard every response without FINGERPRINT, and ice-19 §7.1.1 requires the FINGERPRINT mechanism for connectivity checks. Implementation: responses carry FINGERPRINT as well (otherwise every peer following §3.1.5.3.1 would drop them).

## Later findings (files 38, 39)
- L-02 **closed**: ice-19, ice-06, ice-tcp-00/-07, STUN-02 and rfc3489bis-08 obtained.
- IC-12/IC-13 now with a primary source: priority formulas (IE-04, recomputed with SfB example values IE-05), MI in the old STUN format (IE-02).
- O-IC-1 narrowed (IE-03) and then **secondary evidence** (OB-09, libnice): the duplicate uses CRC-32 with the misprinted entry 0x08BBE8EA followed by XOR 0x5354554E; the misprinted variant is accepted only without IMPLEMENTATION-VERSION.
- O-IC-1 **closed for the target servers** (OB-42, normative): IMPLEMENTATION-VERSION is mandatory (§2.2.2, p. 17) and missing only in 2007-generation endpoints (<3>); the CRC-table duplicate applies only towards such peers.

## Implementation (2026-10-31, `crates/stun`)
STUN codec for both formats (RFC 5389 with magic cookie and padding; STUN-02/MS-TURN with 128-bit transaction ID and without padding), MESSAGE-INTEGRITY (RFC 5389; legacy HMAC-SHA1 over a 64-octet padded text, IE-02; MS-TURN HMAC-SHA256 with the two-step key, TU-14), FINGERPRINT (IE-03), (XOR-)MAPPED-ADDRESS for IPv4/IPv6, ERROR-CODE. Recomputed: all four test vectors of RFC 5769 verify (short-term and long-term integrity, fingerprint, IPv4/IPv6 XOR address); the long-term request §2.4 is rebuilt octet for octet. Security by design: ≤ 1500 octets, ≤ 32 attributes, lengths checked, MI compared in constant time and only accepted as the last attribute (FINGERPRINT may follow).

## Implementation (2026-10-31, `crates/ice-agent`)
ICE agent per media stream over UDP: pairs per component and address family (≤ 40 + 40 candidates, ≤ 80 pairs, IC-10), pair priority ice-19 §5.7.2, initial states per foundation (§5.7.4), pacing Ta = 20 ms, retransmission 100 ms doubled × 5 (within ice-19 §16), checks with USERNAME, PRIORITY (peer-reflexive), ICE-CONTROLLING/CONTROLLED, USE-CANDIDATE, CANDIDATE-IDENTIFIER, IMPLEMENTATION-VERSION 3, MI in the format of the message and FINGERPRINT (IC-13), STUN-02 plus RFC 5389 duplicate until the peer's IMPLEMENTATION-VERSION is known (IC-03), request validation with 401/431 (IC-15), response validation incl. symmetric addresses and usable XOR-MAPPED-ADDRESS (IC-16), peer-reflexive remote candidates and triggered checks, role conflict 487, check phase 10 s/5 s and nomination 10 s (IC-06), regular nomination by the controlling agent with both components (IC-17), keep-alive with MI only (IC-05) or consent freshness every 5 s/30 s for RFC 5389 peers. Tested with two agents over a simulated network and with forged/misrouted packets. Not yet: TCP candidates (IC-10/IC-11), the 2007 CRC-table duplicate (only for OC 2007 peers, OB-42).

## Implementation (2026-10-31, TCP relay)
Regular mode of [MS-ICE2] §3.1.4.8.1.3.2 (pp. 24–25): no TCP host candidates; the TCP relayed candidate obtained over the TCP connection to the Edge (port 443, pseudo-TLS, MS-TURN framing) is advertised as active and as passive, RTP and RTCP on the same address and port (§3.1.4.8.1.1); pairing per ice-tcp-07 §4.2 (tcp-act ↔ tcp-pass, passive local pairs pruned and learned from incoming checks); STUN and RTP on the peer stream with RFC 4571 framing inside TURN Send/Data Indication, raw (framing type 0x03) after Set Active Destination (turn-08 §8.6–8.10, TU-25); the default candidate stays UDP (SD-45). Tested against a TURN test server over TCP (pseudo-TLS, challenge, SHA-256 allocation, Send request with an RFC 4571-framed check). Not implemented: TCP-only mode (host TCP candidates) and the artificial active TCP server-reflexive candidate of the regular mode without TCP TURN server (SHOULD).


## TCP candidates (2026-11-21)
- K-IC-3 (documented conflict): [MS-ICE2] 20250520 §3.1.4.8.1.3.1 (p. 24) gathers one active and one passive TCP host candidate per interface in the TCP-only mode (MUST); [MS-SDPEXT] 20250520 §3.1.5.22.2 (p. 36) says audio and video SHOULD NOT offer passive TCP host candidates, §3.1.5.22.1 the default candidate SHOULD NOT be TCP. Interop observation: in the regular mode without a TCP TURN server the Windows client offers its UDP host candidates and, per component, an active TCP server-reflexive candidate on its host address and RTP port (§3.1.4.8.1.3.2) – no passive TCP host candidates; with UDP blocked for it, it offers the same (it does not switch to a TCP-only mode by itself) and no call gets through. Resolution: the regular mode follows both documents (artificial active candidate, implemented); the TCP-only mode is only used on request (`--tcp-only`) and follows MS-ICE2 – its passive candidate is what the Windows client's artificial active candidate connects to, so such a call gets through where UDP is blocked.
- Over TCP the Windows client checks only component 1 – RTP and RTCP share the connection (§3.1.4.8.1.3: "MUST multiplex"); a TCP pair therefore carries RTCP without its own nomination. STUN requests on a shared connection name their component in PRIORITY (low byte 256 − component, ice-19 §4.1.2.1); responses are matched by transaction ID.
- The final offer of a TCP pair names, in `a=remote-candidates`, the peer's end as ICE saw it (for a peer that connected to our passive candidate, its connection's source port), for both components; the Windows client answers it with `m=audio <port> TCP/RTP/SAVP`, its active candidate as `prflx` with that source port and our passive candidate in its remote-candidates. Naming its offered active candidate instead made it end the call with a media connectivity failure; naming only component 1 got a 500.
- Implemented: `call-media` (`prepare_tcp_only`, the artificial active candidate when no TCP relay exists, component by PRIORITY, final offer), `ice-agent` (shared foundation for peer-reflexive candidates of one address, late RTCP nomination by the controlling agent, RTP-only nomination over TCP), `sdp` (TCP/RTP/SAVP in later offers and answers). Tested offline over loopback (TCP-only against TCP-only; TCP-only and controlling against an artificial active candidate) and in the lab against the Windows client with UDP blocked for it.

## ICE after RFC 8445 at a CommSCraft Core (2026-12-22)
Sources: [RFC 8445] (July 2018) §6.1.2.3, §7.2.5.1, §7.3.1.1, §10, §14.3; [RFC 8839] §5.6;
[RFC 7675] §5.1.

- **Documented** (RFC 8445 §10, RFC 8839 §5.6): an agent compliant with RFC 8445 announces the
  ICE option `ice2`, in SDP as `a=ice-options:ice2` at session or media level, a list of tokens.
- **Inference (design)**: we announce it only when signed in at a CommSCraft Core, and use
  RFC 8445 for a stream only when both descriptions carry it. A Skype for Business peer never
  sends the option, so every SfB call keeps MS-ICE2 unchanged.
- **Documented** (RFC 8445 §14.3): the retransmission timeout of a check is
  `max(500 ms, Ta × N × (Num-Waiting + Num-In-Progress))`. MS-ICE2 mode keeps the 100 ms design
  value. The 5-attempt limit and the 20 s check phase in RFC 8445 mode are our bounds
  (inference). The shortened check phase after the peer's first check (IC-06) is an MS-ICE2
  timer and is not used.
- **Documented** (RFC 7675 §5.1): consent checks at an interval randomized between 0.8 and
  1.2 times 5 s; consent expires after 30 s.
- **Documented** (RFC 8445 §7.3.1.1): role conflicts in incoming requests are resolved by the
  tie-breaker (the larger keeps the controlling role, else 487 Role Conflict), and pair
  priorities are recomputed after a role change (§6.1.2.3). After a 487 response the agent
  switches role, retries the pair as a triggered check and draws a new tie-breaker (§7.2.5.1).
  ice-19 §7.2.1.1 has the same rule, so it applies in both modes.
- RFC 8445 mode sends RFC 5389 STUN only, without IMPLEMENTATION-VERSION and
  CANDIDATE-IDENTIFIER (MS-ICE2 attributes), and discards 2007-format requests.
- **Documented** (RFC 8445 §2.5, §6.1.1; RFC 8839 §5.3): an ice-lite agent announces
  `a=ice-lite` at session level, answers checks but sends none; a full agent facing it takes
  the controlling role. Implemented for RFC 8445 mode (`sdp::Ice::lite`, `call-media`): as the
  answerer of a lite offer we are controlling, checking and nominating; MS-ICE2 has no lite
  agents and ignores the flag. Without an updated offer from the answerer (inference: RFC 8445
  with regular nomination needs none; the final offer of IC-07 stays with the caller).
- **Documented** (RFC 8839 §5.1): `a=candidate` carries IPv4 or IPv6 addresses. We put IPv6
  candidates into `a=candidate` only in an answer to an offer that carries `ice2` while we
  announce it too (`sdp::answer_local`); an offer keeps `a=x-candidate-ipv6` (SD-42), since it
  may reach a Skype for Business peer that wants IPv4 there. Both forms are read.

[RFC 8445]: https://www.rfc-editor.org/rfc/rfc8445
[RFC 8839]: https://www.rfc-editor.org/rfc/rfc8839
[RFC 7675]: https://www.rfc-editor.org/rfc/rfc7675
