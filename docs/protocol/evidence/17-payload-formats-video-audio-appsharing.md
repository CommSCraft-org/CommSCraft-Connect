# Evidence: payload formats – MS-H264PF, MS-RTVPF, MS-RTPRADEX, MS-DTMF, MS-RTASPF, MS-XMLMC

Sources (all edition 20250520): [MS-H264PF] 33 pp.; [MS-RTVPF] 36 pp.; [MS-RTPRADEX] 16 pp.; [MS-DTMF] 18 pp.; [MS-RTASPF] 16 pp.; [MS-XMLMC] 20 pp.

## H.264UC (MS-H264PF)

| ID | Requirement | Evidence |
|---|---|---|
| PL-01 | Based on RFC 6184 (H.264) + RFC 6190 (SVC); only **MST** (multi-session) and **NI-TC**; clock 90 kHz; marker = last packet of a layer of an access unit | H264PF §1.3, §2.2.1–2.2.3, pp. 8–10 |
| PL-02 | Only single NAL, STAP-A, FU-A (no STAP-B/MTAP); one RTP session per layer (same PRID); **PACSI NAL as the first NAL of each layer of each AU**, never fragmented | §2.2.4, p. 10; §3.1.5.1, p. 21 |
| PL-03 | SEI in the PACSI (user data unregistered, payloadType 5): stream layout UUID `139FB1A9-446A-4DEC-8CBF-65B1E12D2CFD` (layer presence bytes LPB0–7, layer descriptions of 16 bytes: coded/display W×H, bitrate, FPSIdx 0–6 = 7.5/12.5/15/25/30/50/60, layer type, PRID, CB), cropping info UUID `BB7FC1A0-6986-4052-90F0-0929217539CF`, bitstream info UUID `05FBC6B9-5A80-40E5-A22A-AB4020267E26` (ref_frm_cnt, NAL count) | §2.2.5–2.2.7, pp. 10–17 |
| PL-04 | First NAL = full stream layout; the receiver drops packets without a preceding full layout or without a PACSI in first position | §2.2.5.1, p. 13; §3.1.5.3, p. 23; §3.2.5.1, p. 24 |
| PL-05 | Simulcast (several resolutions/codecs), at most one RTVideo simulcast stream with its own SSRC; the mixer forwards exactly one | §3.1.5.3, p. 23 |
| PL-06 | FEC (x-ulpfecuc) per RFC 5109 with its own SN offset instead of SN base and an FEC level extension header (HR1/HR2, count, index); XOR with 1 FEC packet, otherwise Reed-Solomon (not specified) | §2.2.8, pp. 17–20; §3.1.5.2, pp. 22–23; §3.2.5.2, pp. 25–26 |
| PL-07 | Consistency check of example §4.1 (p. 27): payloadSize 0x3A = 58 = 16 (UUID) + 8 (LPB) + 1 + 1 + 2×16 ✓ | p. 27 |
| PL-08 | Packetization of one layer (implementation rules): the PACSI ([RFC6190] §4.9, type 30) leads every access unit – inside a STAP-A with as many leading NAL units as fit the MTU, otherwise alone before FU-A fragments; its 4-byte header for an H.264 base layer is R=1, I=IDR, PRID, N=1, DID=QID=TID=0, U=D=0, O=1, RR=3 (N=1 for the base layer is an inference); flags X=1 with A=C=IDR, P=0, Y=0, T=1 with DONC = CS-DON of the first following NAL unit (NI-TC, [RFC6190] §6.2); S/E for the first/last NAL unit after the PACSI being the first/last VCL NAL unit; the full stream layout in the first PACSI and in that of every IDR access unit; marker on the last packet of the access unit | [RFC6190] §4.9, §6.2; [RFC6184] §5.6–5.8; H264PF §2.2.4–2.2.5.1, pp. 10–13; §3.1.5.1, p. 21 |
| PL-09 | Depacketization: [RFC6184] §7.1 plus §3.2.5.1 – the first packet of a timestamp must be a PACSI or a STAP-A led by one, otherwise all packets of that timestamp are discarded; nothing is accepted before a full stream layout and for a PRID without description; an update layout may not add layers. Note <2>: Lync Server 2013 and SfB Server 2015/2019 do not support RTP sequence number 0 – the video sender must skip it | H264PF §3.2.5.1, p. 24; §2.2.5.1, p. 13; endnote <2>, p. 31 |
| PL-13 | UCConfig mode 0 (single layer, simulcast): a **prefix NAL unit (type 14)** before the first coded slice of every frame, carrying the stream's priority ID (the MCU tells the streams apart by it); DID = QID = TID = 0, no_inter_layer_pred = discardable = output = 1, use_ref_base_pic = 0; legacy AVC decoders discard it. The body (prefix_nal_unit_svc of H.264 Annex G – not in the package, inference): 0x20 with nal_ref_idc ≠ 0, empty otherwise | [MSFT-H264UCConfig] V1.1 §7.1, p. 11 (internal reference, file 38) |

## RTVideo (MS-RTVPF)

| ID | Requirement | Evidence |
|---|---|---|
| PL-10 | RTVC1 bitstream = **VC-1 (SMPTE 421M)** with cached-frame/SP-frame extensions; packet formats basic (M=0), extended (M=1, M2=0, 10-bit frame counter), extended 2 (reserved, do not use), FEC (XOR, DV 00/01, up to 31 FEC packets) | RTVPF §1.3–1.5, p. 8; §2.2–2.2.5, pp. 10–18; §3.1.5.1, p. 19 |
| PL-11 | Sequence header in the first packet of every I-frame; binding byte 0x25 (with B-frames) / 0x27; fragments < 1200 bytes; aspect ratio from MAX_CODED_WIDTH/HEIGHT | §2.2.2, pp. 11–12; §3.1.5.2–3.1.5.3, p. 20 |
| PL-12 | Receiving: drop a frame if packets are missing and FEC does not help; resolution above the negotiated one ⇒ drop | §3.2.4–3.2.5, pp. 22–23 |
- L-07: SMPTE 421M (VC-1) is not in the package; the SP/cached-frame semantics are only described at packet level – an interoperable RTVideo **codec** cannot be built from the package alone.

## Redundant audio (MS-RTPRADEX)

| ID | Requirement | Evidence |
|---|---|---|
| PL-20 | RFC 2198, but at most **one** redundancy block + primary block per packet, distance ≤3, same codec as the primary block, dynamic symmetric PT ("RED"), not for DTMF | RTPRADEX §2.2, p. 8; §3.1–3.2, pp. 9–10 |

Implemented: `rtp::Red` / `rtp::red_payload` (more than one redundant block refused), `sdp` (`RED/8000`, PT 97 offered, the offer's number answered), `media::Audio` (redundant blocks of distance 1–3 in the negotiated codec fill lost frames; we send distance 1). When to send redundancy is not specified – **inference**: from about 2 % loss in the peer's reports on, off after six reports without loss.

## DTMF (MS-DTMF)

| ID | Requirement | Evidence |
|---|---|---|
| PL-30 | RFC 4733, events 0–16, clock fixed at 8000 Hz, one symmetric PT (101), out-of-band only, no redundancy, one event per packet, duration ≠0 | DTMF §2.2.1, p. 8; §3.1–3.3, pp. 10–12; example SDP pp. 8–9 |

## Application sharing transport (MS-RTASPF)

| ID | Requirement | Evidence |
|---|---|---|
| PL-40 | RDP data stream (MS-RDPBCGR) + multiparty channel (MS-RDPEMC) as RTP payload **PT 127**, marker 0, only over TCP (ICE2 TCP), RTP packets ≤1500 bytes, reassemble by sequence number when receiving | RTASPF §1.3–1.4, pp. 6–7; §2.2, p. 8; §3.1.5, p. 9 |
| PL-41 | RDP encryption "None" (protected by SRTP), bulk compression viewer↔MCU off, sharer↔MCU on; omit the Security Exchange PDU; FriendlyName in the Participant Created PDU = own SIP URI | §1.5, p. 7; §3.1, §3.1.5, p. 9 |
| PL-42 | Packet loss ⇒ stop sending; version 0x00080004 | §3.1.5, p. 9; §1.7, p. 7 |

## Video control via SIP INFO (MS-XMLMC)

| ID | Requirement | Evidence |
|---|---|---|
| PL-50 | `<media_control><vc_primitive><to_encoder><picture_freeze/>` (from the MCU) ⇒ pause sending video, keep RTCP; `picture_fast_update` ⇒ send again + key frame; never an error on a well-formed picture_freeze | XMLMC §2.2.1, p. 9; §3.1.5, pp. 10–11; example p. 14 |
- L-08: Base schema draft-ietf-mmusic-xml-schema-for-media-control-12 and the Content-Type of the INFO body are not in the package.

## Audio codecs G.711 and G.722 (ITU-T, obtained 2026-10-28)

The base codec set of M3 (K-RT-1: G.711/G.722 are the safe base) was not in the Microsoft package (gap L-19, closed): [ITU-T G.711] (11/1988) and [ITU-T G.722] (09/2012) incl. the electronic attachment with the digital test sequences were obtained from itu.int (`sources-secondary.tsv`), kept outside the repository.

| ID | Requirement | Evidence |
|---|---|---|
| G7-01 | 8000 samples/s, 8 bits per sample, A-law and µ-law; bit 1 (polarity) transmitted first | G.711 §2–4, p. 1 |
| G7-02 | A-law: 13 segments (segment 1: 32 × 2, segments 2–7: 16 × 2^s from 2^(s+4)), decision values x_n, quantized value y_n = (x_{n−1} + x_n)/2, character 128 + (n − 1) positive, n − 1 negative, **even bits inverted** (0x55) | Tables 1a/1b, pp. 3–4, Notes 2–3 |
| G7-03 | µ-law: segment 1: 1 × 1 + 15 × 2, segments 2–8: 16 × 2^s from 2^(s+4) − 33; y_0 = 0, y_n = (x_n + x_{n+1})/2; character 255 − n positive, 127 − n negative | Tables 2a/2b, pp. 5–6, Notes 2–3 |
| G7-04 | µ-A/A-µ conversion tables; deliberate deviations µ-80 → A-81 and A-80 → µ-79 | Tables 3/4, pp. 7–9 and Notes |
| G7-05 | Digital milliwatt: periodic sequences of Tables 5/6 = 1 kHz at 0 dBm0; T_max +3.14 dBm0 (A) / +3.17 dBm0 (µ) | §5, p. 2; Tables 5/6, p. 10 |
| G2-01 | SB-ADPCM: transmit/receive QMF (24 coefficients, Table 11), lower sub-band 6-bit ADPCM (Modes 1/2/3 = 6/5/4 bits in the decoder), higher sub-band 2-bit ADPCM | G.722 §1.4–1.5, pp. 4–7; §5, pp. 21–27 |
| G2-02 | Octet format IH1 IH2 IL1 … IL6, IH1 first | §1.4.4, p. 5 |
| G2-03 | ADPCM blocks 1L … 6L, 1H … 5H with 16-bit saturating arithmetic, `*` = (A·B) >> 15; constants Tables 14/15, codeword tables 16–21; scale factor Method 1 (353-entry ILA) or Method 2 (32-entry ILB) | §6.2, pp. 28–39 |
| G2-04 | QMF: accumulators ≥ 24 bits, truncation or rounding – therefore **no** test sequences for the QMF | §5.2 Note 1, p. 22 |
| G2-05 | Digital test sequences (Configuration 1 encoder, Configuration 2 decoder Modes 1–3; 17 files, ASCII format with checksums, reset by RSS) | Appendix II |
| G2-06 | RTP: payload type 9, clock rate 8000 although sampled at 16 kHz; [MS-RTP] PT 9/117 (stereo) | RFC 3551 §4.5.2; [MS-RTP] §2.2.1, pp. 14–15 |

### Recomputed
- G.711: the generated decision values and quantized values match every segment end point of Tables 1a/1b/2a/2b; all 88 rows of Table 3 and 98 rows of Table 4 are reproduced by "nearest quantized value on a logarithmic scale" with the physical scaling 4096 ↔ +3.14 dBm0, 8159 ↔ +3.17 dBm0, except exactly the two deviations of the Notes (inference about how the tables were built, recomputed); the sequences of Tables 5/6 decode to 0 dBm0 ± 0.1 dB.
- G.722: the ADPCM implementation (`crates/g722`, Method 2) reproduces **all 14 comparison files** of Appendix II bit-exactly (T2R1, T2R2 from T1C1/T1C2; T3L1–3.RC1–3 and T3H1–3.RC0 from T2R1/T2R2/T1D3). The test sequences are not redistributed; CI runs a pinned regression value recorded from this implementation.

## Opus (IETF, obtained 2026-12-19)

Opus is not part of the Microsoft set; CommSCraft offers it in addition to G.722/G.711, so two
peers that both offer it use it and an SfB peer or server, which does not, keeps its codecs
([RFC3264] §6: unknown formats in an offer are left out of the answer).

| ID | Requirement | Source |
|---|---|---|
| OP-01 | RTP timestamp clock 48000 Hz whatever the coded bandwidth; one or more frames per packet, 20 ms frames | RFC 7587 §4.1, p. 7; §4.2, p. 7 |
| OP-02 | SDP: `a=rtpmap:<pt> opus/48000/2` – clock 48000 and two channels in every case; `stereo`, `useinbandfec`, `usedtx` optional (defaults 0) | RFC 7587 §7, p. 12; §6.1, pp. 9–11 |
| OP-03 | Full-band speech at 20 ms: 28–40 kbit/s (we send 32 kbit/s) | RFC 7587 §3.1.1, p. 4 |
| OP-04 | A frame is at most 1275 octets | RFC 6716 §3.4 [R2], p. 22 |
| OP-05 | Telephone events use the timestamp base of the audio stream; their clock is the one given in the rtpmap (8000 by default) – with Opus `telephone-event/48000` | RFC 4733 §2.1, p. 8; §2.4.1, p. 10 |

Inference: the redundant audio of [MS-RTPRADEX] is `RED/8000` (SD-23) and carries 8000-clock
codecs; it is not used with Opus.

## VP9 and AV1 (IETF / AOMedia, obtained 2026-12-19)

Neither is part of the Microsoft set; CommSCraft offers them before H.264 UC, so two CommSCraft
peers take AV1 (or VP9) and an SfB peer or server, which offers and answers only H.264 UC, keeps it
([RFC3264] §6). Sources: RFC 9628 (text edition without page numbers: sections only) and
"RTP Payload Format For AV1", AOMedia, v1.0.0 (15 December 2024; web edition, sections only).

| ID | Requirement | Source |
|---|---|---|
| VA-01 | VP9: RTP clock 90000; the marker bit on the last packet of a picture; one picture per timestamp | RFC 9628 §4.1 |
| VA-02 | VP9 payload descriptor: I (picture ID present), B/E (start/end of a frame), V (scalability structure); a 15-bit picture ID wraps; non-flexible mode without layers needs no layer indices | RFC 9628 §4.2, §4.2.1 |
| VA-03 | A frame is split over packets in order, B on the first and E on the last | RFC 9628 §4.3 |
| VA-04 | SDP `a=rtpmap:<pt> VP9/90000`; `max-fr`/`max-fs`/`profile-id` optional (profile 0 if absent) | RFC 9628 §6.1, §6.1.1, §6.1.2 |
| VA-05 | AV1: RTP clock 90000; marker bit on the last packet of a temporal unit | AV1 RTP §4.1, §4.2 |
| VA-06 | Aggregation header Z, Y, W (2 bits), N; OBU elements with leb128 lengths, the last without when W ≠ 0 | AV1 RTP §4.4, §4.5 |
| VA-07 | Temporal delimiter and tile list OBUs are not sent; OBU size fields are removed; N = 1 on the first packet of a coded video sequence | AV1 RTP §5 |
| VA-08 | SDP `a=rtpmap:<pt> AV1/90000`; `profile`, `level-idx`, `tier` optional (defaults 0) | AV1 RTP §7.2.1, §7.2.3 |
| VA-09 | Full intra request / PLI as for other formats | RFC 9628 §5; AV1 RTP §8 |

Inference (design): the receiver rebuilds the low-overhead bitstream (a temporal delimiter first,
every OBU with its size field) for the decoder; a gap in the sequence numbers loses the frame and
asks for a key frame; nothing reaches the decoder before a key frame. No FEC ([MS-H264PF] §2.2.8 is
H.264 UC only) and no simulcast with VP9/AV1.

## Conflicts / gaps (codecs)
- K-G2-1: Table 14 prints QQ4 and WL on addresses 2 … 9, while INVQAL/LOGSCL address them with IL4 = 0 … 7 (Table 17). Resolved: address = IL4; confirmed by the test sequences.
- K-G2-2: INFA (Appendix II) writes `XL = S# >> 1`; X# is meant (editorial).
- L-19: ITU-T G.711 and G.722 were not in the Microsoft package – **closed** (obtained 2026-10-28).

## Later findings (files 38, 39)
- L-07 **partly**: VC-1 RTP RFC 4425 obtained; SMPTE 421M (not IETF, paid) still not (OB-29: SMPTE ST 421:2013 only for purchase).
- L-08 **closed**: draft-levin-mmusic-xml-media-control-12 obtained; INFO body `Content-Type: application/media_control+xml` (IE-07).
- Base RFCs 6184/6190/5109/2198/4733 obtained.
- Comparison of MS-RTVPF §3.1.5.5 (p. 21) with FFmpeg's VC-1 decoder suggests that RTVideo signals cached frames and SP-frames with picture type codes beyond the VC-1 code `1111` (skipped picture); a standard VC-1 decoder would therefore misread them (inference).
- L-07 **closed** (OB-51): no RTVideo/VC-1 codec.

## Implementation (2026-11-01, crate `h264uc`)
Sans-I/O packetizer and depacketizer of one H.264 UC layer (PL-01 … PL-04, PL-08, PL-09): Annex B splitting, stream layout SEI (example §4.1 byte for byte), PACSI build/parse, STAP-A/FU-A, bounded reassembly (2 MiB per access unit, 1024 NAL units), sequence gaps and malformed packets lose the access unit instead of passing parts to the decoder. Not yet: FEC (PL-06), simulcast (PL-05), cropping/bitstream info SEI.

## Implementation (2026-11-01, prefix NAL units, VSR-driven sending)
The packetizer inserts the prefix NAL unit before the first slice of every access unit (PL-13); the PACSI takes its D bit; the depacketizer drops prefix NAL units before the AVC decoder. The sender follows a received VSR (RT-25): the largest of its sizes (4:3 or 16:9, from VGA by scaling) within the entry's maximum width, height and pixel count, the highest allowed frame rate, a bit rate from its minimum and histogram; the stream layout changes with it and the next IDR carries it.

## Implementation (2026-11-01, picture control through SIP INFO)
`session::media_control` (PL-50, IE-07): `application/media_control+xml` bodies parsed with tight limits (4 KiB, depth 8, 64 nodes, no DTD), `picture_fast_update` and `picture_freeze` taken from `vc_primitive/to_encoder` (unknown commands skipped, `stream_id` not interpreted, at most 8 commands per body); every INFO in a call is answered with 200 OK, also with a broken body (XMLSMC §6, XMLMC §3.1.5.2) – we send no `general_error` (optional, it would reflect peer input); the commands become `Event::CallVideoControl`. `Command::RequestPictureUpdate` sends the fast update body (XMLSMC §7.1) in an INFO of the call's dialog. `media::video` reports `PictureUpdateNeeded` when a picture is lost and the peer did not negotiate PLI (at most once a second). CLI: a freeze pauses sending video in meetings only (XMLMC §1.6: from a central video processor), RTCP goes on (§3.1.5.1); a fast update sends an IDR and ends a freeze.

Implementation of PL-06 (2026-11-07, `h264uc::fec`, `sdp::video`, `media::Video`): XOR with one FEC packet per protection operation of up to 48 media packets; field layout checked against the example §4.4. FEC is applied to the plain RTP payload, each packet then protected with SRTP (**inference**: §2.2.8 does not mention SRTP). **Inference (design):** FEC costs at least one packet per access unit, so it goes out for IDR pictures and for 5 reports after the peer reported at least about 1 % loss, never for a single packet. Reed-Solomon (§3.1.5.2.2: not described) is neither sent nor used.

Implementation of PL-05 (2026-11-08, `media::Video`, CLI):
- **Documented:**
  - Simulcast streams come from the same camera; every stream is its own RTP stream with its own PRID, and one full stream layout describes them all (§2.2.5, §3.1.5.3, p. 23).
  - The timestamps of different simulcast streams need not be equal (§2.2.1, p. 9).
  - An A/V MCU aggregates the requests of its receivers into one VSR with several entries (MS-RTP §2.2.12.2, p. 29).
- **Inference:**
  - Stream i has PRID i and SSRC `range start + i`. Neither specification says which SSRC a stream takes.
  - The largest stream gets PRID 0.
  - All streams of a picture carry the same timestamp.
- **Design:**
  - One stream per requested size, at most three.
  - The smallest requests are served first from the path, and a further stream needs at least 64 kbit/s left.
  - The first stream encodes on the GPU if allowed; the others encode on the CPU (one GPU encoder session per process).
  - A further encoder that fails ends simulcast, not the video. `COMMSCRAFT_SIMULCAST=0` sends one stream.
- **Receiving:** After a change of SSRC (16-rtp-rtcp), the depacketizer keeps the last full stream layout and learns the PRID again (`Depacketizer::restart`). The layout describes all streams of the sender, and a new full layout comes only with the next IDR (§2.2.5.1).

## Later finding (2026-11-09)
- **K-PL-1:** the Windows client's screen video (video-based screen sharing, function 43) sends its key-frame access units – PACSI, SPS, PPS, IDR slices – without the RTP marker bit on the last packet. [RFC6184] §5.1 allows receivers to rely on the marker only as an early indication ("MUST NOT rely on this property"). The depacketizer (`h264uc`) therefore also ends an access unit at the next timestamp, if the unit is gap-free, has no open fragment and contains a slice. The next packet's sequence number is not checked: FEC packets of the same stream (PL-06) lie in between.
- **K-PL-2:** §3.2.5.1 (p. 24) has the receiver discard a layer whose presence bit is not set in the stream layout, or that has no layer description. The application sharing MCU sends a full layout that describes layers 0 and 2, sets only the bit of layer 0, and then forwards the screen's pictures as layer 2. Strictly applied, almost every picture is lost (8 received, 417 lost). The depacketizer therefore takes a layer that is described in the full layout even without its presence bit; an undescribed layer is still discarded.
