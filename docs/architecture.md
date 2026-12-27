# CommSCraft architecture

> **Last reviewed:** 2026-11-01 · **Last updated:** 2026-12-27 · **Change:** minor (reading guide for reviewers, the platform pattern; crate `private-file`; crates `meeting-content` and `odp` listed; dimpl with post-quantum DTLS in vendor/dimpl; patched eframe in vendor/eframe)

Rules for working in the code are in
[`AGENTS.md`](../AGENTS.md).

## Reading guide for reviewers

Where to start, and how a sign-in and a call move through the code. Names are files and
functions as they are today; `docs/security.md` gives the rule behind each check (`SR-nn`), and
`docs/security-tests.md` the tests that hold it.

**Entry points**

| Program | Start | Main loop |
|---|---|---|
| Terminal client | `apps/commscraft-connect-cli/src/main.rs`: `main` → `run` (sign-in, helped by `connect.rs`) | `interactive`: one loop in five marked parts (engine outputs, renewal, server, call threads, command lines) |
| Desktop client | `apps/commscraft-connect/src/main.rs`: `main` (the window, egui) | `session/mod.rs`: `Worker::start` starts the worker thread, `run` signs in and runs the session; `session/commands.rs` takes the window's requests, `session/events.rs` the engine's events. The window and the worker talk only through two bounded channels |

**A sign-in**, in order:

1. `discovery`: Autodiscover and DNS find the server. A redirect is followed only inside the
   user's SIP domain or to a server the user trusts.
2. `net`: TLS through rustls, with the certificate checked and never switched off.
3. `register::Registrar`: the REGISTER and its authentication. MS-SIPAE comes from `sipae`,
   with `ntlm`, `gssapi` (Kerberos, Linux), `tlsdsk` or an identity provider token (`oidc`).
4. `session::Engine::new(config, registrar)`: the session engine (`crates/session`: `lib.rs`
   holds the state and the three entry points, `api.rs` the commands and events, one module per
   feature).

The engine is a state machine without I/O. It takes `command` (from the user), `on_message`
(from the server) and `on_tick` (time), and returns `Output`s that the program carries out:
messages to send, events to show.

**A call:** `Command::Call` in the engine makes the INVITE. The audio runs in a media thread
of its own (`client::calls::spawn`), which does gathering, ICE, SRTP and the codecs over
`call-media`, and plays and records through `audio-alsa`. The thread reports
`calls::FromMedia::Ready` with the local description, and only then does the program hand it
to the engine. Video (`client::video_call`) and screen viewing (`client::rdp_call`) work the
same way, each with its own thread and channel.

**Platforms:** a module that differs between platforms is a directory with three files:

- `mod.rs`: the messages and types shared by every platform, and the documentation;
- `linux.rs`: the implementation;
- `unsupported.rs`: the stand-in on Windows and macOS. It says what is not there yet, and it
  never pretends to work.

Apart from the shared part, `mod.rs` only chooses between the two files. Modules only Linux
has, which nothing calls on other platforms (`infer`, `video_split`, `video_window`), are left
out in `lib.rs` instead.

## Principles

- **Sans-I/O protocol core:** every protocol (SIP transaction and dialog layer, authentication, ICE,
  TURN, SRTP, conference control) is a state machine that consumes bytes/events and emits
  bytes/events. Sockets, timers, the OS and the UI live in adapter crates. This makes the published
  test vectors and recorded fixtures directly testable offline.
- **Evidence IDs in code:** each requirement implemented carries its evidence ID (e.g. `AE-24`).
- **Microsoft variants are explicit:** where Microsoft deviates from the RFC (MS-TURN attribute
  numbers and padding, MS-ICE2 duplicate check with the misprinted CRC table, NTLM sequence number
  100, SHA-1 in the endpoint ID derivation), the variant is a named, tested code path.

## Crates

| Crate | Layer | Job | Evidence |
|---|---|---|---|
| `commscraft-sip-identity` | L0 | EPID → `+sip.instance` (SHA-1, K-RE-1) | RE-02, RE-06, RE-07 |
| `commscraft-ntlm` | L1 | NTLMv2 keys, ESS signatures, connectionless SIP signing (seq 100); CHALLENGE parsing and AUTHENTICATE construction with MIC, flag policy (NTLMv2 + ESS + 128 + KEY_EXCH required) | NL-01…NL-05, AE-24, AE-30, OB-43 |
| `commscraft-ice` | L1 | CRC-32/FINGERPRINT incl. the MS-ICE2 duplicate variant, candidate priorities | IC-12, IC-14, IE-03…IE-05, OB-09 |
| `commscraft-g711` | L1 | ITU-T G.711 A-law/µ-law from the decision values of the Recommendation | G7-01…G7-05 |
| `commscraft-g722` | L1 | ITU-T G.722 SB-ADPCM 64 kbit/s with QMF; ADPCM bit-exact against the ITU test sequences | G2-01…G2-06, K-G2-1 |
| `commscraft-audio-alsa` | L2 | Audio device adapter: ALSA API, PipeWire through its ALSA plugin; mono 16-bit at 8/16 kHz, checked configuration, xrun recovery | |
| `commscraft-srtp` | L1 | RFC 3711 key derivation, SSRTP packet transform, SRTP/SRTCP cryptographic contexts of the MS-SRTP profile (MKI, replay window 64, ROC) | SR-*, SS-01…SS-05, IE-09 |
| `commscraft-sdp` | L3 | SDP for audio: bounded parser, offer/answer, a=crypto keys, ICE-19 attributes, encryption policy | SD-01…SD-05, SD-10, SD-11, SD-14, SD-25, SD-41, K-SD-3 |
| `commscraft-stun` | L1 | STUN messages in RFC 5389 and STUN-02/MS-TURN format, MESSAGE-INTEGRITY (SHA-1, legacy, MS-TURN SHA-256), FINGERPRINT, addresses | TU-10…TU-15, IC-02…IC-04, IC-13, IE-02, IE-03, O-IC-2 |
| `commscraft-avedgea` | L3 | Media relay credentials (MS-AVEDGEA): SERVICE body, checked answer with relays | AV-01…AV-09, K-AV-1 |
| `commscraft-ice-agent` | L2 | ICE agent per media stream (MS-ICE2, UDP): pairs, checks in STUN-02 and RFC 5389, peer-reflexive learning, triggered checks, regular nomination, keep-alive, consent freshness | IC-01…IC-17, K-IC-2, O-IC-2 |
| `commscraft-call-media` | L2 | Network side of a call's media: UDP sockets, MS-TURN relays, ICE agent, audio core; local and final SDP description, direct media for peers without ICE; also the video stream of a call (own sockets, relay allocations and ICE); DTLS-SRTP through `dimpl`, carried in `vendor/dimpl` with a hybrid post-quantum key exchange | OCS-UC12, IC-07, IC-09, TU-24, TU-25 |
| `commscraft-tones` | L1 | Alert sounds and music on hold: the embedded approved sound pack, bounded PCM WAV reader, band-limited resampling, level matching, looping | SD-07 |
| `commscraft-media` | L2 | Audio media core of a call: codec, RTP, SRTP, jitter buffer (60 ms, bounded), loss concealment, DTMF, RTCP reports and BYE, STUN/RTP/RTCP classification; the video core (H.264 UC through SRTP, PLI/VSR); bandwidth estimation and rate adaptation (`rate`) | RT-01…RT-10, RT-28…RT-30, BW-17, SR-*, PL-30, G7-*, G2-* |
| `commscraft-turn` | L2 | MS-TURN client: Allocate with digest challenge, sequence numbers, Send/Data Indication, Set Active Destination, refresh, teardown, retransmission, TCP framing, pseudo-TLS | TU-02, TU-04, TU-10…TU-27 |
| `commscraft-rtp` | L1 | RTP header, sender, reception statistics, RTCP SR/RR/SDES/BYE, telephone events | RT-01…RT-10, RT-20, RT-21, PL-30 |
| `commscraft-turn-bwm` | L1 | MS-TURNBWM attribute types, XOR site addresses | BW-11, BW-12 |
| `commscraft-sipcomp` | L2 | MPPC compressor/decompressor with 8 KiB history and packet flags (no header: O-CP-1) | CP-05…CP-08, K-CP-1, O-CP-3, OB-01 |
| `commscraft-abs` | L3 | Address book block compression (LZ77 variant), CRC-32, file-name dates; full and delta address book files with search and reverse number lookup (`book`); phone normalization rules (`normalize`) | AB-03 … AB-11, K-AB-1 … K-AB-4 |
| `commscraft-sip-msg` | L0 | SIP parsing, stream framing and serialization; bounded, fail-closed, injection-safe; UAC dialogs (RFC 3261 §12) | RFC 3261 §7, §18.3, §25; AE-29 |
| `commscraft-sipae` | L1 | MS-SIPAE security associations, signature buffers, Authorization header, verification with replay window | AE-05, AE-10, AE-11, AE-29…AE-33, K-AE-4 |
| `commscraft-ocauthws` | L1 | Certificate provisioning for TLS-DSK (MS-OCAUTHWS GetAndPublishCert): request without SOAP header (K-AW-2), checked answer; web tickets (`webticket`): endpoint and issuer from the metadata, IssueToken (K-AW-4), the assertion in the WS-Security header | AW-01…AW-06, AW-10…AW-15 |
| `commscraft-private-file` | adapter | The user's private files on every platform: real directories, reads that follow no link and stay within a budget, atomic replacing (SR-88); Unix modes and owner checks, Windows reparse points refused | – |
| `commscraft-tlsdsk` | adapter | TLS-DSK: RSA key and PKCS#10 request, the TLS handshake tunnelled in MS-SIPAE (rustls, TLS 1.2, SHA-256 suites), signing keys from the exporter "client EAP encryption", HMAC-SHA256 | AE-26, AE-27, AE-30 |
| `commscraft-gssapi` | adapter | The system's Kerberos (GSSAPI through `libgssapi`): the registrar's Kerberos provider and GSS_GetMIC/VerifyMIC | AE-25, AE-30, AE-35 |
| `commscraft-register` | L2 | Sign-in state machine: REGISTER → TLS-DSK, Kerberos or NTLM handshake → signed 200 OK → GRUU/expiry → refresh → sign-out; client version block (RG-50); deregister/survivable mode NOTIFY; signed home pool redirect (O-RG-1); keep-alive negotiation (CON-30…CON-35) | AE-20…AE-33, RG-03…RG-32, RG-50, RE-03, RE-06, K-RG-4 |
| `commscraft-url` | L0 | Checked DNS host names and HTTPS URLs, user-domain test | docs/security.md |
| `commscraft-discovery` | L2 | Autodiscover (HTTPS only, Domain resource, redirect limits) and DNS SRV/fallback ordering (TLS only, domain filter) | AD-02…AD-13, CON-10…CON-18, OB-06, K-AD-1 |
| `commscraft-net` | adapter | TLS client (rustls + ring, system trust store, optional enterprise CA), blocking SIP connection over the bounded decoder, OS random source, HTTPS GET for Autodiscover, DNS SRV client | CON-01…CON-04, CON-11, AD-02…AD-04, [SFB-TLS] |
| `commscraft-ui` | UI | Desktop interface (egui): theme tokens, view model with a reducer (`AppState::apply` of typed `AppEvent`s), views for chats, contacts, calls, meetings and settings, capability gates, demo fixtures; no protocol, network or file code | docs/ui/README.md |
| `commscraft-client` | adapter | Client runtime shared by the CLI and the desktop client: discovery with the trust model (Autodiscover, DNS SRV, trusted domains), the persistent endpoint ID, the media thread of a call (ICE, SRTP, codec, ALSA devices), ringing, notification sounds and music on hold, the address book web service over NTLM (MS-DLX search and expansion), the TLS-DSK user certificate (store and GetAndPublishCert), the video of a call with its sandboxed window process, viewing a window shared over RDP, the content of a meeting over PSOM, contact photos (address book and Exchange) | CON-10…CON-18, RE-02, SD-07, DL-01…DL-10, AW-10…AW-15 |
| `commscraft-connect` | app | Linux desktop client: the egui window (eframe – `vendor/eframe`, patched so the windows keep drawing while the main window is minimized –, OpenGL, Wayland/X11), system fonts through fontconfig, the brand icon; the session adapter (one worker thread with bounded queues: sign-in, contacts, presence, chat, calls, meetings); `--demo` without any network connection | docs/ui/README.md |
| `commscraft-connect-cli` | app | Owner's interop tool: discovery (Autodiscover, DNS SRV), sign in, keep-alive, provisioning summary, presence, IM, interactive mode on the session engine (incl. audio calls), sign out; `--discover-only`; `--authorized` required | IT-16, IT-19 |
| `commscraft-presence` | L3 | Enhanced presence: publish own userState, batch presence queries (multipart/RLMI/categories), roaming contact list | PR-05, PR-10…PR-17, PR-30…PR-36, SIP-01/02/04/07, K-PR-1 |
| `commscraft-ocer` | L3 | Client error reporting: `ms-diagnostics` headers, explanations of handled error identifiers, `reportError` document | ER-01 … ER-07 |
| `commscraft-dlx` | L3 | Address book search (MS-DLX SearchAbEntry): SOAP request, bounded answer parser with SIP URI check | DL-01…DL-10, K-DL-3, OB-44 |
| `commscraft-ews` | L3 | Exchange web services of the client: Autodiscover GetUserSettings (MS-OXWSADISC) request and bounded answer with redirects, GetUserPhoto URL and answer (MS-OXWSPHOTO) | EX-06, EX-08, K-EX-1 |
| `commscraft-conf` | L3 | Group IM and meetings: C3P addConference/addUser (join, dial-out), scheduling (`schedule`: add/get/list/modify/delete), roster (RFC 4575 merge, bounded), IMDN, Ms-Sender, invitations | CB-10…CB-37, PV-01…PV-14, CI-01…CI-14, K-CI-3, K-CA-3 |
| `commscraft-video-ffmpeg` | L4 (adapter) | Video through the system's FFmpeg: camera capture over V4L2, H.264 encoding (VA-API on the GPU with one of the two unsafe places of the project, otherwise libx264; constrained baseline, IDR on request) and decoding, I420 pictures | PL-03 |
| `commscraft-audio-devices` | L4 (adapter) | The desktop's sound devices by the names it shows (PipeWire registry: `Audio/Sink`, `Audio/Source`, `node.description`) and the ALSA name that sends one stream to one of them (`pipewire:NODE=…`); bounded, node names only from safe characters | – |
| `commscraft-wayland-activation` | L4 (adapter) | Brings the main window to the front with a desktop notification's activation token over Wayland's xdg-activation-v1 (winit 0.30 cannot activate an existing window); the second place with `unsafe` code (taking over eframe's display and surface pointers) | – |
| `commscraft-video-wayland` | L4 (adapter) | Video window on Wayland: GPU pictures go to the compositor as DMA-BUF without a copy; a title bar from the compositor (`xdg-decoration`) or its own (move, maximize, close); the picture scaled to the window (`wp_viewporter`), a resize corner. Rust implementation of the protocol, no C library, no `unsafe` |
| `commscraft-helper-ipc` | L4 (adapter) | Channel between CommSCraft and its sandboxed helper processes: `SOCK_SEQPACKET` socket pairs, fixed binary messages (video units, pictures, picture releases, audio streams and their end, settings, text) read against bounds, file descriptors (DMA-BUF, sealed memfd) by `SCM_RIGHTS` through `rustix`; no `unsafe` |
| `commscraft-seccomp` | L4 (adapter) | The system call filters of the helper processes: seccomp-BPF allow lists per kind of helper (files and CPU, GPU, window), measured on AMD, NVIDIA and Intel; the learning mode that logs other calls instead of refusing them | issue #315 |
| `commscraft-gpu-select` | L4 (adapter) | The GPUs of the machine (render nodes, PCI vendor, kernel driver from `/sys/class/drm`) and one choice for video and the local models; the device files a sandboxed helper gets |
| `commscraft-gpu-infer` | L4 (adapter) | The local models on the GPU: own WGSL compute shaders (matrix products, matrix-vector product, layer norm, softmax, GELU, swish, embedding, im2col) on wgpu over Vulkan, the Whisper encoder and decoder and the OPUS-MT translation models (Marian) built from them with the weights of the installed ONNX files; no `unsafe`, wgpu errors are returned; tract on the CPU stays the fallback |

The video window and its decoder run in a helper process of `commscraft-connect-cli` (`video-window`, `apps/commscraft-connect-cli/src/video_window.rs`): the client hands it access units over a pipe; it restricts itself with Landlock. Reasons: evidence file 23, `docs/security.md`.
| `commscraft-h264uc` | L3 | H.264 UC RTP payload: packetization with PACSI and stream layout, bounded depacketization (MS-H264PF, RFC 6184/6190) | PL-01…PL-04, PL-08, PL-09 |
| `commscraft-qoe` | L3 | Quality reports (VQReportEvent with network figures) and call rating (MS-QoE) | QE-01…QE-06 |
| `commscraft-ft` | L3 | File transfer 1:1: the control messages (publishFile, downloadFile, fileTransferProgress, cancelTransfer, responses) parsed with bounds and written, quoted-printable for the offer, the framing of the file in the data stream (start, data, end) as a byte-stream reader, sender and receiver as state machines; no sockets, no files | lab observation, secondary source |
| `commscraft-im` | L3 | 1:1 IM: message-session SDP (offer/check), ACK for 2xx and failures, MESSAGE, typing INFO, handling of the peer's requests (plain text only) | OCS-UC09, CI-02, OB-16 |
| `commscraft-session` | L4 | Session engine (sans-I/O): registration, bootstrap (endpoint publication, contact list), long-lived presence subscriptions with NOTIFY/refresh/resubscribe, client transactions with timeouts, incoming and outgoing IM conversations, events for a UI | OCS-UC03, PR-11…PR-33, SIP-04/07, AE-29/32, RFC 3261/3265 |
| `commscraft-xml` | L0 | Bounded XML reader without DTD/entities, namespaces, explicit stack | docs/security.md |
| `commscraft-provisioning` | L3 | Provisioning SUBSCRIBE, `provisionGroupList` parser, validated ServerConfiguration (HTTPS URLs with domain check, SIP URIs, port ranges) | RG-40…RG-44, K-RG-4 |
| `commscraft-psom` | L3 | PSOM: encodings, records, interfaces and the client of the meeting content (whiteboard, slides, polls) | PO-01 … PO-08, K-PO-1 … K-PO-4 |
| `commscraft-meeting-content` | L3 | Content of end-to-end meetings: whiteboards, polls, shared notes and presentations (slides of shapes, text and pictures) as bounded operations, merged alike by every member; sent in the meeting's MLS group | E2-40 … E2-46, SR-106, SR-107 |
| `commscraft-odp` | L3 | OpenDocument presentations read within fixed bounds (its own Zip reader, `commscraft-xml`, styles, shapes, text, pictures re-encoded to fit) and turned into slides | OD-01 … OD-11, SR-107 |
| `commscraft-xccos` | L1 | Persistent chat (MS-XCCOSIP): commands, replies, room messages, transactions | XC-01 … XC-07 |

Dependencies (pure Rust): RustCrypto `md4`, `md-5`, `hmac`, `sha1`, `aes`, plus
`subtle` (constant-time comparison) and `zeroize` (wiping keys) in `sipae`. The adapter `net` adds
`rustls` (with `ring`), `rustls-native-certs` and `getrandom`. `sip-msg`, `sipcomp`,
`abs`, `psom` and `turn-bwm` use only the standard library. Security rules: [`security.md`](security.md).

## Layers (proposal)

The layering first planned, kept for its direction: a crate may only depend on crates in
lower layers. Some names here were never made; the crates that exist are listed above.

| Layer | Crate | Job |
|---|---|---|
| L0 | `sip-msg` | SIP/SDP parsing and serialization, bounded and hostile-input safe |
| L0 | `xml` | Bounded XML reader/writer without external entities |
| L1 | `auth` | NTLM (MS-NLMP, SIP signatures per MS-SIPAE), Kerberos/SPNEGO via adapter, TLS-DSK |
| L1 | `stun-turn-ice` | MS-TURN, MS-ICE2, bandwidth extensions (MS-TURNBWM, MS-ICE2BWM) |
| L1 | `srtp` | SRTP/SSRTP per MS-SRTP |
| L2 | `sip-core` | Transactions, dialogs, registration, provisioning, keep-alive, compression (optional) |
| L2 | `media` | RTP/RTCP (MS-RTP), payload formats (H.264 UC, DTMF, redundancy), jitter buffer |
| L3 | `presence`, `im`, `dlx`, `conf`, `qoe`, `exchange`, `webservices` | Feature protocols (MS-PRES, MS-CONFBAS/AV/IM/AS, EWS, UCWA, MS-DLX, MS-ABS) |
| L4 | `session` | One signed-in account: orchestrates features, exposes commands and state |
| L5 | `ui-egui` | Desktop user interface |
| adapters | `net-tokio`, `audio-pipewire`, `video-*`, `rdp-*`, `gssapi` | OS and library bindings |
| apps | `commscraft-connect`, `commscraft-connect-cli` | Desktop app; command-line tool for offline checks against fixtures |

## Linux integration

- Audio through ALSA (`audio-alsa`; PipeWire and PulseAudio take it through their ALSA plugin);
  cameras through V4L2, or the Camera portal in the Flatpak.
- Screen sharing both ways: viewing in the client; sharing one's own screen or a window through
  the ScreenCast and RemoteDesktop portals of xdg-desktop-portal (`screen-capture`).
- The password in the system keyring (Secret Service, or its portal in a sandbox) on request.
- Not there: URL handlers for `lync:`, `lync15:` and `conf:` meeting links (meetings are joined
  with their link inside the client).
