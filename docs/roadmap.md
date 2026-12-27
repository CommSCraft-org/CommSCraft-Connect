# CommSCraft roadmap: milestones and what's next

> **Last reviewed:** 2026-11-01 · **Last updated:** 2026-12-27 · **Change:** minor (Windows and macOS: client library and terminal client build and pass their tests; OpenDocument presentations in end-to-end meetings; shared notes of end-to-end meetings, content and video sizes padded; whiteboards and polls of end-to-end meetings end to end; web services from the own side first outside the company network and media relays on IPv6-only networks; the internet relay from outside at a CommSCraft Core; shared screens of end-to-end meetings; joining a meeting again when its media server is lost; end-to-end meeting video; end-to-end meetings in the client; issuing and keeping member credentials; delivery service and SFrame over RTP for end-to-end meetings; member credentials for end-to-end meetings; SFrame keyed by MLS for end-to-end encrypted meetings; the post-quantum MLS suite for end-to-end encrypted meetings; simulcast streams taken apart for a forwarding unit; DTLS-SRTP with a hybrid post-quantum key exchange; AES-256-GCM media keys over post-quantum TLS; video of several participants through a forwarding unit)

Forward-looking plan. The summary is [`ROADMAP.md`](./ROADMAP.md); the ranked work list is
[`gaps.md`](gaps.md); the function list is in [`target-app-parity.md`](target-app-parity.md).
A milestone is done when its gate passes offline; "verified" always means an interop run by the
owner on an authorized server. Runs in the owner's private lab are shown as; their
details are not published.

## Current focus (the graphical interface: visual parity with the Windows client)

Problems found in use are reported by the owner as issues.

| Milestone | State (2026-12-08) | What exists | Missing before the gate |
|---|---|---|---|
| M0 | done | analysis in [`protocol/`](protocol/), workspace, CI, specification test vectors | – |
| M1 | done | discovery (Autodiscover HTTPS-only, DNS SRV, trust model), TLS adapter, NTLM, Kerberos (system GSSAPI) and TLS-DSK with a user certificate + MS-SIPAE, REGISTER (GRUU, refresh, redirect, deregister), keep-alive, provisioning, sign-out, `commscraft-connect-cli` | – |
| M2 | done | presence (publish, batch subscriptions, pool resubscribe, container manifest), contact list (read, live, editing), privacy relationships and blocking, 1:1 IM with typing, group IM (ad-hoc conference, invitations, IMDN), offline address book (full and delta files, disk cache, daily update like the Windows client, address book policy, normalization rules), address book search and distribution list expansion (MS-DLX over NTLM/HTTP), contact photos (directory and Exchange), contact list in Exchange (unified contact store), error diagnostics (MS-OCER), session engine, CLI `interactive` | – |
| M3 | done | G.711, G.722, ALSA/PipeWire adapter, RTP/RTCP, DTMF, SRTP, SDP, STUN, MS-TURN, MS-AVEDGEA, ICE agent (UDP and TCP relay on 443 with pseudo-TLS), call signalling incl. hold/resume and early media, media core with the MS-RTP RTCP profile, bandwidth management (call admission control) and runtime, CLI `/call` `/answer` `/hangup` `/dtmf` `/mute` `/hold` `/resume`; early answer as the callee (a reliable 183), the TCP-only mode ([MS-ICE2] §3.1.4.8.1.3.1, CLI `--tcp-only`), own music on hold, bandwidth management of the video stream | – |
| M4 | done | meetings: scheduling (create, list, change, cancel; options, presenters, static meeting), join (focus URI, meeting link), lobby, roster, conference audio via the A/V MCU (SRTP sent, SRTP/SSRTP received), muting ourselves, presenter commands, announcements, call transfer, forwarding, quality reports, team and delegate ringing, delegates and calls on behalf of the boss, meeting options in the running meeting (telephony with phone numbers – PSTN, emergency calls, call park, phone dial-in/out – is no goal since 2026-11-29 and was removed) | – |
| M5 | done | H.264 UC RTP payload (`h264uc`), AV1/VP9 RTP payloads between CommSCraft clients (`video-payload`), camera capture, H.264 encoding on the GPU or CPU and decoding (`video-ffmpeg`), video SDP (`sdp::video`), PLI/VSR (`rtp::feedback`), video core (`media::video`) and transport (`call-media`), 1:1 video calls (session and CLI), video in meetings, bandwidth estimation and rate adaptation (`media::rate`), picture control (function 31), the video window process with Landlock and a system call filter, bandwidth management of the video stream | by decision not done: temporal enhancement layers, more than three simulcast sizes, Reed-Solomon FEC, GPU decoding without Wayland |
| M6 | done | viewing a shared screen 1:1 and in meetings (video-based screen sharing, H.264 UC), a window shared over RDP 1:1 and in meetings through the application sharing MCU, also in ad-hoc conferences created by `commscraft-connect-cli` (authenticated users are presenters and may share); building blocks: MPPC test vectors | – (sharing one's own screen, 1:1 and in meetings, followed after M6; letting others control it over RDP exists in the CLI and the desktop client; the share starts as video and switches to RDP when control is granted; control in meetings exists both ways, the own screen shared over RDP to the meeting's MCU; a single window may be shared with control too) |
| M7 | done | calendar and out-of-office state from Exchange (function 16), conversation history in Exchange (function 49); meeting content through the web conferencing MCU – whiteboard shown and drawn on, polls with voting, slide count and position (function 44), persistent chat rooms (function 20; Skype for Business Server 2019 has none) | creating meeting content (voicemail and the response group agent are no goal since 2026-11-29; SILK deferred until legal clearance; UCWA not planned) |

| GUI | phases 1–4 done, window structure of the Windows client with an own look; the Modern layout switchable in the options | the desktop client `commscraft-connect` with the interface crate `ui` (egui): main window with tabs, conversation and call windows, notifications, menus, options; earlier: shell, chats, contacts, calls, meetings, settings with capability gates; the session adapter (sign-in, contacts, presence, chat 1:1 and group, persistent chat rooms, audio and video calls, viewing shared screens, meetings with their content); local preferences, the address book search; QA report ([`ui/README.md`](ui/README.md)) | the screen reader bridge (waits for AccessKit on zbus 6) |

Next steps in order: M1 to M7 are closed (M2 and M3 on 2026-12-08); the graphical interface (egui) has its four phases done; file transfer 1:1 is done in the CLI and in the desktop client (both ways); the functions still missing in it are listed in gaps row 9; the visual parity of the desktop client with the Windows client has the meeting stage, the participants pane, the lobby and the meeting content (Present menu, content pane, whiteboard and poll on the stage); the windows keep drawing while the main window is minimized; the contact views (groups, status, relationships, *New*), the search, the distribution groups and the conversation history match it (the chat rooms wait for a server with persistent chat to compare with); drawing on slides is no goal, like the slides themselves; messages to signed-out colleagues go as missed messages through Exchange.

**Beyond Windows parity (Modern Client Extensions):** a separate track of local-only features
that are not counted in the parity figures. Done: the connection quality of a running audio call
(MCE-03) and the voice enhancement of the microphone – echo and noise suppression, gain control
(MCE-01), the search in this session's messages and the loaded history (MCE-06, first part), the camera
background blurred or replaced (#249, first phase). Live captions with Whisper through tract
(MCE-04, first part) are done, on the GPU where that is faster (measured per machine on the first utterances); the translation of the captions with OPUS-MT (also on the GPU where that is faster) and a transcript of the captions with the consent
of all participants are done (no summaries: owner decision); shortcuts and push-to-talk (also
as the desktop's global shortcuts) and switching speaker and microphone during a call, also when a
device is unplugged, an avatar instead of the camera (#249, second phase), automatic framing and
light correction of the camera (MCE-05), a data saver for weak connections (MCE-03), pinned
conversations and a command palette (MCE-06) are done: the track's requested features are
complete.

**CommSCraft Core:** besides Skype for Business Server the client works with its own server
(a separate repository), which uses current standards where they are more secure or faster.
The client finds it through `https://<SIP domain>/.well-known/commscraft` and signs in over SIP
over secure WebSocket (RFC 7118); when the server names an OpenID Connect provider, the user signs
in there in the system browser (command line: device grant) with DPoP-bound tokens. A Skype for
Business deployment is reached exactly as before. Before a token ends, a new
connection with fresh tokens takes the registration over and running calls go on; the address
book search and files use the same token. Calls between CommSCraft clients at a server that
announces it are keyed with DTLS-SRTP (AES-GCM SRTP) on the media path, so the keys never pass
through SIP; its key exchange is hybrid post-quantum (SecP384r1MLKEM1024 first, ML-KEM in the
DTLS library carried in `vendor/dimpl`). Relays of a CommSCraft Core are used with standard TURN (RFC 8656) where it announces it, and two CommSCraft clients there connect with ICE after RFC 8445. Conference audio goes through its selective forwarding unit, with a volume per participant for the listener; video too, with up to four participants at once in the gallery; further slots take a sender's small simulcast stream (the unit's side of `media` takes the streams apart); end-to-end encrypted meetings (audio and video, SFrame keyed by a post-quantum MLS group) follow on this way; shared screens in them are next.
End-to-end encrypted meetings are being built: their first building block, an MLS cipher suite
with a hybrid post-quantum key exchange and composite ML-DSA-87/ECDSA P-384 signatures
(SR-98, crate `mls-suite`), and SFrame keyed by that group's exporter with AES-256-GCM (SR-99,
crate `sframe`) exist, and so do the member credentials the CommSCraft Core signs, checked by
every member and pinned per contact with a safety number (SR-100), and the delivery service the
CommSCraft Core runs per conference with the client's engine and SFrame over RTP (SR-101, crate
`e2ee`), and the issuing and keeping of the credentials (SR-102). The client uses them: its session joins a meeting's group through the focus, the meeting audio is SFrame only and the meeting window shows the state and the safety numbers (SR-103, SR-104); its video and shared screens are SFrame too (the screen under a key context of its own; RDP stays off in such meetings), and the CommSCraft Core issues the credentials, delivers the group and forwards the media without keys. Whiteboards, polls, shared notes and OpenDocument presentations of such meetings go as MLS application messages of the group (SR-106, SR-107, crates `meeting-content` and `odp`), merged alike by every member; the server forwards them unread. The ports for Windows and macOS are under way: the client library and the terminal client build and pass their tests there (without video, screen sharing, Kerberos and captions yet); the desktop client follows.

## Milestones

| ID | Milestone | Functions (target-app-parity #) | Gate |
|---|---|---|---|
| M0 | Foundations | – | Analysis imported; workspace builds; test-vector tests green |
| M1 | Sign-in and registration | 1–8, 50 | Discovery → TLS → NTLM/Kerberos/TLS-DSK → REGISTER → provisioning → sign-out, offline against recorded fixtures; then verified |
| M2 | Presence, contacts, IM | 9–15, 17–19, 46 | Publish/subscribe presence, contact list, address book search, 1:1 and group IM; verified |
| M3 | Audio 1:1 | 21–26, 30, 32, 35 | Call with G.711/G.722 over ICE/TURN with SRTP, hold/resume, DTMF; verified incl. relay through the Edge |
| M4 | Conferences and calls | 40–42, 34, 36, 45 | Schedule/join/lobby/mute; transfer, forwarding, QoE report; verified (33, 37, 39: no goal) |
| M5 | Video | 28, 31 | H.264 UC send/receive in 1:1 and conference; verified |
| M6 | Viewing shared screens | 43 | View a desktop/application share (RDP over RTP); verified |
| M7 | Exchange and extras | 16, 20, 44, 49 (38, 47 no goal, 48 not planned, 51 deferred) | Calendar state, OOF note, conversation history, persistent chat, PSOM content; verified where documented |

Functions 27 (RTAudio, Siren, G.722.1 — not planned: licence terms), 29 (RTVideo — not planned) and 52 (file
transfer — needs captures) stay outside the milestones for now.

## Alpha gate (core workflows)

What a typical Skype for Business user does every day, end to end on Linux against an on-premises
server. Status: **built** – all six workflows exist in `commscraft-connect-cli interactive` and in the
desktop client.

| Core workflow | Works end to end? |
|---|---|
| Sign in automatically (discovery, authentication, registration) and sign out | built |
| See colleagues' presence and set your own | built |
| Chat 1:1 and in a group | built |
| Call a colleague with audio (incl. through the Edge server) | built |
| Join a scheduled meeting with audio and see who is in it | built |
| Watch a colleague's shared screen | built |
