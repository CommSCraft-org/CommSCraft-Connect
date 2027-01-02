# Where CommSCraft falls short of the Skype for Business client

> **Last reviewed:** 2026-11-01 · **Last updated:** 2027-01-02 · **Change:** minor (a meeting that takes a single application gets a window, never the desktop; Windows: the system's toast notifications; Windows: video calls in the terminal client; the confinement of the video helper; Windows: cameras listed through the Windows Runtime and opened through FFmpeg's DirectShow input; Windows: Cisco's OpenH264 downloaded by the program into the stand-in's place beside it; Windows: Opus in the terminal client through the FFmpeg it ships, the DLLs with their licences and sources in the preview ZIP; Windows: H.264 encoding through OpenH264 with the FFmpeg built there, Media Foundation last; Windows: FFmpeg under the LGPL built with MSVC, the video adapter tested on Windows in the CI; Windows preview ZIP; the authentication policy on Windows; Kerberos on Windows through SSPI; Windows and macOS: client library and terminal client build and pass their tests; OpenDocument presentations and up to 100 participants in end-to-end meetings; shared notes of end-to-end meetings, content and video sizes padded; whiteboards and polls of end-to-end meetings end to end; web services from the own side first outside the company network and media relays on IPv6-only networks; the internet relay from outside at a CommSCraft Core; shared screens in AV1 at a CommSCraft Core; screens shared as video in Skype for Business meetings, sharing by the server's capabilities; shared screens of end-to-end meetings; end-to-end meeting video; end-to-end meetings in the client; issuing member credentials of end-to-end meetings; delivery service of end-to-end meetings; member credentials of end-to-end meetings; SFrame keyed by MLS; the post-quantum MLS suite of end-to-end meetings; DTLS-SRTP with a hybrid post-quantum key exchange; AES-256-GCM media keys over post-quantum TLS; video of several participants through a forwarding unit)

The work list, ranked by how much each item blocks the alpha gate in
[`roadmap.md`](roadmap.md#alpha-gate-core-workflows) (**A** = blocks alpha). Each entry says what is
missing, the evidence, and which document tracks it. Agents: pick from the top, check open PRs
first, and update this file when a gap closes.

State of the code (2026-10-31): sign-in, presence, IM (1:1 and group), address book search and
audio calls over UDP exist and are usable in `commscraft-connect-cli
interactive`. The list below says
what is still missing per milestone, followed by the open points found in the analysis.

## Blocking (A)

| # | Gap | Evidence / tracking | Milestone |
|---|---|---|---|
| 1 | Nothing open: the owner uses the client and reports problems as issues; the capture questions are kept as owner test cases IT-01 … IT-33 | [`interop-tests.md`](interop-tests.md) | all |
| 2 | Sign-in: nothing open; NTLM, Kerberos, TLS-DSK with a user certificate, discovery, TLS, registration, provisioning and sign-out exist | functions 1–8, 50 | M1 |
| 3 | Presence and IM: nothing open; the contact list in Exchange (unified contact store), the offline address book (full and delta files, disk cache, daily update after a random initial delay, address book policy, normalization rules, search, reverse number lookup), presence (also as colleagues see it, after the container manifest), contact list editing, privacy relationships and blocking, 1:1 and group IM, typing, address book search, distribution list expansion and contact photos (directory and Exchange) exist | functions 9–19 | M2 |
| 4 | Audio 1:1: IPv6 relays are allocated and offered (21). A peer without any relay candidate is reached through our relay when its addresses are reachable from the Edge; behind a NAT without relay and without a server-reflexive candidate it cannot be reached by any client – MS-TURN relays only from peers the client sent to (§3.2.4.2), and its public address is unknown; calls with ICE over UDP, TCP host connections (TCP-only mode, artificial active candidate) and the TCP relay (443), TURN, SRTP, G.722/G.711 (Opus between CommSCraft clients) and DTMF, peer info, early media also of forked calls and the early answer as the callee exist | functions 21–26, 30, 32, 35 | M3 |
| 5 | Conferences and calls: nothing open (telephony with phone numbers is no goal); scheduling meetings (create, list, change, cancel; presenters, invitees and options; the static meeting), joining meetings (address or link), lobby, conference audio (SRTP sent, SRTP/SSRTP received), muting, announcements and their language, the presenter commands with meeting options in the running meeting, call transfer, forwarding, quality reports and team/delegate ringing, recording meetings, delegates and calls on behalf of the boss exist | functions 34, 36, 40–42, 45 | M4 |
| 6 | Video H.264 UC: nothing open (AV1/VP9 between CommSCraft clients exist besides it); video added to a running audio call works both ways (ours, the other side's – the lab's Windows client has no camera). Not done by decision: temporal enhancement layers (optional – a simulcast stream has "one base layer and 0 or more enhancement layers", [MS-H264PF] §3.1.5.3, p. 23), more than three simulcast sizes (a source request decides what is sent), Reed-Solomon FEC (not specified, PL-06), GPU decoding without a Wayland compositor (measured, file 23: copying the picture back costs more than decoding on the CPU). the RTP payload of one layer (`h264uc`), camera capture, H.264 encoding on the GPU (VA-API) or with libx264, and decoding (`video-ffmpeg`), the video media description (`sdp::video`), PLI and VSR (`rtp::feedback`), the video stream core (`media::video`) and its transport in `call-media`, video calls in the session, bandwidth estimation and rate adaptation (`media::rate`), picture control through SIP INFO (`session::media_control`), simulcast in up to three sizes (`media::video`, CLI) exist, the video window in its own process with Landlock and a system call filter, bandwidth management of the video stream exist | functions 28, 31 | M5 |
| 7 | Viewing and sharing screens: nothing open. A meeting whose application sharing MCU takes a single application (`singleApplication`) gets a single window, never the whole desktop (the desktop's dialog lists windows only, the desktop entries are off). Sharing one's own screen 1:1 works in the CLI (ScreenCast portal, PipeWire, video-based screen sharing); in the desktop client too (Present menu); in meetings through the application sharing MCU. Viewing a window shared over RDP and a screen shared by video, 1:1 and in meetings, also in ad-hoc conferences created by `commscraft-connect-cli`, exists; so does controlling a window shared with us 1:1 over RDP once the sharer hands control over ([MS-RDPEMC]). Letting the viewer control our own screen shared 1:1 over RDP exists in the CLI (`rdp-share`: own RDP server, graphics pipeline, sharing manager on `encomsp`, input through the RemoteDesktop portal; `/sharerdp`, `/grant`, `/givecontrol`) and in the desktop client (Present menu, sharing bar with *Give control*, the request in a window of its own), and there the share starts as video with RDP beside it and switches to RDP when control is granted, as the Windows client does. Control in meetings exists both ways: asking for control of a screen shared in a meeting, and sharing the own screen over RDP to the meeting's application sharing MCU so attendees may ask for and get control (CLI `/sharerdp N`, desktop client *Share my screen – control possible* in a meeting); a single window may be shared with control too (*Share a window – control possible*) | function 43 | M6 |
| 8 | Exchange and extras: nothing open (persistent chat needs a Skype for Business Server 2015 pool, IT-05) whiteboards and polls are created (the OC package of MS-PSOM §3.2.4.1.4), whiteboards shown and drawn on in the desktop client, polls voted on, slides counted and followed (SILK deferred until the owner's legal clearance; UCWA not planned); the calendar and out-of-office state, the conversation history in Exchange and voicemail (list, listening; the service needs Exchange UM), the response group agent and persistent chat exist | functions 20, 44 | M7 |
| 9 | Graphical user interface (egui): all four phases done (QA report in [`ui/README.md`](ui/README.md#qa-phase-4-of-the-earlier-three-pane-layout)), then the window structure of the Windows client with an own look and, switchable in the options, the Modern layout (one window with rail, list, conversation and contact card; main window with tabs, conversation and call windows, notifications, menus, options with 13 areas; what is not built is disabled with the reason; telephony is no goal); phases 1–3 exist (screens with capability gates; local preferences and favourites; the address book search on the server; the session adapter with sign-in, contacts, presence, chat 1:1 and group, audio calls, meetings – in its main flows; persistent chat rooms – tested offline; contact photos, appointments from Exchange and the password in the keyring on request (with automatic sign-in at the start), distribution groups in the contact list, editing the contact list (also in Exchange), the New view and relationships, the personal note, be right back, off work, reset status and the status automation when idle, meeting control (lobby, roles, remove, lock, mute), joining by link, planning, changing and cancelling meetings, the meeting audio and joining with video (connected), viewing a screen a Windows participant shares in a meeting;  saving and reading IM conversations in the Exchange Conversation History folder, rating calls, chats that start and arrive as in the Windows client, calls with embedded video on the conversation window's stage and the self view, tabbed conversations, speaker and microphone chosen separately and their device test, meeting options and grouped participants, the meeting entry info and the join meeting audio question, call lines in the conversation, the contact menu, reopening conversations after signing in, the offline address book, emoticons, the contact card, ending a meeting for everyone, contact photos over UCWA (also for distribution group members), copying a contact to another group and appearing offline; alphabetical sorting regardless of case and accents, the add menu, the meeting options dialog and the fonts and icons (craft-fonts, Noto Emoji, Lucide); attended transfer from the interface, autostart and the sound device for calls; desktop notifications through the notification service of the desktop (`org.freedesktop.Notifications`: incoming calls with answer and decline, invitations, new messages while the window is not seen – shown by the session worker, so also while the window gets no frames), a notification area icon with the own status and a menu (open, status, notifications off, quit; closing the window keeps CommSCraft running there) and SIP compression as a sign-in option; spell checking in the composer (Hunspell dictionaries through zspell; misspelled words underlined, suggestions on a right click); formatted messages (`text/html` received and shown bold, italic, underlined, struck through and coloured; our own messages in the font set in the options, sent formatted where the other side accepts it – as RTF where it takes RTF, whose colour the Windows client shows); video calls and viewing screens shared 1:1, meeting content with voting); the options without gaps: emoticons shown or as typed, Do not disturb while the own screen is shared, conversations from strangers declined, the own picture shown or hidden, how to join a meeting's audio, where recordings go; the whiteboard shown and drawn on; messages to signed-out contacts as missed messages through Exchange (offline IM); missing: the Linux screen reader bridge (waits for AccessKit on zbus 6) | [`ui/README.md`](ui/README.md) | GUI |

## Open points from the analysis – closed (2026-10-31)

Full list with status: [`protocol/conflicts-gaps-open-points.md`](protocol/conflicts-gaps-open-points.md);
evidence of the closing pass: [`protocol/evidence/39-evidence-for-open-points.md`](protocol/evidence/39-evidence-for-open-points.md)
(OB-39 … OB-51).

No point needs more document research. Of 25 open points, 22 are closed by a normative source, by
design or as not needed; of 19 gaps, 16 are closed or no evidence problem (counted from the
generated list, 2026-10-31). What remains is server or
Windows-client behaviour that only a capture can show. These are the owner test cases in
[`interop-tests.md`](interop-tests.md). Each one has a default, so none blocks offline work.

| Closed how | Points |
|---|---|
| Normative source found (fourth pass) | O-AW-1 (OB-39), O-TU-1 (OB-41), O-IC-1 (OB-42), O-NL-1 (OB-43), O-DL-1 + K-DL-1 (OB-44), O-RD-2 (OB-45), O-QE-1 (OB-47), O-EX-1/2/4/5 + L-15 (OB-48) |
| Closed by interop | O-CP-1, O-CP-3, K-CP-1: header layout, bit order and offset coding settled; `commscraft-connect-cli --compression` negotiates compression |
| By design | O-EX-3 (OB-49), L-03 and L-07 (OB-51) |
| Earlier passes | O-SIP-1, O-PR-1, O-AD-1, O-AD-2, O-CP-2, O-PV-3, O-BW-1, L-01 … L-10, L-12, L-14, L-17, L-18 |
| Sources obtained during development | L-19 (ITU-T G.711/G.722 incl. digital test sequences, 2026-10-28) |

| Interop test | Point | Default until tested |
|---|---|---|
| IT-01 | O-CB-1 Join Manager with a non-Windows `User-Agent` | Browser page, focus URI from the HTML |
| IT-02 | O-RD-1 pre-connection PDU for desktop sharing | None, configurable |
| IT-03 | O-RD-2 sharer towards a viewer without RemoteFX | Advertise only implemented codecs |
| IT-04 | L-11 typing indicator body | Secondary format (OB-16) |
| IT-05 | L-16 persistent chat INVITE/INFO | Secondary values (OB-17) |
| IT-06 | L-13 SfB transfer headers | RFC flow plus documented MS headers |
| IT-07 … IT-11 | Conflicts K-RE-1, K-CA-1, K-CS-2, K-E9-1, K-CK-1 | Decision recorded in the conflict |
| IT-13 | O-EX-3 (optional) | Own layout |
| IT-14 | NTLM flags offered by current servers (OB-43) | Refuse weaker offers |
| IT-15 | Client version policy and the CommSCraft User-Agent (RG-50) | Report the block to the user |
| IT-16 | SIP access points in the unauthenticated Autodiscover Domain resource; HTTPS on lyncdiscover | DNS SRV |
| IT-17 | Registrar redirect to the home pool (O-RG-1) | Signed TLS redirect only |
| IT-18 | TLS 1.2 handshake with the pool (SfB 2015 CU9+/2019 CU1+) | No TLS 1.0/1.1 |
| IT-19 | First complete sign-in with `commscraft-connect-cli` | – |
| IT-20 | K-CI-3 invitation INVITE (`application/ms-conf-invite+xml`) of the Windows client | Reported only; join with `/join N` |
| IT-21 | Group IM against the conferencing server | – |
| IT-22 | O-IC-2 length rule for STUN-02 checks with MI and FINGERPRINT | RFC 5389 rule |
| IT-23 | First audio call (inside and through the Edge) | Encryption as provisioned, no plaintext fallback |
| IT-24 | Audio call with UDP blocked (TCP relay on 443) | UDP first, TCP relay as additional candidates |
| IT-25 | Hold and resume in both directions | No audio sent while held |
| IT-26 | Long call (≥ 5 min) with RTCP reports | Peer and server accept our MS-RTP reports |
| IT-27 | Address book search with NTLM channel bindings | Bound to the TLS connection (issue #42) |
| IT-28 | Call with early media (announcement or gateway) | No speech sent before the answer; PRACK for reliable 183 |
| IT-29 | Calls with call admission control enabled | Refused paths not used; reservation cancelled at the end |
| IT-30 | Join a meeting with audio (link, lobby, mute) | Meeting link without credentials; nothing joined without the command |
| IT-31 | Calls in from a gateway, call back | The caller's number shown; numbers are not dialled |
| IT-32 | Call transfer (blind, with consultation, being transferred) | REFER only in a call dialog; Replaces only for our own calls |
| IT-33 | Call forwarding and simultaneous ring | Only checked targets published; private category |

## CommSCraft Core (beyond parity)

Done: discovery through `/.well-known/commscraft`, sign-in over SIP over secure WebSocket, and
sign-in at the server's OpenID Connect provider with DPoP-bound tokens (browser and device grant,
refresh tokens in the keyring on request; before the token ends a new connection with fresh
tokens takes the registration over, so running calls go on; the server's address book
services take the same token; calls between CommSCraft clients keyed with DTLS-SRTP and AES-GCM
SRTP where the server announces it, its key exchange hybrid post-quantum with SecP384r1MLKEM1024
first; from outside, through the server's edge, the media relay of its internet interface). Missing for the post-quantum rule: end-to-end meetings – their MLS suite (SR-98: hybrid
post-quantum key exchange and signatures) SFrame (SR-99), the member credentials (SR-100), the delivery service and SFrame over RTP (SR-101), issuing and keeping the credentials (SR-102) and their use in the client with SFrame audio and the display (SR-103, SR-104) exist; the Core's side and SFrame for video and shared screens do not yet – and Skype for
Business peers, which stay classical (interop).
Missing: application sharing over RDP with DTLS-SRTP (it keeps SDES; video and video-based sharing use DTLS-SRTP); ice-lite peers and IPv6 candidates in `a=candidate` for a conference server (ICE after RFC 8445 itself is there between CommSCraft clients); the simulcast layer choice per receiver of the CommSCraft Core's forwarding unit (conference audio through it is there, with a volume per forwarded participant, and video of up to four participants at once in the gallery), optional
end-to-end encryption (in place for meeting audio, video, shared screens, whiteboards, polls, shared notes and OpenDocument presentations at a CommSCraft Core, up to 100 participants; sharing with control over RDP stays off in such meetings); the Windows and macOS ports (the client library and the terminal client build and pass their tests there; Kerberos on Windows through SSPI, with single sign-on; the terminal client is in every release as a Windows preview ZIP; FFmpeg under the LGPL with MSVC and the video adapter on the CPU in the CI, H.264 through OpenH264 there, Opus in the preview with FFmpeg's DLLs in the ZIP; Cisco's OpenH264 downloaded by the program; cameras listed and opened through DirectShow; video calls in the terminal client (the camera through DirectShow, the received video decoded by the confined helper: AppContainer without capabilities, job object, mitigation policies) and screen sharing as video (the whole desktop through GDI; one monitor or window and sharing with control over RDP not yet); the desktop client builds and passes its tests on Windows (the Win32 window, Windows' toast notifications for calls, invitations and messages, Kerberos through SSPI – without a password the signed-in user's own, Kerberos only); missing: code signing, Kerberos on macOS, captions and the desktop client's Windows desktop parts – choosing one monitor or window to share (the whole desktop is shared after its confirmation window) and global shortcuts; each says so or stays off).

## Not planned for now

| Function | Reason |
|---|---|
| RTAudio | Bitstream not public; Microsoft states a licence is required |
| RTVideo | VC-1 standard is paid; frame-caching patent active (until ~2027 per Google Patents) |
| G.722.1 / Siren | Only under Polycom's licence terms (personal, not transferable, no sublicences, trademark display); not compatible with an openly redistributable client; the ITU reference code is © Polycom |
| SILK | Reference code excludes patent licences |
| Telephony with phone numbers | Not a goal (owner): dialling numbers, emergency calls with location, voicemail, call park, response group agent, phone dial-in/dial-out of meetings |
| PowerPoint slides in meetings | Not a goal (owner): shown through the Office Online Server, whose support ends on 2026-12-31 – so neither the slides' pictures nor drawing on slides (slide annotations stay counted) |
