# Evidence: MS-CONFAS – application/desktop sharing in conferences (ASMCU)

Source: [MS-CONFAS] "Centralized Conference Control Protocol: Application Sharing Extensions", edition 20250520, 50 pp. Extends MS-CONFBAS (file 18). Dependencies MS-SDPEXT (file 14, SD-80/81), MS-RTP, MS-ICE/ICE2, MS-RTASPF (file 17, PL-40 ff.), **MS-RDPBCGR**, **MS-RDPEMC** (§1.3–1.4, pp. 8–9). Product list p. 47 from OC 2007 R2 up to SfB LTSC 2024.

| ID | Requirement | Evidence |
|---|---|---|
| CS-01 | ASMCU URI = conf-uris purpose `applicationsharing`; INVITE to this URI (dial-in); dial-out is **not** supported by the ASMCU; Session-Expires 600 s | §2.2.2.1, p. 12; §3.1, p. 14; §3.2.5.1.1, p. 15 |
| CS-02 | SDP offer: at most **one** m=applicationsharing line per role; role mandatory `a=x-applicationsharing-role:sharer` or `viewer`; the MCU answers with the reversed role and `a=x-applicationsharing-session-id` | §3.2.5.1.2, p. 15; §3.3.5.2.1, p. 19 |
| CS-03 | Optional m=video for video-based screen sharing (SfB server from 2015): `a=label:applicationsharing-video`, sendonly (sharer) or recvonly (viewer); `a=x-applicationsharing-contentflow` sendonly/inactive (sharer) or recvonly/inactive (viewer); inactive only with an active m=video; violations ⇒ **488** | §3.2.5.1.2, pp. 15–16; <1>, <8> pp. 47–48 |
| CS-04 | Neither m=applicationsharing nor m=video in the initial offer ⇒ 488 | §3.2.5.1.2, p. 15 |
| CS-05 | ICE completion with final offer/answer (ICE re-INVITE) mandatory | §3.2.5.1.3, p. 16; §3.3.5.2.2, p. 20 |
| CS-06 | Role change/renegotiation: new m=applicationsharing, old line port 0 | §3.2.5.1.4, p. 16; §3.3.5.2.3, p. 20 |
| CS-07 | New sharer ⇒ the previous sharer gets a **BYE** with `ms-diagnostics-public:21000;reason="New sharer joined conference"` | §3.2.5.1.5, p. 16; §3.3.5.6, p. 24 |
| CS-08 | `a=x-capabilities:name="sendrecv|sendonly|recvonly|none";…` (names: lower case, _ , -); format error ⇒ 488; the server mirrors them as media-capabilities in the roster | §3.2.5.1.6, pp. 16–17 |
| CS-09 | RDP level: Attendee Connected PDU **GroupId = 3766552189**; FriendlyName in the Participant Created PDU = user@host of the endpoint URI | §3.2.5.2.1–3.2.5.2.2, p. 17; §3.3.5.3.1, p. 20 |
| CS-10 | Roster: media type `applicationsharing`, status sendonly (sharer) / recvonly (viewer), media-state `joining`→`connected`, session-id from entity-state/session-ids (`http://schemas.microsoft.com/rtc/2005/08/asconfinfoextensions`); label `applicationsharing` / `applicationsharing-video`; medium disconnected ⇒ media element missing | §2.2.1.1.1–2.2.1.2.1.2, pp. 11–12; §3.3.5.4–3.3.5.5, pp. 20–24 |
| CS-11 | Policies: permission `AllowUserToScheduleMeetingsWithAppSharing` false ⇒ INVITE rejected (ms-diagnostics-public 21001); `AttendeesCanShare` (attendee as sharer ⇒ 21002); capabilities `supports-application-desktop-sharing` desktop/singleApplication/none (with singleApplication the client must not share the desktop), `video-screen-sharing-enabled` | §3.3.5.7.1–3.3.5.7.3, p. 26; §3.3.5.4, p. 21 |

## Conflicts / gaps
- K-CS-1: §3.2.5.1.2 (pp. 15–16) uses both "sharer/viewer" and "sharing/viewing" for x-applicationsharing-role. The MS-SDPEXT ABNF (§3.1.5.18.2) allows only `sharer` | `viewer` ⇒ authoritative.
- K-CS-2: §3.3.5.7.2 (p. 26) ties "AttendeesCanShare" to server-mode = 13, MS-CONFPRO §2.2.1.2 declares server-mode obsolete (behaviour always like 14). For SfB, AttendeesCanShare = false is to be expected, if the server reports it at all – interop test.
- O-CS-1 (2026-11-09): in a conference created by CommSCraft (chat, audio-video, applicationsharing MCUs), the invited Windows client offers no desktop sharing ("Manage Content" only); in a conference it created itself it does. Whether the invitation (`application/ms-conf-invite+xml`, CI-30) or the conference lacks something needs a capture of the Windows client's own invitation.
- K-CS-3: The example on p. 22 uses the namespace `urn:params:xml:ns:conference-info-separator` (missing "ietf") and typographic quotes – example error.
- L-12: The actual screen/application transfer needs a complete **RDP implementation** (MS-RDPBCGR, MS-RDPEMC, possibly MS-RDPEGFX/RDPRFX); these Windows specifications are available and documented separately (file 36).

## Implementation (2026-11-09, viewing a screen shared 1:1, function 43)
- **Offer (details private):** for desktop sharing in a 1:1 conversation the Windows client sends an INVITE with `multipart/alternative`. Both parts carry an `m=applicationsharing` line (RDP, `a=x-applicationsharing-role:sharer`, SD-80/81); the preferred part also carries the screen video line of CS-03:
  - `m=video … RTP/AVP 122 123`, H.264 UC with ULPFEC, `a=label:applicationsharing-video`, `a=sendonly`;
  - `a=x-mediasettings:applicationsharing-video=required`;
  - session-level `a=x-mediabw:applicationsharing-video`.
- **Viewer (`sdp::screen`, `session`):** an INVITE whose SDP offers the screen video line rings as `IncomingScreenShare`; `/view N` answers as viewer:
  - the video line receive-only with the same label, the RDP line declined with port 0 (RFC 3264 §6);
  - the final re-INVITE after ICE gets the same answer;
  - `/hangup N` while it rings declines with 603.
- **Video:** the stream is a video call's receive path (ICE, SRTP, H.264 UC, decoder, window) without a camera. The request (VSR, RT-25) asks for up to 1920×1200 at 7.5 or 15 frames per second; the sharer adapts its picture to it. Until the first sequence parameter set arrives, the viewer asks for a key frame once a second (RTCP PLI and SIP INFO picture_fast_update).
- **K-PL-1 (found 2026-11-09):** see file 17; key frames come without the marker bit.
- **Not yet:** viewing in meetings (the application sharing MCU, CS-01 … CS-11) and RDP-based sharing (L-12).

## Implementation (2026-11-09, viewing in meetings, function 43)
- **MCU (CS-01):** the roster's `conf-uris` entry with purpose `applicationsharing` (`conf::Roster::as_uri`).
- **Sharer (CS-10):** the endpoint whose `applicationsharing` media has status `sendonly`. Its screen video – media `video` labelled `applicationsharing-video`, `sendonly` – carries a media source ID; the CLI announces the sharer once and `/viewconf N` views.
- **Viewer offer (CS-02, CS-03; `sdp::screen::viewer_offer`):**
  - `m=applicationsharing` in the viewer role with content flow `inactive`, disabled with port 0 (no RDP viewer yet);
  - `m=video` receive-only, labelled `applicationsharing-video`, H.264 UC with ULPFEC;
  - session-level `a=x-mediabw:applicationsharing-video`.
- **MCU's answer:** it keeps the RDP line at port 0 and answers the video line `sendonly`. The final offer after ICE goes out as re-INVITE with the same shape and is answered in the same way.
- **Source:** the video request (VSR, CA-13) names the sharer's media source ID; without it nothing arrives.
- **K-PL-2:** see file 17.
- **Ad-hoc conferences:** they now include the application sharing MCU (file 19, PV-12), so that the conference can carry a shared screen. Open: O-CS-1 (in a conference created by CommSCraft the invited Windows client offers no desktop sharing).

## Implementation (2026-11-23, sharing in meetings, function 43)
- **Sharer (CS-01 … CS-03, `session::share_conference_screen`):** an INVITE to the conference's
  application sharing MCU (`conf::Roster::as_uri`) with the sharer offer of video-based screen
  sharing (`sdp::screen::sharer_offer`, as in 1:1): `m=applicationsharing` in the sharer role
  with port 0, the screen video line `sendonly` labelled `applicationsharing-video`, content flow
  `inactive` (allowed with an active screen video line, CS-03); the MCU's answer starts the
  screen stream. One sharing call per conference; a
  sharer before us gets a BYE from the MCU (CS-07).
- **Desktop client:** Present → share desktop or a window in a meeting; the share is a call of
  its own with its own window and "stop presenting", not on the meeting's stage.
  desktop's screen dialog answered by the owner.

## Implementation (2026-12-24, sharing and viewing video only in meetings, function 43)
- **K-CS-4 (roster, observed in the lab):** a sharer that shares video only, without RDP, has no
  `applicationsharing` media in the roster; its endpoint carries only the screen video,
  `sendonly`. CS-10 names the sharer by the `applicationsharing` media, so such a sharer was not
  found. Now the direction of the screen video gives the role when the endpoint has no
  `applicationsharing` media; an `applicationsharing` media still decides (`conf::Roster`,
  inference from the observation).
- **The sharer follows the video requests ([MS-RTP] §2.2.12.2, VSR):** the application sharing
  MCU asks the sharer for its stream with the viewers' terms and forwards it only to viewers whose
  limit it fits; it does not transcode (observed in the lab: a stream above a viewer's limit
  reached that viewer not at all, while a viewer with a higher limit saw it). The shared screen
  is now sent at a rate of its own from the request, not the camera's sizes and rates: per H.264
  entry the lower edge of its bit rate histogram's highest requested level, the smallest of them,
  within the path and at most 2.5 Mbit/s, and never below the entries' smallest minimum bit rate
  (capped at the start rate of 1.5 Mbit/s, which applies until the first request; design). A
  clearly lower bit rate (below 60 %) opens the encoder anew with a key frame at once, a clearly
  higher one (above 160 %) at most 10 s after the last; a new rate alone asks for no key frame
  (design).
- **The viewer's estimate of its incoming path judges only loss on a shared screen (design):**
  a screen's key frames are large and, at a low rate, paced out over a long time; judged as
  queueing delay they lowered the viewer's estimate, the MCU lowered its request to the sharer
  and the rate fell step by step to a few dozen kbit/s (observed in the lab). With loss only,
  the MCU kept its request at 1 Mbit/s and the viewer saw about 15 pictures a second.
- **CS-11 (capabilities, [MS-CONFAS] §3.3.5.4; shape observed in the lab):** the application
  sharing MCU's entity-view carries `entity-capabilities` with
  `supports-application-desktop-sharing` (`desktop`, `singleApplication`, `none`),
  `video-screen-sharing-enabled` and `rdp-support-enabled` (`conf::SharingCaps`). A meeting
  whose MCU takes no screen shared as video refuses our video share with a notice (RDP only); one
  without RDP refuses the RDP share; `none` refuses both. Not reported means no limit (a
  CommSCraft Core reports none). `singleApplication` (documented, §3.3.5.7.3, p. 26: "If the
  value is 'singleApplication', clients MUST NOT initiate a sharing session to share the
  desktop"): the share is a single window – the ScreenCast or RemoteDesktop portal is asked for
  window sources only, and a stream it reports as a screen is refused (`screen-capture::Pick`);
  the engine refuses a share not marked as a window before any INVITE, as video and over RDP
  (`session::group::WINDOW_ONLY`); the desktop client turns its desktop entries off with the
  reason, the terminal client asks for a window. A share that is already running when the limit
  arrives goes on: the rule is about initiating a share (inference).
- **Viewer:** until the first parameter sets arrive, it asks for a key frame also while nothing
  arrives yet (RTCP PLI and SIP INFO `picture_fast_update`): first after 1 s, then the wait
  doubles up to 32 s, so a stopped sharer or missing keys cost no request a second (design).

## Implementation (2026-12-25, AV1 for shared screens, function 43)

- **Offer:** a shared screen's video line, shared or viewed, offers AV1 (RFC payload format
  `AV1/90000`, PT 99) before H.264 UC when this FFmpeg has SVT-AV1 and an AV1 decoder
  (`video_ffmpeg::screen_av1_available`, `sdp::video::offered_section`); without SVT-AV1 the
  screen stays H.264 UC. The answer's first format we take wins, as on the camera's
  line. A Skype for Business application sharing MCU and the Windows client answer H.264 UC
  (observed in the lab: the meeting and the 1:1 share work as before), so nothing changes there.
  A CommSCraft Core answers AV1 while every screen leg of the meeting takes it (its unit does not
  transcode, so one codec per meeting's screen).
- **Encoder (design, recomputed):** a screen in AV1 is encoded by SVT-AV1 at preset 10 with its
  screen content tools (`scm=1`: palette mode, intra block copy), on the CPU, because the GPU's
  AV1 encoders have no such tools. Measured on synthetic 1080p screen content (a scrolling
  document with a sidebar and title bar, 15 fps, 20 s), against the H.264 settings used for the
  screen until now (constrained baseline, `veryfast`, `zerolatency`):

  | Encoder | Target rate | Actual rate | PSNR | SSIM |
  |---|---|---|---|---|
  | H.264 constrained baseline | 1.5 Mbit/s | 909 kbit/s | 41.5 dB | 0.9973 |
  | SVT-AV1 preset 12, no screen tools | 1.5 Mbit/s | 599 kbit/s | 44.2 dB | 0.9972 |
  | SVT-AV1 preset 10, `scm=1` | 300 kbit/s | 262 kbit/s | 44.8 dB | 0.9978 |
  | SVT-AV1 preset 10, `scm=1` | 1 Mbit/s | 482 kbit/s | 53.7 dB | 0.9996 |

  AV1 with the screen tools gives a better picture at about a quarter of H.264's rate. Encoding
  ran at about 178 frames per second on four threads, far above the 15 frames per second
  shared. libaom with `tune-content=screen` overshot its target by about 2× in real-time mode
  and is not used for screens.

## RDP over DTLS-SRTP: not planned (2027-01-02)

- **Documented:** application sharing over RDP runs on `m=applicationsharing` with
  `TCP/RTP/SAVP` and ICE-TCP; its `a=setup` and `a=connection` give the TCP connection roles
  ([RFC 4145] §4–5). [MS-SDPEXT] 20250520 §3.1.5.10.1 (p. 27): "the a=setup attribute MUST
  have one of the following two values: 'active', 'passive'". DTLS-SRTP uses the same
  attribute for the DTLS roles, and its offerer MUST offer `actpass` ([RFC 5763] §5) – a value
  MS-SDPEXT forbids on these lines; the attribute would also carry two meanings on one line.
- **Open (no source):** no Microsoft Open Specification, IETF RFC or ITU-T recommendation
  defines DTLS-SRTP for `m=applicationsharing`, nor how the two roles of `a=setup` combine over
  one ICE-TCP connection; the application sharing MCU of a CommSCraft Core takes no RDP (it
  answers the line with port 0), so only 1:1 RDP between CommSCraft clients would use it.
- **Decision (inference):** RDP keeps SDES (RFC 4568), its key sent only over SIP over TLS –
  post-quantum TLS at a CommSCraft Core (SR-96) – and never in clear; video-based screen sharing,
  which a CommSCraft Core prefers, uses DTLS-SRTP with the hybrid post-quantum key exchange
  (SR-85, SR-97).

[RFC 4145]: https://www.rfc-editor.org/rfc/rfc4145
[RFC 5763]: https://www.rfc-editor.org/rfc/rfc5763
