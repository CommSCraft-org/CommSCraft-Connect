# CommSCraft Connect

<img src="assets/branding/CommSCraft-flat-icon.svg" width="152" alt="CommSCraft Connect fox wearing a communications headset" />

Clean-room, open-source Linux client for Skype for Business Server.

| | |
|---|---|
| Version | 2.2.6 |
| Servers | Skype for Business Server 2015, 2019, Subscription Edition; Lync Server 2013 |
| Platform | Linux, Wayland; Windows: a preview ZIP with the terminal client and the desktop client (video calls, screen sharing; some desktop parts follow) |
| Language | Rust |
| Crates | 68 + 2 apps (`commscraft-connect`, `commscraft-connect-cli`) |
| Tests | 1860 |
| Parity with the Windows client | 100 % ([`docs/target-app-parity.md`](docs/target-app-parity.md)) |
| Sources | Microsoft Open Specifications, IETF RFCs, ITU-T Recommendations |
| Conventions | [storytold Crafting Apps](https://github.com/storytold) |
| License | MIT or Apache-2.0 |

Not affiliated with, endorsed or sponsored by Microsoft. "Skype for Business", "Lync" and
"Microsoft" are trademarks of Microsoft Corporation, used only to name what CommSCraft works with.

## Screenshots

Demo mode (`commscraft-connect --demo --lang en`), made-up data, no network.

Window structure (default):

| Contacts | Conversation window, notifications |
|---|---|
| ![Contacts](docs/ui/screenshots/main-contacts.png) | ![Conversation window and notifications](docs/ui/screenshots/windows.png) |

Modern layout (Options → General → Interface):

| Chats | Contacts |
|---|---|
| ![Modern layout: chats](docs/ui/screenshots/modern-chats.png) | ![Modern layout: contacts](docs/ui/screenshots/modern-contacts.png) |

More: [`docs/ui/README.md`](docs/ui/README.md#screenshots-of-the-build).

## Functions

| Area | Functions |
|---|---|
| Sign-in | Autodiscover (HTTPS only), DNS SRV, a CommSCraft Core found through `/.well-known/commscraft` with SIP over secure WebSocket (RFC 7118) and sign-in at its OpenID Connect identity provider (system browser with PKCE, device grant on the command line, DPoP-bound tokens), TLS 1.2/1.3 with hybrid post-quantum key exchange (ML-KEM) where the server offers it, NTLM, Kerberos, TLS-DSK with user certificate, MS-SIPAE signing, registration with GRUU, home-pool redirect, keep-alive, in-band provisioning, sign-out |
| Presence, contacts | own state, contacts' presence, contact list (server or Exchange), privacy relationships, blocking, address book search, distribution lists, offline address book, photos (directory, Exchange), managed people and delegates, "Mobile", "Video capable" |
| Instant messaging | 1:1 with typing indicator, group conversations, invitations, delivery reports, messages to signed-out colleagues as missed messages (Exchange), persistent chat rooms, file transfer 1:1 |
| Audio calls | G.722, G.711 (Skype for Business), Opus between CommSCraft clients, SRTP (between CommSCraft clients AES-256-GCM, keyed by DTLS 1.3 with a hybrid post-quantum key exchange), ICE, MS-TURN relay (UDP IPv4/IPv6, TCP 443), DTMF, mute, hold, music on hold, early media, call admission control, ALSA/PipeWire |
| Call features | call back, anonymous callers, gateway callers, transfer (blind, consultation), forwarding, simultaneous ring, team and delegate calls |
| Video, screen sharing | H.264 UC calls and meeting video (Skype for Business), AV1 or VP9 between CommSCraft clients, viewing shared screens and RDP windows (1:1, meetings), sharing own screen or window (1:1, meetings), controlling a window shared with us and letting others control our screen or a window shared over RDP (1:1 and meetings, CLI and desktop client) |
| Meetings | schedule, join by address or link, lobby, roster, A/V MCU (SRTP/SSRTP), whiteboards, polls, slide count and position, presenter controls; end-to-end encrypted meeting audio, video and shared screens at a CommSCraft Core (MLS with a post-quantum suite, SFrame; up to 100 participants, safety numbers), and their whiteboards, polls, shared notes and presentations (OpenDocument `.odp`, drawn on the stage, moved on by anyone, presenter notes kept local) end to end too: sent in the meeting's MLS group, the server never sees them, padded so it does not learn their sizes either (Opus at a constant rate, video frames padded inside SFrame) |
| Exchange | photos, unified contact store, calendar state, out-of-office note, conversation history |
| Desktop client | window structure of the Windows client (default) or Modern layout (one window), notification area icon, command palette; the meeting stage as a gallery of tiles (photos, names, audio state, our own tile) |

## Beyond the Windows client

Local on the device; not counted in the parity.

| Function | Where |
|---|---|
| Connection quality (loss, jitter, round trip, codec, path, rating) | call window; CLI `/quality` |
| Echo cancellation, noise suppression, gain control (`sonora`) | Options → Audio device; CLI `/voice` |
| Search in messages and Exchange history | search |
| Background blur or picture (MediaPipe Selfie Segmentation, tract) | Options → Video device; CLI `/background` |
| Avatar instead of the camera | Options → Video device; CLI `/background avatar` |
| Automatic framing, light correction | Options → Video device; CLI `/improve` |
| Data saver (one stream, ≤ 250 kbit/s, 15 fps) | Options → Video device |
| Live captions (Whisper, tract; GPU over Vulkan) | call window → More; CLI `/captions` |
| Caption translation de ↔ en (OPUS-MT) | call window → More; CLI `/translate` |
| Transcript, only with everyone's consent | call window → More → Save a transcript |
| Ctrl+M mute, push-to-talk (space), global shortcuts | Options → Audio device |
| Switch speaker and microphone during a call | call window, footer |
| Pinned conversations | conversation list |
| Command palette | Ctrl+Shift+P |
| Screen readers (Orca over AT-SPI), keyboard-only use (lists as one Tab stop with arrow keys, F6 between regions, a visible focus ring), high contrast, scaling to 200 % | desktop client; the CLI in a terminal is a text-only alternative |

Local models (not bundled):

| Model | Size | Source |
|---|---|---|
| Whisper small | about 1.5 GB | [onnx-community/whisper-small](https://huggingface.co/onnx-community/whisper-small) |
| OPUS-MT de ↔ en | about 0.6 GB per pair | University of Helsinki |

- Installed only after confirmation in the setup assistant (first start, Options → Audio device → Local models).
- Every file checked with SHA-256.
- Location: `~/.local/share/CommSCraft-Connect/models/`; Flatpak `~/.var/app/io.github.CommSCraft_org.Connect/data/CommSCraft-Connect/models/`.
- CLI: `commscraft-connect-cli models list|install|remove`.

## Not planned

| Function | Reason |
|---|---|
| Skype for Business Online, Microsoft Teams | retired or other protocol |
| RTAudio, RTVideo | Microsoft licence |
| G.722.1 / Siren, SILK | licence terms |
| Telephony with phone numbers (dialling, emergency calls, voicemail, call park, response groups) | no goal |
| PowerPoint slides in meetings | Office Online Server support ends 2026-12-31 |

## Requirements

| Requirement | Note |
|---|---|
| Rust stable | build |
| ALSA development files | `libasound2-dev` / `alsa-lib` |
| Wayland session | X11 not supported |
| Linux 6.12+ with Landlock | received video (decoder sandbox); `COMMSCRAFT_VIDEO_UNCONFINED=1` without sandbox at own risk |
| PipeWire with camera support | Flatpak camera portal; Gentoo `media-video/pipewire[v4l]` |
| StatusNotifierItem host | notification area icon; GNOME: extension "AppIndicator and KStatusNotifierItem Support" |
| `CRAFT_FONTS_DIR` (optional) | embeds [craft-fonts](https://github.com/storytold/craft-fonts); else system sans font |

## Build and run

```
cargo build --release
./target/release/commscraft-connect                      # sign-in screen; --ca-file PEM for an enterprise CA
./target/release/commscraft-connect --demo               # made-up data, no network; --lang de|en
./target/release/commscraft-connect --layout modern      # Modern layout for this run
./target/release/commscraft-connect-cli audio-check      # local microphone and speaker check
./target/release/commscraft-connect-cli interactive --aor sip:USER@DOMAIN --user NTLM_USER --domain NTLM_DOMAIN --authorized
```

- `commscraft-connect-cli` connects only with `--authorized` (systems you may test).
- `commscraft-connect-cli` without arguments prints the usage.
- Installation packages (Flatpak, AppImage, deb, rpm, Arch) and the Windows preview of the terminal and the desktop client (ZIP): [`docs/releases.md`](docs/releases.md).

## Documentation

| File | Content |
|---|---|
| [`ROADMAP.md`](ROADMAP.md) | stage, numbers, progress log |
| [`docs/roadmap.md`](docs/roadmap.md) | milestones, current focus |
| [`docs/releases.md`](docs/releases.md) | version scheme, packages, installation, attestations, OpenPGP signature |
| [`docs/gaps.md`](docs/gaps.md) | what is missing |
| [`docs/target-app-parity.md`](docs/target-app-parity.md) | the 52 functions and their state |
| [`docs/ui/README.md`](docs/ui/README.md) | desktop interface, screenshots |
| [`docs/security.md`](docs/security.md) | threat model, rules per crate |
| [`SECURITY.md`](SECURITY.md) | reporting a vulnerability privately, supported versions |
| [`docs/data-lifecycle.md`](docs/data-lifecycle.md) | which data is kept where, and how it is removed |
| [`docs/native-boundaries.md`](docs/native-boundaries.md) | native libraries and `unsafe` exceptions |
| [`docs/architecture.md`](docs/architecture.md) | layers, crates |
| [`docs/interop-tests.md`](docs/interop-tests.md) | owner test cases against real servers |
| [`docs/protocol/`](docs/protocol/) | protocol analysis, evidence, sources |
| [`AGENTS.md`](AGENTS.md) | rules for contributors and AI agents |

## Clean room

- Protocol behaviour only from Microsoft Open Specifications, IETF RFCs and ITU-T Recommendations, cited by document, edition, section and page.
- No specification PDFs in the repository.
- No code, assets, icons or text from Microsoft products.
- Other open-source implementations: read to confirm only, cited, never copied.
- Tests against real servers: only the owner, on authorized systems; results not published.

## License

MIT ([LICENSE-MIT](LICENSE-MIT)) or Apache-2.0 ([LICENSE-APACHE](LICENSE-APACHE)), at your option.
Copyright (c) 2026 the CommSCraft contributors.
