# Native interfaces and `unsafe` boundaries

> **Last reviewed:** 2026-12-13 · **Last updated:** 2026-12-28 · **Change:** minor (Windows: FFmpeg under the LGPL built with MSVC, the video adapter tested on Windows in the CI; SR-54 the DNS servers of the adapters on Windows in `net::dns_win`; the administrators' files and the Program Files folder in `private-file`; Windows Kerberos security package in `kerberos-sspi`, the console password prompt through `rpassword`; Windows owners and access lists of the private files in `private-file`; DTLS-SRTP on AWS-LC with post-quantum key exchange in vendor/dimpl; TLS on AWS-LC with post-quantum key exchange)

The workspace forbids `unsafe` code (`unsafe_code = "forbid"` in `Cargo.toml`). This page lists
every place where CommSCraft still reaches native code: the four reviewed exceptions with
`unsafe` code of our own, and the native libraries linked through third-party bindings. The
security rules for each are in [`security.md`](security.md); the review owner of every row is
the maintainer.

**Keeping it current:** the CI job `docs` runs `scripts/check_native_boundaries.py`, which fails
when a file allows `unsafe_code`, a crate relaxes the workspace's `forbid`, or `Cargo.lock` gains
a `-sys` crate that is not named on this page. Update this page in the same pull request – also
when a binding, the linked library or its isolation changes.

## `unsafe` code of our own

| Location | Native library | What it does | Ownership and lifetime assumptions | Isolation | Tests |
|---|---|---|---|---|---|
| `crates/video-ffmpeg/src/hw.rs` (crate denies, module allows) | FFmpeg (`libavcodec`, `libavutil`) through `ffmpeg-sys-next`, VA-API driver | VA-API device and surface pool for H.264 encoding and decoding, DMA-BUF export of decoded surfaces | Pointers only from FFmpeg's own allocators, checked for null; reference-counted buffers released exactly once in `Drop`; return codes checked before use; no pointer leaves the module | Received video is decoded in the sandboxed helper process (Landlock, seccomp allow list, no network) | `crates/video-ffmpeg/src/tests.rs`, `crates/video-ffmpeg/tests/oversized.rs` |
| `crates/wayland-activation/src/lib.rs` (crate denies, two items allow) | `libwayland-client` (loaded at run time, `dlopen`) through `wayland-backend` | Brings the main window to the front with an xdg-activation token | `wl_display` and `wl_surface` come from the live eframe window and are forgotten before it goes; a lock keeps them from being forgotten during the call; the token is checked before use | Runs in the desktop client (not sandboxed); input is only the token from the notification server | `crates/wayland-activation/src/lib.rs` (token checks) |
| `crates/private-file/src/win.rs` (crate denies, module allows; Windows only) | `advapi32`, `kernel32`, `shell32`, `ole32` through `windows-sys` (Microsoft's bindings) | Reads the owner and the access list of an opened private file or directory and sets a protected access list (this user, the system, the administrators) on what the crate creates (SR-88); checks that the administrators alone control a file of theirs and its directory, and finds the Program Files known folder (`shell32` SHGetKnownFolderPath, `ole32` CoTaskMemFree) for the authentication policy (SR-90); the TrustedInstaller SID from its text (ConvertStringSidToSidW, freed once with LocalFree) | Handles only from open `std::fs::File`s, borrowed for the call; the security descriptor GetSecurityInfo allocates is freed once in `Drop`, the owner and access list pointers are used only while it lives; SIDs are copied into fixed buffers of the largest SID size after `IsValidSid`; the ACL is built in a fixed buffer the calls bound; the token's user and default owner (TokenUser, TokenOwner) are read into an aligned fixed buffer and their SID copied; the folder path the shell allocates is read up to its NUL (at most 32 768 units), copied and freed once with CoTaskMemFree; return codes checked before use; no pointer leaves the module | Runs in the client (not sandboxed); input is only the metadata of files in the user's own folders | `crates/private-file/src/lib.rs` (`windows_tests`, on `windows-latest`) |
| `crates/kerberos-sspi/src/win.rs` (crate denies, module allows; Windows only) | `secur32`, `kernel32` (the clock, for the context's remaining time) through `windows-sys` (Microsoft's bindings) | The Kerberos security package for the sign-in (SR-109): AcquireCredentialsHandleW (signed-in user or principal and password), InitializeSecurityContextW (integrity, channel bindings), QueryContextAttributesW (signature size), MakeSignature and VerifySignature for the MIC | Every pointer passed points into buffers of the module that live past the call (UTF-16 names, the password copy wiped on drop, the channel bindings laid out in a byte buffer); the output token SSPI allocates is copied and freed with FreeContextBuffer at once; credential and context handles released exactly once in `Drop`, a context keeps its credential alive; status codes checked before any output is used; no pointer leaves the module | Runs in the client (not sandboxed); input is only the service host names (checked before the call) and the server's signatures | `crates/kerberos-sspi/src/lib.rs`, `crates/kerberos-sspi/src/win.rs` (on `windows-latest`) |
| `crates/net/src/dns_win.rs` (crate denies, module allows; Windows only) | `iphlpapi` through `windows-sys` (Microsoft's bindings) | The DNS servers of the network adapters that are up, for the SRV lookups of the discovery (Windows has no `/etc/resolv.conf`): GetAdaptersAddresses without unicast, anycast, multicast addresses and friendly names; the adapters ordered by their interface metric | The adapter list is written into an 8-byte aligned buffer of the module (16 KiB first, at most 1 MiB, asked again at most four times with the size Windows names); every adapter and server pointer is checked to be aligned and to lie with its whole structure inside the buffer before it is read, and the walk is bounded (256 adapters, 16 servers each); only up to 28 octets of each socket address are copied out, after the same check, and read in safe code (`dns::windows_sockaddr`); no pointer leaves the module | Runs in the client (not sandboxed); input is the system's adapter list; the servers found are only asked for SRV hints, whose targets are checked against the SIP domain (SR-16) | `crates/net/src/dns_win.rs`, `crates/net/src/dns.rs` (on `windows-latest`) |

## Native libraries through third-party bindings (no `unsafe` of our own)

| Crate of ours | Native library | Binding | Linked | Platform | Isolation and notes |
|---|---|---|---|---|---|
| `video-ffmpeg` | FFmpeg (`libavcodec`, `libavformat`, `libavdevice`, `libavutil`, `libswscale`) | `ffmpeg-next` / `ffmpeg-sys-next` | dynamically, the system's; on Windows the DLLs of the LGPL build with MSVC (`packaging/windows/ffmpeg-lgpl.sh`, so far in the CI) | Linux; Windows on the CPU (the VA-API module is Linux only) | Hostile video only in the sandboxed decoder process (Linux; on Windows no such process yet, so the client does not decode video there); sizes bounded before decoding |
| `audio-alsa` | `libasound` | `alsa` / `alsa-sys` | dynamically | Linux | Device names only from the ALSA list or checked; buffers bounded |
| `audio-alsa` | WASAPI (Windows), CoreAudio and AudioToolbox (macOS) | `cpal` / `windows`, `coreaudio-rs`, `objc2-core-audio`, `objc2-audio-toolbox` | the system's frameworks | Windows, macOS | Device names checked (printable, no format or bidi characters); the device at its own rate, converted by a bounded resampler; queues bounded to 4 frames; the stream on its own thread, stopped before a device is reopened. On Linux `cpal` is in the lock file only, not linked (its ALSA binding is the version `audio-alsa` uses, 0.11) |
| `commscraft-connect-cli` | the Windows console (`kernel32`) | `rpassword` / `windows-sys` | the system's | Windows | Reads the password with the console's echo switched off and restores the mode; elsewhere the CLI uses `stty` as before |
| `gssapi` | `libgssapi_krb5` (MIT Kerberos or Heimdal) | `libgssapi` / `libgssapi-sys` | dynamically; the Flatpak bundles MIT Kerberos from source | Linux | Only GSSAPI calls of the MS-SIPAE sign-in; tokens bounded; the Flatpak's Kerberos is compared with upstream weekly (`native-components`) |
| `screen-capture`, `audio-devices` | `libpipewire`, `libspa` | `pipewire` / `pipewire-sys`, `libspa-sys` | dynamically | Linux | Camera and screen frames size-checked into bounded queues |
| `video-wayland`, `wayland-activation`, desktop client (winit) | `libwayland-client` | `wayland-backend` / `wayland-sys` | at run time (`dlopen`) | Linux | Window process of the video helper has only its compositor connection |
| desktop client (fonts) | `libfontconfig`, `libfreetype` | `crossfont` / `yeslogic-fontconfig-sys`, `freetype-rs` / `freetype-sys` | dynamically | Linux | Only installed system fonts |
| desktop client (keyboard) | `libxkbcommon` | `xkbcommon-dl` | at run time (`dlopen`) | Linux | – |
| `net`, `tlsdsk`, `client`, `srtp`, `call-media`, `vendor/dimpl` | AWS-LC (C and assembly compiled into the binary) | `aws-lc-rs` / `aws-lc-sys` (through rustls) | statically | all | Cryptographic primitives of TLS, including the post-quantum ML-KEM hybrids, of DTLS-SRTP (`dimpl`, carried in `vendor/dimpl` with ML-KEM-1024/768 from `aws_lc_rs::kem`, no `unsafe` of its own) and of AES-GCM SRTP; built from the crate sources with the C compiler (no network at build time); covered by `cargo audit` |
| `tlsdsk` | – (C and assembly compiled into the binary) | `ring` | statically | all | The TLS-DSK user key and its certificate request; covered by `cargo audit` |

`-sys` crates in `Cargo.lock` that are not linked on Linux, or carry no native library:
`libbz2-rs-sys` (bzip2 written in Rust, behind the `bzip2` crate; `client` unpacks Cisco's
OpenH264 archive with it, bounded to the pinned library's size), `clang-sys` (build time only, for the FFmpeg bindings), `linux-raw-sys` and `dirs-sys` (Rust
system call and directory wrappers, no C library), `renderdoc-sys` (loaded by the GPU layer
only if a RenderDoc capture tool is present), and the other platforms' `core-foundation-sys`,
`security-framework-sys`, `objc-sys`, `windows-sys`, `jni-sys`, `jni-sys-macros`, `ndk-sys`,
`js-sys` and `web-sys`.

## Who keeps the libraries up to date

The libraries linked dynamically are the distribution's packages (native packages) or the
Flatpak runtime's; their patch state follows the distribution or runtime. The Flatpak bundles
MIT Kerberos from source; the `native-components` workflow fails when upstream has a newer
release. Rust bindings are updated through Dependabot and checked by `cargo audit`.
