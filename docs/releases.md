# Releases

> **Last reviewed:** 2026-11-21 · **Last updated:** 2026-12-29 · **Change:** minor (which security advisories apply to the native libraries of each package format; review dates for ignored RustSec notices; Windows: Opus in the terminal client through the FFmpeg it ships, the DLLs with their licences and sources in the preview ZIP; Windows preview ZIP of the terminal client; OpenPGP signature of SHA256SUMS.txt; MIT Kerberos 1.22.5 in the Flatpak)

## Version scheme
The version says how much of the Windows client's function set CommSCraft covers, measured from
the function table of [`target-app-parity.md`](target-app-parity.md) by
[`scripts/parity.py`](../scripts/parity.py):

- per function: implemented as a whole = 1, in parts = ½, not started = 0; functions that are not
  planned, need captures or wait for a legal clearance are left out;
- parity = sum ÷ counted functions, in whole percent;
- up to 0.93.11: version **0.‹parity›.‹patch›** – the patch number counted releases at the same parity;
- from **1.0.0** (the owner's choice, at 93 % parity): **1.‹minor›.‹patch›**, every release takes the next number with the patch counted from 0 to 9 only – 1.3.1, 1.3.2 … 1.3.9, then 1.4.0, 1.4.1 … 1.4.9, 1.5.0 and so on (owner rule since 1.3.0); the parity is still measured and named in the release notes;
- the suffix said the stage: **-alpha** up to 0.91.0, **-beta** from 0.91.1 to 0.92.22; since 0.92.23 the releases are regular releases without a suffix.

`python3 scripts/parity.py` prints the measurement.

## Procedure (after changes land on `main`)
1. Set the workspace version in `Cargo.toml` (and the release entry of
   `packaging/flatpak/io.github.CommSCraft_org.Connect.metainfo.xml`, the version in
   `README.md` and `ROADMAP.md` – `scripts/check_versions.py` in the docs job fails otherwise) in a
   pull request.
2. Tag `v‹version›` on `main`; the `flatpak` workflow (read-only, free runner) builds
   `CommSCraft-Connect.flatpak` as an artifact.
3. The `linux-packages` workflow (read-only, the free `ubuntu-latest` runner with the
   distributions as containers) builds the native packages as artifacts.
4. **Release gate:** the `ci` run of the tagged commit (its push to `main`) must be complete
   and green – formatting, Clippy and tests (job `rust`), the RustSec advisories with
   `cargo audit --deny warnings` (job `advisories`) and the docs check (job `docs`). A missing
   run (for example one cancelled by a later push) is not a pass: no release is made until a
   green run exists for that commit; a failure is fixed on `main` and released under the next
   version. The notes of every release get a *Checks* section with the commit, the run link,
   the date and the outcome.
5. Create the GitHub release (a regular release, marked as the latest; pre-releases up to 0.91.0) with the
   notes and attach the Flatpak bundle, the native packages, `components.txt`, the software
   bills of materials `commscraft-‹version›-sbom.cdx.json` (desktop client) and
   `commscraft-connect-cli-‹version›-sbom.cdx.json` (command-line tool) – CycloneDX 1.6, every Rust
   crate with version, package URL, licence and source SHA-256 (issue #407) – the Windows
   preview `commscraft-connect-‹version›-windows-x86_64.zip` (the terminal and the desktop client with their
   licences, a note on the preview and their SBOMs for Windows, and FFmpeg's, libopus's and the
   OpenH264 stand-in's DLLs with their licences and source tarballs; built by the `windows-preview`
   workflow, not yet code-signed) and `SHA256SUMS.txt`.
6. **Provenance check:** every package, `components.txt` and both SBOMs are downloaded again
   from the release and verified with
   `gh attestation verify FILE -R CommSCraft-org/CommSCraft-Connect --source-ref refs/tags/v‹version›`
   (repository, workflow and tag of the build); a file that fails stops the procedure and the
   release is withdrawn. The result per file (name, start of its SHA-256, verified) is added to
   the release notes; `SHA256SUMS.txt`, made when publishing, carries no attestation of its own
   and is listed as such.
7. **Signature:** the `sign` workflow (started from `main` with the tag) downloads the release
   again, checks every file against `SHA256SUMS.txt` (each entry matching, each file listed by
   its exact name) and against its build provenance attestation for the tag, and signs it with
   the release signing subkey (an environment secret only `main` can use); the maintainer checks the signature against the
   published key and attaches `SHA256SUMS.txt.asc`. The workflow stays read-only like every
   other one: the signature leaves it only as a workflow artifact.

## Verifying a download
Every file built for a release carries a build provenance attestation (issue #357; the AppImage
files and the FFmpeg source too): the
`attest` job of the `flatpak`, `linux-packages` and `windows-preview` workflows signs each file's SHA-256 with
GitHub's artifact attestation (Sigstore, without a key of ours; recorded in the public Sigstore
transparency log). It proves that the file was built by this repository's workflow from the
tagged commit – a file swapped on the release page, even together with `SHA256SUMS.txt`, fails.
With the GitHub CLI:

```sh
gh attestation verify commscraft-‹version›-debian13-x86_64.deb --repo CommSCraft-org/CommSCraft-Connect
gh attestation verify commscraft-‹version›-linux-x86_64.flatpak --repo CommSCraft-org/CommSCraft-Connect
```

The Flatpak bundle is renamed for the release; the attestation is bound to its content, not its
name. `SHA256SUMS.txt` itself is made when the release is assembled and has no attestation.

### OpenPGP signature
Since 2.1.0 every release also carries `SHA256SUMS.txt.asc`, a detached OpenPGP signature of
`SHA256SUMS.txt`; it covers every file of the release through its checksum, and needs no GitHub
account to check. The key is Ed25519 (EdDSA over Curve25519; BSI TR-02102-1 lists EdDSA) in the
version 4 key format GnuPG makes (algorithm 22; RFC 9580 keeps it for existing keys and names
version 6 keys with algorithm 27 for new ones, which GnuPG does not make yet), the same for
CommSCraft Connect and CommSCraft Core:

- primary key (certifies only, kept offline): `306F BF41 9E79 C8A9 04E6  F233 D24B 2F93 279E 4753`
- signing subkey (signs the releases, valid until 2028-12-25): `153F 505A 7C9A F5F7 1715  B146 64BD 2B8E F4C3 D7C4`

The public key is [`release-signing-key.asc`](release-signing-key.asc). Compare the fingerprint
with the one above (and with the one in the CommSCraft Core repository) before you trust it:

In a keyring of its own, so no other key you hold can pass, and bound to the subkey above:

```sh
gpg --dearmor < release-signing-key.asc > release-signing-key.gpg
gpgv --keyring ./release-signing-key.gpg --status-fd 1 SHA256SUMS.txt.asc SHA256SUMS.txt \
  | grep "VALIDSIG 153F505A7C9AF5F71715B14664BD2B8EF4C3D7C4 "
sha256sum -c --ignore-missing SHA256SUMS.txt
```

The signature says that the release's maintainer published these checksums; the attestation
says which workflow built a file from which commit. Both check a download; neither replaces the
other. OpenPGP signatures are not post-quantum yet: when GnuPG ships the post-quantum
signatures of the OpenPGP working group, the key is replaced; until then the Sigstore
attestation and the SHA-256 checksums (SHA-256 keeps 128-bit strength against Grover's
algorithm) stand beside it.

## Security advisories of the native libraries, per format
The SBOMs list the Rust crates; `cargo audit` checks them against RustSec in every CI run and
release. The native libraries are not in that check. Which advisories apply to them depends on
who ships them:

| Format | Native libraries | Whose advisories apply | Where the shipped version is listed |
|---|---|---|---|
| `.deb`, `.rpm`, Arch package | none carried: FFmpeg, ALSA, PipeWire, Kerberos, FreeType, Fontconfig and the rest are the distribution's | the distribution's (Debian DSA, Ubuntu USN, Fedora updates, openSUSE and Arch advisories); they reach the user through the system's updates | the package's dependencies (`dpkg -s`, `rpm -qR`, `pacman -Qi`) |
| Flatpak | the runtime `org.freedesktop.Platform` 25.08 and the extension `ffmpeg-full` (Flathub); MIT Kerberos 1.22.5 carried | the Freedesktop SDK's for the runtime and the extension (`flatpak update` installs them); MIT's (`MITKRB5-SA`) for Kerberos | `components.txt` of each release (exact runtime and extension builds), the manifest for Kerberos |
| AppImage | carried: FFmpeg, SVT-AV1 and noopenh264 built from their releases, and the libraries `….AppImage.libraries.txt` names (Ubuntu 24.04 packages); from the system: C runtime, drivers, Wayland, ALSA, PipeWire, Kerberos and the rest listed above | FFmpeg's security page and CVEs for the carried FFmpeg version, SVT-AV1's and Ubuntu's USN for the carried packages; the system's for what comes from the system | `….AppImage.libraries.txt` (package and version of every carried library), `ffmpeg-‹version›-configuration.txt` |
| Windows preview ZIP | carried: FFmpeg, libopus and noopenh264 built from their releases with MSVC; Cisco's OpenH264 when the user installs it | FFmpeg's and libopus's for the carried versions; Cisco's for OpenH264 | `README-preview.txt`, `sources/` and `licenses/` in the ZIP |

For the carried libraries the project is the one that ships the fix:
- The weekly `native-components` workflow fails when FFmpeg (in the AppImage's series), SVT-AV1,
  noopenh264, libopus, MIT Kerberos or Cisco OpenH264 has a newer release than the pinned one –
  security fixes come as such point releases. That check compares versions; it does not read
  advisories.
- So before each release the security pages of these projects are read for the pinned versions
  (FFmpeg <https://ffmpeg.org/security.html>, MIT Kerberos <https://web.mit.edu/kerberos/advisories/>,
  libopus <https://opus-codec.org/>, OpenH264 <https://github.com/cisco/openh264/releases>) and the
  carried packages of the AppImage against Ubuntu's USN for 24.04. An advisory that applies is fixed
  by moving the pin and released under the next version, with the advisory named in the notes.

## Native packages (x86_64)
Each is built in the distribution's own container against its own libraries, because the binaries
link FFmpeg, ALSA, PipeWire, Kerberos, FreeType and Fontconfig, whose versions differ between
distributions ([`packaging/linux/`](../packaging/linux/)):

| File | For | Install |
|---|---|---|
| `commscraft-‹version›-debian13-x86_64.deb` | Debian 13 | `sudo apt install ./commscraft-….deb` |
| `commscraft-‹version›-ubuntu24.04-x86_64.deb`, `…-ubuntu26.04-…` | Ubuntu 24.04 LTS, 26.04 LTS | `sudo apt install ./commscraft-….deb` |
| `commscraft-‹version›-fedora‹N›-x86_64.rpm` | Fedora (current release) | `sudo dnf install ./commscraft-….rpm` |
| `commscraft-‹version›-opensuse-tumbleweed-x86_64.rpm` | openSUSE Tumbleweed | `sudo zypper install ./commscraft-….rpm` |
| `commscraft-‹version›-arch-x86_64.pkg.tar.zst` | Arch Linux | `sudo pacman -U commscraft-….pkg.tar.zst` |

The packages contain the desktop client, `commscraft-connect-cli`, the desktop entry, AppStream data and
icons. They contain no FFmpeg: H.264 comes from the distribution (Fedora's and openSUSE's own
FFmpeg leave H.264 out; RPM Fusion or Packman provide it). Spell checking uses the distribution's
Hunspell dictionaries (recommended, not required). Checksums: `sha256sum -c SHA256SUMS.txt`.

Build inputs are fixed (issue #322): each container image is pinned by its digest, Rust is a
fixed version (the one the CI tests with), and the rustup installer is a fixed release checked
against its SHA-256. The job summary of each package lists image, `rustc`, `cargo`, rustup and
the craft-fonts commit. The rolling distributions (Tumbleweed, Arch) and the toolchain move on
only through a pull request that changes the digest or version.

## AppImage (x86_64)
One file for the distributions from glibc 2.39 on (Ubuntu 24.04 and later, Debian 13, Fedora 40
and later, openSUSE Tumbleweed, Arch), built on Ubuntu 24.04 by
[`packaging/linux/appimage.sh`](../packaging/linux/appimage.sh):

| File | What |
|---|---|
| `commscraft-connect-‹version›-x86_64.AppImage` | the desktop client; `--cli` first runs `commscraft-connect-cli` |
| `commscraft-connect-‹version›-x86_64.AppImage.zsync` | for updates by AppImageUpdate and the updaters built on it (only the changed blocks are downloaded) |
| `commscraft-connect-‹version›-x86_64.AppImage.libraries.txt` | every library the AppImage carries, with package and version |
| `ffmpeg-‹ffmpeg version›.tar.xz`, `SVT-AV1-‹version›.tar.gz`, `noopenh264-‹version›.tar.gz`, `ffmpeg-‹ffmpeg version›-configuration.txt` | the source and configuration of the FFmpeg, SVT-AV1 and OpenH264 stand-in it carries |

- Start: `chmod +x commscraft-connect-….AppImage && ./commscraft-connect-….AppImage`. It needs
  FUSE 2 or 3 (`libfuse2` or the runtime's built-in support); without FUSE,
  `--appimage-extract-and-run`.
- Updates: the update information names the latest release of this repository
  (`gh-releases-zsync|CommSCraft-org|CommSCraft-Connect|latest|commscraft-connect-*-x86_64.AppImage.zsync`).
- FFmpeg: built from its release tarball under the LGPL only (no x264, x265 or other GPL or
  non-free part, [`packaging/linux/ffmpeg-lgpl.sh`](../packaging/linux/ffmpeg-lgpl.sh)), with
  SVT-AV1 built from its release as well (the distribution's makes no requested key frame), dav1d,
  rav1e, libvpx, Opus and VA-API for the GPU. Their source and configuration are part of every
  release.
- H.264 (what Skype for Business sends and expects): Cisco pays the H.264 patent royalties only
  for its own OpenH264 binary, downloaded by the user from Cisco. So the AppImage carries
  noopenh264, OpenH264's interface without an encoder, and offers Cisco's binary: Options →
  Video device → "Download from Cisco", or `./commscraft-connect-….AppImage --cli openh264
  install`. The client fetches the pinned release (2.7.0) over verified TLS from
  ciscobinary.openh264.org only, checks the archive's and the library's SHA-256 and keeps it in
  `~/.local/share/CommSCraft/openh264/` (owner only); from the next start `AppRun` checks the
  SHA-256 again and puts that directory first in the library path. Until then video is received,
  but no H.264 is sent. Licence: <https://www.openh264.org/BINARY_LICENSE.txt> –
  "OpenH264 Video Codec provided by Cisco Systems, Inc."
- From the system: the C and C++ runtime and everything bound to the system's drivers and
  services – EGL/GL, VA-API (`libva`) and its drivers, Wayland, X11, xkbcommon, ALSA and PipeWire, D-Bus,
  Fontconfig and FreeType, Kerberos (`krb5.conf`) – so their security updates and drivers are
  the system's. The carried libraries (FFmpeg, the codecs and what they need) are updated with
  each release.
- Licences of the carried libraries: `usr/share/doc/commscraft-connect/licences/` inside the
  AppImage (`--appimage-extract`).
- Tested in CI on fresh Debian 13, Ubuntu 26.04, Fedora, Tumbleweed and Arch systems with only
  the desktop libraries installed (`packaging/linux/appimage-test.sh`).
- Build inputs: the image by digest, Rust, rustup, FFmpeg (tarball checksum; its OpenPGP
  signature checked when pinned), SVT-AV1 and noopenh264 (the tags' archives by checksum),
  appimagetool 1.9.1 and the type2 runtime 20251108 (checksums). The weekly `native-components`
  check reports newer FFmpeg, SVT-AV1, noopenh264 and Cisco OpenH264 releases.

## Flatpak
- The Rust crates are built offline from checksum-verified sources that
  `scripts/generate_flatpak_cargo_sources.py` derives from `Cargo.lock`; MIT Kerberos 1.22.5 (signature checked
  on update; `scripts/check_native_components.py` and the weekly `native-components` workflow
  report newer upstream releases; when kerberos.org does not answer, the build and the check use
  MIT's own copy on web.mit.edu, for the same version and checksum) and craft-fonts are pinned sources too.
- Manifest: [`packaging/flatpak/io.github.CommSCraft_org.Connect.yml`](../packaging/flatpak/io.github.CommSCraft_org.Connect.yml),
  runtime `org.freedesktop.Platform` 25.08.
- In the bundle: CommSCraft (MIT OR Apache-2.0), its Rust dependencies, MIT Kerberos and the
  craft-fonts faces (pinned commit, required in a release; licences in craft-fonts). FFmpeg comes
  from the runtime; H.264 needs the runtime extension `org.freedesktop.Platform.ffmpeg-full`
  (Flathub, installed with the app or by `flatpak install flathub org.freedesktop.Platform.ffmpeg-full//25.08`).
- Install: `flatpak install --user CommSCraft-Connect.flatpak` (the runtime from Flathub), start:
  `flatpak run io.github.CommSCraft_org.Connect`.
- Permissions: network, Wayland/X11, PulseAudio, the PipeWire socket (the sound devices by their real names; a call's sound to the chosen device only), the GPU (VA-API; the camera through the desktop's Camera portal, which
  needs PipeWire with camera support, e.g. Gentoo `media-video/pipewire[v4l]`), the keyring
  (Secret Service) and the session's idle time.
