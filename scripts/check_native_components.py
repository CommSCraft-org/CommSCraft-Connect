#!/usr/bin/env python3
"""Checks the native components the Flatpak bundles from source against their newest
upstream release (issue #256): MIT Kerberos (krb5) is pinned in the manifest by URL and
checksum; a newer release fails the check, so security fixes are not missed. The release list is
read from kerberos.org and, when that does not answer, from MIT's own copy on web.mit.edu; the
manifest names the same copy as the bundle's mirror, for the same version.
The runtime (org.freedesktop.Platform) and the FFmpeg extension come from Flathub and are
updated there; their exact builds are listed per release in components.txt (flatpak workflow).
The FFmpeg the AppImage builds from source (FFMPEG_VERSION in the linux-packages workflow) is
checked against the newest release of its series on ffmpeg.org: a newer point release of the
same series fails the check; a newer series is reported only. Its SVT-AV1 (SVT_AV1_VERSION) is
checked against the latest release of the project's canonical repository on GitHub.
The Windows FFmpeg the CI builds (job windows-media) must pin the same FFmpeg as the AppImage;
its libopus (OPUS_VERSION) is checked against the newest release on downloads.xiph.org.

Usage: check_native_components.py [MANIFEST [WORKFLOW]]
Exit 0: up to date; 1: a newer release exists; 2: the manifest or upstream could not be read.
"""
import pathlib
import re
import sys
import time
import urllib.request

MANIFEST = "packaging/flatpak/io.github.CommSCraft_org.Connect.yml"
WORKFLOW = ".github/workflows/linux-packages.yml"
CI_WORKFLOW = pathlib.Path(__file__).resolve().parent.parent / ".github/workflows/ci.yml"
OPUS_RELEASES = "https://downloads.xiph.org/releases/opus/"
FFMPEG_RELEASES = "https://ffmpeg.org/releases/"
SVT_AV1_LATEST = "https://api.github.com/repos/AOMediaCodec/SVT-AV1/releases/latest"
OPENH264_LATEST = "https://api.github.com/repos/cisco/openh264/releases/latest"
NOOPENH264_TAGS = "https://gitlab.com/api/v4/projects/freedesktop-sdk%2Fnoopenh264/repository/tags?per_page=100"
OPENH264_PIN = pathlib.Path(__file__).resolve().parent.parent / "crates/client/src/openh264.rs"
# MIT Kerberos distribution and MIT's copy of it (same files, same checksums), tried in order.
KRB5_DISTS = ("https://kerberos.org/dist/krb5/", "https://web.mit.edu/kerberos/dist/krb5/")
# Upstream listings are small HTML pages; anything larger is refused.
MAX_PAGE = 1 << 20


# kerberos.org answers the hosted runners slowly at times: two tries per site before the next.
TRIES = 2


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "native-components-check"})
    for attempt in range(1, TRIES + 1):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                data = r.read(MAX_PAGE + 1)
            break
        except OSError:
            if attempt == TRIES:
                raise
            time.sleep(10 * attempt)
    if len(data) > MAX_PAGE:
        raise ValueError(f"{url}: page too large")
    return data.decode("utf-8", "replace")


def version(text):
    return tuple(int(p) for p in text.split("."))


def pinned_krb5(manifest):
    m = re.search(r"kerberos\.org/dist/krb5/[0-9.]+/krb5-([0-9]+(?:\.[0-9]+){1,2})\.tar\.gz", manifest)
    return m.group(1) if m else None


def mirrored_krb5(manifest):
    """The versions the manifest's mirror URLs name (web.mit.edu)."""
    return re.findall(r"web\.mit\.edu/kerberos/dist/krb5/[0-9.]+/krb5-([0-9]+(?:\.[0-9]+){1,2})\.tar\.gz", manifest)


def newest_at(dist):
    series = re.findall(r'href="([0-9]+\.[0-9]+)/"', fetch(dist))
    if not series:
        raise ValueError("no krb5 release series found")
    newest = max(series, key=version)
    files = re.findall(r'krb5-([0-9]+(?:\.[0-9]+){1,2})\.tar\.gz"', fetch(f"{dist}{newest}/"))
    if not files:
        raise ValueError(f"no krb5 {newest} tarball found")
    return max(files, key=version)


def newest_krb5():
    """The newest release from the first site that answers; the last error when none does."""
    error = None
    for dist in KRB5_DISTS:
        try:
            return newest_at(dist)
        except (OSError, ValueError) as e:
            print(f"{dist}: {e}")
            error = e
    raise error


def pinned_env(workflow, name):
    """The version the workflow pins in its `env` as NAME: "X.Y[.Z]"."""
    m = re.search(rf'^\s*{name}:\s*"([0-9]+(?:\.[0-9]+){{1,2}})"', workflow, re.M)
    return m.group(1) if m else None


def ffmpeg_releases(listing):
    """The release versions a listing of ffmpeg.org/releases names."""
    return sorted(set(re.findall(r'href="ffmpeg-([0-9]+(?:\.[0-9]+){1,2})\.tar\.xz"', listing)), key=version)


def ffmpeg_status(pinned, releases):
    """(newest of the pinned series, newest overall)."""
    series = version(pinned)[:2]
    same = [r for r in releases if version(r)[:2] == series]
    return (max(same, key=version) if same else pinned), (max(releases, key=version) if releases else pinned)


def check_appimage_components(path):
    try:
        workflow = pathlib.Path(path).read_text(encoding="utf-8")
    except OSError as e:
        print(f"cannot read {path}: {e}")
        return 2
    pinned = pinned_env(workflow, "FFMPEG_VERSION")
    if pinned is None:
        print("no pinned FFmpeg in the workflow")
        return 2
    try:
        releases = ffmpeg_releases(fetch(FFMPEG_RELEASES))
    except (OSError, ValueError) as e:
        print(f"cannot read the FFmpeg releases: {e}")
        return 2
    in_series, newest = ffmpeg_status(pinned, releases)
    print(f"FFmpeg (AppImage) pinned {pinned}, newest of its series {in_series}, newest {newest}")
    status = 0
    if version(in_series) > version(pinned):
        print(f"FFmpeg {in_series} is newer: update FFMPEG_VERSION and FFMPEG_SHA256 (signature checked)")
        status = 1
    try:
        cisco = re.search(r'^    version: "([0-9.]+)",$', OPENH264_PIN.read_text(encoding="utf-8"), re.M)
    except OSError as e:
        print(f"cannot read {OPENH264_PIN}: {e}")
        return 2
    others = [
        ("SVT-AV1", pinned_env(workflow, "SVT_AV1_VERSION"), SVT_AV1_LATEST, github_latest,
         "SVT_AV1_VERSION and SVT_AV1_SHA256"),
        ("noopenh264", pinned_env(workflow, "NOOPENH264_VERSION"), NOOPENH264_TAGS, gitlab_newest_tag,
         "NOOPENH264_VERSION and NOOPENH264_SHA256 (same interface as Cisco's)"),
        ("Cisco OpenH264", cisco.group(1) if cisco else None, OPENH264_LATEST, github_latest,
         "X86_64 in crates/client/src/openh264.rs (URL, sizes, both SHA-256; soname)"),
    ]
    for name, pin, url, parse, where in others:
        if pin is None:
            print(f"no pinned {name}")
            return 2
        try:
            latest = parse(fetch(url))
        except (OSError, ValueError) as e:
            print(f"cannot read the {name} releases: {e}")
            return 2
        print(f"{name} (AppImage) pinned {pin}, latest release {latest}")
        if version(latest) > version(pin):
            print(f"{name} {latest} is newer: update {where}")
            status = 1
    return status



def pinned_sha256(workflow, name):
    """The SHA-256 the workflow pins in its `env` as NAME."""
    m = re.search(rf'^\s*{name}:\s*"?([0-9a-f]{{64}})"?\s*$', workflow, re.M)
    return m.group(1) if m else None


def opus_releases(listing):
    """The libopus release versions a listing of downloads.xiph.org/releases/opus names."""
    return sorted(set(re.findall(r'href="opus-([0-9]+(?:\.[0-9]+){1,2})\.tar\.gz"', listing)), key=version)


def check_windows_components(appimage_path):
    """The Windows FFmpeg pins the AppImage's FFmpeg; its libopus is the newest release."""
    try:
        ci = CI_WORKFLOW.read_text(encoding="utf-8")
        appimage = pathlib.Path(appimage_path).read_text(encoding="utf-8")
    except OSError as e:
        print(f"cannot read the workflows: {e}")
        return 2
    for name, read in (("FFMPEG_VERSION", pinned_env), ("FFMPEG_SHA256", pinned_sha256)):
        if read(ci, name) is None or read(ci, name) != read(appimage, name):
            print(f"{name} of the Windows build differs from the AppImage's: keep them in step")
            return 1
    pin = pinned_env(ci, "OPUS_VERSION")
    if pin is None or pinned_sha256(ci, "OPUS_SHA256") is None:
        print("no pinned libopus in the CI workflow")
        return 2
    try:
        releases = opus_releases(fetch(OPUS_RELEASES))
    except (OSError, ValueError) as e:
        print(f"cannot read the libopus releases: {e}")
        return 2
    latest = releases[-1] if releases else pin
    print(f"libopus (Windows) pinned {pin}, latest release {latest}")
    if version(latest) > version(pin):
        print(f"libopus {latest} is newer: update OPUS_VERSION and OPUS_SHA256 in ci.yml")
        return 1
    return 0


def github_latest(answer):
    """The version of the latest release (its tag `vX.Y.Z` or `X.Y.Z`) from GitHub's API answer."""
    m = re.search(r'"tag_name"\s*:\s*"v?([0-9]+(?:\.[0-9]+){1,2})"', answer)
    if not m:
        raise ValueError("no release tag found")
    return m.group(1)


def gitlab_newest_tag(answer):
    """The newest `vX.Y.Z` tag (no suffix) from GitLab's tag list."""
    tags = re.findall(r'"name"\s*:\s*"v([0-9]+(?:\.[0-9]+){1,2})"', answer)
    if not tags:
        raise ValueError("no release tag found")
    return max(tags, key=version)


def main():
    path = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else MANIFEST)
    workflow = sys.argv[2] if len(sys.argv) > 2 else WORKFLOW
    ffmpeg = max(check_appimage_components(workflow), check_windows_components(workflow))
    try:
        manifest = path.read_text(encoding="utf-8")
    except OSError as e:
        print(f"cannot read {path}: {e}")
        return 2
    pinned = pinned_krb5(manifest)
    if pinned is None:
        print("no pinned krb5 source in the manifest")
        return 2
    mirrored = mirrored_krb5(manifest)
    if mirrored != [pinned]:
        print(f"the krb5 mirror URL must name exactly version {pinned}, found {mirrored or 'none'}")
        return 2
    try:
        newest = newest_krb5()
    except (OSError, ValueError) as e:
        print(f"cannot read the krb5 releases: {e}")
        return 2
    runtime = re.search(r"runtime-version:\s*'?([0-9.]+)", manifest)
    print(f"runtime org.freedesktop.Platform {runtime.group(1) if runtime else '?'} (Flathub)")
    print(f"krb5 pinned {pinned}, newest upstream {newest}")
    if version(newest) > version(pinned):
        print(f"krb5 {newest} is newer: update the manifest (URL, sha256, signature check)")
        return 1
    return ffmpeg


if __name__ == "__main__":
    sys.exit(main())
