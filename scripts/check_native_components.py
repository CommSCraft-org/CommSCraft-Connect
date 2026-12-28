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
The Windows FFmpeg (.github/actions/windows-ffmpeg) must pin the same FFmpeg and noopenh264
as the AppImage; its libopus (OPUS_VERSION) is checked against the newest release on
downloads.xiph.org.

Usage: check_native_components.py [MANIFEST [WORKFLOW]]
Exit 0: up to date; 1: a newer release exists; 2: the manifest or upstream could not be read.
"""
import os
import pathlib
import re
import sys
import time
import urllib.parse
import urllib.request

MANIFEST = "packaging/flatpak/io.github.CommSCraft_org.Connect.yml"
WORKFLOW = ".github/workflows/linux-packages.yml"
WINDOWS_FFMPEG = ".github/actions/windows-ffmpeg/action.yml"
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
    # GitHub's API allows few anonymous requests per address, which a shared runner uses up: the
    # workflow's read-only token (GITHUB_TOKEN) is sent to api.github.com only, over HTTPS, and
    # never along a redirect (an unredirected header).
    token = os.environ.get("GITHUB_TOKEN", "")
    if token and urllib.parse.urlsplit(url)[:2] == ("https", "api.github.com"):
        req.add_unredirected_header("Authorization", f"Bearer {token}")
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


VERSION_VALUE = r'"([0-9]+(?:\.[0-9]+){1,2})"'
SHA256_VALUE = r'"?([0-9a-f]{64})"?\s*$'


def pinned_env(workflow, name, value=VERSION_VALUE):
    """The value the workflow pins in its `env` as NAME: by default a version "X.Y[.Z]"."""
    m = re.search(rf'^\s*{name}:\s*{value}', workflow, re.M)
    return m.group(1) if m else None


def tarball_releases(listing, name, ext):
    """The release versions of NAME-X.Y[.Z].EXT a download listing names, oldest first."""
    found = re.findall(rf'href="{name}-([0-9]+(?:\.[0-9]+){{1,2}})\.{re.escape(ext)}"', listing)
    return sorted(set(found), key=version)


def ffmpeg_releases(listing):
    """The release versions a listing of ffmpeg.org/releases names."""
    return tarball_releases(listing, "ffmpeg", "tar.xz")


def opus_newest(listing):
    """The newest libopus release a listing of downloads.xiph.org/releases/opus names."""
    releases = tarball_releases(listing, "opus", "tar.gz")
    if not releases:
        raise ValueError("no release found")
    return releases[-1]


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
    try:
        windows = pathlib.Path(WINDOWS_FFMPEG).read_text(encoding="utf-8")
    except OSError as e:
        print(f"cannot read {WINDOWS_FFMPEG}: {e}")
        return 2
    status = 0 if windows_pins_in_step(windows, workflow) else 1
    in_series, newest = ffmpeg_status(pinned, releases)
    print(f"FFmpeg (AppImage) pinned {pinned}, newest of its series {in_series}, newest {newest}")
    if version(in_series) > version(pinned):
        print(f"FFmpeg {in_series} is newer: update FFMPEG_VERSION and FFMPEG_SHA256 (signature checked)")
        status = 1
    try:
        pins = re.findall(r'^    version: "([0-9.]+)",$', OPENH264_PIN.read_text(encoding="utf-8"), re.M)
    except OSError as e:
        print(f"cannot read {OPENH264_PIN}: {e}")
        return 2
    others = [
        ("SVT-AV1 (AppImage)", pinned_env(workflow, "SVT_AV1_VERSION"), SVT_AV1_LATEST, github_latest,
         "SVT_AV1_VERSION and SVT_AV1_SHA256"),
        ("noopenh264 (AppImage)", pinned_env(workflow, "NOOPENH264_VERSION"), NOOPENH264_TAGS, gitlab_newest_tag,
         "NOOPENH264_VERSION and NOOPENH264_SHA256 (same interface as Cisco's)"),
        ("Cisco OpenH264 (AppImage, Windows)", pins[0] if len(set(pins)) == 1 else None, OPENH264_LATEST, github_latest,
         "X86_64 and WIN64 in crates/client/src/openh264.rs (URL, sizes, both SHA-256; soname)"),
        ("libopus (Windows)", pinned_env(windows, "OPUS_VERSION"), OPUS_RELEASES, opus_newest,
         "OPUS_VERSION and OPUS_SHA256 in .github/actions/windows-ffmpeg"),
    ]
    for name, pin, url, parse, where in others:
        if pin is None:
            print(f"no pinned {name}, or its pins differ")
            return 2
        try:
            latest = parse(fetch(url))
        except (OSError, ValueError) as e:
            print(f"cannot read the {name} releases: {e}")
            return 2
        print(f"{name} pinned {pin}, latest release {latest}")
        if version(latest) > version(pin):
            print(f"{name} {latest} is newer: update {where}")
            status = 1
    return status



def windows_pins_in_step(windows, appimage):
    """Whether the Windows FFmpeg (its action) pins the AppImage's FFmpeg and noopenh264."""
    pins = (("FFMPEG_VERSION", VERSION_VALUE), ("FFMPEG_SHA256", SHA256_VALUE),
            ("NOOPENH264_VERSION", VERSION_VALUE), ("NOOPENH264_SHA256", SHA256_VALUE))
    for name, value in pins:
        pin = pinned_env(windows, name, value)
        if pin is None or pin != pinned_env(appimage, name, value):
            print(f"{name} of the Windows build differs from the AppImage's: keep them in step")
            return False
    return True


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
    ffmpeg = check_appimage_components(sys.argv[2] if len(sys.argv) > 2 else WORKFLOW)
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
