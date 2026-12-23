#!/usr/bin/env python3
"""Keeps the Flatpak sandbox permissions on their allow list (SR-27, issue #490).

Fails when the manifest's `finish-args` and the table in docs/security.md
("Sandbox permissions (Flatpak)") differ in either direction, or when the manifest asks for a
permission that is never allowed (home or host files, all devices, the whole session or system
bus, a well-known bus name of our own, X11 without Wayland first, the Flatpak portal that can
start host commands).
Usage: python3 -I scripts/check_flatpak_permissions.py
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "packaging" / "flatpak" / "io.github.CommSCraft_org.Connect.yml"
DOC = ROOT / "docs" / "security.md"
HEADING = "## Sandbox permissions (Flatpak)"
NEVER = [
    r"--filesystem=(home|host|host-os|host-etc|~)",
    r"--filesystem=/",
    r"--device=(all|input|shm)",
    r"--socket=(session-bus|system-bus|x11|ssh-auth|gpg-agent|pcsc|cups)",
    r"--own-name=",
    r"--system-talk-name=",
    r"--talk-name=org\.freedesktop\.(Flatpak|portal\.Flatpak|DBus)$",
    r"--talk-name=.*\*",
    r"--allow=devel",
    r"--persist=",
]


def manifest_args(text):
    """The `finish-args` entries, in order."""
    args, inside = [], False
    for line in text.splitlines():
        if re.match(r"^finish-args:\s*$", line):
            inside = True
            continue
        if inside and re.match(r"^\S", line):
            break
        m = re.match(r"^\s+-\s+(--\S+)\s*$", line) if inside else None
        if m:
            args.append(m.group(1))
    return args


def documented(text):
    """The permissions in the first column of the table under HEADING."""
    start = text.find("\n" + HEADING + "\n")
    if start < 0:
        return None
    section = text[start + len(HEADING) + 2 :]
    end = section.find("\n## ")
    section = section if end < 0 else section[:end]
    return [m.group(1) for m in re.finditer(r"^\| `(--[^`]+)` \|", section, re.M)]


problems = []
args = manifest_args(MANIFEST.read_text(encoding="utf-8"))
listed = documented(DOC.read_text(encoding="utf-8"))
if not args:
    problems.append("no finish-args found in the manifest")
if listed is None:
    problems.append(f"docs/security.md has no section '{HEADING}'")
    listed = []
for a in args:
    if any(re.match(p, a) for p in NEVER):
        problems.append(f"never allowed: {a}")
    if a not in listed:
        problems.append(f"not on the allow list in docs/security.md: {a}")
for a in listed:
    if a not in args:
        problems.append(f"listed but not in the manifest: {a}")
if len(set(args)) != len(args):
    problems.append("a permission appears twice in the manifest")

if problems:
    print("Flatpak permissions:")
    print("\n".join("  " + p for p in problems))
    sys.exit(1)
print(f"flatpak permissions: {len(args)} on the allow list")
