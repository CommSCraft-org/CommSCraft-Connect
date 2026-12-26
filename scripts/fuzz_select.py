#!/usr/bin/env python3
"""Which fuzz targets a pull request's changes touch (issue #409).

Reads the changed paths (one per line) on stdin and the workspace from `cargo metadata` (path
dependencies followed transitively, so the mapping cannot go stale), and prints a JSON list of
fuzz targets for the workflow matrix. Changes to the fuzz harness, the workflow, this script or
the workspace manifests and lock file select every target; changes elsewhere select none.

Usage: git diff --name-only BASE HEAD | python3 -I scripts/fuzz_select.py
"""
import json
import os
import subprocess
import sys

# fuzz target -> the crate it feeds (fuzz/Cargo.toml, fuzz/fuzz_targets/*.rs)
TARGETS = {
    "sip": "commscraft-sip-msg",
    "sdp": "commscraft-sdp",
    "xml": "commscraft-xml",
    "stun": "commscraft-turn",  # and commscraft-stun, its path dependency
    "rtp": "commscraft-rtp",
    "psom": "commscraft-psom",
    "video_payload": "commscraft-video-payload",
    "oidc": "commscraft-oidc",
    "rdp_graphics": "commscraft-rdp-view",
    "mls_suite": "commscraft-mls-suite",
    "sframe": "commscraft-sframe",
    "e2ee": "commscraft-e2ee",
    "meeting_content": "commscraft-meeting-content",
    "odp": "commscraft-odp",
}
SHARED = ("fuzz/", ".github/workflows/fuzz.yml", "scripts/fuzz_select.py",
          "Cargo.toml", "Cargo.lock", "rust-toolchain", "rust-toolchain.toml")


def crate_dirs(meta):
    """Each target's crate directories (relative), its own and its path dependencies."""
    root = meta["workspace_root"]
    pkgs = {p["name"]: p for p in meta["packages"]}

    def walk(name, seen):
        for d in pkgs[name]["dependencies"]:
            if d.get("path") and d["name"] in pkgs and d["name"] not in seen:
                seen.add(d["name"])
                walk(d["name"], seen)
        return seen

    out = {}
    for target, crate in TARGETS.items():
        out[target] = sorted(
            os.path.relpath(os.path.dirname(pkgs[c]["manifest_path"]), root) + "/"
            for c in walk(crate, {crate})
        )
    return out


def select(changed, dirs):
    changed = [c.strip() for c in changed if c.strip()]
    if any(c.startswith(s) if s.endswith("/") else c == s for c in changed for s in SHARED):
        return list(TARGETS)
    return [t for t, ds in dirs.items() if any(c.startswith(d) for c in changed for d in ds)]


def main():
    meta = json.loads(subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--no-deps"],
        check=True, capture_output=True, text=True).stdout)
    print(json.dumps(select(sys.stdin.read().splitlines(), crate_dirs(meta))))


if __name__ == "__main__":
    main()
