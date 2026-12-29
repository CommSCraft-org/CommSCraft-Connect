#!/usr/bin/env python3
"""README.md and ROADMAP.md name the version the workspace has (Cargo.toml).

The overview is what support requests and security reports refer to, so it must not lag behind
the code: the version PR of a release changes all three.

Run: python3 -I scripts/check_versions.py
"""

import pathlib
import re
import sys
import tomllib


ROOT = pathlib.Path(__file__).resolve().parent.parent
# Where each overview names the version.
NAMED = {
    "README.md": r"^\| Version \| ([^ |]+) \|",
    "ROADMAP.md": r"^\*\*Version ([^*]+)\*\*",
}


def main() -> int:
    cargo = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    version = cargo["workspace"]["package"]["version"]
    found = {
        name: re.search(pattern, (ROOT / name).read_text(encoding="utf-8"), re.M)
        for name, pattern in NAMED.items()
    }
    bad = False
    for name, match in found.items():
        named = match.group(1) if match else None
        if named != version:
            print(f"{name} names version {named}, the workspace has {version}")
            bad = True
    if bad:
        return 1
    print(f"version {version} in Cargo.toml, README.md and ROADMAP.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
