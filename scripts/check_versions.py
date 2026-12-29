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


def main() -> int:
    version = tomllib.loads(pathlib.Path("Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"]
    found = {
        "README.md": re.search(r"^\| Version \| ([^ |]+) \|", pathlib.Path("README.md").read_text(encoding="utf-8"), re.M),
        "ROADMAP.md": re.search(r"^\*\*Version ([^*]+)\*\*", pathlib.Path("ROADMAP.md").read_text(encoding="utf-8"), re.M),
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
