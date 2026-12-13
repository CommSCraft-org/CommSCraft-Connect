#!/usr/bin/env python3
"""Keeps docs/native-boundaries.md complete (issue #410).

Fails when a Rust file allows `unsafe_code`, a Cargo.toml relaxes the workspace's `forbid`, or
Cargo.lock has a `-sys` crate, without the file, crate or name appearing in the page.
Usage: python3 -I scripts/check_native_boundaries.py
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAGE = (ROOT / "docs" / "native-boundaries.md").read_text(encoding="utf-8")
missing = []

for rs in sorted(ROOT.glob("crates/**/*.rs")) + sorted(ROOT.glob("apps/**/*.rs")):
    if "target" in rs.parts:
        continue
    if re.search(r"allow\(\s*unsafe_code\s*\)", rs.read_text(encoding="utf-8", errors="replace")):
        rel = rs.relative_to(ROOT).as_posix()
        if f"`{rel}`" not in PAGE:
            missing.append(f"{rel} allows unsafe_code")

for toml in sorted(ROOT.glob("crates/*/Cargo.toml")) + sorted(ROOT.glob("apps/*/Cargo.toml")):
    if re.search(r'^\s*unsafe_code\s*=\s*"(deny|warn|allow)"', toml.read_text(encoding="utf-8"), re.M):
        crate = toml.parent.relative_to(ROOT).as_posix()
        if f"`{crate}/" not in PAGE:
            missing.append(f"{crate} relaxes unsafe_code")

lock = (ROOT / "Cargo.lock").read_text(encoding="utf-8")
for name in sorted(set(re.findall(r'^name = "([^"]+-sys(?:-macros)?)"', lock, re.M))):
    if f"`{name}`" not in PAGE:
        missing.append(f"Cargo.lock: {name}")

if missing:
    print("docs/native-boundaries.md does not name:")
    print("\n".join("  " + m for m in missing))
    sys.exit(1)
print("native boundaries: all named")
