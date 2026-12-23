#!/usr/bin/env python3
"""Keeps docs/security-tests.md in line with the rules and the code (issue #412).

Every rule row of docs/security.md carries an ID (SR-nn); the matrix has exactly those IDs with
the same rule names, and every test it names as `crate::test` exists as a `#[test]` function in
that crate (crates/<crate>, apps/<crate> or vendor/<crate>).
Usage: python3 -I scripts/check_security_tests.py
"""
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
ROW = re.compile(r"^\| (SR-\d{2,3}) \| ([^|]+?) \|", re.M)
rules = dict(ROW.findall((ROOT / "docs/security.md").read_text(encoding="utf-8")))
matrix_text = (ROOT / "docs/security-tests.md").read_text(encoding="utf-8")
matrix = dict(ROW.findall(matrix_text))
errors = []
if not rules:
    errors.append("docs/security.md: no SR-nn rule IDs")
for rid in sorted(set(rules) | set(matrix)):
    if rid not in matrix:
        errors.append(f"{rid} ({rules[rid]}) has no row in docs/security-tests.md")
    elif rid not in rules:
        errors.append(f"{rid} is in the matrix but not in docs/security.md")
    elif rules[rid].strip() != matrix[rid].strip():
        errors.append(f"{rid}: rule name differs ({rules[rid]!r} / {matrix[rid]!r})")

files = subprocess.run(["git", "ls-files", "*.rs"], cwd=ROOT, check=True,
                       capture_output=True, text=True).stdout.split()
tests = {}
for f in files:
    parts = f.split("/")
    if len(parts) < 3 or parts[0] not in ("crates", "apps", "vendor"):
        continue
    text = (ROOT / f).read_text(encoding="utf-8", errors="replace")
    for name in re.findall(r"#\[test\][^\n]*\n(?:\s*#\[[^\n]*\n)*\s*(?:async\s+)?fn\s+(\w+)", text):
        tests.setdefault(parts[1], set()).add(name)
for crate, name in re.findall(r"`([a-z0-9-]+)::(\w+)`", matrix_text):
    if name not in tests.get(crate, set()):
        errors.append(f"test {crate}::{name} does not exist")

if errors:
    print("\n".join(errors))
    sys.exit(1)
print(f"security tests: {len(matrix)} rules mapped, every named test exists")
