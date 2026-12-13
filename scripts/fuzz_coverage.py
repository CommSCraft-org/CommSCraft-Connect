#!/usr/bin/env python3
"""Coverage of one fuzz target over its own parser crates (issue #408).

Reads `llvm-cov export -summary-only` (JSON) and the fuzzing log, keeps only the files of the
target's crates and their path dependencies (the same mapping as scripts/fuzz_select.py), and
prints and writes one record: revision, target, seed, runs, corpus size, and line, region and
function coverage. Third-party crates, the standard library and the harness are not counted.

Usage: fuzz_coverage.py TARGET EXPORT.json FUZZ.log CORPUS_DIR OUT.json
"""
import json
import os
import pathlib
import re
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import fuzz_select  # noqa: E402  (same directory, run with -I)


def main():
    target, export, log, corpus, out = sys.argv[1:6]
    root = pathlib.Path(__file__).resolve().parent.parent
    meta = json.loads(subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--no-deps"],
        check=True, capture_output=True, text=True, cwd=root).stdout)
    dirs = fuzz_select.crate_dirs(meta)[target]
    data = json.load(open(export, encoding="utf-8"))
    sums = {k: [0, 0] for k in ("lines", "regions", "functions")}
    files = 0
    for f in data["data"][0]["files"]:
        rel = os.path.relpath(f["filename"], root)
        if not any(rel.startswith(d + "src/") for d in dirs) or rel.endswith("/tests.rs"):
            continue
        files += 1
        for k in sums:
            sums[k][0] += f["summary"][k]["covered"]
            sums[k][1] += f["summary"][k]["count"]
    text = open(log, encoding="utf-8", errors="replace").read()
    seed = re.search(r"INFO: Seed: (\d+)", text)
    runs = re.findall(r"Done (\d+) runs", text)
    rec = {
        "target": target,
        "revision": os.environ.get("GITHUB_SHA", ""),
        "crates": dirs,
        "seed": int(seed.group(1)) if seed else None,
        "runs": int(runs[-1]) if runs else None,
        "corpus_files": sum(1 for p in pathlib.Path(corpus).iterdir() if p.is_file()),
        "files": files,
    }
    for k, (c, n) in sums.items():
        rec[k] = {"covered": c, "count": n, "percent": round(100 * c / n, 1) if n else None}
    json.dump(rec, open(out, "w", encoding="utf-8"), indent=1)
    print(f"{target}: lines {rec['lines']['percent']} %, regions {rec['regions']['percent']} %, "
          f"functions {rec['functions']['percent']} % over {files} files of {', '.join(dirs)}; "
          f"seed {rec['seed']}, {rec['runs']} runs, corpus {rec['corpus_files']}")


if __name__ == "__main__":
    main()
