#!/usr/bin/env python3
"""Fails if a GitHub Actions workflow could change the repository (issue #92) or runs an action
that is not pinned to a commit (issue #213). The repository's composite actions
(.github/actions/*/action.yml) are checked the same way.

Workflows run with read-only tokens and never push: everything reaches main through a pull
request. Checked line by line, comments ignored: write permissions, `permissions:
write-all`, git push, the privileged pull_request_target trigger and persisted credentials.
Every `uses:` names an action by its full 40-hex commit SHA (a tag can be moved); local
actions (`./…`) are allowed. Every checkout step says `persist-credentials: false` in its own
`with:` block (issue #358: leaving it out keeps the token in .git/config); where PyYAML is
installed, the steps are also checked on the parsed structure.

The release signing secrets (`RELEASE_SIGNING_*`) appear only in `sign.yml`, whose job runs in
the environment `release-signing` (only `main` may use it) and has no checkout.

One exception (issue #357, build provenance): `id-token: write` and `attestations: write` are
allowed in a job that only attests artifacts – it uses actions/attest-build-provenance, may
download artifacts, and has no checkout and no `run:` step. Every other write stays forbidden.
"""
import pathlib
import re
import sys

FORBIDDEN = [
    (re.compile(r"^\s*[a-z-]+:\s*write\b"), "write permission"),
    (re.compile(r"^\s*permissions:\s*write-all\b"), "write-all permission"),
    (re.compile(r"\bgit\s+push\b"), "git push"),
    (re.compile(r"\bpull_request_target\b"), "pull_request_target trigger"),
    (re.compile(r"^\s*persist-credentials:\s*true\b"), "persisted credentials"),
]


USES = re.compile(r"^\s*(?:-\s*)?uses:\s*(\S+)")
PINNED = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")


CHECKOUT = re.compile(r"^(\s*)(-\s*)?uses:\s*actions/checkout@")


def checkout_problems(lines):
    """Checkout steps without `persist-credentials: false`, read by indentation: the step ends
    at the next line indented no deeper than its `- ` (the next step or the end of the list)."""
    for number, line in enumerate(lines, 1):
        code = line.split("#", 1)[0]
        found = CHECKOUT.match(code)
        if not found:
            continue
        # The column of the step's dash: on this line, or on the line that opened the step.
        dash = len(found.group(1))
        if not found.group(2):
            for back in range(number - 2, -1, -1):
                prev = lines[back].split("#", 1)[0]
                if prev.strip().startswith("- "):
                    dash = len(prev) - len(prev.lstrip())
                    break
        start = number - 1
        while start > 0 and not lines[start].split("#", 1)[0].strip().startswith("- "):
            start -= 1
        body = []
        for later in lines[start + 1 :]:
            code = later.split("#", 1)[0]
            if not code.strip():
                continue
            if len(code) - len(code.lstrip()) <= dash:
                break
            body.append(code.strip())
        if "persist-credentials: false" not in body or "with:" not in body:
            yield number, "checkout without persist-credentials: false"


def structure_problems(text):
    """The same rule on the parsed workflow, where PyYAML is available."""
    try:
        import yaml
    except ImportError:
        return
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as e:
        yield 0, f"not valid YAML: {e}"
        return
    for name, job in ((doc or {}).get("jobs") or {}).items():
        for step in (job or {}).get("steps") or []:
            uses = str((step or {}).get("uses", ""))
            if uses.startswith("actions/checkout@"):
                if ((step.get("with") or {}).get("persist-credentials")) is not False:
                    yield 0, f"job {name}: checkout without persist-credentials: false"


ATTEST_WRITE = re.compile(r"^\s*(id-token|attestations):\s*write\s*$")
ATTEST_ACTION = re.compile(r"uses:\s*actions/attest-build-provenance@")
ALLOWED_IN_ATTEST = re.compile(r"uses:\s*actions/(attest-build-provenance|download-artifact)@")


def attest_jobs(lines):
    """Line numbers (1-based) inside jobs that only attest: the jobs are the keys indented by
    two spaces under `jobs:`."""
    allowed = set()
    in_jobs = False
    jobs = []
    for number, line in enumerate(lines, 1):
        code = line.split("#", 1)[0].rstrip()
        if not code:
            continue
        indent = len(code) - len(code.lstrip())
        if indent == 0:
            in_jobs = code == "jobs:"
            continue
        if in_jobs and indent == 2 and code.endswith(":"):
            jobs.append([number])
        elif in_jobs and jobs:
            jobs[-1].append(number)
    for job in jobs:
        body = [lines[n - 1].split("#", 1)[0] for n in job]
        uses = [b for b in body if "uses:" in b]
        if (
            any(ATTEST_ACTION.search(b) for b in body)
            and all(ALLOWED_IN_ATTEST.search(u) for u in uses)
            and not any(re.match(r"^\s*(-\s*)?run:", b) for b in body)
        ):
            allowed.update(job)
    return allowed


def problems(text):
    lines = text.splitlines()
    yield from checkout_problems(lines)
    yield from structure_problems(text)
    attesting = attest_jobs(lines)
    for number, line in enumerate(lines, 1):
        code = line.split("#", 1)[0]
        for pattern, what in FORBIDDEN:
            if pattern.search(code):
                if what == "write permission" and number in attesting and ATTEST_WRITE.match(code):
                    continue
                yield number, what
        used = USES.match(code)
        if used and not used.group(1).startswith("./") and not PINNED.match(used.group(1)):
            yield number, f"action not pinned to a commit SHA: {used.group(1)}"


SIGNING_SECRET = re.compile(r"\bRELEASE_SIGNING_\w+")


def signing_problems(name, text):
    """The release signing key only in sign.yml, in its environment, without a checkout."""
    lines = [line.split("#", 1)[0] for line in text.splitlines()]
    named = [n for n, line in enumerate(lines, 1) if SIGNING_SECRET.search(line)]
    if name != "sign.yml":
        for number in named:
            yield number, "release signing secret outside sign.yml"
        return
    if not any(re.match(r"^\s*environment:\s*release-signing\s*$", line) for line in lines):
        yield 1, "sign.yml without the environment release-signing"
    for number, line in enumerate(lines, 1):
        if CHECKOUT.match(line):
            yield number, "checkout in sign.yml"


def main(paths):
    failed = False
    for path in paths:
        text = pathlib.Path(path).read_text(encoding="utf-8")
        for number, what in signing_problems(pathlib.Path(path).name, text):
            print(f"{path}:{number}: {what}")
            failed = True
        for number, what in problems(text):
            print(f"{path}:{number}: {what}")
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    # The workflows and the repository's own composite actions (their steps run in the workflows).
    github = pathlib.Path(".github")
    found = [*github.glob("workflows/*.y*ml"), *github.glob("actions/*/action.y*ml")]
    args = sys.argv[1:] or sorted(str(p) for p in found)
    sys.exit(main(args))
