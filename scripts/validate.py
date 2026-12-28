#!/usr/bin/env python3
"""Validate the domain list and/or pull-request changes.

Two modes:

1. Whole-list sanity (CI on push, and after any merge):
     python -I scripts/validate.py
   Checks: sorted, lowercase, unique, no whitelisted entries, valid syntax.

2. Pull-request mode (CI on pull_request):
     python -I scripts/validate.py --pr
   Validates every ADDED line in malicious_domains.txt diff:
   valid domain syntax, lowercase, and not a duplicate of what already exists.
   Uses git diff against the PR base branch.
"""
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts"
MAIN_LIST = REPO / "malicious_domains.txt"

# Mirrors normalize.HOSTNAME_RE; keep in sync.
HOSTNAME_RE = re.compile(r"^(\.)?(?=.{1,253}\.?$)(?!-)[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})*(\.[a-z]{2,63})$")


def load_whitelist() -> set[str]:
    whitelist_file = SCRIPTS / "whitelist.txt"
    out: set[str] = set()
    if not whitelist_file.exists():
        return out
    for line in whitelist_file.read_text(encoding="utf-8", errors="replace").splitlines():
        domain = line.strip().lower()
        if domain and not domain.startswith("#"):
            out.add(domain)
            out.add(domain.lstrip("."))
    return out


def load_shared_hosts() -> set[str]:
    """Shared infrastructure and protected sites — exact base must never be listed."""
    out: set[str] = set()
    for name in ("shared_hosts.txt", "protected_domains.txt"):
        path = SCRIPTS / name
        if not path.exists():
            continue
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            domain = line.strip().lower()
            if domain and not domain.startswith("#"):
                out.add(domain.lstrip("."))
    return out


def check_whole_list() -> list[str]:
    problems: list[str] = []
    if not MAIN_LIST.exists():
        return ["malicious_domains.txt is missing"]
    previous = ""
    seen: set[str] = set()
    whitelist = load_whitelist()
    shared_hosts = load_shared_hosts()
    count = 0
    for i, raw in enumerate(MAIN_LIST.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        if raw != line:
            problems.append(f"line {i}: leading/trailing whitespace")
        if line != line.lower():
            problems.append(f"line {i}: uppercase entry {line!r}")
        if not HOSTNAME_RE.match(line):
            problems.append(f"line {i}: invalid domain {line!r}")
        if line in whitelist:
            problems.append(f"line {i}: whitelisted entry {line!r}")
        if line.lstrip(".") in shared_hosts:
            problems.append(f"line {i}: protected base domain {line!r} (see scripts/shared_hosts.txt, scripts/protected_domains.txt)")
        if line <= previous and line != previous:
            problems.append(f"line {i}: sort order broken after {previous!r}")
        if line in seen:
            problems.append(f"line {i}: duplicate {line!r}")
        seen.add(line)
        previous = line
        count += 1
    print(f"checked {count:,} entries")
    return problems


def pr_added_lines() -> list[str]:
    result = subprocess.run(
        ["git", "diff", "--unified=0", "origin/main...HEAD", "--", "malicious_domains.txt"],
        capture_output=True,
        text=True,
        cwd=REPO,
    )
    added: list[str] = []
    for line in result.stdout.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            added.append(line[1:])
    return added


def base_list() -> set[str]:
    """The list before the PR; the checked-out file already contains the added lines."""
    result = subprocess.run(
        ["git", "show", "origin/main:malicious_domains.txt"],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        cwd=REPO,
        check=True,
    )
    return set(result.stdout.split())


def check_pr() -> list[str]:
    problems: list[str] = []
    existing = base_list()
    whitelist = load_whitelist()
    shared_hosts = load_shared_hosts()
    added = pr_added_lines()
    print(f"validating {len(added)} added lines")
    for line in added:
        stripped = line.strip()
        if not stripped:
            problems.append(f"empty line added")
            continue
        if stripped != stripped.lower():
            problems.append(f"uppercase entry: {stripped!r}")
        if not HOSTNAME_RE.match(stripped):
            problems.append(f"invalid domain: {stripped!r}")
        if stripped in whitelist:
            problems.append(f"whitelisted entry: {stripped!r}")
        if stripped.lstrip(".") in shared_hosts:
            problems.append(f"protected base domain: {stripped!r} (see scripts/shared_hosts.txt, scripts/protected_domains.txt)")
        if stripped in existing:
            problems.append(f"duplicate of an existing entry: {stripped!r}")
    return problems


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "--pr":
        problems = check_pr()
    else:
        problems = check_whole_list()
    if problems:
        print("\nVALIDATION FAILED:")
        for p in problems[:50]:
            print(f"  - {p}")
        if len(problems) > 50:
            print(f"  ... and {len(problems) - 50} more")
        return 1
    print("validation passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
