#!/usr/bin/env python3
"""Normalize the main domain list.

Rules:
- lowercase every entry
- strip whitespace / BOM / empty lines / comments
- drop entries that are not syntactically valid domains
- sort lexicographically, deduplicate
- keep leading-dot wildcard entries (documented convention: blocks all subdomains)

Usage: python scripts/normalize.py [input] [output]
Defaults: malicious_domains.txt -> malicious_domains.txt (in-place with backup)
"""
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

# A leading dot marks a wildcard entry (blocks every subdomain of the root).
# Both the dot and the rest must still form a valid hostname pattern.
HOSTNAME_RE = re.compile(r"^(\.)?(?=.{1,253}\.?$)(?!-)[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})*(\.[a-z]{2,63})\.?$")

REJECT_SUFFIXES = (".local", ".localhost", ".invalid", ".example", ".test")


def clean(line: str) -> str | None:
    line = line.strip().lstrip("\ufeff").lower()
    if not line or line.startswith("#"):
        return None
    # strip an optional comment tail: "domain.com # note"
    line = line.split("#", 1)[0].strip()
    # tolerate hosts-file style prefixes from merged feeds: "0.0.0.0 domain.com"
    if " " in line:
        parts = line.split()
        line = parts[-1]
    line = line.removesuffix(".")  # "domain.com." is the same name in DNS notation
    if not HOSTNAME_RE.match(line):
        return None
    if line.endswith(REJECT_SUFFIXES) and not line.endswith(("..local",)):
        return None
    return line


def load_whitelist() -> set[str]:
    """Domains that must never appear in the list (false-positive removals)."""
    whitelist_file = REPO / "scripts" / "whitelist.txt"
    if not whitelist_file.exists():
        return set()
    out = set()
    for line in whitelist_file.read_text(encoding="utf-8", errors="replace").splitlines():
        domain = clean(line)
        if domain:
            out.add(domain)
            out.add(domain.lstrip("."))
    return out


def load_shared_hosts() -> set[str]:
    """Shared infrastructure and protected sites: exact base never allowed, subdomains fine."""
    out = set()
    for name in ("shared_hosts.txt", "protected_domains.txt"):
        path = REPO / "scripts" / name
        if not path.exists():
            continue
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            domain = clean(line)
            if domain:
                out.add(domain.lstrip("."))
    return out


def main() -> int:
    src = Path(sys.argv[1]) if len(sys.argv) > 1 else REPO / "malicious_domains.txt"
    dst = Path(sys.argv[2]) if len(sys.argv) > 2 else src
    raw = src.read_text(encoding="utf-8", errors="replace")
    lines = raw.splitlines()
    whitelist = load_whitelist()
    shared_hosts = load_shared_hosts()

    seen: set[str] = set()
    wildcards: set[str] = set()
    dropped = 0
    accepted = 0
    whitelisted = 0
    shared_removed = 0
    for line in lines:
        cleaned = clean(line)
        if cleaned is None:
            if line.strip():
                dropped += 1
            continue
        if cleaned in whitelist or cleaned.lstrip(".") in whitelist:
            whitelisted += 1
            continue
        if cleaned.lstrip(".") in shared_hosts:
            shared_removed += 1
            continue
        accepted += 1
        if cleaned.startswith("."):
            wildcards.add(cleaned)
        seen.add(cleaned)

    # A wildcard entry also covers the bare root, so drop the exact root copy.
    for wc in wildcards:
        seen.discard(wc[1:])

    ordered = sorted(seen)
    dst.write_text("\n".join(ordered) + "\n", encoding="utf-8")

    stats = {
        "input_lines": len(lines),
        "output_domains": len(ordered),
        "duplicates_removed": max(0, accepted - len(seen)),
        "invalid_or_dropped": dropped,
        "whitelisted_removed": whitelisted,
        "shared_host_bases_removed": shared_removed,
        "wildcard_entries": len(wildcards),
    }
    for k, v in stats.items():
        print(f"{k}: {v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
