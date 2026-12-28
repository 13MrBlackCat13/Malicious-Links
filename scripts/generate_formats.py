#!/usr/bin/env python3
"""Generate consumer formats from the main domain list.

Outputs into formats/ (gitignored; published as release assets by CI):

- hosts.txt      0.0.0.0 <domain>            (for /etc/hosts, AdGuard Home, Pi-hole)
- adguard.txt    ||<domain>^                 (AdGuard, uBlock Origin, Brave)
- dnsmasq.txt    address=/<domain>/          (dnsmasq, Technitium)
- unbound.txt    local-zone: "<domain>" refuse
- stats.json     totals + per-format line counts
- sha256sums.txt integrity manifest

Wildcard entries (leading dot) expand to the root domain — blocking the root
covers every subdomain, which is the intent of the wildcard convention.
"""
import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
MAIN_LIST = REPO / "malicious_domains.txt"
OUT_DIR = REPO / "formats"

BANNER = "# Generated from Malicious-Links ({total:,} domains) on {date}. Do not edit manually."


def load_domains() -> tuple[list[str], int]:
    domains: set[str] = set()
    wildcards = 0
    for line in MAIN_LIST.read_text(encoding="utf-8", errors="replace").splitlines():
        domain = line.strip().lower()
        if not domain:
            continue
        if domain.startswith("."):
            domain = domain[1:]
            wildcards += 1
        domains.add(domain)
    return sorted(domains), wildcards


def drop_covered(domains: list[str]) -> list[str]:
    """Drop entries whose parent is also listed; for formats that block subdomains anyway."""
    listed = set(domains)
    out = []
    for domain in domains:
        labels = domain.split(".")
        if not any(".".join(labels[i:]) in listed for i in range(1, len(labels))):
            out.append(domain)
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(OUT_DIR))
    args = parser.parse_args()
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    if not MAIN_LIST.exists():
        print("malicious_domains.txt not found", file=sys.stderr)
        return 1

    domains, wildcards = load_domains()
    date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    banner = BANNER.format(total=len(domains), date=date)
    # hosts files match exact names only, so hosts.txt keeps every entry
    compact = drop_covered(domains)

    outputs = {
        "hosts.txt": f"{banner}\n0.0.0.0 " + "\n0.0.0.0 ".join(domains) + "\n",
        "adguard.txt": f"{banner}\n" + "\n".join(f"||{d}^" for d in compact) + "\n",
        "dnsmasq.txt": f"{banner}\n" + "\n".join(f"address=/{d}/" for d in compact) + "\n",
        "unbound.txt": f"{banner}\nlocal-zone: " + "\nlocal-zone: ".join(f'"{d}" refuse' for d in compact) + "\n",
    }

    stats = {"generated": datetime.now(timezone.utc).isoformat(), "total_domains": len(domains), "wildcard_entries_expanded": wildcards, "formats": {}}
    for name, content in outputs.items():
        path = out_dir / name
        path.write_text(content, encoding="utf-8")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        stats["formats"][name] = {"lines": content.count("\n"), "bytes": len(content.encode("utf-8")), "sha256": digest}
        print(f"{name:<14} {stats['formats'][name]['lines']:>10,} lines  {digest[:16]}...")

    (out_dir / "stats.json").write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8")
    sums = "\n".join(f"{v['sha256']}  {k}" for k, v in sorted(stats["formats"].items()))
    (out_dir / "sha256sums.txt").write_text(sums + "\n", encoding="utf-8")
    print(f"total: {len(domains):,} domains ({wildcards:,} wildcards expanded)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
