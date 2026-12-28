#!/usr/bin/env python3
"""Collect malicious domains from public feeds and merge them into the main list.

Reads scripts/sources.json, downloads every enabled feed, extracts domains,
merges them with the current malicious_domains.txt and writes:

- malicious_domains.txt  (sorted, normalized union)
- sources_report.md      (per-source status/counters for this run)
- stats.json             (machine-readable summary used by CI)
- .state/last_seen.tsv.gz (last date each domain was seen in a feed)

Downloaded feeds are cached under .cache/ (gitignored) for inspection only;
they are treated as untrusted text and never executed.

Usage:
  python -I scripts/collect.py [--dry-run] [--only SOURCE_ID] [--report PATH]
"""
import argparse
import csv
import gzip
import http.client
import json
import os
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from normalize import clean, load_shared_hosts  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = Path(__file__).resolve().parent
MAIN_LIST = REPO / "malicious_domains.txt"
WHITELIST = SCRIPTS / "whitelist.txt"
CACHE_DIR = REPO / ".cache"
# last date each domain appeared in a feed; carried between runs as a release asset
LAST_SEEN = REPO / ".state" / "last_seen.tsv.gz"

UA_PLACEHOLDER = "MaliciousLinks-Collector/1.0"
FETCH_ATTEMPTS = 3


class FeedError(Exception):
    pass


def load_whitelist() -> set[str]:
    if not WHITELIST.exists():
        return set()
    out = set()
    for line in WHITELIST.read_text(encoding="utf-8", errors="replace").splitlines():
        domain = clean(line)
        if domain:
            out.add(domain)
            out.add(domain.lstrip("."))
    return out


def matching(domains: set[str], guard: set[str]) -> set[str]:
    """Entries whose name is in guard, counting a wildcard ".x.com" as "x.com"."""
    return {d for d in domains if d.lstrip(".") in guard}


def update_last_seen(seen: set[str], today: str) -> int:
    """Stamp today's date on every domain seen in a feed; returns the number tracked."""
    dates: dict[str, str] = {}
    if LAST_SEEN.exists():
        with gzip.open(LAST_SEEN, "rt", encoding="utf-8") as fh:
            dates = dict(line.rstrip("\n").split("\t") for line in fh)
    dates.update(dict.fromkeys(seen, today))
    LAST_SEEN.parent.mkdir(exist_ok=True)
    with gzip.open(LAST_SEEN, "wt", encoding="utf-8", newline="\n") as fh:
        fh.writelines(f"{domain}\t{dates[domain]}\n" for domain in sorted(dates))
    return len(dates)


def extract_domain_from_url(value: str) -> str | None:
    value = value.strip()
    if not value or value.startswith("#"):
        return None
    if "://" not in value:
        value = "http://" + value
    try:
        host = urlsplit(value).hostname or ""
    except ValueError:
        return None
    return clean(host)


def parse_feed(text: str, feed_type: str) -> set[str]:
    domains: set[str] = set()

    if feed_type in ("urlhaus_csv", "threatfox_csv"):
        rows = csv.reader(
            (l for l in text.splitlines() if l and not l.startswith("#")),
            skipinitialspace=True,
        )
        for row in rows:
            if feed_type == "urlhaus_csv":
                # "id","date_added","url","url_status",... — url is column 2
                domain = extract_domain_from_url(row[2]) if len(row) >= 3 else None
            else:
                # ThreatFox IOC export: col 2 = value, col 3 = ioc_type
                if len(row) < 4 or row[3] not in ("url", "domain"):
                    continue
                domain = extract_domain_from_url(row[2]) if row[3] == "url" else clean(row[2].lower().rstrip("."))
            if domain:
                domains.add(domain)
        return domains

    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "!", "@@")):
            continue
        if feed_type == "txt_domains":
            # tolerate adguard rules or hosts entries that sneak into domain lists
            if line.startswith("||") and line.endswith("^"):
                line = line[2:-1]
            if line.startswith("0.0.0.0 ") or line.startswith("127.0.0.1 "):
                line = line.split()[-1]
            domain = clean(line)
        elif feed_type == "ioc_first":
            # MISP-style IOC exports: "domain # hostname - description"
            first = line.split("#", 1)[0].split()
            domain = clean(first[0]) if first else None
        elif feed_type == "txt_urls":
            domain = extract_domain_from_url(line)
        elif feed_type == "hosts":
            parts = line.split()
            domain = clean(parts[-1]) if len(parts) >= 2 and not parts[0].startswith("#") else None
        elif feed_type == "adguard":
            if line.startswith("||") and line.endswith("^"):
                domain = clean(line[2:-1])
            else:
                domain = None
        elif feed_type == "rpz":
            parts = line.split()
            if len(parts) >= 3 and parts[1].upper() == "CNAME" and parts[0] != "@":
                domain = clean(parts[0].rstrip("."))
            else:
                domain = None
        else:
            raise FeedError(f"unknown feed type: {feed_type}")
        if domain:
            domains.add(domain)
    return domains


def fetch(source: dict, config: dict) -> tuple[dict, str | None, int]:
    """Download one feed. Returns (source, text, http_status); text=None on failure."""
    url = source["url"]
    headers = {"User-Agent": config.get("user_agent", UA_PLACEHOLDER)}
    auth_env = source.get("auth_env")
    if auth_env:
        key = os.environ.get(auth_env, "").strip()
        if not key:
            return source, None, 0  # skipped: no key
        # abuse.ch v2 exports embed the key in the URL path; header kept for feeds that want it
        url = url.replace("{AUTH_KEY}", urllib.parse.quote(key))
        headers["Auth-Key"] = key
    timeout = config.get("timeout_seconds", 90)
    for attempt in range(1, FETCH_ATTEMPTS + 1):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status != 200:
                    return source, None, resp.status
                data = resp.read()
            break
        # HTTPException covers IncompleteRead (connection cut mid-body), which is not an OSError
        except (OSError, http.client.HTTPException) as exc:
            permanent = isinstance(exc, urllib.error.HTTPError) and exc.code < 500 and exc.code != 429
            if permanent or attempt == FETCH_ATTEMPTS:
                raise FeedError(f"network error: {exc}") from exc
            print(f"{source['id']}: attempt {attempt} failed ({exc}), retrying", file=sys.stderr)
            time.sleep(5 * attempt)
    text = data.decode("utf-8", errors="replace")
    head = text[:512].lstrip().lower()
    if head.startswith("<!doctype") or head.startswith("<html"):
        raise FeedError("feed returned HTML — URL probably moved")
    if not text.strip():
        raise FeedError("feed returned empty body")
    return source, text, 200


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true", help="do not write the main list")
    parser.add_argument("--only", help="process a single source id (for testing)")
    parser.add_argument("--report", default=str(REPO / "sources_report.md"))
    args = parser.parse_args()

    config = json.loads((SCRIPTS / "sources.json").read_text(encoding="utf-8"))
    whitelist = load_whitelist()
    shared_hosts = load_shared_hosts()

    existing: set[str] = set()
    if MAIN_LIST.exists():
        for line in MAIN_LIST.read_text(encoding="utf-8", errors="replace").splitlines():
            domain = clean(line)
            if domain:
                existing.add(domain)

    sources = [s for s in config["sources"] if s.get("enabled", False)]
    if args.only:
        sources = [s for s in sources if s["id"] == args.only]

    total_before = len(existing)

    results: list[dict] = []
    seen: set[str] = set()
    max_workers = config.get("max_workers", 4)
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(fetch, s, config): s for s in sources}
        for future in as_completed(futures):
            source = futures[future]
            try:
                src, text, status = future.result()
            except FeedError as exc:
                results.append({**source, "status": f"error: {exc}", "count": 0, "new": 0})
                continue
            if text is None:
                results.append(
                    {**source, "status": f"skipped: {source.get('auth_env')} not set", "count": 0, "new": 0}
                )
                continue
            domains = parse_feed(text, source["type"])
            # shared-infrastructure and protected base domains are never added (subdomains are fine)
            held = matching(domains, shared_hosts)
            if held:
                print(f"{source['id']}: skipped protected domains: {', '.join(sorted(held))}")
            domains -= held
            seen |= domains
            whitelisted = matching(domains, whitelist)
            new = domains - existing - whitelisted
            blocked = len(whitelisted)
            results.append(
                {
                    **source,
                    "status": "ok",
                    "count": len(domains),
                    "new": len(new),
                    "whitelist_blocked": blocked,
                }
            )
            existing |= new
            if CACHE_DIR.exists():
                (CACHE_DIR / f"{source['id']}.txt").write_text(text, encoding="utf-8", errors="replace")

    ordered = sorted(existing)
    now = datetime.now(timezone.utc)

    if not args.dry_run:
        MAIN_LIST.write_text("\n".join(ordered) + "\n", encoding="utf-8")
        print(f"last seen: tracking {update_last_seen(seen, now.strftime('%Y-%m-%d')):,} domains")

    ok_rows = "\n".join(
        f"| `{r['id']}` | {r['status']} | {r['count']:,} | +{r['new']:,} |"
        for r in sorted(results, key=lambda r: -r["count"])
    )
    report = f"""# Feed sync report

Generated: {now.strftime('%Y-%m-%d %H:%M UTC')}

| Total domains before | Total domains after | New this run |
|---|---|---|
| {total_before:,} | {len(ordered):,} | +{len(ordered) - total_before:,} |

Listed domains present in a feed this run: {len(existing & seen):,}; in no feed: {len(existing - seen):,}

## Sources

| id | status | entries | new |
|---|---|---|---|
{ok_rows}
"""
    Path(args.report).write_text(report, encoding="utf-8")

    stats = {
        "generated": now.isoformat(),
        "total": len(ordered),
        "new_this_run": len(ordered) - total_before,
        "sources": {r["id"]: {"status": r["status"], "count": r["count"], "new": r["new"]} for r in results},
    }
    (REPO / "stats.json").write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8")

    for r in sorted(results, key=lambda r: -r["count"]):
        print(f"{r['id']:<24} {r['status']:<45} entries={r['count']:>8}  new=+{r['new']}")
    print(f"total: {total_before:,} -> {len(ordered):,}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
