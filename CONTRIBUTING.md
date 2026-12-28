# Contributing

Thanks for helping improve the blocklist.

## Adding malicious domains

**Preferred:** open an issue with the
[Report malicious domain](https://github.com/13MrBlackCat13/Malicious-Links/issues/new?template=report-malicious.yml)
template. It already collects the domain(s), threat type and evidence.

**Pull request:** edit `malicious_domains.txt` directly and keep these rules —
CI checks all of them automatically:

1. One domain per line.
2. Lowercase only.
3. Valid hostname syntax (`label.label.tld`), no paths, no ports, no IPs.
4. No duplicates of entries already present.
5. Keep the file sorted (plain ASCII sort).
6. Include evidence in the PR description.

## Removing a domain (false positive)

1. Open a [False positive](https://github.com/13MrBlackCat13/Malicious-Links/issues/new?template=false-positive.yml)
   issue with evidence. A maintainer adds it to `scripts/whitelist.txt`.
2. **Do not just delete the line in a PR** — the weekly feed sync would re-add
   it. Whitelisted domains are excluded everywhere: from the manual list and
   from every aggregated feed.

Well-known legitimate sites are listed in `scripts/protected_domains.txt`: their
base domain can never be listed, but their subdomains can.

## Local development

All tooling is plain Python 3 (stdlib only, no dependencies):

```bash
# normalize the main list (sort, lowercase, dedupe, drop invalid/whitelisted)
python -I scripts/normalize.py

# merge feeds listed in scripts/sources.json
python -I scripts/collect.py [--dry-run] [--only SOURCE_ID]

# build hosts / adguard / dnsmasq / unbound outputs into formats/
python -I scripts/generate_formats.py

# CI checks
python -I scripts/validate.py        # whole list
python -I scripts/validate.py --pr   # PR diff additions
```

Downloaded feed copies are cached in `.cache/` (gitignored) purely for
inspection — feed content is treated as untrusted data.

## Adding a new feed source

Add an entry to `scripts/sources.json`:

```json
{
  "id": "my-feed",
  "name": "Short description",
  "url": "https://example.com/feed.txt",
  "type": "txt_domains",
  "license": "SPDX identifier or a short note",
  "enabled": true
}
```

Supported `type` values: `txt_domains`, `txt_urls`, `hosts`, `adguard`, `rpz`.
Feeds that need an API key use `"enabled": false` plus an `"auth_env"` key name
read from the environment (see the abuse.ch entries). Document the license in
[`sources.md`](sources.md) so attribution stays honest.
