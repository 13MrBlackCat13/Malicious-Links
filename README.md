# Malicious-Links

![domains](https://img.shields.io/badge/domains-3%2C354%2C775-crimson)
![last commit](https://img.shields.io/github/last-commit/13MrBlackCat13/Malicious-Links)
![license](https://img.shields.io/badge/license-MIT-blue)

A blocklist of **3.3+ million** domains identified as scams, phishing, malware
distribution, or other malicious infrastructure. The list is merged
automatically every week from public threat feeds and manually curated through
pull requests.

## Downloads

| Format | Direct link | For |
|---|---|---|
| Plain text (canonical) | [malicious_domains.txt](https://raw.githubusercontent.com/13MrBlackCat13/Malicious-Links/main/malicious_domains.txt) | Any tool, scripting |
| AdGuard / uBlock | [adguard.txt](https://github.com/13MrBlackCat13/Malicious-Links/releases/latest/download/adguard.txt) | AdGuard, AdGuard Home, uBlock Origin, Brave |
| hosts | [hosts.txt](https://github.com/13MrBlackCat13/Malicious-Links/releases/latest/download/hosts.txt) | `/etc/hosts`, Pi-hole |
| dnsmasq | [dnsmasq.txt](https://github.com/13MrBlackCat13/Malicious-Links/releases/latest/download/dnsmasq.txt) | dnsmasq |
| unbound | [unbound.txt](https://github.com/13MrBlackCat13/Malicious-Links/releases/latest/download/unbound.txt) | Unbound `local-zone` |
| Checksums | [sha256sums.txt](https://github.com/13MrBlackCat13/Malicious-Links/releases/latest/download/sha256sums.txt) | Integrity verification |

Format files are rebuilt and published as release assets by CI every time the
list changes. Verify integrity: `sha256sum -c sha256sums.txt`.

> With millions of entries, traditional DNS resolvers like dnsmasq struggle —
> **AdGuard Home** handles this size well. Pi-hole works, but loading a
> multi-million-entry hosts file slows startup noticeably.

## List format

- One domain per line, lowercase, sorted.
- An entry blocks the domain itself and all of its subdomains.
- Entries with a leading dot (`example.com` written as `.example.com`) are
  wildcard markers inherited from an upstream feed; they carry the same
  semantics.
- E-mail addresses, URLs and IP addresses are intentionally excluded — the list
  is domains only.

## Usage examples

**AdGuard Home** → Filters → DNS blocklists → Add blocklist → paste the
`adguard.txt` release URL.

**uBlock Origin** → Dashboard → Filter lists → Custom → Import → paste the
`adguard.txt` release URL.

**hosts file**: download `hosts.txt` and append its contents to `/etc/hosts`
(root/admin required).

**Pi-hole**: Group management → Adlists → add the
`hosts.txt` release URL (or use the raw `malicious_domains.txt` via a
regex-compatible tool).

## How the list is maintained

- **Automatic:** a weekly GitHub Actions job ([workflow](.github/workflows/auto-update.yml))
  downloads every enabled feed from [`scripts/sources.json`](scripts/sources.json),
  merges, normalizes, deduplicates, commits the result and publishes a release.
- **Manual:** anyone can add domains via pull request or issue (see
  [CONTRIBUTING.md](CONTRIBUTING.md)). CI validates every added line.
- **False positives:** confirmed removals go into
  [`scripts/whitelist.txt`](scripts/whitelist.txt), which both the manual list
  and the feed aggregator respect — a domain once removed stays removed.
- Per-run feed status is always visible in
  [`sources_report.md`](sources_report.md).

## Disclaimer

No blocklist can guarantee 100% accuracy. Domains can be misclassified, and
legitimate services occasionally share infrastructure with abusive ones. Review
the list for your own environment before deploying. Use at your own risk.

## License

Repository code and documentation are licensed under the [MIT License](LICENSE).
The merged feed data retains the licenses of its upstream sources — see
[sources.md](sources.md) for per-source attribution and terms.
