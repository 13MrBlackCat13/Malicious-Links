# Data sources

The list is an aggregation. Every source keeps its own license — this
repository does not relicense upstream data; the MIT license covers repository
code and documentation only.

| id | Source | Content | License | Status |
|---|---|---|---|---|
| `phishing-db` | [Phishing-Database/Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | Active phishing domains, updated daily | GPL-3.0 | enabled — downloaded from `phish.co.za`, the host linked in the upstream README |
| `scam-blocklist` | [jarelllama/Scam-Blocklist](https://github.com/jarelllama/Scam-Blocklist) | Scam/phishing domains via Google Search API + public databases | CC-BY-4.0 | enabled |
| `phishing-army-official` | [phishing.army](https://phishing.army/) | Official community list — aggregates PhishTank, OpenPhish, CERT.PL, Phishunt, urlscan.io and more | CC-BY-4.0 | enabled (Cloudflare front — collector guard rejects challenge pages) |
| `phishing-army-snapshot` | [phishing-army-last-3-hours](https://github.com/anhdowastaken/phishing-army-last-3-hours) | Phishing Army mirror | CC-BY-4.0 | disabled — mirror's updater saves Cloudflare challenge HTML into its cache when blocked; use the official feed |
| `phishing-filter` | [malware-filter/phishing-filter](https://gitlab.com/malware-filter/phishing-filter) | Aggregated phishing domains (multiple upstreams) | MIT | enabled |
| `kadhosts` | [KADhosts (PolishFiltersTeam)](https://github.com/PolishFiltersTeam/KADhosts) | Fraud and scam domains | MPL-2.0 | enabled |
| `shadowwhisperer-malware` | [ShadowWhisperer/BlockLists](https://github.com/ShadowWhisperer/BlockLists) | Malware / PUP / phishing domains | See repo (attribution required) | enabled |
| `shadowwhisperer-scam` | [ShadowWhisperer/BlockLists](https://github.com/ShadowWhisperer/BlockLists) | Scam domains | See repo (attribution required) | enabled |
| `openphish` | [OpenPhish Community Feed](https://openphish.com/) | Live phishing URLs (hosts extracted) | Free for personal / non-commercial use | enabled |
| `quidsup-malicious` | [QuidsUp NoTrack blocklists](https://gitlab.com/quidsup/notrack-blocklists) | Malware domains | See feed | enabled |
| `cybercrime-tracker` | [CyberCrime-Tracker](http://cybercrime-tracker.net/) | C2 panel URLs (hosts extracted, bare IPs skipped) | Public research feed | enabled |
| `vxvault` | [VX Vault](http://vxvault.net/) | Last 100 fresh malicious links | Public research feed | enabled |
| `disconnect-malware` | [Disconnect](https://disconnect.me/) | Malware domains | GPL-3.0 | disabled — feed emptied by upstream (2026-11-29) |
| `botvrij-hostnames` | [botvrij.eu](https://www.botvrij.eu/) | C2/backdoor hostnames (MISP IOCs) | CC-BY-4.0 | disabled — IOC lists purged by upstream (2026-11-29) |
| `botvrij-domains` | [botvrij.eu](https://www.botvrij.eu/) | Malicious domains (MISP IOCs) | CC-BY-4.0 | disabled — IOC lists purged by upstream (2026-11-29) |
| `urlhaus` | [abuse.ch URLhaus](https://urlhaus.abuse.ch/) | Malware distribution URLs (hosts extracted, bare IPs skipped) | CC-BY-4.0 | enabled — requires [Auth-Key](https://auth.abuse.ch/), set as `ABUSECH_AUTH_KEY` |
| `threatfox` | [abuse.ch ThreatFox](https://threatfox.abuse.ch/) | C2 / IOC domains (only `url`/`domain` IOC types used) | CC-BY-4.0 | enabled — same `ABUSECH_AUTH_KEY` |

## Notes on licensing

- **GPL-3.0 sources** (`phishing-db`, `disconnect-malware`): distributing a merged list including
  GPL data is generally treated as distribution of that dataset under GPL.
  If you redistribute this list commercially, review the upstream terms first.
- **CC-BY-4.0 sources** require attribution — this file is that attribution.
- **OpenPhish community** restricts commercial use; if this repository is used
  commercially, that feed should be disabled in `scripts/sources.json`.

## Manual entries

Domains added via pull requests or issues do not come from a feed. They are
reviewed manually, and the evidence is kept in the corresponding PR/issue.

## Adding a source

See [CONTRIBUTING.md](CONTRIBUTING.md#adding-a-new-feed-source) — add the entry
to `scripts/sources.json` and a row to the table above in the same PR.

## Evaluated and rejected

- **DandelionSprout AntiMalwareDomains** — contains domains of blocklist
  providers themselves (poorly curated aggregation), false-positive risk.
- **hosts-file.net (hpHosts)** — unreachable.
- **Sinfonietta/snody-hosts, malwaredomainlist.com, malware urlhaus legacy
  exports** — abandoned or moved behind auth.
- **IP-based feeds** (Spamhaus DROP, CINS Army, dshield, blocklist.de) — out of
  scope: this list is domains only.
