# Data sources

The list is an aggregation. Every source keeps its own license — this
repository does not relicense upstream data; the MIT license covers repository
code and documentation only.

| id | Source | Content | License | Status |
|---|---|---|---|---|
| `phishing-db` | [mitchellkrogza/Phishing.Database](https://github.com/mitchellkrogza/Phishing.Database) | Active phishing domains, updated daily | GPL-3.0 | enabled |
| `scam-blocklist` | [jarelllama/Scam-Blocklist](https://github.com/jarelllama/Scam-Blocklist) | Scam/phishing domains via Google Search API + public databases | CC-BY-4.0 | enabled |
| `phishing-army-snapshot` | [phishing-army-last-3-hours](https://github.com/anhdowastaken/phishing-army-last-3-hours) | Phishing Army mirror, refreshed hourly | CC-BY-4.0 | enabled |
| `openphish` | [OpenPhish Community Feed](https://openphish.com/) | Live phishing URLs (hosts extracted) | Free for personal / non-commercial use | enabled |
| `quidsup-malicious` | [QuidsUp NoTrack blocklists](https://gitlab.com/quidsup/notrack-blocklists) | Malware domains | See feed | enabled |
| `urlhaus` | [abuse.ch URLhaus](https://urlhaus.abuse.ch/) | Malware distribution URLs/domains | CC-BY-4.0 | disabled — requires free [Auth-Key](https://auth.abuse.ch/) (`ABUSECH_AUTH_KEY`) |
| `threatfox` | [abuse.ch ThreatFox](https://threatfox.abuse.ch/) | C2 / IOC domains | CC-BY-4.0 | disabled — same Auth-Key as URLhaus |

## Notes on licensing

- **GPL-3.0 sources** (`phishing-db`): distributing a merged list including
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
