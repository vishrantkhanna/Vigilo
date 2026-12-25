# Threat Intelligence Feeds

VIGILO keeps its own copy of public vulnerability and threat data, so it can score findings without calling external services for each request. Feeds run as background jobs. Each feed reports its own health.

## Sources

| Feed ID | Source | What VIGILO Stores |
|---|---|---|
| `nvd` | NVD API 2.0 | CVE records, CVSS v3.1 and v4 scores and vectors, CWE identifiers, and references |
| `cvelist` | CVE List V5 deltas | Newly published and changed CVE records between runs |
| `kev` | CISA Known Exploited Vulnerabilities catalog | KEV listing, date added, due date, and ransomware use |
| `epss` | FIRST EPSS | Daily exploit prediction probability and percentile for each CVE |
| `osv` | OSV | Package advisories for SBOM matching and ecosystem vulnerability data |
| `ghsa` | GitHub Security Advisories | Advisories for open source packages |
| `rss:<slug>` | Admin-added RSS sources | News items with the CVE identifiers they mention |

Sources that need a key or token are optional. Set `NVD_API_KEY` to get higher NVD request limits, and `GITHUB_TOKEN` for GitHub Security Advisories.

## Schedules

Each feed has a cron schedule stored in the `feeds` table. Admins change it with `PATCH /api/v1/feeds/:id` and start a run immediately with `POST /api/v1/feeds/:id/run`, which returns `{ "queued": true }`. Use `GET /api/v1/feeds` to see the schedules set on your instance.

Set `FEEDS_ENABLED=false` to stop all scheduled feed runs. VIGILO still works from the data it already holds.

## Health

Each feed row shows:

| Field | Meaning |
|---|---|
| `status` | `never` (not run yet), `ok`, `error` or `running` |
| `lastRunAt` | When the last run started |
| `lastSuccessAt` | When the last successful run finished |
| `lastError` | The message from the last failed run |
| `itemsLastRun` | How many records the last run stored |

If a feed shows `error`, check `lastError`, confirm outbound HTTPS access from the server, and run the feed again after the cause is fixed.

## Custom RSS Sources

Admins add a news source with `POST /api/v1/feeds/rss` and a `name` and `url`. VIGILO reads the items, extracts CVE identifiers, and shows them under Emerging. Remove a source with `DELETE /api/v1/feeds/:id`. Built-in feeds cannot be removed.

## Air-Gapped Installs

Run with `FEEDS_ENABLED=false` on a server with no outbound access. VIGILO still imports scans, scores findings and shows the data it has. Threat intelligence stays at its last stored values until a feed runs again.
