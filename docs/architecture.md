# Architecture

Vigilo is a single deployable application backed by one PostgreSQL 16 database. The API, the web app and the background jobs run from one image. There is no Redis and no separate message broker, because background jobs use pg-boss, which stores its queues in PostgreSQL.

## Components

```mermaid
flowchart LR
  subgraph Clients
    B[Browser running the React web app]
    C[vigilo CLI]
    A[Scripts and CI using the API]
  end
  subgraph Image[Vigilo container]
    API[Fastify API under /api/v1]
    W[Built web app served at /]
    J[pg-boss workers for feeds and enrichment]
  end
  DB[(PostgreSQL 16)]
  FEEDS[NVD, CVE List V5, CISA KEV, FIRST EPSS, OSV, GitHub Advisories, RSS]
  OLLAMA[Ollama, optional]
  OUT[Jira, ServiceNow, GitHub Issues, Slack, Teams, email, webhooks]
  B --> W
  B --> API
  C --> API
  A --> API
  API --> DB
  J --> DB
  J --> FEEDS
  API --> OLLAMA
  API --> OUT
  J --> OUT
```

| Component | Location | Technology |
|---|---|---|
| Web app | `apps/web` | React, TypeScript, Vite, Tailwind CSS, ECharts, MapLibre |
| API | `apps/api` | Node.js 22, Fastify, Zod, Drizzle ORM, pg-boss |
| Shared code | `packages/shared` | Types, scoring, fix grouping and importers used by the API and the CLI |
| CLI | `packages/cli` | Commander, `vigilo import <file>` |
| Database | external or the compose `postgres` service | PostgreSQL 16 |

## Data model

The schema is in `apps/api/src/db/schema.ts`. The main tables are grouped as follows.

| Group | Tables | Notes |
|---|---|---|
| Identity and access | `tenants`, `users`, `sessions`, `api_keys` | Sessions and API keys store hashes |
| Inventory | `sites`, `business_services`, `assets`, `asset_groups` | Assets belong to one tenant |
| Vulnerabilities | `vulnerabilities`, `findings` | A finding links one asset to one vulnerability. Findings have a unique dedup key per tenant. |
| Imports | `scans`, `scan_findings` | Each scan records its counts and the change for each finding (new, existing, reopened or fixed) |
| Remediation | `remediation_projects`, `risk_acceptances`, `sla_targets` | Projects group findings. Acceptances require an approver. |
| Integrations | `integrations`, `tickets`, `notification_channels` | Secrets are masked when returned by the API |
| Intelligence | `feeds`, `news_items` | Feed health is stored on each feed row |
| Operations | `audit_log`, `exposure_history`, `settings` | The audit log records actor, action, target and IP address |

Every tenant-owned table carries a `tenant_id`. The API applies the tenant scope to every query.

## Background jobs and feeds

Jobs run in the API process when `JOBS_ENABLED=true`. They use pg-boss, so queued work survives a restart.

| Job | Purpose | Schedule |
|---|---|---|
| Feed runs | Fetch and store each intelligence source (see [feeds.md](feeds.md)) | Cron expression stored on each feed. Admins edit it with `PATCH /api/v1/feeds/:id`. Disabled with `FEEDS_ENABLED=false`. |
| Enrichment | Look up NVD, EPSS and KEV data for vulnerability identifiers seen in an import | Queued after each import |
| SBOM matching | Match SBOM components against OSV | Runs during an SBOM import |
| Exposure history | Keep the stored Exposure Score history behind the 90-day trend | Written each time the score is calculated |

Feed health is reported as `never`, `ok`, `error` or `running`, with the last run, last success, last error and item count.

## Security model

- **Tenancy is enforced on the server.** The web app sends `X-Tenant-Id` as a convenience, but the API decides which tenant a request can read. A user without access to a tenant gets a 404 for its records.
- **Roles.** Admin, Analyst, Viewer and Tenant Viewer. Each role maps to scopes (read, write, import, admin). The API checks the scope on every route.
- **Sessions.** Random 32-byte tokens. The cookie is httpOnly, `SameSite=lax`, and marked `Secure` when `COOKIE_SECURE=true`. The server stores only the SHA-256 hash of each token.
- **CSRF.** Browser requests that change data must send the custom header `X-Vigilo-Csrf: 1`. A cross-site form cannot set that header.
- **Passwords.** Hashed with bcrypt at cost 12. Login is rate limited to 10 attempts per minute per IP address.
- **MFA and SSO.** Optional TOTP for local users, and optional OpenID Connect sign-in with a default role.
- **API keys.** Shown once, stored as SHA-256 hashes, limited to the owner's role, and revocable.
- **Audit log.** Changes to findings, users, keys, integrations and settings are recorded with actor, action, target and IP address. Admins can query it with `GET /api/v1/audit`.
- **Webhooks.** Outbound webhooks are signed with `X-Vigilo-Signature`. Inbound integration webhooks must carry an HMAC SHA-256 signature of the raw body.
- **Exports.** CSV cells that start with `=`, `+`, `-` or `@` are escaped to block spreadsheet formula injection.

## Deployment

The Dockerfile and `docker-compose.yml` run the API, the built web app and PostgreSQL 16. The Helm chart in `deploy/helm/vigilo` runs the same image in Kubernetes against an external database. See [install.md](install.md).
