# VIGILO API Contract (v1)

This is the binding contract between `apps/api` and `apps/web`. All routes are under `/api/v1`. JSON everywhere unless stated.

## Conventions

- Auth: session cookie `vigilo_session` (browser) or `Authorization: Bearer vk_...` (API key).
- Browser state-changing requests (POST, PUT, PATCH, DELETE) MUST send header `X-VIGILO-Csrf: 1`.
- MSP users (no tenant) may send `X-Tenant-Id: <uuid>` to narrow every query to one tenant. Omit it for "All Tenants".
- Errors: `{ "error": string }` with HTTP status. 400 validation, 401 unauthenticated, 403 forbidden, 404 not found.
- Lists: `{ items: T[], total: number, page: number, pageSize: number }`. Query `page` (1-based, default 1), `pageSize` (default 50, max 500).
- Dates are ISO 8601 strings. IDs are UUIDs except vulnerability ids (`CVE-2024-3400`, `nessus:19506`).
- Severity values: `critical | high | medium | low | info`. Status: `new | open | reopened | fixed | risk_accepted`.
- Role scopes: admin (read, write, import, admin), analyst (read, write, import), viewer and tenant_viewer (read).

## Shared Shapes

```ts
RiskBreakdown = { score: number, band: Severity, factors: { key, label, points, max, detail }[], ssvc: { exploitation, automatable, technicalImpact, mission, decision } }

Tenant = { id, name, slug, domain }

AssetSummary = { id, tenantId, tenantName, hostname, fqdn, ips: string[], os, type, criticality, internetFacing, owner,
  tags: string[], endOfSupport: string|null, businessService: string|null, site: string|null,
  openFindings: number, maxRisk: number, lastSeen }

Asset = AssetSummary & { macs: string[], cloudId, sources: string[], firstSeen, businessServiceId, siteId,
  severityCounts: { critical, high, medium, low } }

FindingSummary = { id, tenantId, tenantName, assetId, assetName, vulnId, cves: string[], title, severity, status,
  riskScore, kev: boolean, epss: number|null, cvss: number|null, scanner, port, component, installedVersion,
  fixedVersion, fixKey, firstSeen, lastSeen, dueDate, overdue: boolean, projectId, owner }

Finding = FindingSummary & { riskBreakdown: RiskBreakdown, description, evidence, fixDescription, protocol, pluginId,
  reopenedCount, fixedAt, asset: AssetSummary, vulnerability: Vulnerability, history: AuditEntry[], tickets: Ticket[] }

Vulnerability = { id, title, description, cvss3, cvss3Vector, cvss4, cvss4Vector, epss, epssPercentile, kev, kevDateAdded,
  kevDueDate, kevRansomware, exploitAvailable, exploitRefs: string[], cwes: string[], references: string[], vendor, product,
  inNews, publishedAt, modifiedAt }

FixGroup = { fixKey, description, findingCount, assetCount, riskRemoved, maxSeverity, kevCount, cves: string[], component|null, fixedVersion|null }

Project = { id, tenantId, name, description, owner, dueDate, status, findingCount, fixedCount, progress (0..100), createdAt }

Acceptance = { id, tenantId, findingIds, reason, requestedBy: {id,name}|null, approver: {id,name}|null, expiresAt, status, createdAt }

Scan = { id, tenantId, tenantName, format, scanner, filename, importedAt, importedBy: string|null,
  stats: { assets, findings, new, reopened, existing, fixed, warnings: string[] }, status }

AuditEntry = { id, at, actor, action, targetType, targetId, details, ip }
Ticket = { id, integrationId, system, externalId, url, title, status, findingIds, fixKey, projectId, lastSyncedAt }
Feed = { id, name, kind, url, schedule, enabled, status, lastRunAt, lastSuccessAt, lastError, itemsLastRun }
```

## Auth

| Method | Path | Body / Query | Response |
|---|---|---|---|
| GET | /auth/config (public) | | `{ oidcEnabled, aiEnabled, version }` |
| POST | /auth/login (public) | `{ email, password, totp? }` | `{ user }` or `{ mfaRequired: true }` (401 on bad creds). Sets cookie. |
| POST | /auth/logout | | `{ ok: true }` |
| GET | /auth/me | | `{ user: { id, email, name, role, tenantId, totpEnabled }, tenants: Tenant[] }` (tenants the user can see) |
| POST | /auth/mfa/setup | | `{ secret, otpauthUrl }` |
| POST | /auth/mfa/enable | `{ code }` | `{ ok: true }` |
| POST | /auth/mfa/disable | `{ code }` | `{ ok: true }` |
| GET | /auth/oidc/login (public) | | 302 to IdP |
| GET | /auth/oidc/callback (public) | | 302 to `/` with cookie |

Login rate limit: 10 per minute per IP. Password hashing: bcrypt cost 12. Session: random 32 bytes, cookie httpOnly, sameSite=lax, stored as sha256.

## Admin

| Method | Path | Notes |
|---|---|---|
| GET/POST | /tenants | admin only for POST. `{ name, domain? }` |
| PATCH/DELETE | /tenants/:id | admin |
| GET | /users | admin. Paginated list of `{ id, email, name, role, tenantId, totpEnabled, disabled, lastLoginAt }` |
| POST | /users | admin. `{ email, name, role, tenantId?, password? }` tenant_viewer requires tenantId |
| PATCH | /users/:id | admin. `{ name?, role?, tenantId?, disabled?, password? }` |
| GET | /api-keys | own keys: `{ id, name, prefix, scopes, lastUsedAt, expiresAt, revoked, createdAt }[]` |
| POST | /api-keys | `{ name, scopes: ('read'|'write'|'import'|'admin')[], expiresInDays? }` returns `{ key, apiKey }` once |
| DELETE | /api-keys/:id | revoke |

## Inventory

| Method | Path | Query / Body | Response |
|---|---|---|---|
| GET | /assets | `q, type, criticality, internetFacing, tag, tenantId, groupId, eos (true = end of support passed or within 90 days), sort (risk|hostname|lastSeen|criticality), order, page, pageSize` | Paginated AssetSummary |
| GET | /assets/:id | | Asset |
| PATCH | /assets/:id | `{ criticality?, internetFacing?, owner?, tags?, endOfSupport?, businessServiceId?, siteId?, type? }` write | Asset |
| GET | /assets/:id/findings | same filters as /findings | Paginated FindingSummary |
| GET | /asset-groups | | `{ id, tenantId, name, description, query, assetCount }[]` |
| POST | /asset-groups | `{ name, description?, query: AssetQuery, tenantId? }` write | group |
| DELETE | /asset-groups/:id | write | `{ ok }` |
| GET | /business-services | | `{ id, tenantId, name, owner }[]` |
| GET | /sites | | `{ id, tenantId, name, city, country, lat, lon, assetCount, openFindings, maxRisk }[]` |

`AssetQuery = { q?, type?, criticalityMin?, internetFacing?, tags?: string[], os?, businessServiceId?, siteId? }`

## Findings

| Method | Path | Query / Body | Response |
|---|---|---|---|
| GET | /findings | `q, status (comma list, default new,open,reopened), severity (comma list), kev, assetId, vulnId, fixKey, projectId, scanner, tenantId, overdue, minRisk, sort (risk|severity|firstSeen|lastSeen|dueDate), order (asc|desc), page, pageSize` | Paginated FindingSummary |
| GET | /findings/:id | | Finding |
| PATCH | /findings/:id | `{ status?: 'open'|'fixed', projectId?: string|null, owner?: string|null, dueDate?: string|null }` write | Finding |
| POST | /findings/bulk | `{ ids: string[], action: 'assign_project'|'set_owner'|'mark_fixed'|'reopen', projectId?, owner? }` write | `{ updated }` |
| GET | /vulnerabilities/:id | | Vulnerability & `{ affectedAssets: number, openFindings: number }` |

Status `risk_accepted` is only set through /risk-acceptances.

## Imports

| Method | Path | Body | Response |
|---|---|---|---|
| POST | /imports | multipart: `file`, fields `format?` (auto-detect), `tenantId?`, `assetName?`, `csvMapping?` (JSON) import scope | Scan |
| GET | /scans | `tenantId, page, pageSize` | Paginated Scan |
| GET | /scans/:id/diff | `change (new|fixed|reopened), page, pageSize` | `{ scan: Scan, counts: { new, fixed, reopened, existing }, items: FindingSummary & { change }[] , total }` |
| GET | /import-formats | | `{ id, name, extensions: string[] }[]` |

## Remediation

| Method | Path | Notes |
|---|---|---|
| GET | /fix-groups | `tenantId, q, page, pageSize`. Sorted by riskRemoved desc. Paginated FixGroup |
| GET | /fix-groups/findings?fixKey= | Paginated FindingSummary for one group (fixKey can contain `/` and `@`, so it is a query param) |
| GET/POST | /projects | POST `{ name, description?, owner?, dueDate?, tenantId?, findingIds?: string[], fixKey?: string }` |
| GET/PATCH/DELETE | /projects/:id | PATCH `{ name?, description?, owner?, dueDate?, status? }` |
| GET | /risk-acceptances | `status, page, pageSize` |
| POST | /risk-acceptances | `{ findingIds, reason, expiresAt }`. Approver = caller, must be admin or analyst. Sets findings to risk_accepted |
| POST | /risk-acceptances/:id/revoke | reopens findings |
| GET | /sla-targets | `{ critical, high, medium, low }` days (tenant override or global) |
| PUT | /sla-targets | admin. `{ critical, high, medium, low, tenantId? }` |
| GET | /metrics/remediation | `{ mttr: {critical,high,medium,low,overall} (days, fixed in last 180 days), mttd: number (days from CVE publish to first seen), slaCompliance: {critical,...} (percent of fixed within target), overdue: {critical,...} }` |

## Dashboard And Search

GET /dashboard/overview (`tenantId?`):
```ts
{
  exposure: { score, grade, detail, trend: { day, score, grade }[] },     // last 90 days
  tenants: { id, name, score, grade, openFindings }[],                     // per-org grade table (MSP view)
  severity: { critical, high, medium, low },                              // open findings
  kev: { open, overdue, assets },
  totals: { assets, openFindings, fixedLast30, newLast30, internetFacing },
  trend: { day, open, new, fixed }[],                                     // last 90 days
  mttd: number, mttr: { critical, high, medium, low, overall },
  topFixes: FixGroup[],                                                   // top 5
  topRiskAssets: AssetSummary[],                                          // top 5
  riskDistribution: { bucket: string, count: number }[]                   // 0-9,10-19..90-100
}
```
GET /search?q= : `{ assets: AssetSummary[] (max 5), findings: FindingSummary[] (max 5), vulnerabilities: { id, title, kev }[] (max 5) }`

GET /audit (admin): `actor, action, from, to, page, pageSize` paginated AuditEntry.

## Export

GET /export/findings.csv, /export/assets.csv, /export/fix-groups.csv, /export/audit.csv. Accept the same filters as their list endpoints. `text/csv` attachment. Cells starting with `= + - @` are prefixed with `'` (CSV injection guard).

## Intelligence

| Method | Path | Notes |
|---|---|---|
| GET | /feeds | Feed[] |
| PATCH | /feeds/:id | admin `{ enabled?, schedule? }` |
| POST | /feeds/:id/run | admin, queues a run, `{ queued: true }` |
| POST | /feeds/rss | admin `{ name, url }` add RSS source |
| DELETE | /feeds/:id | admin, RSS only |
| GET | /emerging | `{ kevAdded: (Vulnerability & {affectedAssets})[] (last 30 days), highEpss: [...] (epss >= 0.5 sorted), news: { id, title, url, publishedAt, cves, feedName }[], newCves: [...] (published last 14 days) }` each max 25; affectedAssets is within tenant scope |

## Ticketing And Integrations

| Method | Path | Notes |
|---|---|---|
| GET | /integrations | admin. Secrets masked as `"********"` |
| POST | /integrations | admin `{ type: 'jira'|'servicenow'|'github', name, config, tenantId? }` |
| PATCH/DELETE | /integrations/:id | admin |
| POST | /integrations/:id/test | admin `{ ok, message }` |
| GET | /tickets | `findingId?, projectId?` Ticket[] |
| POST | /tickets | write `{ integrationId, findingIds?, fixKey?, projectId?, title?, description? }` creates remote issue |
| POST | /tickets/:id/sync | write, pulls remote status |
| POST | /integrations/:id/inbound (public, HMAC header `X-VIGILO-Signature: sha256=<hex>` over raw body with inboundSecret) | remote status webhook. Closed/resolved/done marks linked findings fixed (pending rescan confirmation) |

Config fields: jira `{ baseUrl, email, apiToken, projectKey, issueType }`, servicenow `{ instanceUrl, username, password, table }`, github `{ owner, repo, token }`.

## Notifications

GET/POST /notification-channels (admin) `{ type: 'email'|'slack'|'teams'|'webhook', name, config, events: string[], tenantId? }`. PATCH/DELETE /notification-channels/:id. POST /notification-channels/:id/test.
Config: email `{ to: string[] }`, slack `{ webhookUrl }`, teams `{ webhookUrl }`, webhook `{ url, secret? }` (signed with `X-VIGILO-Signature`).

## Reports

GET /reports/executive.pdf and /reports/technical.pdf (`tenantId?`). `application/pdf`. Footer "Generated by VIGILO".

## AI

POST /ai/chat `{ messages: { role: 'user'|'assistant', content }[] }` returns `{ reply, toolCalls: { tool, args, resultSummary }[] }`. 404 with `{ error: 'AI assistant is disabled' }` unless AI_ENABLED=true.
