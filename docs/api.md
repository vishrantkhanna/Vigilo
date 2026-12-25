# REST API

The Vigilo API is JSON over HTTP. Every route is under `/api/v1`, except the health check and the OpenAPI document. The full, machine-readable description is served by the running server (see [OpenAPI](#openapi)).

## Authentication

There are two ways to authenticate.

**Session cookie (browser).** `POST /api/v1/auth/login` with `{ "email", "password", "totp"? }` sets the `vigilo_session` cookie. The cookie is httpOnly and has `SameSite=lax`. The server stores only a SHA-256 hash of the random session token. Sessions last `SESSION_HOURS` (default 12).

Browser requests that change data (POST, PUT, PATCH and DELETE) must send the header `X-Vigilo-Csrf: 1`. Requests that lack it are rejected.

**API key.** Send `Authorization: Bearer vk_...`. Create keys with `POST /api/v1/api-keys`, choosing a name, scopes and an optional `expiresInDays`. The full key is returned once, in the response to that request. Vigilo stores only its SHA-256 hash.

Login is limited to 10 attempts per minute per IP address. If a user enables TOTP, `POST /api/v1/auth/login` returns `{ "mfaRequired": true }` until a valid `totp` code is sent.

### API keys and scopes

| Scope | Allows |
|---|---|
| `read` | Read all data the user can see |
| `write` | Change assets, findings, projects, acceptances and bulk actions |
| `import` | Upload scan files |
| `admin` | Tenants, users, integrations, feeds, SLA targets and audit log |

A key's scopes can never exceed the role of the user who owns it. Revoke keys with `DELETE /api/v1/api-keys/:id`. Each key shows its `lastUsedAt`.

### Roles

| Role | Scopes |
|---|---|
| Admin | read, write, import, admin |
| Analyst | read, write, import |
| Viewer | read |
| Tenant Viewer | read, limited to one tenant |

## Tenancy

Each tenant's data is separate. The API layer applies tenant scope to every data query, not only in the web app. See [DECISIONS.md](DECISIONS.md).

- A user who belongs to one tenant sees only that tenant.
- An MSP user, one without a tenant, sees all tenants by default ("All Tenants").
- An MSP user can send `X-Tenant-Id: <uuid>` to narrow every query to one tenant.

## Pagination

List endpoints return:

```json
{ "items": [], "total": 0, "page": 1, "pageSize": 50 }
```

Use `page` (1-based, default 1) and `pageSize` (default 50, maximum 500).

## Errors

Errors return a JSON body with an `error` string and the HTTP status:

| Status | Meaning |
|---|---|
| 400 | Validation failed. The body can include the list of issues. |
| 401 | Not authenticated |
| 403 | Authenticated, but the role or scope does not allow the action |
| 404 | Not found, or not visible to the caller |
| 429 | Rate limit exceeded |
| 500 | Internal error. The details are written to the server log. |

## Rate limits

The default limit is 600 requests per minute for each API key, or for each IP address when no key is sent. Set `RATE_LIMIT_PER_MINUTE` to change it. Login has its own limit of 10 attempts per minute per IP address.

## Formats

- Dates are ISO 8601 strings.
- IDs are UUIDs, except vulnerability IDs such as `CVE-2024-3400` or `nessus:19506`.
- Severity values are `critical`, `high`, `medium`, `low` and `info`.
- Finding status values are `new`, `open`, `reopened`, `fixed` and `risk_accepted`.

## Endpoint overview

This table summarizes the v1 contract. Query parameters for filtering and sorting are listed in the OpenAPI document.

| Area | Endpoints |
|---|---|
| Auth | `GET /auth/config`, `POST /auth/login`, `POST /auth/logout`, `GET /auth/me`, `POST /auth/mfa/setup`, `POST /auth/mfa/enable`, `POST /auth/mfa/disable`, `GET /auth/oidc/login`, `GET /auth/oidc/callback` |
| Admin | `GET,POST /tenants`, `PATCH,DELETE /tenants/:id`, `GET,POST /users`, `PATCH /users/:id`, `GET,POST /api-keys`, `DELETE /api-keys/:id` |
| Inventory | `GET /assets`, `GET,PATCH /assets/:id`, `GET /assets/:id/findings`, `GET,POST /asset-groups`, `DELETE /asset-groups/:id`, `GET /business-services`, `GET /sites` |
| Findings | `GET /findings`, `GET,PATCH /findings/:id`, `POST /findings/bulk`, `GET /vulnerabilities/:id` |
| Imports | `POST /imports`, `GET /scans`, `GET /scans/:id/diff`, `GET /import-formats` |
| Remediation | `GET /fix-groups`, `GET /fix-groups/findings`, `GET,POST /projects`, `GET,PATCH,DELETE /projects/:id`, `GET,POST /risk-acceptances`, `POST /risk-acceptances/:id/revoke`, `GET,PUT /sla-targets`, `GET /metrics/remediation` |
| Dashboard and search | `GET /dashboard/overview`, `GET /search`, `GET /audit` (admin) |
| Export | `GET /export/findings.csv`, `GET /export/assets.csv`, `GET /export/fix-groups.csv`, `GET /export/audit.csv` |
| Intelligence | `GET /feeds`, `PATCH /feeds/:id`, `POST /feeds/:id/run`, `POST /feeds/rss`, `DELETE /feeds/:id`, `GET /emerging` |
| Tickets and integrations | `GET,POST /integrations`, `PATCH,DELETE /integrations/:id`, `POST /integrations/:id/test`, `POST /integrations/:id/inbound`, `GET,POST /tickets`, `POST /tickets/:id/sync` |
| Notifications | `GET,POST /notification-channels`, `PATCH,DELETE /notification-channels/:id`, `POST /notification-channels/:id/test` |
| Reports | `GET /reports/executive.pdf`, `GET /reports/technical.pdf` |
| AI (optional) | `POST /ai/chat`, which returns 404 unless `AI_ENABLED=true` |

Export endpoints return `text/csv` attachments. Cells that start with `=`, `+`, `-` or `@` are prefixed with an apostrophe to prevent CSV injection.

## Examples

List open critical findings for one tenant:

```sh
curl -s -H "Authorization: Bearer $KEY" -H "X-Tenant-Id: $TENANT" \
  "http://localhost:8080/api/v1/findings?severity=critical&status=new,open,reopened&pageSize=100"
```

Mark a finding as fixed from a browser session:

```sh
curl -s -X PATCH -b "vigilo_session=$SESSION" -H "X-Vigilo-Csrf: 1" \
  -H "Content-Type: application/json" -d '{"status":"fixed"}' \
  http://localhost:8080/api/v1/findings/$FINDING_ID
```

## Health

`GET /api/health` returns `{ "status": "ok", "version": "0.1.0" }` when the server can reach the database. Use it for load balancer and Kubernetes probes.

## OpenAPI

- Swagger UI: `/api/docs`
- OpenAPI document: `/api/openapi.json`

The document is generated from the route schemas, so it always matches the running server.
