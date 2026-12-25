# Progress

Status of the Vigilo build against the ten phases of the build spec. Last updated 25 Dec 2026.

| Phase | Name | Main tasks | Done (%) | Status |
|---|---|---|---|---|
| 0 | Scaffold, CI and licence files | npm workspaces monorepo, TypeScript config, ESLint, LICENSE, README, CONTRIBUTING, CODE_OF_CONDUCT, SECURITY, CHANGELOG, THIRD_PARTY, GitHub Actions (CI, security, CodeQL), Dependabot, templates, clean-room and SPDX checks | 100 | Done |
| 1 | Data model, seed data and core API | Drizzle schema and migrations, Fastify server, OpenAPI, fictional seed (3 orgs, 300 assets, about 4000 findings, 159 real CVEs) | 100 | Done |
| 2 | Importers | Nessus, Qualys, OpenVAS, Nuclei, Trivy, Grype, SARIF, CSV with mapping, CycloneDX, SPDX; dedup, lifecycle, scan diff; UI, API and CLI | 100 | Done |
| 3 | Intelligence feeds and Risk Score | NVD 2.0, CVE List V5 deltas, KEV, EPSS, OSV, GHSA, RSS with schedules and health; explainable Risk Score, SSVC, Exposure grade | 95 | Feeds tested with stubbed network only; live run pending |
| 4 | UI | Overview, Findings, Finding Detail, Assets, Fix Groups, Projects, Acceptances, Imports, Emerging, Reports, Settings, "/" search, light and dark themes | 100 | Done |
| 5 | Remediation and ticketing | Fix groups, projects, SLA targets, MTTD and MTTR, risk acceptance with expiry and auto reopen, Jira, ServiceNow and GitHub two-way sync, webhooks | 95 | Ticketing tested against fake servers only |
| 6 | Multi-tenancy, auth and RBAC | MSP tenant isolation in the API, Admin, Analyst, Viewer and Tenant Viewer roles, TOTP MFA, OIDC SSO, scoped API keys, rate limits, audit log | 95 | OIDC not tested against a real IdP |
| 7 | Reports and notifications | Executive and technical PDFs, CSV export, email, Slack, Teams and webhook channels | 95 | SMTP not tested live |
| 8 | Optional AI assistant | Ollama with read-only API tools, off by default | 90 | Tested against a fake Ollama only |
| 9 | Hardening and release | Security headers and CSP, CSRF, SSRF guard, XXE-safe XML, CSV injection guard, Playwright smoke test, screenshots, docker compose verified on a clean Ubuntu VM; ZAP self-pentest and Helm lint still to run | 80 | See release-checklist.md |

Overall progress: about 95%. v0.1.0 released 25 Dec 2026.

## Verified In The Build Workspace

- 91 unit tests pass (`npm test`), lint and typecheck are clean, Playwright smoke test passes.
- Compiled server on an empty PostgreSQL 16: migrations, admin bootstrap and seeding all work.
- All 12 sample files import through the CLI. Re-importing a scan marks missing findings as fixed.
- A Tenant Viewer sees only its own tenant, even when it sends another tenant's ID. Viewers cannot write. Cookie requests without the CSRF header are refused. Login locks out after 7 failed attempts per minute.

## Verified On A Clean Ubuntu VM (25 Dec 2026)

- `docker compose up --build` on Docker 29 and Compose 5: build, migrations, sample data, login, every page, both PDF reports and the world map.

## Still To Verify

- Live feed runs (NVD, KEV, EPSS, OSV, GHSA, CVE List, RSS) and OSV matching for SBOMs. Feeds now run once right after the first start.
- OIDC against a real identity provider, SMTP, real Jira, ServiceNow and GitHub, Ollama.
- `helm lint deploy/helm/vigilo` and the ZAP baseline scan.
