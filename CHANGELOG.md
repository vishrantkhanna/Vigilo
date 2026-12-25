# Changelog

All notable changes to VIGILO are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and VIGILO uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before 1.0.0, minor versions may include breaking changes.

## [Unreleased]

## [0.1.1] - 2026-12-25

### Changed

- The product name is written VIGILO in capitals across the app, reports, API docs and documentation.
- Dependabot no longer opens pull requests for major version upgrades; those are done by hand with full testing.
- Headings, labels, buttons, table headers, CI job names, issue forms and README use consistent Title Case for a uniform brand.
- README: new tagline, Release and Security badges in the VIGILO teal, refreshed screenshots.

### Security

- Upgraded zod to 4.6.7 and fastify-type-provider-zod to 7, drizzle-orm to 0.45.4, @fastify/static to 11, @fastify/swagger-ui to 6.1.5 and nodemailer to 11.1.0 to clear high severity advisories.

### Fixed

- CI: typecheck builds the shared package first, unit tests run against the shared source, and the Trivy job runs the official image.
- Swagger UI at /api/docs is reachable without signing in, as documented.
- Docker image: copy workspace-level node_modules, so dependencies npm keeps inside a workspace are present at runtime.
- CI: GitHub Actions moved to versions that run on Node.js 24.

## [0.1.0] - 2026-12-25

First public release of VIGILO, self-hosted, open source vulnerability management.

### Added

- Import of Nessus, Qualys XML, OpenVAS and Greenbone XML, Nuclei JSON, Trivy JSON, Grype JSON, SARIF, CSV with a column mapping, and CycloneDX and SPDX SBOMs matched through OSV, from the web app, the REST API and the `vigilo` CLI.
- Finding deduplication and lifecycle (New, Open, Reopened, Fixed, Risk Accepted) with a scan diff for each import.
- VIGILO Risk Score (0 to 100) with an explained factor breakdown, including an SSVC decision.
- Exposure Score per organization, graded A to F, with a 90-day trend.
- Asset inventory with asset groups, business services, sites on a map, and end-of-support tracking.
- Fix groups, remediation projects, risk acceptances with approval and expiry, SLA targets, and remediation metrics (MTTR, MTTD, SLA compliance).
- Multi-tenant model for MSPs, enforced on the server side.
- Threat intelligence feeds: NVD API 2.0, CVE List V5 deltas, CISA KEV, FIRST EPSS, OSV, GitHub Security Advisories and RSS sources, with schedules and health status.
- Ticket integrations for Jira, ServiceNow and GitHub Issues, with inbound status webhooks.
- Notifications through email, Slack, Microsoft Teams and signed webhooks.
- Executive and technical PDF reports.
- Roles (Admin, Analyst, Viewer, Tenant Viewer), API keys with scopes, optional TOTP MFA, optional OpenID Connect sign-in, and an audit log.
- CSV exports for findings, assets, fix groups and audit entries.
- Optional AI assistant backed by a local Ollama model, off by default.
- Docker Compose deployment with PostgreSQL 16 and optional fictional sample data.
- Helm chart for Kubernetes deployments.
