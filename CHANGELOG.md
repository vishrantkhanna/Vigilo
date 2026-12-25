# Changelog

All notable changes to VIGILO are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and VIGILO uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0] - 2026-12-25

First stable release of VIGILO, self-hosted, open source vulnerability management.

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

### Security

- All dependencies are on releases with no known advisories (`npm audit` reports 0 vulnerabilities), including pg-boss 12, ECharts 6, fast-xml-parser 5, csv-parse 7, zod 4, drizzle-orm 0.45 and nodemailer 11.
- CI runs CodeQL, Trivy, Gitleaks and a dependency audit on every push.
