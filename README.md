<p align="center">
  <img src="apps/web/public/logo.svg" width="72" alt="VIGILO logo">
</p>

<h1 align="center">VIGILO</h1>

<p align="center"><strong>Self-Hosted, Open Source Vulnerability Management</strong><br>Explainable Risk Scoring, Fix Groups And Multi-Tenant Reporting. Latin for "I watch".</p>

<p align="center">
  <a href="https://github.com/vishrantkhanna/vigilo/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/vishrantkhanna/vigilo?color=0F766E&label=Release"></a>
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/License-AGPL--3.0-0F766E.svg"></a>
  <a href="https://github.com/vishrantkhanna/vigilo/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/vishrantkhanna/vigilo/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/vishrantkhanna/vigilo/actions/workflows/security.yml"><img alt="Security" src="https://github.com/vishrantkhanna/vigilo/actions/workflows/security.yml/badge.svg"></a>
</p>

> **Sample Data:** the quick start seeds fictional sample data (organizations named "Example Org 1" and so on, on `*.example` domains) so you can explore the product. Set `SEED_SAMPLE_DATA=false` and use your own scan files for real work.

## Screenshots

| Overview | Findings |
|---|---|
| ![Overview Dashboard](docs/screenshots/overview.png) | ![Findings List](docs/screenshots/findings.png) |
| **Finding Detail** | **Fix Groups** |
| ![Finding Detail](docs/screenshots/finding-detail.png) | ![Fix Groups](docs/screenshots/fix-groups.png) |

## Quick Start

You need Docker with the Compose plugin.

```sh
git clone https://github.com/vishrantkhanna/vigilo.git && cd vigilo
docker compose up
```

Open http://localhost:8080 and log in as `admin@vigilo.example`. The password is the value of `ADMIN_PASSWORD`. The default in `docker-compose.yml` is `vigilo-admin-change-me`, so change it before you expose the instance to anyone else.

### Try It

The first start seeds fictional sample data (Example Org 1 to 3, about 300 assets, real public CVEs). Sample data is clearly labelled and exists only for evaluation. Extra sample logins, all with the password `vigilo-demo`:

| Email | Role |
|---|---|
| analyst@vigilo.example | Analyst |
| viewer@vigilo.example | Viewer |
| viewer@example-org-1.example | Tenant Viewer (Example Org 1 only) |

Things to try:

1. Overview: the Exposure grade per org, then hover any Risk Score to see its breakdown.
2. Press `/` anywhere and search for `log4j`.
3. Fix Groups: see which single change removes the most risk, then Create Project.
4. Imports: upload any file from `samples/`. Upload `samples/sample.nessus` twice, removing one ReportItem the second time, to see "fixed since last scan".
5. CLI: create an API key in Settings, then `VIGILO_API_KEY=vk_... npx vigilo import samples/sample-trivy.json --tenant <id>`.
6. Sign in as the Tenant Viewer and confirm only Example Org 1 is visible.

To start without sample data, set `SEED_SAMPLE_DATA=false` before the first start.

## Features

- **Imports:** Nessus, Qualys XML, OpenVAS and Greenbone XML, Nuclei JSON, Trivy JSON, Grype JSON, SARIF, CSV with a column mapping, and CycloneDX and SPDX SBOMs matched through OSV. See [docs/importers.md](docs/importers.md).
- **Deduplication And Lifecycle:** findings move through New, Open, Reopened, Fixed and Risk Accepted, and each scan shows a diff against the previous one.
- **Risk Score:** an additive 0 to 100 score built from severity, threat intelligence (CISA KEV, EPSS, public exploits), an SSVC decision, asset criticality and exposure. Every point is explained per factor. See [docs/scoring.md](docs/scoring.md).
- **Exposure Score:** a per-organization score graded A to F, with a 90-day trend.
- **Inventory:** assets, asset groups, business services, sites with a map view, and end-of-support tracking.
- **Remediation:** fix groups that show which single fix removes the most risk, remediation projects, risk acceptances with approval and expiry, SLA targets, and MTTR, MTTD and SLA compliance metrics.
- **Multi-Tenant (MSP) Model:** tenants are enforced on the server side, and MSP users can narrow any view to one tenant.
- **Threat Intelligence Feeds:** NVD API 2.0, CVE List V5 deltas, CISA KEV, FIRST EPSS, OSV, GitHub Security Advisories and RSS sources, with schedules and health status. See [docs/feeds.md](docs/feeds.md).
- **Tickets:** Jira, ServiceNow and GitHub Issues, with inbound status webhooks.
- **Notifications:** email, Slack, Microsoft Teams and signed webhooks.
- **Reports:** executive and technical PDF reports.
- **Access:** roles Admin, Analyst, Viewer and Tenant Viewer, API keys with scopes, optional TOTP MFA, optional OpenID Connect sign-in, and an audit log.
- **Export:** CSV exports of findings, assets, fix groups and audit entries.
- **Optional AI Assistant:** a local Ollama model with read-only tools, off by default. See [docs/ai.md](docs/ai.md).

## Command Line

The `vigilo` CLI imports scan files into a running server:

```sh
vigilo import file.nessus
```

Run `vigilo --help` for the full list of options.

You can also import through the REST API:

```sh
curl -F file=@scan.nessus -H "Authorization: Bearer $KEY" http://localhost:8080/api/v1/imports
```

The API key needs the `import` scope.

## Configuration

The server reads these environment variables. The table lists the defaults from the code.

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `8080` | HTTP port the server listens on |
| `HOST` | `0.0.0.0` | Address the server binds to |
| `DATABASE_URL` | `postgres://vigilo:vigilo@localhost:5432/vigilo` | PostgreSQL 16 connection string |
| `PUBLIC_URL` | `http://localhost:8080` | Public URL used in links and redirects |
| `COOKIE_SECURE` | `false` | Set `true` when served over HTTPS |
| `SESSION_HOURS` | `12` | Session lifetime |
| `WEB_DIST` | empty | Directory with the built web app, served at `/` |
| `SEED_SAMPLE_DATA` | `false` | Seed fictional sample data on first start |
| `ADMIN_EMAIL` | `admin@vigilo.example` | Email of the first admin user |
| `ADMIN_PASSWORD` | empty | Password of the first admin user. If empty, a random one is generated and written to the log |
| `JOBS_ENABLED` | `true` | Run background jobs in this process |
| `FEEDS_ENABLED` | `true` | Run threat intelligence feed updates |
| `NVD_API_KEY` | empty | Optional NVD API key for faster feed updates |
| `GITHUB_TOKEN` | empty | Optional token for GitHub Security Advisories |
| `RATE_LIMIT_PER_MINUTE` | `600` | Requests per minute per API key or IP address |
| `AI_ENABLED` | `false` | Enable the optional AI assistant |
| `OLLAMA_URL` | `http://ollama:11434` | Ollama server used when AI is enabled |
| `OLLAMA_MODEL` | `llama3.1:8b` | Model name used when AI is enabled |
| `OIDC_ISSUER` | empty | OpenID Connect issuer URL |
| `OIDC_CLIENT_ID` | empty | OpenID Connect client ID |
| `OIDC_CLIENT_SECRET` | empty | OpenID Connect client secret |
| `OIDC_DEFAULT_ROLE` | `viewer` | Role given to users who sign in through OIDC |
| `SMTP_URL` | empty | SMTP server for email notifications |
| `SMTP_FROM` | `vigilo@vigilo.example` | Sender address for email notifications |
| `LOG_LEVEL` | `info` | Log verbosity |

More detail is in [docs/install.md](docs/install.md).

## Development Setup

You need Node.js 22 or later and a local PostgreSQL 16 server.

1. Create the database, for example `createdb -U postgres vigilo` (or any name you prefer, then set `DATABASE_URL`).
2. Install dependencies from the repository root:

   ```sh
   npm install
   ```

3. Start the API. It runs migrations on start:

   ```sh
   npm run dev:api
   ```

4. In a second terminal, start the web app:

   ```sh
   npm run dev:web
   ```

Other useful commands:

```sh
npm run build        # build all workspaces
npm run typecheck    # TypeScript checks
npm run lint         # ESLint
npm test             # unit tests (vitest), needs DATABASE_URL
npm run test:e2e     # Playwright end-to-end tests
npm run check:clean-room
npm run check:headers
```

Read [CONTRIBUTING.md](CONTRIBUTING.md) before you open a pull request.

## Project Status

VIGILO is at version 0.1.0. The API, web app and importers are under active development, so expect breaking changes until 1.0. Progress by phase is tracked in [docs/PROGRESS.md](docs/PROGRESS.md). Design decisions are recorded in [docs/DECISIONS.md](docs/DECISIONS.md).

## Security

Report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## License

VIGILO is free software licensed under the GNU Affero General Public License, version 3 only (AGPL-3.0-only). See [LICENSE](LICENSE). Third-party components and their licenses are listed in [THIRD_PARTY.md](THIRD_PARTY.md).
