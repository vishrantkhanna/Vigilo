# Decisions

Each entry records a decision, the reason for it, and what it means for contributors. New decisions go at the end. Change an earlier decision by adding a new entry that supersedes it.

## D1. License: AGPL-3.0-only

**Decision.** Vigilo is licensed under the GNU Affero General Public License, version 3 only.

**Why.** A network service should share its changes with its users, including changes made on a hosted copy. AGPL-3.0 requires that for a modified version that users interact with over a network.

**Consequence.** Every source file carries the SPDX header `AGPL-3.0-only`. Dependencies must be compatible with AGPL-3.0, and `THIRD_PARTY.md` lists them.

## D2. Monorepo with npm workspaces

**Decision.** The web app, API, shared package and CLI live in one repository, managed by npm workspaces.

**Why.** The API and the web app share types, scoring and importer code. One repository keeps those in step, and one CI pipeline checks them together.

**Consequence.** Shared code lives in `packages/shared`. Run `npm run build -w packages/shared` after changing it so the other workspaces see the change.

## D3. Fastify, Zod and Drizzle

**Decision.** The API uses Fastify for HTTP, Zod for request validation, and Drizzle ORM for database access.

**Why.** Fastify is fast and has a mature plugin ecosystem. Zod gives one source of truth for validation, and it feeds the OpenAPI document. Drizzle keeps SQL close to the surface and generates migrations from the schema.

**Consequence.** Schema changes go in `apps/api/src/db/schema.ts`, followed by a generated migration.

## D4. pg-boss over Redis

**Decision.** Background jobs use pg-boss, which stores queues in PostgreSQL. Vigilo does not use Redis.

**Why.** Vigilo needs one datastore. That keeps installation, backup and restore to one database. Job volume is modest, so PostgreSQL handles it well.

**Consequence.** Backups of the database include queued jobs. Scaling beyond one database node is a future decision.

## D5. Additive, explainable Risk Score

**Decision.** The Risk Score is the sum of five factors (severity, threat, SSVC decision, asset criticality, exposure), capped at 100. Each factor and its points are stored with the finding.

**Why.** Analysts need to see why a finding ranks high, and to challenge the weights. A weighted sum is simple to explain and to test.

**Consequence.** Weight changes affect existing scores when they are recalculated. Treat them as breaking changes and document them in the changelog. See [scoring.md](scoring.md).

## D6. Tenancy enforced in the API layer

**Decision.** The API applies the tenant scope through `request.tenantIds()` on every data query. The web app sends `X-Tenant-Id` for convenience only.

**Why.** Managed service providers hold data for many customers. A filter in the web app is not a security control, so the server must decide what each request can read.

**Consequence.** New routes must use the tenant helper. Tests must confirm that a user cannot read another tenant's records.

## D7. Session cookies plus a custom CSRF header

**Decision.** Browser sessions use an httpOnly, `SameSite=lax` cookie. Browser requests that change data must send `X-Vigilo-Csrf: 1`.

**Why.** The cookie stays out of reach of page scripts. The custom header cannot be set by a cross-site form, so it blocks cross-site request forgery without tokens stored in the page.

**Consequence.** Clients that use a browser session must send the header. API key clients do not need it.

## D8. bcrypt for passwords

**Decision.** Passwords are hashed with bcrypt at cost 12.

**Why.** bcrypt is well understood and widely audited, and its cost can be raised over time.

**Consequence.** Login is slower by design, so login is rate limited.

## D9. API keys stored as SHA-256

**Decision.** API keys are shown once. Vigilo stores only their SHA-256 hash.

**Why.** A stolen database does not reveal usable keys. Keys are random, so a fast hash is adequate.

**Consequence.** A lost key cannot be recovered. Users create a new key and revoke the old one.

## D10. No Python

**Decision.** The repository contains no Python code, including build scripts, tests and tooling. Scripts use Node or TypeScript, or POSIX shell.

**Why.** One language stack for contributors and CI. Fewer runtimes to install and secure.

**Consequence.** Helper scripts such as `scripts/third-party.mjs` and `scripts/check-clean-room.sh` follow this rule. Third-party tools that run in their own containers, such as the ZAP scanner, are outside this rule.

## D11. Clean-room build in an isolated workspace

**Decision.** Vigilo is written from original work. It is built in an isolated workspace that does not read other products' code, names, logos or data. CI checks the codebase for forbidden strings.

**Why.** It keeps the project free of third-party proprietary material and makes the license clear for users and contributors.

**Consequence.** Contributors follow the clean-room policy in [CONTRIBUTING.md](../CONTRIBUTING.md). `scripts/check-clean-room.sh` runs in CI.

## D12. Exposure grade weighs only the severe tail

**Decision.** The Exposure Score counts only open findings with a Risk Score above 40, as ((score - 40) / 60) squared per asset, decaying with `exp(-pressure / 4)`. Overdue KEV findings are measured against the organisation's own SLA due dates, not the CISA federal due date, and the penalty scales with asset count (at most 15).

**Why.** The first formula squared every open finding, so any realistic estate graded F and the A to F scale carried no information. Weighting the tail separates organisations by what actually matters, and per-asset scaling keeps large and small estates comparable.

**Consequence.** Constants live in `EXPOSURE_TUNING` in `packages/shared/src/scoring.ts`. Changing them changes historical grades on the next snapshot, so treat changes as breaking and note them in the changelog.

## D13. MTTD counts from the later of publication and asset discovery

**Decision.** Mean time to detect is the average of (finding first seen minus the later of CVE publication and asset first seen).

**Why.** Counting from publication alone reports years for old CVEs found on newly added assets, which says nothing about detection speed.
