# Release Checklist

Use this checklist before each release. The v1.0.0 checklist follows the general steps as a worked example.

## General Steps

- [ ] `main` is green in CI: lint, typecheck, unit tests, build, end-to-end tests, `npm audit`, clean-room check and SPDX header check.
- [ ] Security workflow and CodeQL have no open high or critical findings.
- [ ] `sh scripts/check-clean-room.sh` and `sh scripts/check-spdx.sh` pass on the release commit.
- [ ] `node scripts/third-party.mjs > THIRD_PARTY.md` has been run after the last dependency change, and every flagged license is reviewed.
- [ ] Version numbers agree in `package.json` files, `deploy/helm/vigilo/Chart.yaml` (`version` and `appVersion`) and `deploy/helm/vigilo/values.yaml`.
- [ ] `CHANGELOG.md` has the release section with a date and no `[Unreleased]` content left behind.
- [ ] `docs/PROGRESS.md` percentages are filled in.
- [ ] README screenshots exist in `docs/screenshots/` and match the release.
- [ ] Docker image builds and runs with `docker compose up`, and `GET /api/health` returns `ok`.
- [ ] Helm chart renders and lints: `helm lint deploy/helm/vigilo` and `helm template vigilo deploy/helm/vigilo -f my-values.yaml`.
- [ ] Backup and restore were tested with `pg_dump` and `pg_restore` on a spare instance.
- [ ] The install guide tells operators to set SEED_SAMPLE_DATA=false for real data and to change the default admin password.
- [ ] `LICENSE` is the complete AGPL-3.0-only text.
- [ ] Tag the release (for example `v1.0.1`) and publish the GitHub release notes from the changelog section.

## v1.0.0 Checklist

- [ ] All general steps above are complete.
- [ ] Imports tested with a sample file for each format: Nessus, Qualys XML, OpenVAS and Greenbone XML, Nuclei JSON, Trivy JSON, Grype JSON, SARIF, CSV with a mapping, CycloneDX SBOM and SPDX SBOM.
- [ ] Scan diff tested: a second import shows new, fixed, reopened and existing findings.
- [ ] Risk Score and Exposure Score match the values in [scoring.md](scoring.md) for the worked examples.
- [ ] Roles tested: Admin, Analyst, Viewer and Tenant Viewer cannot exceed their scopes.
- [ ] Tenant isolation tested with two tenants and an MSP user, including `X-Tenant-Id`.
- [ ] Login rate limit and CSRF header tested.
- [ ] Feeds run once each, and feed health shows `ok` for each enabled feed.
- [ ] OIDC sign-in tested against a test identity provider, if OIDC is documented for the release.
- [ ] AI assistant tested with `AI_ENABLED=true` and the `ai` profile, and confirmed to return 404 when disabled.
- [ ] Security scan with OWASP ZAP baseline (below) reviewed, and each high or medium alert fixed or recorded as a false positive.

### OWASP ZAP Baseline Scan

ZAP is an external tool. The maintainer runs it by hand against a running instance. It is not part of CI.

1. Start VIGILO on the release candidate:

   ```sh
   docker compose up -d
   curl -fsS http://localhost:8080/api/health
   ```

2. Run the baseline scan. On Linux, add `--add-host=host.docker.internal:host-gateway` so the container can reach the host:

   ```sh
   docker run -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://host.docker.internal:8080
   ```

3. To keep a report, mount the current directory and write an HTML report:

   ```sh
   docker run -v "$(pwd)":/zap/wrk/:rw -t ghcr.io/zaproxy/zaproxy:stable \
     zap-baseline.py -t http://host.docker.internal:8080 -r zap-report.html
   ```

4. Review every warning. Fix each high and medium alert, or record the alert as a false positive with the reason in the release notes.
5. Stop the stack when done: `docker compose down`.
