# Security Policy

## Supported Versions

VIGILO is pre-1.0. Only the latest released minor version receives security fixes.

| Version | Supported |
|---------|-----------|
| 1.0.x   | Yes       |
| < 0.1   | No        |
| `main` branch | Development only, no release guarantees |

## Reporting A Vulnerability

Please report security problems privately. Do not open a public issue, pull request or discussion for a suspected vulnerability.

Use one of these channels:

1. **GitHub Security Advisories (Preferred):** open the repository's Security tab and choose "Report a vulnerability". This creates a private advisory that only the maintainers and you can see.
2. **Email:** send details to vishrant@ambardefence.com.

Include as much of the following as you can:

- The affected version or commit, and the component (API, web app, importer, CLI, feed job, Helm chart or Docker image).
- Steps to reproduce, a proof of concept, or the request and response involved.
- The impact you expect, and any mitigation you already know about.
- Whether you would like to be credited in the advisory.

## What To Expect

- We acknowledge your report as soon as we can.
- We confirm whether the issue is valid, assess its severity, and keep you informed of progress.
- We prepare a fix and a release. We ask that you keep the issue private until the fix is released.
- We publish a GitHub Security Advisory with the fix and, where appropriate, a CVE.

## Coordinated Disclosure

We follow a 90-day disclosure window. We aim to release a fix within that time, measured from the day we confirm the report. If a fix needs more time, we tell you why and agree a new date with you. If a fix is ready sooner, we publish it sooner.

## Scope

In scope: the VIGILO API, web app, importers, CLI, feed jobs, the Dockerfile and docker-compose setup in this repository, and the Helm chart.

Out of scope: vulnerabilities in third-party dependencies that have no demonstrated impact on VIGILO (report those upstream, and tell us so we can update), findings reported by scanners about your own environment, and issues that require a deliberately weakened configuration such as `COOKIE_SECURE=false` on a public HTTPS deployment.
