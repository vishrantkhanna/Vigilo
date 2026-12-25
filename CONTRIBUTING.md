# Contributing to Vigilo

Thank you for helping improve Vigilo. This guide explains how to propose changes and what we expect in them.

## Before you start

- For bugs, open an issue with the bug report template. For features, open an issue with the feature request template and wait for a maintainer reply before you write large changes.
- Report security problems privately. See [SECURITY.md](SECURITY.md). Do not open a public issue for a vulnerability.
- By participating you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Clean-room policy

Vigilo is built from original work. To keep the codebase clean, every contribution must:

- Be written by you, or be code you have the right to submit under AGPL-3.0-only.
- Contain no proprietary code, documentation, screenshots, logos, branding or data from any employer, customer or other product.
- Use only fictional sample data (for example "Example Org 1" and `*.example` domains). Real public vulnerability data, such as CVE records, is fine.
- Not copy text, names or identifiers from another product's private materials, including design assets and colors.

Describe in your pull request where any reference material came from. The CI job `sh scripts/check-clean-room.sh` rejects forbidden strings, and a pull request that fails it cannot be merged.

## Developer Certificate of Origin (DCO)

Vigilo uses the [Developer Certificate of Origin](https://developercertificate.org/) instead of a contributor license agreement. Each commit must end with a `Signed-off-by` line that matches the commit author:

```text
Signed-off-by: Your Name <you@example.com>
```

Add it automatically with `git commit -s`. By signing off you certify that you have the right to submit the change under AGPL-3.0-only.

## License headers

Every source file starts with an SPDX header. Use `//` comments for TypeScript, TSX, JavaScript, MJS and CSS files, and `#` comments for shell and YAML files:

```ts
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
```

`sh scripts/check-spdx.sh` checks this for every source file, and CI runs it.

## Style rules

- TypeScript in strict mode, ES modules, and relative imports that end in `.js`.
- Do not use em dashes (the character U+2014) in code, comments or documentation. Use commas, colons or the word "to" instead.
- No Python in the repository, including scripts and tooling. Use Node or TypeScript, or POSIX shell.
- UI labels use Title Case. Severity is lowercase in data and Title Case in the UI.
- Keep new dependencies to a minimum. A new dependency must be licensed under MIT, BSD, ISC or Apache-2.0, and the pull request must say so.

Run `npm run lint` and `npm run typecheck` before you push.

## Tests

Every behavior change needs a test. Unit tests use vitest (`npm test`) and need a PostgreSQL 16 database in `DATABASE_URL`. User-facing changes also need an end-to-end check where it fits (`npm run test:e2e`). A pull request without tests for new behavior will be asked to add them.

## Pull requests

1. Fork the repository and create a branch from `main`.
2. Make focused commits. Each commit has a `Signed-off-by` line.
3. Fill in the pull request template, including the clean-room note.
4. Make sure CI passes. CI runs lint, typecheck, unit tests, build, the end-to-end tests, `npm audit`, the clean-room check and the SPDX header check.
5. A maintainer reviews the change. Respond to review comments in the same branch.

## Database changes

Schema changes are made in `apps/api/src/db/schema.ts`, followed by a generated migration (`cd apps/api && npx drizzle-kit generate --name <short-name>`). Keep schema changes minimal and explain them in the pull request.

## Questions

Open a discussion or an issue. Thank you for contributing.
