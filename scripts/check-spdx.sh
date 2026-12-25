#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
# Fails when a source file lacks an SPDX-License-Identifier in its first 3 lines.
# Checked types: .ts .tsx .js .mjs .css .sh .yml .yaml (generated and vendored code is skipped).
# Exit 0 when every file has the header, 1 otherwise.

ROOT=$(cd "$(dirname "$0")/.." && pwd) || exit 2
cd "$ROOT" || exit 2

list=$(mktemp) || exit 2
trap 'rm -f "$list"' EXIT

find . \
  \( -name node_modules -o -name dist -o -name drizzle -o -name .git \) -prune -o \
  -type f \( -name '*.ts' -o -name '*.tsx' -o -name '*.js' -o -name '*.mjs' -o -name '*.css' \
  -o -name '*.sh' -o -name '*.yml' -o -name '*.yaml' \) -print > "$list"

missing=0
checked=0
while IFS= read -r file; do
  checked=$((checked + 1))
  if ! head -n 3 "$file" | grep -q 'SPDX-License-Identifier'; then
    echo "Missing SPDX header: $file"
    missing=$((missing + 1))
  fi
done < "$list"

echo "SPDX header check: $checked files checked, $missing missing."
if [ "$missing" -gt 0 ]; then
  exit 1
fi
exit 0
