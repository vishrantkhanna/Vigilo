#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
# Fails when text that must not appear in the clean-room codebase is found.
# Prints every match. Exit 0 when clean, 1 when matches were found.

ROOT=$(cd "$(dirname "$0")/.." && pwd) || exit 2
SELF=$(basename "$0")
cd "$ROOT" || exit 2

EXCLUDES="--exclude-dir=node_modules --exclude-dir=dist --exclude-dir=.git --exclude=package-lock.json --exclude=THIRD_PARTY.md --exclude=$SELF"
status=0

# Case-insensitive literal strings.
# shellcheck disable=SC2086
matches=$(grep -rnIiF $EXCLUDES -e 'British Telecom' -e 'VMaaIS' -e '5514B4' . 2>/dev/null)
if [ -n "$matches" ]; then
  echo "Clean-room check: forbidden literal text found:"
  echo "$matches"
  status=1
fi

# Standalone uppercase token BT (not part of a longer word such as BTREE or XBT).
# shellcheck disable=SC2086
matches=$(grep -rnIE $EXCLUDES '(^|[^A-Za-z0-9_])BT([^A-Za-z0-9_]|$)' . 2>/dev/null)
if [ -n "$matches" ]; then
  echo "Clean-room check: standalone token BT found:"
  echo "$matches"
  status=1
fi

if [ "$status" -eq 0 ]; then
  echo "Clean-room check: passed (no forbidden strings)."
else
  echo "Clean-room check: FAILED."
fi
exit "$status"
