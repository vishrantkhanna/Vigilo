// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { sql, type SQL } from 'drizzle-orm';

/** Builds an ARRAY[...]::type[] expression; drizzle expands bare JS arrays into a record list, which breaks array casts. */
export function pgArray(items: string[], type: 'text' | 'uuid'): SQL {
  if (items.length === 0) return sql.raw(`'{}'::${type}[]`);
  return sql`array[${sql.join(items.map((i) => sql`${i}`), sql`, `)}]::${sql.raw(type)}[]`;
}
