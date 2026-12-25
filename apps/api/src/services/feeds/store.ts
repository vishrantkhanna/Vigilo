// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { inArray, sql } from 'drizzle-orm';
import { db, schema } from '../../db/index.js';
import { pgArray } from './sqlarray.js';
import { titleFromDescription, type VulnPatch } from './parsers.js';

const v = schema.vulnerabilities;

export async function existingIds(ids: string[]): Promise<Set<string>> {
  const out = new Set<string>();
  for (let i = 0; i < ids.length; i += 1000) {
    const rows = await db.select({ id: v.id }).from(v).where(inArray(v.id, ids.slice(i, i + 1000)));
    for (const r of rows) out.add(r.id);
  }
  return out;
}

const union = (col: unknown, arr: string[]) =>
  sql`(select coalesce(array_agg(distinct x), '{}') from unnest(coalesce(${col}, '{}'::text[]) || ${pgArray(arr, 'text')}) as x)`;

/** Insert or merge one vulnerability. Only defined fields overwrite; arrays are merged; exploitAvailable never regresses. */
export async function upsertVuln(p: VulnPatch, source: string): Promise<void> {
  const d = (x: unknown) => x !== undefined;
  const values = {
    id: p.id,
    title: p.title ?? titleFromDescription(p.description) ?? null,
    description: p.description ?? null,
    cvss3: p.cvss3 ?? null, cvss3Vector: p.cvss3Vector ?? null, cvss4: p.cvss4 ?? null, cvss4Vector: p.cvss4Vector ?? null,
    epss: p.epss ?? null, epssPercentile: p.epssPercentile ?? null,
    kev: p.kev ?? false, kevDateAdded: p.kevDateAdded ?? null, kevDueDate: p.kevDueDate ?? null, kevRansomware: p.kevRansomware ?? false,
    exploitAvailable: p.exploitAvailable ?? false, exploitRefs: p.exploitRefs ?? [], cwes: p.cwes ?? [], references: p.references ?? [],
    vendor: p.vendor ?? null, product: p.product ?? null, publishedAt: p.publishedAt ?? null, modifiedAt: p.modifiedAt ?? null,
    sources: [source],
  };
  const set: Record<string, unknown> = {
    updatedAt: new Date(),
    sources: sql`case when ${source} = any(${v.sources}) then ${v.sources} else array_append(${v.sources}, ${source}) end`,
  };
  if (d(p.title)) set.title = p.title;
  else if (p.description) set.title = sql`coalesce(${v.title}, ${titleFromDescription(p.description)})`;
  if (d(p.description)) set.description = p.description;
  for (const k of ['cvss3', 'cvss3Vector', 'cvss4', 'cvss4Vector', 'epss', 'epssPercentile', 'kev', 'kevDateAdded', 'kevDueDate', 'kevRansomware', 'vendor', 'product', 'publishedAt', 'modifiedAt'] as const) {
    if (p[k] !== undefined && p[k] !== null) set[k] = p[k];
  }
  if (p.exploitAvailable) set.exploitAvailable = true;
  if (p.exploitRefs?.length) set.exploitRefs = union(v.exploitRefs, p.exploitRefs);
  if (p.cwes?.length) set.cwes = union(v.cwes, p.cwes);
  if (p.references?.length) set.references = union(v.references, p.references);
  await db.insert(v).values(values as never).onConflictDoUpdate({ target: v.id, set: set as never });
}
