// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { and, desc, eq, ilike, inArray, or, sql } from 'drizzle-orm';
import type { FastifyRequest } from 'fastify';
import { db, schema } from '../db/index.js';
import { containsPattern, scopedTenant } from './core-common.js';

const { findings, vulnerabilities } = schema;

export interface FixGroupFilter { tenantId?: string; q?: string; page: number; pageSize: number }

/** Open findings grouped by fix_key, sorted by total risk removed. */
export async function listFixGroups(req: FastifyRequest, f: FixGroupFilter) {
  const conds = [inArray(findings.status, ['new', 'open', 'reopened']), scopedTenant(req, findings.tenantId, f.tenantId)];
  if (f.q) {
    const p = containsPattern(f.q);
    conds.push(or(ilike(findings.fixKey, p), ilike(findings.fixDescription, p), ilike(findings.component, p), ilike(findings.vulnId, p)));
  }
  const where = and(...conds);
  const rows = await db.select({
    fixKey: findings.fixKey,
    description: sql<string | null>`max(${findings.fixDescription})`,
    findingCount: sql<number>`count(*)::int`,
    assetCount: sql<number>`count(distinct ${findings.assetId})::int`,
    riskRemoved: sql<number>`coalesce(sum(${findings.riskScore}), 0)::int`,
    maxSeverity: sql<string>`min(${findings.severity})`,
    kevCount: sql<number>`(count(*) filter (where ${vulnerabilities.kev}))::int`,
    component: sql<string | null>`max(${findings.component})`,
    fixedVersion: sql<string | null>`max(${findings.fixedVersion})`,
    total: sql<number>`count(*) over ()::int`,
  }).from(findings).innerJoin(vulnerabilities, eq(vulnerabilities.id, findings.vulnId)).where(where)
    .groupBy(findings.fixKey)
    .orderBy(desc(sql`sum(${findings.riskScore})`), findings.fixKey)
    .limit(f.pageSize).offset((f.page - 1) * f.pageSize);
  // "count(*) over ()" counts groups only after grouping, which is what we want.
  const keys = rows.map((r) => r.fixKey);
  const cveMap = new Map<string, string[]>();
  if (keys.length) {
    const cves = await db.execute(sql`select "findings"."fix_key" as fix_key, (array_agg(distinct c))[1:25] as cves
      from "findings", lateral unnest(case when cardinality("findings"."cves") > 0 then "findings"."cves" else array["findings"."vuln_id"] end) as c
      where ${where} and ${inArray(findings.fixKey, keys)} group by "findings"."fix_key"`);
    for (const c of cves.rows as { fix_key: string; cves: string[] }[]) cveMap.set(c.fix_key, c.cves);
  }
  return {
    items: rows.map((r) => ({
      fixKey: r.fixKey, description: r.description ?? r.fixKey, findingCount: r.findingCount, assetCount: r.assetCount,
      riskRemoved: r.riskRemoved, maxSeverity: r.maxSeverity, kevCount: r.kevCount, cves: cveMap.get(r.fixKey) ?? [],
      component: r.component, fixedVersion: r.fixedVersion,
    })),
    total: rows[0]?.total ?? 0, page: f.page, pageSize: f.pageSize,
  };
}
