// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { and, eq, inArray, isNotNull, sql } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { tenantIn, todayUtc } from './core-common.js';

const { assets, findings, vulnerabilities } = schema;
type Sev4 = { critical: number; high: number; medium: number; low: number };
const SEV4 = ['critical', 'high', 'medium', 'low'] as const;
const r1 = (n: number | null | undefined) => (n == null || Number.isNaN(n) ? 0 : Math.round(Number(n) * 10) / 10);

/** MTTR (days, fixed in the last 180 days), MTTD, SLA compliance and overdue counts for the given tenants (null = all). */
export async function remediationMetrics(tenantIds: string[] | null) {
  const since = new Date(Date.now() - 180 * 86400000).toISOString();
  const scope = tenantIn(findings.tenantId, tenantIds);
  const [mttrRows, overall, mttdRow, slaRows, overdueRows] = await Promise.all([
    db.select({ severity: findings.severity, d: sql<number>`avg(extract(epoch from (${findings.fixedAt} - ${findings.firstSeen})) / 86400)` })
      .from(findings).where(and(eq(findings.status, 'fixed'), isNotNull(findings.fixedAt), sql`${findings.fixedAt} >= ${since}::timestamptz`, inArray(findings.severity, SEV4), scope))
      .groupBy(findings.severity),
    db.select({ d: sql<number>`avg(extract(epoch from (${findings.fixedAt} - ${findings.firstSeen})) / 86400)` })
      .from(findings).where(and(eq(findings.status, 'fixed'), isNotNull(findings.fixedAt), sql`${findings.fixedAt} >= ${since}::timestamptz`, inArray(findings.severity, SEV4), scope)),
    // MTTD: days from when the exposure could first be detected (CVE published or asset first seen, whichever is later) to detection.
    db.select({ d: sql<number>`avg(extract(epoch from (${findings.firstSeen} - greatest(${vulnerabilities.publishedAt}, ${assets.firstSeen}))) / 86400)` })
      .from(findings).innerJoin(vulnerabilities, eq(vulnerabilities.id, findings.vulnId)).innerJoin(assets, eq(assets.id, findings.assetId))
      .where(and(isNotNull(vulnerabilities.publishedAt), sql`${findings.firstSeen} >= greatest(${vulnerabilities.publishedAt}, ${assets.firstSeen})`, scope)),
    db.select({
      severity: findings.severity,
      total: sql<number>`count(*)::int`,
      ok: sql<number>`(count(*) filter (where ${findings.fixedAt}::date <= ${findings.dueDate}))::int`,
    }).from(findings).where(and(eq(findings.status, 'fixed'), isNotNull(findings.fixedAt), isNotNull(findings.dueDate), sql`${findings.fixedAt} >= ${since}::timestamptz`, inArray(findings.severity, SEV4), scope))
      .groupBy(findings.severity),
    db.select({ severity: findings.severity, n: sql<number>`count(*)::int` }).from(findings)
      .where(and(inArray(findings.status, ['new', 'open', 'reopened']), sql`${findings.dueDate} < ${todayUtc()}::date`, inArray(findings.severity, SEV4), scope))
      .groupBy(findings.severity),
  ]);
  const mttr: Sev4 & { overall: number } = { critical: 0, high: 0, medium: 0, low: 0, overall: r1(overall[0]?.d) };
  for (const r of mttrRows) mttr[r.severity as keyof Sev4] = r1(r.d);
  const slaCompliance: Sev4 = { critical: 100, high: 100, medium: 100, low: 100 };
  for (const r of slaRows) slaCompliance[r.severity as keyof Sev4] = r.total ? Math.round((r.ok / r.total) * 1000) / 10 : 100;
  const overdue: Sev4 = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const r of overdueRows) overdue[r.severity as keyof Sev4] = r.n;
  return { mttr, mttd: r1(mttdRow[0]?.d), slaCompliance, overdue };
}
