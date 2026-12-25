// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { and, eq, inArray, lt, sql } from 'drizzle-orm';
import { computeExposure, computeRisk, type ExposureResult, type RiskBreakdown, type Severity, type VulnIntel } from '@vigilo/shared';
import { db, schema } from '../db/index.js';
import { audit } from '../lib/audit.js';
import { emit } from './notify.js';
import { jsonParam, tenantIn, todayUtc } from './core-common.js';

const { findings, vulnerabilities, assets, tenants, exposureHistory, riskAcceptances } = schema;

export function riskFor(intel: VulnIntel, asset: { criticality: number; internetFacing: boolean }, severity: Severity): RiskBreakdown {
  return computeRisk(intel, asset, severity);
}

/** Recompute risk score and breakdown for open and risk-accepted findings (optionally limited). Returns rows updated. */
export async function recomputeRisk(opts: { tenantId?: string; vulnIds?: string[]; assetIds?: string[] } = {}): Promise<number> {
  if (opts.vulnIds && opts.vulnIds.length === 0) return 0;
  if (opts.assetIds && opts.assetIds.length === 0) return 0;
  const conds = [inArray(findings.status, ['new', 'open', 'reopened', 'risk_accepted'] as const)];
  if (opts.tenantId) conds.push(eq(findings.tenantId, opts.tenantId));
  if (opts.vulnIds) conds.push(sql`${findings.vulnId} in (select jsonb_array_elements_text(${jsonParam(opts.vulnIds)}))`);
  if (opts.assetIds) conds.push(sql`${findings.assetId} in (select jsonb_array_elements_text(${jsonParam(opts.assetIds)})::uuid)`);
  let last = '00000000-0000-0000-0000-000000000000';
  let total = 0;
  for (;;) {
    const rows = await db.select({
      id: findings.id, severity: findings.severity,
      cvss3: vulnerabilities.cvss3, cvss3Vector: vulnerabilities.cvss3Vector, cvss4: vulnerabilities.cvss4,
      cvss4Vector: vulnerabilities.cvss4Vector, epss: vulnerabilities.epss, epssPercentile: vulnerabilities.epssPercentile,
      kev: vulnerabilities.kev, exploitAvailable: vulnerabilities.exploitAvailable,
      criticality: assets.criticality, internetFacing: assets.internetFacing,
    }).from(findings)
      .innerJoin(vulnerabilities, eq(vulnerabilities.id, findings.vulnId))
      .innerJoin(assets, eq(assets.id, findings.assetId))
      .where(and(...conds, sql`${findings.id} > ${last}::uuid`))
      .orderBy(findings.id).limit(3000);
    if (!rows.length) break;
    const updates = rows.map((r) => {
      const b = riskFor(r, r, r.severity);
      return { id: r.id, score: b.score, bd: b };
    });
    await db.execute(sql`update findings f set risk_score = v.score, risk_breakdown = v.bd
      from jsonb_to_recordset(${jsonParam(updates)}) as v(id uuid, score int, bd jsonb) where f.id = v.id`);
    total += rows.length;
    last = rows[rows.length - 1]!.id;
    if (rows.length < 3000) break;
  }
  return total;
}

export interface TenantExposure {
  tenantId: string;
  name: string;
  openFindings: number;
  assetCount: number;
  overdueKev: number;
  scores: number[];
  result: ExposureResult;
  counts: { critical: number; high: number; medium: number; low: number; kev: number; open: number; newCount: number; fixedCount: number };
}

/** Live exposure per tenant (over open findings) for the given tenant ids (null = all). */
export async function liveExposure(tenantIds: string[] | null): Promise<TenantExposure[]> {
  const today = todayUtc();
  const [ts, agg, assetCounts, activity] = await Promise.all([
    db.select({ id: tenants.id, name: tenants.name }).from(tenants).where(tenantIn(tenants.id, tenantIds)).orderBy(tenants.name),
    db.select({
      tenantId: findings.tenantId,
      scores: sql<number[]>`array_agg(${findings.riskScore})`,
      critical: sql<number>`(count(*) filter (where ${findings.severity} = 'critical'))::int`,
      high: sql<number>`(count(*) filter (where ${findings.severity} = 'high'))::int`,
      medium: sql<number>`(count(*) filter (where ${findings.severity} = 'medium'))::int`,
      low: sql<number>`(count(*) filter (where ${findings.severity} = 'low'))::int`,
      kev: sql<number>`(count(*) filter (where ${vulnerabilities.kev}))::int`,
      overdueKev: sql<number>`(count(*) filter (where ${vulnerabilities.kev} and ${findings.dueDate} < ${today}::date))::int`,
    }).from(findings).innerJoin(vulnerabilities, eq(vulnerabilities.id, findings.vulnId))
      .where(and(inArray(findings.status, ['new', 'open', 'reopened'] as const), tenantIn(findings.tenantId, tenantIds)))
      .groupBy(findings.tenantId),
    db.select({ tenantId: assets.tenantId, n: sql<number>`count(*)::int` }).from(assets).where(tenantIn(assets.tenantId, tenantIds)).groupBy(assets.tenantId),
    db.select({
      tenantId: findings.tenantId,
      newCount: sql<number>`(count(*) filter (where ${findings.firstSeen} >= ${today}::date))::int`,
      fixedCount: sql<number>`(count(*) filter (where ${findings.fixedAt} >= ${today}::date))::int`,
    }).from(findings).where(tenantIn(findings.tenantId, tenantIds)).groupBy(findings.tenantId),
  ]);
  const aggMap = new Map(agg.map((a) => [a.tenantId, a]));
  const assetMap = new Map(assetCounts.map((a) => [a.tenantId, a.n]));
  const actMap = new Map(activity.map((a) => [a.tenantId, a]));
  return ts.map((t) => {
    const a = aggMap.get(t.id);
    const scores = a?.scores ?? [];
    const assetCount = assetMap.get(t.id) ?? 0;
    const overdueKev = a?.overdueKev ?? 0;
    const act = actMap.get(t.id);
    return {
      tenantId: t.id, name: t.name, openFindings: scores.length, assetCount, overdueKev, scores,
      result: computeExposure({ openRiskScores: scores, assetCount, overdueKev }),
      counts: {
        critical: a?.critical ?? 0, high: a?.high ?? 0, medium: a?.medium ?? 0, low: a?.low ?? 0, kev: a?.kev ?? 0,
        open: scores.length, newCount: act?.newCount ?? 0, fixedCount: act?.fixedCount ?? 0,
      },
    };
  });
}

/** Write today's exposure_history row for every tenant. */
export async function snapshotExposure(): Promise<void> {
  const day = todayUtc();
  for (const t of await liveExposure(null)) {
    await db.insert(exposureHistory).values({ tenantId: t.tenantId, day, score: t.result.score, grade: t.result.grade, counts: t.counts })
      .onConflictDoUpdate({ target: [exposureHistory.tenantId, exposureHistory.day], set: { score: t.result.score, grade: t.result.grade, counts: t.counts } });
  }
}

/** Expire risk acceptances past expires_at and reopen their findings. Returns acceptances expired. */
export async function expireAcceptances(): Promise<number> {
  const due = await db.select().from(riskAcceptances)
    .where(and(eq(riskAcceptances.status, 'active'), lt(riskAcceptances.expiresAt, new Date())));
  for (const a of due) {
    await db.update(riskAcceptances).set({ status: 'expired' }).where(eq(riskAcceptances.id, a.id));
    const reopened = a.findingIds.length
      ? await db.update(findings).set({ status: 'reopened' })
        .where(and(inArray(findings.id, a.findingIds), eq(findings.status, 'risk_accepted'))).returning({ id: findings.id })
      : [];
    await audit(null, 'acceptance.expired', { type: 'risk_acceptance', id: a.id, tenantId: a.tenantId, details: { reopened: reopened.length } });
    await emit('acceptance.expired', a.tenantId, { acceptanceId: a.id, findingCount: reopened.length, reason: a.reason });
  }
  return due.length;
}
