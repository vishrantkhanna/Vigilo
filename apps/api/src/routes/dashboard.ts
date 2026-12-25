// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';
import { and, eq, gte, inArray, sql } from 'drizzle-orm';
import { computeExposure, gradeFromScore } from '@vigilo/shared';
import { db, schema } from '../db/index.js';
import { liveExposure } from '../services/risk.js';
import { remediationMetrics } from '../services/metrics.js';
import { listFixGroups } from '../services/core-fixGroups.js';
import { listAssets } from '../services/assetQuery.js';
import { dayString, scopeTenantIds, tenantIn, todayUtc } from '../services/core-common.js';

const { findings, assets, vulnerabilities, exposureHistory } = schema;

export default async function routes(app: FastifyInstance) {
  const r = app.withTypeProvider<ZodTypeProvider>();

  r.get('/metrics/remediation', { schema: { tags: ['Remediation'], querystring: z.object({ tenantId: z.string().uuid().optional() }) } }, async (req) =>
    remediationMetrics(scopeTenantIds(req, req.query.tenantId)));

  r.get('/dashboard/overview', { schema: { tags: ['Dashboard'], querystring: z.object({ tenantId: z.string().uuid().optional() }) } }, async (req) => {
    const ids = scopeTenantIds(req, req.query.tenantId);
    const since30 = new Date(Date.now() - 30 * 86400000).toISOString();
    const startDay = dayString(new Date(Date.now() - 89 * 86400000));
    const today = todayUtc();
    const openCond = inArray(findings.status, ['new', 'open', 'reopened'] as const);

    const [live, metrics, topFixes, topRisk, kevAssets, totals, hist, dist] = await Promise.all([
      liveExposure(ids),
      remediationMetrics(ids),
      listFixGroups(req, { tenantId: req.query.tenantId, page: 1, pageSize: 5 }),
      listAssets(req, { tenantId: req.query.tenantId, sort: 'risk', order: 'desc', page: 1, pageSize: 5 }),
      db.select({ n: sql<number>`count(distinct ${findings.assetId})::int` }).from(findings)
        .innerJoin(vulnerabilities, eq(vulnerabilities.id, findings.vulnId))
        .where(and(openCond, eq(vulnerabilities.kev, true), tenantIn(findings.tenantId, ids))),
      Promise.all([
        db.select({ n: sql<number>`count(*)::int`, inet: sql<number>`(count(*) filter (where ${assets.internetFacing}))::int` }).from(assets).where(tenantIn(assets.tenantId, ids)),
        db.select({
          fixed: sql<number>`(count(*) filter (where ${findings.fixedAt} >= ${since30}::timestamptz))::int`,
          fresh: sql<number>`(count(*) filter (where ${findings.firstSeen} >= ${since30}::timestamptz))::int`,
        }).from(findings).where(tenantIn(findings.tenantId, ids)),
      ]),
      db.select({
        day: sql<string>`${exposureHistory.day}::text`,
        score: sql<number>`round(avg(${exposureHistory.score}))::int`,
        open: sql<number>`sum((${exposureHistory.counts}->>'open')::int)::int`,
        fresh: sql<number>`sum(coalesce((${exposureHistory.counts}->>'newCount')::int, 0))::int`,
        fixed: sql<number>`sum(coalesce((${exposureHistory.counts}->>'fixedCount')::int, 0))::int`,
      }).from(exposureHistory).where(and(gte(exposureHistory.day, startDay), tenantIn(exposureHistory.tenantId, ids)))
        .groupBy(exposureHistory.day).orderBy(exposureHistory.day),
      db.select({ b: sql<number>`least(${findings.riskScore} / 10, 9)`, n: sql<number>`count(*)::int` }).from(findings)
        .where(and(openCond, tenantIn(findings.tenantId, ids))).groupBy(sql`1`),
    ]);

    // Headline exposure: the tenant's own score, or the mean across the organisations in scope.
    let score: number; let detail: string;
    if (live.length === 1) { score = live[0]!.result.score; detail = live[0]!.result.detail; }
    else if (live.length > 1) {
      score = Math.round(live.reduce((s, t) => s + t.result.score, 0) / live.length);
      const all = computeExposure({ openRiskScores: live.flatMap((t) => t.scores), assetCount: live.reduce((s, t) => s + t.assetCount, 0), overdueKev: live.reduce((s, t) => s + t.overdueKev, 0) });
      detail = `Mean of ${live.length} organisations. Combined: ${all.detail}`;
    } else { score = 100; detail = 'No organisations in scope'; }

    const liveCounts = live.reduce((a, t) => ({ open: a.open + t.counts.open, fresh: a.fresh + t.counts.newCount, fixed: a.fixed + t.counts.fixedCount }), { open: 0, fresh: 0, fixed: 0 });
    const series = hist.filter((h) => h.day !== today);
    const trend = [...series.map((h) => ({ day: h.day, score: h.score, grade: gradeFromScore(h.score) })), { day: today, score, grade: gradeFromScore(score) }];
    const openTrend = [...series.map((h) => ({ day: h.day, open: h.open, new: h.fresh, fixed: h.fixed })), { day: today, open: liveCounts.open, new: liveCounts.fresh, fixed: liveCounts.fixed }];

    const sum = (k: 'critical' | 'high' | 'medium' | 'low' | 'kev' | 'open') => live.reduce((s, t) => s + t.counts[k], 0);
    const buckets = Array.from({ length: 10 }, (_, i) => ({ bucket: i === 9 ? '90-100' : `${i * 10}-${i * 10 + 9}`, count: 0 }));
    for (const d of dist) buckets[Math.min(9, Math.max(0, d.b))]!.count = d.n;

    return {
      exposure: { score, grade: gradeFromScore(score), detail, trend },
      tenants: live.map((t) => ({ id: t.tenantId, name: t.name, score: t.result.score, grade: t.result.grade, openFindings: t.openFindings })),
      severity: { critical: sum('critical'), high: sum('high'), medium: sum('medium'), low: sum('low') },
      kev: { open: sum('kev'), overdue: live.reduce((s, t) => s + t.overdueKev, 0), assets: kevAssets[0]?.n ?? 0 },
      totals: {
        assets: totals[0][0]?.n ?? 0, openFindings: sum('open'), fixedLast30: totals[1][0]?.fixed ?? 0, newLast30: totals[1][0]?.fresh ?? 0,
        internetFacing: totals[0][0]?.inet ?? 0,
      },
      trend: openTrend,
      mttd: metrics.mttd, mttr: metrics.mttr,
      topFixes: topFixes.items,
      topRiskAssets: topRisk.items,
      riskDistribution: buckets,
    };
  });
}
