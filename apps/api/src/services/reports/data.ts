// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { sql, type SQL } from 'drizzle-orm';
import { computeExposure, type Grade, type Severity } from '@vigilo/shared';
import { db } from '../../db/index.js';
import { pgArray } from '../feeds/sqlarray.js';

export interface RiskFactorRow { key: string; label: string; points: number; max: number; detail: string }
export interface ReportFinding {
  id: string; assetId: string; assetName: string; vulnId: string; title: string; severity: Severity; riskScore: number; kev: boolean; epss: number | null;
  cvss: number | null; fixDescription: string | null; component: string | null; installedVersion: string | null; fixedVersion: string | null; dueDate: string | null;
  factors: RiskFactorRow[]; decision: string | null;
}
export interface ReportFix { fixKey: string; description: string; findingCount: number; assetCount: number; riskRemoved: number; maxSeverity: Severity; kevCount: number }
export interface ReportAsset { id: string; name: string; type: string; criticality: number; internetFacing: boolean; openFindings: number; maxRisk: number }
export interface ReportData {
  orgName: string; generatedAt: Date; sample: boolean;
  exposure: { score: number; grade: Grade; detail: string };
  severity: Record<'critical' | 'high' | 'medium' | 'low', number>;
  kev: { open: number; overdue: number; assets: number };
  totals: { assets: number; openFindings: number; fixedLast30: number };
  mttr: Record<'critical' | 'high' | 'medium' | 'low' | 'overall', number | null>;
  trend: { day: string; score: number }[];
  topFixes: ReportFix[]; fixGroups: ReportFix[]; topAssets: ReportAsset[];
  findings: ReportFinding[]; findingsTruncated: boolean;
}

const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
const open = sql`f.status in ('new','open','reopened')`;

export async function loadReportData(scope: string[] | null, opts: { technical?: boolean } = {}): Promise<ReportData> {
  const tf: SQL = scope === null ? sql`true` : scope.length === 0 ? sql`false` : sql`f.tenant_id = any(${pgArray(scope, 'uuid')})`;
  const ta: SQL = scope === null ? sql`true` : scope.length === 0 ? sql`false` : sql`a.tenant_id = any(${pgArray(scope, 'uuid')})`;
  const tt: SQL = scope === null ? sql`true` : scope.length === 0 ? sql`false` : sql`id = any(${pgArray(scope, 'uuid')})`;

  const tenants = (await db.execute<{ name: string }>(sql`select name from tenants where ${tt} order by name`)).rows.map((r) => r.name);
  const multi = sql.raw(tenants.length > 1 ? 'true' : 'false');
  const orgName = tenants.length === 1 ? tenants[0]! : tenants.length === 0 ? 'No Tenants' : 'All Tenants';
  const sample = tenants.some((n) => n.startsWith('Example Org'));

  const sevRows = (await db.execute<{ severity: string; n: number }>(sql`select f.severity, count(*)::int n from findings f where ${open} and ${tf} group by f.severity`)).rows;
  const severity = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const r of sevRows) if (r.severity in severity) severity[r.severity as keyof typeof severity] = r.n;

  const kevRow = (await db.execute<{ open: number; overdue: number; assets: number }>(sql`
    select count(*)::int as open, count(*) filter (where f.due_date < current_date)::int as overdue, count(distinct f.asset_id)::int as assets
    from findings f join vulnerabilities v on v.id = f.vuln_id where ${open} and ${tf} and v.kev`)).rows[0] ?? { open: 0, overdue: 0, assets: 0 };

  const totals = (await db.execute<{ assets: number; open: number; fixed: number }>(sql`
    select (select count(*)::int from assets a where ${ta}) as assets,
           (select count(*)::int from findings f where ${open} and ${tf}) as open,
           (select count(*)::int from findings f where f.status = 'fixed' and f.fixed_at >= now() - interval '30 days' and ${tf}) as fixed`)).rows[0]!;

  const scores = (await db.execute<{ risk_score: number }>(sql`select f.risk_score from findings f where ${open} and ${tf}`)).rows.map((r) => r.risk_score);
  const ex = computeExposure({ openRiskScores: scores, assetCount: totals.assets, overdueKev: kevRow.overdue });

  const mttrRows = (await db.execute<{ severity: string; d: number }>(sql`
    select f.severity, avg(extract(epoch from (f.fixed_at - f.first_seen)) / 86400)::float d from findings f
    where f.status = 'fixed' and f.fixed_at >= now() - interval '180 days' and ${tf} group by rollup(f.severity)`)).rows;
  const mttr: ReportData['mttr'] = { critical: null, high: null, medium: null, low: null, overall: null };
  for (const r of mttrRows) {
    const d = r.d == null ? null : Math.round(r.d * 10) / 10;
    if (r.severity == null) mttr.overall = d; else if (r.severity in mttr) mttr[r.severity as keyof typeof mttr] = d;
  }

  const trend = (await db.execute<{ day: string; score: number }>(sql`
    select to_char(day, 'YYYY-MM-DD') as day, round(avg(score))::int as score from exposure_history
    where day >= current_date - 90 and ${scope === null ? sql`true` : scope.length === 0 ? sql`false` : sql`tenant_id = any(${pgArray(scope, 'uuid')})`}
    group by day order by day`)).rows;

  const fixAll = (await db.execute<{ fix_key: string; description: string; n: number; assets: number; risk: number; maxsev: string; kev: number }>(sql`
    select f.fix_key, coalesce(max(f.fix_description), f.fix_key) as description, count(*)::int n, count(distinct f.asset_id)::int assets,
      sum(f.risk_score)::int risk, (array_agg(f.severity order by array_position(array['critical','high','medium','low','info']::text[], f.severity::text)))[1] as maxsev,
      count(*) filter (where v.kev)::int kev
    from findings f join vulnerabilities v on v.id = f.vuln_id where ${open} and ${tf}
    group by f.fix_key order by risk desc limit 100`)).rows;
  const fixGroups: ReportFix[] = fixAll.map((r) => ({ fixKey: r.fix_key, description: r.description, findingCount: r.n, assetCount: r.assets, riskRemoved: r.risk, maxSeverity: r.maxsev as Severity, kevCount: r.kev }));

  const topAssets = (await db.execute<{ id: string; name: string; type: string; criticality: number; internet_facing: boolean; n: number; maxrisk: number }>(sql`
    select a.id, coalesce(a.hostname, a.fqdn, a.ips[1], a.id::text) || case when ${multi} then ' / ' || t.name else '' end as name, a.type::text, a.criticality, a.internet_facing, count(*)::int n, max(f.risk_score)::int maxrisk
    from assets a join findings f on f.asset_id = a.id join tenants t on t.id = a.tenant_id where ${open} and ${tf} and ${ta}
    group by a.id, t.name order by maxrisk desc, n desc limit 10`)).rows.map((r) => ({ id: r.id, name: r.name, type: r.type, criticality: r.criticality, internetFacing: r.internet_facing, openFindings: r.n, maxRisk: r.maxrisk }));

  let findings: ReportFinding[] = []; let truncated = false;
  if (opts.technical) {
    const LIMIT = 2000;
    const rows = (await db.execute<Record<string, unknown>>(sql`
      select f.id, f.asset_id, coalesce(a.hostname, a.fqdn, a.ips[1], a.id::text) || case when ${multi} then ' / ' || t.name else '' end as asset_name, f.vuln_id, f.title, f.severity::text as severity, f.risk_score,
        v.kev, v.epss, greatest(coalesce(v.cvss3, 0), coalesce(v.cvss4, 0)) as cvss, f.fix_description, f.component, f.installed_version, f.fixed_version,
        to_char(f.due_date, 'YYYY-MM-DD') as due_date, f.risk_breakdown
      from findings f join assets a on a.id = f.asset_id join tenants t on t.id = f.tenant_id join vulnerabilities v on v.id = f.vuln_id
      where ${open} and ${tf} and f.severity in ('critical','high') order by t.name, coalesce(a.hostname, a.fqdn, a.ips[1], a.id::text), a.id, f.risk_score desc limit ${LIMIT + 1}`)).rows;
    truncated = rows.length > LIMIT;
    findings = rows.slice(0, LIMIT).map((r) => {
      const rb = (r.risk_breakdown ?? {}) as { factors?: RiskFactorRow[]; ssvc?: { decision?: string } };
      return {
        id: String(r.id), assetId: String(r.asset_id), assetName: String(r.asset_name), vulnId: String(r.vuln_id), title: String(r.title), severity: r.severity as Severity,
        riskScore: Number(r.risk_score), kev: Boolean(r.kev), epss: r.epss as number | null, cvss: Number(r.cvss) || null, fixDescription: r.fix_description as string | null,
        component: r.component as string | null, installedVersion: r.installed_version as string | null, fixedVersion: r.fixed_version as string | null,
        dueDate: r.due_date as string | null, factors: rb.factors ?? [], decision: rb.ssvc?.decision ?? null,
      };
    });
  }
  void SEV_ORDER;
  return {
    orgName, generatedAt: new Date(), sample,
    exposure: { score: ex.score, grade: ex.grade, detail: ex.detail }, severity, kev: kevRow,
    totals: { assets: totals.assets, openFindings: totals.open, fixedLast30: totals.fixed }, mttr, trend,
    topFixes: fixGroups.slice(0, 10), fixGroups, topAssets, findings, findingsTruncated: truncated,
  };
}
