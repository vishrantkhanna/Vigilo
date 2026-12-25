// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { z } from 'zod';
import { and, asc, desc, eq, gte, ilike, inArray, or, sql, count, type SQL } from 'drizzle-orm';
import type { FastifyRequest } from 'fastify';
import { OPEN_STATUSES } from '@vigilo/shared';
import { db, schema } from '../db/index.js';
import { tenantCond } from '../lib/tenancy.js';
import {
  assetDisplayName, containsPattern, iso, pagingQuery, paginated, parseSeverities, parseStatuses, scopedTenant, todayUtc, zBool,
} from './core-common.js';
import { assetSummariesByIds } from './assetQuery.js';

const { findings, assets, tenants, vulnerabilities } = schema;

export const findingListQuery = z.object({
  q: z.string().optional(),
  status: z.string().optional(),
  severity: z.string().optional(),
  kev: zBool.optional(),
  assetId: z.string().uuid().optional(),
  vulnId: z.string().optional(),
  fixKey: z.string().optional(),
  projectId: z.string().uuid().optional(),
  scanner: z.string().optional(),
  tenantId: z.string().uuid().optional(),
  overdue: zBool.optional(),
  minRisk: z.coerce.number().int().min(0).max(100).optional(),
  sort: z.enum(['risk', 'severity', 'firstSeen', 'lastSeen', 'dueDate']).default('risk'),
  order: z.enum(['asc', 'desc']).default('desc'),
  ...pagingQuery,
});
export type FindingListQuery = z.infer<typeof findingListQuery>;

export function findingConds(req: FastifyRequest, f: Partial<FindingListQuery>, extra: (SQL | undefined)[] = []): (SQL | undefined)[] {
  const statuses = parseStatuses(f.status) ?? [...OPEN_STATUSES];
  const severities = parseSeverities(f.severity);
  const conds: (SQL | undefined)[] = [
    scopedTenant(req, findings.tenantId, f.tenantId),
    inArray(findings.status, statuses),
    ...extra,
  ];
  if (severities?.length) conds.push(inArray(findings.severity, severities));
  if (f.kev != null) conds.push(eq(vulnerabilities.kev, f.kev));
  if (f.assetId) conds.push(eq(findings.assetId, f.assetId));
  if (f.vulnId) conds.push(eq(findings.vulnId, f.vulnId));
  if (f.fixKey) conds.push(eq(findings.fixKey, f.fixKey));
  if (f.projectId) conds.push(eq(findings.projectId, f.projectId));
  if (f.scanner) conds.push(eq(findings.scanner, f.scanner));
  if (f.minRisk != null) conds.push(gte(findings.riskScore, f.minRisk));
  if (f.overdue != null) {
    const od = sql`(${findings.dueDate} < ${todayUtc()}::date and ${findings.status} in ('new','open','reopened'))`;
    conds.push(f.overdue ? od : sql`not coalesce(${od}, false)`);
  }
  if (f.q) {
    const p = containsPattern(f.q);
    conds.push(or(
      ilike(findings.title, p), ilike(findings.vulnId, p), ilike(findings.component, p), ilike(assets.hostname, p),
      ilike(assets.fqdn, p), sql`array_to_string(${findings.cves}, ' ') ilike ${p}`,
    ));
  }
  return conds;
}

export const summaryCols = {
  id: findings.id, tenantId: findings.tenantId, tenantName: tenants.name, assetId: findings.assetId,
  hostname: assets.hostname, fqdn: assets.fqdn, ips: assets.ips, vulnId: findings.vulnId, cves: findings.cves,
  title: findings.title, severity: findings.severity, status: findings.status, riskScore: findings.riskScore,
  kev: vulnerabilities.kev, epss: vulnerabilities.epss, cvss3: vulnerabilities.cvss3, cvss4: vulnerabilities.cvss4,
  scanner: findings.scanner, port: findings.port, component: findings.component, installedVersion: findings.installedVersion,
  fixedVersion: findings.fixedVersion, fixKey: findings.fixKey, firstSeen: findings.firstSeen, lastSeen: findings.lastSeen,
  dueDate: findings.dueDate, projectId: findings.projectId, owner: findings.owner,
};

type SummaryRow = {
  id: string; tenantId: string; tenantName: string; assetId: string; hostname: string | null; fqdn: string | null; ips: string[];
  vulnId: string; cves: string[]; title: string; severity: string; status: string; riskScore: number; kev: boolean;
  epss: number | null; cvss3: number | null; cvss4: number | null; scanner: string; port: number | null; component: string | null;
  installedVersion: string | null; fixedVersion: string | null; fixKey: string; firstSeen: Date; lastSeen: Date;
  dueDate: string | null; projectId: string | null; owner: string | null;
};

export function toFindingSummary(r: SummaryRow) {
  const cvss = r.cvss3 != null || r.cvss4 != null ? Math.max(r.cvss3 ?? 0, r.cvss4 ?? 0) : null;
  const open = r.status === 'new' || r.status === 'open' || r.status === 'reopened';
  return {
    id: r.id, tenantId: r.tenantId, tenantName: r.tenantName, assetId: r.assetId, assetName: assetDisplayName(r),
    vulnId: r.vulnId, cves: r.cves, title: r.title, severity: r.severity, status: r.status, riskScore: r.riskScore,
    kev: r.kev, epss: r.epss, cvss, scanner: r.scanner, port: r.port, component: r.component,
    installedVersion: r.installedVersion, fixedVersion: r.fixedVersion, fixKey: r.fixKey,
    firstSeen: iso(r.firstSeen), lastSeen: iso(r.lastSeen), dueDate: r.dueDate,
    overdue: open && r.dueDate != null && r.dueDate < todayUtc(), projectId: r.projectId, owner: r.owner,
  };
}
export type FindingSummaryDto = ReturnType<typeof toFindingSummary>;

export function findingOrder(f: Pick<FindingListQuery, 'sort' | 'order'>): SQL[] {
  const dir = f.order === 'asc' ? asc : desc;
  const sevRank = sql`case ${findings.severity} when 'critical' then 4 when 'high' then 3 when 'medium' then 2 when 'low' then 1 else 0 end`;
  switch (f.sort) {
    case 'severity': return [dir(sevRank), desc(findings.riskScore), asc(findings.id)];
    case 'firstSeen': return [dir(findings.firstSeen), asc(findings.id)];
    case 'lastSeen': return [dir(findings.lastSeen), asc(findings.id)];
    case 'dueDate': return [sql`${findings.dueDate} ${f.order === 'asc' ? sql`asc` : sql`desc`} nulls last`, asc(findings.id)];
    default: return [dir(findings.riskScore), desc(sevRank), asc(findings.id)];
  }
}

export function baseFindingSelect<T extends Record<string, unknown>>(cols: T) {
  return db.select(cols as never).from(findings)
    .innerJoin(assets, eq(assets.id, findings.assetId))
    .innerJoin(tenants, eq(tenants.id, findings.tenantId))
    .innerJoin(vulnerabilities, eq(vulnerabilities.id, findings.vulnId));
}

export async function countFindings(where: SQL | undefined): Promise<number> {
  const [{ n }] = await db.select({ n: count() }).from(findings)
    .innerJoin(assets, eq(assets.id, findings.assetId))
    .innerJoin(vulnerabilities, eq(vulnerabilities.id, findings.vulnId))
    .where(where);
  return n;
}

export async function listFindings(req: FastifyRequest, f: FindingListQuery, extra: (SQL | undefined)[] = []) {
  const where = and(...findingConds(req, f, extra));
  const rows = await db.select(summaryCols).from(findings)
    .innerJoin(assets, eq(assets.id, findings.assetId))
    .innerJoin(tenants, eq(tenants.id, findings.tenantId))
    .innerJoin(vulnerabilities, eq(vulnerabilities.id, findings.vulnId))
    .where(where).orderBy(...findingOrder(f)).limit(f.pageSize).offset((f.page - 1) * f.pageSize);
  const total = await countFindings(where);
  return paginated(rows.map((r) => toFindingSummary(r as SummaryRow)), total, f.page, f.pageSize);
}

/** Every matching finding (for CSV export), capped. */
export async function allFindings(req: FastifyRequest, f: FindingListQuery, cap = 100000) {
  const where = and(...findingConds(req, f));
  const out: FindingSummaryDto[] = [];
  for (let off = 0; off < cap; off += 5000) {
    const rows = await db.select(summaryCols).from(findings)
      .innerJoin(assets, eq(assets.id, findings.assetId))
      .innerJoin(tenants, eq(tenants.id, findings.tenantId))
      .innerJoin(vulnerabilities, eq(vulnerabilities.id, findings.vulnId))
      .where(where).orderBy(...findingOrder(f)).limit(5000).offset(off);
    out.push(...rows.map((r) => toFindingSummary(r as SummaryRow)));
    if (rows.length < 5000) break;
  }
  return out;
}

export function toVulnerability(v: typeof vulnerabilities.$inferSelect) {
  return {
    id: v.id, title: v.title, description: v.description, cvss3: v.cvss3, cvss3Vector: v.cvss3Vector, cvss4: v.cvss4,
    cvss4Vector: v.cvss4Vector, epss: v.epss, epssPercentile: v.epssPercentile, kev: v.kev, kevDateAdded: v.kevDateAdded,
    kevDueDate: v.kevDueDate, kevRansomware: v.kevRansomware, exploitAvailable: v.exploitAvailable, exploitRefs: v.exploitRefs,
    cwes: v.cwes, references: v.references, vendor: v.vendor, product: v.product, inNews: v.inNews,
    publishedAt: iso(v.publishedAt), modifiedAt: iso(v.modifiedAt),
  };
}

export function toAuditEntry(a: typeof schema.auditLog.$inferSelect) {
  return { id: a.id, at: iso(a.at), actor: a.actor, action: a.action, targetType: a.targetType, targetId: a.targetId, details: a.details, ip: a.ip };
}

/** Full finding detail, or null when missing or out of scope. */
export async function getFinding(req: FastifyRequest, id: string) {
  const [r] = await db.select({ f: findings, v: vulnerabilities, tenantName: tenants.name }).from(findings)
    .innerJoin(tenants, eq(tenants.id, findings.tenantId))
    .innerJoin(vulnerabilities, eq(vulnerabilities.id, findings.vulnId))
    .where(and(eq(findings.id, id), tenantCond(req, findings.tenantId)));
  if (!r) return null;
  const [assetRows, history, ticketRows] = await Promise.all([
    assetSummariesByIds(req, [r.f.assetId]),
    db.select().from(schema.auditLog)
      .where(and(eq(schema.auditLog.targetType, 'finding'), eq(schema.auditLog.targetId, id)))
      .orderBy(desc(schema.auditLog.at)).limit(50),
    db.select({ t: schema.tickets, system: schema.integrations.type }).from(schema.tickets)
      .innerJoin(schema.integrations, eq(schema.integrations.id, schema.tickets.integrationId))
      .where(and(sql`${id}::uuid = any(${schema.tickets.findingIds})`, tenantCond(req, schema.tickets.tenantId))),
  ]);
  const asset = assetRows[0]!;
  const summary = toFindingSummary({
    ...r.f, tenantName: r.tenantName, hostname: asset.hostname, fqdn: asset.fqdn, ips: asset.ips,
    kev: r.v.kev, epss: r.v.epss, cvss3: r.v.cvss3, cvss4: r.v.cvss4,
  } as SummaryRow);
  return {
    ...summary,
    riskBreakdown: r.f.riskBreakdown, description: r.v.description, evidence: r.f.evidence, fixDescription: r.f.fixDescription,
    protocol: r.f.protocol, pluginId: r.f.pluginId, reopenedCount: r.f.reopenedCount, fixedAt: iso(r.f.fixedAt),
    asset, vulnerability: toVulnerability(r.v), history: history.map(toAuditEntry),
    tickets: ticketRows.map(({ t, system }) => ({
      id: t.id, integrationId: t.integrationId, system, externalId: t.externalId, url: t.url, title: t.title, status: t.status,
      findingIds: t.findingIds, fixKey: t.fixKey, projectId: t.projectId, lastSyncedAt: iso(t.lastSyncedAt),
    })),
  };
}
