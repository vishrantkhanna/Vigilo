// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { z } from 'zod';
import { and, asc, desc, eq, gte, ilike, inArray, or, sql, count, type SQL } from 'drizzle-orm';
import type { FastifyRequest } from 'fastify';
import { ASSET_TYPES, OPEN_STATUSES } from '@vigilo/shared';
import { db, schema } from '../db/index.js';
import { tenantCond } from '../lib/tenancy.js';
import { notFound } from '../lib/errors.js';
import { containsPattern, iso, pagingQuery, scopedTenant, zBool, paginated } from './core-common.js';

const { assets, findings, tenants, businessServices, sites, assetGroups } = schema;

/** Saved asset query (stored in asset_groups.query). */
export const assetQuerySchema = z.object({
  q: z.string().optional(),
  type: z.enum(ASSET_TYPES).optional(),
  criticalityMin: z.number().int().min(1).max(5).optional(),
  internetFacing: z.boolean().optional(),
  tags: z.array(z.string()).optional(),
  os: z.string().optional(),
  businessServiceId: z.string().uuid().optional(),
  siteId: z.string().uuid().optional(),
}).strict();
export type AssetQuery = z.infer<typeof assetQuerySchema>;

export function assetTextCond(q: string): SQL {
  const p = containsPattern(q);
  return or(
    ilike(assets.hostname, p), ilike(assets.fqdn, p), ilike(assets.os, p), ilike(assets.owner, p),
    sql`array_to_string(${assets.ips}, ' ') ilike ${p}`,
  )!;
}

/** Translates a saved AssetQuery into SQL conditions on the assets table. */
export function assetQueryConds(q: AssetQuery): SQL[] {
  const c: SQL[] = [];
  if (q.q) c.push(assetTextCond(q.q));
  if (q.type) c.push(eq(assets.type, q.type));
  if (q.criticalityMin) c.push(gte(assets.criticality, q.criticalityMin));
  if (q.internetFacing != null) c.push(eq(assets.internetFacing, q.internetFacing));
  if (q.tags?.length) c.push(sql`${assets.tags} && ${sql`ARRAY[${sql.join(q.tags.map((t) => sql`${t}`), sql`, `)}]::text[]`}`);
  if (q.os) c.push(ilike(assets.os, containsPattern(q.os)));
  if (q.businessServiceId) c.push(eq(assets.businessServiceId, q.businessServiceId));
  if (q.siteId) c.push(eq(assets.siteId, q.siteId));
  return c;
}

export const assetListQuery = z.object({
  q: z.string().optional(),
  type: z.enum(ASSET_TYPES).optional(),
  criticality: z.coerce.number().int().min(1).max(5).optional(),
  internetFacing: zBool.optional(),
  tag: z.string().optional(),
  tenantId: z.string().uuid().optional(),
  groupId: z.string().uuid().optional(),
  eos: zBool.optional(),
  sort: z.enum(['risk', 'hostname', 'lastSeen', 'criticality']).default('risk'),
  order: z.enum(['asc', 'desc']).default('desc'),
  ...pagingQuery,
});
export type AssetListQuery = z.infer<typeof assetListQuery>;

function openAggregate(req: FastifyRequest) {
  return db.select({
    assetId: findings.assetId,
    openCount: sql<number>`count(*)::int`.as('open_count'),
    maxRisk: sql<number>`max(${findings.riskScore})`.as('max_risk'),
  }).from(findings)
    .where(and(inArray(findings.status, OPEN_STATUSES), tenantCond(req, findings.tenantId)))
    .groupBy(findings.assetId).as('fa');
}

function summarySelect(fa: ReturnType<typeof openAggregate>) {
  return {
    id: assets.id, tenantId: assets.tenantId, tenantName: tenants.name, hostname: assets.hostname, fqdn: assets.fqdn,
    ips: assets.ips, os: assets.os, type: assets.type, criticality: assets.criticality, internetFacing: assets.internetFacing,
    owner: assets.owner, tags: assets.tags, endOfSupport: assets.endOfSupport, businessService: businessServices.name,
    site: sites.name, lastSeen: assets.lastSeen,
    macs: assets.macs, cloudId: assets.cloudId, sources: assets.sources, firstSeen: assets.firstSeen,
    businessServiceId: assets.businessServiceId, siteId: assets.siteId,
    openFindings: sql<number>`coalesce(${fa.openCount}, 0)::int`,
    maxRisk: sql<number>`coalesce(${fa.maxRisk}, 0)::int`,
  };
}
type SummaryRow = {
  id: string; tenantId: string; tenantName: string; hostname: string | null; fqdn: string | null; ips: string[]; os: string | null;
  type: string; criticality: number; internetFacing: boolean; owner: string | null; tags: string[]; endOfSupport: string | null;
  businessService: string | null; site: string | null; lastSeen: Date; openFindings: number; maxRisk: number;
  macs: string[]; cloudId: string | null; sources: string[]; firstSeen: Date; businessServiceId: string | null; siteId: string | null;
};

export function toAssetSummary(r: SummaryRow) {
  return {
    id: r.id, tenantId: r.tenantId, tenantName: r.tenantName, hostname: r.hostname, fqdn: r.fqdn, ips: r.ips, os: r.os,
    type: r.type, criticality: r.criticality, internetFacing: r.internetFacing, owner: r.owner, tags: r.tags,
    endOfSupport: r.endOfSupport, businessService: r.businessService, site: r.site,
    openFindings: r.openFindings, maxRisk: r.maxRisk, lastSeen: iso(r.lastSeen),
  };
}
export type AssetSummaryDto = ReturnType<typeof toAssetSummary>;

export async function listAssets(req: FastifyRequest, f: AssetListQuery, extra: SQL[] = []) {
  const conds: (SQL | undefined)[] = [scopedTenant(req, assets.tenantId, f.tenantId), ...extra];
  if (f.q) conds.push(assetTextCond(f.q));
  if (f.type) conds.push(eq(assets.type, f.type));
  if (f.criticality) conds.push(eq(assets.criticality, f.criticality));
  if (f.internetFacing != null) conds.push(eq(assets.internetFacing, f.internetFacing));
  if (f.tag) conds.push(sql`${f.tag} = any(${assets.tags})`);
  if (f.eos) conds.push(sql`${assets.endOfSupport} is not null and ${assets.endOfSupport} <= (current_date + 90)`);
  if (f.groupId) {
    const [g] = await db.select().from(assetGroups).where(and(eq(assetGroups.id, f.groupId), tenantCond(req, assetGroups.tenantId)));
    if (!g) throw notFound('Asset group');
    conds.push(eq(assets.tenantId, g.tenantId), ...assetQueryConds(assetQuerySchema.parse(g.query)));
  }
  const where = and(...conds);
  const fa = openAggregate(req);
  const dir = f.order === 'asc' ? asc : desc;
  const orderBy = f.sort === 'hostname' ? [dir(sql`lower(coalesce(${assets.hostname}, ${assets.fqdn}, ''))`)]
    : f.sort === 'lastSeen' ? [dir(assets.lastSeen)]
    : f.sort === 'criticality' ? [dir(assets.criticality), desc(sql`coalesce(${fa.maxRisk}, 0)`)]
    : [dir(sql`coalesce(${fa.maxRisk}, 0)`), desc(sql`coalesce(${fa.openCount}, 0)`)];
  const [rows, [{ n }]] = await Promise.all([
    db.select(summarySelect(fa)).from(assets)
      .innerJoin(tenants, eq(tenants.id, assets.tenantId))
      .leftJoin(businessServices, eq(businessServices.id, assets.businessServiceId))
      .leftJoin(sites, eq(sites.id, assets.siteId))
      .leftJoin(fa, eq(fa.assetId, assets.id))
      .where(where).orderBy(...orderBy, asc(assets.id)).limit(f.pageSize).offset((f.page - 1) * f.pageSize),
    db.select({ n: count() }).from(assets).where(where),
  ]);
  return paginated(rows.map((r) => toAssetSummary(r as SummaryRow)), n, f.page, f.pageSize);
}

/** Full asset (summary + extras). Returns null when not found or outside the caller's scope. */
export async function getAsset(req: FastifyRequest, id: string) {
  const fa = openAggregate(req);
  const [r] = await db.select(summarySelect(fa)).from(assets)
    .innerJoin(tenants, eq(tenants.id, assets.tenantId))
    .leftJoin(businessServices, eq(businessServices.id, assets.businessServiceId))
    .leftJoin(sites, eq(sites.id, assets.siteId))
    .leftJoin(fa, eq(fa.assetId, assets.id))
    .where(and(eq(assets.id, id), tenantCond(req, assets.tenantId)));
  if (!r) return null;
  const sev = await db.select({ severity: findings.severity, n: sql<number>`count(*)::int` }).from(findings)
    .where(and(eq(findings.assetId, id), inArray(findings.status, OPEN_STATUSES))).groupBy(findings.severity);
  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const s of sev) if (s.severity in severityCounts) severityCounts[s.severity as keyof typeof severityCounts] = s.n;
  const row = r as SummaryRow;
  return {
    ...toAssetSummary(row), macs: row.macs, cloudId: row.cloudId, sources: row.sources, firstSeen: iso(row.firstSeen),
    businessServiceId: row.businessServiceId, siteId: row.siteId, severityCounts,
  };
}

/** Number of assets matching a saved query within a tenant. */
export async function countAssetsForQuery(tenantId: string, q: AssetQuery): Promise<number> {
  const [{ n }] = await db.select({ n: count() }).from(assets).where(and(eq(assets.tenantId, tenantId), ...assetQueryConds(q)));
  return n;
}

/** Asset summaries by id (scope enforced). */
export async function assetSummariesByIds(req: FastifyRequest, ids: string[]) {
  if (!ids.length) return [];
  const fa = openAggregate(req);
  const rows = await db.select(summarySelect(fa)).from(assets)
    .innerJoin(tenants, eq(tenants.id, assets.tenantId))
    .leftJoin(businessServices, eq(businessServices.id, assets.businessServiceId))
    .leftJoin(sites, eq(sites.id, assets.siteId))
    .leftJoin(fa, eq(fa.assetId, assets.id))
    .where(and(inArray(assets.id, ids), tenantCond(req, assets.tenantId)));
  return rows.map((r) => toAssetSummary(r as SummaryRow));
}
