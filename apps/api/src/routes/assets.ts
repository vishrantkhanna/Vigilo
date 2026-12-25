// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';
import { and, eq, sql } from 'drizzle-orm';
import { ASSET_TYPES } from '@vigilo/shared';
import { db, schema } from '../db/index.js';
import { requireScope } from '../plugins/auth.js';
import { audit } from '../lib/audit.js';
import { tenantCond, writeTenant } from '../lib/tenancy.js';
import { badRequest, notFound } from '../lib/errors.js';
import { assetListQuery, assetQuerySchema, countAssetsForQuery, getAsset, listAssets } from '../services/assetQuery.js';
import { findingListQuery, listFindings } from '../services/findingQuery.js';
import { scopedTenant, uuidParam } from '../services/core-common.js';
import { recomputeRisk } from '../services/risk.js';

const { assets, assetGroups, businessServices, sites, findings } = schema;
const TAG = ['Inventory'];

export default async function routes(app: FastifyInstance) {
  const r = app.withTypeProvider<ZodTypeProvider>();

  r.get('/assets', { schema: { tags: TAG, querystring: assetListQuery } }, async (req) => listAssets(req, req.query));

  r.get('/assets/:id', { schema: { tags: TAG, params: uuidParam } }, async (req) => {
    const a = await getAsset(req, req.params.id);
    if (!a) throw notFound('Asset');
    return a;
  });

  r.patch('/assets/:id', {
    preHandler: requireScope('write'),
    schema: {
      tags: TAG, params: uuidParam,
      body: z.object({
        criticality: z.number().int().min(1).max(5).optional(),
        internetFacing: z.boolean().optional(),
        owner: z.string().max(200).nullable().optional(),
        tags: z.array(z.string().min(1).max(64)).max(50).optional(),
        endOfSupport: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).nullable().optional(),
        businessServiceId: z.string().uuid().nullable().optional(),
        siteId: z.string().uuid().nullable().optional(),
        type: z.enum(ASSET_TYPES).optional(),
      }).strict(),
    },
  }, async (req) => {
    const [cur] = await db.select().from(assets).where(and(eq(assets.id, req.params.id), tenantCond(req, assets.tenantId)));
    if (!cur) throw notFound('Asset');
    const b = req.body;
    if (b.businessServiceId) {
      const [bs] = await db.select({ id: businessServices.id }).from(businessServices).where(and(eq(businessServices.id, b.businessServiceId), eq(businessServices.tenantId, cur.tenantId)));
      if (!bs) throw badRequest('businessServiceId does not belong to this tenant');
    }
    if (b.siteId) {
      const [s] = await db.select({ id: sites.id }).from(sites).where(and(eq(sites.id, b.siteId), eq(sites.tenantId, cur.tenantId)));
      if (!s) throw badRequest('siteId does not belong to this tenant');
    }
    if (Object.keys(b).length) await db.update(assets).set(b).where(eq(assets.id, cur.id));
    await audit(req, 'asset.update', { type: 'asset', id: cur.id, tenantId: cur.tenantId, details: b });
    if (b.criticality !== undefined || b.internetFacing !== undefined) await recomputeRisk({ tenantId: cur.tenantId, assetIds: [cur.id] });
    return getAsset(req, cur.id);
  });

  r.get('/assets/:id/findings', { schema: { tags: TAG, params: uuidParam, querystring: findingListQuery } }, async (req) => {
    const a = await getAsset(req, req.params.id);
    if (!a) throw notFound('Asset');
    return listFindings(req, { ...req.query, assetId: req.params.id });
  });

  // Asset groups ---------------------------------------------------------------------
  r.get('/asset-groups', { schema: { tags: TAG, querystring: z.object({ tenantId: z.string().uuid().optional() }) } }, async (req) => {
    const rows = await db.select().from(assetGroups).where(scopedTenant(req, assetGroups.tenantId, req.query.tenantId)).orderBy(assetGroups.name);
    return Promise.all(rows.map(async (g) => ({
      id: g.id, tenantId: g.tenantId, name: g.name, description: g.description, query: g.query,
      assetCount: await countAssetsForQuery(g.tenantId, assetQuerySchema.parse(g.query)),
    })));
  });

  r.post('/asset-groups', {
    preHandler: requireScope('write'),
    schema: { tags: TAG, body: z.object({ name: z.string().min(1).max(200), description: z.string().max(1000).optional(), query: assetQuerySchema, tenantId: z.string().uuid().optional() }) },
  }, async (req, reply) => {
    const tenantId = writeTenant(req, req.body.tenantId);
    const [g] = await db.insert(assetGroups).values({ tenantId, name: req.body.name, description: req.body.description ?? null, query: req.body.query }).returning();
    await audit(req, 'asset_group.create', { type: 'asset_group', id: g!.id, tenantId, details: { name: g!.name } });
    reply.status(201);
    return { id: g!.id, tenantId, name: g!.name, description: g!.description, query: g!.query, assetCount: await countAssetsForQuery(tenantId, req.body.query) };
  });

  r.delete('/asset-groups/:id', { preHandler: requireScope('write'), schema: { tags: TAG, params: uuidParam } }, async (req) => {
    const [g] = await db.delete(assetGroups).where(and(eq(assetGroups.id, req.params.id), tenantCond(req, assetGroups.tenantId))).returning();
    if (!g) throw notFound('Asset group');
    await audit(req, 'asset_group.delete', { type: 'asset_group', id: g.id, tenantId: g.tenantId, details: { name: g.name } });
    return { ok: true };
  });

  // Business services and sites ----------------------------------------------------------
  const tenantQ = z.object({ tenantId: z.string().uuid().optional() });
  r.get('/business-services', { schema: { tags: TAG, querystring: tenantQ } }, async (req) => {
    const rows = await db.select().from(businessServices).where(scopedTenant(req, businessServices.tenantId, req.query.tenantId)).orderBy(businessServices.name);
    return rows.map((b) => ({ id: b.id, tenantId: b.tenantId, name: b.name, owner: b.owner }));
  });

  r.get('/sites', { schema: { tags: TAG, querystring: tenantQ } }, async (req) => {
    const open = db.select({
      assetId: findings.assetId, n: sql<number>`count(*)::int`.as('n'), maxRisk: sql<number>`max(${findings.riskScore})`.as('max_risk'),
    }).from(findings).where(and(sql`${findings.status} in ('new','open','reopened')`, tenantCond(req, findings.tenantId))).groupBy(findings.assetId).as('fo');
    const rows = await db.select({
      id: sites.id, tenantId: sites.tenantId, name: sites.name, city: sites.city, country: sites.country, lat: sites.lat, lon: sites.lon,
      assetCount: sql<number>`count(${assets.id})::int`,
      openFindings: sql<number>`coalesce(sum(${open.n}), 0)::int`,
      maxRisk: sql<number>`coalesce(max(${open.maxRisk}), 0)::int`,
    }).from(sites).leftJoin(assets, eq(assets.siteId, sites.id)).leftJoin(open, eq(open.assetId, assets.id))
      .where(scopedTenant(req, sites.tenantId, req.query.tenantId)).groupBy(sites.id).orderBy(sites.name);
    return rows;
  });
}
