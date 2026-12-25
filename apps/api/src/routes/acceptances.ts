// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';
import { alias } from 'drizzle-orm/pg-core';
import { and, count, desc, eq, inArray, sql } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { requireRole, requireScope } from '../plugins/auth.js';
import { audit } from '../lib/audit.js';
import { tenantCond } from '../lib/tenancy.js';
import { badRequest, notFound } from '../lib/errors.js';
import { iso, pagingQuery, paginated, scopedTenant, uuidParam } from '../services/core-common.js';

const { riskAcceptances: ra, findings, users } = schema;
const TAG = ['Remediation'];

async function list(where: ReturnType<typeof and>, page = 1, pageSize = 500) {
  const reqUser = alias(users, 'req_user');
  const appr = alias(users, 'approver');
  const rows = await db.select({
    a: ra, reqId: reqUser.id, reqName: reqUser.name, apId: appr.id, apName: appr.name,
  }).from(ra).leftJoin(reqUser, eq(reqUser.id, ra.requestedBy)).leftJoin(appr, eq(appr.id, ra.approverId))
    .where(where).orderBy(desc(ra.createdAt), ra.id).limit(pageSize).offset((page - 1) * pageSize);
  return rows.map(({ a, reqId, reqName, apId, apName }) => ({
    id: a.id, tenantId: a.tenantId, findingIds: a.findingIds, reason: a.reason,
    requestedBy: reqId ? { id: reqId, name: reqName } : null, approver: apId ? { id: apId, name: apName } : null,
    expiresAt: iso(a.expiresAt), status: a.status, createdAt: iso(a.createdAt),
  }));
}

export default async function routes(app: FastifyInstance) {
  const r = app.withTypeProvider<ZodTypeProvider>();

  r.get('/risk-acceptances', {
    schema: { tags: TAG, querystring: z.object({ status: z.enum(['active', 'expired', 'revoked']).optional(), tenantId: z.string().uuid().optional(), ...pagingQuery }) },
  }, async (req) => {
    const where = and(scopedTenant(req, ra.tenantId, req.query.tenantId), req.query.status ? eq(ra.status, req.query.status) : undefined);
    const [items, [{ n }]] = await Promise.all([list(where, req.query.page, req.query.pageSize), db.select({ n: count() }).from(ra).where(where)]);
    return paginated(items, n, req.query.page, req.query.pageSize);
  });

  r.post('/risk-acceptances', {
    preHandler: [requireScope('write'), requireRole('admin', 'analyst')],
    schema: {
      tags: TAG,
      body: z.object({ findingIds: z.array(z.string().uuid()).min(1).max(5000), reason: z.string().min(3).max(2000), expiresAt: z.string().datetime({ offset: true }).or(z.string().regex(/^\d{4}-\d{2}-\d{2}$/)) }),
    },
  }, async (req, reply) => {
    const expires = new Date(req.body.expiresAt);
    const now = Date.now();
    if (Number.isNaN(expires.getTime()) || expires.getTime() <= now) throw badRequest('expiresAt must be in the future');
    if (expires.getTime() > now + 365 * 86400000) throw badRequest('expiresAt must be within 365 days');
    const ids = [...new Set(req.body.findingIds)];
    const rows = await db.select({ id: findings.id, tenantId: findings.tenantId, status: findings.status }).from(findings)
      .where(and(inArray(findings.id, ids), tenantCond(req, findings.tenantId)));
    if (rows.length !== ids.length) throw badRequest('One or more findings were not found');
    const tenants = new Set(rows.map((x) => x.tenantId));
    if (tenants.size !== 1) throw badRequest('All findings must belong to one tenant');
    if (rows.some((x) => x.status === 'fixed')) throw badRequest('Fixed findings cannot be risk accepted');
    const tenantId = rows[0]!.tenantId;
    const me = req.auth!.user.id;
    const created = await db.transaction(async (tx) => {
      const [a] = await tx.insert(ra).values({ tenantId, findingIds: ids, reason: req.body.reason, requestedBy: me, approverId: me, expiresAt: expires }).returning();
      await tx.update(findings).set({ status: 'risk_accepted' }).where(inArray(findings.id, ids));
      return a!;
    });
    await audit(req, 'acceptance.create', { type: 'risk_acceptance', id: created.id, tenantId, details: { findings: ids.length, expiresAt: expires.toISOString() } });
    reply.status(201);
    return (await list(eq(ra.id, created.id)))[0];
  });

  r.post('/risk-acceptances/:id/revoke', {
    preHandler: [requireScope('write'), requireRole('admin', 'analyst')], schema: { tags: TAG, params: uuidParam },
  }, async (req) => {
    const [a] = await db.select().from(ra).where(and(eq(ra.id, req.params.id), tenantCond(req, ra.tenantId)));
    if (!a) throw notFound('Risk acceptance');
    if (a.status !== 'active') throw badRequest(`Risk acceptance is already ${a.status}`);
    await db.transaction(async (tx) => {
      await tx.update(ra).set({ status: 'revoked' }).where(eq(ra.id, a.id));
      // Findings covered by another still-active acceptance stay accepted.
      await tx.update(findings).set({ status: 'reopened' }).where(and(
        inArray(findings.id, a.findingIds), eq(findings.status, 'risk_accepted'),
        sql`not exists (select 1 from risk_acceptances o where o.status = 'active' and o.id <> ${a.id}::uuid and "findings"."id" = any(o.finding_ids))`,
      ));
    });
    await audit(req, 'acceptance.revoke', { type: 'risk_acceptance', id: a.id, tenantId: a.tenantId, details: { findings: a.findingIds.length } });
    return (await list(eq(ra.id, a.id)))[0];
  });
}
