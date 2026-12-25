// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';
import { and, eq, inArray, sql } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { requireScope } from '../plugins/auth.js';
import { audit } from '../lib/audit.js';
import { tenantCond } from '../lib/tenancy.js';
import { badRequest, notFound } from '../lib/errors.js';
import { findingListQuery, getFinding, listFindings } from '../services/findingQuery.js';
import { chunks, uuidParam } from '../services/core-common.js';

const { findings, remediationProjects } = schema;
const TAG = ['Findings'];

export default async function routes(app: FastifyInstance) {
  const r = app.withTypeProvider<ZodTypeProvider>();

  r.get('/findings', { schema: { tags: TAG, querystring: findingListQuery } }, async (req) => listFindings(req, req.query));

  r.get('/findings/:id', { schema: { tags: TAG, params: uuidParam } }, async (req) => {
    const f = await getFinding(req, req.params.id);
    if (!f) throw notFound('Finding');
    return f;
  });

  r.patch('/findings/:id', {
    preHandler: requireScope('write'),
    schema: {
      tags: TAG, params: uuidParam,
      body: z.object({
        status: z.enum(['open', 'fixed']).optional(),
        projectId: z.string().uuid().nullable().optional(),
        owner: z.string().max(200).nullable().optional(),
        dueDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).nullable().optional(),
      }).strict(),
    },
  }, async (req) => {
    const [cur] = await db.select().from(findings).where(and(eq(findings.id, req.params.id), tenantCond(req, findings.tenantId)));
    if (!cur) throw notFound('Finding');
    const b = req.body;
    const set: Partial<typeof findings.$inferInsert> = {};
    if (b.projectId) {
      const [p] = await db.select({ id: remediationProjects.id }).from(remediationProjects).where(and(eq(remediationProjects.id, b.projectId), eq(remediationProjects.tenantId, cur.tenantId)));
      if (!p) throw badRequest('projectId does not belong to this tenant');
    }
    if (b.projectId !== undefined) set.projectId = b.projectId;
    if (b.owner !== undefined) set.owner = b.owner;
    if (b.dueDate !== undefined) set.dueDate = b.dueDate;
    if (b.status === 'fixed' && cur.status !== 'fixed') { set.status = 'fixed'; set.fixedAt = new Date(); }
    if (b.status === 'open' && (cur.status === 'fixed' || cur.status === 'risk_accepted' || cur.status === 'new')) {
      set.status = 'open';
      if (cur.status === 'fixed') { set.fixedAt = null; set.reopenedCount = cur.reopenedCount + 1; }
    }
    if (Object.keys(set).length) await db.update(findings).set(set).where(eq(findings.id, cur.id));
    await audit(req, 'finding.update', { type: 'finding', id: cur.id, tenantId: cur.tenantId, details: { ...b, previousStatus: cur.status } });
    return getFinding(req, cur.id);
  });

  r.post('/findings/bulk', {
    preHandler: requireScope('write'),
    schema: {
      tags: TAG,
      body: z.object({
        ids: z.array(z.string().uuid()).min(1).max(10000),
        action: z.enum(['assign_project', 'set_owner', 'mark_fixed', 'reopen']),
        projectId: z.string().uuid().nullable().optional(),
        owner: z.string().max(200).nullable().optional(),
      }),
    },
  }, async (req) => {
    const { ids, action, projectId, owner } = req.body;
    let updated = 0;
    for (const c of chunks(ids, 2000)) {
      const scope = and(inArray(findings.id, c), tenantCond(req, findings.tenantId));
      let rows: { id: string }[] = [];
      if (action === 'assign_project') {
        if (projectId) {
          const [p] = await db.select().from(remediationProjects).where(and(eq(remediationProjects.id, projectId), tenantCond(req, remediationProjects.tenantId)));
          if (!p) throw badRequest('Project not found');
          rows = await db.update(findings).set({ projectId }).where(and(scope, eq(findings.tenantId, p.tenantId))).returning({ id: findings.id });
        } else rows = await db.update(findings).set({ projectId: null }).where(scope).returning({ id: findings.id });
      } else if (action === 'set_owner') {
        rows = await db.update(findings).set({ owner: owner ?? null }).where(scope).returning({ id: findings.id });
      } else if (action === 'mark_fixed') {
        rows = await db.update(findings).set({ status: 'fixed', fixedAt: new Date() }).where(and(scope, inArray(findings.status, ['new', 'open', 'reopened']))).returning({ id: findings.id });
      } else {
        rows = await db.update(findings).set({ status: 'reopened', fixedAt: null, reopenedCount: sql`${findings.reopenedCount} + 1` })
          .where(and(scope, inArray(findings.status, ['fixed']))).returning({ id: findings.id });
      }
      updated += rows.length;
    }
    await audit(req, 'finding.bulk', { type: 'finding', details: { action, requested: ids.length, updated, projectId, owner } });
    return { updated };
  });
}
