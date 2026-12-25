// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';
import { and, desc, eq, inArray, sql, count } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { requireScope } from '../plugins/auth.js';
import { audit } from '../lib/audit.js';
import { tenantCond, writeTenant } from '../lib/tenancy.js';
import { notFound } from '../lib/errors.js';
import { chunks, iso, pagingQuery, paginated, scopedTenant, uuidParam } from '../services/core-common.js';

const { remediationProjects: projects, findings } = schema;
const TAG = ['Remediation'];
const date = z.string().regex(/^\d{4}-\d{2}-\d{2}$/);
const STATUS = z.enum(['active', 'done', 'cancelled']);

async function projectDto(where: ReturnType<typeof and>, paging?: { page: number; pageSize: number }) {
  const rows = await db.select({
    p: projects,
    findingCount: sql<number>`(select count(*)::int from findings f where f.project_id = "remediation_projects"."id")`,
    fixedCount: sql<number>`(select count(*)::int from findings f where f.project_id = "remediation_projects"."id" and f.status = 'fixed')`,
  }).from(projects).where(where).orderBy(desc(projects.createdAt), projects.id)
    .limit(paging?.pageSize ?? 500).offset(paging ? (paging.page - 1) * paging.pageSize : 0);
  return rows.map(({ p, findingCount, fixedCount }) => ({
    id: p.id, tenantId: p.tenantId, name: p.name, description: p.description, owner: p.owner, dueDate: p.dueDate, status: p.status,
    findingCount, fixedCount, progress: findingCount ? Math.round((fixedCount / findingCount) * 1000) / 10 : 0, createdAt: iso(p.createdAt),
  }));
}

export default async function routes(app: FastifyInstance) {
  const r = app.withTypeProvider<ZodTypeProvider>();

  r.get('/projects', {
    schema: { tags: TAG, querystring: z.object({ tenantId: z.string().uuid().optional(), status: STATUS.optional(), ...pagingQuery }) },
  }, async (req) => {
    const where = and(scopedTenant(req, projects.tenantId, req.query.tenantId), req.query.status ? eq(projects.status, req.query.status) : undefined);
    const [items, [{ n }]] = await Promise.all([projectDto(where, req.query), db.select({ n: count() }).from(projects).where(where)]);
    return paginated(items, n, req.query.page, req.query.pageSize);
  });

  r.get('/projects/:id', { schema: { tags: TAG, params: uuidParam } }, async (req) => {
    const [p] = await projectDto(and(eq(projects.id, req.params.id), tenantCond(req, projects.tenantId)));
    if (!p) throw notFound('Project');
    return p;
  });

  r.post('/projects', {
    preHandler: requireScope('write'),
    schema: {
      tags: TAG,
      body: z.object({
        name: z.string().min(1).max(200), description: z.string().max(2000).optional(), owner: z.string().max(200).optional(),
        dueDate: date.optional(), tenantId: z.string().uuid().optional(), findingIds: z.array(z.string().uuid()).max(20000).optional(),
        fixKey: z.string().min(1).optional(),
      }),
    },
  }, async (req, reply) => {
    const b = req.body;
    const tenantId = writeTenant(req, b.tenantId);
    const [p] = await db.insert(projects).values({
      tenantId, name: b.name, description: b.description ?? null, owner: b.owner ?? null, dueDate: b.dueDate ?? null,
    }).returning();
    let assigned = 0;
    if (b.fixKey) {
      const rows = await db.update(findings).set({ projectId: p!.id })
        .where(and(eq(findings.tenantId, tenantId), eq(findings.fixKey, b.fixKey), inArray(findings.status, ['new', 'open', 'reopened'])))
        .returning({ id: findings.id });
      assigned += rows.length;
    }
    if (b.findingIds?.length) {
      for (const c of chunks(b.findingIds, 2000)) {
        const rows = await db.update(findings).set({ projectId: p!.id }).where(and(eq(findings.tenantId, tenantId), inArray(findings.id, c))).returning({ id: findings.id });
        assigned += rows.length;
      }
    }
    await audit(req, 'project.create', { type: 'project', id: p!.id, tenantId, details: { name: p!.name, fixKey: b.fixKey, assigned } });
    reply.status(201);
    return (await projectDto(eq(projects.id, p!.id)))[0];
  });

  r.patch('/projects/:id', {
    preHandler: requireScope('write'),
    schema: {
      tags: TAG, params: uuidParam,
      body: z.object({
        name: z.string().min(1).max(200).optional(), description: z.string().max(2000).nullable().optional(),
        owner: z.string().max(200).nullable().optional(), dueDate: date.nullable().optional(), status: STATUS.optional(),
      }).strict(),
    },
  }, async (req) => {
    const [cur] = await db.select().from(projects).where(and(eq(projects.id, req.params.id), tenantCond(req, projects.tenantId)));
    if (!cur) throw notFound('Project');
    if (Object.keys(req.body).length) await db.update(projects).set(req.body).where(eq(projects.id, cur.id));
    await audit(req, 'project.update', { type: 'project', id: cur.id, tenantId: cur.tenantId, details: req.body });
    return (await projectDto(eq(projects.id, cur.id)))[0];
  });

  r.delete('/projects/:id', { preHandler: requireScope('write'), schema: { tags: TAG, params: uuidParam } }, async (req) => {
    const [p] = await db.delete(projects).where(and(eq(projects.id, req.params.id), tenantCond(req, projects.tenantId))).returning();
    if (!p) throw notFound('Project');
    await audit(req, 'project.delete', { type: 'project', id: p.id, tenantId: p.tenantId, details: { name: p.name } });
    return { ok: true };
  });
}
