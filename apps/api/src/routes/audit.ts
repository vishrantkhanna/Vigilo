// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';
import { and, count, desc, gte, ilike, lte, type SQL } from 'drizzle-orm';
import type { FastifyRequest } from 'fastify';
import { db, schema } from '../db/index.js';
import { adminOnly } from '../services/auth/guard.js';
import { badRequest } from '../lib/errors.js';
import { tenantCond } from '../lib/tenancy.js';
import { toAuditEntry } from '../services/findingQuery.js';
import { containsPattern, pagingQuery, paginated } from '../services/core-common.js';

const { auditLog } = schema;

export const auditQuery = z.object({
  actor: z.string().optional(), action: z.string().optional(), from: z.string().optional(), to: z.string().optional(), ...pagingQuery,
});

export function auditConds(req: FastifyRequest, f: { actor?: string; action?: string; from?: string; to?: string }): (SQL | undefined)[] {
  const conds: (SQL | undefined)[] = [tenantCond(req, auditLog.tenantId)];
  if (f.actor) conds.push(ilike(auditLog.actor, containsPattern(f.actor)));
  if (f.action) conds.push(ilike(auditLog.action, containsPattern(f.action)));
  for (const [k, v] of [['from', f.from], ['to', f.to]] as const) {
    if (!v) continue;
    const d = new Date(v);
    if (Number.isNaN(d.getTime())) throw badRequest(`Invalid ${k} date`);
    if (k === 'to' && /^\d{4}-\d{2}-\d{2}$/.test(v)) d.setUTCHours(23, 59, 59, 999);
    conds.push(k === 'from' ? gte(auditLog.at, d) : lte(auditLog.at, d));
  }
  return conds;
}

export default async function routes(app: FastifyInstance) {
  const r = app.withTypeProvider<ZodTypeProvider>();
  r.get('/audit', { preHandler: adminOnly, schema: { tags: ['Audit'], querystring: auditQuery } }, async (req) => {
    const where = and(...auditConds(req, req.query));
    const { page, pageSize } = req.query;
    const [rows, [{ n }]] = await Promise.all([
      db.select().from(auditLog).where(where).orderBy(desc(auditLog.at), desc(auditLog.id)).limit(pageSize).offset((page - 1) * pageSize),
      db.select({ n: count() }).from(auditLog).where(where),
    ]);
    return paginated(rows.map(toAuditEntry), n, page, pageSize);
  });
}
