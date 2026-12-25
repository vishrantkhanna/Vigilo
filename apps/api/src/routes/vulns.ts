// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';
import { and, eq, inArray, sql } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { notFound } from '../lib/errors.js';
import { tenantCond } from '../lib/tenancy.js';
import { toVulnerability } from '../services/findingQuery.js';

const { vulnerabilities, findings } = schema;

export default async function routes(app: FastifyInstance) {
  const r = app.withTypeProvider<ZodTypeProvider>();
  r.get('/vulnerabilities/:id', { schema: { tags: ['Findings'], params: z.object({ id: z.string().min(1).max(200) }) } }, async (req) => {
    const [v] = await db.select().from(vulnerabilities).where(eq(vulnerabilities.id, req.params.id));
    if (!v) throw notFound('Vulnerability');
    const [c] = await db.select({
      affectedAssets: sql<number>`count(distinct ${findings.assetId})::int`,
      openFindings: sql<number>`count(*)::int`,
    }).from(findings).where(and(eq(findings.vulnId, v.id), inArray(findings.status, ['new', 'open', 'reopened']), tenantCond(req, findings.tenantId)));
    return { ...toVulnerability(v), affectedAssets: c?.affectedAssets ?? 0, openFindings: c?.openFindings ?? 0 };
  });
}
