// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';
import { ilike, or, desc } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { listAssets } from '../services/assetQuery.js';
import { listFindings } from '../services/findingQuery.js';
import { containsPattern } from '../services/core-common.js';

const { vulnerabilities } = schema;

export default async function routes(app: FastifyInstance) {
  const r = app.withTypeProvider<ZodTypeProvider>();
  r.get('/search', { schema: { tags: ['Dashboard'], querystring: z.object({ q: z.string().max(200).default('') }) } }, async (req) => {
    const q = req.query.q.trim();
    if (q.length < 2) return { assets: [], findings: [], vulnerabilities: [] };
    const p = containsPattern(q);
    const [a, f, v] = await Promise.all([
      listAssets(req, { q, sort: 'risk', order: 'desc', page: 1, pageSize: 5 }),
      listFindings(req, { q, status: 'new,open,reopened,risk_accepted', sort: 'risk', order: 'desc', page: 1, pageSize: 5 }),
      db.select({ id: vulnerabilities.id, title: vulnerabilities.title, kev: vulnerabilities.kev }).from(vulnerabilities)
        .where(or(ilike(vulnerabilities.id, p), ilike(vulnerabilities.title, p))).orderBy(desc(vulnerabilities.kev), vulnerabilities.id).limit(5),
    ]);
    return { assets: a.items, findings: f.items, vulnerabilities: v };
  });
}
