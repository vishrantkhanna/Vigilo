// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';
import { listFixGroups } from '../services/core-fixGroups.js';
import { findingListQuery, listFindings } from '../services/findingQuery.js';
import { pagingQuery } from '../services/core-common.js';

const TAG = ['Remediation'];

export default async function routes(app: FastifyInstance) {
  const r = app.withTypeProvider<ZodTypeProvider>();
  r.get('/fix-groups', {
    schema: { tags: TAG, querystring: z.object({ tenantId: z.string().uuid().optional(), q: z.string().optional(), ...pagingQuery }) },
  }, async (req) => listFixGroups(req, req.query));

  r.get('/fix-groups/findings', {
    schema: { tags: TAG, querystring: findingListQuery.extend({ fixKey: z.string().min(1) }) },
  }, async (req) => listFindings(req, req.query));
}
