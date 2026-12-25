// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';
import { and, eq, isNull } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { adminOnly } from '../services/auth/guard.js';
import { audit } from '../lib/audit.js';
import { assertTenant } from '../lib/tenancy.js';
import { loadSlaDays } from '../services/importService.js';
import { scopeTenantIds } from '../services/core-common.js';

const { slaTargets } = schema;
const TAG = ['Remediation'];
const days = z.number().int().min(1).max(3650);

export default async function routes(app: FastifyInstance) {
  const r = app.withTypeProvider<ZodTypeProvider>();

  r.get('/sla-targets', { schema: { tags: TAG, querystring: z.object({ tenantId: z.string().uuid().optional() }) } }, async (req) => {
    const ids = scopeTenantIds(req, req.query.tenantId);
    // One tenant in scope uses its override; several tenants use the global defaults.
    const d = await loadSlaDays(ids && ids.length === 1 ? ids[0]! : null);
    return { critical: d.critical, high: d.high, medium: d.medium, low: d.low };
  });

  r.put('/sla-targets', {
    preHandler: adminOnly,
    schema: { tags: TAG, body: z.object({ critical: days, high: days, medium: days, low: days, tenantId: z.string().uuid().optional() }) },
  }, async (req) => {
    const { tenantId, ...vals } = req.body;
    if (tenantId) assertTenant(req, tenantId);
    await db.transaction(async (tx) => {
      for (const sev of ['critical', 'high', 'medium', 'low'] as const) {
        const cond = tenantId ? eq(slaTargets.tenantId, tenantId) : undefined;
        const existing = await tx.select({ id: slaTargets.id, tenantId: slaTargets.tenantId }).from(slaTargets).where(and(eq(slaTargets.severity, sev), cond));
        const match = existing.filter((x) => (tenantId ? x.tenantId === tenantId : x.tenantId === null));
        if (match.length) await tx.update(slaTargets).set({ days: vals[sev] }).where(eq(slaTargets.id, match[0]!.id));
        else await tx.insert(slaTargets).values({ tenantId: tenantId ?? null, severity: sev, days: vals[sev] });
      }
    });
    await audit(req, 'sla.update', { type: 'sla_targets', tenantId: tenantId ?? null, details: vals });
    // Respond with the stored values, not the request body.
    const stored = await db.select({ severity: slaTargets.severity, days: slaTargets.days }).from(slaTargets)
      .where(tenantId ? eq(slaTargets.tenantId, tenantId) : isNull(slaTargets.tenantId));
    const out = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const r of stored) if (r.severity in out) out[r.severity as keyof typeof out] = Number(r.days);
    return out;
  });
}
