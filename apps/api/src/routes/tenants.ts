// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { eq } from 'drizzle-orm';
import { z } from 'zod';
import { db, schema } from '../db/index.js';
import { audit } from '../lib/audit.js';
import { notFound } from '../lib/errors.js';
import { tenantCond } from '../lib/tenancy.js';
import { adminOnly } from '../services/auth/guard.js';

type T = typeof schema.tenants.$inferSelect;
const dto = (t: T) => ({ id: t.id, name: t.name, slug: t.slug, domain: t.domain });
const slugify = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 48) || 'tenant';

async function uniqueSlug(name: string): Promise<string> {
  const base = slugify(name);
  for (let i = 0; i < 50; i++) {
    const s = i === 0 ? base : `${base}-${i + 1}`;
    const [x] = await db.select({ id: schema.tenants.id }).from(schema.tenants).where(eq(schema.tenants.slug, s)).limit(1);
    if (!x) return s;
  }
  return `${base}-${Date.now()}`;
}

export default async function routes(root: FastifyInstance) {
  const app = root.withTypeProvider<ZodTypeProvider>();
  const admin = adminOnly;
  const id = z.object({ id: z.string().uuid() });

  app.get('/tenants', { schema: { tags: ['Tenants'], summary: 'List tenants you can see' } }, async (req) => {
    const rows = await db.select().from(schema.tenants).where(tenantCond(req, schema.tenants.id)).orderBy(schema.tenants.name);
    return rows.map(dto);
  });

  app.post('/tenants', { preHandler: admin, schema: { tags: ['Tenants'], summary: 'Create a tenant', body: z.object({ name: z.string().min(1).max(200), domain: z.string().max(253).nullish() }) } }, async (req, reply) => {
    const [t] = await db.insert(schema.tenants).values({ name: req.body.name.trim(), slug: await uniqueSlug(req.body.name), domain: req.body.domain ?? null }).returning();
    await audit(req, 'tenant.create', { type: 'tenant', id: t!.id, tenantId: t!.id, details: { name: t!.name } });
    reply.status(201);
    return dto(t!);
  });

  app.patch('/tenants/:id', { preHandler: admin, schema: { tags: ['Tenants'], summary: 'Update a tenant', params: id, body: z.object({ name: z.string().min(1).max(200).optional(), domain: z.string().max(253).nullable().optional() }) } }, async (req) => {
    const set: Partial<typeof schema.tenants.$inferInsert> = {};
    if (req.body.name !== undefined) set.name = req.body.name.trim();
    if (req.body.domain !== undefined) set.domain = req.body.domain;
    const [t] = Object.keys(set).length
      ? await db.update(schema.tenants).set(set).where(eq(schema.tenants.id, req.params.id)).returning()
      : await db.select().from(schema.tenants).where(eq(schema.tenants.id, req.params.id)).limit(1);
    if (!t) throw notFound('Tenant');
    await audit(req, 'tenant.update', { type: 'tenant', id: t.id, tenantId: t.id, details: req.body });
    return dto(t);
  });

  app.delete('/tenants/:id', { preHandler: admin, schema: { tags: ['Tenants'], summary: 'Delete a tenant and all its data', params: id } }, async (req) => {
    const [t] = await db.delete(schema.tenants).where(eq(schema.tenants.id, req.params.id)).returning();
    if (!t) throw notFound('Tenant');
    await audit(req, 'tenant.delete', { type: 'tenant', id: t.id, details: { name: t.name } });
    return { ok: true };
  });
}
