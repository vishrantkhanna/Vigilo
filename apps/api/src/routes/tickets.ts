// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { Readable } from 'node:stream';
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { and, desc, eq, sql } from 'drizzle-orm';
import { z } from 'zod';
import { config } from '../config.js';
import { db, schema } from '../db/index.js';
import { audit } from '../lib/audit.js';
import { randomToken } from '../lib/crypto.js';
import { HttpError, badRequest, notFound } from '../lib/errors.js';
import { assertTenant, tenantCond } from '../lib/tenancy.js';
import { requireScope } from '../plugins/auth.js';
import { adminOnly } from '../services/auth/guard.js';
import { verifySignature } from '../services/auth/hmac.js';
import { assertConfigTargets, buildProvider, maskConfig, mergeConfig } from '../services/ticketing/providers.js';
import { parseInbound } from '../services/ticketing/inbound.js';
import { applyRemoteStatus, createTicket, integrationVisible, syncTicket, ticketDto } from '../services/ticketing/service.js';

type I = typeof schema.integrations.$inferSelect;
const TYPES = ['jira', 'servicenow', 'github'] as const;
const integDto = (i: I) => ({
  id: i.id, tenantId: i.tenantId, type: i.type, name: i.name, enabled: i.enabled, config: maskConfig(i.config as Record<string, unknown>),
  hasInboundSecret: Boolean(i.inboundSecret), inboundUrl: `${config.publicUrl.replace(/\/$/, '')}/api/v1/integrations/${i.id}/inbound`, createdAt: i.createdAt.toISOString(),
});

async function validate(type: string, cfg: Record<string, unknown>) {
  try { buildProvider(type, cfg); await assertConfigTargets(type, cfg); } catch (e) { throw badRequest((e as Error).message); }
}

async function getIntegration(req: Parameters<typeof assertTenant>[0], id: string): Promise<I> {
  const [i] = await db.select().from(schema.integrations).where(and(eq(schema.integrations.id, id), integrationVisible(req))).limit(1);
  if (!i) throw notFound('Integration');
  return i;
}

export default async function routes(root: FastifyInstance) {
  const app = root.withTypeProvider<ZodTypeProvider>();
  const admin = adminOnly;
  const id = z.object({ id: z.string().uuid() });

  app.get('/integrations', { preHandler: admin, schema: { tags: ['Integrations'], summary: 'List ticketing integrations (secrets masked)' } }, async (req) => {
    const rows = await db.select().from(schema.integrations).where(integrationVisible(req)).orderBy(schema.integrations.name);
    return rows.map(integDto);
  });

  app.post('/integrations', { preHandler: admin, schema: { tags: ['Integrations'], summary: 'Create a ticketing integration',
    body: z.object({ type: z.enum(TYPES), name: z.string().min(1).max(100), config: z.record(z.string(), z.unknown()), tenantId: z.string().uuid().nullish() }) } }, async (req, reply) => {
    const b = req.body;
    await validate(b.type, b.config);
    let tenantId: string | null = null;
    if (b.tenantId) { assertTenant(req, b.tenantId); tenantId = b.tenantId; }
    else { const s = req.tenantIds(); if (s && s.length === 1) tenantId = s[0]!; }
    const inboundSecret = randomToken(24);
    const [i] = await db.insert(schema.integrations).values({ type: b.type, name: b.name, config: b.config as never, tenantId, inboundSecret }).returning();
    await audit(req, 'integration.create', { type: 'integration', id: i!.id, tenantId, details: { type: b.type, name: b.name } });
    reply.status(201);
    return { ...integDto(i!), inboundSecret };
  });

  app.patch('/integrations/:id', { preHandler: admin, schema: { tags: ['Integrations'], summary: 'Update an integration', params: id,
    body: z.object({ name: z.string().min(1).max(100).optional(), config: z.record(z.string(), z.unknown()).optional(), enabled: z.boolean().optional(), rotateInboundSecret: z.boolean().optional() }) } }, async (req) => {
    const cur = await getIntegration(req, req.params.id);
    const set: Partial<typeof schema.integrations.$inferInsert> = {};
    if (req.body.name !== undefined) set.name = req.body.name;
    if (req.body.enabled !== undefined) set.enabled = req.body.enabled;
    if (req.body.config !== undefined) {
      const merged = mergeConfig(cur.config as Record<string, unknown>, req.body.config);
      await validate(cur.type, merged);
      set.config = merged as never;
    }
    let newSecret: string | undefined;
    if (req.body.rotateInboundSecret) { newSecret = randomToken(24); set.inboundSecret = newSecret; }
    const [i] = Object.keys(set).length ? await db.update(schema.integrations).set(set).where(eq(schema.integrations.id, cur.id)).returning() : [cur];
    await audit(req, 'integration.update', { type: 'integration', id: cur.id, tenantId: cur.tenantId, details: { fields: Object.keys(req.body) } });
    return { ...integDto(i!), ...(newSecret ? { inboundSecret: newSecret } : {}) };
  });

  app.delete('/integrations/:id', { preHandler: admin, schema: { tags: ['Integrations'], summary: 'Delete an integration', params: id } }, async (req) => {
    const cur = await getIntegration(req, req.params.id);
    await db.delete(schema.integrations).where(eq(schema.integrations.id, cur.id));
    await audit(req, 'integration.delete', { type: 'integration', id: cur.id, tenantId: cur.tenantId, details: { name: cur.name } });
    return { ok: true };
  });

  app.post('/integrations/:id/test', { preHandler: admin, schema: { tags: ['Integrations'], summary: 'Test connectivity', params: id } }, async (req) => {
    const cur = await getIntegration(req, req.params.id);
    try {
      await assertConfigTargets(cur.type, cur.config as Record<string, unknown>);
      return await buildProvider(cur.type, cur.config as Record<string, unknown>).test();
    } catch (e) { return { ok: false, message: (e as Error).message }; }
  });

  app.get('/tickets', { schema: { tags: ['Tickets'], summary: 'List tickets', querystring: z.object({ findingId: z.string().uuid().optional(), projectId: z.string().uuid().optional() }) } }, async (req) => {
    const { findingId, projectId } = req.query;
    const rows = await db.select({ t: schema.tickets, system: schema.integrations.type }).from(schema.tickets)
      .innerJoin(schema.integrations, eq(schema.integrations.id, schema.tickets.integrationId))
      .where(and(tenantCond(req, schema.tickets.tenantId), projectId ? eq(schema.tickets.projectId, projectId) : undefined,
        findingId ? sql`${findingId}::uuid = any(${schema.tickets.findingIds})` : undefined))
      .orderBy(desc(schema.tickets.createdAt)).limit(500);
    return rows.map((r) => ticketDto(r.t, r.system));
  });

  app.post('/tickets', { preHandler: requireScope('write'), schema: { tags: ['Tickets'], summary: 'Create a remote ticket for findings',
    body: z.object({ integrationId: z.string().uuid(), findingIds: z.array(z.string().uuid()).max(500).optional(), fixKey: z.string().max(500).optional(),
      projectId: z.string().uuid().optional(), title: z.string().max(250).optional(), description: z.string().max(10000).optional() }) } }, async (req, reply) => {
    const t = await createTicket(req, req.body);
    const [i] = await db.select({ type: schema.integrations.type }).from(schema.integrations).where(eq(schema.integrations.id, t.integrationId)).limit(1);
    reply.status(201);
    return ticketDto(t, i?.type ?? '');
  });

  app.post('/tickets/:id/sync', { preHandler: requireScope('write'), schema: { tags: ['Tickets'], summary: 'Pull the remote status', params: id } }, async (req) => {
    let t;
    try { t = await syncTicket(req, req.params.id); } catch (e) { if (e instanceof HttpError) throw e; throw badRequest(`Sync failed: ${(e as Error).message}`); }
    const [i] = await db.select({ type: schema.integrations.type }).from(schema.integrations).where(eq(schema.integrations.id, t.integrationId)).limit(1);
    await audit(req, 'ticket.sync', { type: 'ticket', id: t.id, tenantId: t.tenantId, details: { status: t.status } });
    return ticketDto(t, i?.type ?? '');
  });

  // Inbound status webhook. preParsing keeps the exact bytes for the HMAC check.
  app.post('/integrations/:id/inbound', {
    config: { public: true },
    schema: { tags: ['Integrations'], summary: 'Remote status webhook (HMAC signed)', params: id },
    preParsing: async (req, _reply, payload) => {
      const chunks: Buffer[] = [];
      for await (const c of payload) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c as string));
      const raw = Buffer.concat(chunks);
      (req as unknown as { rawBody: Buffer }).rawBody = raw;
      return Readable.from(raw);
    },
  }, async (req) => {
    const [i] = await db.select().from(schema.integrations).where(eq(schema.integrations.id, req.params.id)).limit(1);
    const raw = (req as unknown as { rawBody?: Buffer }).rawBody ?? Buffer.alloc(0);
    const sig = req.headers['x-vigilo-signature'];
    if (!i || !i.enabled || !i.inboundSecret || !verifySignature(i.inboundSecret, raw, typeof sig === 'string' ? sig : undefined)) {
      await audit(req, 'ticket.inbound_rejected', { type: 'integration', id: req.params.id });
      throw new HttpError(401, 'Invalid signature');
    }
    const ev = parseInbound(i.type, req.body);
    if (!ev) throw badRequest('Payload has no ticket id and status');
    const fixed = await applyRemoteStatus(i.id, ev.externalId, ev.status, ev.closed);
    await audit(null, 'ticket.inbound', { type: 'integration', id: i.id, tenantId: i.tenantId, details: { externalId: ev.externalId, status: ev.status, findingsFixed: Math.max(fixed, 0) } });
    return { ok: true, matched: fixed >= 0, findingsFixed: Math.max(fixed, 0) };
  });
}
