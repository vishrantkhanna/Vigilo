// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { and, eq, isNull, or } from 'drizzle-orm';
import { z } from 'zod';
import { db, schema } from '../db/index.js';
import { audit } from '../lib/audit.js';
import { badRequest, notFound } from '../lib/errors.js';
import { assertTenant, tenantCond } from '../lib/tenancy.js';
import { adminOnly } from '../services/auth/guard.js';
import { assertPublicUrl } from '../services/auth/ssrf.js';
import { NOTIFY_EVENTS, deliver } from '../services/notify.js';
import { MASK, SECRET_KEYS } from '../services/ticketing/providers.js';

type C = typeof schema.notificationChannels.$inferSelect;
const TYPES = ['email', 'slack', 'teams', 'webhook'] as const;
const SECRETS = [...SECRET_KEYS, 'webhookUrl'];

const mask = (cfg: Record<string, unknown>) => {
  const o = { ...cfg };
  for (const k of ['secret', 'webhookUrl']) if (typeof o[k] === 'string' && o[k]) o[k] = MASK;
  return o;
};
const dto = (c: C) => ({ id: c.id, tenantId: c.tenantId, type: c.type, name: c.name, config: mask(c.config as Record<string, unknown>), events: c.events, enabled: c.enabled, createdAt: c.createdAt.toISOString() });

async function validate(type: string, cfg: Record<string, unknown>) {
  try {
    if (type === 'email') { const to = cfg.to; if (!Array.isArray(to) || to.length === 0 || !to.every((x) => typeof x === 'string' && /^[^@\s]+@[^@\s]+$/.test(x))) throw new Error('email config needs "to": a list of addresses'); }
    else if (type === 'webhook') { if (typeof cfg.url !== 'string') throw new Error('webhook config needs "url"'); await assertPublicUrl(cfg.url); }
    else if (typeof cfg.webhookUrl !== 'string') throw new Error(`${type} config needs "webhookUrl"`);
    else await assertPublicUrl(cfg.webhookUrl);
  } catch (e) { throw badRequest((e as Error).message); }
}

export default async function routes(root: FastifyInstance) {
  const app = root.withTypeProvider<ZodTypeProvider>();
  const admin = adminOnly;
  const id = z.object({ id: z.string().uuid() });
  const events = z.array(z.enum(NOTIFY_EVENTS as [string, ...string[]])).max(20);
  const visible = (req: Parameters<typeof assertTenant>[0]) => { const c = tenantCond(req, schema.notificationChannels.tenantId); return c ? or(isNull(schema.notificationChannels.tenantId), c) : undefined; };
  const load = async (req: Parameters<typeof assertTenant>[0], cid: string) => {
    const [c] = await db.select().from(schema.notificationChannels).where(and(eq(schema.notificationChannels.id, cid), visible(req))).limit(1);
    if (!c) throw notFound('Channel');
    return c;
  };

  app.get('/notification-channels', { preHandler: admin, schema: { tags: ['Notifications'], summary: 'List notification channels' } }, async (req) => {
    const rows = await db.select().from(schema.notificationChannels).where(visible(req)).orderBy(schema.notificationChannels.name);
    return rows.map(dto);
  });

  app.post('/notification-channels', { preHandler: admin, schema: { tags: ['Notifications'], summary: 'Create a channel',
    body: z.object({ type: z.enum(TYPES), name: z.string().min(1).max(100), config: z.record(z.string(), z.unknown()), events, tenantId: z.string().uuid().nullish() }) } }, async (req, reply) => {
    const b = req.body;
    await validate(b.type, b.config);
    let tenantId: string | null = null;
    if (b.tenantId) { assertTenant(req, b.tenantId); tenantId = b.tenantId; }
    else { const s = req.tenantIds(); if (s && s.length === 1) tenantId = s[0]!; }
    const [c] = await db.insert(schema.notificationChannels).values({ type: b.type, name: b.name, config: b.config as never, events: b.events, tenantId }).returning();
    await audit(req, 'notification_channel.create', { type: 'notification_channel', id: c!.id, tenantId, details: { type: b.type, name: b.name, events: b.events } });
    reply.status(201);
    return dto(c!);
  });

  app.patch('/notification-channels/:id', { preHandler: admin, schema: { tags: ['Notifications'], summary: 'Update a channel', params: id,
    body: z.object({ name: z.string().min(1).max(100).optional(), config: z.record(z.string(), z.unknown()).optional(), events: events.optional(), enabled: z.boolean().optional() }) } }, async (req) => {
    const cur = await load(req, req.params.id);
    const set: Partial<typeof schema.notificationChannels.$inferInsert> = {};
    if (req.body.name !== undefined) set.name = req.body.name;
    if (req.body.events !== undefined) set.events = req.body.events;
    if (req.body.enabled !== undefined) set.enabled = req.body.enabled;
    if (req.body.config !== undefined) {
      const stored = cur.config as Record<string, unknown>;
      const merged: Record<string, unknown> = { ...stored, ...req.body.config };
      for (const k of SECRETS) if (req.body.config[k] === MASK) merged[k] = stored[k];
      await validate(cur.type, merged);
      set.config = merged as never;
    }
    const [c] = Object.keys(set).length ? await db.update(schema.notificationChannels).set(set).where(eq(schema.notificationChannels.id, cur.id)).returning() : [cur];
    await audit(req, 'notification_channel.update', { type: 'notification_channel', id: cur.id, tenantId: cur.tenantId, details: { fields: Object.keys(req.body) } });
    return dto(c!);
  });

  app.delete('/notification-channels/:id', { preHandler: admin, schema: { tags: ['Notifications'], summary: 'Delete a channel', params: id } }, async (req) => {
    const cur = await load(req, req.params.id);
    await db.delete(schema.notificationChannels).where(eq(schema.notificationChannels.id, cur.id));
    await audit(req, 'notification_channel.delete', { type: 'notification_channel', id: cur.id, tenantId: cur.tenantId, details: { name: cur.name } });
    return { ok: true };
  });

  app.post('/notification-channels/:id/test', { preHandler: admin, schema: { tags: ['Notifications'], summary: 'Send a test message', params: id } }, async (req) => {
    const cur = await load(req, req.params.id);
    try {
      await deliver(cur, 'test', cur.tenantId, { message: 'This is a test notification from Vigilo', channel: cur.name });
      await audit(req, 'notification_channel.test', { type: 'notification_channel', id: cur.id, tenantId: cur.tenantId, details: { ok: true } });
      return { ok: true, message: 'Test notification sent' };
    } catch (e) {
      await audit(req, 'notification_channel.test', { type: 'notification_channel', id: cur.id, tenantId: cur.tenantId, details: { ok: false } });
      return { ok: false, message: (e as Error).message };
    }
  });
}
