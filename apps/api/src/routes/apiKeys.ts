// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { and, desc, eq } from 'drizzle-orm';
import { z } from 'zod';
import { db, schema } from '../db/index.js';
import { audit } from '../lib/audit.js';
import { randomToken, sha256 } from '../lib/crypto.js';
import { HttpError, notFound } from '../lib/errors.js';

type K = typeof schema.apiKeys.$inferSelect;
const dto = (k: K) => ({ id: k.id, name: k.name, prefix: k.prefix, scopes: k.scopes, lastUsedAt: k.lastUsedAt?.toISOString() ?? null, expiresAt: k.expiresAt?.toISOString() ?? null, revoked: k.revoked, createdAt: k.createdAt.toISOString() });

export default async function routes(root: FastifyInstance) {
  const app = root.withTypeProvider<ZodTypeProvider>();

  app.get('/api-keys', { schema: { tags: ['API Keys'], summary: 'List your API keys' } }, async (req) => {
    const rows = await db.select().from(schema.apiKeys).where(eq(schema.apiKeys.userId, req.auth!.user.id)).orderBy(desc(schema.apiKeys.createdAt));
    return rows.map(dto);
  });

  app.post('/api-keys', {
    schema: { tags: ['API Keys'], summary: 'Create an API key (shown once)', body: z.object({
      name: z.string().min(1).max(100), scopes: z.array(z.enum(['read', 'write', 'import', 'admin'])).min(1), expiresInDays: z.number().int().min(1).max(3650).optional(),
    }) },
  }, async (req, reply) => {
    const scopes = [...new Set(req.body.scopes)];
    for (const s of scopes) if (!req.auth!.scopes.has(s)) throw new HttpError(403, `You cannot grant the ${s} scope`);
    const key = 'vk_' + randomToken(32);
    const [k] = await db.insert(schema.apiKeys).values({
      name: req.body.name, prefix: key.slice(0, 12), keyHash: sha256(key), userId: req.auth!.user.id, scopes,
      expiresAt: req.body.expiresInDays ? new Date(Date.now() + req.body.expiresInDays * 86_400_000) : null,
    }).returning();
    await audit(req, 'apikey.create', { type: 'api_key', id: k!.id, details: { name: k!.name, scopes, prefix: k!.prefix } });
    reply.status(201);
    return { key, apiKey: dto(k!) };
  });

  app.delete('/api-keys/:id', { schema: { tags: ['API Keys'], summary: 'Revoke an API key', params: z.object({ id: z.string().uuid() }) } }, async (req) => {
    const own = and(eq(schema.apiKeys.id, req.params.id), req.auth!.user.role === 'admin' ? undefined : eq(schema.apiKeys.userId, req.auth!.user.id));
    const [k] = await db.update(schema.apiKeys).set({ revoked: true }).where(own).returning();
    if (!k) throw notFound('API key');
    await audit(req, 'apikey.revoke', { type: 'api_key', id: k.id, details: { prefix: k.prefix } });
    return { ok: true };
  });
}
