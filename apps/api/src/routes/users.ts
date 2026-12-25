// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { and, count, eq, ne, sql } from 'drizzle-orm';
import bcrypt from 'bcryptjs';
import { z } from 'zod';
import { ROLES } from '@vigilo/shared';
import { db, schema } from '../db/index.js';
import { audit } from '../lib/audit.js';
import { randomToken } from '../lib/crypto.js';
import { badRequest, notFound } from '../lib/errors.js';
import { adminOnly } from '../services/auth/guard.js';

type UserRow = typeof schema.users.$inferSelect;
const dto = (u: UserRow) => ({ id: u.id, email: u.email, name: u.name, role: u.role, tenantId: u.tenantId, totpEnabled: u.totpEnabled, disabled: u.disabled, lastLoginAt: u.lastLoginAt?.toISOString() ?? null });
const role = z.enum(ROLES);
const password = z.string().min(10, 'Password must be at least 10 characters').max(200);

async function assertTenantExists(id: string) {
  const [t] = await db.select({ id: schema.tenants.id }).from(schema.tenants).where(eq(schema.tenants.id, id)).limit(1);
  if (!t) throw badRequest('Unknown tenantId');
}

/** Throws unless at least one other enabled admin exists. */
async function assertOtherAdmin(userId: string) {
  const [{ n }] = await db.select({ n: count() }).from(schema.users)
    .where(and(eq(schema.users.role, 'admin'), eq(schema.users.disabled, false), ne(schema.users.id, userId)));
  if (n === 0) throw badRequest('At least one enabled administrator must remain');
}

export default async function routes(root: FastifyInstance) {
  const app = root.withTypeProvider<ZodTypeProvider>();
  const admin = adminOnly;

  app.get('/users', {
    preHandler: admin,
    schema: { tags: ['Users'], summary: 'List users', querystring: z.object({ page: z.coerce.number().int().min(1).default(1), pageSize: z.coerce.number().int().min(1).max(500).default(50), q: z.string().max(100).optional() }) },
  }, async (req) => {
    const { page, pageSize, q } = req.query;
    const where = q ? sql`(${schema.users.email} ilike ${'%' + q + '%'} or ${schema.users.name} ilike ${'%' + q + '%'})` : undefined;
    const [{ n }] = await db.select({ n: count() }).from(schema.users).where(where);
    const rows = await db.select().from(schema.users).where(where).orderBy(schema.users.email).limit(pageSize).offset((page - 1) * pageSize);
    return { items: rows.map(dto), total: n, page, pageSize };
  });

  app.post('/users', {
    preHandler: admin,
    schema: { tags: ['Users'], summary: 'Create a user', body: z.object({
      email: z.string().email().max(320), name: z.string().min(1).max(200), role, tenantId: z.string().uuid().nullish(), password: password.optional(),
    }) },
  }, async (req, reply) => {
    const b = req.body;
    if (b.role === 'tenant_viewer' && !b.tenantId) throw badRequest('tenant_viewer requires tenantId');
    if (b.tenantId) await assertTenantExists(b.tenantId);
    const email = b.email.trim().toLowerCase();
    const [dup] = await db.select({ id: schema.users.id }).from(schema.users).where(eq(sql`lower(${schema.users.email})`, email)).limit(1);
    if (dup) throw badRequest('A user with this email already exists');
    const pw = b.password ?? randomToken(12);
    const [u] = await db.insert(schema.users).values({ email, name: b.name, role: b.role, tenantId: b.tenantId ?? null, passwordHash: await bcrypt.hash(pw, 12) }).returning();
    await audit(req, 'user.create', { type: 'user', id: u!.id, tenantId: u!.tenantId, details: { email, role: b.role } });
    reply.status(201);
    return { ...dto(u!), ...(b.password ? {} : { temporaryPassword: pw }) };
  });

  app.patch('/users/:id', {
    preHandler: admin,
    schema: { tags: ['Users'], summary: 'Update a user', params: z.object({ id: z.string().uuid() }), body: z.object({
      name: z.string().min(1).max(200).optional(), role: role.optional(), tenantId: z.string().uuid().nullable().optional(),
      disabled: z.boolean().optional(), password: password.optional(),
    }) },
  }, async (req) => {
    const [u] = await db.select().from(schema.users).where(eq(schema.users.id, req.params.id)).limit(1);
    if (!u) throw notFound('User');
    const b = req.body;
    const newRole = b.role ?? u.role;
    const newTenant = b.tenantId === undefined ? u.tenantId : b.tenantId;
    if (newRole === 'tenant_viewer' && !newTenant) throw badRequest('tenant_viewer requires tenantId');
    if (b.tenantId) await assertTenantExists(b.tenantId);
    const demoting = u.role === 'admin' && !u.disabled && (newRole !== 'admin' || b.disabled === true);
    if (demoting) await assertOtherAdmin(u.id);
    const set: Partial<typeof schema.users.$inferInsert> = {};
    if (b.name !== undefined) set.name = b.name;
    if (b.role !== undefined) set.role = b.role;
    if (b.tenantId !== undefined) set.tenantId = b.tenantId;
    if (b.disabled !== undefined) set.disabled = b.disabled;
    if (b.password !== undefined) set.passwordHash = await bcrypt.hash(b.password, 12);
    if (Object.keys(set).length === 0) return dto(u);
    const [n] = await db.update(schema.users).set(set).where(eq(schema.users.id, u.id)).returning();
    // Access changes take effect immediately.
    if (b.disabled === true || b.password !== undefined || (b.role !== undefined && b.role !== u.role)) await db.delete(schema.sessions).where(eq(schema.sessions.userId, u.id));
    await audit(req, 'user.update', { type: 'user', id: u.id, tenantId: n!.tenantId, details: { fields: Object.keys(b).filter((k) => k !== 'password'), passwordChanged: b.password !== undefined } });
    return dto(n!);
  });
}
