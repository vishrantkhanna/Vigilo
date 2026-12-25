// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import fp from 'fastify-plugin';
import { and, eq, gt } from 'drizzle-orm';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { Role } from '@vigilo/shared';
import { db, schema } from '../db/index.js';
import { sha256 } from '../lib/crypto.js';
import type { AuthContext, AuthUser } from '../lib/types.js';
import { HttpError } from '../lib/errors.js';

export const SESSION_COOKIE = 'vigilo_session';
export const CSRF_HEADER = 'x-vigilo-csrf';

const ROLE_SCOPES: Record<Role, string[]> = {
  admin: ['read', 'write', 'import', 'admin'],
  analyst: ['read', 'write', 'import'],
  viewer: ['read'],
  tenant_viewer: ['read'],
};

function toUser(u: typeof schema.users.$inferSelect): AuthUser {
  return { id: u.id, email: u.email, name: u.name, role: u.role, tenantId: u.tenantId };
}

async function fromSession(token: string): Promise<AuthContext | null> {
  const rows = await db.select({ s: schema.sessions, u: schema.users })
    .from(schema.sessions).innerJoin(schema.users, eq(schema.users.id, schema.sessions.userId))
    .where(and(eq(schema.sessions.id, sha256(token)), gt(schema.sessions.expiresAt, new Date())))
    .limit(1);
  const r = rows[0];
  if (!r || r.s.mfaPending || r.u.disabled) return null;
  return { kind: 'session', user: toUser(r.u), scopes: new Set(ROLE_SCOPES[r.u.role]) };
}

async function fromApiKey(key: string): Promise<AuthContext | null> {
  const rows = await db.select({ k: schema.apiKeys, u: schema.users })
    .from(schema.apiKeys).innerJoin(schema.users, eq(schema.users.id, schema.apiKeys.userId))
    .where(eq(schema.apiKeys.keyHash, sha256(key))).limit(1);
  const r = rows[0];
  if (!r || r.k.revoked || r.u.disabled) return null;
  if (r.k.expiresAt && r.k.expiresAt < new Date()) return null;
  // Key scopes can never exceed the owner's role.
  const allowed = new Set(ROLE_SCOPES[r.u.role]);
  const scopes = new Set(r.k.scopes.filter((s) => allowed.has(s)));
  db.update(schema.apiKeys).set({ lastUsedAt: new Date() }).where(eq(schema.apiKeys.id, r.k.id)).catch(() => {});
  return { kind: 'apikey', user: toUser(r.u), scopes, apiKeyPrefix: r.k.prefix };
}

export default fp(async (app) => {
  app.decorateRequest('auth', undefined);
  app.decorateRequest('tenantIds', function (this: FastifyRequest) {
    const a = this.auth;
    if (!a) return [];
    if (a.user.tenantId) return [a.user.tenantId];
    const h = this.headers['x-tenant-id'];
    const narrow = typeof h === 'string' && /^[0-9a-f-]{36}$/i.test(h) ? h : null;
    return narrow ? [narrow] : null;
  });

  app.addHook('onRequest', async (req) => {
    const authz = req.headers.authorization;
    if (authz?.startsWith('Bearer ')) {
      req.auth = (await fromApiKey(authz.slice(7).trim())) ?? undefined;
      return;
    }
    const token = req.cookies?.[SESSION_COOKIE];
    if (token) {
      req.auth = (await fromSession(token)) ?? undefined;
      // CSRF: cookie-authenticated state changes must carry a custom header (blocked cross-site by CORS).
      if (req.auth && !['GET', 'HEAD', 'OPTIONS'].includes(req.method) && req.headers[CSRF_HEADER] !== '1') {
        throw new HttpError(403, 'Missing CSRF header');
      }
    }
  });

  // Every /api route requires auth unless config.public is set.
  app.addHook('preHandler', async (req) => {
    if (!req.url.startsWith('/api/')) return;
    // Swagger UI and its assets are public, like /api/openapi.json.
    if (req.url === '/api/docs' || req.url.startsWith('/api/docs/')) return;
    if (req.routeOptions.config?.public) return;
    if (!req.auth) throw new HttpError(401, 'Authentication required');
  });
}, { name: 'vigilo-auth', dependencies: ['@fastify/cookie'] });

/** preHandler: require one of the scopes (read, write, import, admin). */
export function requireScope(scope: 'read' | 'write' | 'import' | 'admin') {
  return async (req: FastifyRequest, _reply: FastifyReply) => {
    if (!req.auth) throw new HttpError(401, 'Authentication required');
    if (!req.auth.scopes.has(scope)) throw new HttpError(403, `Requires ${scope} permission`);
  };
}

export function requireRole(...roles: Role[]) {
  return async (req: FastifyRequest) => {
    if (!req.auth) throw new HttpError(401, 'Authentication required');
    if (!roles.includes(req.auth.user.role)) throw new HttpError(403, 'Insufficient role');
  };
}
