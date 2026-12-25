// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { eq, inArray, sql } from 'drizzle-orm';
import bcrypt from 'bcryptjs';
import { z } from 'zod';
import { config } from '../config.js';
import { db, schema } from '../db/index.js';
import { audit } from '../lib/audit.js';
import { randomToken, sha256 } from '../lib/crypto.js';
import { HttpError, badRequest } from '../lib/errors.js';
import { SESSION_COOKIE } from '../plugins/auth.js';
import { newTotpSecret, totpUri, verifyTotp } from '../services/auth/totp.js';
import { getOidcClient, oidcCookieKey, oidcEnabled, oidcRandom } from '../services/auth/oidc.js';
import { signPayload, verifyPayload } from '../services/auth/hmac.js';

// Compared against when the account does not exist so timing does not reveal valid emails.
const DUMMY_HASH = bcrypt.hashSync('vigilo-dummy-password', 12);
const OIDC_COOKIE = 'vigilo_oidc';

type UserRow = typeof schema.users.$inferSelect;
export const userDto = (u: UserRow) => ({ id: u.id, email: u.email, name: u.name, role: u.role, tenantId: u.tenantId, totpEnabled: u.totpEnabled });

async function startSession(reply: FastifyReply, userId: string) {
  const token = randomToken(32);
  const expiresAt = new Date(Date.now() + config.sessionHours * 3_600_000);
  await db.insert(schema.sessions).values({ id: sha256(token), userId, expiresAt });
  await db.update(schema.users).set({ lastLoginAt: new Date() }).where(eq(schema.users.id, userId));
  reply.setCookie(SESSION_COOKIE, token, { httpOnly: true, sameSite: 'lax', secure: config.cookieSecure, path: '/', expires: expiresAt });
  // Opportunistic cleanup of expired sessions.
  db.delete(schema.sessions).where(sql`${schema.sessions.expiresAt} < now()`).catch(() => {});
}

export default async function routes(root: FastifyInstance) {
  const app = root.withTypeProvider<ZodTypeProvider>();
  app.get('/auth/config', { config: { public: true }, schema: { tags: ['Auth'], summary: 'Public login configuration' } }, async () => ({
    oidcEnabled: oidcEnabled(), aiEnabled: config.ai.enabled, version: '0.1.1',
  }));

  app.post('/auth/login', {
    config: { rateLimit: { max: 10, timeWindow: '1 minute' }, public: true },
    schema: { tags: ['Auth'], summary: 'Log in with email and password (and TOTP when enabled)',
      body: z.object({ email: z.string().min(3).max(320), password: z.string().min(1).max(512), totp: z.string().max(12).optional() }) },
  }, async (req, reply) => {
    const { email, password, totp } = req.body;
    const [user] = await db.select().from(schema.users).where(eq(sql`lower(${schema.users.email})`, email.trim().toLowerCase())).limit(1);
    const ok = await bcrypt.compare(password, user?.passwordHash ?? DUMMY_HASH);
    if (!user || !user.passwordHash || !ok || user.disabled) {
      await audit(req, 'auth.login_failed', { type: 'user', id: user?.id, details: { email: email.slice(0, 200), reason: user?.disabled ? 'disabled' : 'bad_credentials' } });
      throw new HttpError(401, 'Invalid email or password');
    }
    if (user.totpEnabled) {
      if (!totp) return { mfaRequired: true };
      if (!verifyTotp(user.totpSecret, totp)) {
        await audit(req, 'auth.login_failed', { type: 'user', id: user.id, details: { email: user.email, reason: 'bad_totp' } });
        throw new HttpError(401, 'Invalid verification code');
      }
    }
    await startSession(reply, user.id);
    await db.insert(schema.auditLog).values({ userId: user.id, actor: user.email, action: 'auth.login', targetType: 'user', targetId: user.id, ip: req.ip });
    return { user: userDto(user) };
  });

  app.post('/auth/logout', { schema: { tags: ['Auth'], summary: 'End the current session' } }, async (req, reply) => {
    const token = req.cookies?.[SESSION_COOKIE];
    if (token) await db.delete(schema.sessions).where(eq(schema.sessions.id, sha256(token)));
    reply.clearCookie(SESSION_COOKIE, { path: '/' });
    await audit(req, 'auth.logout', { type: 'user', id: req.auth?.user.id });
    return { ok: true };
  });

  app.get('/auth/me', { schema: { tags: ['Auth'], summary: 'Current user and the tenants they can see' } }, async (req) => {
    const a = req.auth!;
    const [u] = await db.select().from(schema.users).where(eq(schema.users.id, a.user.id)).limit(1);
    const ids = a.user.tenantId ? [a.user.tenantId] : null;
    const rows = ids ? await db.select().from(schema.tenants).where(inArray(schema.tenants.id, ids)) : await db.select().from(schema.tenants).orderBy(schema.tenants.name);
    return { user: userDto(u!), tenants: rows.map((t) => ({ id: t.id, name: t.name, slug: t.slug, domain: t.domain })) };
  });

  const sessionOnly = (req: FastifyRequest) => { if (req.auth?.kind !== 'session') throw new HttpError(403, 'Use a browser session for this action'); };

  app.post('/auth/mfa/setup', { schema: { tags: ['Auth'], summary: 'Start TOTP enrolment' } }, async (req) => {
    sessionOnly(req);
    const [u] = await db.select().from(schema.users).where(eq(schema.users.id, req.auth!.user.id)).limit(1);
    if (u!.totpEnabled) throw badRequest('Two-factor authentication is already enabled');
    const secret = newTotpSecret();
    await db.update(schema.users).set({ totpSecret: secret }).where(eq(schema.users.id, u!.id));
    await audit(req, 'auth.mfa_setup', { type: 'user', id: u!.id });
    return { secret, otpauthUrl: totpUri(u!.email, secret) };
  });

  const codeBody = z.object({ code: z.string().min(6).max(12) });
  app.post('/auth/mfa/enable', { schema: { tags: ['Auth'], summary: 'Confirm TOTP enrolment', body: codeBody } }, async (req) => {
    sessionOnly(req);
    const [u] = await db.select().from(schema.users).where(eq(schema.users.id, req.auth!.user.id)).limit(1);
    if (!u!.totpSecret) throw badRequest('Call /auth/mfa/setup first');
    if (!verifyTotp(u!.totpSecret, req.body.code)) throw badRequest('Invalid verification code');
    await db.update(schema.users).set({ totpEnabled: true }).where(eq(schema.users.id, u!.id));
    await audit(req, 'auth.mfa_enable', { type: 'user', id: u!.id });
    return { ok: true };
  });

  app.post('/auth/mfa/disable', { schema: { tags: ['Auth'], summary: 'Disable TOTP', body: codeBody } }, async (req) => {
    sessionOnly(req);
    const [u] = await db.select().from(schema.users).where(eq(schema.users.id, req.auth!.user.id)).limit(1);
    if (!u!.totpEnabled) throw badRequest('Two-factor authentication is not enabled');
    if (!verifyTotp(u!.totpSecret, req.body.code)) throw badRequest('Invalid verification code');
    await db.update(schema.users).set({ totpEnabled: false, totpSecret: null }).where(eq(schema.users.id, u!.id));
    await audit(req, 'auth.mfa_disable', { type: 'user', id: u!.id });
    return { ok: true };
  });

  // ----- OIDC (authorization code + PKCE) -----
  const redirectUri = () => `${config.publicUrl.replace(/\/$/, '')}/api/v1/auth/oidc/callback`;

  app.get('/auth/oidc/login', { config: { public: true }, schema: { tags: ['Auth'], summary: 'Redirect to the OIDC provider' } }, async (_req, reply) => {
    if (!oidcEnabled()) throw new HttpError(404, 'OIDC is not configured');
    const client = await getOidcClient();
    const state = oidcRandom.state(); const nonce = oidcRandom.nonce(); const verifier = oidcRandom.codeVerifier();
    reply.setCookie(OIDC_COOKIE, signPayload(oidcCookieKey(), { state, nonce, verifier, exp: Date.now() + 10 * 60_000 }),
      { httpOnly: true, sameSite: 'lax', secure: config.cookieSecure, path: '/api/v1/auth/oidc', maxAge: 600 });
    const url = client.authorizationUrl({
      scope: 'openid email profile', redirect_uri: redirectUri(), state, nonce,
      code_challenge: oidcRandom.codeChallenge(verifier), code_challenge_method: 'S256',
    });
    return reply.redirect(url);
  });

  app.get('/auth/oidc/callback', { config: { public: true }, schema: { tags: ['Auth'], summary: 'OIDC redirect target' } }, async (req, reply) => {
    if (!oidcEnabled()) throw new HttpError(404, 'OIDC is not configured');
    const saved = verifyPayload<{ state: string; nonce: string; verifier: string; exp: number }>(oidcCookieKey(), req.cookies?.[OIDC_COOKIE]);
    reply.clearCookie(OIDC_COOKIE, { path: '/api/v1/auth/oidc' });
    if (!saved || saved.exp < Date.now()) throw new HttpError(400, 'Login attempt expired, please try again');
    let claims;
    try {
      const client = await getOidcClient();
      const params = client.callbackParams(req.raw.url ?? '/');
      const tokens = await client.callback(redirectUri(), params, { state: saved.state, nonce: saved.nonce, code_verifier: saved.verifier });
      claims = tokens.claims();
    } catch (e) {
      await audit(req, 'auth.login_failed', { details: { method: 'oidc', reason: (e as Error).message.slice(0, 200) } });
      throw new HttpError(401, 'OIDC login failed');
    }
    const email = typeof claims.email === 'string' ? claims.email.toLowerCase() : null;
    if (!email) throw new HttpError(401, 'The identity provider did not return an email address');
    let [user] = await db.select().from(schema.users).where(eq(schema.users.oidcSubject, claims.sub)).limit(1);
    if (!user && claims.email_verified !== false) {
      [user] = await db.select().from(schema.users).where(eq(sql`lower(${schema.users.email})`, email)).limit(1);
      if (user) [user] = await db.update(schema.users).set({ oidcSubject: claims.sub }).where(eq(schema.users.id, user.id)).returning();
    }
    if (!user) {
      [user] = await db.insert(schema.users).values({
        email, name: (typeof claims.name === 'string' && claims.name) || email, role: config.oidc.defaultRole, oidcSubject: claims.sub,
      }).returning();
      await audit(null, 'user.create', { type: 'user', id: user!.id, details: { via: 'oidc', role: user!.role } });
    }
    if (user!.disabled) {
      await audit(req, 'auth.login_failed', { type: 'user', id: user!.id, details: { method: 'oidc', reason: 'disabled' } });
      throw new HttpError(403, 'Account disabled');
    }
    await startSession(reply, user!.id);
    await db.insert(schema.auditLog).values({ userId: user!.id, actor: user!.email, action: 'auth.login', targetType: 'user', targetId: user!.id, details: { method: 'oidc' } as never, ip: req.ip });
    return reply.redirect('/');
  });
}
