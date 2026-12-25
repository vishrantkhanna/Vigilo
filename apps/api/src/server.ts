// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import Fastify, { type FastifyInstance } from 'fastify';
import cookie from '@fastify/cookie';
import cors from '@fastify/cors';
import multipart from '@fastify/multipart';
import rateLimit from '@fastify/rate-limit';
import swagger from '@fastify/swagger';
import swaggerUi from '@fastify/swagger-ui';
import fastifyStatic from '@fastify/static';
import { serializerCompiler, validatorCompiler, jsonSchemaTransform, type ZodTypeProvider } from 'fastify-type-provider-zod';
import { ZodError } from 'zod';
import fs from 'node:fs';
import path from 'node:path';
import { config } from './config.js';
import authPlugin from './plugins/auth.js';
import { HttpError } from './lib/errors.js';
import { pool } from './db/index.js';

import authRoutes from './routes/auth.js';
import userRoutes from './routes/users.js';
import tenantRoutes from './routes/tenants.js';
import apiKeyRoutes from './routes/apiKeys.js';
import assetRoutes from './routes/assets.js';
import findingRoutes from './routes/findings.js';
import vulnRoutes from './routes/vulns.js';
import importRoutes from './routes/imports.js';
import fixGroupRoutes from './routes/fixGroups.js';
import projectRoutes from './routes/projects.js';
import acceptanceRoutes from './routes/acceptances.js';
import slaRoutes from './routes/sla.js';
import dashboardRoutes from './routes/dashboard.js';
import searchRoutes from './routes/search.js';
import auditRoutes from './routes/audit.js';
import exportRoutes from './routes/export.js';
import intelRoutes from './routes/intel.js';
import ticketRoutes from './routes/tickets.js';
import notificationRoutes from './routes/notifications.js';
import reportRoutes from './routes/reports.js';
import aiRoutes from './routes/ai.js';

export const ROUTE_MODULES = [
  authRoutes, userRoutes, tenantRoutes, apiKeyRoutes, assetRoutes, findingRoutes, vulnRoutes, importRoutes,
  fixGroupRoutes, projectRoutes, acceptanceRoutes, slaRoutes, dashboardRoutes, searchRoutes, auditRoutes,
  exportRoutes, intelRoutes, ticketRoutes, notificationRoutes, reportRoutes, aiRoutes,
];

export async function buildServer(opts: { logger?: boolean } = {}): Promise<FastifyInstance> {
  const app = Fastify({
    logger: opts.logger === false ? false : { level: config.logLevel },
    bodyLimit: 50 * 1024 * 1024,
    trustProxy: true,
  }).withTypeProvider<ZodTypeProvider>();
  app.setValidatorCompiler(validatorCompiler);
  app.setSerializerCompiler(serializerCompiler);
  // Accept an empty body with content-type json (browsers do this on action POST and DELETE calls).
  app.addContentTypeParser('application/json', { parseAs: 'string' }, (_req, body, done) => {
    if (!body) return done(null, undefined);
    try { done(null, JSON.parse(body as string)); } catch { const e = new Error('Invalid JSON body') as Error & { statusCode: number }; e.statusCode = 400; done(e, undefined); }
  });

  await app.register(cookie);
  await app.register(cors, { origin: false });
  await app.register(multipart, { limits: { fileSize: 200 * 1024 * 1024, files: 1 } });
  await app.register(rateLimit, {
    max: config.rateLimitPerMinute,
    timeWindow: '1 minute',
    keyGenerator: (req) => (req.headers.authorization ? 'k:' + req.headers.authorization.slice(-16) : 'ip:' + req.ip),
  });
  await app.register(swagger, {
    openapi: {
      info: { title: 'VIGILO API', version: '1.0.0', description: 'VIGILO vulnerability management REST API', license: { name: 'AGPL-3.0' } },
      components: { securitySchemes: { apiKey: { type: 'http', scheme: 'bearer' } } },
      security: [{ apiKey: [] }],
    },
    transform: jsonSchemaTransform,
  });
  await app.register(swaggerUi, { routePrefix: '/api/docs' });
  await app.register(authPlugin);

  app.setErrorHandler((err, req, reply) => {
    if (err instanceof ZodError) return reply.status(400).send({ error: 'Validation failed', issues: err.issues });
    const e = err as { validation?: unknown; statusCode?: number; message: string };
    if (e.validation) return reply.status(400).send({ error: 'Validation failed', details: e.validation });
    const status = err instanceof HttpError ? err.statusCode : e.statusCode && e.statusCode < 600 ? e.statusCode : 500;
    if (status >= 500) req.log.error(err);
    return reply.status(status).send({ error: status >= 500 ? 'Internal server error' : e.message });
  });

  app.get('/api/health', { config: { public: true }, schema: { hide: true }, logLevel: 'warn' }, async () => {
    await pool.query('select 1');
    return { status: 'ok', version: '1.0.0' };
  });
  app.get('/api/openapi.json', { config: { public: true }, schema: { hide: true } }, async () => app.swagger());

  await app.register(async (api) => {
    for (const m of ROUTE_MODULES) await api.register(m);
  }, { prefix: '/api/v1' });

  if (config.webDist && fs.existsSync(path.join(config.webDist, 'index.html'))) {
    await app.register(fastifyStatic, { root: path.resolve(config.webDist), wildcard: false });
    app.setNotFoundHandler((req, reply) => {
      if (req.url.startsWith('/api/') || req.method !== 'GET') return reply.status(404).send({ error: 'Not found' });
      return reply.sendFile('index.html');
    });
  }

  // Security headers for every response.
  app.addHook('onSend', async (_req, reply) => {
    reply.header('X-Content-Type-Options', 'nosniff');
    reply.header('X-Frame-Options', 'DENY');
    reply.header('Referrer-Policy', 'same-origin');
    reply.header('Content-Security-Policy',
      "default-src 'self'; img-src 'self' data: blob: https:; style-src 'self' 'unsafe-inline'; script-src 'self'; worker-src 'self' blob:; connect-src 'self' https:; frame-ancestors 'none'");
  });
  return app;
}
