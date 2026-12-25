// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { and, desc, eq, gte, sql } from 'drizzle-orm';
import { z } from 'zod';
import { db, schema } from '../db/index.js';
import { audit } from '../lib/audit.js';
import { badRequest, notFound } from '../lib/errors.js';
import { adminOnly } from '../services/auth/guard.js';
import { applyFeedSchedule, triggerFeed } from '../jobs/index.js';
import { pgArray } from '../services/feeds/sqlarray.js';
import { seedFeeds, slugify } from '../services/feeds/index.js';
import { assertPublicUrl } from '../services/auth/ssrf.js';

type F = typeof schema.feeds.$inferSelect;
type V = typeof schema.vulnerabilities.$inferSelect;
const iso = (d: Date | null | undefined) => d?.toISOString() ?? null;

export const feedDto = (f: F) => ({ id: f.id, name: f.name, kind: f.kind, url: f.url, schedule: f.schedule, enabled: f.enabled, status: f.status,
  lastRunAt: iso(f.lastRunAt), lastSuccessAt: iso(f.lastSuccessAt), lastError: f.lastError, itemsLastRun: f.itemsLastRun });

export const vulnDto = (v: V) => ({
  id: v.id, title: v.title, description: v.description, cvss3: v.cvss3, cvss3Vector: v.cvss3Vector, cvss4: v.cvss4, cvss4Vector: v.cvss4Vector,
  epss: v.epss, epssPercentile: v.epssPercentile, kev: v.kev, kevDateAdded: v.kevDateAdded, kevDueDate: v.kevDueDate, kevRansomware: v.kevRansomware,
  exploitAvailable: v.exploitAvailable, exploitRefs: v.exploitRefs, cwes: v.cwes, references: v.references, vendor: v.vendor, product: v.product,
  inNews: v.inNews, publishedAt: iso(v.publishedAt), modifiedAt: iso(v.modifiedAt),
});

const CRON = /^\s*\S+(\s+\S+){4}\s*$/;
const cronField = /^[0-9*/,\-A-Za-z?]+$/;
export const validCron = (s: string) => CRON.test(s) && s.trim().split(/\s+/).every((p) => cronField.test(p));

async function withAffected(req: FastifyRequest, vulns: V[]) {
  if (vulns.length === 0) return [];
  const ids = vulns.map((v) => v.id);
  const scope = req.tenantIds();
  const tenantSql = scope === null ? sql`` : scope.length === 0 ? sql`and false` : sql`and f.tenant_id = any(${pgArray(scope, 'uuid')})`;
  const rows = await db.execute<{ id: string; n: number }>(sql`
    select u.id, count(distinct f.asset_id)::int as n from unnest(${pgArray(ids, 'text')}) as u(id)
    join findings f on (f.vuln_id = u.id or u.id = any(f.cves))
    where f.status in ('new','open','reopened') ${tenantSql} group by u.id`);
  const m = new Map(rows.rows.map((r) => [r.id, r.n]));
  return vulns.map((v) => ({ ...vulnDto(v), affectedAssets: m.get(v.id) ?? 0 }));
}

export default async function routes(root: FastifyInstance) {
  const app = root.withTypeProvider<ZodTypeProvider>();
  const admin = adminOnly;
  const idParam = z.object({ id: z.string().min(1).max(100) });
  await seedFeeds().catch(() => { /* database may not be ready in unit tests */ });

  app.get('/feeds', { schema: { tags: ['Intelligence'], summary: 'List intelligence feeds' } }, async () => {
    const rows = await db.select().from(schema.feeds).orderBy(schema.feeds.kind, schema.feeds.name);
    return rows.map(feedDto);
  });

  app.patch('/feeds/:id', { preHandler: admin, schema: { tags: ['Intelligence'], summary: 'Enable, disable or reschedule a feed', params: idParam,
    body: z.object({ enabled: z.boolean().optional(), schedule: z.string().max(100).optional() }) } }, async (req) => {
    if (req.body.schedule !== undefined && !validCron(req.body.schedule)) throw badRequest('schedule must be a 5 field cron expression');
    const set: Partial<typeof schema.feeds.$inferInsert> = {};
    if (req.body.enabled !== undefined) set.enabled = req.body.enabled;
    if (req.body.schedule !== undefined) set.schedule = req.body.schedule.trim();
    const [f] = Object.keys(set).length ? await db.update(schema.feeds).set(set).where(eq(schema.feeds.id, req.params.id)).returning()
      : await db.select().from(schema.feeds).where(eq(schema.feeds.id, req.params.id)).limit(1);
    if (!f) throw notFound('Feed');
    await applyFeedSchedule(f.id);
    await audit(req, 'feed.update', { type: 'feed', id: f.id, details: req.body });
    return feedDto(f);
  });

  app.post('/feeds/:id/run', { preHandler: admin, schema: { tags: ['Intelligence'], summary: 'Queue a feed run now', params: idParam } }, async (req) => {
    const [f] = await db.select({ id: schema.feeds.id }).from(schema.feeds).where(eq(schema.feeds.id, req.params.id)).limit(1);
    if (!f) throw notFound('Feed');
    await triggerFeed(f.id);
    await audit(req, 'feed.run', { type: 'feed', id: f.id });
    return { queued: true };
  });

  app.post('/feeds/rss', { preHandler: admin, schema: { tags: ['Intelligence'], summary: 'Add an RSS or Atom source',
    body: z.object({ name: z.string().min(1).max(100), url: z.string().url().max(2000) }) } }, async (req, reply) => {
    try { await assertPublicUrl(req.body.url); } catch (e) { throw badRequest((e as Error).message); }
    let id = `rss:${slugify(req.body.name)}`;
    const [dup] = await db.select({ id: schema.feeds.id }).from(schema.feeds).where(eq(schema.feeds.id, id)).limit(1);
    if (dup) id = `${id}-${Date.now().toString(36)}`;
    const [f] = await db.insert(schema.feeds).values({ id, name: req.body.name, kind: 'rss', url: req.body.url, schedule: '15 */3 * * *' }).returning();
    await applyFeedSchedule(f!.id);
    await audit(req, 'feed.create', { type: 'feed', id, details: { url: req.body.url } });
    reply.status(201);
    return feedDto(f!);
  });

  app.delete('/feeds/:id', { preHandler: admin, schema: { tags: ['Intelligence'], summary: 'Remove an RSS source', params: idParam } }, async (req) => {
    const [f] = await db.select().from(schema.feeds).where(eq(schema.feeds.id, req.params.id)).limit(1);
    if (!f) throw notFound('Feed');
    if (f.kind !== 'rss') throw badRequest('Only RSS sources can be removed');
    await db.delete(schema.feeds).where(eq(schema.feeds.id, f.id));
    await applyFeedSchedule(f.id);
    await audit(req, 'feed.delete', { type: 'feed', id: f.id });
    return { ok: true };
  });

  app.get('/emerging', { schema: { tags: ['Intelligence'], summary: 'Emerging threats: new KEV entries, high EPSS, news and new CVEs' } }, async (req) => {
    const v = schema.vulnerabilities;
    const day = 86_400_000;
    const [kevAdded, highEpss, newCves, news] = await Promise.all([
      db.select().from(v).where(and(eq(v.kev, true), gte(v.kevDateAdded, new Date(Date.now() - 30 * day).toISOString().slice(0, 10)))).orderBy(desc(v.kevDateAdded), v.id).limit(25),
      db.select().from(v).where(gte(v.epss, 0.5)).orderBy(desc(v.epss), v.id).limit(25),
      db.select().from(v).where(gte(v.publishedAt, new Date(Date.now() - 14 * day))).orderBy(desc(v.publishedAt)).limit(25),
      db.select({ id: schema.newsItems.id, title: schema.newsItems.title, url: schema.newsItems.url, publishedAt: schema.newsItems.publishedAt, cves: schema.newsItems.cves, feedName: schema.feeds.name })
        .from(schema.newsItems).innerJoin(schema.feeds, eq(schema.feeds.id, schema.newsItems.feedId))
        .orderBy(sql`${schema.newsItems.publishedAt} desc nulls last`).limit(25),
    ]);
    return {
      kevAdded: await withAffected(req, kevAdded), highEpss: await withAffected(req, highEpss), newCves: await withAffected(req, newCves),
      news: news.map((n) => ({ ...n, publishedAt: iso(n.publishedAt) })),
    };
  });
}
