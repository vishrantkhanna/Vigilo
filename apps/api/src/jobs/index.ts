// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { PgBoss } from 'pg-boss';
import type { FastifyBaseLogger } from 'fastify';
import { sql } from 'drizzle-orm';
import { config } from '../config.js';
import { db, schema } from '../db/index.js';
import { enrichIds, runFeed, seedFeeds } from '../services/feeds/index.js';
import { emit } from '../services/notify.js';
import { expireAcceptances, recomputeRisk, snapshotExposure } from '../services/risk.js';
import { syncAllTickets } from '../services/ticketing/sync.js';

let boss: PgBoss | null = null;
let logger: FastifyBaseLogger | null = null;
const created = new Set<string>();

export const feedQueue = (id: string) => `feed.${id.replace(/[^A-Za-z0-9_./-]/g, '-')}`;
export const jobsRunning = () => boss !== null;

async function ensureQueue(name: string) {
  if (!boss || created.has(name)) return;
  await boss.createQueue(name);
  created.add(name);
}

async function safe(name: string, fn: () => Promise<unknown>) {
  try { await fn(); } catch (e) { logger?.error({ err: e }, `job ${name} failed`); }
}

/** Newly overdue findings (due yesterday, still open) per tenant. */
export async function checkSla(): Promise<number> {
  const rows = await db.execute<{ tenant_id: string; severity: string; n: number }>(sql`
    select tenant_id, severity, count(*)::int as n from findings
    where status in ('new','open','reopened') and due_date = current_date - 1
    group by tenant_id, severity`);
  const byTenant = new Map<string, Record<string, number>>();
  for (const r of rows.rows) {
    const m = byTenant.get(r.tenant_id) ?? {};
    m[r.severity] = r.n; byTenant.set(r.tenant_id, m);
  }
  for (const [tenantId, counts] of byTenant) {
    await emit('sla.breached', tenantId, { newlyOverdue: Object.values(counts).reduce((a, b) => a + b, 0), ...counts });
  }
  return byTenant.size;
}

async function registerFeed(feed: { id: string; schedule: string; enabled: boolean }) {
  if (!boss) return;
  const q = feedQueue(feed.id);
  await ensureQueue(q);
  await boss.work(q, async () => { await safe(q, () => runFeed(feed.id)); });
  await boss.unschedule(q).catch(() => {});
  if (feed.enabled && config.feedsEnabled) await boss.schedule(q, feed.schedule, {}, { tz: 'UTC' });
}

/** Called after a feed row is created or its schedule/enabled flag changes. */
export async function applyFeedSchedule(id: string): Promise<void> {
  if (!boss) return;
  try {
    const [f] = await db.select().from(schema.feeds).where(sql`${schema.feeds.id} = ${id}`).limit(1);
    if (!f) { await boss.unschedule(feedQueue(id)).catch(() => {}); return; }
    const q = feedQueue(id);
    await ensureQueue(q);
    if (!workers.has(q)) { await boss.work(q, async () => { await safe(q, () => runFeed(id)); }); workers.add(q); }
    await boss.unschedule(q).catch(() => {});
    if (f.enabled && config.feedsEnabled) await boss.schedule(q, f.schedule, {}, { tz: 'UTC' });
  } catch (e) { logger?.error({ err: e }, 'failed to apply feed schedule'); }
}
const workers = new Set<string>();

/** Queue a manual feed run. Falls back to running in-process when jobs are not started. */
export async function triggerFeed(id: string): Promise<void> {
  if (boss) {
    const q = feedQueue(id);
    await ensureQueue(q);
    if (!workers.has(q)) { await boss.work(q, async () => { await safe(q, () => runFeed(id)); }); workers.add(q); }
    await boss.send(q, { manual: true });
    return;
  }
  void runFeed(id);
}

export async function enqueueEnrich(ids: string[]): Promise<void> {
  if (!boss) return;
  await boss.send('enrich', { ids: ids.slice(0, 200) });
}

export async function startJobs(log: FastifyBaseLogger): Promise<void> {
  logger = log;
  try {
    await seedFeeds();
    // Job state is short-lived and every schedule is recreated below, so the
// pg-boss 10 schema (which pg-boss 12 cannot migrate) is simply dropped.
    await db.execute(sql`drop schema if exists pgboss cascade`);
    const b = new PgBoss({ connectionString: config.databaseUrl, schema: 'vigilo_jobs', max: 5 });
    b.on('error', (e) => log.error({ err: e }, 'pg-boss error'));
    await b.start();
    boss = b;

    for (const q of ['enrich', 'risk.recompute', 'exposure.snapshot', 'acceptances.expire', 'sla.check', 'tickets.sync']) await ensureQueue(q);

    await b.work<{ ids?: string[] }>('enrich', async (jobs) => {
      for (const j of jobs) await safe('enrich', async () => {
        const changed = await enrichIds(j.data.ids ?? []);
        if (changed.length) await recomputeRisk({ vulnIds: changed });
      });
    });
    await b.work('risk.recompute', async () => { await safe('risk.recompute', () => recomputeRisk({})); });
    await b.work('exposure.snapshot', async () => { await safe('exposure.snapshot', () => snapshotExposure()); });
    await b.work('acceptances.expire', async () => { await safe('acceptances.expire', () => expireAcceptances()); });
    await b.work('sla.check', async () => { await safe('sla.check', () => checkSla()); });
    await b.work('tickets.sync', async () => { await safe('tickets.sync', () => syncAllTickets()); });

    await b.schedule('risk.recompute', '0 * * * *', {}, { tz: 'UTC' });
    await b.schedule('exposure.snapshot', '15 0 * * *', {}, { tz: 'UTC' });
    await b.schedule('acceptances.expire', '*/15 * * * *', {}, { tz: 'UTC' });
    await b.schedule('sla.check', '5 6 * * *', {}, { tz: 'UTC' });
    await b.schedule('tickets.sync', '*/30 * * * *', {}, { tz: 'UTC' });
    await b.send('exposure.snapshot', {});

    const feeds = await db.select().from(schema.feeds);
    for (const f of feeds) {
      await safe(`register ${f.id}`, async () => {
        await ensureQueue(feedQueue(f.id));
        workers.add(feedQueue(f.id));
        await registerFeed(f);
      });
    }
    // First start: run every enabled feed that has never run, so a fresh install fills Emerging Threats quickly.
    if (config.feedsEnabled) {
      for (const f of feeds) if (f.enabled && f.status === 'never') await safe(`first run ${f.id}`, async () => { await b.send(feedQueue(f.id), { firstRun: true }); });
    }
    log.info(`Jobs started (${feeds.length} feeds${config.feedsEnabled ? '' : ', schedules disabled'})`);
  } catch (e) {
    log.error({ err: e }, 'Failed to start background jobs; continuing without them');
    if (boss) { await boss.stop({ graceful: false }).catch(() => {}); boss = null; }
  }
}

export async function stopJobs(): Promise<void> {
  if (boss) { await boss.stop({ graceful: true, timeout: 5000 }).catch(() => {}); boss = null; }
}
