// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { eq, sql } from 'drizzle-orm';
import { db, schema } from '../../db/index.js';
import { emit } from '../notify.js';
import { recomputeRisk } from '../risk.js';
import { runCvelist, runEpss, runGhsa, runKev, runNvd, runOsv, runRss, type RunResult } from './runners.js';

export { enrichIds } from './runners.js';

export const BUILTIN_FEEDS = [
  { id: 'nvd', name: 'NVD API 2.0', url: 'https://services.nvd.nist.gov/rest/json/cves/2.0', schedule: '0 */2 * * *', kind: 'builtin' },
  { id: 'cvelist', name: 'CVE List V5 Deltas', url: 'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json', schedule: '20 * * * *', kind: 'builtin' },
  { id: 'kev', name: 'CISA KEV', url: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', schedule: '40 */6 * * *', kind: 'builtin' },
  { id: 'epss', name: 'FIRST EPSS', url: 'https://api.first.org/data/v1/epss', schedule: '30 4 * * *', kind: 'builtin' },
  { id: 'osv', name: 'OSV', url: 'https://api.osv.dev/v1', schedule: '50 */6 * * *', kind: 'builtin' },
  { id: 'ghsa', name: 'GitHub Security Advisories', url: 'https://api.github.com/advisories', schedule: '10 */6 * * *', kind: 'builtin' },
  { id: 'rss:cisa-advisories', name: 'CISA Advisories', url: 'https://www.cisa.gov/cybersecurity-advisories/all.xml', schedule: '5 */3 * * *', kind: 'rss' },
  { id: 'rss:bleepingcomputer', name: 'BleepingComputer', url: 'https://www.bleepingcomputer.com/feed/', schedule: '25 */3 * * *', kind: 'rss' },
] as const;

/** Upsert the builtin feed rows. Keeps user changes to enabled and schedule. */
export async function seedFeeds(): Promise<void> {
  const [seeded] = await db.select().from(schema.settings).where(eq(schema.settings.key, 'feeds.rss_seeded')).limit(1);
  for (const f of BUILTIN_FEEDS) {
    if (f.kind === 'rss') {
      // Default RSS sources are seeded once so an admin can delete them for good.
      if (seeded) continue;
      await db.insert(schema.feeds).values({ id: f.id, name: f.name, kind: f.kind, url: f.url, schedule: f.schedule }).onConflictDoNothing();
      continue;
    }
    await db.insert(schema.feeds).values({ id: f.id, name: f.name, kind: f.kind, url: f.url, schedule: f.schedule })
      .onConflictDoUpdate({ target: schema.feeds.id, set: { name: f.name, kind: f.kind, url: f.url } });
  }
  if (!seeded) await db.insert(schema.settings).values({ key: 'feeds.rss_seeded', value: true as never }).onConflictDoNothing();
  // A crash mid-run leaves status "running"; reset it.
  await db.update(schema.feeds).set({ status: 'error', lastError: 'Interrupted by restart' }).where(eq(schema.feeds.status, 'running'));
}

export function slugify(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40) || 'feed';
}

async function dispatch(feed: typeof schema.feeds.$inferSelect): Promise<RunResult> {
  if (feed.kind === 'rss') return runRss(feed);
  switch (feed.id) {
    case 'kev': return runKev();
    case 'epss': return runEpss();
    case 'nvd': return runNvd(feed);
    case 'cvelist': return runCvelist(feed);
    case 'ghsa': return runGhsa();
    case 'osv': return runOsv();
    default: throw new Error(`Unknown feed ${feed.id}`);
  }
}

/** Run one feed, recording status. Never throws. Returns true on success. */
export async function runFeed(id: string): Promise<boolean> {
  const [feed] = await db.select().from(schema.feeds).where(eq(schema.feeds.id, id)).limit(1);
  if (!feed) return false;
  await db.update(schema.feeds).set({ status: 'running', lastRunAt: new Date() }).where(eq(schema.feeds.id, id));
  try {
    const r = await dispatch(feed);
    await db.update(schema.feeds).set({
      status: 'ok', lastSuccessAt: new Date(), lastError: null, itemsLastRun: r.items,
      ...(r.cursor !== undefined ? { cursor: r.cursor as never } : {}),
    }).where(eq(schema.feeds.id, id));
    if (r.changedIds.length) {
      try { await recomputeRisk({ vulnIds: [...new Set(r.changedIds)] }); } catch (e) { console.error(`[feeds] recompute after ${id}: ${(e as Error).message}`); }
    }
    return true;
  } catch (e) {
    const msg = ((e as Error).message ?? String(e)).slice(0, 500);
    await db.update(schema.feeds).set({ status: 'error', lastError: msg }).where(eq(schema.feeds.id, id));
    await emit('feed.failed', null, { feed: feed.name, feedId: id, error: msg });
    return false;
  }
}

export async function countVulns(): Promise<number> {
  const [r] = await db.execute<{ n: number }>(sql`select count(*)::int as n from vulnerabilities`).then((x) => x.rows);
  return r?.n ?? 0;
}
