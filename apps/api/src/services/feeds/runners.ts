// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { and, eq, inArray, like, not, sql, gte, isNotNull } from 'drizzle-orm';
import { config } from '../../config.js';
import { db, schema } from '../../db/index.js';
import { emit } from '../notify.js';
import { assertPublicUrl } from '../auth/ssrf.js';
import {
  parseCveV5, parseDeltaLog, parseEpss, parseFeedXml, parseGhsa, parseKev, parseNvd, summarizeOsv,
  type OsvVuln, type VulnPatch,
} from './parsers.js';
import { existingIds, upsertVuln } from './store.js';

type Feed = typeof schema.feeds.$inferSelect;
export interface RunResult { items: number; changedIds: string[]; cursor?: unknown; }
const v = schema.vulnerabilities;

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const DAY = 86_400_000;

export async function fetchJson(url: string, headers: Record<string, string> = {}, timeoutMs = 60_000, init: RequestInit = {}): Promise<unknown> {
  const res = await fetch(url, { ...init, headers: { 'user-agent': 'VIGILO', accept: 'application/json', ...headers, ...(init.headers as Record<string, string> | undefined) }, signal: AbortSignal.timeout(timeoutMs) });
  if (!res.ok) throw new Error(`HTTP ${res.status} from ${new URL(url).host}`);
  return res.json();
}
async function fetchText(url: string, timeoutMs = 60_000): Promise<string> {
  const res = await fetch(url, { headers: { 'user-agent': 'VIGILO', accept: 'application/rss+xml, application/atom+xml, application/xml, text/xml, */*' }, signal: AbortSignal.timeout(timeoutMs) });
  if (!res.ok) throw new Error(`HTTP ${res.status} from ${new URL(url).host}`);
  return res.text();
}

// ---------- KEV ----------
export const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
export async function runKev(): Promise<RunResult> {
  const patches = parseKev(await fetchJson(KEV_URL));
  if (patches.length === 0) throw new Error('KEV catalogue was empty or malformed');
  const [{ n: before }] = await db.select({ n: sql<number>`count(*)::int` }).from(v).where(eq(v.kev, true));
  const prev = await db.select({ id: v.id, kev: v.kev, due: v.kevDueDate }).from(v).where(inArray(v.id, patches.map((p) => p.id)));
  const prevMap = new Map(prev.map((r) => [r.id, r]));
  const changed: string[] = [];
  for (const p of patches) {
    const old = prevMap.get(p.id);
    await upsertVuln(p, 'kev');
    if (old && (!old.kev || old.due !== p.kevDueDate)) changed.push(p.id);
  }
  // Alert on newly listed KEV entries that have open findings (skipped on the very first load).
  const fresh = changed.filter((id) => !prevMap.get(id)?.kev);
  if (before > 0 && fresh.length) {
    const rows = await db.select({ tenantId: schema.findings.tenantId, vulnId: schema.findings.vulnId, n: sql<number>`count(*)::int` })
      .from(schema.findings).where(and(inArray(schema.findings.vulnId, fresh), inArray(schema.findings.status, ['new', 'open', 'reopened'])))
      .groupBy(schema.findings.tenantId, schema.findings.vulnId);
    for (const r of rows) await emit('finding.kev', r.tenantId, { cve: r.vulnId, openFindings: r.n });
  }
  return { items: patches.length, changedIds: changed };
}

// ---------- EPSS ----------
export const EPSS_URL = 'https://api.first.org/data/v1/epss';
export async function runEpss(): Promise<RunResult> {
  const rows = await db.select({ id: v.id, epss: v.epss }).from(v).where(like(v.id, 'CVE-%'));
  const old = new Map(rows.map((r) => [r.id, r.epss]));
  const ids = rows.map((r) => r.id);
  let items = 0; const changed: string[] = [];
  for (let i = 0; i < ids.length; i += 100) {
    const batch = ids.slice(i, i + 100);
    const parsed = parseEpss(await fetchJson(`${EPSS_URL}?cve=${batch.join(',')}`, {}, 30_000));
    for (const r of parsed) {
      await db.update(v).set({ epss: r.epss, epssPercentile: r.percentile, updatedAt: new Date() }).where(eq(v.id, r.id));
      items++;
      const o = old.get(r.id);
      if (o == null || Math.abs(o - r.epss) >= 0.0005) changed.push(r.id);
    }
  }
  return { items, changedIds: changed };
}

// ---------- NVD ----------
export const NVD_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const nvdHeaders = (): Record<string, string> => (config.nvdApiKey ? { apiKey: config.nvdApiKey } : {});
const nvdDelay = () => (config.nvdApiKey ? 700 : 6000);

async function nvdUpsert(patches: VulnPatch[], publishedSince: Date | null): Promise<string[]> {
  const exist = await existingIds(patches.map((p) => p.id));
  const changed: string[] = [];
  for (const p of patches) {
    const isNew = !exist.has(p.id);
    if (isNew && !(publishedSince && p.publishedAt && p.publishedAt >= publishedSince)) continue;
    await upsertVuln(p, 'nvd');
    if (!isNew) changed.push(p.id);
  }
  return changed;
}

export async function runNvd(feed: Feed): Promise<RunResult> {
  const cur = (feed.cursor ?? {}) as { lastMod?: string };
  const now = new Date();
  let start = cur.lastMod ? new Date(cur.lastMod) : new Date(now.getTime() - 3 * DAY);
  if (Number.isNaN(start.getTime())) start = new Date(now.getTime() - 3 * DAY);
  let items = 0; const changed = new Set<string>();
  let windows = 0;
  let lastEnd = start;
  while (start < now && windows < 3) {
    const end = new Date(Math.min(now.getTime(), start.getTime() + 120 * DAY));
    let idx = 0;
    for (;;) {
      const q = new URLSearchParams({ lastModStartDate: start.toISOString(), lastModEndDate: end.toISOString(), resultsPerPage: '2000', startIndex: String(idx) });
      const { patches, total } = parseNvd(await fetchJson(`${NVD_URL}?${q}`, nvdHeaders(), 120_000));
      items += patches.length;
      for (const id of await nvdUpsert(patches, new Date(start.getTime()))) changed.add(id);
      idx += 2000;
      if (idx >= total || patches.length === 0) break;
      await sleep(nvdDelay());
    }
    lastEnd = end; start = end; windows++;
    if (start < now) await sleep(nvdDelay());
  }
  return { items, changedIds: [...changed], cursor: { lastMod: lastEnd.toISOString() } };
}

/** Enrich specific CVE ids from NVD (cveId param) and EPSS. Never throws. */
export async function enrichIds(ids: string[]): Promise<string[]> {
  const cves = [...new Set(ids.filter((i) => /^CVE-\d{4}-\d+$/i.test(i)).map((i) => i.toUpperCase()))].slice(0, 100);
  const changed = new Set<string>();
  for (const id of cves) {
    try {
      const { patches } = parseNvd(await fetchJson(`${NVD_URL}?cveId=${id}`, nvdHeaders(), 30_000));
      for (const p of patches) { await upsertVuln(p, 'nvd'); changed.add(p.id); }
    } catch (e) { console.error(`[enrich] NVD ${id}: ${(e as Error).message}`); }
    await sleep(nvdDelay());
  }
  for (let i = 0; i < cves.length; i += 100) {
    try {
      const parsed = parseEpss(await fetchJson(`${EPSS_URL}?cve=${cves.slice(i, i + 100).join(',')}`, {}, 30_000));
      for (const r of parsed) { await db.update(v).set({ epss: r.epss, epssPercentile: r.percentile, updatedAt: new Date() }).where(eq(v.id, r.id)); changed.add(r.id); }
    } catch (e) { console.error(`[enrich] EPSS: ${(e as Error).message}`); }
  }
  return [...changed];
}

// ---------- CVE List V5 ----------
export const CVELIST_DELTA_URL = 'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json';
export async function runCvelist(feed: Feed): Promise<RunResult> {
  const cur = (feed.cursor ?? {}) as { fetchTime?: string };
  const { entries, latest } = parseDeltaLog(await fetchJson(CVELIST_DELTA_URL, {}, 60_000), cur.fetchTime ?? null);
  const byId = new Map<string, (typeof entries)[number]>();
  for (const e of entries) if (!byId.has(e.cveId)) byId.set(e.cveId, e);
  const exist = await existingIds([...byId.keys()]);
  const wanted = [...byId.values()].filter((e) => exist.has(e.cveId) || e.kind === 'new').slice(0, 300);
  const cutoff = new Date(Date.now() - 14 * DAY);
  let items = 0; const changed: string[] = [];
  const queue = [...wanted];
  async function worker() {
    for (let e = queue.shift(); e; e = queue.shift()) {
      if (!/^https:\/\/(raw\.githubusercontent\.com|github\.com)\/CVEProject\//.test(e.githubLink)) continue;
      try {
        const p = parseCveV5(await fetchJson(e.githubLink.replace('github.com/CVEProject/cvelistV5/blob/', 'raw.githubusercontent.com/CVEProject/cvelistV5/'), {}, 30_000));
        if (!p) continue;
        const known = exist.has(p.id);
        if (!known && !(p.publishedAt && p.publishedAt >= cutoff)) continue;
        await upsertVuln(p, 'cvelist'); items++;
        if (known) changed.push(p.id);
      } catch (err) { console.error(`[cvelist] ${e.cveId}: ${(err as Error).message}`); }
    }
  }
  await Promise.all([worker(), worker(), worker(), worker()]);
  return { items, changedIds: changed, cursor: { fetchTime: latest ?? cur.fetchTime } };
}

// ---------- GHSA ----------
export const GHSA_URL = 'https://api.github.com/advisories?per_page=100&sort=updated&direction=desc';
export async function runGhsa(): Promise<RunResult> {
  const headers: Record<string, string> = { accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' };
  if (config.githubToken) headers.authorization = `Bearer ${config.githubToken}`;
  const parsed = parseGhsa(await fetchJson(GHSA_URL, headers, 30_000));
  const exist = await existingIds(parsed.map((p) => p.patch.id));
  const changed: string[] = [];
  for (const { patch } of parsed) {
    if (!exist.has(patch.id)) continue;
    // Advisory text is secondary to NVD: keep existing title and description.
    await upsertVuln({ ...patch, title: undefined, description: undefined, publishedAt: undefined }, 'ghsa');
    changed.push(patch.id);
  }
  return { items: changed.length, changedIds: changed };
}

// ---------- OSV ----------
export const OSV_API = 'https://api.osv.dev/v1';
export async function runOsv(): Promise<RunResult> {
  const rows = await db.select({ id: v.id }).from(v).where(and(not(like(v.id, 'CVE-%')), sql`${v.id} ~ '^(GHSA|PYSEC|RUSTSEC|GO|OSV|MAL|DSA|USN|RHSA|ALSA|RLSA)-' or ${v.sources} && array['osv']`));
  const changed: string[] = []; let items = 0;
  for (const r of rows.slice(0, 500)) {
    try {
      const o = (await fetchJson(`${OSV_API}/vulns/${encodeURIComponent(r.id)}`, {}, 20_000)) as OsvVuln;
      const s = summarizeOsv(o);
      await upsertVuln({ id: r.id, title: s.title, description: s.description, cvss3: s.cvss3, cvss3Vector: s.cvss3Vector, cwes: s.cwes, references: s.references,
        modifiedAt: o.modified ? new Date(o.modified) : undefined }, 'osv');
      changed.push(r.id); items++;
    } catch (e) { console.error(`[osv] ${r.id}: ${(e as Error).message}`); }
  }
  return { items, changedIds: changed };
}

// ---------- RSS ----------
export async function runRss(feed: Feed): Promise<RunResult> {
  if (!feed.url) throw new Error('Feed has no URL');
  await assertPublicUrl(feed.url);
  const entries = parseFeedXml(await fetchText(feed.url, 30_000));
  let items = 0;
  for (const e of entries.slice(0, 200)) {
    const res = await db.insert(schema.newsItems).values({ feedId: feed.id, title: e.title.slice(0, 500), url: e.url, publishedAt: e.publishedAt, cves: e.cves })
      .onConflictDoNothing().returning({ id: schema.newsItems.id });
    if (res.length) items++;
  }
  // Flag vulnerabilities mentioned in recent news.
  const since = new Date(Date.now() - 14 * DAY);
  const recent = await db.select({ cves: schema.newsItems.cves }).from(schema.newsItems).where(and(gte(schema.newsItems.publishedAt, since), isNotNull(schema.newsItems.publishedAt)));
  const ids = [...new Set(recent.flatMap((r) => r.cves))];
  const changed: string[] = [];
  for (let i = 0; i < ids.length; i += 500) {
    const upd = await db.update(v).set({ inNews: true }).where(and(inArray(v.id, ids.slice(i, i + 500)), eq(v.inNews, false))).returning({ id: v.id });
    changed.push(...upd.map((u) => u.id));
  }
  // Clear the flag for entries no longer mentioned in the 14 day window.
  await db.update(v).set({ inNews: false }).where(and(eq(v.inNews, true), ids.length ? not(inArray(v.id, ids)) : sql`true`));
  return { items, changedIds: changed };
}
