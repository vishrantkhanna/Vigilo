// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import type { SbomComponent, ParsedFinding } from '@vigilo/shared';
import { enqueueEnrich } from '../jobs/index.js';
import { OSV_API, fetchJson } from './feeds/runners.js';
import { summarizeOsv, type OsvVuln } from './feeds/parsers.js';

/** Queue background enrichment (NVD, EPSS, KEV lookup) for vulnerability ids just seen. Never throws. */
export async function queueEnrichment(vulnIds: string[]): Promise<void> {
  try {
    const ids = [...new Set(vulnIds.filter((i) => /^CVE-\d{4}-\d+$/i.test(i)))];
    if (ids.length) await enqueueEnrich(ids);
  } catch { /* enrichment is best effort */ }
}

function osvQuery(c: SbomComponent): Record<string, unknown> | null {
  if (c.purl) return { package: { purl: c.purl } };
  if (c.name && c.ecosystem && c.version) return { package: { name: c.name, ecosystem: c.ecosystem }, version: c.version };
  return null;
}

/** Match SBOM components against OSV (querybatch). Returns findings for assetKey. Empty when offline. */
export async function matchSbomComponents(components: SbomComponent[], assetKey: string): Promise<ParsedFinding[]> {
  try {
    const comps = components.map((c) => ({ c, q: osvQuery(c) })).filter((x): x is { c: SbomComponent; q: Record<string, unknown> } => x.q !== null).slice(0, 5000);
    const hits: { c: SbomComponent; ids: string[] }[] = [];
    for (let i = 0; i < comps.length; i += 500) {
      const chunk = comps.slice(i, i + 500);
      const res = (await fetchJson(`${OSV_API}/querybatch`, {}, 60_000, {
        method: 'POST', body: JSON.stringify({ queries: chunk.map((x) => x.q) }), headers: { 'content-type': 'application/json' },
      })) as { results?: { vulns?: { id: string }[] }[] };
      chunk.forEach((x, j) => { const ids = (res.results?.[j]?.vulns ?? []).map((v) => v.id); if (ids.length) hits.push({ c: x.c, ids }); });
    }
    const uniq = [...new Set(hits.flatMap((h) => h.ids))];
    const details = new Map<string, OsvVuln>();
    const queue = [...uniq];
    await Promise.all(Array.from({ length: 5 }, async () => {
      for (let id = queue.shift(); id; id = queue.shift()) {
        try { details.set(id, (await fetchJson(`${OSV_API}/vulns/${encodeURIComponent(id)}`, {}, 20_000)) as OsvVuln); } catch { /* skip */ }
      }
    }));
    const out: ParsedFinding[] = [];
    const seen = new Set<string>();
    for (const h of hits) {
      for (const id of h.ids) {
        const d = details.get(id); if (!d) continue;
        const s = summarizeOsv(d, h.c.name, h.c.ecosystem);
        const key = `${s.vulnId}|${h.c.name}|${h.c.version ?? ''}`;
        if (seen.has(key)) continue;
        seen.add(key);
        out.push({
          assetKey, vulnId: s.vulnId, cves: s.cves, title: s.title, description: s.description, severity: s.severity,
          cvss3: s.cvss3, cvss3Vector: s.cvss3Vector, scanner: 'osv', pluginId: d.id,
          component: h.c.name, ecosystem: h.c.ecosystem, installedVersion: h.c.version, fixedVersion: s.fixedVersion,
          references: s.references, exploitAvailable: s.hasExploit || undefined,
        });
      }
    }
    return out;
  } catch (e) {
    console.error(`[osv] SBOM matching failed: ${(e as Error).message}`);
    return [];
  }
}
