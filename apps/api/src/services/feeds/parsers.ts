// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
// Pure parsers: feed payloads in, normalised VulnPatch / NewsEntry out. No network, no database.
import { XMLParser } from 'fast-xml-parser';
import type { Severity } from '@vigilo/shared';
import { severityFromCvss } from '@vigilo/shared';
import { cvss3BaseScore } from './cvss.js';

export interface VulnPatch {
  id: string;
  title?: string;
  description?: string;
  cvss3?: number | null;
  cvss3Vector?: string | null;
  cvss4?: number | null;
  cvss4Vector?: string | null;
  epss?: number;
  epssPercentile?: number;
  kev?: boolean;
  kevDateAdded?: string | null;
  kevDueDate?: string | null;
  kevRansomware?: boolean;
  exploitAvailable?: boolean;
  exploitRefs?: string[];
  cwes?: string[];
  references?: string[];
  vendor?: string | null;
  product?: string | null;
  publishedAt?: Date | null;
  modifiedAt?: Date | null;
}

export interface NewsEntry { title: string; url: string; publishedAt: Date | null; cves: string[]; }

export const CVE_RE = /CVE-\d{4}-\d{4,}/gi;
export const extractCves = (text: string): string[] => [...new Set((text.match(CVE_RE) ?? []).map((c) => c.toUpperCase()))];

const asArr = <T,>(v: T | T[] | undefined | null): T[] => (v == null ? [] : Array.isArray(v) ? v : [v]);
const str = (v: unknown): string | undefined => (typeof v === 'string' && v.trim() ? v.trim() : undefined);
const num = (v: unknown): number | undefined => { const n = typeof v === 'number' ? v : typeof v === 'string' ? Number(v) : NaN; return Number.isFinite(n) ? n : undefined; };
const date = (v: unknown): Date | null => { const s = str(v); if (!s) return null; const d = new Date(s); return Number.isNaN(d.getTime()) ? null : d; };
const day = (v: unknown): string | null => { const s = str(v); return s && /^\d{4}-\d{2}-\d{2}/.test(s) ? s.slice(0, 10) : null; };

export function titleFromDescription(d: string | undefined): string | undefined {
  if (!d) return undefined;
  const first = d.split(/(?<=[.!?])\s/)[0] ?? d;
  return first.length > 140 ? first.slice(0, 137) + '...' : first;
}

// ---------- KEV ----------
export function parseKev(json: unknown): VulnPatch[] {
  const list = asArr((json as { vulnerabilities?: unknown[] } | null)?.vulnerabilities) as Record<string, unknown>[];
  const out: VulnPatch[] = [];
  for (const v of list) {
    const id = str(v.cveID)?.toUpperCase();
    if (!id || !/^CVE-\d{4}-\d+$/.test(id)) continue;
    out.push({
      id, title: str(v.vulnerabilityName), description: str(v.shortDescription), kev: true,
      kevDateAdded: day(v.dateAdded), kevDueDate: day(v.dueDate), kevRansomware: v.knownRansomwareCampaignUse === 'Known',
      vendor: str(v.vendorProject) ?? null, product: str(v.product) ?? null, exploitAvailable: true,
    });
  }
  return out;
}

// ---------- EPSS ----------
export function parseEpss(json: unknown): { id: string; epss: number; percentile: number }[] {
  const out: { id: string; epss: number; percentile: number }[] = [];
  for (const r of asArr((json as { data?: unknown[] } | null)?.data) as Record<string, unknown>[]) {
    const id = str(r.cve)?.toUpperCase(); const e = num(r.epss); const p = num(r.percentile);
    if (id && e != null && p != null) out.push({ id, epss: e, percentile: p });
  }
  return out;
}

// ---------- NVD ----------
export function parseNvd(json: unknown): { patches: VulnPatch[]; total: number } {
  const root = json as { totalResults?: number; vulnerabilities?: { cve?: Record<string, unknown> }[] } | null;
  const patches: VulnPatch[] = [];
  for (const item of asArr(root?.vulnerabilities)) {
    const c = item.cve; if (!c) continue;
    const id = str(c.id)?.toUpperCase(); if (!id) continue;
    const descs = asArr(c.descriptions as { lang?: string; value?: string }[]);
    const description = (descs.find((d) => d.lang === 'en') ?? descs[0])?.value;
    const metrics = (c.metrics ?? {}) as Record<string, { type?: string; cvssData?: { baseScore?: number; vectorString?: string } }[]>;
    const pick = (k: string) => { const l = asArr(metrics[k]); return l.find((m) => m.type === 'Primary') ?? l[0]; };
    const m31 = pick('cvssMetricV31') ?? pick('cvssMetricV30');
    const m40 = pick('cvssMetricV40');
    const cwes = new Set<string>();
    for (const w of asArr(c.weaknesses as { description?: { value?: string }[] }[])) for (const d of asArr(w.description)) if (d.value && /^CWE-\d+$/.test(d.value)) cwes.add(d.value);
    const refs = asArr(c.references as { url?: string; tags?: string[] }[]).filter((r) => r.url);
    const exploitRefs = refs.filter((r) => asArr(r.tags).includes('Exploit')).map((r) => r.url!);
    patches.push({
      id, title: str(c.cisaVulnName), description,
      cvss3: m31?.cvssData?.baseScore ?? undefined, cvss3Vector: m31?.cvssData?.vectorString ?? undefined,
      cvss4: m40?.cvssData?.baseScore ?? undefined, cvss4Vector: m40?.cvssData?.vectorString ?? undefined,
      cwes: [...cwes], references: refs.map((r) => r.url!).slice(0, 50),
      exploitAvailable: exploitRefs.length > 0 ? true : undefined, exploitRefs: exploitRefs.slice(0, 20),
      publishedAt: date(c.published), modifiedAt: date(c.lastModified),
    });
  }
  return { patches, total: root?.totalResults ?? patches.length };
}

// ---------- CVE List V5 ----------
export interface DeltaEntry { cveId: string; githubLink: string; kind: 'new' | 'updated'; fetchTime: string; }

export function parseDeltaLog(json: unknown, sinceFetchTime: string | null): { entries: DeltaEntry[]; latest: string | null } {
  const entries: DeltaEntry[] = [];
  let latest: string | null = null;
  for (const d of asArr(json) as Record<string, unknown>[]) {
    const ft = str(d.fetchTime); if (!ft) continue;
    if (!latest || ft > latest) latest = ft;
    if (sinceFetchTime && ft <= sinceFetchTime) continue;
    for (const kind of ['new', 'updated'] as const) {
      for (const e of asArr(d[kind]) as Record<string, unknown>[]) {
        const cveId = str(e.cveId)?.toUpperCase(); const link = str(e.githubLink);
        if (cveId && link) entries.push({ cveId, githubLink: link, kind, fetchTime: ft });
      }
    }
  }
  return { entries, latest };
}

export function parseCveV5(json: unknown): VulnPatch | null {
  const j = json as { cveMetadata?: Record<string, unknown>; containers?: { cna?: Record<string, unknown>; adp?: Record<string, unknown>[] } } | null;
  const id = str(j?.cveMetadata?.cveId)?.toUpperCase();
  const cna = j?.containers?.cna;
  if (!id || !cna || j?.cveMetadata?.state === 'REJECTED') return null;
  const descs = asArr(cna.descriptions as { lang?: string; value?: string }[]);
  const description = (descs.find((d) => d.lang?.startsWith('en')) ?? descs[0])?.value;
  const metrics = [...asArr(cna.metrics as Record<string, { baseScore?: number; vectorString?: string }>[]),
    ...asArr(j?.containers?.adp).flatMap((a) => asArr(a.metrics as Record<string, { baseScore?: number; vectorString?: string }>[]))];
  const v31 = metrics.map((m) => m.cvssV3_1 ?? m.cvssV3_0).find(Boolean);
  const v40 = metrics.map((m) => m.cvssV4_0).find(Boolean);
  const cwes = new Set<string>();
  for (const p of asArr(cna.problemTypes as { descriptions?: { cweId?: string }[] }[])) for (const d of asArr(p.descriptions)) if (d.cweId && /^CWE-\d+$/.test(d.cweId)) cwes.add(d.cweId);
  const refs = asArr(cna.references as { url?: string; tags?: string[] }[]).filter((r) => r.url);
  const aff = asArr(cna.affected as { vendor?: string; product?: string }[])[0];
  const exploitRefs = refs.filter((r) => asArr(r.tags).includes('exploit')).map((r) => r.url!);
  return {
    id, title: str(cna.title), description, cvss3: v31?.baseScore, cvss3Vector: v31?.vectorString,
    cvss4: v40?.baseScore, cvss4Vector: v40?.vectorString, cwes: [...cwes], references: refs.map((r) => r.url!).slice(0, 50),
    exploitAvailable: exploitRefs.length ? true : undefined, exploitRefs: exploitRefs.slice(0, 20),
    vendor: str(aff?.vendor) && aff?.vendor !== 'n/a' ? aff!.vendor : undefined, product: str(aff?.product) && aff?.product !== 'n/a' ? aff!.product : undefined,
    publishedAt: date(j?.cveMetadata?.datePublished), modifiedAt: date(j?.cveMetadata?.dateUpdated),
  };
}

// ---------- GHSA ----------
export function parseGhsa(json: unknown): { ghsaId: string; patch: VulnPatch }[] {
  const out: { ghsaId: string; patch: VulnPatch }[] = [];
  for (const a of asArr(json) as Record<string, unknown>[]) {
    const id = str(a.cve_id)?.toUpperCase(); const ghsaId = str(a.ghsa_id);
    if (!id || !ghsaId) continue;
    const cvss = (a.cvss ?? {}) as { vector_string?: string; score?: number };
    const vec = str(cvss.vector_string);
    const patch: VulnPatch = {
      id, title: str(a.summary), description: str(a.description),
      references: [str(a.html_url) ?? `https://github.com/advisories/${ghsaId}`, ...asArr(a.references as string[]).filter((r) => typeof r === 'string')].slice(0, 30),
      cwes: asArr(a.cwes as { cwe_id?: string }[]).map((c) => c.cwe_id).filter((c): c is string => !!c && /^CWE-\d+$/.test(c)),
      modifiedAt: date(a.updated_at), publishedAt: date(a.published_at),
    };
    if (vec?.startsWith('CVSS:3')) { patch.cvss3Vector = vec; patch.cvss3 = num(cvss.score) ?? cvss3BaseScore(vec) ?? undefined; }
    else if (vec?.startsWith('CVSS:4')) { patch.cvss4Vector = vec; patch.cvss4 = num(cvss.score); }
    out.push({ ghsaId, patch });
  }
  return out;
}

// ---------- OSV ----------
export interface OsvVuln {
  id: string; aliases?: string[]; summary?: string; details?: string; published?: string; modified?: string;
  severity?: { type: string; score: string }[]; database_specific?: { severity?: string; cwe_ids?: string[] };
  affected?: { package?: { name?: string; ecosystem?: string }; ranges?: { type?: string; events?: Record<string, string>[] }[] }[];
  references?: { type?: string; url?: string }[];
}

export interface OsvSummary {
  vulnId: string; cves: string[]; title: string; description?: string; severity: Severity; cvss3?: number; cvss3Vector?: string;
  fixedVersion?: string; references: string[]; cwes: string[]; hasExploit: boolean;
}

const OSV_SEVERITY: Record<string, Severity> = { CRITICAL: 'critical', HIGH: 'high', MODERATE: 'medium', MEDIUM: 'medium', LOW: 'low' };

export function summarizeOsv(v: OsvVuln, pkgName?: string, ecosystem?: string): OsvSummary {
  const aliases = v.aliases ?? [];
  const cves = [...new Set([v.id, ...aliases].filter((a) => /^CVE-\d{4}-\d+$/i.test(a)).map((a) => a.toUpperCase()))];
  const cvssEntry = asArr(v.severity).find((s) => s.type === 'CVSS_V3' && s.score);
  const vec = cvssEntry?.score;
  const score = vec ? cvss3BaseScore(vec) ?? undefined : undefined;
  let severity: Severity = score != null ? severityFromCvss(score) : OSV_SEVERITY[(v.database_specific?.severity ?? '').toUpperCase()] ?? 'medium';
  if (severity === 'info') severity = 'low';
  let fixed: string | undefined;
  for (const a of asArr(v.affected)) {
    if (pkgName && a.package?.name && a.package.name.toLowerCase() !== pkgName.toLowerCase()) continue;
    if (ecosystem && a.package?.ecosystem && a.package.ecosystem.split(':')[0]!.toLowerCase() !== ecosystem.split(':')[0]!.toLowerCase()) continue;
    for (const r of asArr(a.ranges)) for (const e of asArr(r.events)) if (e.fixed && !fixed) fixed = e.fixed;
    if (fixed) break;
  }
  const refs = asArr(v.references).map((r) => r.url).filter((u): u is string => !!u);
  return {
    vulnId: cves[0] ?? v.id, cves, title: v.summary ?? v.id, description: v.details, severity, cvss3: score, cvss3Vector: score != null ? vec : undefined,
    fixedVersion: fixed, references: refs.slice(0, 30), cwes: asArr(v.database_specific?.cwe_ids).filter((c) => /^CWE-\d+$/.test(c)),
    hasExploit: asArr(v.references).some((r) => r.type === 'EVIDENCE' && /exploit/i.test(r.url ?? '')),
  };
}

// ---------- RSS / Atom ----------
const xml = new XMLParser({ ignoreAttributes: false, attributeNamePrefix: '@_', textNodeName: '#text', processEntities: true });
const textOf = (v: unknown): string => {
  if (v == null) return '';
  if (typeof v === 'string' || typeof v === 'number') return String(v);
  if (typeof v === 'object') return textOf((v as Record<string, unknown>)['#text']);
  return '';
};

export function parseFeedXml(content: string): NewsEntry[] {
  let doc: Record<string, unknown>;
  try { doc = xml.parse(content) as Record<string, unknown>; } catch { return []; }
  const out: NewsEntry[] = [];
  const rssItems = asArr(((doc.rss as Record<string, unknown> | undefined)?.channel as Record<string, unknown> | undefined)?.item) as Record<string, unknown>[];
  const rdfItems = asArr((doc['rdf:RDF'] as Record<string, unknown> | undefined)?.item) as Record<string, unknown>[];
  for (const it of [...rssItems, ...rdfItems]) {
    const url = textOf(it.link).trim() || textOf(it.guid).trim();
    const title = textOf(it.title).trim();
    if (!url || !/^https?:\/\//.test(url) || !title) continue;
    const desc = textOf(it.description) + ' ' + textOf(it['content:encoded']);
    out.push({ title, url, publishedAt: date(textOf(it.pubDate) || textOf(it['dc:date'])), cves: extractCves(`${title} ${desc}`) });
  }
  const entries = asArr((doc.feed as Record<string, unknown> | undefined)?.entry) as Record<string, unknown>[];
  for (const e of entries) {
    const links = asArr(e.link as Record<string, string> | Record<string, string>[]);
    const l = links.find((x) => !x['@_rel'] || x['@_rel'] === 'alternate') ?? links[0];
    const url = (l?.['@_href'] ?? '').trim();
    const title = textOf(e.title).trim();
    if (!url || !/^https?:\/\//.test(url) || !title) continue;
    out.push({ title, url, publishedAt: date(textOf(e.published) || textOf(e.updated)), cves: extractCves(`${title} ${textOf(e.summary)} ${textOf(e.content)}`) });
  }
  return out;
}
