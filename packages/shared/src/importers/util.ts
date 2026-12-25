// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { XMLParser, XMLValidator } from 'fast-xml-parser';
import { severityFromCvss } from '../scoring.js';
import type { Severity } from '../types.js';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Obj = Record<string, any>;

const ARRAY_TAGS = new Set([
  'ReportHost', 'ReportItem', 'tag', 'cve', 'xref', 'bid', 'IP', 'CAT', 'VULN', 'INFO', 'CVE_ID', 'HOST', 'DETECTION',
  'result', 'ref', 'rating', 'component', 'vulnerability', 'advisory', 'affects', 'target', 'cwe',
]);

/** XML parser with entity processing disabled (no XXE or entity expansion). */
export function parseXml(content: string, label: string): Obj {
  if (/<!ENTITY/i.test(content)) throw new Error(`Not a valid ${label} file: DOCTYPE entity declarations are not allowed`);
  const valid = XMLValidator.validate(content);
  if (valid !== true) throw new Error(`Not a valid ${label} file: XML error: ${valid.err.msg}`);
  const parser = new XMLParser({
    ignoreAttributes: false, attributeNamePrefix: '@_', textNodeName: '#text', processEntities: false,
    parseTagValue: false, parseAttributeValue: false, trimValues: true, removeNSPrefix: true,
    isArray: (name) => ARRAY_TAGS.has(name),
  });
  return parser.parse(content) as Obj;
}

export function parseJson(content: string, label: string): unknown {
  try { return JSON.parse(content.replace(/^\uFEFF/, '')); }
  catch (e) { throw new Error(`Not a valid ${label} file: invalid JSON (${(e as Error).message})`); }
}

export function asArray<T = Obj>(v: unknown): T[] {
  if (v == null || v === '') return [];
  return Array.isArray(v) ? (v as T[]) : [v as T];
}

function decodeEntities(s: string): string {
  return s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&');
}

/** Text of an XML node (string, or object with #text), entity-decoded, trimmed; undefined if empty. */
export function txt(v: unknown): string | undefined {
  if (v == null) return undefined;
  let s: string | undefined;
  if (typeof v === 'string') s = v;
  else if (typeof v === 'number' || typeof v === 'boolean') s = String(v);
  else if (Array.isArray(v)) return txt(v[0]);
  else if (typeof v === 'object') s = txt((v as Obj)['#text']);
  if (s == null) return undefined;
  s = decodeEntities(s).trim();
  return s === '' ? undefined : s;
}

export function attr(node: unknown, name: string): string | undefined {
  if (node && typeof node === 'object') return txt((node as Obj)['@_' + name]);
  return undefined;
}

export function num(v: unknown): number | undefined {
  if (v == null || v === '') return undefined;
  const n = typeof v === 'number' ? v : parseFloat(String(txt(v) ?? v));
  return Number.isFinite(n) ? n : undefined;
}

export function str(v: unknown): string | undefined {
  if (v == null) return undefined;
  if (typeof v === 'string') { const t = v.trim(); return t === '' ? undefined : t; }
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  return undefined;
}

export const CVE_RE = /CVE-\d{4}-\d{4,}/gi;

export function extractCves(...vals: unknown[]): string[] {
  const out = new Set<string>();
  for (const v of vals) {
    const items = Array.isArray(v) ? v : [v];
    for (const it of items) {
      const s = typeof it === 'string' ? it : txt(it);
      if (!s) continue;
      for (const m of s.match(CVE_RE) ?? []) out.add(m.toUpperCase());
    }
  }
  return [...out];
}

export function isIp(s: string | undefined): boolean {
  if (!s) return false;
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(s) || (s.includes(':') && /^[0-9a-f:]+$/i.test(s));
}

export function slug(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'unknown';
}

export function vulnIdFor(scanner: string, cves: string[], pluginId: string | undefined, fallback?: string): string {
  if (cves.length) return cves[0];
  return `${scanner}:${pluginId ?? fallback ?? 'unknown'}`;
}

export function textSeverity(s: string | undefined): Severity | undefined {
  if (!s) return undefined;
  const t = s.trim().toLowerCase();
  if (t === 'critical' || t === 'crit' || t === 'severe') return 'critical';
  if (t === 'high' || t === 'important') return 'high';
  if (t === 'medium' || t === 'moderate' || t === 'med') return 'medium';
  if (t === 'low' || t === 'minor') return 'low';
  if (['info', 'informational', 'information', 'none', 'unknown', 'log', 'note', 'negligible'].includes(t)) return 'info';
  return undefined;
}

export function cvssSeverity(score: number | undefined): Severity { return severityFromCvss(score); }

export interface Purl { type: string; namespace?: string; name: string; version?: string }

export function parsePurl(purl: string | undefined): Purl | undefined {
  if (!purl || !purl.startsWith('pkg:')) return undefined;
  const body = purl.slice(4).split('?')[0].split('#')[0];
  const slash = body.indexOf('/');
  if (slash < 0) return undefined;
  const type = body.slice(0, slash).toLowerCase();
  let rest = body.slice(slash + 1);
  let version: string | undefined;
  const at = rest.lastIndexOf('@');
  if (at > 0) { version = safeDecode(rest.slice(at + 1)); rest = rest.slice(0, at); }
  const parts = rest.split('/').map(safeDecode);
  const name = parts.pop() ?? '';
  return { type, namespace: parts.length ? parts.join('/') : undefined, name, version };
}

function safeDecode(s: string): string { try { return decodeURIComponent(s); } catch { return s; } }

/** Ecosystem derived from the purl type; OS package types use the distro namespace when present. */
export function purlEcosystem(purl: string | undefined): string | undefined {
  const p = parsePurl(purl);
  if (!p) return undefined;
  if ((p.type === 'deb' || p.type === 'apk' || p.type === 'rpm') && p.namespace) return p.namespace.toLowerCase();
  return p.type;
}

export function dedupe<T>(arr: T[]): T[] { return [...new Set(arr)]; }

export function stripBom(s: string): string { return s.replace(/^\uFEFF/, ''); }
