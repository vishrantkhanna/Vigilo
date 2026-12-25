// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { parse } from 'csv-parse/sync';
import type { CsvColumnMapping, ImportOptions, ImportResult, ParsedAsset, ParsedFinding, Severity } from '../types.js';
import { cvssSeverity, dedupe, extractCves, isIp, num, slug, textSeverity, vulnIdFor } from './util.js';

const ALIASES: Record<keyof CsvColumnMapping, string[]> = {
  hostname: ['host', 'hostname', 'hostname', 'asset', 'assetname', 'name', 'computername', 'dnsname', 'server', 'device', 'devicename', 'system'],
  ip: ['ip', 'ipaddress', 'ipv4', 'address', 'hostip', 'assetip'],
  fqdn: ['fqdn', 'dns', 'domainname'],
  os: ['os', 'operatingsystem', 'platform'],
  vulnId: ['vulnid', 'vulnerabilityid', 'pluginid', 'plugin', 'qid', 'findingid', 'id', 'ruleid', 'checkid'],
  cve: ['cve', 'cves', 'cveid', 'cveids', 'cvenumber'],
  title: ['title', 'vulnerability', 'vulnerabilityname', 'pluginname', 'finding', 'summary', 'issue', 'vulnname'],
  description: ['description', 'details', 'synopsis'],
  severity: ['severity', 'risk', 'risklevel', 'riskfactor', 'priority', 'level', 'rating'],
  cvss: ['cvss', 'cvssscore', 'cvssv3', 'cvss3', 'cvssv3score', 'cvssbasescore', 'basescore', 'score'],
  port: ['port', 'portnumber', 'serviceport'],
  protocol: ['protocol', 'proto'],
  component: ['component', 'package', 'packagename', 'library', 'software', 'product'],
  installedVersion: ['installedversion', 'version', 'packageversion', 'currentversion'],
  fixedVersion: ['fixedversion', 'fixversion', 'patchedversion', 'fixedin'],
  solution: ['solution', 'remediation', 'fix', 'recommendation', 'mitigation'],
};
const norm = (s: string): string => s.toLowerCase().replace(/[^a-z0-9]/g, '');

/** Guesses a column mapping from header names (case-insensitive aliases, exact match wins over earlier partial ones). */
export function autoCsvMapping(headers: string[]): CsvColumnMapping {
  const map: CsvColumnMapping = {};
  const used = new Set<string>();
  const order = Object.keys(ALIASES) as (keyof CsvColumnMapping)[];
  for (const key of order) {
    let best: { h: string; rank: number } | undefined;
    for (const h of headers) {
      if (used.has(h)) continue;
      const rank = ALIASES[key].indexOf(norm(h));
      if (rank >= 0 && (!best || rank < best.rank)) best = { h, rank };
    }
    if (best) { map[key] = best.h; used.add(best.h); }
  }
  return map;
}

export function csvHeaders(content: string): string[] {
  const rows = parse(content.replace(/^\uFEFF/, ''), { to_line: 1, relax_column_count: true, skip_empty_lines: true, bom: true }) as string[][];
  return (rows[0] ?? []).map((h) => h.trim());
}

export function parseCsv(content: string, opts: ImportOptions = {}): ImportResult {
  let rows: Record<string, string>[];
  try {
    rows = parse(content, { columns: (h: string[]) => h.map((x) => x.trim()), skip_empty_lines: true, relax_column_count: true, relax_quotes: true, bom: true, trim: true }) as Record<string, string>[];
  } catch (e) { throw new Error(`Not a valid CSV file: ${(e as Error).message}`); }
  if (rows.length === 0) throw new Error('Not a valid CSV file: no data rows');
  const headers = Object.keys(rows[0]);
  const m: CsvColumnMapping = opts.csvMapping ?? autoCsvMapping(headers);
  const warnings: string[] = [];
  if (!m.hostname && !m.ip && !m.fqdn) warnings.push('CSV has no host, IP or FQDN column; findings are attached to a single asset named "csv-import"');
  if (!m.cve && !m.vulnId && !m.title) throw new Error('Not a usable CSV file: no CVE, vulnerability id or title column found');
  const get = (r: Record<string, string>, col?: string): string | undefined => { if (!col) return undefined; const v = r[col]; return v == null || v === '' ? undefined : v; };
  const assets = new Map<string, ParsedAsset>();
  const findings: ParsedFinding[] = [];
  rows.forEach((r, i) => {
    try {
      const hostname = get(r, m.hostname); const ip = get(r, m.ip) ?? (isIp(hostname) ? hostname : undefined); const fqdn = get(r, m.fqdn);
      const key = ip ?? fqdn ?? hostname ?? 'csv-import';
      if (!assets.has(key)) assets.set(key, { key, hostname: hostname && !isIp(hostname) ? hostname : undefined, fqdn, ip, os: get(r, m.os) });
      const cves = dedupe(extractCves(get(r, m.cve), get(r, m.vulnId)));
      const title = get(r, m.title);
      const idCol = get(r, m.vulnId);
      if (!cves.length && !idCol && !title) { warnings.push(`CSV row ${i + 2} has no CVE, id or title, skipped`); return; }
      const sevRaw = get(r, m.severity); const cvssRaw = num(get(r, m.cvss));
      let severity: Severity | undefined = textSeverity(sevRaw);
      let cvss3 = cvssRaw;
      if (!severity && sevRaw && num(sevRaw) != null) { cvss3 = cvss3 ?? num(sevRaw); severity = cvssSeverity(num(sevRaw)); }
      if (!severity) severity = cvssRaw != null ? cvssSeverity(cvssRaw) : 'info';
      if (cvss3 != null && (cvss3 < 0 || cvss3 > 10)) cvss3 = undefined;
      const port = num(get(r, m.port));
      findings.push({
        assetKey: key, vulnId: vulnIdFor('csv', cves, idCol ?? (title ? slug(title) : undefined)), cves, title: title ?? idCol ?? cves[0],
        description: get(r, m.description), severity, cvss3, scanner: 'csv', pluginId: idCol, port: port && port > 0 ? port : undefined, protocol: get(r, m.protocol)?.toLowerCase(),
        component: get(r, m.component), installedVersion: get(r, m.installedVersion), fixedVersion: get(r, m.fixedVersion), solution: get(r, m.solution),
      });
    } catch (e) { warnings.push(`CSV row ${i + 2} skipped (${(e as Error).message})`); }
  });
  return { format: 'csv', scanner: 'csv', assets: [...assets.values()], findings, warnings };
}
