// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import type { ImportResult, ParsedAsset, ParsedFinding } from '../types.js';
import { asArray, dedupe, extractCves, isIp, num, str, textSeverity, vulnIdFor, type Obj } from './util.js';

export function parseNucleiRecords(content: string): Obj[] {
  const t = content.replace(/^\uFEFF/, '').trim();
  if (!t) throw new Error('Not a valid Nuclei file: empty');
  if (t.startsWith('[')) {
    try { const a = JSON.parse(t); if (Array.isArray(a)) return a as Obj[]; } catch { /* fall through */ }
    throw new Error('Not a valid Nuclei file: invalid JSON array');
  }
  const out: Obj[] = [];
  let bad = 0;
  for (const line of t.split(/\r?\n/)) {
    const l = line.trim();
    if (!l) continue;
    try { out.push(JSON.parse(l) as Obj); } catch { bad++; }
  }
  if (out.length === 0 && bad > 0) throw new Error('Not a valid Nuclei file: no JSON records found');
  return out;
}

function hostParts(raw: string | undefined): { host?: string; port?: number } {
  if (!raw) return {};
  try {
    const u = new URL(raw.includes('://') ? raw : `tcp://${raw}`);
    return { host: u.hostname.replace(/^\[|\]$/g, ''), port: u.port ? Number(u.port) : (u.protocol === 'https:' ? 443 : u.protocol === 'http:' ? 80 : undefined) };
  } catch { return { host: raw }; }
}

export function parseNuclei(content: string): ImportResult {
  const records = parseNucleiRecords(content);
  const warnings: string[] = [];
  const assets = new Map<string, ParsedAsset>();
  const findings: ParsedFinding[] = [];
  records.forEach((r, i) => {
    try {
      const tid = str(r['template-id']);
      if (!tid) { warnings.push(`Nuclei record ${i + 1} has no template-id, skipped`); return; }
      const info: Obj = r.info ?? {};
      const cls: Obj = info.classification ?? {};
      const hp = hostParts(str(r['matched-at']) ?? str(r.host));
      const ipField = str(r.ip);
      const hostName = hp.host ?? hostParts(str(r.host)).host ?? ipField;
      if (!hostName) { warnings.push(`Nuclei record ${i + 1} has no host, skipped`); return; }
      if (!assets.has(hostName)) {
        assets.set(hostName, { key: hostName, hostname: isIp(hostName) ? undefined : hostName.split('.')[0], fqdn: !isIp(hostName) && hostName.includes('.') ? hostName : undefined, ip: isIp(hostName) ? hostName : ipField });
      }
      const cves = dedupe(extractCves(cls['cve-id'], tid));
      const metrics = str(cls['cvss-metrics']);
      const score = num(cls['cvss-score']);
      const v4 = !!metrics && metrics.startsWith('CVSS:4');
      const refs = asArray<string>(info.reference).filter((x) => typeof x === 'string');
      findings.push({
        assetKey: hostName, vulnId: vulnIdFor('nuclei', cves, tid), cves, title: str(info.name) ?? tid, description: str(info.description),
        severity: textSeverity(str(info.severity)) ?? 'info',
        cvss3: !v4 ? score : undefined, cvss3Vector: !v4 ? metrics : undefined, cvss4: v4 ? score : undefined, cvss4Vector: v4 ? metrics : undefined,
        scanner: 'nuclei', pluginId: tid, port: hp.port, protocol: 'tcp', solution: str(info.remediation),
        evidence: [str(r['matched-at']), str(r['matcher-name']) ? `matcher: ${str(r['matcher-name'])}` : undefined, ...asArray<string>(r['extracted-results']).map(String)].filter(Boolean).join('\n').slice(0, 4000) || undefined,
        references: refs.length ? refs : undefined,
      });
    } catch (e) { warnings.push(`Nuclei record ${i + 1} skipped (${(e as Error).message})`); }
  });
  return { format: 'nuclei', scanner: 'nuclei', assets: [...assets.values()], findings, warnings };
}
