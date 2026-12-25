// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { severityFromCvss } from '../scoring.js';
import type { ImportResult, ParsedAsset, ParsedFinding } from '../types.js';
import { asArray, attr, dedupe, extractCves, isIp, num, parseXml, txt, vulnIdFor, type Obj } from './util.js';

function tagValue(tags: string | undefined, key: string): string | undefined {
  if (!tags) return undefined;
  for (const part of tags.split('|')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === key) return part.slice(i + 1).trim() || undefined;
  }
  return undefined;
}

export function parseOpenvas(content: string): ImportResult {
  const doc = parseXml(content, 'OpenVAS');
  const outer = doc.get_reports_response?.report ?? doc.report;
  const rep = outer?.report ?? outer;
  if (!rep || rep.results === undefined) throw new Error('Not a valid OpenVAS file: expected report/results/result');
  const warnings: string[] = [];
  const assets = new Map<string, ParsedAsset>();
  const findings: ParsedFinding[] = [];
  const results = asArray<Obj>(rep.results?.result);
  for (const r of results) {
    try {
      const nvt = r.nvt ?? {};
      const host = txt(r.host)?.split(/\s+/)[0];
      if (!host) { warnings.push('OpenVAS result without host skipped'); continue; }
      if (!assets.has(host)) {
        const hn = txt(r.host?.hostname);
        assets.set(host, { key: host, ip: isIp(host) ? host : undefined, hostname: hn ? hn.split('.')[0] : (isIp(host) ? undefined : host.split('.')[0]), fqdn: hn?.includes('.') ? hn : (host.includes('.') && !isIp(host) ? host : undefined) });
      }
      const tags = txt(nvt.tags);
      const refs = asArray<Obj>(nvt.refs?.ref);
      const cves = dedupe(extractCves(refs.filter((x) => (attr(x, 'type') ?? '').toLowerCase() === 'cve').map((x) => attr(x, 'id')), nvt.cve));
      const score = num(r.severity) ?? num(nvt.severities?.severity?.score) ?? num(nvt.cvss_base);
      const threat = (txt(r.threat) ?? '').toLowerCase();
      let severity = severityFromCvss(score);
      if (score == null) severity = threat === 'high' ? 'high' : threat === 'medium' ? 'medium' : threat === 'low' ? 'low' : 'info';
      const vector = tagValue(tags, 'cvss_base_vector') ?? txt(nvt.severities?.severity?.value);
      const isV3 = !!vector && vector.startsWith('CVSS:3');
      const oid = attr(nvt, 'oid');
      const portStr = txt(r.port) ?? '';
      const pm = /^(?:.*\/)?(\d+)\/(\w+)$/.exec(portStr);
      const sol = txt(nvt.solution) ?? tagValue(tags, 'solution');
      findings.push({
        assetKey: host, vulnId: vulnIdFor('openvas', cves, oid), cves, title: txt(nvt.name) ?? txt(r.name) ?? `OpenVAS ${oid}`,
        description: tagValue(tags, 'summary') ?? txt(r.description), severity, cvss3: isV3 ? score : undefined, cvss3Vector: isV3 ? vector : undefined,
        scanner: 'openvas', pluginId: oid, port: pm ? Number(pm[1]) : undefined, protocol: pm ? pm[2] : undefined,
        solution: sol && sol.toLowerCase() !== 'none' ? sol : undefined, evidence: txt(r.description)?.slice(0, 4000),
        references: dedupe(refs.filter((x) => (attr(x, 'type') ?? '').toLowerCase() === 'url').map((x) => attr(x, 'id')).filter((x): x is string => !!x)),
      });
    } catch (e) { warnings.push(`OpenVAS bad result skipped (${(e as Error).message})`); }
  }
  return { format: 'openvas', scanner: 'openvas', assets: [...assets.values()], findings, warnings };
}
