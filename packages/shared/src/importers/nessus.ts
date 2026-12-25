// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import type { ImportResult, ParsedAsset, ParsedFinding, Severity } from '../types.js';
import { asArray, attr, dedupe, extractCves, isIp, num, parseXml, str, txt, vulnIdFor, type Obj } from './util.js';

const SEV: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];

export function parseNessus(content: string): ImportResult {
  const doc = parseXml(content, 'Nessus');
  const root = doc.NessusClientData_v2;
  if (!root) throw new Error('Not a valid Nessus file: missing NessusClientData_v2 root');
  const warnings: string[] = [];
  const assets: ParsedAsset[] = [];
  const findings: ParsedFinding[] = [];
  for (const report of asArray<Obj>(root.Report)) {
    for (const host of asArray<Obj>(report.ReportHost)) {
      const name = attr(host, 'name') ?? 'unknown';
      try {
        const tags: Record<string, string> = {};
        for (const t of asArray<Obj>(host.HostProperties?.tag)) {
          const n = attr(t, 'name'); const v = txt(t);
          if (n && v) tags[n] = v;
        }
        const ip = tags['host-ip'] ?? (isIp(name) ? name : undefined);
        const fqdn = tags['host-fqdn'];
        const hostname = tags['hostname'] ?? tags['netbios-name'] ?? (isIp(name) ? undefined : name.split('.')[0]);
        const mac = tags['mac-address']?.split(/\s+/)[0];
        assets.push({ key: name, hostname, fqdn: fqdn ?? (name.includes('.') && !isIp(name) ? name : undefined), ip, mac, os: tags['operating-system']?.split('\n')[0] });
        for (const item of asArray<Obj>(host.ReportItem)) {
          try {
            const f = nessusItem(name, item);
            if (f) findings.push(f);
          } catch (e) { warnings.push(`Nessus host ${name}: bad ReportItem skipped (${(e as Error).message})`); }
        }
      } catch (e) { warnings.push(`Nessus host ${name} skipped (${(e as Error).message})`); }
    }
  }
  return { format: 'nessus', scanner: 'nessus', assets, findings, warnings };
}

function nessusItem(assetKey: string, item: Obj): ParsedFinding | null {
  const sevNum = Math.min(4, Math.max(0, Math.round(num(attr(item, 'severity')) ?? 0)));
  const cves = dedupe(extractCves(item.cve));
  if (sevNum === 0 && cves.length === 0) return null;
  const pluginId = attr(item, 'pluginID');
  const port = num(attr(item, 'port'));
  const refs = asArray(item.xref).map((x) => txt(x)).filter((x): x is string => !!x);
  const see = txt(item.see_also);
  if (see) refs.push(...see.split(/\s+/).filter((u) => /^https?:/.test(u)));
  const v4 = num(item.cvss4_base_score);
  return {
    assetKey, vulnId: vulnIdFor('nessus', cves, pluginId), cves,
    title: attr(item, 'pluginName') ?? `Nessus plugin ${pluginId ?? 'unknown'}`,
    description: txt(item.description) ?? txt(item.synopsis),
    severity: SEV[sevNum], cvss3: num(item.cvss3_base_score), cvss3Vector: str(txt(item.cvss3_vector)),
    cvss4: v4, cvss4Vector: v4 != null ? str(txt(item.cvss4_vector)) : undefined,
    scanner: 'nessus', pluginId, port: port && port > 0 ? port : undefined,
    protocol: attr(item, 'protocol'), solution: (() => { const s = txt(item.solution); return s && s.toLowerCase() !== 'n/a' ? s : undefined; })(),
    evidence: txt(item.plugin_output)?.slice(0, 4000),
    references: refs.length ? dedupe(refs) : undefined,
    exploitAvailable: txt(item.exploit_available) ? txt(item.exploit_available)!.toLowerCase() === 'true' : undefined,
  };
}
