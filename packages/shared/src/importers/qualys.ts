// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import type { ImportResult, ParsedAsset, ParsedFinding, Severity } from '../types.js';
import { asArray, attr, dedupe, extractCves, isIp, num, parseXml, txt, vulnIdFor, type Obj } from './util.js';

const SEV: Record<number, Severity> = { 1: 'info', 2: 'low', 3: 'medium', 4: 'high', 5: 'critical' };
function sev(n: number | undefined): Severity { return SEV[Math.min(5, Math.max(1, Math.round(n ?? 1)))]; }

export function parseQualys(content: string): ImportResult {
  const doc = parseXml(content, 'Qualys');
  const warnings: string[] = [];
  const assets: ParsedAsset[] = [];
  const findings: ParsedFinding[] = [];

  if (doc.SCAN) {
    for (const ip of asArray<Obj>(doc.SCAN.IP)) {
      const addr = attr(ip, 'value');
      if (!addr) { warnings.push('Qualys IP element without value skipped'); continue; }
      const name = attr(ip, 'name');
      assets.push({ key: addr, ip: isIp(addr) ? addr : undefined, hostname: name && name !== 'No registered hostname' ? name.split('.')[0] : undefined,
        fqdn: name && name.includes('.') ? name : undefined, os: txt(ip.OS) });
      const vulnRoots = [...asArray<Obj>(ip.VULNS?.CAT).map((c) => ({ cat: c, tag: 'VULN' as const })), ...asArray<Obj>(ip.INFOS?.CAT).map((c) => ({ cat: c, tag: 'INFO' as const }))];
      for (const { cat, tag } of vulnRoots) {
        for (const v of asArray<Obj>(cat[tag])) {
          try {
            const qid = attr(v, 'number');
            const cves = dedupe(extractCves(attr(v, 'cveid'), asArray<Obj>(v.CVE_ID_LIST?.CVE_ID).map((c) => c.ID ?? c)));
            const cvss3 = num(txt(v.CVSS3_BASE) ?? txt(v.CVSS3_FINAL)); const port = num(attr(cat, 'port'));
            findings.push({
              assetKey: addr, vulnId: vulnIdFor('qualys', cves, qid), cves, title: txt(v.TITLE) ?? `Qualys QID ${qid}`,
              description: txt(v.DIAGNOSIS), severity: sev(num(attr(v, 'severity'))), cvss3, scanner: 'qualys', pluginId: qid,
              port: port && port > 0 ? port : undefined, protocol: attr(cat, 'protocol'), solution: txt(v.SOLUTION), evidence: txt(v.RESULT)?.slice(0, 4000),
            });
          } catch (e) { warnings.push(`Qualys ${addr}: bad VULN skipped (${(e as Error).message})`); }
        }
      }
    }
    return { format: 'qualys', scanner: 'qualys', assets, findings, warnings };
  }

  const list = doc.HOST_LIST_VM_DETECTION_OUTPUT;
  if (!list) throw new Error('Not a valid Qualys file: expected a SCAN or HOST_LIST_VM_DETECTION_OUTPUT root');
  for (const host of asArray<Obj>(list.RESPONSE?.HOST_LIST?.HOST)) {
    const ip = txt(host.IP);
    const key = ip ?? txt(host.ID);
    if (!key) { warnings.push('Qualys HOST without IP or ID skipped'); continue; }
    const dns = txt(host.DNS);
    assets.push({ key, ip, hostname: dns ? dns.split('.')[0] : txt(host.NETBIOS), fqdn: dns?.includes('.') ? dns : undefined, os: txt(host.OS) });
    for (const d of asArray<Obj>(host.DETECTION_LIST?.DETECTION)) {
      try {
        const qid = txt(d.QID);
        const port = num(d.PORT);
        const cves = dedupe(extractCves(d.RESULTS));
        findings.push({
          assetKey: key, vulnId: vulnIdFor('qualys', cves, qid), cves, title: `Qualys QID ${qid}`, severity: sev(num(d.SEVERITY)),
          scanner: 'qualys', pluginId: qid, port: port && port > 0 ? port : undefined, protocol: txt(d.PROTOCOL)?.toLowerCase(), evidence: txt(d.RESULTS)?.slice(0, 4000),
        });
      } catch (e) { warnings.push(`Qualys ${key}: bad DETECTION skipped (${(e as Error).message})`); }
    }
  }
  return { format: 'qualys', scanner: 'qualys', assets, findings, warnings };
}
