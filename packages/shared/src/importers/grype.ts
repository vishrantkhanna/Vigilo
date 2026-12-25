// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import type { AssetType, ImportOptions, ImportResult, ParsedAsset, ParsedFinding } from '../types.js';
import { asArray, dedupe, extractCves, num, parseJson, purlEcosystem, str, textSeverity, vulnIdFor, type Obj } from './util.js';

const TYPE_ECO: Record<string, string> = {
  'java-archive': 'maven', 'jenkins-plugin': 'maven', python: 'pypi', npm: 'npm', gem: 'gem', 'go-module': 'golang', rust: 'cargo', 'rust-crate': 'cargo', php: 'composer',
  'dotnet': 'nuget', deb: 'debian', apk: 'alpine', rpm: 'rpm',
};

export function parseGrype(content: string, opts: ImportOptions = {}): ImportResult {
  const doc = parseJson(content, 'Grype') as Obj;
  if (!doc || typeof doc !== 'object' || !Array.isArray(doc.matches)) throw new Error('Not a valid Grype file: expected a matches array');
  const warnings: string[] = [];
  const target = doc.source?.target;
  const targetName = typeof target === 'string' ? target : str(target?.userInput) ?? str(target?.imageID) ?? str(target?.path);
  const name = opts.assetName ?? targetName ?? 'grype-target';
  const srcType = (str(doc.source?.type) ?? '').toLowerCase();
  const type: AssetType = srcType === 'image' ? 'container' : 'application';
  const asset: ParsedAsset = { key: name, hostname: name, type, os: str(doc.distro?.name) ? [doc.distro.name, doc.distro.version].filter(Boolean).join(' ') : undefined };
  const findings: ParsedFinding[] = [];
  for (const m of doc.matches as Obj[]) {
    try {
      const v: Obj = m.vulnerability ?? {};
      const a: Obj = m.artifact ?? {};
      const id = str(v.id);
      if (!id) { warnings.push('Grype match without vulnerability id skipped'); continue; }
      const cves = dedupe(extractCves(id, asArray<Obj>(m.relatedVulnerabilities).map((r) => r.id)));
      let cvss3: number | undefined; let vec3: string | undefined; let cvss4: number | undefined; let vec4: string | undefined;
      for (const c of asArray<Obj>(v.cvss)) {
        const score = num(c.metrics?.baseScore); const ver = String(c.version ?? '');
        if (ver.startsWith('3') && score != null && (cvss3 == null || score > cvss3)) { cvss3 = score; vec3 = str(c.vector); }
        if (ver.startsWith('4') && score != null) { cvss4 = score; vec4 = str(c.vector); }
      }
      const fixes = asArray<string>(v.fix?.versions).filter((x) => typeof x === 'string');
      const fixed = fixes.length ? fixes.join(', ') : undefined;
      const eco = purlEcosystem(str(a.purl)) ?? TYPE_ECO[String(a.type ?? '').toLowerCase()] ?? (str(a.type));
      findings.push({
        assetKey: name, vulnId: vulnIdFor('grype', cves, id), cves, title: `${id} in ${a.name}`, description: str(v.description),
        severity: textSeverity(str(v.severity)) ?? 'info', cvss3, cvss3Vector: vec3, cvss4, cvss4Vector: vec4, scanner: 'grype', pluginId: id,
        component: str(a.name), ecosystem: eco, installedVersion: str(a.version), fixedVersion: fixed,
        solution: fixed ? `Upgrade ${a.name} to ${fixed} or later` : undefined,
        evidence: asArray<Obj>(a.locations).map((l) => str(l.path)).filter(Boolean).slice(0, 3).join('\n') || undefined,
        references: asArray<string>(v.urls).filter((x) => typeof x === 'string').slice(0, 10),
      });
    } catch (e) { warnings.push(`Grype bad match skipped (${(e as Error).message})`); }
  }
  return { format: 'grype', scanner: 'grype', assets: [asset], findings, warnings };
}
