// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import type { AssetType, ImportOptions, ImportResult, ParsedAsset, ParsedFinding } from '../types.js';
import { asArray, dedupe, extractCves, num, parseJson, str, textSeverity, vulnIdFor, type Obj } from './util.js';

const ECO: Record<string, string> = {
  npm: 'npm', 'node-pkg': 'npm', yarn: 'npm', pnpm: 'npm', pip: 'pypi', pipenv: 'pypi', poetry: 'pypi', 'python-pkg': 'pypi', jar: 'maven', pom: 'maven', gradle: 'maven',
  gomod: 'golang', gobinary: 'golang', cargo: 'cargo', 'rust-binary': 'cargo', composer: 'composer', bundler: 'gem', gemspec: 'gem', nuget: 'nuget', 'dotnet-core': 'nuget',
};

export function parseTrivy(content: string, opts: ImportOptions = {}): ImportResult {
  const doc = parseJson(content, 'Trivy') as Obj;
  if (!doc || typeof doc !== 'object' || doc.SchemaVersion == null || !Array.isArray(doc.Results ?? [])) throw new Error('Not a valid Trivy file: expected SchemaVersion and Results');
  const warnings: string[] = [];
  const name = opts.assetName ?? str(doc.ArtifactName) ?? 'trivy-target';
  const artType = (str(doc.ArtifactType) ?? '').toLowerCase();
  const type: AssetType = artType.includes('container') || artType.includes('image') ? 'container' : 'application';
  const os = doc.Metadata?.OS ? [doc.Metadata.OS.Family, doc.Metadata.OS.Name].filter(Boolean).join(' ') : undefined;
  const asset: ParsedAsset = { key: name, hostname: name, type, os: os || undefined };
  const findings: ParsedFinding[] = [];
  for (const res of asArray<Obj>(doc.Results)) {
    const rtype = (str(res.Type) ?? '').toLowerCase();
    const eco = ECO[rtype] ?? (rtype || undefined);
    for (const v of asArray<Obj>(res.Vulnerabilities)) {
      try {
        const id = str(v.VulnerabilityID);
        if (!id) { warnings.push(`Trivy ${res.Target}: vulnerability without id skipped`); continue; }
        const cves = dedupe(extractCves(id));
        let cvss3: number | undefined; let vec3: string | undefined; let cvss4: number | undefined; let vec4: string | undefined;
        for (const src of Object.values((v.CVSS ?? {}) as Obj) as Obj[]) {
          if (src?.V3Score != null && (cvss3 == null || (num(src.V3Score) ?? 0) > cvss3)) { cvss3 = num(src.V3Score); vec3 = str(src.V3Vector); }
          if (src?.V40Score != null) { cvss4 = num(src.V40Score); vec4 = str(src.V40Vector); }
        }
        const fixed = str(v.FixedVersion);
        findings.push({
          assetKey: name, vulnId: vulnIdFor('trivy', cves, id), cves, title: str(v.Title) ?? `${id} in ${v.PkgName}`, description: str(v.Description),
          severity: textSeverity(str(v.Severity)) ?? 'info', cvss3, cvss3Vector: vec3, cvss4, cvss4Vector: vec4, scanner: 'trivy', pluginId: id,
          component: str(v.PkgName), ecosystem: eco, installedVersion: str(v.InstalledVersion), fixedVersion: fixed,
          solution: fixed ? `Upgrade ${v.PkgName} to ${fixed} or later` : undefined, evidence: str(res.Target),
          references: dedupe([str(v.PrimaryURL), ...asArray<string>(v.References).filter((x) => typeof x === 'string')].filter((x): x is string => !!x)).slice(0, 10),
        });
      } catch (e) { warnings.push(`Trivy ${res.Target}: bad vulnerability skipped (${(e as Error).message})`); }
    }
  }
  return { format: 'trivy', scanner: 'trivy', assets: [asset], findings, warnings };
}
