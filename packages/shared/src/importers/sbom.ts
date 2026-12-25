// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import type { ImportFormat, ImportOptions, ImportResult, ParsedAsset, ParsedFinding, SbomComponent, Severity } from '../types.js';
import { asArray, dedupe, extractCves, num, parseJson, parseXml, purlEcosystem, str, textSeverity, txt, vulnIdFor, cvssSeverity, parsePurl, type Obj } from './util.js';

function toComponent(name: string | undefined, version: string | undefined, purl: string | undefined): SbomComponent | null {
  const p = parsePurl(purl);
  const n = name ?? p?.name;
  if (!n) return null;
  return { name: p?.namespace && p.type === 'maven' && !name?.includes(':') ? `${p.namespace}:${n}` : n, version: version ?? p?.version, purl, ecosystem: purlEcosystem(purl) };
}

function flattenCdx(list: unknown, out: Obj[]): void {
  for (const c of asArray<Obj>(list)) {
    out.push(c);
    if (c.components) flattenCdx(Array.isArray(c.components) ? c.components : c.components.component ?? c.components, out);
  }
}

function xmlCdxToJson(root: Obj): Obj {
  const bom = root.bom;
  return {
    bomFormat: 'CycloneDX',
    metadata: { component: bom.metadata?.component?.[0] ? { name: txt(bom.metadata.component[0].name), version: txt(bom.metadata.component[0].version) } : undefined },
    components: asArray<Obj>(bom.components?.component).map(xmlComponent),
    vulnerabilities: asArray<Obj>(bom.vulnerabilities?.vulnerability).map((v) => ({
      id: txt(v.id), description: txt(v.description), recommendation: txt(v.recommendation),
      ratings: asArray<Obj>(v.ratings?.rating).map((r) => ({ score: txt(r.score), severity: txt(r.severity), method: txt(r.method), vector: txt(r.vector) })),
      affects: asArray<Obj>(v.affects).flatMap((a) => asArray<Obj>(a.target)).map((t) => ({ ref: txt(t.ref) })),
      advisories: asArray<Obj>(v.advisories?.advisory).map((a) => ({ url: txt(a.url) })),
    })),
  };
}
function xmlComponent(c: Obj): Obj {
  return { name: txt(c.name), version: txt(c.version), purl: txt(c.purl), group: txt(c.group), 'bom-ref': txt(c['@_bom-ref']), components: asArray<Obj>(c.components?.component).map(xmlComponent) };
}

export function parseCycloneDx(content: string, opts: ImportOptions = {}): ImportResult {
  const trimmed = content.replace(/^\uFEFF/, '').trimStart();
  let doc: Obj;
  if (trimmed.startsWith('<')) {
    const x = parseXml(trimmed, 'CycloneDX');
    if (!x.bom) throw new Error('Not a valid CycloneDX file: missing bom root');
    doc = xmlCdxToJson(x);
  } else {
    doc = parseJson(trimmed, 'CycloneDX') as Obj;
    if (!doc || doc.bomFormat !== 'CycloneDX') throw new Error('Not a valid CycloneDX file: bomFormat is not CycloneDX');
  }
  const warnings: string[] = [];
  const flat: Obj[] = [];
  flattenCdx(doc.components, flat);
  const components: SbomComponent[] = [];
  const byRef = new Map<string, SbomComponent>();
  for (const c of flat) {
    const comp = toComponent(c.group && c.name && !String(c.name).includes(':') && parsePurl(c.purl)?.type === 'maven' ? `${c.group}:${c.name}` : str(c.name), str(c.version), str(c.purl));
    if (!comp) { warnings.push('CycloneDX component without name skipped'); continue; }
    components.push(comp);
    const ref = str(c['bom-ref']);
    if (ref) byRef.set(ref, comp);
  }
  const name = opts.assetName ?? str(doc.metadata?.component?.name) ?? 'sbom-application';
  const asset: ParsedAsset = { key: name, hostname: name, type: 'application' };
  const findings: ParsedFinding[] = [];
  for (const v of asArray<Obj>(doc.vulnerabilities)) {
    try {
      const id = str(v.id);
      if (!id) { warnings.push('CycloneDX vulnerability without id skipped'); continue; }
      const cves = dedupe(extractCves(id, asArray<Obj>(v.references).map((r) => r.id)));
      let cvss3: number | undefined; let vec3: string | undefined; let cvss4: number | undefined; let vec4: string | undefined; let sev: Severity | undefined;
      for (const r of asArray<Obj>(v.ratings)) {
        const method = String(r.method ?? '').toUpperCase(); const score = num(r.score);
        if (method.startsWith('CVSSV4') && score != null) { cvss4 = score; vec4 = str(r.vector); }
        else if (method.startsWith('CVSSV3') && score != null && (cvss3 == null || score > cvss3)) { cvss3 = score; vec3 = str(r.vector); }
        sev = sev ?? textSeverity(str(r.severity));
      }
      const severity: Severity = sev ?? (cvss3 != null ? cvssSeverity(cvss3) : cvss4 != null ? cvssSeverity(cvss4) : 'medium');
      const affected = asArray<Obj>(v.affects).map((a) => byRef.get(String(a.ref))).filter((c): c is SbomComponent => !!c);
      const targets: (SbomComponent | undefined)[] = affected.length ? affected : [undefined];
      for (const c of targets) {
        findings.push({
          assetKey: name, vulnId: vulnIdFor('cyclonedx', cves, id), cves, title: id + (c ? ` in ${c.name}` : ''), description: str(v.description), severity,
          cvss3, cvss3Vector: vec3, cvss4, cvss4Vector: vec4, scanner: 'cyclonedx', pluginId: id, component: c?.name, ecosystem: c?.ecosystem, installedVersion: c?.version,
          solution: str(v.recommendation), references: asArray<Obj>(v.advisories).map((a) => str(a.url)).filter((u): u is string => !!u),
        });
      }
    } catch (e) { warnings.push(`CycloneDX bad vulnerability skipped (${(e as Error).message})`); }
  }
  return { format: 'cyclonedx' as ImportFormat, scanner: 'cyclonedx', assets: [asset], findings, components, warnings };
}

export function parseSpdx(content: string, opts: ImportOptions = {}): ImportResult {
  const doc = parseJson(content, 'SPDX') as Obj;
  if (!doc || typeof doc !== 'object' || !doc.spdxVersion) throw new Error('Not a valid SPDX file: missing spdxVersion');
  const warnings: string[] = [];
  const components: SbomComponent[] = [];
  for (const p of asArray<Obj>(doc.packages)) {
    const purl = asArray<Obj>(p.externalRefs).find((r) => String(r.referenceType).toLowerCase() === 'purl')?.referenceLocator;
    const comp = toComponent(str(p.name), str(p.versionInfo), str(purl));
    if (!comp) { warnings.push('SPDX package without name skipped'); continue; }
    components.push(comp);
  }
  const name = opts.assetName ?? str(doc.name) ?? 'sbom-application';
  return { format: 'spdx', scanner: 'spdx', assets: [{ key: name, hostname: name, type: 'application' }], findings: [], components, warnings };
}
