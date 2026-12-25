// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import type { ImportOptions, ImportResult, ParsedAsset, ParsedFinding, Severity } from '../types.js';
import { asArray, dedupe, extractCves, num, parseJson, slug, str, vulnIdFor, cvssSeverity, type Obj } from './util.js';

const LEVEL: Record<string, Severity> = { error: 'high', warning: 'medium', note: 'low', none: 'info' };

export function parseSarif(content: string, opts: ImportOptions = {}): ImportResult {
  const doc = parseJson(content, 'SARIF') as Obj;
  if (!doc || typeof doc !== 'object' || !Array.isArray(doc.runs)) throw new Error('Not a valid SARIF file: expected a runs array');
  const warnings: string[] = [];
  const assets = new Map<string, ParsedAsset>();
  const findings: ParsedFinding[] = [];
  let scanner = 'sarif';
  (doc.runs as Obj[]).forEach((run, ri) => {
    const driver: Obj = run.tool?.driver ?? {};
    const toolName = str(driver.name) ?? 'sarif';
    if (ri === 0) scanner = slug(toolName);
    const sc = slug(toolName);
    const repo = str(asArray<Obj>(run.versionControlProvenance)[0]?.repositoryUri)?.replace(/\.git$/, '').split('/').filter(Boolean).pop();
    const assetName = opts.assetName ?? repo ?? toolName;
    if (!assets.has(assetName)) assets.set(assetName, { key: assetName, hostname: assetName, type: 'application' });
    const rules = asArray<Obj>(driver.rules);
    asArray<Obj>(run.results).forEach((r, i) => {
      try {
        const ruleId = str(r.ruleId) ?? str(r.rule?.id);
        if (!ruleId) { warnings.push(`SARIF run ${ri + 1} result ${i + 1} has no ruleId, skipped`); return; }
        const rule = (typeof r.ruleIndex === 'number' ? rules[r.ruleIndex] : undefined) ?? rules.find((x) => x.id === ruleId) ?? {};
        const secSev = num(rule.properties?.['security-severity'] ?? r.properties?.['security-severity']);
        const level = (str(r.level) ?? str(rule.defaultConfiguration?.level) ?? 'warning').toLowerCase();
        const severity: Severity = secSev != null ? cvssSeverity(secSev) : (LEVEL[level] ?? 'medium');
        const loc = asArray<Obj>(r.locations)[0]?.physicalLocation;
        const uri = str(loc?.artifactLocation?.uri);
        const line = loc?.region?.startLine;
        const cves = dedupe(extractCves(ruleId, rule.name, asArray(rule.properties?.tags)));
        const msg = str(r.message?.text) ?? str(r.message?.markdown);
        findings.push({
          assetKey: assetName, vulnId: vulnIdFor(sc, cves, ruleId), cves,
          title: str(rule.shortDescription?.text) ?? str(rule.name) ?? ruleId, description: msg ?? str(rule.fullDescription?.text), severity,
          scanner: sc, pluginId: ruleId, component: uri, evidence: uri ? `${uri}${line ? ':' + line : ''}${msg ? ' ' + msg : ''}`.slice(0, 2000) : msg,
          solution: str(rule.help?.text), references: str(rule.helpUri) ? [str(rule.helpUri) as string] : undefined,
        });
      } catch (e) { warnings.push(`SARIF run ${ri + 1} result ${i + 1} skipped (${(e as Error).message})`); }
    });
  });
  return { format: 'sarif', scanner, assets: [...assets.values()], findings, warnings };
}
