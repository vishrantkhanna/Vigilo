// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { and, eq, inArray, or, sql } from 'drizzle-orm';
import {
  DEFAULT_SLA_DAYS, computeFixKey, dedupKey, type ImportResult, type ParsedAsset, type ParsedFinding, type Severity, type VulnIntel,
} from '@vigilo/shared';
import { db, schema } from '../db/index.js';
import { emit } from './notify.js';
import { matchSbomComponents, queueEnrichment } from './intel.js';
import { riskFor } from './risk.js';
import { addDays, chunks, dayString, iso, jsonParam } from './core-common.js';

const { assets, findings, vulnerabilities, scans, scanFindings, slaTargets, tenants, users } = schema;

export interface IngestMeta { filename?: string | null; userId?: string | null; format?: string }
export interface ScanStats { assets: number; findings: number; new: number; reopened: number; existing: number; fixed: number; warnings: string[] }
type Tx = Parameters<Parameters<typeof db.transaction>[0]>[0];
type AssetRow = typeof assets.$inferSelect;

/** SLA days per severity: tenant override, then global, then DEFAULT_SLA_DAYS. */
export async function loadSlaDays(tenantId: string | null, exec: Pick<typeof db, 'select'> = db): Promise<Record<'critical' | 'high' | 'medium' | 'low', number>> {
  const rows = await exec.select().from(slaTargets).where(tenantId ? or(eq(slaTargets.tenantId, tenantId), sql`${slaTargets.tenantId} is null`) : sql`${slaTargets.tenantId} is null`);
  const out: Record<string, number> = { ...DEFAULT_SLA_DAYS };
  for (const r of rows.filter((x) => x.tenantId == null)) out[r.severity] = r.days;
  for (const r of rows.filter((x) => x.tenantId != null)) out[r.severity] = r.days;
  return out as Record<'critical' | 'high' | 'medium' | 'low', number>;
}

export const slaDue = (sla: Record<string, number>, severity: Severity, from: Date): string | null =>
  severity === 'info' || sla[severity] == null ? null : dayString(addDays(from, sla[severity]!));

const lc = (s: string | null | undefined) => (s ? s.trim().toLowerCase() : '');
const uniq = (a: (string | undefined | null)[]) => [...new Set(a.filter((x): x is string => !!x))];

class AssetIndex {
  byCloud = new Map<string, AssetRow>();
  byMac = new Map<string, AssetRow>();
  byName = new Map<string, AssetRow>();
  byIp = new Map<string, AssetRow>();
  add(a: AssetRow) {
    if (a.cloudId) this.byCloud.set(a.cloudId, a);
    for (const m of a.macs) this.byMac.set(lc(m), a);
    if (a.hostname) this.byName.set(lc(a.hostname), a);
    if (a.fqdn) this.byName.set(lc(a.fqdn), a);
    for (const ip of a.ips) this.byIp.set(ip, a);
  }
  match(p: ParsedAsset): AssetRow | undefined {
    if (p.cloudId && this.byCloud.has(p.cloudId)) return this.byCloud.get(p.cloudId);
    if (p.mac && this.byMac.has(lc(p.mac))) return this.byMac.get(lc(p.mac));
    for (const n of [p.hostname, p.fqdn]) if (n && this.byName.has(lc(n))) return this.byName.get(lc(n));
    if (p.ip && this.byIp.has(p.ip)) return this.byIp.get(p.ip);
    return undefined;
  }
}

function toScanDto(s: typeof scans.$inferSelect, tenantName: string, importedBy: string | null) {
  return {
    id: s.id, tenantId: s.tenantId, tenantName, format: s.format, scanner: s.scanner, filename: s.filename,
    importedAt: iso(s.importedAt), importedBy, stats: s.stats as ScanStats, status: s.status,
  };
}
export { toScanDto };

/** Imports a parsed scan result into a tenant: asset merge, vulnerability upsert, finding lifecycle, auto-fix, risk scoring. */
export async function ingest(tenantId: string, input: ImportResult, meta: IngestMeta = {}) {
  const now = new Date();
  const result: ImportResult = { ...input, findings: [...input.findings], warnings: [...input.warnings] };
  const isSbom = result.format === 'cyclonedx' || result.format === 'spdx' || !!result.components?.length;
  let sbomUnmatched = false;
  if (isSbom && result.components?.length) {
    const keys = result.assets.length ? result.assets.map((a) => a.key) : [...new Set(result.findings.map((f) => f.assetKey))];
    for (const key of keys) {
      try { result.findings.push(...(await matchSbomComponents(result.components, key))); } catch (e) { result.warnings.push(`SBOM matching failed: ${(e as Error).message}`); }
    }
    if (!result.findings.length) sbomUnmatched = true;
  }
  if (sbomUnmatched) result.warnings.push('No vulnerabilities were matched for the SBOM components (matching may be offline); existing findings were left untouched.');

  const sla = await loadSlaDays(tenantId);
  const newVulnIds: string[] = [];
  const kevNew: { findingId: string; vulnId: string; title: string; assetId: string }[] = [];
  const criticalNew: { findingId: string; vulnId: string; title: string; assetId: string }[] = [];

  const scan = await db.transaction(async (tx: Tx) => {
    const [scanRow] = await tx.insert(scans).values({
      tenantId, format: meta.format ?? result.format, scanner: result.scanner, filename: meta.filename ?? null,
      importedBy: meta.userId ?? null, importedAt: now, stats: {}, status: 'done',
    }).returning();
    const scanId = scanRow!.id;

    // 1. Asset merge ---------------------------------------------------------------
    const existing = await tx.select().from(assets).where(eq(assets.tenantId, tenantId));
    const index = new AssetIndex();
    existing.forEach((a) => index.add(a));
    const assetByKey = new Map<string, AssetRow>();
    const toCreate: { key: string; p: ParsedAsset }[] = [];
    const touched = new Map<string, AssetRow>();
    for (const p of result.assets) {
      const m = index.match(p);
      if (m) {
        const upd: Partial<AssetRow> = {
          ips: uniq([...m.ips, p.ip]), macs: uniq([...m.macs, p.mac?.toLowerCase()]), sources: uniq([...m.sources, result.scanner]), lastSeen: now,
          os: p.os ?? m.os, hostname: m.hostname ?? p.hostname ?? null, fqdn: m.fqdn ?? p.fqdn ?? null, cloudId: m.cloudId ?? p.cloudId ?? null,
        };
        await tx.update(assets).set(upd).where(eq(assets.id, m.id));
        const merged = { ...m, ...upd } as AssetRow;
        index.add(merged);
        assetByKey.set(p.key, merged);
        touched.set(merged.id, merged);
      } else toCreate.push({ key: p.key, p });
    }
    for (const batch of chunks(toCreate, 500)) {
      const created = await tx.insert(assets).values(batch.map(({ p }) => ({
        tenantId, hostname: p.hostname ?? (p.fqdn ? p.fqdn.split('.')[0] : null), fqdn: p.fqdn ?? null, ips: uniq([p.ip]),
        macs: uniq([p.mac?.toLowerCase()]), cloudId: p.cloudId ?? null, os: p.os ?? null, type: p.type ?? 'server', criticality: 3,
        sources: [result.scanner], firstSeen: now, lastSeen: now,
      }))).returning();
      created.forEach((row, i) => { index.add(row); assetByKey.set(batch[i]!.key, row); touched.set(row.id, row); });
    }

    // 2. Findings: resolve asset, dedupe within the file -----------------------------
    const stats: ScanStats = { assets: result.assets.length, findings: 0, new: 0, reopened: 0, existing: 0, fixed: 0, warnings: result.warnings };
    type Prepared = { pf: ParsedFinding; asset: AssetRow; key: string };
    const byKey = new Map<string, Prepared>();
    for (const pf of result.findings) {
      const asset = assetByKey.get(pf.assetKey);
      if (!asset) { if (stats.warnings.length < 50) stats.warnings.push(`Finding "${pf.title}" references unknown asset key ${pf.assetKey}; skipped`); continue; }
      const key = dedupKey(tenantId, asset.id, pf);
      if (!byKey.has(key)) byKey.set(key, { pf, asset, key });
    }
    const prepared = [...byKey.values()];
    stats.findings = prepared.length;

    // 3. Vulnerability upsert (never replace richer data with nulls) -----------------
    const vulnData = new Map<string, ParsedFinding>();
    for (const { pf } of prepared) if (!vulnData.has(pf.vulnId)) vulnData.set(pf.vulnId, pf);
    const vulnIds = [...vulnData.keys()];
    const known = new Set<string>();
    for (const c of chunks(vulnIds, 2000)) for (const r of await tx.select({ id: vulnerabilities.id }).from(vulnerabilities).where(inArray(vulnerabilities.id, c))) known.add(r.id);
    for (const id of vulnIds) if (!known.has(id)) newVulnIds.push(id);
    for (const c of chunks([...vulnData.values()], 400)) {
      await tx.insert(vulnerabilities).values(c.map((pf) => ({
        id: pf.vulnId, title: pf.title, description: pf.description ?? null, cvss3: pf.cvss3 ?? null, cvss3Vector: pf.cvss3Vector ?? null,
        cvss4: pf.cvss4 ?? null, cvss4Vector: pf.cvss4Vector ?? null, exploitAvailable: !!pf.exploitAvailable,
        references: pf.references ?? [], sources: [result.scanner], updatedAt: now,
      }))).onConflictDoUpdate({
        target: vulnerabilities.id,
        set: {
          title: sql`coalesce(${vulnerabilities.title}, excluded.title)`,
          description: sql`coalesce(${vulnerabilities.description}, excluded.description)`,
          cvss3: sql`coalesce(${vulnerabilities.cvss3}, excluded.cvss3)`,
          cvss3Vector: sql`coalesce(${vulnerabilities.cvss3Vector}, excluded.cvss3_vector)`,
          cvss4: sql`coalesce(${vulnerabilities.cvss4}, excluded.cvss4)`,
          cvss4Vector: sql`coalesce(${vulnerabilities.cvss4Vector}, excluded.cvss4_vector)`,
          exploitAvailable: sql`${vulnerabilities.exploitAvailable} or excluded.exploit_available`,
          references: sql`case when cardinality(${vulnerabilities.references}) = 0 then excluded.references else ${vulnerabilities.references} end`,
        },
      });
    }
    const intel = new Map<string, VulnIntel & { kev: boolean }>();
    for (const c of chunks(vulnIds, 2000)) {
      for (const v of await tx.select().from(vulnerabilities).where(inArray(vulnerabilities.id, c))) intel.set(v.id, { ...v, kev: v.kev });
    }

    // 4. Lifecycle -----------------------------------------------------------------
    const keys = prepared.map((p) => p.key);
    const existingF = new Map<string, typeof findings.$inferSelect>();
    for (const c of chunks(keys, 2000)) {
      for (const f of await tx.select().from(findings).where(and(eq(findings.tenantId, tenantId), inArray(findings.dedupKey, c)))) existingF.set(f.dedupKey, f);
    }
    const inserts: (typeof findings.$inferInsert)[] = [];
    const updates: { id: string; status: string; risk: number; bd: unknown; severity: string; installed: string | null; fixedV: string | null; fixKey: string; fixDesc: string | null; evidence: string | null; due: string | null; reopen: boolean }[] = [];
    const links: { findingId: string; change: string }[] = [];
    for (const { pf, asset, key } of prepared) {
      const vi = intel.get(pf.vulnId) ?? {};
      const bd = riskFor(vi, asset, pf.severity);
      const fix = computeFixKey(pf);
      const ex = existingF.get(key);
      if (!ex) {
        const id = crypto.randomUUID();
        inserts.push({
          id, tenantId, assetId: asset.id, vulnId: pf.vulnId, cves: pf.cves, dedupKey: key, title: pf.title, severity: pf.severity,
          scanner: pf.scanner || result.scanner, pluginId: pf.pluginId ?? null, port: pf.port ?? null, protocol: pf.protocol ?? null,
          component: pf.component ?? null, installedVersion: pf.installedVersion ?? null, fixedVersion: pf.fixedVersion ?? null,
          fixKey: fix.key, fixDescription: fix.description, evidence: pf.evidence?.slice(0, 4000) ?? null, status: 'new',
          riskScore: bd.score, riskBreakdown: bd, firstSeen: now, lastSeen: now, dueDate: slaDue(sla, pf.severity, now),
        });
        links.push({ findingId: id, change: 'new' });
        stats.new++;
        if ((vi as { kev?: boolean }).kev) kevNew.push({ findingId: id, vulnId: pf.vulnId, title: pf.title, assetId: asset.id });
        if (pf.severity === 'critical') criticalNew.push({ findingId: id, vulnId: pf.vulnId, title: pf.title, assetId: asset.id });
      } else {
        let status: string = ex.status;
        let change = 'existing';
        let reopen = false;
        let due = ex.dueDate;
        if (ex.status === 'fixed') { status = 'reopened'; change = 'reopened'; reopen = true; due = slaDue(sla, pf.severity, now); }
        else if (ex.status === 'new' || ex.status === 'open' || ex.status === 'reopened') status = 'open';
        updates.push({
          id: ex.id, status, risk: bd.score, bd, severity: pf.severity, installed: pf.installedVersion ?? ex.installedVersion,
          fixedV: pf.fixedVersion ?? ex.fixedVersion, fixKey: fix.key, fixDesc: fix.description, evidence: pf.evidence?.slice(0, 4000) ?? ex.evidence, due, reopen,
        });
        links.push({ findingId: ex.id, change });
        if (change === 'reopened') stats.reopened++; else stats.existing++;
      }
    }
    for (const c of chunks(inserts, 400)) await tx.insert(findings).values(c);
    for (const c of chunks(updates, 1000)) {
      await tx.execute(sql`update findings f set status = v.status::finding_status, risk_score = v.risk, risk_breakdown = v.bd,
        severity = v.severity::severity, installed_version = v.installed, fixed_version = v."fixedV", fix_key = v."fixKey",
        fix_description = v."fixDesc", evidence = v.evidence, due_date = v.due::date, last_seen = ${now.toISOString()}::timestamptz,
        fixed_at = case when v.reopen then null else f.fixed_at end,
        reopened_count = f.reopened_count + case when v.reopen then 1 else 0 end
        from jsonb_to_recordset(${jsonParam(c)}) as v(id uuid, status text, risk int, bd jsonb, severity text, installed text,
          "fixedV" text, "fixKey" text, "fixDesc" text, evidence text, due text, reopen boolean) where f.id = v.id`);
    }

    // 5. Auto-fix: same scanner, assets in this file, not seen now ----------------
    if (!sbomUnmatched && touched.size) {
      const scannerNames = uniq([result.scanner, ...prepared.map((p) => p.pf.scanner)]);
      const fixed = await tx.execute(sql`update findings set status = 'fixed', fixed_at = ${now.toISOString()}::timestamptz
        where tenant_id = ${tenantId} and scanner in (select jsonb_array_elements_text(${jsonParam(scannerNames)}))
          and asset_id in (select jsonb_array_elements_text(${jsonParam([...touched.keys()])})::uuid)
          and status in ('new', 'open', 'reopened')
          and dedup_key not in (select jsonb_array_elements_text(${jsonParam(keys)}))
        returning id`);
      for (const r of fixed.rows as { id: string }[]) links.push({ findingId: r.id, change: 'fixed' });
      stats.fixed = fixed.rows.length;
    }
    for (const c of chunks(links, 3000)) await tx.insert(scanFindings).values(c.map((l) => ({ scanId, ...l }))).onConflictDoNothing();
    const [done] = await tx.update(scans).set({ stats }).where(eq(scans.id, scanId)).returning();
    return done!;
  });

  const [t] = await db.select({ name: tenants.name }).from(tenants).where(eq(tenants.id, tenantId));
  const importer = meta.userId ? (await db.select({ name: users.name }).from(users).where(eq(users.id, meta.userId)))[0]?.name ?? null : null;
  const dto = toScanDto(scan, t?.name ?? '', importer);

  // Post-commit side effects; none may fail the import.
  try {
    await queueEnrichment(newVulnIds);
    await emit('import.completed', tenantId, { scanId: scan.id, scanner: result.scanner, format: scan.format, filename: meta.filename ?? null, stats: dto.stats });
    for (const k of kevNew.slice(0, 25)) await emit('finding.kev', tenantId, { ...k, scanId: scan.id });
    for (const k of criticalNew.slice(0, 25)) await emit('finding.new_critical', tenantId, { ...k, scanId: scan.id });
  } catch { /* notification and enrichment problems never fail an import */ }
  return dto;
}
