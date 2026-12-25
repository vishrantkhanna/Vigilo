// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { ImportResult, ParsedFinding } from '@vigilo/shared';

process.env.DATABASE_URL ??= 'postgres://vigilo:vigilo@localhost:5432/vigilo_core';
process.env.LOG_LEVEL = 'silent';

type Mods = {
  db: typeof import('../db/index.js');
  imp: typeof import('./importService.js');
  risk: typeof import('./risk.js');
  orm: typeof import('drizzle-orm');
};
let m: Mods;
let tenantId: string;
const slug = `test-${Math.random().toString(36).slice(2, 10)}`;

const finding = (vulnId: string, over: Partial<ParsedFinding> = {}): ParsedFinding => ({
  assetKey: 'a1', vulnId, cves: [], title: `Title ${vulnId}`, severity: 'high', cvss3: 7.5, scanner: 'nessus', port: 443, protocol: 'tcp', ...over,
});
const result = (findings: ParsedFinding[], over: Partial<ImportResult> = {}): ImportResult => ({
  format: 'nessus', scanner: 'nessus', assets: [{ key: 'a1', hostname: 'host-a', ip: '10.250.0.1' }], findings, warnings: [], ...over,
});

beforeAll(async () => {
  const db = await import('../db/index.js');
  const imp = await import('./importService.js');
  const risk = await import('./risk.js');
  const orm = await import('drizzle-orm');
  m = { db, imp, risk, orm };
  await db.runMigrations();
  const [t] = await db.db.insert(db.schema.tenants).values({ name: 'Test Org', slug }).returning();
  tenantId = t!.id;
});

afterAll(async () => {
  const { db, schema } = m.db;
  const { eq, like } = m.orm;
  await db.delete(schema.auditLog).where(eq(schema.auditLog.tenantId, tenantId));
  await db.delete(schema.tenants).where(eq(schema.tenants.id, tenantId));
  await db.delete(schema.vulnerabilities).where(like(schema.vulnerabilities.id, 'TESTV-%'));
  await m.db.pool.end();
});

async function getFinding(vulnId: string, scanner = 'nessus') {
  const { db, schema } = m.db;
  const { and, eq } = m.orm;
  const [f] = await db.select().from(schema.findings)
    .where(and(eq(schema.findings.tenantId, tenantId), eq(schema.findings.vulnId, vulnId), eq(schema.findings.scanner, scanner)));
  return f!;
}

describe('import lifecycle', () => {
  it('creates assets and new findings with SLA due dates and risk', async () => {
    const scan = await m.imp.ingest(tenantId, result([finding('TESTV-1'), finding('TESTV-2', { severity: 'critical', cvss3: 9.8 })]), { filename: 'one.nessus' });
    expect(scan.stats).toMatchObject({ assets: 1, findings: 2, new: 2, reopened: 0, existing: 0, fixed: 0 });
    const f = await getFinding('TESTV-1');
    expect(f.status).toBe('new');
    expect(f.riskScore).toBeGreaterThan(0);
    const days = Math.round((new Date(f.dueDate!).getTime() - new Date(f.firstSeen.toISOString().slice(0, 10)).getTime()) / 86400000);
    expect(days).toBe(30);
    const c = await getFinding('TESTV-2');
    const cdays = Math.round((new Date(c.dueDate!).getTime() - new Date(c.firstSeen.toISOString().slice(0, 10)).getTime()) / 86400000);
    expect(cdays).toBe(15);
    const [a] = await m.db.db.select().from(m.db.schema.assets).where(m.orm.eq(m.db.schema.assets.tenantId, tenantId));
    expect(a!.criticality).toBe(3);
    expect(a!.sources).toContain('nessus');
  });

  it('marks seen findings open, unseen ones fixed, and new ones new', async () => {
    const scan = await m.imp.ingest(tenantId, result([finding('TESTV-1'), finding('TESTV-3')]));
    expect(scan.stats).toMatchObject({ new: 1, existing: 1, fixed: 1, reopened: 0 });
    expect((await getFinding('TESTV-1')).status).toBe('open');
    const fixed = await getFinding('TESTV-2');
    expect(fixed.status).toBe('fixed');
    expect(fixed.fixedAt).not.toBeNull();
    expect((await getFinding('TESTV-3')).status).toBe('new');
  });

  it('reopens a fixed finding that reappears', async () => {
    const scan = await m.imp.ingest(tenantId, result([finding('TESTV-1'), finding('TESTV-2', { severity: 'critical', cvss3: 9.8 }), finding('TESTV-3')]));
    expect(scan.stats).toMatchObject({ reopened: 1, existing: 2, new: 0, fixed: 0 });
    const f = await getFinding('TESTV-2');
    expect(f.status).toBe('reopened');
    expect(f.reopenedCount).toBe(1);
    expect(f.fixedAt).toBeNull();
    // A reopened finding seen again becomes open.
    await m.imp.ingest(tenantId, result([finding('TESTV-1'), finding('TESTV-2', { severity: 'critical', cvss3: 9.8 }), finding('TESTV-3')]));
    expect((await getFinding('TESTV-2')).status).toBe('open');
  });

  it('only auto-fixes findings of the same scanner on assets present in the file', async () => {
    await m.imp.ingest(tenantId, result([finding('TESTV-9', { scanner: 'qualys' })], { scanner: 'qualys', format: 'qualys' }));
    expect((await getFinding('TESTV-1')).status).toBe('open');
    expect((await getFinding('TESTV-9', 'qualys')).status).toBe('new');
    // A file for a different asset leaves host-a untouched.
    await m.imp.ingest(tenantId, result([finding('TESTV-5')], { assets: [{ key: 'a1', hostname: 'host-b', ip: '10.250.0.2' }] }));
    expect((await getFinding('TESTV-1')).status).toBe('open');
  });

  it('keeps risk_accepted findings accepted whether or not they are seen', async () => {
    const { db, schema } = m.db;
    const { eq } = m.orm;
    const f = await getFinding('TESTV-3');
    await db.update(schema.findings).set({ status: 'risk_accepted' }).where(eq(schema.findings.id, f.id));
    await m.imp.ingest(tenantId, result([finding('TESTV-1'), finding('TESTV-2', { severity: 'critical', cvss3: 9.8 })]));
    expect((await getFinding('TESTV-3')).status).toBe('risk_accepted');
    await m.imp.ingest(tenantId, result([finding('TESTV-1'), finding('TESTV-2', { severity: 'critical', cvss3: 9.8 }), finding('TESTV-3')]));
    expect((await getFinding('TESTV-3')).status).toBe('risk_accepted');
  });

  it('records scan_findings changes', async () => {
    const { db, schema } = m.db;
    const { eq, sql } = m.orm;
    const scan = await m.imp.ingest(tenantId, result([finding('TESTV-1')]));
    const rows = await db.select({ change: schema.scanFindings.change, n: sql<number>`count(*)::int` }).from(schema.scanFindings)
      .where(eq(schema.scanFindings.scanId, scan.id)).groupBy(schema.scanFindings.change);
    const map = Object.fromEntries(rows.map((r) => [r.change, r.n]));
    expect(map.existing).toBe(1);
    expect(map.fixed).toBeGreaterThanOrEqual(1);
  });
});

describe('asset merge', () => {
  it('matches by hostname case-insensitively and merges ips', async () => {
    const { db, schema } = m.db;
    const { eq } = m.orm;
    await m.imp.ingest(tenantId, result([], { assets: [{ key: 'a1', hostname: 'HOST-A', ip: '10.250.0.77', mac: 'AA:BB:CC:00:00:01', os: 'Test OS' }] }));
    const rows = await db.select().from(schema.assets).where(eq(schema.assets.tenantId, tenantId));
    const host = rows.filter((a) => a.hostname === 'host-a');
    expect(host).toHaveLength(1);
    expect(host[0]!.ips).toEqual(expect.arrayContaining(['10.250.0.1', '10.250.0.77']));
    expect(host[0]!.macs).toContain('aa:bb:cc:00:00:01');
    expect(host[0]!.os).toBe('Test OS');
  });

  it('matches by cloud id, then mac, then ip', async () => {
    const { db, schema } = m.db;
    const { eq } = m.orm;
    await m.imp.ingest(tenantId, result([], { assets: [{ key: 'c', hostname: 'cloud-1', cloudId: 'i-test123', ip: '10.250.1.1' }] }));
    await m.imp.ingest(tenantId, result([], { assets: [{ key: 'c', hostname: 'renamed', cloudId: 'i-test123' }] }));
    await m.imp.ingest(tenantId, result([], { assets: [{ key: 'm', mac: 'aa:bb:cc:00:00:01', hostname: 'other-name' }] }));
    await m.imp.ingest(tenantId, result([], { assets: [{ key: 'i', ip: '10.250.1.1' }] }));
    const rows = await db.select().from(schema.assets).where(eq(schema.assets.tenantId, tenantId));
    expect(rows.filter((a) => a.cloudId === 'i-test123')).toHaveLength(1);
    expect(rows).toHaveLength(3); // host-a, host-b, cloud-1
  });
});

describe('vulnerability upsert', () => {
  it('never overwrites richer data with nulls', async () => {
    const { db, schema } = m.db;
    const { eq } = m.orm;
    await db.insert(schema.vulnerabilities).values({ id: 'TESTV-RICH', title: 'Rich Title', cvss3: 9.8, cvss3Vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', kev: true, epss: 0.9 });
    await m.imp.ingest(tenantId, result([finding('TESTV-RICH', { title: 'Poor', cvss3: undefined, severity: 'medium' })]));
    const [v] = await db.select().from(schema.vulnerabilities).where(eq(schema.vulnerabilities.id, 'TESTV-RICH'));
    expect(v).toMatchObject({ title: 'Rich Title', cvss3: 9.8, kev: true, epss: 0.9 });
    const f = await getFinding('TESTV-RICH');
    expect(f.riskScore).toBeGreaterThanOrEqual(60); // scored with KEV intel, not the scanner severity
  });
});

describe('risk services', () => {
  it('recomputeRisk reflects asset criticality changes', async () => {
    const { db, schema } = m.db;
    const { eq } = m.orm;
    await m.imp.ingest(tenantId, result([finding('TESTV-1')])); // an earlier empty scan of host-a marked it fixed
    const before = (await getFinding('TESTV-1')).riskScore;
    const f1 = await getFinding('TESTV-1');
    await db.update(schema.assets).set({ criticality: 5, internetFacing: true }).where(eq(schema.assets.id, f1.assetId));
    const n = await m.risk.recomputeRisk({ tenantId });
    expect(n).toBeGreaterThan(0);
    expect((await getFinding('TESTV-1')).riskScore).toBeGreaterThan(before);
  });

  it('expireAcceptances expires and reopens findings', async () => {
    const { db, schema } = m.db;
    const { eq } = m.orm;
    const f = await getFinding('TESTV-3');
    const [a] = await db.insert(schema.riskAcceptances).values({
      tenantId, findingIds: [f.id], reason: 'test', expiresAt: new Date(Date.now() - 60000), status: 'active',
    }).returning();
    const n = await m.risk.expireAcceptances();
    expect(n).toBeGreaterThanOrEqual(1);
    const [row] = await db.select().from(schema.riskAcceptances).where(eq(schema.riskAcceptances.id, a!.id));
    expect(row!.status).toBe('expired');
    expect((await getFinding('TESTV-3')).status).toBe('reopened');
  });

  it('snapshotExposure writes today for the tenant', async () => {
    const { db, schema } = m.db;
    const { and, eq } = m.orm;
    await m.risk.snapshotExposure();
    const today = new Date().toISOString().slice(0, 10);
    const [h] = await db.select().from(schema.exposureHistory).where(and(eq(schema.exposureHistory.tenantId, tenantId), eq(schema.exposureHistory.day, today)));
    expect(h).toBeTruthy();
    expect(['A', 'B', 'C', 'D', 'F']).toContain(h!.grade);
    expect((h!.counts as { open: number }).open).toBeGreaterThan(0);
  });
});
