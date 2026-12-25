// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { describe, expect, it } from 'vitest';
import { detectFormat, parseImport } from './index.js';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const fixture = (name: string): string => readFileSync(fileURLToPath(new URL(`../../test/fixtures/${name}`, import.meta.url)), 'utf8');

describe('trivy importer', () => {
  const c = fixture('sample-trivy.json');
  it('detects and parses', () => {
    expect(detectFormat('t.json', c)).toBe('trivy');
    const r = parseImport('trivy', c);
    expect(r.assets).toHaveLength(1);
    expect(r.assets[0]).toMatchObject({ type: 'container', key: 'registry.example-org-1.example/shop/api:1.8.2' });
    expect(r.findings).toHaveLength(5);
    const log4j = r.findings.find((f) => f.vulnId === 'CVE-2021-44228')!;
    expect(log4j).toMatchObject({ severity: 'critical', cvss3: 10, component: 'org.apache.logging.log4j:log4j-core', ecosystem: 'maven', installedVersion: '2.14.1', fixedVersion: '2.17.1' });
    expect(r.findings.find((f) => f.component === 'libnghttp2-14')).toMatchObject({ ecosystem: 'debian', severity: 'high' });
    expect(r.findings.find((f) => f.component === 'zlib1g')?.severity).toBe('info');
    expect(r.findings.find((f) => f.component === 'example-lib')?.vulnId).toBe('trivy:GHSA-xxxx-yyyy-zzzz');
  });
  it('honours assetName and rejects other JSON', () => {
    expect(parseImport('trivy', c, { assetName: 'api' }).assets[0].key).toBe('api');
    expect(() => parseImport('trivy', '{"a":1}')).toThrow(/Trivy/);
    expect(() => parseImport('trivy', 'nope')).toThrow(/Trivy/);
  });
});

describe('grype importer', () => {
  const c = fixture('sample-grype.json');
  it('detects and parses', () => {
    expect(detectFormat('g.json', c)).toBe('grype');
    const r = parseImport('grype', c);
    expect(r.assets[0]).toMatchObject({ key: 'registry.example-org-2.example/billing/web:2.3.0', type: 'container' });
    expect(r.findings).toHaveLength(3);
    expect(r.findings[0]).toMatchObject({ vulnId: 'CVE-2021-44228', severity: 'critical', cvss3: 10, ecosystem: 'maven', fixedVersion: '2.17.1' });
    expect(r.findings[1]).toMatchObject({ vulnId: 'CVE-2022-22965', cves: ['CVE-2022-22965'], severity: 'high' });
    expect(r.findings[2]).toMatchObject({ severity: 'info', ecosystem: 'debian' });
    expect(r.findings[2].fixedVersion).toBeUndefined();
  });
  it('rejects other JSON', () => { expect(() => parseImport('grype', '{}')).toThrow(/Grype/); });
});

describe('sarif importer', () => {
  const c = fixture('sample.sarif');
  it('detects and parses', () => {
    expect(detectFormat('r.sarif', c)).toBe('sarif');
    const r = parseImport('sarif', c);
    expect(r.assets).toEqual([{ key: 'ExampleScan', hostname: 'ExampleScan', type: 'application' }]);
    expect(r.findings.map((f) => f.severity)).toEqual(['high', 'high', 'low', 'medium']);
    expect(r.findings[0]).toMatchObject({ vulnId: 'examplescan:js/sql-injection', component: 'src/db/orders.js' });
    expect(r.findings[0].evidence).toContain('orders.js:42');
    expect(parseImport('sarif', c, { assetName: 'shop' }).assets[0].key).toBe('shop');
  });
  it('uses security-severity when present', () => {
    const doc = JSON.parse(c);
    doc.runs[0].tool.driver.rules[0].properties['security-severity'] = '9.5';
    expect(parseImport('sarif', JSON.stringify(doc)).findings[0].severity).toBe('critical');
  });
  it('rejects other JSON', () => { expect(() => parseImport('sarif', '{}')).toThrow(/SARIF/); });
});

describe('sbom importers', () => {
  it('parses CycloneDX JSON with vulnerabilities', () => {
    const c = fixture('sample-cyclonedx.json');
    expect(detectFormat('b.json', c)).toBe('cyclonedx');
    const r = parseImport('cyclonedx', c);
    expect(r.assets[0]).toMatchObject({ key: 'example-shop', type: 'application' });
    expect(r.components).toHaveLength(4);
    expect(r.components![0]).toMatchObject({ name: 'org.apache.logging.log4j:log4j-core', ecosystem: 'maven', version: '2.14.1' });
    expect(r.components!.map((x) => x.ecosystem)).toEqual(['maven', 'maven', 'npm', 'pypi']);
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0]).toMatchObject({ vulnId: 'CVE-2021-44228', severity: 'critical', cvss3: 10, ecosystem: 'maven', installedVersion: '2.14.1' });
  });
  it('parses CycloneDX XML', () => {
    const c = fixture('sample-cyclonedx.xml');
    expect(detectFormat('b.xml', c)).toBe('cyclonedx');
    const r = parseImport('cyclonedx', c, {});
    expect(r.assets[0].key).toBe('example-portal');
    expect(r.components!.map((x) => x.ecosystem)).toEqual(['npm', 'golang']);
    expect(r.findings[0]).toMatchObject({ vulnId: 'CVE-2023-44487', severity: 'high', cvss3: 7.5, component: 'golang.org/x/net' });
  });
  it('parses SPDX', () => {
    const c = fixture('sample-spdx.json');
    expect(detectFormat('s.json', c)).toBe('spdx');
    const r = parseImport('spdx', c, { assetName: 'worker' });
    expect(r.assets[0].key).toBe('worker');
    expect(r.findings).toEqual([]);
    expect(r.components!.map((x) => x.ecosystem)).toEqual(['maven', 'pypi', 'ubuntu']);
  });
  it('rejects wrong input', () => {
    expect(() => parseImport('cyclonedx', '{}')).toThrow(/CycloneDX/);
    expect(() => parseImport('spdx', '{}')).toThrow(/SPDX/);
  });
});
