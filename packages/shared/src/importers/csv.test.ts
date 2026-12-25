// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { describe, expect, it } from 'vitest';
import { autoCsvMapping, detectFormat, parseImport } from './index.js';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const fixture = (name: string): string => readFileSync(fileURLToPath(new URL(`../../test/fixtures/${name}`, import.meta.url)), 'utf8');

describe('csv importer', () => {
  const c = fixture('sample.csv');
  it('guesses columns', () => {
    const m = autoCsvMapping(['Host', 'IP Address', 'Operating System', 'Plugin ID', 'CVE', 'Title', 'Risk', 'CVSS', 'Port', 'Protocol', 'Solution']);
    expect(m).toMatchObject({ hostname: 'Host', ip: 'IP Address', os: 'Operating System', vulnId: 'Plugin ID', cve: 'CVE', title: 'Title', severity: 'Risk', cvss: 'CVSS', port: 'Port', protocol: 'Protocol', solution: 'Solution' });
    expect(autoCsvMapping(['hostname', 'cves', 'remediation', 'asset'])).toMatchObject({ hostname: 'hostname', cve: 'cves', solution: 'remediation' });
  });
  it('detects and parses', () => {
    expect(detectFormat('x.csv', c)).toBe('csv');
    expect(detectFormat('export.txt', c)).toBe('csv');
    const r = parseImport('csv', c);
    expect(r.assets.map((a) => a.key)).toEqual(['10.10.1.21', '10.10.2.30', '10.10.3.5']);
    expect(r.findings).toHaveLength(5);
    expect(r.findings[0]).toMatchObject({ vulnId: 'CVE-2021-44228', severity: 'critical', cvss3: 10, port: 8080 });
    expect(r.findings[2].cves).toEqual(['CVE-2023-4966', 'CVE-2023-44487']);
    expect(r.findings[3]).toMatchObject({ vulnId: 'csv:71049', severity: 'low' });
    expect(r.findings[4]).toMatchObject({ vulnId: 'CVE-2022-22965', severity: 'high', cvss3: 8.9 });
  });
  it('uses an explicit mapping', () => {
    const r = parseImport('csv', 'a,b,c\nh1,CVE-2021-44228,9.8\n', { csvMapping: { hostname: 'a', cve: 'b', cvss: 'c' } });
    expect(r.findings[0]).toMatchObject({ vulnId: 'CVE-2021-44228', severity: 'critical', cvss3: 9.8 });
  });
  it('throws when nothing usable', () => { expect(() => parseImport('csv', 'foo,bar\n1,2\n')).toThrow(/CSV/); });
});

describe('detectFormat', () => {
  it('returns null for unknown content', () => {
    expect(detectFormat('x.bin', '\u0000\u0001')).toBeNull();
    expect(detectFormat('x.json', '{"hello":"world"}')).toBeNull();
    expect(detectFormat('x.xml', '<foo/>')).toBeNull();
  });
});
