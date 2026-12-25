// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { describe, expect, it } from 'vitest';
import { detectFormat, parseImport } from './index.js';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const fixture = (name: string): string => readFileSync(fileURLToPath(new URL(`../../test/fixtures/${name}`, import.meta.url)), 'utf8');

describe('qualys importer', () => {
  it('parses SCAN output', () => {
    const c = fixture('sample-qualys.xml');
    expect(detectFormat('q.xml', c)).toBe('qualys');
    const r = parseImport('qualys', c);
    expect(r.assets.map((a) => a.key)).toEqual(['192.0.2.40', '10.20.0.12']);
    expect(r.assets[0].hostname).toBe('vpn01');
    expect(r.assets[1].hostname).toBeUndefined();
    const f = r.findings;
    expect(f[0]).toMatchObject({ vulnId: 'CVE-2024-3400', severity: 'critical', cvss3: 10, port: 443, protocol: 'tcp' });
    expect(f[1]).toMatchObject({ vulnId: 'qualys:38628', severity: 'medium' });
    expect(f.find((x) => x.pluginId === '82023')?.severity).toBe('info');
    expect(f.find((x) => x.pluginId === '150100')?.cves).toEqual(['CVE-2021-41773']);
  });
  it('parses host detection output', () => {
    const c = fixture('sample-qualys-vmdetection.xml');
    expect(detectFormat('q.xml', c)).toBe('qualys');
    const r = parseImport('qualys', c);
    expect(r.assets[0]).toMatchObject({ ip: '10.30.4.8', hostname: 'app01', fqdn: 'app01.example-org-2.example' });
    expect(r.findings[0]).toMatchObject({ vulnId: 'CVE-2022-22965', severity: 'critical', port: 8080 });
    expect(r.findings[1]).toMatchObject({ vulnId: 'qualys:38170', severity: 'low' });
  });
  it('rejects other XML', () => { expect(() => parseImport('qualys', '<a/>')).toThrow(/Qualys/); });
});
