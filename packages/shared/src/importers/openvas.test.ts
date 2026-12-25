// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { describe, expect, it } from 'vitest';
import { detectFormat, parseImport } from './index.js';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const fixture = (name: string): string => readFileSync(fileURLToPath(new URL(`../../test/fixtures/${name}`, import.meta.url)), 'utf8');

describe('openvas importer', () => {
  const c = fixture('sample-openvas.xml');
  it('detects', () => { expect(detectFormat('r.xml', c)).toBe('openvas'); });
  it('parses results', () => {
    const r = parseImport('openvas', c);
    expect(r.assets.map((a) => a.key)).toEqual(['10.40.1.5', '10.40.1.6']);
    expect(r.assets[0].fqdn).toBe('web02.example-org-1.example');
    expect(r.findings).toHaveLength(3);
    expect(r.findings[0]).toMatchObject({ vulnId: 'CVE-2021-41773', severity: 'high', cvss3: 7.5, port: 80, protocol: 'tcp' });
    expect(r.findings[0].cvss3Vector).toMatch(/^CVSS:3.1/);
    expect(r.findings[1].vulnId).toBe('CVE-2023-44487');
    expect(r.findings[2]).toMatchObject({ severity: 'info', vulnId: 'openvas:1.3.6.1.4.1.25623.1.0.102002' });
  });
  it('rejects other XML', () => { expect(() => parseImport('openvas', '<a/>')).toThrow(/OpenVAS/); });
});
