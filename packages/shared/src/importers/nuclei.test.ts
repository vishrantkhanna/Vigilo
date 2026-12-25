// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { describe, expect, it } from 'vitest';
import { detectFormat, parseImport } from './index.js';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const fixture = (name: string): string => readFileSync(fileURLToPath(new URL(`../../test/fixtures/${name}`, import.meta.url)), 'utf8');

describe('nuclei importer', () => {
  const c = fixture('sample-nuclei.jsonl');
  it('detects JSONL and JSON array', () => {
    expect(detectFormat('n.jsonl', c)).toBe('nuclei');
    expect(detectFormat('n.json', JSON.stringify(c.trim().split('\n').map((l) => JSON.parse(l))))).toBe('nuclei');
  });
  it('parses records', () => {
    const r = parseImport('nuclei', c);
    expect(r.assets.map((a) => a.key)).toEqual(['web01.example-org-1.example', 'app01.example-org-1.example', '192.0.2.12']);
    expect(r.assets[2].ip).toBe('192.0.2.12');
    expect(r.findings[0]).toMatchObject({ vulnId: 'CVE-2021-41773', severity: 'critical', cvss3: 9.8, port: 443 });
    expect(r.findings[0].cves).toEqual(['CVE-2021-41773']);
    expect(r.findings[1]).toMatchObject({ vulnId: 'CVE-2022-22965', port: 8080 });
    expect(r.findings[2]).toMatchObject({ vulnId: 'nuclei:http-missing-security-headers', severity: 'info' });
    expect(r.findings[3]).toMatchObject({ severity: 'medium', port: 8443 });
  });
  it('warns on bad record and throws on garbage', () => {
    const r = parseImport('nuclei', '{"foo":1}\n' + c);
    expect(r.warnings.length).toBe(1);
    expect(() => parseImport('nuclei', 'garbage')).toThrow(/Nuclei/);
  });
});
