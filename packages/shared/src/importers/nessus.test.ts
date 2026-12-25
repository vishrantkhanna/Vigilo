// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { describe, expect, it } from 'vitest';
import { detectFormat, parseImport } from './index.js';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const fixture = (name: string): string => readFileSync(fileURLToPath(new URL(`../../test/fixtures/${name}`, import.meta.url)), 'utf8');

describe('nessus importer', () => {
  const content = fixture('sample.nessus');
  const r = parseImport('nessus', content);
  it('detects by extension and content', () => {
    expect(detectFormat('x.nessus', '')).toBe('nessus');
    expect(detectFormat('scan.xml', content)).toBe('nessus');
  });
  it('parses hosts', () => {
    expect(r.assets).toHaveLength(2);
    const a = r.assets[0];
    expect(a.ip).toBe('10.10.1.21');
    expect(a.fqdn).toBe('web01.example-org-1.example');
    expect(a.mac).toBe('00:50:56:aa:bb:01');
    expect(a.os).toContain('Ubuntu');
  });
  it('maps findings, skipping severity 0 without CVE but keeping those with one', () => {
    expect(r.findings.map((f) => f.vulnId)).toEqual(['CVE-2021-44228', 'CVE-2021-41773', 'nessus:71049', 'CVE-2023-4966', 'CVE-2023-44487']);
    const log4j = r.findings[0];
    expect(log4j.severity).toBe('critical');
    expect(log4j.cvss3).toBe(10);
    expect(log4j.cvss3Vector).toContain('CVSS:3.0');
    expect(log4j.port).toBe(8080);
    expect(log4j.protocol).toBe('tcp');
    expect(log4j.exploitAvailable).toBe(true);
    expect(log4j.evidence).toContain('2.14.1');
    expect(log4j.title).toContain('<');
    expect(r.findings[2].severity).toBe('medium');
    expect(r.findings[4].severity).toBe('info');
  });
  it('rejects non-Nessus input', () => {
    expect(() => parseImport('nessus', '<foo/>')).toThrow(/Nessus/);
    expect(() => parseImport('nessus', 'not xml')).toThrow();
  });
  it('rejects entity declarations', () => {
    expect(() => parseImport('nessus', '<!DOCTYPE x [<!ENTITY a "b">]><NessusClientData_v2/>')).toThrow(/entity/i);
  });
});
