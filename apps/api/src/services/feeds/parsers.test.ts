// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { describe, expect, it } from 'vitest';
import { cvss3BaseScore } from './cvss.js';
import { extractCves, parseCveV5, parseDeltaLog, parseEpss, parseFeedXml, parseGhsa, parseKev, parseNvd, summarizeOsv } from './parsers.js';

describe('KEV parser', () => {
  const kev = { vulnerabilities: [
    { cveID: 'CVE-2024-3400', vendorProject: 'Palo Alto Networks', product: 'PAN-OS', vulnerabilityName: 'PAN-OS Command Injection', dateAdded: '2024-04-12', shortDescription: 'Command injection.', dueDate: '2024-04-19', knownRansomwareCampaignUse: 'Unknown' },
    { cveID: 'CVE-2023-1234', vendorProject: 'Example', product: 'Widget', vulnerabilityName: 'Widget RCE', dateAdded: '2023-01-02', dueDate: '2023-01-23', knownRansomwareCampaignUse: 'Known' },
    { cveID: 'bogus' },
  ] };
  it('maps fields and ransomware flag, skips bad rows', () => {
    const p = parseKev(kev);
    expect(p).toHaveLength(2);
    expect(p[0]).toMatchObject({ id: 'CVE-2024-3400', kev: true, kevDateAdded: '2024-04-12', kevDueDate: '2024-04-19', kevRansomware: false, vendor: 'Palo Alto Networks', product: 'PAN-OS', title: 'PAN-OS Command Injection' });
    expect(p[1]!.kevRansomware).toBe(true);
  });
  it('tolerates garbage', () => { expect(parseKev(null)).toEqual([]); expect(parseKev({})).toEqual([]); });
});

describe('EPSS parser', () => {
  it('converts string numbers', () => {
    expect(parseEpss({ data: [{ cve: 'cve-2024-3400', epss: '0.95', percentile: '0.99', date: '2024-05-01' }, { cve: 'CVE-1', epss: 'x', percentile: '1' }] }))
      .toEqual([{ id: 'CVE-2024-3400', epss: 0.95, percentile: 0.99 }]);
  });
});

describe('NVD parser', () => {
  const nvd = { totalResults: 1, vulnerabilities: [{ cve: {
    id: 'CVE-2024-0001', published: '2024-01-02T10:00:00.000', lastModified: '2024-01-05T10:00:00.000',
    descriptions: [{ lang: 'es', value: 'hola' }, { lang: 'en', value: 'A flaw in Example. It is bad.' }],
    metrics: {
      cvssMetricV31: [{ type: 'Secondary', cvssData: { baseScore: 5, vectorString: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N' } }, { type: 'Primary', cvssData: { baseScore: 9.8, vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } }],
      cvssMetricV40: [{ type: 'Secondary', cvssData: { baseScore: 9.3, vectorString: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N' } }],
    },
    weaknesses: [{ description: [{ lang: 'en', value: 'CWE-79' }, { lang: 'en', value: 'NVD-CWE-Other' }] }],
    references: [{ url: 'https://example.com/advisory', tags: ['Vendor Advisory'] }, { url: 'https://exploit.example/poc', tags: ['Exploit', 'Third Party Advisory'] }],
  } }] };
  it('extracts primary metrics, cwes, exploit refs', () => {
    const { patches, total } = parseNvd(nvd);
    expect(total).toBe(1);
    const p = patches[0]!;
    expect(p).toMatchObject({ id: 'CVE-2024-0001', description: 'A flaw in Example. It is bad.', cvss3: 9.8, cvss4: 9.3, cwes: ['CWE-79'], exploitAvailable: true, exploitRefs: ['https://exploit.example/poc'] });
    expect(p.cvss3Vector).toContain('CVSS:3.1/AV:N');
    expect(p.publishedAt?.getUTCFullYear()).toBe(2024);
    expect(p.references).toHaveLength(2);
  });
  it('leaves exploitAvailable undefined with no exploit refs', () => {
    const c = JSON.parse(JSON.stringify(nvd)); c.vulnerabilities[0].cve.references = [{ url: 'https://a.example', tags: [] }];
    expect(parseNvd(c).patches[0]!.exploitAvailable).toBeUndefined();
  });
});

describe('CVE List V5', () => {
  const delta = [
    { fetchTime: '2024-05-02T10:00:00Z', numberOfChanges: 2, new: [{ cveId: 'CVE-2024-1111', githubLink: 'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2024/1xxx/CVE-2024-1111.json' }], updated: [{ cveId: 'CVE-2023-0002', githubLink: 'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2023/0xxx/CVE-2023-0002.json' }], error: [] },
    { fetchTime: '2024-05-01T10:00:00Z', new: [{ cveId: 'CVE-2024-0009', githubLink: 'https://raw.githubusercontent.com/x' }], updated: [] },
  ];
  it('filters by cursor and reports latest', () => {
    const all = parseDeltaLog(delta, null);
    expect(all.entries.map((e) => e.cveId)).toEqual(['CVE-2024-1111', 'CVE-2023-0002', 'CVE-2024-0009']);
    expect(all.latest).toBe('2024-05-02T10:00:00Z');
    const since = parseDeltaLog(delta, '2024-05-01T10:00:00Z');
    expect(since.entries.map((e) => e.cveId)).toEqual(['CVE-2024-1111', 'CVE-2023-0002']);
    expect(since.entries[0]!.kind).toBe('new');
  });
  it('maps CNA container', () => {
    const p = parseCveV5({ cveMetadata: { cveId: 'CVE-2024-1111', state: 'PUBLISHED', datePublished: '2024-05-01T00:00:00.000Z', dateUpdated: '2024-05-02T00:00:00.000Z' },
      containers: { cna: { title: 'Example RCE', descriptions: [{ lang: 'en', value: 'Remote code execution.' }],
        metrics: [{ cvssV3_1: { baseScore: 8.8, vectorString: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H' } }, { cvssV4_0: { baseScore: 8.7, vectorString: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N' } }],
        problemTypes: [{ descriptions: [{ cweId: 'CWE-94', description: 'x' }] }], references: [{ url: 'https://a.example/x', tags: ['exploit'] }], affected: [{ vendor: 'Example', product: 'Widget' }] } } });
    expect(p).toMatchObject({ id: 'CVE-2024-1111', title: 'Example RCE', cvss3: 8.8, cvss4: 8.7, cwes: ['CWE-94'], vendor: 'Example', product: 'Widget', exploitAvailable: true });
  });
  it('skips rejected CVEs', () => {
    expect(parseCveV5({ cveMetadata: { cveId: 'CVE-2024-2', state: 'REJECTED' }, containers: { cna: {} } })).toBeNull();
  });
});

describe('GHSA parser', () => {
  it('maps cvss vectors by version and adds the advisory link', () => {
    const r = parseGhsa([
      { ghsa_id: 'GHSA-aaaa-bbbb-cccc', cve_id: 'CVE-2024-5555', summary: 'S', html_url: 'https://github.com/advisories/GHSA-aaaa-bbbb-cccc', cvss: { vector_string: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', score: 9.8 }, cwes: [{ cwe_id: 'CWE-20' }], references: ['https://x.example'] },
      { ghsa_id: 'GHSA-no-cve', cve_id: null },
    ]);
    expect(r).toHaveLength(1);
    expect(r[0]!.patch).toMatchObject({ id: 'CVE-2024-5555', cvss3: 9.8, cwes: ['CWE-20'] });
    expect(r[0]!.patch.references).toContain('https://github.com/advisories/GHSA-aaaa-bbbb-cccc');
  });
});

describe('OSV summary', () => {
  const osv = { id: 'GHSA-xxxx-yyyy-zzzz', aliases: ['CVE-2024-9999'], summary: 'Prototype pollution', details: 'Long text',
    severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
    affected: [{ package: { name: 'lodash', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }] }, { package: { name: 'other', ecosystem: 'npm' }, ranges: [{ events: [{ fixed: '9.9.9' }] }] }],
    references: [{ type: 'WEB', url: 'https://example.com/a' }] };
  it('prefers the CVE alias, derives severity and fixed version for the component', () => {
    const s = summarizeOsv(osv, 'lodash', 'npm');
    expect(s).toMatchObject({ vulnId: 'CVE-2024-9999', cves: ['CVE-2024-9999'], severity: 'critical', cvss3: 9.8, fixedVersion: '4.17.21' });
  });
  it('falls back to database_specific severity and the OSV id', () => {
    const s = summarizeOsv({ id: 'PYSEC-2024-1', database_specific: { severity: 'MODERATE' } });
    expect(s).toMatchObject({ vulnId: 'PYSEC-2024-1', severity: 'medium', cves: [] });
  });
});

describe('CVSS v3 calculator', () => {
  it('matches known scores', () => {
    expect(cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toBe(9.8);
    expect(cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N')).toBe(6.1);
    expect(cvss3BaseScore('CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H')).toBe(7.8);
    expect(cvss3BaseScore('CVSS:4.0/AV:N')).toBeNull();
  });
});

describe('RSS and Atom parsing', () => {
  const rss = `<?xml version="1.0"?><rss version="2.0"><channel><title>T</title>
    <item><title>Attackers exploit CVE-2024-3400 in the wild</title><link>https://news.example/a</link><pubDate>Mon, 06 May 2024 10:00:00 GMT</pubDate><description><![CDATA[Also mentions cve-2023-4863 and CVE-2024-3400.]]></description></item>
    <item><title>No cves here</title><link>https://news.example/b</link></item>
    <item><title>Bad link</title><link>javascript:alert(1)</link></item></channel></rss>`;
  const atom = `<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>Advisory ICSA-1 CVE-2024-1000</title><link rel="alternate" href="https://atom.example/1"/><updated>2024-05-01T00:00:00Z</updated><summary>x</summary></entry></feed>`;
  it('parses RSS 2.0 items, dedupes and uppercases CVEs, drops non-http links', () => {
    const e = parseFeedXml(rss);
    expect(e).toHaveLength(2);
    expect(e[0]!.cves.sort()).toEqual(['CVE-2023-4863', 'CVE-2024-3400']);
    expect(e[0]!.publishedAt?.toISOString()).toBe('2024-05-06T10:00:00.000Z');
    expect(e[1]!.cves).toEqual([]);
  });
  it('parses Atom', () => {
    const e = parseFeedXml(atom);
    expect(e).toEqual([{ title: 'Advisory ICSA-1 CVE-2024-1000', url: 'https://atom.example/1', publishedAt: new Date('2024-05-01T00:00:00Z'), cves: ['CVE-2024-1000'] }]);
  });
  it('returns nothing for invalid XML', () => { expect(parseFeedXml('not xml at all')).toEqual([]); });
  it('extracts CVE ids', () => { expect(extractCves('see CVE-2024-12345 and cve-2021-44228, CVE-2024-12345')).toEqual(['CVE-2024-12345', 'CVE-2021-44228']); });
});
