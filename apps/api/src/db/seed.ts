// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
/**
 * Sample data for demos and development. EVERYTHING created here is fictional ("Example Org 1/2/3",
 * *.example domains, 10.x addresses) except the CVE identifiers, which are real public records (see
 * seed-data/cves.ts). Run with `npm run seed -w apps/api` or SEED_SAMPLE_DATA=true on first start.
 *
 * Sample logins (created only by this seed, password for all of them is "vigilo-demo"):
 *   analyst@vigilo.example, analyst2@vigilo.example    role analyst, all organisations
 *   viewer@vigilo.example, viewer2@vigilo.example      role viewer, all organisations
 *   viewer@example-org-1.example                       role tenant_viewer, Example Org 1 only
 *   viewer@example-org-2.example                       role tenant_viewer, Example Org 2 only
 * Change or delete these accounts before exposing an instance to anyone else.
 */
import bcrypt from 'bcryptjs';
import { fileURLToPath } from 'node:url';
import { eq, sql } from 'drizzle-orm';
import {
  DEFAULT_SLA_DAYS, computeFixKey, dedupKey, severityFromCvss, type AssetType, type Severity,
} from '@vigilo/shared';
import { db, pool, runMigrations, schema } from './index.js';
import { SEED_CVES, type SeedCve } from './seed-data/cves.js';
import { recomputeRisk, riskFor, snapshotExposure } from '../services/risk.js';
import { chunks, dayString } from '../services/core-common.js';
import { computeExposure } from '@vigilo/shared';

const DAY = 86400000;

function mulberry32(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const CITIES = {
  London: { country: 'United Kingdom', lat: 51.5072, lon: -0.1276 },
  Frankfurt: { country: 'Germany', lat: 50.1109, lon: 8.6821 },
  'New York': { country: 'United States', lat: 40.7128, lon: -74.006 },
  Singapore: { country: 'Singapore', lat: 1.3521, lon: 103.8198 },
  Sydney: { country: 'Australia', lat: -33.8688, lon: 151.2093 },
  Toronto: { country: 'Canada', lat: 43.6532, lon: -79.3832 },
  Mumbai: { country: 'India', lat: 19.076, lon: 72.8777 },
  'Sao Paulo': { country: 'Brazil', lat: -23.5505, lon: -46.6333 },
} as const;

const TENANTS = [
  { name: 'Example Org 1', slug: 'example-org-1', domain: 'example-org-1.example', cities: ['London', 'Frankfurt', 'New York'] as (keyof typeof CITIES)[] },
  { name: 'Example Org 2', slug: 'example-org-2', domain: 'example-org-2.example', cities: ['Singapore', 'Sydney', 'Toronto'] as (keyof typeof CITIES)[] },
  { name: 'Example Org 3', slug: 'example-org-3', domain: 'example-org-3.example', cities: ['Mumbai', 'Sao Paulo', 'London'] as (keyof typeof CITIES)[] },
];
const SERVICES = [
  ['Customer Web Portal', 'Platform Team'], ['Payments Processing', 'Finance Systems'], ['Corporate Email', 'IT Support'],
  ['HR and Payroll', 'People Systems'], ['Internal Tooling', 'Infrastructure'],
] as const;
const OWNERS = ['Platform Team', 'Infrastructure', 'Security Operations', 'IT Support', 'Application Team', 'Network Team', 'Cloud Team'];
const EOS: Record<string, string> = {
  'CentOS 7': '2024-06-30', 'Windows Server 2012 R2': '2023-10-10', 'Ubuntu 20.04 LTS': '2025-05-31', 'Windows 10 22H2': '2025-10-14',
  'Windows 11 23H2': '2026-11-10', 'Windows Server 2016': '2027-01-12', 'Ubuntu 22.04 LTS': '2027-06-01', 'Debian 12': '2028-06-10',
  'Red Hat Enterprise Linux 8': '2029-05-31', 'Red Hat Enterprise Linux 9': '2032-05-31', 'Windows Server 2019': '2029-01-09',
  'Windows Server 2022': '2031-10-14', 'Windows 11 24H2': '2027-10-12', 'Amazon Linux 2': '2026-06-30', 'Amazon Linux 2023': '2028-03-15',
  'Alpine Linux 3.18': '2025-05-09', 'Alpine Linux 3.20': '2026-04-01', 'Python 3.9 runtime': '2025-10-31', 'Java 17 runtime': '2029-09-30',
  'Node.js 18 runtime': '2025-04-30', 'Node.js 20 runtime': '2026-04-30',
};
const NET_VENDORS: Record<string, { os: string; prefix: string }> = {
  Fortinet: { os: 'FortiOS 7.2', prefix: 'fw' }, Cisco: { os: 'Cisco IOS XE 17.6', prefix: 'rtr' }, 'Palo Alto Networks': { os: 'PAN-OS 10.2', prefix: 'fw' },
  Citrix: { os: 'NetScaler ADC 13.1', prefix: 'lb' }, F5: { os: 'BIG-IP 15.1', prefix: 'lb' }, Juniper: { os: 'Junos OS 21.4', prefix: 'sw' },
  Ivanti: { os: 'Ivanti Connect Secure 22.3', prefix: 'vpn' }, SonicWall: { os: 'SonicOS 7.0', prefix: 'fw' },
  Sophos: { os: 'Sophos Firewall v19', prefix: 'fw' }, Barracuda: { os: 'Barracuda Email Security Gateway 9.2', prefix: 'mailgw' },
};
const SCANNER_FORMAT: Record<string, { format: string; ext: string }> = {
  nessus: { format: 'nessus', ext: 'nessus' }, qualys: { format: 'qualys', ext: 'xml' }, openvas: { format: 'openvas', ext: 'xml' }, trivy: { format: 'trivy', ext: 'json' },
};

interface SeedAsset {
  id: string; tenantIdx: number; tenantId: string; type: AssetType; role: string; windows: boolean; vendor?: string; facets: string;
  criticality: number; internetFacing: boolean; scanner: string; count: number;
}

export async function seedSampleData(): Promise<void> {
  const [already] = await db.select({ id: schema.tenants.id }).from(schema.tenants).where(eq(schema.tenants.slug, 'example-org-1'));
  if (already) { console.log('Sample data already present; skipping seed'); return; }
  const rnd = mulberry32(20260101);
  const pick = <T>(a: readonly T[]): T => a[Math.floor(rnd() * a.length)]!;
  const between = (lo: number, hi: number) => lo + Math.floor(rnd() * (hi - lo + 1));
  const hex = (n: number) => Array.from({ length: n }, () => Math.floor(rnd() * 16).toString(16)).join('');
  const now = Date.now();

  // Global SLA defaults ----------------------------------------------------------------
  const [hasSla] = await db.select({ id: schema.slaTargets.id }).from(schema.slaTargets).limit(1);
  if (!hasSla) {
    await db.insert(schema.slaTargets).values((['critical', 'high', 'medium', 'low'] as const).map((s) => ({ tenantId: null, severity: s, days: DEFAULT_SLA_DAYS[s] })));
  }

  // Tenants, sites, services ---------------------------------------------------------------
  const tenantRows = await db.insert(schema.tenants).values(TENANTS.map((t) => ({ name: t.name, slug: t.slug, domain: t.domain }))).returning();
  const siteRows = await db.insert(schema.sites).values(tenantRows.flatMap((t, i) => TENANTS[i]!.cities.map((city) => ({
    tenantId: t.id, name: `${t.name} ${city}`, city, country: CITIES[city].country, lat: CITIES[city].lat, lon: CITIES[city].lon,
  })))).returning();
  const serviceRows = await db.insert(schema.businessServices).values(tenantRows.flatMap((t) => SERVICES.map(([name, owner]) => ({ tenantId: t.id, name, owner })))).returning();

  // Sample users ---------------------------------------------------------------------------
  const hash = await bcrypt.hash('vigilo-demo', 12);
  const userDefs = [
    { email: 'analyst@vigilo.example', name: 'Sample Analyst', role: 'analyst' as const, tenantId: null },
    { email: 'analyst2@vigilo.example', name: 'Sample Analyst Two', role: 'analyst' as const, tenantId: null },
    { email: 'viewer@vigilo.example', name: 'Sample Viewer', role: 'viewer' as const, tenantId: null },
    { email: 'viewer2@vigilo.example', name: 'Sample Viewer Two', role: 'viewer' as const, tenantId: null },
    { email: 'viewer@example-org-1.example', name: 'Org 1 Tenant Viewer', role: 'tenant_viewer' as const, tenantId: tenantRows[0]!.id },
    { email: 'viewer@example-org-2.example', name: 'Org 2 Tenant Viewer', role: 'tenant_viewer' as const, tenantId: tenantRows[1]!.id },
  ];
  await db.insert(schema.users).values(userDefs.map((u) => ({ ...u, passwordHash: hash }))).onConflictDoNothing();
  const [analyst] = await db.select().from(schema.users).where(eq(schema.users.email, 'analyst@vigilo.example'));

  // Vulnerabilities -------------------------------------------------------------------------
  const cveById = new Map<string, SeedCve>();
  for (const c of SEED_CVES) cveById.set(c.id, c);
  const cves = [...cveById.values()];
  await db.insert(schema.vulnerabilities).values(cves.map((c) => ({
    id: c.id, title: c.title, description: `${c.title}. Sample record: scores and dates are an approximate snapshot, verify against NVD and CISA KEV.`,
    cvss3: c.cvss3, cvss3Vector: c.vector, epss: c.epss, epssPercentile: c.epss >= 0.5 ? 0.99 : c.epss >= 0.1 ? 0.95 : c.epss >= 0.01 ? 0.8 : 0.4,
    kev: !!c.kev, kevDateAdded: c.kev?.added ?? null, kevDueDate: c.kev?.due ?? null, kevRansomware: !!c.kev?.ransomware,
    exploitAvailable: c.exploit, cwes: c.cwe ? [c.cwe] : [], references: [`https://nvd.nist.gov/vuln/detail/${c.id}`],
    vendor: c.vendor, product: c.product, publishedAt: new Date(c.published + 'T00:00:00Z'), modifiedAt: new Date(c.published + 'T00:00:00Z'), sources: ['sample'],
  }))).onConflictDoNothing();
  const intelById = new Map(cves.map((c) => [c.id, {
    cvss3: c.cvss3, cvss3Vector: c.vector, epss: c.epss, kev: !!c.kev, exploitAvailable: c.exploit,
  }]));

  // Assets -----------------------------------------------------------------------------------
  const serverRoles = [...Array(10).fill('web'), ...Array(8).fill('app'), ...Array(6).fill('db'), 'mail', 'mail', ...Array(3).fill('file'), 'dc', 'dc', 'jump', 'jump', 'app', 'web'] as string[];
  const assetValues: (typeof schema.assets.$inferInsert)[] = [];
  const seedAssets: SeedAsset[] = [];
  const netVendorNames = Object.keys(NET_VENDORS);
  for (let ti = 0; ti < tenantRows.length; ti++) {
    const t = tenantRows[ti]!;
    const domain = TENANTS[ti]!.domain;
    const mySites = siteRows.filter((s) => s.tenantId === t.id);
    const myServices = serviceRows.filter((s) => s.tenantId === t.id);
    const plan: { type: AssetType; n: number }[] = [
      { type: 'server', n: 35 }, { type: 'workstation', n: 25 }, { type: 'network', n: 10 },
      { type: 'cloud', n: 10 }, { type: 'container', n: 10 }, { type: 'application', n: 10 },
    ];
    let seq = 0;
    for (const { type, n } of plan) {
      for (let i = 0; i < n; i++) {
        seq++;
        const idx = String(i + 1).padStart(2, '0');
        let hostname: string; let os: string; let role = type as string; let windows = false; let vendor: string | undefined;
        let criticality: number; let internet = false; let scanner: string;
        const scannerPool = ['nessus', 'qualys', 'openvas'];
        if (type === 'server') {
          role = serverRoles[i % serverRoles.length]!;
          windows = role === 'dc' || role === 'mail' || (role === 'file' ? rnd() < 0.6 : rnd() < 0.3);
          os = windows ? pick(['Windows Server 2022', 'Windows Server 2019', 'Windows Server 2019', 'Windows Server 2016', 'Windows Server 2012 R2'])
            : pick(['Ubuntu 22.04 LTS', 'Ubuntu 22.04 LTS', 'Ubuntu 20.04 LTS', 'Red Hat Enterprise Linux 8', 'Red Hat Enterprise Linux 9', 'Debian 12', 'CentOS 7']);
          hostname = `${role}-${String(Math.floor(i / 1) + 1).padStart(2, '0')}`;
          criticality = role === 'db' || role === 'dc' || role === 'mail' ? between(4, 5) : role === 'web' || role === 'app' ? between(3, 5) : between(2, 4);
          internet = role === 'mail' ? rnd() < 0.8 : role === 'web' ? rnd() < 0.3 : false;
          scanner = pick(scannerPool);
        } else if (type === 'workstation') {
          windows = true;
          os = rnd() < 0.55 ? 'Windows 11 24H2' : rnd() < 0.67 ? 'Windows 10 22H2' : 'Windows 11 23H2';
          hostname = `ws-${String(1000 + seq * 7 + i).slice(-4)}`;
          criticality = between(1, 3); scanner = pick(['nessus', 'qualys']);
        } else if (type === 'network') {
          vendor = netVendorNames[(i + ti * 3) % netVendorNames.length]!;
          os = NET_VENDORS[vendor]!.os;
          hostname = `${NET_VENDORS[vendor]!.prefix}-${idx}`;
          criticality = between(3, 5); internet = rnd() < 0.5; scanner = pick(['nessus', 'qualys']);
        } else if (type === 'cloud') {
          windows = rnd() < 0.2;
          os = windows ? 'Windows Server 2022' : pick(['Amazon Linux 2', 'Amazon Linux 2023', 'Ubuntu 22.04 LTS']);
          hostname = `cloud-vm-${idx}`;
          criticality = between(2, 5); internet = rnd() < 0.15; scanner = pick(['qualys', 'openvas', 'nessus']);
        } else if (type === 'container') {
          os = pick(['Alpine Linux 3.18', 'Alpine Linux 3.20', 'Debian 12', 'Ubuntu 22.04 LTS']);
          hostname = `${pick(['k8s-node', 'ctr-api', 'ctr-worker'])}-${idx}`;
          criticality = between(2, 4); scanner = 'trivy';
        } else {
          os = pick(['Node.js 18 runtime', 'Node.js 20 runtime', 'Java 17 runtime', 'Python 3.9 runtime']);
          hostname = `app-${pick(['portal', 'crm', 'billing', 'reports', 'gateway', 'inventory', 'hr-portal', 'docs', 'search', 'auth'])}-${idx}`;
          criticality = between(2, 5); internet = rnd() < 0.15; scanner = 'trivy';
        }
        // Unique hostnames per tenant (server role numbering restarts per role).
        if (type === 'server') hostname = `${role}-${String(seq).padStart(2, '0')}`;
        const ip = `10.${10 + ti * 10 + plan.findIndex((p) => p.type === type)}.${Math.floor(i / 250)}.${(i % 250) + 2}`;
        const tags: string[] = [rnd() < 0.6 ? 'prod' : rnd() < 0.5 ? 'dev' : 'staging'];
        if (rnd() < 0.12) tags.push('pci');
        if (internet) tags.push('dmz');
        if (role === 'db' && rnd() < 0.4) tags.push('finance');
        const service = type === 'workstation' ? null
          : role === 'mail' ? myServices[2]! : role === 'db' ? pick([myServices[1]!, myServices[3]!]) : role === 'web' ? myServices[0]!
          : type === 'application' ? pick(myServices) : rnd() < 0.5 ? pick(myServices) : null;
        const eos = EOS[os] ?? null;
        const facets = type === 'server'
          ? (windows ? 'wvx' : 'lx') + (role === 'web' || role === 'app' ? 'a' : '') + (role === 'db' ? 'd' : '') + (role === 'mail' ? 'm' : '')
          : type === 'workstation' ? 'wsx'
          : type === 'network' ? 'nx'
          : type === 'cloud' ? (windows ? 'wvax' : 'lax')
          : type === 'container' ? 'clx' : 'cax';
        const id = crypto.randomUUID();
        assetValues.push({
          id, tenantId: t.id, hostname, fqdn: `${hostname}.${domain}`, ips: [ip], macs: type === 'cloud' || type === 'container' || type === 'application' ? [] : [`02:${hex(2)}:${hex(2)}:${hex(2)}:${hex(2)}:${hex(2)}`],
          cloudId: type === 'cloud' ? `i-${hex(17)}` : null, os, type, criticality, internetFacing: internet,
          owner: type === 'network' ? 'Network Team' : type === 'cloud' ? 'Cloud Team' : pick(OWNERS), tags,
          endOfSupport: eos, businessServiceId: service?.id ?? null, siteId: type === 'cloud' && rnd() < 0.5 ? null : mySites[i % mySites.length]!.id,
          sources: [scanner], firstSeen: new Date(now - between(120, 200) * DAY), lastSeen: new Date(now - rnd() * 3 * DAY),
        });
        const count = type === 'server' ? between(13, 22) : type === 'workstation' ? between(10, 16) : type === 'network' ? between(5, 9)
          : type === 'cloud' ? between(11, 18) : type === 'container' ? between(10, 15) : between(8, 13);
        seedAssets.push({ id, tenantIdx: ti, tenantId: t.id, type, role, windows, vendor, facets, criticality, internetFacing: internet, scanner, count });
      }
    }
  }
  for (const c of chunks(assetValues, 300)) await db.insert(schema.assets).values(c);

  // Findings ---------------------------------------------------------------------------------
  const SLA = DEFAULT_SLA_DAYS as Record<string, number>;
  const TTF_SCALE: Record<string, number> = { critical: 0.35, high: 0.6, medium: 1, low: 1.4, info: 1 };
  // Per-organisation hygiene so the demo shows a spread of grades: fewer KEV findings and more fixes for later orgs.
  const HYGIENE = [{ kev: 0.5, crit: 1.5, fixed: 0.45 }, { kev: 0.3, crit: 1.1, fixed: 0.62 }, { kev: 0.1, crit: 0.7, fixed: 0.78 }];
  const weight = (c: SeedCve, ti: number) => (c.kev ? HYGIENE[ti]!.kev : c.cvss3 >= 9 ? HYGIENE[ti]!.crit : c.cvss3 >= 7 ? 2.5 : 4);
  const olderVersion = (v: string) => {
    const parts = v.split('.');
    for (let i = parts.length - 1; i >= 0; i--) {
      const m = /^(\d+)(.*)$/.exec(parts[i]!);
      if (m && Number(m[1]) > 0) { parts[i] = String(Number(m[1]) - 1) + m[2]; return parts.join('.'); }
    }
    return v + '-rc1';
  };
  const PORTS: Record<string, [number, string][]> = {
    w: [[445, 'tcp'], [3389, 'tcp'], [135, 'tcp']], a: [[443, 'tcp'], [80, 'tcp'], [8080, 'tcp']], l: [[22, 'tcp'], [443, 'tcp']],
    n: [[443, 'tcp'], [8443, 'tcp'], [22, 'tcp']], m: [[443, 'tcp'], [25, 'tcp']], d: [[5432, 'tcp'], [6379, 'tcp']], x: [[443, 'tcp'], [22, 'tcp']],
  };
  const findingRows: (typeof schema.findings.$inferInsert)[] = [];
  const meta = new Map<string, { kev: boolean; kevDue: string | null }>();
  for (const a of seedAssets) {
    const isNet = a.type === 'network';
    const applicable = cves.filter((c) => (isNet ? (c.on.includes('n') && c.vendor === a.vendor) || c.on.includes('x') : [...c.on].some((ch) => ch !== 'n' && a.facets.includes(ch))));
    const chosen: SeedCve[] = [];
    const poolList = [...applicable];
    for (let k = 0; k < a.count && poolList.length; k++) {
      const total = poolList.reduce((s, c) => s + weight(c, a.tenantIdx), 0);
      let r = rnd() * total; let j = 0;
      for (; j < poolList.length - 1; j++) { r -= weight(poolList[j]!, a.tenantIdx); if (r <= 0) break; }
      chosen.push(poolList.splice(j, 1)[0]!);
    }
    for (const c of chosen) {
      const severity: Severity = severityFromCvss(c.cvss3);
      const u = rnd();
      let status: 'new' | 'open' | 'reopened' | 'fixed' | 'risk_accepted' = u < 0.1 ? 'new' : u < 0.92 - HYGIENE[a.tenantIdx]!.fixed ? 'open' : u < 0.95 - HYGIENE[a.tenantIdx]!.fixed ? 'reopened' : u < 0.95 ? 'fixed' : 'risk_accepted';
      if (c.kev && status === 'fixed' && rnd() < 0.3) status = 'open';
      let first: number; let last: number; let fixedAt: Date | null = null; let reopenedCount = 0;
      if (status === 'new') { first = now - rnd() * 7 * DAY; last = now - rnd() * Math.min(2 * DAY, now - first); }
      else if (status === 'fixed') {
        first = now - (3 + rnd() * 177) * DAY;
        const ttf = (2 + Math.pow(rnd(), 1.3) * 60) * (TTF_SCALE[severity] ?? 1) * DAY;
        const fx = Math.min(now - DAY, first + ttf);
        fixedAt = new Date(Math.max(first + 3600000, fx));
        last = Math.max(first, fixedAt.getTime() - DAY);
        if (rnd() < 0.1) reopenedCount = 1;
      } else {
        first = now - (status === 'reopened' ? 30 + rnd() * 150 : 8 + rnd() * 172) * DAY;
        last = now - rnd() * 3 * DAY;
        if (status === 'reopened') reopenedCount = 1;
      }
      const portInfo = (() => { const ch = [...c.on].find((x) => PORTS[x] && a.facets.includes(x)) ?? 'x'; return c.pkg && (a.type === 'container' || a.type === 'application') ? null : pick(PORTS[ch]!); })();
      const solution = c.fix ?? `Apply the vendor security update that resolves ${c.id} (${c.product.startsWith(c.vendor) ? c.product : `${c.vendor} ${c.product}`})`;
      const fix = computeFixKey({ component: c.pkg?.name, fixedVersion: c.pkg?.fixed, ecosystem: c.pkg?.eco, solution, vulnId: c.id });
      const asset = a;
      const bd = riskFor(intelById.get(c.id)!, asset, severity);
      const id = crypto.randomUUID();
      const key = dedupKey(a.tenantId, a.id, { vulnId: c.id, port: portInfo?.[0], protocol: portInfo?.[1], component: c.pkg?.name ?? c.product });
      meta.set(id, { kev: !!c.kev, kevDue: c.kev?.due ?? null });
      findingRows.push({
        id, tenantId: a.tenantId, assetId: a.id, vulnId: c.id, cves: [c.id], dedupKey: key, title: c.title, severity, scanner: a.scanner,
        pluginId: String(between(10000, 199999)), port: portInfo?.[0] ?? null, protocol: portInfo?.[1] ?? null,
        component: c.pkg?.name ?? c.product, installedVersion: c.pkg ? olderVersion(c.pkg.fixed) : null, fixedVersion: c.pkg?.fixed ?? null,
        fixKey: fix.key, fixDescription: fix.description, evidence: `Sample finding generated by the demo seed (${a.scanner}).`,
        status, riskScore: bd.score, riskBreakdown: bd, firstSeen: new Date(first), lastSeen: new Date(last), fixedAt, reopenedCount,
        dueDate: severity === 'info' ? null : dayString(new Date(first + (SLA[severity] ?? 90) * DAY)),
      });
    }
  }
  for (const c of chunks(findingRows, 500)) await db.insert(schema.findings).values(c);

  // Risk acceptances -------------------------------------------------------------------------
  const accepted = findingRows.filter((f) => f.status === 'risk_accepted');
  const reasons = ['Compensating network controls in place', 'Vendor patch scheduled for next maintenance window', 'Asset scheduled for decommissioning', 'Business owner accepted residual risk'];
  let ai = 0;
  while (ai < accepted.length) {
    const first = accepted[ai]!;
    const group = accepted.slice(ai, ai + between(1, 4)).filter((f) => f.tenantId === first.tenantId);
    ai += Math.max(1, group.length);
    await db.insert(schema.riskAcceptances).values({
      tenantId: first.tenantId, findingIds: group.map((f) => f.id!), reason: pick(reasons), requestedBy: analyst?.id ?? null, approverId: analyst?.id ?? null,
      expiresAt: new Date(now + between(20, 300) * DAY), status: 'active', createdAt: new Date(now - between(2, 60) * DAY),
    });
  }

  // Projects ---------------------------------------------------------------------------------
  for (const t of tenantRows) {
    const mine = findingRows.filter((f) => f.tenantId === t.id);
    const counts = new Map<string, number>();
    for (const f of mine) counts.set(f.fixKey, (counts.get(f.fixKey) ?? 0) + 1);
    const top = [...counts.entries()].sort((x, y) => y[1] - x[1]).slice(0, 2);
    for (const [fixKey] of top) {
      const desc = mine.find((f) => f.fixKey === fixKey)!.fixDescription ?? fixKey;
      const [p] = await db.insert(schema.remediationProjects).values({
        tenantId: t.id, name: desc.slice(0, 120), description: 'Sample remediation project', owner: pick(OWNERS), dueDate: dayString(new Date(now + between(14, 60) * DAY)),
      }).returning();
      await db.update(schema.findings).set({ projectId: p!.id }).where(sql`${schema.findings.tenantId} = ${t.id} and ${schema.findings.fixKey} = ${fixKey}`);
    }
  }

  // Scans ------------------------------------------------------------------------------------
  for (const t of tenantRows) {
    const mine = findingRows.filter((f) => f.tenantId === t.id);
    const scanners = [...new Set(mine.map((f) => f.scanner))];
    for (const sc of scanners) {
      const fs = mine.filter((f) => f.scanner === sc);
      const fmt = SCANNER_FORMAT[sc] ?? { format: sc, ext: 'json' };
      const assetCount = new Set(fs.map((f) => f.assetId)).size;
      const latestAt = new Date(now - 2 * DAY);
      const olderAt = new Date(now - 30 * DAY);
      const links: { findingId: string; change: string }[] = [];
      for (const f of fs) {
        if (f.status === 'new') links.push({ findingId: f.id!, change: 'new' });
        else if (f.status === 'reopened') links.push({ findingId: f.id!, change: 'reopened' });
        else if (f.status === 'fixed') { if (f.fixedAt && f.fixedAt.getTime() >= now - 14 * DAY) links.push({ findingId: f.id!, change: 'fixed' }); }
        else links.push({ findingId: f.id!, change: 'existing' });
      }
      const count = (ch: string) => links.filter((l) => l.change === ch).length;
      const [latest] = await db.insert(schema.scans).values({
        tenantId: t.id, format: fmt.format, scanner: sc, filename: `${sc}-sample-${dayString(latestAt)}.${fmt.ext}`, importedBy: analyst?.id ?? null, importedAt: latestAt,
        stats: { assets: assetCount, findings: fs.filter((f) => f.status !== 'fixed').length, new: count('new'), reopened: count('reopened'), existing: count('existing'), fixed: count('fixed'), warnings: [] },
      }).returning();
      for (const c of chunks(links, 3000)) await db.insert(schema.scanFindings).values(c.map((l) => ({ scanId: latest!.id, ...l })));
      const olderNew = fs.filter((f) => f.firstSeen!.getTime() >= now - 44 * DAY && f.firstSeen!.getTime() <= olderAt.getTime());
      const [older] = await db.insert(schema.scans).values({
        tenantId: t.id, format: fmt.format, scanner: sc, filename: `${sc}-sample-${dayString(olderAt)}.${fmt.ext}`, importedBy: analyst?.id ?? null, importedAt: olderAt,
        stats: { assets: assetCount, findings: olderNew.length, new: olderNew.length, reopened: 0, existing: 0, fixed: 0, warnings: [] },
      }).returning();
      for (const c of chunks(olderNew, 3000)) await db.insert(schema.scanFindings).values(c.map((f) => ({ scanId: older!.id, findingId: f.id!, change: 'new' })));
    }
  }

  // Risk, exposure history (derived from the findings above), today's snapshot ---------------
  await recomputeRisk();
  const hist: (typeof schema.exposureHistory.$inferInsert)[] = [];
  for (const t of tenantRows) {
    const mine = findingRows.filter((f) => f.tenantId === t.id && f.status !== 'risk_accepted');
    const assetCount = seedAssets.filter((a) => a.tenantId === t.id).length;
    for (let d = 89; d >= 1; d--) {
      const dayStart = new Date(dayString(new Date(now - d * DAY)) + 'T00:00:00Z').getTime();
      const dayEnd = dayStart + DAY;
      const open = mine.filter((f) => f.firstSeen!.getTime() < dayEnd && (!f.fixedAt || f.fixedAt.getTime() >= dayEnd));
      const isKev = (f: typeof open[number]) => meta.get(f.id!)?.kev ?? false;
      const overdueKev = open.filter((f) => isKev(f) && f.dueDate && new Date(f.dueDate).getTime() < dayStart).length;
      const res = computeExposure({ openRiskScores: open.map((f) => f.riskScore ?? 0), assetCount, overdueKev });
      const sev = (s: string) => open.filter((f) => f.severity === s).length;
      hist.push({
        tenantId: t.id, day: dayString(new Date(dayStart)), score: res.score, grade: res.grade,
        counts: {
          critical: sev('critical'), high: sev('high'), medium: sev('medium'), low: sev('low'), kev: open.filter(isKev).length, open: open.length,
          newCount: mine.filter((f) => f.firstSeen!.getTime() >= dayStart && f.firstSeen!.getTime() < dayEnd).length,
          fixedCount: mine.filter((f) => f.fixedAt && f.fixedAt.getTime() >= dayStart && f.fixedAt.getTime() < dayEnd).length,
        },
      });
    }
  }
  for (const c of chunks(hist, 500)) await db.insert(schema.exposureHistory).values(c).onConflictDoNothing();
  await snapshotExposure();
  console.log(`Seeded ${tenantRows.length} tenants, ${assetValues.length} assets, ${findingRows.length} findings, ${cves.length} vulnerabilities`);
}

const entry = process.argv[1] ? import.meta.url === new URL(`file://${process.argv[1]}`).href || fileURLToPath(import.meta.url) === process.argv[1] : false;
if (entry) {
  runMigrations()
    .then(() => seedSampleData())
    .then(() => pool.end())
    .catch((e) => { console.error(e); process.exit(1); });
}
