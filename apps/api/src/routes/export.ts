// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { and, desc } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { adminOnly } from '../services/auth/guard.js';
import { audit } from '../lib/audit.js';
import { sendCsv } from '../services/csv.js';
import { allFindings, findingListQuery, toAuditEntry } from '../services/findingQuery.js';
import { assetListQuery, listAssets } from '../services/assetQuery.js';
import { listFixGroups } from '../services/core-fixGroups.js';
import { auditConds, auditQuery } from './audit.js';
import { z } from 'zod';

const TAG = ['Export'];
const EXPORT_CAP = 100000;

export default async function routes(app: FastifyInstance) {
  const r = app.withTypeProvider<ZodTypeProvider>();

  r.get('/export/findings.csv', { schema: { tags: TAG, querystring: findingListQuery } }, async (req, reply) => {
    const rows = await allFindings(req, req.query, EXPORT_CAP);
    await audit(req, 'export.create', { type: 'export', id: 'findings', details: { rows: rows.length } });
    return sendCsv(reply, 'findings.csv',
      ['Finding Id', 'Tenant', 'Asset', 'Vulnerability', 'CVEs', 'Title', 'Severity', 'Status', 'Risk Score', 'KEV', 'EPSS', 'CVSS', 'Scanner', 'Port', 'Component', 'Installed Version', 'Fixed Version', 'Fix Key', 'First Seen', 'Last Seen', 'Due Date', 'Overdue', 'Owner'],
      rows.map((f) => [f.id, f.tenantName, f.assetName, f.vulnId, f.cves, f.title, f.severity, f.status, f.riskScore, f.kev, f.epss, f.cvss, f.scanner, f.port, f.component, f.installedVersion, f.fixedVersion, f.fixKey, f.firstSeen, f.lastSeen, f.dueDate, f.overdue, f.owner]));
  });

  r.get('/export/assets.csv', { schema: { tags: TAG, querystring: assetListQuery } }, async (req, reply) => {
    const out = [];
    for (let page = 1; out.length < EXPORT_CAP; page++) {
      const res = await listAssets(req, { ...req.query, page, pageSize: 500 });
      out.push(...res.items);
      if (res.items.length < 500) break;
    }
    await audit(req, 'export.create', { type: 'export', id: 'assets', details: { rows: out.length } });
    return sendCsv(reply, 'assets.csv',
      ['Asset Id', 'Tenant', 'Hostname', 'FQDN', 'IPs', 'OS', 'Type', 'Criticality', 'Internet Facing', 'Owner', 'Tags', 'End Of Support', 'Business Service', 'Site', 'Open Findings', 'Max Risk', 'Last Seen'],
      out.map((a) => [a.id, a.tenantName, a.hostname, a.fqdn, a.ips, a.os, a.type, a.criticality, a.internetFacing, a.owner, a.tags, a.endOfSupport, a.businessService, a.site, a.openFindings, a.maxRisk, a.lastSeen]));
  });

  r.get('/export/fix-groups.csv', { schema: { tags: TAG, querystring: z.object({ tenantId: z.string().uuid().optional(), q: z.string().optional() }) } }, async (req, reply) => {
    const out = [];
    for (let page = 1; out.length < EXPORT_CAP; page++) {
      const res = await listFixGroups(req, { ...req.query, page, pageSize: 500 });
      out.push(...res.items);
      if (res.items.length < 500) break;
    }
    await audit(req, 'export.create', { type: 'export', id: 'fix-groups', details: { rows: out.length } });
    return sendCsv(reply, 'fix-groups.csv',
      ['Fix Key', 'Description', 'Findings', 'Assets', 'Risk Removed', 'Max Severity', 'KEV Findings', 'CVEs', 'Component', 'Fixed Version'],
      out.map((g) => [g.fixKey, g.description, g.findingCount, g.assetCount, g.riskRemoved, g.maxSeverity, g.kevCount, g.cves, g.component, g.fixedVersion]));
  });

  r.get('/export/audit.csv', { preHandler: adminOnly, schema: { tags: TAG, querystring: auditQuery.omit({ page: true, pageSize: true }) } }, async (req, reply) => {
    const rows = await db.select().from(schema.auditLog).where(and(...auditConds(req, req.query))).orderBy(desc(schema.auditLog.at)).limit(EXPORT_CAP);
    await audit(req, 'export.create', { type: 'export', id: 'audit', details: { rows: rows.length } });
    return sendCsv(reply, 'audit.csv', ['Id', 'At', 'Actor', 'Action', 'Target Type', 'Target Id', 'Details', 'IP'],
      rows.map(toAuditEntry).map((a) => [a.id, a.at, a.actor, a.action, a.targetType, a.targetId, a.details, a.ip]));
  });
}
