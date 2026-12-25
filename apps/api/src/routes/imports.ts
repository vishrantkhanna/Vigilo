// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';
import { and, count, desc, eq, sql } from 'drizzle-orm';
import { IMPORT_FORMATS, IMPORT_FORMAT_INFO, detectFormat, parseImport, type CsvColumnMapping, type ImportFormat } from '@vigilo/shared';
import { db, schema } from '../db/index.js';
import { requireScope } from '../plugins/auth.js';
import { audit } from '../lib/audit.js';
import { badRequest, notFound } from '../lib/errors.js';
import { tenantCond, writeTenant } from '../lib/tenancy.js';
import { ingest, toScanDto } from '../services/importService.js';
import { baseFindingSelect, summaryCols, toFindingSummary } from '../services/findingQuery.js';
import { pagingQuery, paginated, scopedTenant, uuidParam } from '../services/core-common.js';

const { scans, scanFindings, findings, tenants, users } = schema;
const TAG = ['Imports'];
const MAX_BYTES = 200 * 1024 * 1024;

export default async function routes(app: FastifyInstance) {
  const r = app.withTypeProvider<ZodTypeProvider>();

  r.post('/imports', { preHandler: requireScope('import'), schema: { tags: TAG, consumes: ['multipart/form-data'] } }, async (req, reply) => {
    let content: string | null = null;
    let filename = 'upload';
    const fields: Record<string, string> = {};
    try {
      for await (const part of req.parts()) {
        if (part.type === 'file') {
          if (content !== null) throw badRequest('Only one file may be uploaded');
          filename = part.filename || 'upload';
          const buf = await part.toBuffer();
          if (part.file.truncated || buf.length > MAX_BYTES) throw badRequest('File exceeds the 200 MB limit');
          content = buf.toString('utf8');
        } else if (typeof part.value === 'string') fields[part.fieldname] = part.value;
      }
    } catch (e) {
      const err = e as { code?: string; statusCode?: number; message: string };
      if (err.code === 'FST_REQ_FILE_TOO_LARGE') throw badRequest('File exceeds the 200 MB limit');
      throw e;
    }
    if (content === null) throw badRequest('A "file" upload is required');
    const tenantId = writeTenant(req, fields.tenantId || undefined);
    let format: ImportFormat | null;
    if (fields.format) {
      if (!(IMPORT_FORMATS as readonly string[]).includes(fields.format)) throw badRequest(`Unknown format: ${fields.format}`);
      format = fields.format as ImportFormat;
    } else format = detectFormat(filename, content);
    if (!format) throw badRequest('Could not detect the file format; specify the "format" field');
    let csvMapping: CsvColumnMapping | undefined;
    if (fields.csvMapping) {
      try { csvMapping = JSON.parse(fields.csvMapping) as CsvColumnMapping; } catch { throw badRequest('csvMapping must be valid JSON'); }
    }
    let parsed;
    try { parsed = parseImport(format, content, { csvMapping, assetName: fields.assetName || undefined }); }
    catch (e) { throw badRequest(`Could not parse ${format} file: ${(e as Error).message}`); }
    const scan = await ingest(tenantId, parsed, { filename, userId: req.auth!.user.id, format });
    await audit(req, 'import.create', { type: 'scan', id: scan.id, tenantId, details: { filename, format, stats: scan.stats } });
    reply.status(201);
    return scan;
  });

  r.get('/import-formats', { schema: { tags: TAG } }, async () => IMPORT_FORMAT_INFO);

  r.get('/scans', { schema: { tags: TAG, querystring: z.object({ tenantId: z.string().uuid().optional(), ...pagingQuery }) } }, async (req) => {
    const { page, pageSize } = req.query;
    const where = scopedTenant(req, scans.tenantId, req.query.tenantId);
    const [rows, [{ n }]] = await Promise.all([
      db.select({ s: scans, tenantName: tenants.name, by: users.name }).from(scans)
        .innerJoin(tenants, eq(tenants.id, scans.tenantId)).leftJoin(users, eq(users.id, scans.importedBy))
        .where(where).orderBy(desc(scans.importedAt)).limit(pageSize).offset((page - 1) * pageSize),
      db.select({ n: count() }).from(scans).where(where),
    ]);
    return paginated(rows.map((x) => toScanDto(x.s, x.tenantName, x.by)), n, page, pageSize);
  });

  r.get('/scans/:id/diff', {
    schema: { tags: TAG, params: uuidParam, querystring: z.object({ change: z.enum(['new', 'fixed', 'reopened', 'existing']).optional(), ...pagingQuery }) },
  }, async (req) => {
    const [row] = await db.select({ s: scans, tenantName: tenants.name, by: users.name }).from(scans)
      .innerJoin(tenants, eq(tenants.id, scans.tenantId)).leftJoin(users, eq(users.id, scans.importedBy))
      .where(and(eq(scans.id, req.params.id), tenantCond(req, scans.tenantId)));
    if (!row) throw notFound('Scan');
    const { page, pageSize, change } = req.query;
    const cnt = await db.select({ change: scanFindings.change, n: sql<number>`count(*)::int` }).from(scanFindings)
      .where(eq(scanFindings.scanId, row.s.id)).groupBy(scanFindings.change);
    const counts = { new: 0, fixed: 0, reopened: 0, existing: 0 };
    for (const c of cnt) if (c.change in counts) counts[c.change as keyof typeof counts] = c.n;
    const where = and(eq(scanFindings.scanId, row.s.id), change ? eq(scanFindings.change, change) : undefined);
    const items = await baseFindingSelect({ ...summaryCols, change: scanFindings.change })
      .innerJoin(scanFindings, eq(scanFindings.findingId, findings.id))
      .where(where).orderBy(desc(findings.riskScore), findings.id).limit(pageSize).offset((page - 1) * pageSize);
    const total = change ? counts[change] : counts.new + counts.fixed + counts.reopened + counts.existing;
    return {
      scan: toScanDto(row.s, row.tenantName, row.by), counts,
      items: (items as unknown as (Parameters<typeof toFindingSummary>[0] & { change: string })[]).map((i) => ({ ...toFindingSummary(i), change: i.change })),
      total, page, pageSize,
    };
  });
}
