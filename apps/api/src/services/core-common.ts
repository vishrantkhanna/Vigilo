// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { z } from 'zod';
import { and, inArray, sql, type SQL, type AnyColumn } from 'drizzle-orm';
import type { FastifyRequest } from 'fastify';
import { FINDING_STATUSES, SEVERITIES, type FindingStatus, type Severity } from '@vigilo/shared';
import { assertTenant, tenantCond } from '../lib/tenancy.js';
import { badRequest } from '../lib/errors.js';

export const zBool = z.enum(['true', 'false']).transform((v) => v === 'true');
export const pagingQuery = {
  page: z.coerce.number().int().min(1).default(1),
  pageSize: z.coerce.number().int().min(1).max(500).default(50),
};
export const uuidParam = z.object({ id: z.string().uuid() });
export const zUuid = z.string().uuid();

export function paginated<T>(items: T[], total: number, page: number, pageSize: number) {
  return { items, total, page, pageSize };
}

export const iso = (d: Date | string | null | undefined): string | null => (d == null ? null : d instanceof Date ? d.toISOString() : String(d));
export const todayUtc = () => new Date().toISOString().slice(0, 10);
export const addDays = (d: Date, days: number) => new Date(d.getTime() + days * 86400000);
export const dayString = (d: Date) => d.toISOString().slice(0, 10);

/** Escapes LIKE wildcards so user input matches literally. */
export const escapeLike = (q: string) => q.replace(/[\\%_]/g, (m) => '\\' + m);
export const containsPattern = (q: string) => `%${escapeLike(q.trim())}%`;

export function assetDisplayName(a: { hostname?: string | null; fqdn?: string | null; ips?: string[] | null }): string {
  return a.hostname || a.fqdn || a.ips?.[0] || 'unknown';
}

/** Tenant condition for a column, narrowed by an optional explicit tenantId (validated against the caller's scope). */
export function scopedTenant(req: FastifyRequest, column: AnyColumn, tenantId?: string | null): SQL | undefined {
  if (tenantId) {
    assertTenant(req, tenantId);
    return and(tenantCond(req, column), sql`${column} = ${tenantId}`);
  }
  return tenantCond(req, column);
}

/** Resolved tenant id list for a request: null means every tenant. */
export function scopeTenantIds(req: FastifyRequest, tenantId?: string | null): string[] | null {
  if (tenantId) { assertTenant(req, tenantId); return [tenantId]; }
  return req.tenantIds();
}

export function tenantIn(column: AnyColumn, ids: string[] | null): SQL | undefined {
  if (ids === null) return undefined;
  if (ids.length === 0) return sql`false`;
  return inArray(column, ids);
}

export function parseList<T extends string>(value: string | undefined, allowed: readonly T[], label: string): T[] | undefined {
  if (!value) return undefined;
  const parts = value.split(',').map((s) => s.trim()).filter(Boolean);
  for (const p of parts) if (!(allowed as readonly string[]).includes(p)) throw badRequest(`Invalid ${label}: ${p}`);
  return parts as T[];
}
export const parseStatuses = (v?: string) => parseList<FindingStatus>(v, FINDING_STATUSES, 'status');
export const parseSeverities = (v?: string) => parseList<Severity>(v, SEVERITIES, 'severity');

export const SEVERITY_RANK_SQL = sql`case severity when 'critical' then 4 when 'high' then 3 when 'medium' then 2 when 'low' then 1 else 0 end`;
export const OPEN_STATUS_LIST = ['new', 'open', 'reopened'] as const;

/** Chunk helper for bulk statements. */
export function chunks<T>(arr: T[], size: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < arr.length; i += size) out.push(arr.slice(i, i + size));
  return out;
}

/** A JSON text parameter cast to jsonb, for use with jsonb_to_recordset / jsonb_array_elements_text. */
export const jsonParam = (v: unknown) => sql`${JSON.stringify(v)}::jsonb`;
