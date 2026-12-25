// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { inArray, sql, type SQL, type AnyColumn } from 'drizzle-orm';
import type { FastifyRequest } from 'fastify';
import { forbidden, badRequest } from './errors.js';

/** SQL condition restricting a tenant_id column to the request scope (or undefined when unrestricted). */
export function tenantCond(req: FastifyRequest, column: AnyColumn): SQL | undefined {
  const ids = req.tenantIds();
  if (ids === null) return undefined;
  if (ids.length === 0) return sql`false`;
  return inArray(column, ids);
}

/** Throws 403 unless the request may access the given tenant. */
export function assertTenant(req: FastifyRequest, tenantId: string) {
  const ids = req.tenantIds();
  if (ids !== null && !ids.includes(tenantId)) throw forbidden('Tenant not accessible');
}

/**
 * Picks the tenant a write should go to: an explicit tenantId (validated), the single
 * scoped tenant, or an error asking the caller to choose.
 */
export function writeTenant(req: FastifyRequest, explicit?: string | null): string {
  if (explicit) { assertTenant(req, explicit); return explicit; }
  const ids = req.tenantIds();
  if (ids && ids.length === 1) return ids[0]!;
  throw badRequest('tenantId is required (send it in the body or the X-Tenant-Id header)');
}
