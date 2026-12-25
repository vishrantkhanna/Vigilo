// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import type { FastifyRequest } from 'fastify';
import { db, schema } from '../db/index.js';

export async function audit(
  req: FastifyRequest | null,
  action: string,
  target?: { type?: string; id?: string; tenantId?: string | null; details?: unknown },
) {
  const a = req?.auth;
  const actor = a ? (a.kind === 'apikey' ? `api-key:${a.apiKeyPrefix}` : a.user.email) : 'system';
  await db.insert(schema.auditLog).values({
    tenantId: target?.tenantId ?? null,
    userId: a?.user.id ?? null,
    actor,
    action,
    targetType: target?.type ?? null,
    targetId: target?.id ?? null,
    details: (target?.details ?? null) as never,
    ip: req?.ip ?? null,
  });
}
