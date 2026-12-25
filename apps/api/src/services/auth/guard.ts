// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import type { FastifyRequest } from 'fastify';
import { requireRole, requireScope } from '../../plugins/auth.js';

const role = requireRole('admin');
const scope = requireScope('admin');

/** Admin role AND the admin scope, so a read-only API key owned by an admin cannot change settings. */
export async function adminOnly(req: FastifyRequest): Promise<void> {
  await role(req);
  await scope(req, undefined as never);
}
