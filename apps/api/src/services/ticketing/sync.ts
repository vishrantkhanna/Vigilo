// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { notInArray } from 'drizzle-orm';
import { db, schema } from '../../db/index.js';
import { syncTicket } from './service.js';

/** Pull remote status for every ticket that is not closed. Errors per ticket are logged and skipped. */
export async function syncAllTickets(): Promise<number> {
  const open = await db.select({ id: schema.tickets.id }).from(schema.tickets)
    .where(notInArray(schema.tickets.status, ['closed', 'resolved', 'done', 'canceled', 'Closed', 'Resolved', 'Done'])).limit(500);
  let n = 0;
  for (const t of open) {
    try { await syncTicket(null, t.id); n++; } catch (e) { console.error(`[tickets] sync ${t.id}: ${(e as Error).message}`); }
  }
  return n;
}
