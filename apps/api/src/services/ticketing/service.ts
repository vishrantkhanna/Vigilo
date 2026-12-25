// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { and, eq, inArray, isNull, or } from 'drizzle-orm';
import type { FastifyRequest } from 'fastify';
import { db, schema } from '../../db/index.js';
import { audit } from '../../lib/audit.js';
import { badRequest, notFound } from '../../lib/errors.js';
import { assertTenant, tenantCond } from '../../lib/tenancy.js';
import { buildProvider, type TicketInput } from './providers.js';

const OPEN = ['new', 'open', 'reopened'] as const;

type FindingRow = { id: string; tenantId: string; assetName: string | null; hostname: string | null; vulnId: string; title: string; severity: string;
  riskScore: number; fixDescription: string | null; fixedVersion: string | null; component: string | null; fixKey: string };

export function buildTicketBody(rows: FindingRow[], extra?: string): TicketInput & { title: string } {
  const lines = rows.map((f) => {
    const fix = f.fixDescription ?? (f.component && f.fixedVersion ? `Upgrade ${f.component} to ${f.fixedVersion}` : 'See finding for remediation');
    return `${f.assetName ?? f.hostname ?? 'unknown asset'} | ${f.vulnId} | risk ${f.riskScore} | ${f.severity} | fix: ${fix}`;
  });
  const description = [extra?.trim(), `Vigilo remediation request covering ${rows.length} finding${rows.length === 1 ? '' : 's'}.`, '', 'Findings (asset | vulnerability | risk score | severity | fix):', ...lines.map((l) => `- ${l}`)]
    .filter((x) => x !== undefined && x !== null).join('\n');
  const first = rows[0];
  const title = rows.length === 1 && first ? `Remediate ${first.vulnId} on ${first.assetName ?? first.hostname ?? 'asset'}` : `Vigilo: remediate ${rows.length} findings`;
  return { title, description, lines };
}

async function loadFindings(req: FastifyRequest, where: ReturnType<typeof and>) {
  return db.select({
    id: schema.findings.id, tenantId: schema.findings.tenantId, assetName: schema.assets.hostname, hostname: schema.assets.fqdn,
    vulnId: schema.findings.vulnId, title: schema.findings.title, severity: schema.findings.severity, riskScore: schema.findings.riskScore,
    fixDescription: schema.findings.fixDescription, fixedVersion: schema.findings.fixedVersion, component: schema.findings.component, fixKey: schema.findings.fixKey,
  }).from(schema.findings).innerJoin(schema.assets, eq(schema.assets.id, schema.findings.assetId))
    .where(and(where, tenantCond(req, schema.findings.tenantId))).orderBy(schema.findings.riskScore).limit(200);
}

export async function createTicket(req: FastifyRequest, body: { integrationId: string; findingIds?: string[]; fixKey?: string; projectId?: string; title?: string; description?: string }) {
  const [integ] = await db.select().from(schema.integrations).where(eq(schema.integrations.id, body.integrationId)).limit(1);
  if (!integ || !integ.enabled) throw notFound('Integration');
  if (integ.tenantId) assertTenant(req, integ.tenantId);

  const ids = new Map<string, FindingRow>();
  if (body.findingIds?.length) for (const r of await loadFindings(req, inArray(schema.findings.id, body.findingIds))) ids.set(r.id, r);
  if (body.fixKey) for (const r of await loadFindings(req, and(eq(schema.findings.fixKey, body.fixKey), inArray(schema.findings.status, [...OPEN])))) ids.set(r.id, r);
  if (body.projectId) for (const r of await loadFindings(req, and(eq(schema.findings.projectId, body.projectId), inArray(schema.findings.status, [...OPEN])))) ids.set(r.id, r);
  const rows = [...ids.values()].sort((a, b) => b.riskScore - a.riskScore);
  if (rows.length === 0) throw badRequest('No accessible findings were selected');
  const tenantIds = new Set(rows.map((r) => r.tenantId));
  if (tenantIds.size > 1) throw badRequest('Findings must belong to a single tenant');
  const tenantId = rows[0]!.tenantId;
  if (integ.tenantId && integ.tenantId !== tenantId) throw badRequest('Integration belongs to a different tenant');

  const built = buildTicketBody(rows, body.description);
  const input: TicketInput = { ...built, title: body.title?.trim() || built.title };
  let ref;
  try { ref = await buildProvider(integ.type, integ.config as Record<string, unknown>).create(input); }
  catch (e) { throw badRequest(`Could not create the remote ticket: ${(e as Error).message}`); }

  const [t] = await db.insert(schema.tickets).values({
    tenantId, integrationId: integ.id, externalId: ref.externalId, url: ref.url, title: input.title, status: ref.status,
    findingIds: rows.map((r) => r.id), fixKey: body.fixKey ?? null, projectId: body.projectId ?? null, lastSyncedAt: new Date(),
  }).returning();
  await audit(req, 'ticket.create', { type: 'ticket', id: t!.id, tenantId, details: { system: integ.type, externalId: ref.externalId, findings: rows.length } });
  return t!;
}

/** Marks findings fixed (pending rescan confirmation). Returns the number updated. */
export async function markFindingsFixed(findingIds: string[], tenantId: string, ctx: { reason: string; ticketId: string }): Promise<number> {
  if (!findingIds.length) return 0;
  const upd = await db.update(schema.findings).set({ status: 'fixed', fixedAt: new Date() })
    .where(and(inArray(schema.findings.id, findingIds), inArray(schema.findings.status, [...OPEN]))).returning({ id: schema.findings.id });
  if (upd.length) await audit(null, 'finding.fixed_by_ticket', { type: 'ticket', id: ctx.ticketId, tenantId, details: { reason: ctx.reason, findings: upd.length } });
  return upd.length;
}

export async function syncTicket(req: FastifyRequest | null, ticketId: string) {
  const [t] = await db.select().from(schema.tickets).where(eq(schema.tickets.id, ticketId)).limit(1);
  if (!t) throw notFound('Ticket');
  if (req) assertTenant(req, t.tenantId);
  const [integ] = await db.select().from(schema.integrations).where(eq(schema.integrations.id, t.integrationId)).limit(1);
  if (!integ) throw notFound('Integration');
  const st = await buildProvider(integ.type, integ.config as Record<string, unknown>).getStatus(t.externalId);
  const [u] = await db.update(schema.tickets).set({ status: st.status, lastSyncedAt: new Date() }).where(eq(schema.tickets.id, t.id)).returning();
  if (st.closed) await markFindingsFixed(t.findingIds, t.tenantId, { reason: `Remote status ${st.status}`, ticketId: t.id });
  return u!;
}

export async function applyRemoteStatus(integrationId: string, externalId: string, status: string, closed: boolean): Promise<number> {
  const ts = await db.select().from(schema.tickets).where(and(eq(schema.tickets.integrationId, integrationId), eq(schema.tickets.externalId, externalId)));
  let fixed = 0;
  for (const t of ts) {
    await db.update(schema.tickets).set({ status, lastSyncedAt: new Date() }).where(eq(schema.tickets.id, t.id));
    if (closed) fixed += await markFindingsFixed(t.findingIds, t.tenantId, { reason: `Inbound webhook status ${status}`, ticketId: t.id });
  }
  return ts.length ? fixed : -1;
}

export function ticketDto(t: typeof schema.tickets.$inferSelect, system: string) {
  return { id: t.id, integrationId: t.integrationId, system, externalId: t.externalId, url: t.url, title: t.title, status: t.status,
    findingIds: t.findingIds, fixKey: t.fixKey, projectId: t.projectId, lastSyncedAt: t.lastSyncedAt?.toISOString() ?? null };
}

export const integrationVisible = (req: FastifyRequest) => {
  const c = tenantCond(req, schema.integrations.tenantId);
  return c ? or(isNull(schema.integrations.tenantId), c) : undefined;
};
