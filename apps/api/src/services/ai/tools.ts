// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import type { FastifyInstance, FastifyRequest } from 'fastify';

export interface ToolDef { type: 'function'; function: { name: string; description: string; parameters: Record<string, unknown> } }

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const str = (d: string) => ({ type: 'string', description: d });

export const TOOLS: ToolDef[] = [
  { type: 'function', function: { name: 'get_overview', description: 'Dashboard overview: exposure score and grade, open findings by severity, KEV counts, totals, MTTR, top fixes and top risky assets.', parameters: { type: 'object', properties: { tenantId: str('Optional tenant UUID') } } } },
  { type: 'function', function: { name: 'search_findings', description: 'Search findings. Returns a page of finding summaries sorted by risk.', parameters: { type: 'object', properties: {
    q: str('Free text'), severity: str('Comma list: critical,high,medium,low'), status: str('Comma list: new,open,reopened,fixed,risk_accepted'), kev: { type: 'boolean', description: 'Only KEV findings' },
    overdue: { type: 'boolean' }, minRisk: { type: 'number' }, assetId: str('Asset UUID'), vulnId: str('CVE id'), limit: { type: 'number', description: 'Max 20' } } } } },
  { type: 'function', function: { name: 'get_finding', description: 'One finding with its risk breakdown and vulnerability intelligence.', parameters: { type: 'object', properties: { id: str('Finding UUID') }, required: ['id'] } } },
  { type: 'function', function: { name: 'top_fix_groups', description: 'Fix groups ranked by risk removed.', parameters: { type: 'object', properties: { limit: { type: 'number', description: 'Max 20' } } } } },
  { type: 'function', function: { name: 'get_asset', description: 'One asset with severity counts.', parameters: { type: 'object', properties: { id: str('Asset UUID') }, required: ['id'] } } },
  { type: 'function', function: { name: 'emerging_threats', description: 'Newly added KEV entries, high EPSS vulnerabilities, news and new CVEs, with affected asset counts.', parameters: { type: 'object', properties: {} } } },
];

export const SYSTEM_PROMPT = [
  'You are the VIGILO assistant for a vulnerability management platform.',
  'Answer only with facts and numbers returned by the tools. Never invent figures, CVE details or asset names.',
  'After each claim, name the tool it came from in brackets, for example [get_overview].',
  'If the tools return no data or an error, say that the data is missing instead of guessing.',
  'You can only read data. You cannot change findings, create tickets or run scans.',
  'Keep answers short and use plain sentences.',
].join(' ');

function qs(params: Record<string, unknown>): string {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== '') u.set(k, String(v));
  const s = u.toString();
  return s ? `?${s}` : '';
}

export function toolUrl(name: string, args: Record<string, unknown>): string {
  const lim = (n: unknown, d: number) => Math.min(20, Math.max(1, Number(n) || d));
  const tenant = typeof args.tenantId === 'string' && UUID.test(args.tenantId) ? args.tenantId : undefined;
  switch (name) {
    case 'get_overview': return `/api/v1/dashboard/overview${qs({ tenantId: tenant })}`;
    case 'search_findings': {
      const pick = (k: string) => (typeof args[k] === 'string' ? (args[k] as string).slice(0, 200) : undefined);
      return `/api/v1/findings${qs({ q: pick('q'), severity: pick('severity'), status: pick('status'), kev: args.kev === true ? 'true' : undefined, overdue: args.overdue === true ? 'true' : undefined,
        minRisk: Number.isFinite(Number(args.minRisk)) && args.minRisk !== undefined ? Number(args.minRisk) : undefined,
        assetId: typeof args.assetId === 'string' && UUID.test(args.assetId) ? args.assetId : undefined, vulnId: pick('vulnId'), tenantId: tenant, sort: 'risk', order: 'desc', pageSize: lim(args.limit, 10) })}`;
    }
    case 'get_finding': if (typeof args.id !== 'string' || !UUID.test(args.id)) throw new Error('id must be a finding UUID'); return `/api/v1/findings/${args.id}`;
    case 'top_fix_groups': return `/api/v1/fix-groups${qs({ pageSize: lim(args.limit, 10), tenantId: tenant })}`;
    case 'get_asset': if (typeof args.id !== 'string' || !UUID.test(args.id)) throw new Error('id must be an asset UUID'); return `/api/v1/assets/${args.id}`;
    case 'emerging_threats': return '/api/v1/emerging';
    default: throw new Error(`Unknown tool ${name}`);
  }
}

export function summarizeResult(status: number, body: unknown): string {
  if (status >= 400) return `HTTP ${status}`;
  const b = body as { items?: unknown[]; total?: number } | null;
  if (b && Array.isArray(b.items)) return `HTTP ${status}, ${b.items.length} of ${b.total ?? b.items.length} items`;
  return `HTTP ${status}`;
}

/** Runs a read-only tool through the app itself so tenant scope and RBAC apply to the caller. */
export async function runTool(app: FastifyInstance, req: FastifyRequest, name: string, args: Record<string, unknown>): Promise<{ content: string; summary: string }> {
  try {
    const url = toolUrl(name, args);
    const headers: Record<string, string> = {};
    for (const h of ['cookie', 'authorization', 'x-tenant-id']) { const v = req.headers[h]; if (typeof v === 'string') headers[h] = v; }
    const res = await app.inject({ method: 'GET', url, headers });
    let body: unknown = res.body;
    try { body = JSON.parse(res.body); } catch { /* keep text */ }
    let content = JSON.stringify(body);
    if (content.length > 6000) content = content.slice(0, 6000) + '...[truncated]';
    return { content: res.statusCode >= 400 ? `Error ${res.statusCode}: ${content}` : content, summary: summarizeResult(res.statusCode, body) };
  } catch (e) {
    return { content: `Error: ${(e as Error).message}`, summary: `Error: ${(e as Error).message}` };
  }
}
