// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { assertPublicUrl } from '../auth/ssrf.js';

export interface TicketInput { title: string; description: string; lines: string[]; }
export interface TicketRef { externalId: string; url: string; status: string; }
export interface RemoteStatus { status: string; closed: boolean; }

export interface TicketProvider {
  create(input: TicketInput): Promise<TicketRef>;
  getStatus(externalId: string): Promise<RemoteStatus>;
  test(): Promise<{ ok: boolean; message: string }>;
}

export const SECRET_KEYS = ['apiToken', 'password', 'token', 'secret', 'clientSecret'];
export const MASK = '********';

export function maskConfig(cfg: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = { ...cfg };
  for (const k of SECRET_KEYS) if (typeof out[k] === 'string' && out[k]) out[k] = MASK;
  return out;
}

/** On update: any secret sent back as the mask keeps its stored value. */
export function mergeConfig(stored: Record<string, unknown>, incoming: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = { ...stored, ...incoming };
  for (const k of SECRET_KEYS) if (incoming[k] === MASK) out[k] = stored[k];
  return out;
}

export function isClosedStatus(s: string): boolean {
  return /^(closed|resolved|done|complete|completed|fixed|cancel+ed)$/i.test(s.trim());
}

async function http(url: string, init: RequestInit & { headers: Record<string, string> }): Promise<unknown> {
  const target = await assertPublicUrl(url);
  const res = await fetch(target, { ...init, redirect: 'manual', signal: AbortSignal.timeout(15_000),
    headers: { accept: 'application/json', 'user-agent': 'VIGILO', ...init.headers } });
  const text = await res.text();
  if (!res.ok) throw new Error(`Remote returned HTTP ${res.status}${text ? ': ' + text.slice(0, 200) : ''}`);
  return text ? JSON.parse(text) : {};
}

const basic = (u: string, p: string) => 'Basic ' + Buffer.from(`${u}:${p}`).toString('base64');
const trimSlash = (s: string) => {
  let end = s.length;
  while (end > 0 && s.charCodeAt(end - 1) === 47) end--;
  return s.slice(0, end);
};
const need = (cfg: Record<string, unknown>, ...keys: string[]) => {
  for (const k of keys) if (typeof cfg[k] !== 'string' || !cfg[k]) throw new Error(`Missing config field ${k}`);
};

/** Atlassian Document Format: one paragraph per line, "- " lines become a bullet list. */
export function toAdf(text: string) {
  const content: unknown[] = [];
  let bullets: unknown[] = [];
  const flush = () => { if (bullets.length) { content.push({ type: 'bulletList', content: bullets }); bullets = []; } };
  for (const line of text.split('\n')) {
    if (line.startsWith('- ')) {
      bullets.push({ type: 'listItem', content: [{ type: 'paragraph', content: [{ type: 'text', text: line.slice(2) || ' ' }] }] });
    } else {
      flush();
      content.push(line.trim() ? { type: 'paragraph', content: [{ type: 'text', text: line }] } : { type: 'paragraph', content: [] });
    }
  }
  flush();
  return { type: 'doc', version: 1, content };
}

export function jiraProvider(cfg: Record<string, unknown>): TicketProvider {
  need(cfg, 'baseUrl', 'email', 'apiToken', 'projectKey');
  const base = trimSlash(String(cfg.baseUrl));
  const headers = { authorization: basic(String(cfg.email), String(cfg.apiToken)), 'content-type': 'application/json' };
  return {
    async create(input) {
      const r = (await http(`${base}/rest/api/3/issue`, { method: 'POST', headers, body: JSON.stringify({
        fields: { project: { key: String(cfg.projectKey) }, summary: input.title.slice(0, 250), issuetype: { name: String(cfg.issueType || 'Task') }, description: toAdf(input.description) },
      }) })) as { key: string };
      return { externalId: r.key, url: `${base}/browse/${r.key}`, status: 'open' };
    },
    async getStatus(id) {
      const r = (await http(`${base}/rest/api/3/issue/${encodeURIComponent(id)}?fields=status`, { headers })) as { fields?: { status?: { name?: string; statusCategory?: { key?: string } } } };
      const name = r.fields?.status?.name ?? 'unknown';
      return { status: name, closed: r.fields?.status?.statusCategory?.key === 'done' || isClosedStatus(name) };
    },
    async test() {
      const r = (await http(`${base}/rest/api/3/myself`, { headers })) as { displayName?: string };
      return { ok: true, message: `Connected as ${r.displayName ?? 'unknown user'}` };
    },
  };
}

export const SERVICENOW_STATES: Record<string, string> = { '1': 'new', '2': 'in progress', '3': 'on hold', '6': 'resolved', '7': 'closed', '8': 'canceled' };
export const serviceNowState = (s: string | number) => SERVICENOW_STATES[String(s)] ?? String(s);

export function serviceNowProvider(cfg: Record<string, unknown>): TicketProvider {
  need(cfg, 'instanceUrl', 'username', 'password');
  const base = trimSlash(String(cfg.instanceUrl));
  const table = String(cfg.table || 'incident');
  if (!/^[a-z0-9_]+$/i.test(table)) throw new Error('Invalid table name');
  const headers = { authorization: basic(String(cfg.username), String(cfg.password)), 'content-type': 'application/json' };
  return {
    async create(input) {
      const r = (await http(`${base}/api/now/table/${table}`, { method: 'POST', headers, body: JSON.stringify({ short_description: input.title.slice(0, 160), description: input.description }) })) as { result: { sys_id: string; number?: string; state?: string } };
      return { externalId: r.result.sys_id, url: `${base}/nav_to.do?uri=${table}.do?sys_id=${r.result.sys_id}`, status: serviceNowState(r.result.state ?? '1') };
    },
    async getStatus(id) {
      const r = (await http(`${base}/api/now/table/${table}/${encodeURIComponent(id)}?sysparm_fields=state,number`, { headers })) as { result: { state?: string } };
      const s = serviceNowState(r.result.state ?? '');
      return { status: s, closed: isClosedStatus(s) };
    },
    async test() {
      await http(`${base}/api/now/table/sys_user?sysparm_limit=1&sysparm_fields=sys_id`, { headers });
      return { ok: true, message: 'Connected to ServiceNow' };
    },
  };
}

export function githubProvider(cfg: Record<string, unknown>): TicketProvider {
  need(cfg, 'owner', 'repo', 'token');
  const api = `https://api.github.com/repos/${encodeURIComponent(String(cfg.owner))}/${encodeURIComponent(String(cfg.repo))}`;
  const headers = { authorization: `Bearer ${String(cfg.token)}`, accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28', 'content-type': 'application/json' };
  return {
    async create(input) {
      const r = (await http(`${api}/issues`, { method: 'POST', headers, body: JSON.stringify({ title: input.title.slice(0, 250), body: input.description }) })) as { number: number; html_url: string; state: string };
      return { externalId: String(r.number), url: r.html_url, status: r.state };
    },
    async getStatus(id) {
      const r = (await http(`${api}/issues/${encodeURIComponent(id)}`, { headers })) as { state: string };
      return { status: r.state, closed: r.state === 'closed' };
    },
    async test() {
      const r = (await http(api, { headers })) as { full_name?: string };
      return { ok: true, message: `Connected to ${r.full_name ?? 'repository'}` };
    },
  };
}

export function buildProvider(type: string, cfg: Record<string, unknown>): TicketProvider {
  switch (type) {
    case 'jira': return jiraProvider(cfg);
    case 'servicenow': return serviceNowProvider(cfg);
    case 'github': return githubProvider(cfg);
    default: throw new Error(`Unknown integration type ${type}`);
  }
}

/** Validates the configured base URL against the SSRF guard (GitHub always uses api.github.com). */
export async function assertConfigTargets(type: string, cfg: Record<string, unknown>): Promise<void> {
  if (type === 'jira' && cfg.baseUrl) await assertPublicUrl(String(cfg.baseUrl));
  if (type === 'servicenow' && cfg.instanceUrl) await assertPublicUrl(String(cfg.instanceUrl));
}
