#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { readFileSync } from 'node:fs';
import { basename } from 'node:path';
import { Command } from 'commander';
import { detectFormat, IMPORT_FORMATS, parseImport, type ImportFormat } from '@vigilo/shared';

interface Globals { url?: string; apiKey?: string }

const program = new Command();
program.name('vigilo').description('Vigilo command line client').version('0.1.0')
  .option('--url <url>', 'Vigilo server URL (env VIGILO_URL)')
  .option('--api-key <key>', 'API key (env VIGILO_API_KEY)');

function cfg(): { url: string; key?: string } {
  const g = program.opts<Globals>();
  return { url: (g.url ?? process.env.VIGILO_URL ?? 'http://localhost:8080').replace(/\/+$/, ''), key: g.apiKey ?? process.env.VIGILO_API_KEY };
}

class CliError extends Error {}

async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const { url, key } = cfg();
  const headers = new Headers(init.headers);
  if (key) headers.set('Authorization', `Bearer ${key}`);
  let res: Response;
  try { res = await fetch(`${url}/api/v1${path}`, { ...init, headers }); }
  catch (e) { throw new CliError(`Cannot reach ${url}: ${(e as Error).message}`); }
  const text = await res.text();
  let body: unknown;
  try { body = text ? JSON.parse(text) : undefined; } catch { body = undefined; }
  if (!res.ok) {
    const msg = (body as { error?: string } | undefined)?.error ?? (text.slice(0, 200) || res.statusText);
    throw new CliError(`${res.status} ${msg}`);
  }
  return body as T;
}

function table(headers: string[], rows: (string | number | null | undefined)[][]): string {
  const cells = rows.map((r) => r.map((c) => String(c ?? '').replace(/\s+/g, ' ')));
  const widths = headers.map((h, i) => Math.min(60, Math.max(h.length, ...cells.map((r) => r[i].length))));
  const fmt = (r: string[]): string => r.map((c, i) => (c.length > widths[i] ? c.slice(0, widths[i] - 1) + '~' : c).padEnd(widths[i])).join('  ').trimEnd();
  return [fmt(headers), fmt(widths.map((w) => '-'.repeat(w))), ...cells.map(fmt)].join('\n');
}

function resolveFormat(file: string, content: string, fmt?: string): ImportFormat {
  if (fmt) {
    if (!(IMPORT_FORMATS as readonly string[]).includes(fmt)) throw new CliError(`Unknown format "${fmt}". Valid: ${IMPORT_FORMATS.join(', ')}`);
    return fmt as ImportFormat;
  }
  const d = detectFormat(basename(file), content);
  if (!d) throw new CliError(`Could not detect the format of ${file}; pass --format (${IMPORT_FORMATS.join(', ')})`);
  return d;
}

function readFile(file: string): string {
  try { return readFileSync(file, 'utf8'); } catch (e) { throw new CliError(`Cannot read ${file}: ${(e as Error).message}`); }
}

program.command('import <file>').description('Upload a scan file to the server')
  .option('--format <format>', 'import format (auto-detected by default)')
  .option('--tenant <id>', 'tenant id')
  .option('--asset-name <name>', 'asset name for SBOM, SCA and SARIF files')
  .action(async (file: string, o: { format?: string; tenant?: string; assetName?: string }) => {
    const buf = readFile(file);
    const form = new FormData();
    if (o.format) { resolveFormat(file, buf, o.format); form.set('format', o.format); }
    if (o.tenant) form.set('tenantId', o.tenant);
    if (o.assetName) form.set('assetName', o.assetName);
    form.set('file', new Blob([buf]), basename(file));
    const scan = await api<{ id: string; format: string; scanner: string; stats: Record<string, unknown> & { warnings?: string[] } }>('/imports', { method: 'POST', body: form });
    console.log(`Imported ${basename(file)} (${scan.format}, scan ${scan.id})`);
    const s = scan.stats ?? {};
    for (const k of ['assets', 'findings', 'new', 'reopened', 'existing', 'fixed']) console.log(`  ${k.padEnd(9)} ${s[k] ?? 0}`);
    const w = s.warnings ?? [];
    if (w.length) { console.log(`  warnings  ${w.length}`); w.slice(0, 10).forEach((x) => console.log(`    - ${x}`)); }
  });

interface FindingRow { severity: string; riskScore: number; vulnId: string; assetName: string; kev: boolean; title: string; status: string }
program.command('findings').description('List findings')
  .option('--severity <list>', 'comma separated severities, e.g. critical,high')
  .option('--kev', 'only findings in the CISA KEV catalog')
  .option('--limit <n>', 'maximum rows', '25')
  .option('--json', 'print raw JSON')
  .action(async (o: { severity?: string; kev?: boolean; limit: string; json?: boolean }) => {
    const limit = Math.max(1, Math.min(500, Number(o.limit) || 25));
    const q = new URLSearchParams({ pageSize: String(limit), sort: 'risk', order: 'desc' });
    if (o.severity) q.set('severity', o.severity);
    if (o.kev) q.set('kev', 'true');
    const r = await api<{ items: FindingRow[]; total: number }>(`/findings?${q}`);
    if (o.json) { console.log(JSON.stringify(r, null, 2)); return; }
    console.log(table(['Severity', 'Risk', 'Vulnerability', 'Asset', 'KEV', 'Title'], r.items.map((f) => [f.severity, f.riskScore, f.vulnId, f.assetName, f.kev ? 'yes' : '', f.title])));
    console.log(`\nShowing ${r.items.length} of ${r.total}`);
  });

interface AssetRow { hostname: string; ips: string[]; type: string; criticality: number; openFindings: number; maxRisk: number; tenantName?: string }
program.command('assets').description('List assets').option('--limit <n>', 'maximum rows', '25')
  .action(async (o: { limit: string }) => {
    const limit = Math.max(1, Math.min(500, Number(o.limit) || 25));
    const r = await api<{ items: AssetRow[]; total: number }>(`/assets?pageSize=${limit}&sort=risk&order=desc`);
    console.log(table(['Hostname', 'IPs', 'Type', 'Crit', 'Open', 'Max Risk'], r.items.map((a) => [a.hostname, (a.ips ?? []).join(','), a.type, a.criticality, a.openFindings, a.maxRisk])));
    console.log(`\nShowing ${r.items.length} of ${r.total}`);
  });

program.command('parse <file>').description('Parse a scan file locally and print a summary (no server needed)')
  .option('--format <format>', 'import format (auto-detected by default)')
  .option('--asset-name <name>', 'asset name for SBOM, SCA and SARIF files')
  .action((file: string, o: { format?: string; assetName?: string }) => {
    const content = readFile(file);
    const format = resolveFormat(file, content, o.format);
    const r = parseImport(format, content, { assetName: o.assetName });
    const sev: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of r.findings) sev[f.severity]++;
    console.log(`File:      ${basename(file)}`);
    console.log(`Format:    ${r.format} (scanner ${r.scanner})`);
    console.log(`Assets:    ${r.assets.length}`);
    console.log(`Findings:  ${r.findings.length} (${Object.entries(sev).map(([k, v]) => `${k} ${v}`).join(', ')})`);
    console.log(`CVEs:      ${new Set(r.findings.flatMap((f) => f.cves)).size}`);
    if (r.components) console.log(`Components: ${r.components.length}`);
    console.log(`Warnings:  ${r.warnings.length}`);
    r.warnings.slice(0, 10).forEach((w) => console.log(`  - ${w}`));
  });

program.command('whoami').description('Show the authenticated user')
  .action(async () => {
    const r = await api<{ user: { email: string; name: string; role: string; tenantId: string | null }; tenants: { name: string }[] }>('/auth/me');
    console.log(`${r.user.name} <${r.user.email}>`);
    console.log(`Role:    ${r.user.role}`);
    console.log(`Server:  ${cfg().url}`);
    console.log(`Tenants: ${(r.tenants ?? []).map((t) => t.name).join(', ') || 'none'}`);
  });

program.parseAsync(process.argv).catch((e: unknown) => {
  console.error(`Error: ${e instanceof Error ? e.message : String(e)}`);
  process.exit(1);
});
