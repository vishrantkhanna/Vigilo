// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { createHash } from 'node:crypto';
import type { ParsedFinding } from './types.js';

export function normaliseSolution(s: string): string {
  return s.toLowerCase().replace(/\s+/g, ' ').replace(/[^a-z0-9 .-]/g, '').trim().slice(0, 400);
}

/** Groups findings that a single change resolves. */
export function computeFixKey(f: Pick<ParsedFinding, 'component' | 'fixedVersion' | 'ecosystem' | 'solution' | 'vulnId'>): { key: string; description: string } {
  if (f.component && f.fixedVersion) {
    const eco = f.ecosystem ? `${f.ecosystem}/` : '';
    return { key: `upgrade:${eco}${f.component}@${f.fixedVersion}`, description: `Upgrade ${f.component} to ${f.fixedVersion} or later` };
  }
  if (f.solution && f.solution.trim().length > 8) {
    const n = normaliseSolution(f.solution);
    return { key: 'solution:' + createHash('sha1').update(n).digest('hex').slice(0, 16), description: f.solution.trim().slice(0, 500) };
  }
  return { key: `vuln:${f.vulnId}`, description: `Remediate ${f.vulnId}` };
}

export function dedupKey(tenantId: string, assetId: string, f: Pick<ParsedFinding, 'vulnId' | 'port' | 'protocol' | 'component'>): string {
  return createHash('sha1').update([tenantId, assetId, f.vulnId, f.port ?? '', f.protocol ?? '', f.component ?? ''].join('|')).digest('hex');
}
