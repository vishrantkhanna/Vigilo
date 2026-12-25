// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import type { ImportFormat, ImportOptions, ImportResult } from '../types.js';
import { parseCsv } from './csv.js';
import { parseGrype } from './grype.js';
import { parseNessus } from './nessus.js';
import { parseNuclei } from './nuclei.js';
import { parseOpenvas } from './openvas.js';
import { parseQualys } from './qualys.js';
import { parseCycloneDx, parseSpdx } from './sbom.js';
import { parseSarif } from './sarif.js';
import { parseTrivy } from './trivy.js';

export { autoCsvMapping, csvHeaders } from './csv.js';

export const IMPORT_FORMAT_INFO: { id: ImportFormat; name: string; extensions: string[] }[] = [
  { id: 'nessus', name: 'Tenable Nessus', extensions: ['.nessus'] },
  { id: 'qualys', name: 'Qualys XML', extensions: ['.xml'] },
  { id: 'openvas', name: 'OpenVAS / Greenbone XML', extensions: ['.xml'] },
  { id: 'nuclei', name: 'Nuclei JSON / JSONL', extensions: ['.json', '.jsonl'] },
  { id: 'trivy', name: 'Trivy JSON', extensions: ['.json'] },
  { id: 'grype', name: 'Grype JSON', extensions: ['.json'] },
  { id: 'sarif', name: 'SARIF 2.1.0', extensions: ['.sarif', '.json'] },
  { id: 'csv', name: 'CSV', extensions: ['.csv'] },
  { id: 'cyclonedx', name: 'CycloneDX SBOM', extensions: ['.json', '.xml'] },
  { id: 'spdx', name: 'SPDX SBOM', extensions: ['.json', '.spdx.json'] },
];

function sniffJson(content: string): ImportFormat | null {
  const t = content.replace(/^\uFEFF/, '').trim();
  let doc: unknown;
  try { doc = JSON.parse(t); } catch {
    // JSONL (Nuclei): look at the first non-empty line
    const first = t.split(/\r?\n/).find((l) => l.trim());
    try { doc = first ? JSON.parse(first) : undefined; } catch { return null; }
    if (doc && typeof doc === 'object' && 'template-id' in (doc as object)) return 'nuclei';
    return null;
  }
  if (Array.isArray(doc)) {
    const f = doc[0];
    return f && typeof f === 'object' && 'template-id' in f ? 'nuclei' : null;
  }
  if (!doc || typeof doc !== 'object') return null;
  const o = doc as Record<string, unknown>;
  if ('template-id' in o) return 'nuclei';
  if (o.SchemaVersion != null && 'Results' in o) return 'trivy';
  if (Array.isArray(o.matches) && /grype/i.test(String((o.descriptor as Record<string, unknown> | undefined)?.name ?? ''))) return 'grype';
  if (o.version === '2.1.0' && Array.isArray(o.runs)) return 'sarif';
  if (o.bomFormat === 'CycloneDX') return 'cyclonedx';
  if (o.spdxVersion) return 'spdx';
  return null;
}

function sniffXml(content: string): ImportFormat | null {
  const head = content.slice(0, 20000);
  if (/<NessusClientData_v2/.test(head)) return 'nessus';
  if (/<bom[\s>][^>]*cyclonedx|<bom\s+xmlns=["']http:\/\/cyclonedx\.org/i.test(head) || /xmlns=["']http:\/\/cyclonedx\.org/i.test(head)) return 'cyclonedx';
  if (/<HOST_LIST_VM_DETECTION_OUTPUT/.test(head) || /<SCAN[\s>]/.test(head)) return 'qualys';
  if (/<report[\s>]/.test(head) && (/<results[\s>]/.test(content) && /<nvt[\s>]/.test(content))) return 'openvas';
  return null;
}

export function detectFormat(filename: string, content: string): ImportFormat | null {
  const name = filename.toLowerCase();
  const t = content.replace(/^\uFEFF/, '').trimStart();
  if (name.endsWith('.nessus')) return 'nessus';
  if (t.startsWith('<')) return sniffXml(t);
  if (t.startsWith('{') || t.startsWith('[')) return sniffJson(t);
  if (name.endsWith('.csv')) return 'csv';
  const firstLine = t.split(/\r?\n/, 1)[0] ?? '';
  if (firstLine.includes(',') && firstLine.split(',').length >= 2 && !name.endsWith('.json') && !name.endsWith('.xml')) {
    return sniffJson(t) ?? 'csv';
  }
  return sniffJson(t);
}

export function parseImport(format: ImportFormat, content: string, opts: ImportOptions = {}): ImportResult {
  switch (format) {
    case 'nessus': return parseNessus(content);
    case 'qualys': return parseQualys(content);
    case 'openvas': return parseOpenvas(content);
    case 'nuclei': return parseNuclei(content);
    case 'trivy': return parseTrivy(content, opts);
    case 'grype': return parseGrype(content, opts);
    case 'sarif': return parseSarif(content, opts);
    case 'csv': return parseCsv(content, opts);
    case 'cyclonedx': return parseCycloneDx(content, opts);
    case 'spdx': return parseSpdx(content, opts);
    default: throw new Error(`Unsupported import format: ${String(format)}`);
  }
}
