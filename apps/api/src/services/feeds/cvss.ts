// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors

const roundUp1 = (x: number) => {
  const i = Math.round(x * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
};

/** Base score for a CVSS v3.0/v3.1 vector, or null when the vector is not a valid v3 vector. */
export function cvss3BaseScore(vector: string): number | null {
  if (!/^CVSS:3\.[01]\//.test(vector)) return null;
  const m: Record<string, string> = {};
  for (const p of vector.split('/').slice(1)) { const [k, v] = p.split(':'); if (k && v) m[k] = v; }
  const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[m.AV ?? ''];
  const AC = { L: 0.77, H: 0.44 }[m.AC ?? ''];
  const changed = m.S === 'C';
  const PR = (changed ? { N: 0.85, L: 0.68, H: 0.5 } : { N: 0.85, L: 0.62, H: 0.27 })[m.PR ?? ''];
  const UI = { N: 0.85, R: 0.62 }[m.UI ?? ''];
  const cia = { H: 0.56, L: 0.22, N: 0 };
  const C = cia[m.C as 'H'], I = cia[m.I as 'H'], A = cia[m.A as 'H'];
  if ([AV, AC, PR, UI, C, I, A].some((x) => x == null) || (m.S !== 'C' && m.S !== 'U')) return null;
  const iss = 1 - (1 - C!) * (1 - I!) * (1 - A!);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  const expl = 8.22 * AV! * AC! * PR! * UI!;
  if (impact <= 0) return 0;
  return changed ? roundUp1(Math.min(1.08 * (impact + expl), 10)) : roundUp1(Math.min(impact + expl, 10));
}
