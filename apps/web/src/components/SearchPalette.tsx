// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { api } from '../lib/api.js';
import type { SearchResult } from '../lib/types.js';
import { SeverityBadge, useDebounced } from './ui.js';
import { IconSearch } from './icons.js';

interface Row {
  key: string;
  group: string;
  title: string;
  sub: string;
  to: string;
  severity?: SearchResult['findings'][number]['severity'];
}

export function SearchPalette({ onClose }: { onClose: () => void }) {
  const [q, setQ] = useState('');
  const [active, setActive] = useState(0);
  const dq = useDebounced(q.trim(), 200);
  const nav = useNavigate();
  const input = useRef<HTMLInputElement>(null);

  useEffect(() => input.current?.focus(), []);

  const res = useQuery({
    queryKey: ['search', dq],
    enabled: dq.length >= 2,
    queryFn: () => api<SearchResult>('/search', { query: { q: dq } }),
  });

  const rows = useMemo<Row[]>(() => {
    const d = res.data;
    if (!d) return [];
    return [
      ...d.assets.map((a) => ({ key: `a${a.id}`, group: 'Assets', title: a.hostname, sub: `${a.ips[0] ?? ''} ${a.tenantName}`.trim(), to: `/assets/${a.id}` })),
      ...d.findings.map((f) => ({ key: `f${f.id}`, group: 'Findings', title: f.title, sub: `${f.vulnId} on ${f.assetName}`, to: `/findings/${f.id}`, severity: f.severity })),
      ...d.vulnerabilities.map((v) => ({ key: `v${v.id}`, group: 'Vulnerabilities', title: `${v.id}${v.kev ? ' (KEV)' : ''}`, sub: v.title, to: `/findings?q=${encodeURIComponent(v.id)}` })),
    ];
  }, [res.data]);

  useEffect(() => setActive(0), [rows.length, dq]);

  const go = (r: Row | undefined) => {
    if (!r) return;
    onClose();
    nav(r.to);
  };

  const onKey = (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      onClose();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActive((a) => Math.min(rows.length - 1, a + 1));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActive((a) => Math.max(0, a - 1));
    } else if (e.key === 'Enter') {
      e.preventDefault();
      go(rows[active]);
    }
  };

  let lastGroup = '';
  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center pt-[12vh] px-3" style={{ background: 'rgba(0,0,0,0.45)' }} onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="card w-full max-w-2xl" role="dialog" aria-modal="true" aria-label="Global Search" onKeyDown={onKey}>
        <div className="flex items-center gap-2 px-3 border-b border-line">
          <IconSearch size={16} />
          <input
            ref={input}
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search Assets, Findings, CVEs"
            aria-label="Search"
            role="combobox"
            aria-expanded={rows.length > 0}
            aria-controls="search-results"
            className="flex-1 border-0 bg-transparent text-base py-2.5"
            style={{ outline: 'none' }}
          />
          <span className="kbd">Esc</span>
        </div>
        <ul id="search-results" role="listbox" className="list-none m-0 p-0 max-h-[55vh] overflow-auto">
          {dq.length < 2 ? <li className="p-4 text-sm text-muted">Type at least two characters. Use the arrow keys to move and Enter to open.</li> : null}
          {dq.length >= 2 && res.isFetching && rows.length === 0 ? <li className="p-4 text-sm text-muted">Searching...</li> : null}
          {dq.length >= 2 && res.isError ? <li className="p-4 text-sm" style={{ color: 'var(--sev-critical)' }}>Search failed. Try again.</li> : null}
          {dq.length >= 2 && !res.isFetching && !res.isError && rows.length === 0 ? <li className="p-4 text-sm text-muted">No results for "{dq}".</li> : null}
          {rows.map((r, i) => {
            const head = r.group !== lastGroup;
            lastGroup = r.group;
            return (
              <li key={r.key} role="presentation">
                {head ? <div className="px-3 py-1 text-xs font-semibold text-muted bg-subtle">{r.group}</div> : null}
                <div
                  role="option"
                  aria-selected={i === active}
                  className="flex items-center gap-2 px-3 py-2 cursor-pointer text-sm"
                  style={{ background: i === active ? 'var(--accent-tint)' : undefined }}
                  onMouseEnter={() => setActive(i)}
                  onClick={() => go(r)}
                >
                  {r.severity ? <SeverityBadge severity={r.severity} /> : null}
                  <span className="font-medium truncate">{r.title}</span>
                  <span className="text-muted truncate">{r.sub}</span>
                </div>
              </li>
            );
          })}
        </ul>
      </div>
    </div>
  );
}
