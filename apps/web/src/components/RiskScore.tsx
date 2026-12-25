// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { useEffect, useId, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { useQuery } from '@tanstack/react-query';
import { api } from '../lib/api.js';
import { riskBand, titleCase } from '../lib/format.js';
import type { Finding, FindingSummary, RiskBreakdown, Paginated } from '../lib/types.js';

export function BreakdownPanel({ b }: { b: RiskBreakdown }) {
  return (
    <div className="flex flex-col gap-2">
      <div className="flex items-baseline gap-2">
        <span className="text-xl font-bold">{Math.round(b.score)}</span>
        <span className="text-xs text-muted">of 100, {titleCase(b.band)}</span>
      </div>
      {b.factors.map((f) => (
        <div key={f.key}>
          <div className="flex justify-between text-xs">
            <span className="font-medium">{f.label}</span>
            <span className="text-muted">
              {f.points} / {f.max}
            </span>
          </div>
          <div className="h-1.5 bg-subtle border border-line">
            <div className="h-full" style={{ width: `${f.max ? (f.points / f.max) * 100 : 0}%`, background: `var(--sev-${b.band === 'info' ? 'info' : b.band})` }} />
          </div>
          <div className="text-xs text-muted">{f.detail}</div>
        </div>
      ))}
      <div className="flex flex-wrap gap-1 pt-1 border-t border-line">
        <span className="tag">Decision: {b.ssvc.decision}</span>
        <span className="tag">Exploitation: {titleCase(b.ssvc.exploitation)}</span>
        <span className="tag">Automatable: {b.ssvc.automatable ? 'Yes' : 'No'}</span>
        <span className="tag">Impact: {titleCase(b.ssvc.technicalImpact)}</span>
        <span className="tag">Mission: {titleCase(b.ssvc.mission)}</span>
      </div>
    </div>
  );
}

interface Props {
  score: number;
  /** Already known breakdown (finding detail). */
  breakdown?: RiskBreakdown;
  /** Lazily load the breakdown of this finding on open. */
  findingId?: string;
  /** Lazily load the breakdown of the highest risk finding of this asset on open. */
  assetId?: string;
  /** Hide the inline bar. */
  compact?: boolean;
}

export function RiskScore({ score, breakdown, findingId, assetId, compact }: Props) {
  const [open, setOpen] = useState(false);
  const [pos, setPos] = useState({ x: 0, y: 0 });
  const btn = useRef<HTMLButtonElement>(null);
  const id = useId();
  const band = riskBand(score);

  const detail = useQuery({
    queryKey: ['risk-breakdown', findingId ?? `asset:${assetId}`],
    enabled: open && !breakdown && Boolean(findingId || assetId),
    staleTime: 5 * 60_000,
    queryFn: async () => {
      let fid = findingId;
      if (!fid && assetId) {
        const top = await api<Paginated<FindingSummary>>(`/assets/${assetId}/findings`, { query: { sort: 'risk', order: 'desc', pageSize: 1 } });
        fid = top.items[0]?.id;
      }
      if (!fid) return null;
      const f = await api<Finding>(`/findings/${fid}`);
      return f.riskBreakdown;
    },
  });
  const b = breakdown ?? detail.data ?? null;

  const show = () => {
    const r = btn.current?.getBoundingClientRect();
    if (r) setPos({ x: Math.min(r.left, window.innerWidth - 340), y: r.bottom + 4 > window.innerHeight - 320 ? Math.max(8, r.top - 320) : r.bottom + 4 });
    setOpen(true);
  };

  useEffect(() => {
    if (!open) return;
    const k = (e: KeyboardEvent) => e.key === 'Escape' && setOpen(false);
    document.addEventListener('keydown', k);
    return () => document.removeEventListener('keydown', k);
  }, [open]);

  return (
    <span className="inline-flex items-center gap-1.5" onMouseLeave={() => setOpen(false)}>
      <button
        ref={btn}
        type="button"
        className="inline-flex items-center gap-1.5 bg-transparent border-0 p-0 cursor-help text-sm font-semibold"
        aria-describedby={open ? id : undefined}
        aria-label={`Risk score ${Math.round(score)}, show breakdown`}
        onMouseEnter={show}
        onFocus={show}
        onBlur={() => setOpen(false)}
        onClick={(e) => {
          e.stopPropagation();
          if (open) setOpen(false); else show();
        }}
      >
        <span className="w-7 text-right tabular-nums">{Math.round(score)}</span>
        {compact ? null : (
          <span className="inline-block w-12 h-1.5 bg-subtle border border-line" aria-hidden="true">
            <span className="block h-full" style={{ width: `${Math.min(100, score)}%`, background: `var(--sev-${band})` }} />
          </span>
        )}
      </button>
      {open
        ? createPortal(
            <div id={id} role="tooltip" className="card fixed z-[60] w-80 p-3" style={{ left: pos.x, top: pos.y, boxShadow: '0 0 0 1px var(--border-strong)' }} onMouseEnter={() => setOpen(true)} onMouseLeave={() => setOpen(false)}>
              <div className="text-xs font-semibold mb-1.5">Risk Score Breakdown</div>
              {b ? <BreakdownPanel b={b} /> : detail.isError ? <span className="text-xs text-muted">Breakdown unavailable.</span> : findingId || assetId || breakdown ? <span className="text-xs text-muted">Loading...</span> : <span className="text-xs text-muted">Open the finding to see the full breakdown.</span>}
            </div>,
            document.body,
          )
        : null}
    </span>
  );
}
