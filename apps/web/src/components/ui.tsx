// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { useEffect, useRef, useState, type ReactNode } from 'react';
import type { Severity } from '../lib/types.js';
import { titleCase } from '../lib/format.js';
import { IconArrowDown, IconArrowUp, IconChevronDown, IconClose } from './icons.js';

export function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}

export function Card({ title, actions, children, className = '', bodyClass = 'card-body' }: { title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; bodyClass?: string }) {
  return (
    <section className={`card ${className}`}>
      {title ? (
        <header className="card-title">
          <h2>{title}</h2>
          {actions}
        </header>
      ) : null}
      <div className={bodyClass}>{children}</div>
    </section>
  );
}

export function PageHeader({ title, children, sub }: { title: string; children?: ReactNode; sub?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
      <div>
        <h1>{title}</h1>
        {sub ? <p className="text-muted text-sm">{sub}</p> : null}
      </div>
      <div className="flex flex-wrap items-center gap-2">{children}</div>
    </div>
  );
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  const dark = severity === 'low';
  return (
    <span
      className="inline-block px-1.5 text-xs font-semibold whitespace-nowrap"
      style={{ background: `var(--sev-${severity})`, color: dark ? 'var(--sev-on-low)' : '#fff' }}
    >
      {titleCase(severity)}
    </span>
  );
}

export function StatusBadge({ status }: { status: string }) {
  return <span className="tag whitespace-nowrap">{titleCase(status)}</span>;
}

export function KevTag() {
  return (
    <span className="inline-block px-1.5 text-xs font-semibold border whitespace-nowrap" style={{ borderColor: 'var(--sev-critical)', color: 'var(--sev-critical)' }}>
      KEV
    </span>
  );
}

export function StatusDot({ status }: { status: string }) {
  const ok = status === 'ok' || status === 'success' || status === 'healthy';
  const bad = status === 'error' || status === 'failed';
  const color = ok ? 'var(--accent)' : bad ? 'var(--sev-critical)' : 'var(--sev-info)';
  return <span className="inline-block w-2 h-2 rounded-full mr-1.5 align-middle" style={{ background: color }} aria-hidden="true" />;
}

export function Spinner({ label = 'Loading' }: { label?: string }) {
  return <div className="p-4 text-muted text-sm" role="status">{label}...</div>;
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="p-6 text-center">
      <p className="font-semibold">{title}</p>
      {children ? <p className="text-muted text-sm mt-1">{children}</p> : null}
    </div>
  );
}

export function ErrorBox({ error }: { error: unknown }) {
  const msg = error instanceof Error ? error.message : String(error);
  return (
    <div role="alert" className="p-3 text-sm border" style={{ borderColor: 'var(--sev-critical)', color: 'var(--sev-critical)' }}>
      {msg}
    </div>
  );
}

export function ProgressBar({ value, label }: { value: number; label?: string }) {
  const v = Math.max(0, Math.min(100, value));
  return (
    <div className="flex items-center gap-2">
      <div className="h-2 flex-1 bg-subtle border border-line" role="progressbar" aria-valuenow={Math.round(v)} aria-valuemin={0} aria-valuemax={100} aria-label={label ?? 'Progress'}>
        <div className="h-full" style={{ width: `${v}%`, background: 'var(--accent)' }} />
      </div>
      <span className="text-xs text-muted w-9 text-right">{Math.round(v)}%</span>
    </div>
  );
}

export function Pagination({ page, pageSize, total, onPage }: { page: number; pageSize: number; total: number; onPage: (p: number) => void }) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const from = total === 0 ? 0 : (page - 1) * pageSize + 1;
  const to = Math.min(total, page * pageSize);
  return (
    <div className="flex items-center justify-between gap-2 px-2 py-1.5 text-sm text-muted border-t border-line">
      <span>
        {from} to {to} of {total.toLocaleString('en-US')}
      </span>
      <div className="flex items-center gap-1">
        <button className="btn btn-sm" disabled={page <= 1} onClick={() => onPage(1)} aria-label="First Page">First</button>
        <button className="btn btn-sm" disabled={page <= 1} onClick={() => onPage(page - 1)}>Previous</button>
        <span className="px-2">Page {page} of {pages}</span>
        <button className="btn btn-sm" disabled={page >= pages} onClick={() => onPage(page + 1)}>Next</button>
        <button className="btn btn-sm" disabled={page >= pages} onClick={() => onPage(pages)} aria-label="Last Page">Last</button>
      </div>
    </div>
  );
}

export function SortTh({ label, field, sort, order, onSort, className = '' }: { label: string; field: string; sort: string; order: string; onSort: (f: string) => void; className?: string }) {
  const active = sort === field;
  return (
    <th className={className} aria-sort={active ? (order === 'asc' ? 'ascending' : 'descending') : 'none'}>
      <button className="inline-flex items-center gap-1 bg-transparent border-0 p-0 font-semibold text-xs cursor-pointer" style={{ color: active ? 'var(--fg)' : 'inherit' }} onClick={() => onSort(field)}>
        {label}
        {active ? order === 'asc' ? <IconArrowUp size={12} /> : <IconArrowDown size={12} /> : null}
      </button>
    </th>
  );
}

export function Dialog({ title, onClose, children, footer, wide }: { title: string; onClose: () => void; children: ReactNode; footer?: ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const prev = document.activeElement as HTMLElement | null;
    ref.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('keydown', onKey);
      prev?.focus?.();
    };
  }, [onClose]);
  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center pt-[10vh] px-3" style={{ background: 'rgba(0,0,0,0.45)' }} onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div ref={ref} tabIndex={-1} role="dialog" aria-modal="true" aria-label={title} className={`card w-full ${wide ? 'max-w-3xl' : 'max-w-lg'} max-h-[80vh] flex flex-col`} style={{ outline: 'none' }}>
        <header className="card-title">
          <h2>{title}</h2>
          <button className="btn btn-sm btn-icon" onClick={onClose} aria-label="Close Dialog"><IconClose size={12} /></button>
        </header>
        <div className="card-body overflow-auto flex flex-col gap-3">{children}</div>
        {footer ? <footer className="flex justify-end gap-2 px-3 py-2 border-t border-line">{footer}</footer> : null}
      </div>
    </div>
  );
}

export function Field({ label, children, hint }: { label: string; children: ReactNode; hint?: string }) {
  return (
    <label className="flex flex-col gap-1">
      <span className="label">{label}</span>
      {children}
      {hint ? <span className="text-xs text-faint">{hint}</span> : null}
    </label>
  );
}

export function Tabs({ tabs, value, onChange }: { tabs: { id: string; label: string; count?: number }[]; value: string; onChange: (id: string) => void }) {
  return (
    <div role="tablist" className="flex flex-wrap border-b border-line mb-3">
      {tabs.map((t) => (
        <button key={t.id} role="tab" aria-selected={value === t.id} className="tab" onClick={() => onChange(t.id)}>
          {t.label}
          {t.count !== undefined ? <span className="ml-1.5 text-xs text-faint">{t.count.toLocaleString('en-US')}</span> : null}
        </button>
      ))}
    </div>
  );
}

export function MultiSelect({ label, options, value, onChange }: { label: string; options: { id: string; label: string }[]; value: string[]; onChange: (v: string[]) => void }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const h = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    const k = (e: KeyboardEvent) => e.key === 'Escape' && setOpen(false);
    document.addEventListener('mousedown', h);
    document.addEventListener('keydown', k);
    return () => {
      document.removeEventListener('mousedown', h);
      document.removeEventListener('keydown', k);
    };
  }, [open]);
  const summary = value.length === 0 ? 'Any' : value.length <= 2 ? value.map((v) => options.find((o) => o.id === v)?.label ?? v).join(', ') : `${value.length} Selected`;
  return (
    <div className="relative" ref={ref}>
      <button className="btn" aria-haspopup="listbox" aria-expanded={open} onClick={() => setOpen(!open)}>
        <span className="text-muted">{label}:</span> {summary} <IconChevronDown size={12} />
      </button>
      {open ? (
        <div className="absolute z-30 mt-1 card min-w-[180px] p-1" role="listbox" aria-label={label}>
          {options.map((o) => (
            <label key={o.id} className="flex items-center gap-2 px-2 py-1 text-sm cursor-pointer hover:bg-subtle">
              <input type="checkbox" checked={value.includes(o.id)} onChange={() => onChange(value.includes(o.id) ? value.filter((x) => x !== o.id) : [...value, o.id])} />
              {o.label}
            </label>
          ))}
          {value.length ? (
            <button className="btn btn-sm w-full mt-1" onClick={() => onChange([])}>Clear</button>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

export function Toggle({ label, checked, onChange }: { label: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <label className={`btn ${checked ? 'btn-primary' : ''}`}>
      <input type="checkbox" className="sr-only" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      {label}
    </label>
  );
}

export function CopyButton({ text, label = 'Copy' }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      className="btn btn-sm"
      onClick={() => {
        void navigator.clipboard?.writeText(text).then(() => {
          setDone(true);
          setTimeout(() => setDone(false), 1500);
        });
      }}
    >
      {done ? 'Copied' : label}
    </button>
  );
}

export function KV({ k, children }: { k: string; children: ReactNode }) {
  return (
    <div className="flex gap-2 py-1 border-b border-line text-sm">
      <dt className="w-36 shrink-0 text-muted">{k}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </div>
  );
}
