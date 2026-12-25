// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, downloadUrl } from '../lib/api.js';
import { useSession } from '../lib/session.js';
import { fmtDate, fmtPct } from '../lib/format.js';
import type { FindingSummary, Paginated } from '../lib/types.js';
import { Card, Empty, ErrorBox, KevTag, MultiSelect, PageHeader, Pagination, SeverityBadge, SortTh, Spinner, StatusBadge, Toggle, useDebounced } from '../components/ui.js';
import { RiskScore } from '../components/RiskScore.js';
import { AcceptRiskDialog, AssignProjectDialog, CreateTicketDialog, SetOwnerDialog } from '../components/FindingActions.js';
import { IconDownload } from '../components/icons.js';

const STATUS_OPTS = [
  { id: 'new', label: 'New' },
  { id: 'open', label: 'Open' },
  { id: 'reopened', label: 'Reopened' },
  { id: 'fixed', label: 'Fixed' },
  { id: 'risk_accepted', label: 'Risk Accepted' },
];
const SEV_OPTS = ['critical', 'high', 'medium', 'low', 'info'].map((s) => ({ id: s, label: s[0].toUpperCase() + s.slice(1) }));
const PAGE_SIZE = 50;

/** Read-only findings table used on detail pages. */
export function FindingsTable({ items }: { items: FindingSummary[] }) {
  return (
    <div className="overflow-x-auto">
      <table className="tbl">
        <thead>
          <tr><th>Risk</th><th>Severity</th><th>Title</th><th>CVE</th><th>Asset</th><th>Status</th><th>EPSS</th><th>KEV</th><th>First Seen</th><th>Due</th></tr>
        </thead>
        <FindingsBody items={items} />
      </table>
    </div>
  );
}

export function FindingsPage() {
  const s = useSession();
  const qc = useQueryClient();
  const [sp, setSp] = useSearchParams();
  const get = (k: string) => sp.get(k) ?? '';
  const list = (k: string) => (sp.get(k) ? (sp.get(k) as string).split(',') : []);
  const set = (patch: Record<string, string | null>) => {
    const n = new URLSearchParams(sp);
    for (const [k, v] of Object.entries(patch)) {
      if (v === null || v === '') n.delete(k);
      else n.set(k, v);
    }
    if (!('page' in patch)) n.delete('page');
    setSp(n, { replace: true });
  };

  const [search, setSearch] = useState(get('q'));
  const dq = useDebounced(search, 300);
  const [scanner, setScanner] = useState(get('scanner'));
  const dScanner = useDebounced(scanner, 300);

  const sort = get('sort') || 'risk';
  const order = get('order') || 'desc';
  const page = Number(get('page') || 1);
  const filters = {
    q: dq || undefined,
    status: get('status') || undefined,
    severity: get('severity') || undefined,
    kev: get('kev') === 'true' ? 'true' : undefined,
    overdue: get('overdue') === 'true' ? 'true' : undefined,
    scanner: dScanner || undefined,
    projectId: get('projectId') || undefined,
    fixKey: get('fixKey') || undefined,
    assetId: get('assetId') || undefined,
    sort,
    order,
  };

  const q = useQuery({
    queryKey: ['findings', s.tenantId, filters, page],
    queryFn: () => api<Paginated<FindingSummary>>('/findings', { query: { ...filters, page, pageSize: PAGE_SIZE } }),
    placeholderData: keepPreviousData,
  });

  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [dialog, setDialog] = useState<'project' | 'owner' | 'risk' | 'ticket' | null>(null);
  const ids = [...selected];

  const fixed = useMutation({
    mutationFn: () => api('/findings/bulk', { method: 'POST', body: { ids, action: 'mark_fixed' } }),
    onSuccess: () => {
      setSelected(new Set());
      void qc.invalidateQueries();
    },
  });

  const onSort = (f: string) => set(sort === f ? { sort: f, order: order === 'asc' ? 'desc' : 'asc' } : { sort: f, order: 'desc' });
  const csv = downloadUrl('/export/findings.csv', { ...filters, sort: undefined, order: undefined });

  return (
    <div>
      <PageHeader title="Findings">
        <a className="btn" href={csv}><IconDownload size={14} /> Export CSV</a>
      </PageHeader>
      <div className="flex flex-wrap items-center gap-2 mb-3">
        <input type="search" aria-label="Search Findings" placeholder="Search Title, CVE, Asset" value={search} onChange={(e) => { setSearch(e.target.value); set({ q: e.target.value }); }} className="w-64" />
        <MultiSelect label="Status" options={STATUS_OPTS} value={list('status')} onChange={(v) => set({ status: v.join(',') })} />
        <MultiSelect label="Severity" options={SEV_OPTS} value={list('severity')} onChange={(v) => set({ severity: v.join(',') })} />
        <Toggle label="KEV Only" checked={get('kev') === 'true'} onChange={(v) => set({ kev: v ? 'true' : null })} />
        <Toggle label="Overdue" checked={get('overdue') === 'true'} onChange={(v) => set({ overdue: v ? 'true' : null })} />
        <input aria-label="Scanner" placeholder="Scanner" value={scanner} onChange={(e) => { setScanner(e.target.value); set({ scanner: e.target.value }); }} className="w-36" />
        {['projectId', 'fixKey', 'assetId'].filter((k) => get(k)).map((k) => (
          <button key={k} className="btn btn-sm" onClick={() => set({ [k]: null })}>{k === 'projectId' ? 'Project' : k === 'fixKey' ? 'Fix Group' : 'Asset'} Filter: Clear</button>
        ))}
      </div>

      {selected.size > 0 && s.canWrite ? (
        <div className="flex flex-wrap items-center gap-2 p-2 mb-3 border border-accent bg-accent-tint" role="toolbar" aria-label="Bulk Actions">
          <strong className="text-sm">{selected.size} Selected</strong>
          <button className="btn btn-sm" onClick={() => setDialog('project')}>Assign To Project</button>
          <button className="btn btn-sm" onClick={() => setDialog('owner')}>Set Owner</button>
          <button className="btn btn-sm" disabled={fixed.isPending} onClick={() => fixed.mutate()}>Mark Fixed</button>
          <button className="btn btn-sm" onClick={() => setDialog('risk')}>Accept Risk</button>
          <button className="btn btn-sm" onClick={() => setDialog('ticket')}>Create Ticket</button>
          <button className="btn btn-sm" onClick={() => setSelected(new Set())}>Clear Selection</button>
          {fixed.isError ? <span className="text-sm" style={{ color: 'var(--sev-critical)' }}>Could not update findings.</span> : null}
        </div>
      ) : null}

      <Card bodyClass="p-0">
        {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : q.data.items.length === 0 ? (
          <Empty title="No Findings Match">Try clearing a filter, or import a scan from Imports.</Empty>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="tbl">
                <thead>
                  <tr>
                    <th className="w-8"><input type="checkbox" aria-label="Select All On Page" disabled={!s.canWrite} checked={q.data.items.every((i) => selected.has(i.id))} onChange={(e) => setSelected(e.target.checked ? new Set(q.data.items.map((i) => i.id)) : new Set())} /></th>
                    <SortTh label="Risk" field="risk" sort={sort} order={order} onSort={onSort} />
                    <SortTh label="Severity" field="severity" sort={sort} order={order} onSort={onSort} />
                    <th>Title</th><th>CVE</th><th>Asset</th><th>Status</th><th>EPSS</th><th>KEV</th>
                    <SortTh label="First Seen" field="firstSeen" sort={sort} order={order} onSort={onSort} />
                    <SortTh label="Due" field="dueDate" sort={sort} order={order} onSort={onSort} />
                  </tr>
                </thead>
                <FindingsBody items={q.data.items} selected={selected} onSelect={setSelected} canSelect={s.canWrite} />
              </table>
            </div>
            <Pagination page={q.data.page} pageSize={q.data.pageSize} total={q.data.total} onPage={(p) => set({ page: String(p) })} />
          </>
        )}
      </Card>

      {dialog === 'project' ? <AssignProjectDialog ids={ids} onClose={() => setDialog(null)} onDone={() => setSelected(new Set())} /> : null}
      {dialog === 'owner' ? <SetOwnerDialog ids={ids} onClose={() => setDialog(null)} onDone={() => setSelected(new Set())} /> : null}
      {dialog === 'risk' ? <AcceptRiskDialog ids={ids} onClose={() => setDialog(null)} onDone={() => setSelected(new Set())} /> : null}
      {dialog === 'ticket' ? <CreateTicketDialog ids={ids} onClose={() => setDialog(null)} onDone={() => setSelected(new Set())} /> : null}
    </div>
  );
}

function FindingsBody({ items, selected, onSelect, canSelect }: { items: FindingSummary[]; selected?: Set<string>; onSelect?: (s: Set<string>) => void; canSelect?: boolean }) {
  const nav = useNavigate();
  const toggle = (id: string) => {
    const n = new Set(selected);
    if (n.has(id)) n.delete(id); else n.add(id);
    onSelect?.(n);
  };
  return (
    <tbody>
      {items.map((f) => (
        <tr key={f.id} className={`clickable ${selected?.has(f.id) ? 'selected' : ''}`} onClick={() => nav(`/findings/${f.id}`)}>
          {selected ? (
            <td onClick={(e) => e.stopPropagation()}>
              <input type="checkbox" aria-label={`Select ${f.title}`} disabled={!canSelect} checked={selected.has(f.id)} onChange={() => toggle(f.id)} />
            </td>
          ) : null}
          <td onClick={(e) => e.stopPropagation()}><RiskScore score={f.riskScore} findingId={f.id} /></td>
          <td><SeverityBadge severity={f.severity} /></td>
          <td className="max-w-[420px]"><Link to={`/findings/${f.id}`} onClick={(e) => e.stopPropagation()} className="font-medium">{f.title}</Link></td>
          <td className="whitespace-nowrap">{f.cves[0] ?? f.vulnId}{f.cves.length > 1 ? <span className="text-faint"> +{f.cves.length - 1}</span> : null}</td>
          <td className="whitespace-nowrap"><Link to={`/assets/${f.assetId}`} onClick={(e) => e.stopPropagation()}>{f.assetName}</Link></td>
          <td><StatusBadge status={f.status} /></td>
          <td className="tabular-nums">{f.epss === null ? '' : fmtPct(f.epss)}</td>
          <td>{f.kev ? <KevTag /> : null}</td>
          <td className="whitespace-nowrap">{fmtDate(f.firstSeen)}</td>
          <td className="whitespace-nowrap" style={f.overdue ? { color: 'var(--sev-critical)', fontWeight: 600 } : undefined}>{fmtDate(f.dueDate)}{f.overdue ? ' Overdue' : ''}</td>
        </tr>
      ))}
    </tbody>
  );
}
