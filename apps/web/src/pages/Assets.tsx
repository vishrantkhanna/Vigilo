// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, downloadUrl } from '../lib/api.js';
import { useSession } from '../lib/session.js';
import { errMsg, fmtDate, titleCase } from '../lib/format.js';
import type { AssetQuery, AssetSummary, Paginated } from '../lib/types.js';
import { Card, Dialog, Empty, ErrorBox, Field, PageHeader, Pagination, SortTh, Spinner, Toggle, useDebounced } from '../components/ui.js';
import { RiskScore } from '../components/RiskScore.js';
import { IconDownload } from '../components/icons.js';

const TYPES = ['server', 'workstation', 'network', 'cloud', 'container', 'application', 'other'];

export function AssetGroupDialog({ initial, onClose }: { initial: AssetQuery; onClose: () => void }) {
  const qc = useQueryClient();
  const nav = useNavigate();
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const m = useMutation({
    mutationFn: () => api('/asset-groups', { method: 'POST', body: { name, description: description || undefined, query: initial } }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['asset-groups'] });
      onClose();
      nav('/asset-groups');
    },
  });
  return (
    <Dialog
      title="Create Asset Group"
      onClose={onClose}
      footer={
        <>
          <button className="btn" onClick={onClose}>Cancel</button>
          <button className="btn btn-primary" disabled={!name.trim() || m.isPending} onClick={() => m.mutate()}>Create Group</button>
        </>
      }
    >
      <Field label="Name"><input value={name} onChange={(e) => setName(e.target.value)} autoFocus /></Field>
      <Field label="Description"><input value={description} onChange={(e) => setDescription(e.target.value)} /></Field>
      <div>
        <div className="label mb-1">Filters Saved With This Group</div>
        <div className="flex flex-wrap gap-1">
          {Object.entries(initial).length === 0 ? <span className="text-sm text-muted">No filters, the group contains every asset.</span> : null}
          {Object.entries(initial).map(([k, v]) => <span key={k} className="tag">{titleCase(k.replace(/([A-Z])/g, ' $1'))}: {Array.isArray(v) ? v.join(', ') : String(v)}</span>)}
        </div>
      </div>
      {m.isError ? <div role="alert" className="text-sm" style={{ color: 'var(--sev-critical)' }}>{errMsg(m.error)}</div> : null}
    </Dialog>
  );
}

export function AssetsPage() {
  const s = useSession();
  const nav = useNavigate();
  const [sp, setSp] = useSearchParams();
  const get = (k: string) => sp.get(k) ?? '';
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
  const sort = get('sort') || 'risk';
  const order = get('order') || 'desc';
  const page = Number(get('page') || 1);
  const filters = {
    q: dq || undefined,
    type: get('type') || undefined,
    criticality: get('criticality') || undefined,
    internetFacing: get('internetFacing') === 'true' ? 'true' : undefined,
    tag: get('tag') || undefined,
    eos: get('eos') === 'true' ? 'true' : undefined,
    groupId: get('groupId') || undefined,
    sort,
    order,
  };
  const q = useQuery({
    queryKey: ['assets', s.tenantId, filters, page],
    queryFn: () => api<Paginated<AssetSummary>>('/assets', { query: { ...filters, page, pageSize: 50 } }),
    placeholderData: keepPreviousData,
  });
  const [groupOpen, setGroupOpen] = useState(false);
  const onSort = (f: string) => set(sort === f ? { sort: f, order: order === 'asc' ? 'desc' : 'asc' } : { sort: f, order: f === 'hostname' ? 'asc' : 'desc' });

  const groupQuery: AssetQuery = {};
  if (dq) groupQuery.q = dq;
  if (filters.type) groupQuery.type = filters.type;
  if (filters.criticality) groupQuery.criticalityMin = Number(filters.criticality);
  if (filters.internetFacing) groupQuery.internetFacing = true;
  if (filters.tag) groupQuery.tags = [filters.tag];

  return (
    <div>
      <PageHeader title="Assets">
        {s.canWrite ? <button className="btn" onClick={() => setGroupOpen(true)}>Save As Asset Group</button> : null}
        <a className="btn" href={downloadUrl('/export/assets.csv', { ...filters, sort: undefined, order: undefined })}><IconDownload size={14} /> Export CSV</a>
      </PageHeader>
      <div className="flex flex-wrap items-center gap-2 mb-3">
        <input type="search" aria-label="Search Assets" placeholder="Search Hostname, Address, OS" value={search} onChange={(e) => { setSearch(e.target.value); set({ q: e.target.value }); }} className="w-64" />
        <select aria-label="Type" value={get('type')} onChange={(e) => set({ type: e.target.value })}>
          <option value="">All Types</option>
          {TYPES.map((t) => <option key={t} value={t}>{titleCase(t)}</option>)}
        </select>
        <select aria-label="Criticality" value={get('criticality')} onChange={(e) => set({ criticality: e.target.value })}>
          <option value="">Any Criticality</option>
          {[5, 4, 3, 2, 1].map((c) => <option key={c} value={c}>Criticality {c}</option>)}
        </select>
        <input aria-label="Tag" placeholder="Tag" value={get('tag')} onChange={(e) => set({ tag: e.target.value })} className="w-32" />
        <Toggle label="Internet Facing" checked={get('internetFacing') === 'true'} onChange={(v) => set({ internetFacing: v ? 'true' : null })} />
        <Toggle label="End Of Support" checked={get('eos') === 'true'} onChange={(v) => set({ eos: v ? 'true' : null })} />
        {get('groupId') ? <button className="btn btn-sm" onClick={() => set({ groupId: null })}>Asset Group Filter: Clear</button> : null}
      </div>
      <Card bodyClass="p-0">
        {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : q.data.items.length === 0 ? (
          <Empty title="No Assets Found">Assets are created when you import a scan. <Link to="/imports">Go to Imports</Link>.</Empty>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="tbl">
                <thead>
                  <tr>
                    <SortTh label="Hostname" field="hostname" sort={sort} order={order} onSort={onSort} />
                    <th>Addresses</th><th>Type</th><th>Operating System</th>
                    <SortTh label="Criticality" field="criticality" sort={sort} order={order} onSort={onSort} />
                    <th>Exposure</th><th>Owner</th><th>Tags</th><th>Open</th>
                    <SortTh label="Max Risk" field="risk" sort={sort} order={order} onSort={onSort} />
                    <SortTh label="Last Seen" field="lastSeen" sort={sort} order={order} onSort={onSort} />
                  </tr>
                </thead>
                <tbody>
                  {q.data.items.map((a) => (
                    <tr key={a.id} className="clickable" onClick={() => nav(`/assets/${a.id}`)}>
                      <td><Link to={`/assets/${a.id}`} onClick={(e) => e.stopPropagation()} className="font-medium">{a.hostname}</Link>{s.isMsp && !s.tenantId ? <div className="text-xs text-muted">{a.tenantName}</div> : null}</td>
                      <td className="whitespace-nowrap">{a.ips.slice(0, 2).join(', ')}</td>
                      <td>{titleCase(a.type)}</td>
                      <td>{a.os ?? ''}</td>
                      <td className="tabular-nums">{a.criticality}</td>
                      <td>{a.internetFacing ? <span className="tag">Internet Facing</span> : null}{a.endOfSupport && new Date(a.endOfSupport) < new Date() ? <span className="tag ml-1">End Of Support</span> : null}</td>
                      <td>{a.owner ?? ''}</td>
                      <td>{a.tags.slice(0, 3).map((t) => <span key={t} className="tag mr-1">{t}</span>)}</td>
                      <td className="tabular-nums">{a.openFindings}</td>
                      <td onClick={(e) => e.stopPropagation()}><RiskScore score={a.maxRisk} assetId={a.id} /></td>
                      <td className="whitespace-nowrap">{fmtDate(a.lastSeen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination page={q.data.page} pageSize={q.data.pageSize} total={q.data.total} onPage={(p) => set({ page: String(p) })} />
          </>
        )}
      </Card>
      {groupOpen ? <AssetGroupDialog initial={groupQuery} onClose={() => setGroupOpen(false)} /> : null}
    </div>
  );
}
