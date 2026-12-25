// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { useState, Fragment } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, downloadUrl } from '../lib/api.js';
import { useSession } from '../lib/session.js';
import { errMsg, fmtNum } from '../lib/format.js';
import type { FindingSummary, FixGroup, Paginated } from '../lib/types.js';
import { Card, Dialog, Empty, ErrorBox, Field, PageHeader, Pagination, SeverityBadge, Spinner, useDebounced } from '../components/ui.js';
import { IconDownload } from '../components/icons.js';
import { FindingsTable } from './Findings.js';

function NewProjectDialog({ group, onClose }: { group: FixGroup; onClose: () => void }) {
  const qc = useQueryClient();
  const nav = useNavigate();
  const [name, setName] = useState(group.description);
  const [owner, setOwner] = useState('');
  const [dueDate, setDueDate] = useState('');
  const m = useMutation({
    mutationFn: () => api<{ id: string }>('/projects', { method: 'POST', body: { name, owner: owner || undefined, dueDate: dueDate ? new Date(`${dueDate}T00:00:00Z`).toISOString() : undefined, fixKey: group.fixKey } }),
    onSuccess: (p) => {
      void qc.invalidateQueries();
      onClose();
      nav(`/projects/${p.id}`);
    },
  });
  return (
    <Dialog
      title="Create Project"
      onClose={onClose}
      footer={
        <>
          <button className="btn" onClick={onClose}>Cancel</button>
          <button className="btn btn-primary" disabled={!name.trim() || m.isPending} onClick={() => m.mutate()}>Create Project</button>
        </>
      }
    >
      <p className="text-sm text-muted">This project will contain all {group.findingCount} findings fixed by this change.</p>
      <Field label="Name"><input value={name} onChange={(e) => setName(e.target.value)} autoFocus /></Field>
      <Field label="Owner"><input value={owner} onChange={(e) => setOwner(e.target.value)} /></Field>
      <Field label="Due Date"><input type="date" value={dueDate} onChange={(e) => setDueDate(e.target.value)} /></Field>
      {m.isError ? <div role="alert" className="text-sm" style={{ color: 'var(--sev-critical)' }}>{errMsg(m.error)}</div> : null}
    </Dialog>
  );
}

function Expanded({ fixKey }: { fixKey: string }) {
  const q = useQuery({ queryKey: ['fix-group-findings', fixKey], queryFn: () => api<Paginated<FindingSummary>>('/fix-groups/findings', { query: { fixKey, pageSize: 50 } }) });
  if (q.isPending) return <Spinner />;
  if (q.isError) return <ErrorBox error={q.error} />;
  return <FindingsTable items={q.data.items} />;
}

export function FixGroupsPage() {
  const s = useSession();
  const [sp, setSp] = useSearchParams();
  const [search, setSearch] = useState(sp.get('q') ?? '');
  const dq = useDebounced(search, 300);
  const page = Number(sp.get('page') || 1);
  const q = useQuery({
    queryKey: ['fix-groups', s.tenantId, dq, page],
    queryFn: () => api<Paginated<FixGroup>>('/fix-groups', { query: { q: dq || undefined, page, pageSize: 25 } }),
    placeholderData: keepPreviousData,
  });
  const [open, setOpen] = useState<string | null>(null);
  const [create, setCreate] = useState<FixGroup | null>(null);
  const max = Math.max(1, ...(q.data?.items.map((g) => g.riskRemoved) ?? [1]));

  return (
    <div>
      <PageHeader title="Fix Groups" sub="Changes ranked by how much risk they remove.">
        <a className="btn" href={downloadUrl('/export/fix-groups.csv', { q: dq || undefined })}><IconDownload size={14} /> Export CSV</a>
      </PageHeader>
      <div className="mb-3">
        <input type="search" aria-label="Search Fix Groups" placeholder="Search Fixes, CVEs, Components" className="w-72" value={search} onChange={(e) => { setSearch(e.target.value); setSp({}, { replace: true }); }} />
      </div>
      <Card bodyClass="p-0">
        {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : q.data.items.length === 0 ? (
          <Empty title="No Fix Groups">Fix groups appear after you import scans with fixable findings.</Empty>
        ) : (
          <>
            <table className="tbl">
              <thead><tr><th>Fix</th><th>Resolves</th><th>Risk Removed</th><th>Severity</th><th>KEV</th><th>CVEs</th><th /></tr></thead>
              <tbody>
                {q.data.items.map((g) => (
                  <Fragment key={g.fixKey}>
                    <tr>
                      <td className="max-w-[420px]">
                        <button className="bg-transparent border-0 p-0 text-left cursor-pointer font-medium" style={{ color: 'var(--accent)' }} aria-expanded={open === g.fixKey} onClick={() => setOpen(open === g.fixKey ? null : g.fixKey)}>
                          {g.description}
                        </button>
                        {g.component ? <div className="text-xs text-muted">{g.component}{g.fixedVersion ? ` to ${g.fixedVersion}` : ''}</div> : null}
                      </td>
                      <td className="whitespace-nowrap font-semibold">One fix resolves {fmtNum(g.findingCount)} findings<div className="text-xs font-normal text-muted">on {fmtNum(g.assetCount)} assets</div></td>
                      <td className="min-w-[160px]">
                        <div className="flex items-center gap-2">
                          <div className="h-2 flex-1 bg-subtle border border-line"><div className="h-full" style={{ width: `${(g.riskRemoved / max) * 100}%`, background: 'var(--accent)' }} /></div>
                          <span className="text-xs tabular-nums w-10 text-right">{Math.round(g.riskRemoved)}</span>
                        </div>
                      </td>
                      <td><SeverityBadge severity={g.maxSeverity} /></td>
                      <td className="tabular-nums">{g.kevCount || ''}</td>
                      <td className="max-w-[240px] text-xs text-muted">{g.cves.slice(0, 4).join(', ')}{g.cves.length > 4 ? ` +${g.cves.length - 4}` : ''}</td>
                      <td className="text-right whitespace-nowrap">
                        <button className="btn btn-sm" onClick={() => setOpen(open === g.fixKey ? null : g.fixKey)}>{open === g.fixKey ? 'Hide Findings' : 'Show Findings'}</button>{' '}
                        {s.canWrite ? <button className="btn btn-sm btn-primary" onClick={() => setCreate(g)}>Create Project</button> : null}
                      </td>
                    </tr>
                    {open === g.fixKey ? (
                      <tr><td colSpan={7} className="p-0 bg-bg"><Expanded fixKey={g.fixKey} /></td></tr>
                    ) : null}
                  </Fragment>
                ))}
              </tbody>
            </table>
            <Pagination page={q.data.page} pageSize={q.data.pageSize} total={q.data.total} onPage={(p) => setSp({ page: String(p) })} />
          </>
        )}
      </Card>
      {create ? <NewProjectDialog group={create} onClose={() => setCreate(null)} /> : null}
    </div>
  );
}
