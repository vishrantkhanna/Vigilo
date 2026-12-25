// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../lib/api.js';
import { useSession } from '../lib/session.js';
import { titleCase } from '../lib/format.js';
import type { AssetGroup, AssetQuery } from '../lib/types.js';
import { Card, Empty, ErrorBox, Field, PageHeader, Spinner } from '../components/ui.js';
import { AssetGroupDialog } from './Assets.js';

export function AssetGroupsPage() {
  const s = useSession();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ['asset-groups', s.tenantId], queryFn: () => api<AssetGroup[]>('/asset-groups') });
  const del = useMutation({ mutationFn: (id: string) => api(`/asset-groups/${id}`, { method: 'DELETE' }), onSuccess: () => void qc.invalidateQueries({ queryKey: ['asset-groups'] }) });
  const [open, setOpen] = useState(false);
  const [text, setText] = useState('');
  const [type, setType] = useState('');
  const [crit, setCrit] = useState('');
  const [facing, setFacing] = useState(false);
  const [tags, setTags] = useState('');
  const query: AssetQuery = {};
  if (text) query.q = text;
  if (type) query.type = type;
  if (crit) query.criticalityMin = Number(crit);
  if (facing) query.internetFacing = true;
  if (tags.trim()) query.tags = tags.split(',').map((t) => t.trim()).filter(Boolean);

  return (
    <div>
      <PageHeader title="Asset Groups" sub="Saved asset filters you can reuse. You can also create a group from the filters on the Assets page." />
      <div className="grid-fluid">
        <div className="span-2">
          <Card title="Groups" bodyClass="p-0">
            {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : q.data.length === 0 ? (
              <Empty title="No Asset Groups">Create a group on the right to organise assets by tag, type or exposure.</Empty>
            ) : (
              <table className="tbl">
                <thead><tr><th>Name</th><th>Filters</th><th>Assets</th><th /></tr></thead>
                <tbody>
                  {q.data.map((g) => (
                    <tr key={g.id}>
                      <td><Link to={`/assets?groupId=${g.id}`} className="font-medium">{g.name}</Link><div className="text-xs text-muted">{g.description}</div></td>
                      <td>{Object.entries(g.query).map(([k, v]) => <span key={k} className="tag mr-1">{titleCase(k.replace(/([A-Z])/g, ' $1'))}: {Array.isArray(v) ? v.join(', ') : String(v)}</span>)}</td>
                      <td className="tabular-nums">{g.assetCount}</td>
                      <td className="text-right">{s.canWrite ? <button className="btn btn-sm btn-danger" onClick={() => { if (window.confirm(`Delete group ${g.name}?`)) del.mutate(g.id); }}>Delete</button> : null}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Card>
        </div>
        {s.canWrite ? (
          <Card title="Create From Filters">
            <div className="flex flex-col gap-2">
              <Field label="Search Text"><input value={text} onChange={(e) => setText(e.target.value)} /></Field>
              <Field label="Type"><select value={type} onChange={(e) => setType(e.target.value)}><option value="">Any</option>{['server', 'workstation', 'network', 'cloud', 'container', 'application', 'other'].map((t) => <option key={t} value={t}>{titleCase(t)}</option>)}</select></Field>
              <Field label="Minimum Criticality"><select value={crit} onChange={(e) => setCrit(e.target.value)}><option value="">Any</option>{[1, 2, 3, 4, 5].map((c) => <option key={c} value={c}>{c}</option>)}</select></Field>
              <Field label="Tags" hint="Comma separated."><input value={tags} onChange={(e) => setTags(e.target.value)} /></Field>
              <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={facing} onChange={(e) => setFacing(e.target.checked)} /> Internet Facing Only</label>
              <button className="btn btn-primary" onClick={() => setOpen(true)}>Continue</button>
            </div>
          </Card>
        ) : null}
      </div>
      {open ? <AssetGroupDialog initial={query} onClose={() => setOpen(false)} /> : null}
    </div>
  );
}
