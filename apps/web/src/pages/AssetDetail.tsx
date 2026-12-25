// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { useEffect, useState } from 'react';
import { Link, useParams, useSearchParams } from 'react-router-dom';
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../lib/api.js';
import { useSession } from '../lib/session.js';
import { errMsg, fmtDate, fmtDateTime, titleCase } from '../lib/format.js';
import type { Asset, FindingSummary, Paginated } from '../lib/types.js';
import { Card, Empty, ErrorBox, Field, KV, PageHeader, Pagination, SeverityBadge, Spinner } from '../components/ui.js';
import { RiskScore } from '../components/RiskScore.js';
import { FindingsTable } from './Findings.js';

const TYPES = ['server', 'workstation', 'network', 'cloud', 'container', 'application', 'other'];

export function AssetDetailPage() {
  const { id = '' } = useParams();
  const s = useSession();
  const qc = useQueryClient();
  const [sp, setSp] = useSearchParams();
  const page = Number(sp.get('page') || 1);
  const a = useQuery({ queryKey: ['asset', id], queryFn: () => api<Asset>(`/assets/${id}`) });
  const fs = useQuery({
    queryKey: ['asset-findings', id, page],
    queryFn: () => api<Paginated<FindingSummary>>(`/assets/${id}/findings`, { query: { sort: 'risk', order: 'desc', page, pageSize: 25 } }),
    placeholderData: keepPreviousData,
  });

  const [crit, setCrit] = useState(3);
  const [facing, setFacing] = useState(false);
  const [owner, setOwner] = useState('');
  const [tags, setTags] = useState('');
  const [eos, setEos] = useState('');
  const [type, setType] = useState('other');
  useEffect(() => {
    if (!a.data) return;
    setCrit(a.data.criticality);
    setFacing(a.data.internetFacing);
    setOwner(a.data.owner ?? '');
    setTags(a.data.tags.join(', '));
    setEos(a.data.endOfSupport ? a.data.endOfSupport.slice(0, 10) : '');
    setType(a.data.type);
  }, [a.data]);

  const save = useMutation({
    mutationFn: () =>
      api<Asset>(`/assets/${id}`, {
        method: 'PATCH',
        body: { criticality: crit, internetFacing: facing, owner: owner || null, tags: tags.split(',').map((t) => t.trim()).filter(Boolean), endOfSupport: eos ? new Date(`${eos}T00:00:00Z`).toISOString() : null, type },
      }),
    onSuccess: () => void qc.invalidateQueries(),
  });

  if (a.isPending) return <Spinner />;
  if (a.isError) return <ErrorBox error={a.error} />;
  const d = a.data;

  return (
    <div>
      <div className="text-sm mb-1"><Link to="/assets">Assets</Link> / {d.hostname}</div>
      <PageHeader title={d.hostname} sub={[d.fqdn, d.ips.join(', '), d.os].filter(Boolean).join(' | ')}>
        <RiskScore score={d.maxRisk} assetId={d.id} />
      </PageHeader>

      <div className="grid-tiles mb-3">
        {(['critical', 'high', 'medium', 'low'] as const).map((k) => (
          <Link key={k} to={`/findings?assetId=${d.id}&severity=${k}`} style={{ textDecoration: 'none', color: 'inherit' }}>
            <div className="card p-2.5" style={{ borderLeft: `3px solid var(--sev-${k})` }}>
              <SeverityBadge severity={k} />
              <div className="text-xl font-bold tabular-nums mt-1">{d.severityCounts[k]}</div>
            </div>
          </Link>
        ))}
        <div className="card p-2.5"><div className="text-xs text-muted">Open Findings</div><div className="text-xl font-bold tabular-nums">{d.openFindings}</div></div>
      </div>

      <div className="grid-fluid mb-3">
        <Card title="Asset Details">
          <dl className="m-0">
            <KV k="Tenant">{d.tenantName}</KV>
            <KV k="Type">{titleCase(d.type)}</KV>
            <KV k="Business Service">{d.businessService ?? 'None'}</KV>
            <KV k="Site">{d.site ?? 'None'}</KV>
            <KV k="Addresses">{d.ips.join(', ')}</KV>
            <KV k="Hardware Addresses">{d.macs.join(', ')}</KV>
            <KV k="Cloud Identifier">{d.cloudId ?? ''}</KV>
            <KV k="Sources">{d.sources.map(titleCase).join(', ')}</KV>
            <KV k="First Seen">{fmtDateTime(d.firstSeen)}</KV>
            <KV k="Last Seen">{fmtDateTime(d.lastSeen)}</KV>
            <KV k="End Of Support">{fmtDate(d.endOfSupport) || 'Not Set'}</KV>
          </dl>
        </Card>
        <Card title="Edit Asset">
          <form className="flex flex-col gap-2" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
            <Field label="Criticality" hint="1 is lowest business impact, 5 is highest.">
              <select value={crit} onChange={(e) => setCrit(Number(e.target.value))} disabled={!s.canWrite}>
                {[1, 2, 3, 4, 5].map((c) => <option key={c} value={c}>{c}</option>)}
              </select>
            </Field>
            <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={facing} onChange={(e) => setFacing(e.target.checked)} disabled={!s.canWrite} /> Internet Facing</label>
            <Field label="Type">
              <select value={type} onChange={(e) => setType(e.target.value)} disabled={!s.canWrite}>
                {TYPES.map((t) => <option key={t} value={t}>{titleCase(t)}</option>)}
              </select>
            </Field>
            <Field label="Owner"><input value={owner} onChange={(e) => setOwner(e.target.value)} disabled={!s.canWrite} /></Field>
            <Field label="Tags" hint="Comma separated."><input value={tags} onChange={(e) => setTags(e.target.value)} disabled={!s.canWrite} /></Field>
            <Field label="End Of Support Date"><input type="date" value={eos} onChange={(e) => setEos(e.target.value)} disabled={!s.canWrite} /></Field>
            {s.canWrite ? <div className="flex items-center gap-2"><button className="btn btn-primary" type="submit" disabled={save.isPending}>Save Changes</button>{save.isSuccess ? <span className="text-sm text-muted">Saved</span> : null}</div> : <p className="text-sm text-muted">You have read-only access.</p>}
            {save.isError ? <div role="alert" className="text-sm" style={{ color: 'var(--sev-critical)' }}>{errMsg(save.error)}</div> : null}
          </form>
        </Card>
      </div>

      <Card title="Findings On This Asset" bodyClass="p-0">
        {fs.isPending ? <Spinner /> : fs.isError ? <ErrorBox error={fs.error} /> : fs.data.items.length === 0 ? (
          <Empty title="No Open Findings">This asset has no open findings.</Empty>
        ) : (
          <>
            <FindingsTable items={fs.data.items} />
            <Pagination page={fs.data.page} pageSize={fs.data.pageSize} total={fs.data.total} onPage={(p) => setSp({ page: String(p) })} />
          </>
        )}
      </Card>
    </div>
  );
}
