// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../lib/api.js';
import { useSession } from '../lib/session.js';
import { fmtDate, fmtDateTime, fmtPct, titleCase } from '../lib/format.js';
import type { Finding } from '../lib/types.js';
import { Card, Empty, ErrorBox, KevTag, KV, PageHeader, SeverityBadge, Spinner, StatusBadge } from '../components/ui.js';
import { BreakdownPanel } from '../components/RiskScore.js';
import { AcceptRiskDialog, AssignProjectDialog, CreateTicketDialog, SetOwnerDialog } from '../components/FindingActions.js';

function isUrl(s: string): boolean {
  return /^https?:\/\//i.test(s);
}

export function FindingDetailPage() {
  const { id = '' } = useParams();
  const s = useSession();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ['finding', id], queryFn: () => api<Finding>(`/findings/${id}`) });
  const [dialog, setDialog] = useState<'project' | 'owner' | 'risk' | 'ticket' | null>(null);
  const [due, setDue] = useState('');

  const patch = useMutation({
    mutationFn: (body: Record<string, unknown>) => api<Finding>(`/findings/${id}`, { method: 'PATCH', body }),
    onSuccess: () => void qc.invalidateQueries(),
  });

  if (q.isPending) return <Spinner />;
  if (q.isError) return <ErrorBox error={q.error} />;
  const f = q.data;
  const v = f.vulnerability;
  const closed = f.status === 'fixed';

  return (
    <div>
      <div className="text-sm mb-1"><Link to="/findings">Findings</Link> / {f.vulnId}</div>
      <PageHeader title={f.title}>
        {s.canWrite ? (
          <>
            {closed ? (
              <button className="btn" disabled={patch.isPending} onClick={() => patch.mutate({ status: 'open' })}>Reopen</button>
            ) : (
              <button className="btn" disabled={patch.isPending || f.status === 'risk_accepted'} onClick={() => patch.mutate({ status: 'fixed' })}>Mark Fixed</button>
            )}
            <button className="btn" onClick={() => setDialog('owner')}>Set Owner</button>
            <button className="btn" onClick={() => setDialog('project')}>Assign To Project</button>
            <button className="btn" disabled={f.status === 'risk_accepted'} onClick={() => setDialog('risk')}>Accept Risk</button>
            <button className="btn" onClick={() => setDialog('ticket')}>Create Ticket</button>
          </>
        ) : null}
      </PageHeader>
      {patch.isError ? <ErrorBox error={patch.error} /> : null}
      <div className="flex flex-wrap items-center gap-2 mb-3">
        <SeverityBadge severity={f.severity} />
        <StatusBadge status={f.status} />
        {f.kev ? <KevTag /> : null}
        {f.overdue ? <span className="tag" style={{ color: 'var(--sev-critical)', borderColor: 'var(--sev-critical)' }}>Overdue</span> : null}
        {f.cves.map((c) => <span key={c} className="tag">{c}</span>)}
        <span className="text-sm text-muted">Scanner: {f.scanner}</span>
      </div>

      <div className="grid-fluid">
        <Card title="Risk Score Breakdown">
          <BreakdownPanel b={f.riskBreakdown} />
        </Card>

        <Card title="Finding Details">
          <dl className="m-0">
            <KV k="Asset"><Link to={`/assets/${f.assetId}`}>{f.assetName}</Link></KV>
            <KV k="Tenant">{f.tenantName}</KV>
            <KV k="Port">{f.port ?? ''}{f.protocol ? `/${f.protocol}` : ''}</KV>
            <KV k="Component">{f.component ?? ''}</KV>
            <KV k="Installed Version">{f.installedVersion ?? ''}</KV>
            <KV k="Fixed Version">{f.fixedVersion ?? ''}</KV>
            <KV k="Plugin">{f.pluginId ?? ''}</KV>
            <KV k="Owner">{f.owner ?? 'Unassigned'}</KV>
            <KV k="Project">{f.projectId ? <Link to={`/projects/${f.projectId}`}>Open Project</Link> : 'None'}</KV>
            <KV k="Fix Group">{f.fixKey ? <Link to={`/fix-groups?q=${encodeURIComponent(f.fixKey)}`} title={f.fixKey}>{f.fixDescription || f.fixKey}</Link> : 'None'}</KV>
            <KV k="First Seen">{fmtDateTime(f.firstSeen)}</KV>
            <KV k="Last Seen">{fmtDateTime(f.lastSeen)}</KV>
            <KV k="Due">
              <span className="flex flex-col items-start gap-1.5">
                <span className="whitespace-nowrap">{fmtDate(f.dueDate) || 'Not Set'}</span>
                {s.canWrite ? (
                  <span className="flex flex-wrap items-center gap-1.5">
                    <input type="date" className="w-36" aria-label="New Due Date" value={due} onChange={(e) => setDue(e.target.value)} />
                    <button className="btn btn-sm" disabled={!due} onClick={() => patch.mutate({ dueDate: new Date(`${due}T00:00:00Z`).toISOString() })}>Set</button>
                  </span>
                ) : null}
              </span>
            </KV>
            <KV k="Reopened">{f.reopenedCount} times</KV>
            {f.fixedAt ? <KV k="Fixed At">{fmtDateTime(f.fixedAt)}</KV> : null}
          </dl>
        </Card>

        <Card title="Vulnerability Intelligence">
          {v ? (
            <>
              <dl className="m-0">
                <KV k="Identifier">{v.id}</KV>
                <KV k="CVSS v3">{v.cvss3 ?? 'None'} {v.cvss3Vector ? <code className="text-xs break-all">{v.cvss3Vector}</code> : null}</KV>
                <KV k="CVSS v4">{v.cvss4 ?? 'None'} {v.cvss4Vector ? <code className="text-xs break-all">{v.cvss4Vector}</code> : null}</KV>
                <KV k="EPSS">{v.epss === null ? 'No Data' : `${fmtPct(v.epss)}, percentile ${v.epssPercentile === null ? 'unknown' : fmtPct(v.epssPercentile, 0)}`}</KV>
                <KV k="Known Exploited">
                  {v.kev ? (
                    <span>Yes, added {fmtDate(v.kevDateAdded)}, due {fmtDate(v.kevDueDate)}{v.kevRansomware ? ', used in ransomware campaigns' : ''}</span>
                  ) : 'No'}
                </KV>
                <KV k="Public Exploit">{v.exploitAvailable ? 'Available' : 'None Known'}</KV>
                {v.vendor || v.product ? <KV k="Product">{v.product && v.vendor && v.product.startsWith(v.vendor) ? v.product : [v.vendor, v.product].filter(Boolean).join(' ')}</KV> : null}
                {v.cwes.length ? <KV k="Weaknesses">{v.cwes.join(', ')}</KV> : null}
                <KV k="Published">{fmtDate(v.publishedAt)}</KV>
                {v.inNews ? <KV k="In The News">Yes</KV> : null}
              </dl>
              {v.description ? <p className="text-sm mt-2 whitespace-pre-wrap">{v.description}</p> : null}
              {v.exploitRefs.length ? (
                <div className="mt-2">
                  <div className="label">Exploit References</div>
                  <ul className="m-0 pl-4 text-sm">{v.exploitRefs.map((r) => <li key={r} className="break-all">{isUrl(r) ? <a href={r} target="_blank" rel="noreferrer noopener">{r}</a> : r}</li>)}</ul>
                </div>
              ) : null}
              {v.references.length ? (
                <div className="mt-2">
                  <div className="label">References</div>
                  <ul className="m-0 pl-4 text-sm">{v.references.slice(0, 15).map((r) => <li key={r} className="break-all">{isUrl(r) ? <a href={r} target="_blank" rel="noreferrer noopener">{r}</a> : r}</li>)}</ul>
                </div>
              ) : null}
            </>
          ) : (
            <Empty title="No Intelligence Available">This finding has no linked vulnerability record, so scores use scanner data only.</Empty>
          )}
        </Card>

        <Card title="Asset">
          <dl className="m-0">
            <KV k="Hostname"><Link to={`/assets/${f.asset.id}`}>{f.asset.hostname}</Link></KV>
            <KV k="Addresses">{f.asset.ips.join(', ')}</KV>
            <KV k="Operating System">{f.asset.os ?? ''}</KV>
            <KV k="Type">{titleCase(f.asset.type)}</KV>
            <KV k="Criticality">{f.asset.criticality} of 5</KV>
            <KV k="Internet Facing">{f.asset.internetFacing ? 'Yes' : 'No'}</KV>
            <KV k="Owner">{f.asset.owner ?? 'Unassigned'}</KV>
            <KV k="Open Findings">{f.asset.openFindings}</KV>
          </dl>
        </Card>

        {f.description ? <Card title="Description"><p className="text-sm m-0 whitespace-pre-wrap">{f.description}</p></Card> : null}

        <Card title="Fix">
          {f.fixDescription ? <p className="text-sm m-0 whitespace-pre-wrap">{f.fixDescription}</p> : <Empty title="No Fix Guidance">The scanner did not report a solution.</Empty>}
        </Card>

        <Card title="Evidence">
          {f.evidence ? <pre className="m-0 text-xs overflow-auto max-h-72 p-2 bg-subtle border border-line whitespace-pre-wrap break-all">{f.evidence}</pre> : <Empty title="No Evidence">The scanner did not attach evidence.</Empty>}
        </Card>

        <Card title="Tickets">
          {f.tickets.length === 0 ? (
            <Empty title="No Tickets">Create a ticket to track this finding in Jira, ServiceNow or GitHub.</Empty>
          ) : (
            <ul className="list-none m-0 p-0 text-sm">
              {f.tickets.map((t) => (
                <li key={t.id} className="py-1 border-b border-line">
                  {t.url ? <a href={t.url} target="_blank" rel="noreferrer noopener">{t.externalId}</a> : t.externalId} <span className="text-muted">{titleCase(t.system)}, {t.title}</span> <StatusBadge status={t.status} />
                </li>
              ))}
            </ul>
          )}
        </Card>

        <Card title="History" className="span-2">
          {f.history.length === 0 ? (
            <Empty title="No History Yet" />
          ) : (
            <ol className="list-none m-0 p-0 border-l-2 border-line ml-1">
              {f.history.map((h) => (
                <li key={h.id} className="pl-3 py-1.5 relative text-sm">
                  <span className="absolute -left-[5px] top-3 w-2 h-2" style={{ background: 'var(--accent)' }} aria-hidden="true" />
                  <span className="text-muted">{fmtDateTime(h.at)}</span> <span className="font-medium">{titleCase(h.action)}</span> <span className="text-muted">by {h.actor ?? 'System'}</span>
                </li>
              ))}
            </ol>
          )}
        </Card>
      </div>

      {dialog === 'project' ? <AssignProjectDialog ids={[id]} onClose={() => setDialog(null)} /> : null}
      {dialog === 'owner' ? <SetOwnerDialog ids={[id]} onClose={() => setDialog(null)} /> : null}
      {dialog === 'risk' ? <AcceptRiskDialog ids={[id]} onClose={() => setDialog(null)} /> : null}
      {dialog === 'ticket' ? <CreateTicketDialog ids={[id]} onClose={() => setDialog(null)} /> : null}
    </div>
  );
}
