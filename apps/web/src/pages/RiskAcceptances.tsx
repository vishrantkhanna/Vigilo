// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../lib/api.js';
import { useSession } from '../lib/session.js';
import { fmtDate, titleCase } from '../lib/format.js';
import type { Acceptance, Paginated } from '../lib/types.js';
import { Card, Empty, ErrorBox, PageHeader, Pagination, Spinner } from '../components/ui.js';

export function RiskAcceptancesPage() {
  const s = useSession();
  const qc = useQueryClient();
  const [status, setStatus] = useState('');
  const [page, setPage] = useState(1);
  const q = useQuery({
    queryKey: ['risk-acceptances', s.tenantId, status, page],
    queryFn: () => api<Paginated<Acceptance>>('/risk-acceptances', { query: { status: status || undefined, page, pageSize: 50 } }),
    placeholderData: keepPreviousData,
  });
  const revoke = useMutation({ mutationFn: (id: string) => api(`/risk-acceptances/${id}/revoke`, { method: 'POST' }), onSuccess: () => void qc.invalidateQueries() });
  return (
    <div>
      <PageHeader title="Risk Acceptances" sub="Findings the business has chosen to accept until an expiry date.">
        <select aria-label="Status" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}>
          <option value="">All Statuses</option>
          <option value="active">Active</option>
          <option value="expired">Expired</option>
          <option value="revoked">Revoked</option>
        </select>
      </PageHeader>
      {revoke.isError ? <ErrorBox error={revoke.error} /> : null}
      <Card bodyClass="p-0">
        {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : q.data.items.length === 0 ? (
          <Empty title="No Risk Acceptances">Accept risk from the Findings page when a finding cannot be fixed. <Link to="/findings">Go to Findings</Link>.</Empty>
        ) : (
          <>
            <table className="tbl">
              <thead><tr><th>Status</th><th>Findings</th><th>Reason</th><th>Requested By</th><th>Approved By</th><th>Expires</th><th>Created</th><th /></tr></thead>
              <tbody>
                {q.data.items.map((a) => (
                  <tr key={a.id}>
                    <td><span className="tag">{titleCase(a.status)}</span></td>
                    <td><Link to={`/findings?status=risk_accepted`}>{a.findingIds.length} finding{a.findingIds.length === 1 ? '' : 's'}</Link></td>
                    <td className="max-w-[420px]">{a.reason}</td>
                    <td>{a.requestedBy?.name ?? ''}</td>
                    <td>{a.approver?.name ?? ''}</td>
                    <td>{fmtDate(a.expiresAt)}</td>
                    <td>{fmtDate(a.createdAt)}</td>
                    <td className="text-right">{s.canWrite && a.status === 'active' ? <button className="btn btn-sm btn-danger" disabled={revoke.isPending} onClick={() => { if (window.confirm('Revoke this acceptance? The findings will reopen.')) revoke.mutate(a.id); }}>Revoke</button> : null}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <Pagination page={q.data.page} pageSize={q.data.pageSize} total={q.data.total} onPage={setPage} />
          </>
        )}
      </Card>
    </div>
  );
}
