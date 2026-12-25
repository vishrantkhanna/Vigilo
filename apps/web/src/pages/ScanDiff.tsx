// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { api } from '../lib/api.js';
import { fmtDateTime, titleCase } from '../lib/format.js';
import type { ScanDiff } from '../lib/types.js';
import { Card, Empty, ErrorBox, PageHeader, Pagination, Spinner, Tabs } from '../components/ui.js';
import { FindingsTable } from './Findings.js';

type Change = 'new' | 'fixed' | 'reopened';

export function ScanDiffPage() {
  const { scanId = '' } = useParams();
  const [change, setChange] = useState<Change>('new');
  const [page, setPage] = useState(1);
  const q = useQuery({
    queryKey: ['scan-diff', scanId, change, page],
    queryFn: () => api<ScanDiff>(`/scans/${scanId}/diff`, { query: { change, page, pageSize: 50 } }),
    placeholderData: keepPreviousData,
  });
  if (q.isPending) return <Spinner />;
  if (q.isError) return <ErrorBox error={q.error} />;
  const d = q.data;
  return (
    <div>
      <div className="text-sm mb-1"><Link to="/imports">Imports</Link> / {d.scan.filename}</div>
      <PageHeader title={d.scan.filename} sub={`${titleCase(d.scan.scanner)}, imported ${fmtDateTime(d.scan.importedAt)}${d.scan.importedBy ? ` by ${d.scan.importedBy}` : ''}. ${d.counts.existing} findings unchanged.`} />
      <Tabs
        value={change}
        onChange={(c) => { setChange(c as Change); setPage(1); }}
        tabs={[
          { id: 'new', label: 'New Since Last Scan', count: d.counts.new },
          { id: 'fixed', label: 'Fixed Since Last Scan', count: d.counts.fixed },
          { id: 'reopened', label: 'Reopened', count: d.counts.reopened },
        ]}
      />
      <Card bodyClass="p-0">
        {d.items.length === 0 ? (
          <Empty title="Nothing Here">No findings changed in this way for this scan.</Empty>
        ) : (
          <>
            <FindingsTable items={d.items} />
            <Pagination page={page} pageSize={50} total={d.total} onPage={setPage} />
          </>
        )}
      </Card>
    </div>
  );
}
