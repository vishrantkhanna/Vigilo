// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { downloadUrl } from '../lib/api.js';
import { useSession } from '../lib/session.js';
import { Card, PageHeader } from '../components/ui.js';
import { IconDownload } from '../components/icons.js';

export function ReportsPage() {
  const s = useSession();
  return (
    <div>
      <PageHeader title="Reports" sub={s.tenantId ? 'Reports cover the selected tenant.' : s.isMsp ? 'Reports cover all tenants. Pick a tenant in the top bar to narrow them.' : undefined} />
      <div className="grid-cols-fluid">
        <Card title="Executive Report">
          <p className="text-sm text-muted mb-3">A short summary for leadership: exposure grade, trends, known exploited vulnerabilities and the fixes that remove the most risk.</p>
          <a className="btn btn-primary" href={downloadUrl('/reports/executive.pdf')}><IconDownload size={14} /> Download Executive PDF</a>
        </Card>
        <Card title="Technical Report">
          <p className="text-sm text-muted mb-3">Detailed findings and assets for engineers, with risk breakdowns and remediation guidance.</p>
          <a className="btn btn-primary" href={downloadUrl('/reports/technical.pdf')}><IconDownload size={14} /> Download Technical PDF</a>
        </Card>
        <Card title="CSV Exports">
          <p className="text-sm text-muted mb-3">Spreadsheet friendly data. Cells that could run formulas are escaped.</p>
          <div className="flex flex-wrap gap-2">
            <a className="btn" href={downloadUrl('/export/findings.csv')}>Findings CSV</a>
            <a className="btn" href={downloadUrl('/export/assets.csv')}>Assets CSV</a>
            <a className="btn" href={downloadUrl('/export/fix-groups.csv')}>Fix Groups CSV</a>
            {s.isAdmin ? <a className="btn" href={downloadUrl('/export/audit.csv')}>Audit Log CSV</a> : null}
          </div>
        </Card>
      </div>
    </div>
  );
}
