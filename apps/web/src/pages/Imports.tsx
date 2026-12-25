// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../lib/api.js';
import { useSession } from '../lib/session.js';
import { errMsg, fmtDateTime, fmtNum, titleCase } from '../lib/format.js';
import type { ImportFormatInfo, Paginated, Scan } from '../lib/types.js';
import { Card, Empty, ErrorBox, Field, PageHeader, Pagination, Spinner } from '../components/ui.js';
import { IconUpload } from '../components/icons.js';

const CSV_FIELDS: { key: string; label: string }[] = [
  { key: 'hostname', label: 'Hostname Column' },
  { key: 'ip', label: 'IP Address Column' },
  { key: 'fqdn', label: 'FQDN Column' },
  { key: 'os', label: 'Operating System Column' },
  { key: 'vulnId', label: 'Vulnerability Id Column' },
  { key: 'cve', label: 'CVE Column' },
  { key: 'title', label: 'Title Column' },
  { key: 'description', label: 'Description Column' },
  { key: 'severity', label: 'Severity Column' },
  { key: 'cvss', label: 'CVSS Column' },
  { key: 'port', label: 'Port Column' },
  { key: 'protocol', label: 'Protocol Column' },
  { key: 'component', label: 'Component Column' },
  { key: 'installedVersion', label: 'Installed Version Column' },
  { key: 'fixedVersion', label: 'Fixed Version Column' },
  { key: 'solution', label: 'Solution Column' },
];

export function ImportsPage() {
  const s = useSession();
  const qc = useQueryClient();
  const input = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [drag, setDrag] = useState(false);
  const [format, setFormat] = useState('');
  const [assetName, setAssetName] = useState('');
  const [tenantId, setTenantId] = useState('');
  const [mapping, setMapping] = useState<Record<string, string>>({});
  const [page, setPage] = useState(1);

  const formats = useQuery({ queryKey: ['import-formats'], queryFn: () => api<ImportFormatInfo[]>('/import-formats'), staleTime: 10 * 60_000 });
  const scans = useQuery({ queryKey: ['scans', s.tenantId, page], queryFn: () => api<Paginated<Scan>>('/scans', { query: { page, pageSize: 25 } }), placeholderData: keepPreviousData });

  const isCsv = format === 'csv' || (format === '' && file?.name.toLowerCase().endsWith('.csv'));
  const needTenant = s.isMsp && !s.tenantId && s.tenants.length > 1;
  const effectiveTenant = s.tenantId ?? (tenantId || (s.isMsp && s.tenants.length === 1 ? s.tenants[0].id : ''));

  const up = useMutation({
    mutationFn: () => {
      const fd = new FormData();
      fd.append('file', file as File);
      if (format) fd.append('format', format);
      if (effectiveTenant) fd.append('tenantId', effectiveTenant);
      if (assetName.trim()) fd.append('assetName', assetName.trim());
      const m = Object.fromEntries(Object.entries(mapping).filter(([, v]) => v.trim()));
      if (isCsv && Object.keys(m).length) fd.append('csvMapping', JSON.stringify(m));
      return api<Scan>('/imports', { method: 'POST', form: fd });
    },
    onSuccess: () => {
      void qc.invalidateQueries();
      setFile(null);
    },
  });

  const onDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setDrag(false);
    const f = e.dataTransfer.files[0];
    if (f) setFile(f);
  };

  const r = up.data;

  return (
    <div>
      <PageHeader title="Imports" sub="Upload scanner reports, SBOMs or CSV exports. Assets and findings are merged and de-duplicated." />
      {s.canWrite ? (
        <div className="grid-fluid mb-3">
          <Card title="Upload A Scan">
            <div
              className="flex flex-col items-center justify-center gap-2 p-6 text-center cursor-pointer border-2 border-dashed"
              style={{ borderColor: drag ? 'var(--accent)' : 'var(--border-strong)', background: drag ? 'var(--accent-tint)' : 'var(--bg)' }}
              onDragOver={(e) => { e.preventDefault(); setDrag(true); }}
              onDragLeave={() => setDrag(false)}
              onDrop={onDrop}
              onClick={() => input.current?.click()}
              role="button"
              tabIndex={0}
              onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && input.current?.click()}
              aria-label="Choose a file to import or drop it here"
            >
              <IconUpload size={24} />
              {file ? <strong>{file.name}</strong> : <span>Drag And Drop A File Here, Or Click To Browse</span>}
              <span className="text-xs text-muted">{formats.data ? formats.data.map((f) => f.name).join(', ') : 'Nessus, Qualys, OpenVAS, Nuclei, Trivy, Grype, SARIF, CSV, CycloneDX, SPDX'}</span>
              <input ref={input} type="file" className="sr-only" aria-label="Import File" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
            </div>
            <div className="flex flex-col gap-2 mt-3">
              <Field label="Format">
                <select value={format} onChange={(e) => setFormat(e.target.value)}>
                  <option value="">Auto Detect</option>
                  {(formats.data ?? []).map((f) => <option key={f.id} value={f.id}>{f.name}</option>)}
                </select>
              </Field>
              <Field label="Asset Name" hint="Optional. Used for SBOM and package scans that carry no host information.">
                <input value={assetName} onChange={(e) => setAssetName(e.target.value)} />
              </Field>
              {needTenant ? (
                <Field label="Tenant">
                  <select value={tenantId} onChange={(e) => setTenantId(e.target.value)}>
                    <option value="">Choose A Tenant</option>
                    {s.tenants.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
                  </select>
                </Field>
              ) : null}
              <div><button className="btn btn-primary" disabled={!file || up.isPending || (needTenant && !tenantId)} onClick={() => up.mutate()}>{up.isPending ? 'Importing...' : 'Import File'}</button></div>
              {up.isError ? <div role="alert" className="text-sm" style={{ color: 'var(--sev-critical)' }}>{errMsg(up.error)}</div> : null}
            </div>
          </Card>

          {isCsv ? (
            <Card title="CSV Column Mapping">
              <p className="text-sm text-muted mb-2">Enter the exact header name from your CSV for each field. Leave a field empty to let VIGILO guess.</p>
              <div className="grid gap-2" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))' }}>
                {CSV_FIELDS.map((f) => (
                  <Field key={f.key} label={f.label}>
                    <input value={mapping[f.key] ?? ''} onChange={(e) => setMapping({ ...mapping, [f.key]: e.target.value })} />
                  </Field>
                ))}
              </div>
            </Card>
          ) : null}

          {r ? (
            <Card title="Import Results" actions={<Link to={`/imports/${r.id}`} className="text-xs">View Changes</Link>}>
              <p className="text-sm mb-2">{r.filename} was imported as {titleCase(r.format)} from {titleCase(r.scanner)}.</p>
              <div className="grid-tiles">
                <div className="border border-line p-2.5"><div className="text-xs text-muted">New Findings</div><div className="text-xl font-bold">{fmtNum(r.stats.new)}</div></div>
                <div className="border border-line p-2.5"><div className="text-xs text-muted">Fixed</div><div className="text-xl font-bold">{fmtNum(r.stats.fixed)}</div></div>
                <div className="border border-line p-2.5"><div className="text-xs text-muted">Reopened</div><div className="text-xl font-bold">{fmtNum(r.stats.reopened)}</div></div>
                <div className="border border-line p-2.5"><div className="text-xs text-muted">Unchanged</div><div className="text-xl font-bold">{fmtNum(r.stats.existing)}</div></div>
                <div className="border border-line p-2.5"><div className="text-xs text-muted">Assets</div><div className="text-xl font-bold">{fmtNum(r.stats.assets)}</div></div>
              </div>
              {r.stats.warnings.length ? (
                <div className="mt-2">
                  <div className="label">Warnings</div>
                  <ul className="m-0 pl-4 text-sm">{r.stats.warnings.slice(0, 20).map((w, i) => <li key={i}>{w}</li>)}</ul>
                </div>
              ) : null}
            </Card>
          ) : null}
        </div>
      ) : (
        <p className="text-sm text-muted mb-3">You have read-only access, so uploading is disabled.</p>
      )}

      <Card title="Scan History" bodyClass="p-0">
        {scans.isPending ? <Spinner /> : scans.isError ? <ErrorBox error={scans.error} /> : scans.data.items.length === 0 ? (
          <Empty title="No Imports Yet">Upload your first scan above.</Empty>
        ) : (
          <>
            <table className="tbl">
              <thead><tr><th>Imported</th><th>File</th><th>Scanner</th><th>Format</th>{s.isMsp ? <th>Tenant</th> : null}<th>Assets</th><th>New</th><th>Fixed</th><th>Reopened</th><th>Status</th></tr></thead>
              <tbody>
                {scans.data.items.map((sc) => (
                  <tr key={sc.id}>
                    <td className="whitespace-nowrap"><Link to={`/imports/${sc.id}`}>{fmtDateTime(sc.importedAt)}</Link></td>
                    <td>{sc.filename}</td>
                    <td>{titleCase(sc.scanner)}</td>
                    <td>{titleCase(sc.format)}</td>
                    {s.isMsp ? <td>{sc.tenantName}</td> : null}
                    <td className="tabular-nums">{fmtNum(sc.stats.assets)}</td>
                    <td className="tabular-nums">{fmtNum(sc.stats.new)}</td>
                    <td className="tabular-nums">{fmtNum(sc.stats.fixed)}</td>
                    <td className="tabular-nums">{fmtNum(sc.stats.reopened)}</td>
                    <td><span className="tag">{titleCase(sc.status)}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
            <Pagination page={scans.data.page} pageSize={scans.data.pageSize} total={scans.data.total} onPage={setPage} />
          </>
        )}
      </Card>
    </div>
  );
}
