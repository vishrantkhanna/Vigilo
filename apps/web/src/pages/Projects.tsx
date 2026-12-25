// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { useEffect, useState } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../lib/api.js';
import { useSession } from '../lib/session.js';
import { errMsg, fmtDate, titleCase } from '../lib/format.js';
import type { FindingSummary, Paginated, Project } from '../lib/types.js';
import { Card, Dialog, Empty, ErrorBox, Field, KV, PageHeader, Pagination, ProgressBar, Spinner } from '../components/ui.js';
import { FindingsTable } from './Findings.js';

function CreateProjectDialog({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const nav = useNavigate();
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [owner, setOwner] = useState('');
  const [dueDate, setDueDate] = useState('');
  const m = useMutation({
    mutationFn: () => api<Project>('/projects', { method: 'POST', body: { name, description: description || undefined, owner: owner || undefined, dueDate: dueDate ? new Date(`${dueDate}T00:00:00Z`).toISOString() : undefined } }),
    onSuccess: (p) => {
      void qc.invalidateQueries({ queryKey: ['projects'] });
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
      <Field label="Name"><input value={name} onChange={(e) => setName(e.target.value)} autoFocus /></Field>
      <Field label="Description"><textarea rows={3} value={description} onChange={(e) => setDescription(e.target.value)} /></Field>
      <Field label="Owner"><input value={owner} onChange={(e) => setOwner(e.target.value)} /></Field>
      <Field label="Due Date"><input type="date" value={dueDate} onChange={(e) => setDueDate(e.target.value)} /></Field>
      {m.isError ? <div role="alert" className="text-sm" style={{ color: 'var(--sev-critical)' }}>{errMsg(m.error)}</div> : null}
    </Dialog>
  );
}

export function ProjectsPage() {
  const s = useSession();
  const nav = useNavigate();
  const [sp, setSp] = useSearchParams();
  const page = Number(sp.get('page') || 1);
  const q = useQuery({ queryKey: ['projects', s.tenantId, page], queryFn: () => api<Paginated<Project>>('/projects', { query: { page, pageSize: 50 } }), placeholderData: keepPreviousData });
  const [open, setOpen] = useState(false);
  return (
    <div>
      <PageHeader title="Projects" sub="Group findings into remediation work with an owner and a due date.">
        {s.canWrite ? <button className="btn btn-primary" onClick={() => setOpen(true)}>Create Project</button> : null}
      </PageHeader>
      <Card bodyClass="p-0">
        {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : q.data.items.length === 0 ? (
          <Empty title="No Projects Yet">Create a project here, or from a fix group, to track remediation.</Empty>
        ) : (
          <>
            <table className="tbl">
              <thead><tr><th>Name</th><th>Status</th><th>Owner</th><th>Due</th><th className="w-64">Progress</th><th>Fixed</th></tr></thead>
              <tbody>
                {q.data.items.map((p) => (
                  <tr key={p.id} className="clickable" onClick={() => nav(`/projects/${p.id}`)}>
                    <td><Link to={`/projects/${p.id}`} onClick={(e) => e.stopPropagation()} className="font-medium">{p.name}</Link></td>
                    <td><span className="tag">{titleCase(p.status)}</span></td>
                    <td>{p.owner ?? ''}</td>
                    <td>{fmtDate(p.dueDate)}</td>
                    <td><ProgressBar value={p.progress} label={`${p.name} progress`} /></td>
                    <td className="tabular-nums">{p.fixedCount} of {p.findingCount}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <Pagination page={q.data.page} pageSize={q.data.pageSize} total={q.data.total} onPage={(p) => setSp({ page: String(p) })} />
          </>
        )}
      </Card>
      {open ? <CreateProjectDialog onClose={() => setOpen(false)} /> : null}
    </div>
  );
}

export function ProjectDetailPage() {
  const { id = '' } = useParams();
  const s = useSession();
  const qc = useQueryClient();
  const nav = useNavigate();
  const [sp, setSp] = useSearchParams();
  const page = Number(sp.get('page') || 1);
  const p = useQuery({ queryKey: ['project', id], queryFn: () => api<Project>(`/projects/${id}`) });
  const fs = useQuery({
    queryKey: ['project-findings', id, page],
    queryFn: () => api<Paginated<FindingSummary>>('/findings', { query: { projectId: id, status: 'new,open,reopened,fixed,risk_accepted', sort: 'risk', page, pageSize: 50 } }),
    placeholderData: keepPreviousData,
  });
  const [name, setName] = useState('');
  const [owner, setOwner] = useState('');
  const [due, setDue] = useState('');
  const [status, setStatus] = useState('open');
  useEffect(() => {
    if (!p.data) return;
    setName(p.data.name);
    setOwner(p.data.owner ?? '');
    setDue(p.data.dueDate ? p.data.dueDate.slice(0, 10) : '');
    setStatus(p.data.status);
  }, [p.data]);
  const save = useMutation({
    mutationFn: () => api<Project>(`/projects/${id}`, { method: 'PATCH', body: { name, owner: owner || null, dueDate: due ? new Date(`${due}T00:00:00Z`).toISOString() : null, status } }),
    onSuccess: () => void qc.invalidateQueries(),
  });
  const del = useMutation({ mutationFn: () => api(`/projects/${id}`, { method: 'DELETE' }), onSuccess: () => { void qc.invalidateQueries(); nav('/projects'); } });

  if (p.isPending) return <Spinner />;
  if (p.isError) return <ErrorBox error={p.error} />;
  const d = p.data;
  return (
    <div>
      <div className="text-sm mb-1"><Link to="/projects">Projects</Link> / {d.name}</div>
      <PageHeader title={d.name} sub={d.description ?? undefined}>
        {s.canWrite ? <button className="btn btn-danger" onClick={() => { if (window.confirm('Delete this project? Findings stay, only the grouping is removed.')) del.mutate(); }}>Delete Project</button> : null}
      </PageHeader>
      <div className="grid-fluid mb-3">
        <Card title="Progress">
          <ProgressBar value={d.progress} label="Project Progress" />
          <p className="text-sm text-muted mt-2">{d.fixedCount} of {d.findingCount} findings fixed.</p>
          <dl className="m-0 mt-2">
            <KV k="Status">{titleCase(d.status)}</KV>
            <KV k="Owner">{d.owner ?? 'Unassigned'}</KV>
            <KV k="Due">{fmtDate(d.dueDate) || 'Not Set'}</KV>
            <KV k="Created">{fmtDate(d.createdAt)}</KV>
          </dl>
        </Card>
        {s.canWrite ? (
          <Card title="Edit Project">
            <form className="flex flex-col gap-2" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
              <Field label="Name"><input value={name} onChange={(e) => setName(e.target.value)} /></Field>
              <Field label="Owner"><input value={owner} onChange={(e) => setOwner(e.target.value)} /></Field>
              <Field label="Due Date"><input type="date" value={due} onChange={(e) => setDue(e.target.value)} /></Field>
              <Field label="Status"><select value={status} onChange={(e) => setStatus(e.target.value)}><option value="open">Open</option><option value="in_progress">In Progress</option><option value="done">Done</option></select></Field>
              <div><button className="btn btn-primary" type="submit" disabled={save.isPending}>Save Changes</button></div>
              {save.isError ? <div role="alert" className="text-sm" style={{ color: 'var(--sev-critical)' }}>{errMsg(save.error)}</div> : null}
            </form>
          </Card>
        ) : null}
      </div>
      <Card title="Findings In This Project" bodyClass="p-0">
        {fs.isPending ? <Spinner /> : fs.isError ? <ErrorBox error={fs.error} /> : fs.data.items.length === 0 ? (
          <Empty title="No Findings Yet">Assign findings from the Findings page or create a project from a fix group.</Empty>
        ) : (
          <>
            <FindingsTable items={fs.data.items} />
            <Pagination page={fs.data.page} pageSize={fs.data.pageSize} total={fs.data.total} onPage={(n) => setSp({ page: String(n) })} />
          </>
        )}
      </Card>
    </div>
  );
}
