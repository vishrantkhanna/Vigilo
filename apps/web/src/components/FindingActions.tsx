// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../lib/api.js';
import { errMsg } from '../lib/format.js';
import type { Integration, Paginated, Project } from '../lib/types.js';
import { Dialog, Field } from './ui.js';

interface DialogProps {
  ids: string[];
  onClose: () => void;
  onDone?: () => void;
}

function useDone(onClose: () => void, onDone?: () => void) {
  const qc = useQueryClient();
  return () => {
    void qc.invalidateQueries();
    onDone?.();
    onClose();
  };
}

function Err({ e }: { e: unknown }) {
  return e ? <div role="alert" className="text-sm" style={{ color: 'var(--sev-critical)' }}>{errMsg(e)}</div> : null;
}

export function AssignProjectDialog({ ids, onClose, onDone }: DialogProps) {
  const done = useDone(onClose, onDone);
  const [projectId, setProjectId] = useState('');
  const projects = useQuery({ queryKey: ['projects', 'all'], queryFn: () => api<Paginated<Project>>('/projects', { query: { pageSize: 200 } }) });
  const m = useMutation({ mutationFn: () => api('/findings/bulk', { method: 'POST', body: { ids, action: 'assign_project', projectId } }), onSuccess: done });
  return (
    <Dialog
      title="Assign To Project"
      onClose={onClose}
      footer={
        <>
          <button className="btn" onClick={onClose}>Cancel</button>
          <button className="btn btn-primary" disabled={!projectId || m.isPending} onClick={() => m.mutate()}>Assign</button>
        </>
      }
    >
      <p className="text-sm text-muted">{ids.length} finding{ids.length === 1 ? '' : 's'} selected.</p>
      <Field label="Project">
        <select value={projectId} onChange={(e) => setProjectId(e.target.value)}>
          <option value="">Choose A Project</option>
          {projects.data?.items.map((p) => (
            <option key={p.id} value={p.id}>{p.name}</option>
          ))}
        </select>
      </Field>
      {projects.data && projects.data.items.length === 0 ? <p className="text-sm text-muted">No projects yet. Create one from Fix Groups or Projects.</p> : null}
      <Err e={m.error} />
    </Dialog>
  );
}

export function SetOwnerDialog({ ids, onClose, onDone }: DialogProps) {
  const done = useDone(onClose, onDone);
  const [owner, setOwner] = useState('');
  const m = useMutation({ mutationFn: () => api('/findings/bulk', { method: 'POST', body: { ids, action: 'set_owner', owner } }), onSuccess: done });
  return (
    <Dialog
      title="Set Owner"
      onClose={onClose}
      footer={
        <>
          <button className="btn" onClick={onClose}>Cancel</button>
          <button className="btn btn-primary" disabled={m.isPending} onClick={() => m.mutate()}>Set Owner</button>
        </>
      }
    >
      <p className="text-sm text-muted">{ids.length} finding{ids.length === 1 ? '' : 's'} selected.</p>
      <Field label="Owner" hint="A name or email. Leave empty to clear the owner.">
        <input value={owner} onChange={(e) => setOwner(e.target.value)} autoFocus />
      </Field>
      <Err e={m.error} />
    </Dialog>
  );
}

export function AcceptRiskDialog({ ids, onClose, onDone }: DialogProps) {
  const done = useDone(onClose, onDone);
  const [reason, setReason] = useState('');
  const [expiresAt, setExpiresAt] = useState('');
  const m = useMutation({
    mutationFn: () => api('/risk-acceptances', { method: 'POST', body: { findingIds: ids, reason, expiresAt: new Date(`${expiresAt}T23:59:59Z`).toISOString() } }),
    onSuccess: done,
  });
  return (
    <Dialog
      title="Accept Risk"
      onClose={onClose}
      footer={
        <>
          <button className="btn" onClick={onClose}>Cancel</button>
          <button className="btn btn-primary" disabled={!reason.trim() || !expiresAt || m.isPending} onClick={() => m.mutate()}>Accept Risk</button>
        </>
      }
    >
      <p className="text-sm text-muted">{ids.length} finding{ids.length === 1 ? '' : 's'} will be marked Risk Accepted until the expiry date, then reopen automatically.</p>
      <Field label="Reason">
        <textarea rows={4} value={reason} onChange={(e) => setReason(e.target.value)} autoFocus />
      </Field>
      <Field label="Expires On">
        <input type="date" value={expiresAt} onChange={(e) => setExpiresAt(e.target.value)} />
      </Field>
      <Err e={m.error} />
    </Dialog>
  );
}

export function CreateTicketDialog({ ids, onClose, onDone, fixKey }: DialogProps & { fixKey?: string }) {
  const done = useDone(onClose, onDone);
  const [integrationId, setIntegrationId] = useState('');
  const [title, setTitle] = useState('');
  const integrations = useQuery({ queryKey: ['integrations'], queryFn: () => api<Integration[]>('/integrations'), retry: false });
  const m = useMutation({
    mutationFn: () => api('/tickets', { method: 'POST', body: { integrationId, findingIds: ids.length ? ids : undefined, fixKey, title: title || undefined } }),
    onSuccess: done,
  });
  return (
    <Dialog
      title="Create Ticket"
      onClose={onClose}
      footer={
        <>
          <button className="btn" onClick={onClose}>Cancel</button>
          <button className="btn btn-primary" disabled={!integrationId || m.isPending} onClick={() => m.mutate()}>Create Ticket</button>
        </>
      }
    >
      <Field label="Integration">
        <select value={integrationId} onChange={(e) => setIntegrationId(e.target.value)}>
          <option value="">Choose An Integration</option>
          {integrations.data?.map((i) => (
            <option key={i.id} value={i.id}>{i.name} ({i.type})</option>
          ))}
        </select>
      </Field>
      {integrations.isError ? <p className="text-sm text-muted">Integrations could not be loaded. Ask an administrator to configure Jira, ServiceNow or GitHub in Settings.</p> : null}
      {integrations.data && integrations.data.length === 0 ? <p className="text-sm text-muted">No integrations configured. Add one in Settings.</p> : null}
      <Field label="Title" hint="Optional. Defaults to a summary of the selected findings.">
        <input value={title} onChange={(e) => setTitle(e.target.value)} />
      </Field>
      <Err e={m.error} />
    </Dialog>
  );
}
