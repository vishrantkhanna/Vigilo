// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, downloadUrl } from '../lib/api.js';
import { useSession } from '../lib/session.js';
import { errMsg, fmtDateTime, titleCase } from '../lib/format.js';
import type { ApiKey, AuditEntry, Channel, Feed, Integration, Paginated, Remediation, Role, SevCounts, Tenant, UserRow } from '../lib/types.js';
import { Card, CopyButton, Dialog, Empty, ErrorBox, Field, PageHeader, Pagination, Spinner, StatusDot, Tabs, useDebounced } from '../components/ui.js';

const ROLES: Role[] = ['admin', 'analyst', 'viewer', 'tenant_viewer'];

function Err({ e }: { e: unknown }) {
  return e ? <div role="alert" className="text-sm" style={{ color: 'var(--sev-critical)' }}>{errMsg(e)}</div> : null;
}

function useRefresh(key: string) {
  const qc = useQueryClient();
  return () => void qc.invalidateQueries({ queryKey: [key] });
}

/* ---------- Users ---------- */
function UserDialog({ user, tenants, onClose }: { user: UserRow | null; tenants: Tenant[]; onClose: () => void }) {
  const refresh = useRefresh('users');
  const [email, setEmail] = useState(user?.email ?? '');
  const [name, setName] = useState(user?.name ?? '');
  const [role, setRole] = useState<Role>(user?.role ?? 'viewer');
  const [tenantId, setTenantId] = useState(user?.tenantId ?? '');
  const [password, setPassword] = useState('');
  const [disabled, setDisabled] = useState(user?.disabled ?? false);
  const m = useMutation({
    mutationFn: () =>
      user
        ? api(`/users/${user.id}`, { method: 'PATCH', body: { name, role, tenantId: tenantId || null, disabled, password: password || undefined } })
        : api('/users', { method: 'POST', body: { email, name, role, tenantId: tenantId || undefined, password: password || undefined } }),
    onSuccess: () => { refresh(); onClose(); },
  });
  return (
    <Dialog
      title={user ? 'Edit User' : 'Create User'}
      onClose={onClose}
      footer={
        <>
          <button className="btn" onClick={onClose}>Cancel</button>
          <button className="btn btn-primary" disabled={m.isPending || !name.trim() || (!user && !email.trim()) || (role === 'tenant_viewer' && !tenantId)} onClick={() => m.mutate()}>{user ? 'Save User' : 'Create User'}</button>
        </>
      }
    >
      <Field label="Email"><input type="email" value={email} disabled={Boolean(user)} onChange={(e) => setEmail(e.target.value)} /></Field>
      <Field label="Name"><input value={name} onChange={(e) => setName(e.target.value)} /></Field>
      <Field label="Role"><select value={role} onChange={(e) => setRole(e.target.value as Role)}>{ROLES.map((r) => <option key={r} value={r}>{titleCase(r)}</option>)}</select></Field>
      <Field label="Tenant" hint="Required for Tenant Viewer. Leave empty for access to all tenants."><select value={tenantId} onChange={(e) => setTenantId(e.target.value)}><option value="">None (All Tenants)</option>{tenants.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}</select></Field>
      <Field label={user ? 'New Password' : 'Password'} hint={user ? 'Leave empty to keep the current password.' : 'Optional. A password is generated if empty.'}><input type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} /></Field>
      {user ? <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={disabled} onChange={(e) => setDisabled(e.target.checked)} /> Account Disabled</label> : null}
      <Err e={m.error} />
    </Dialog>
  );
}

function UsersTab() {
  const s = useSession();
  const [page, setPage] = useState(1);
  const [edit, setEdit] = useState<UserRow | 'new' | null>(null);
  const q = useQuery({ queryKey: ['users', page], queryFn: () => api<Paginated<UserRow>>('/users', { query: { page, pageSize: 50 } }), placeholderData: keepPreviousData });
  return (
    <Card title="Users" actions={<button className="btn btn-sm btn-primary" onClick={() => setEdit('new')}>Create User</button>} bodyClass="p-0">
      {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : q.data.items.length === 0 ? <Empty title="No Users" /> : (
        <>
          <table className="tbl">
            <thead><tr><th>Name</th><th>Email</th><th>Role</th><th>Tenant</th><th>MFA</th><th>Last Sign In</th><th>Status</th><th /></tr></thead>
            <tbody>
              {q.data.items.map((u) => (
                <tr key={u.id}>
                  <td className="font-medium">{u.name}</td><td>{u.email}</td><td>{titleCase(u.role)}</td>
                  <td>{u.tenantId ? s.tenants.find((t) => t.id === u.tenantId)?.name ?? u.tenantId : 'All Tenants'}</td>
                  <td>{u.totpEnabled ? 'On' : 'Off'}</td><td>{fmtDateTime(u.lastLoginAt)}</td>
                  <td>{u.disabled ? <span className="tag">Disabled</span> : <span className="tag">Active</span>}</td>
                  <td className="text-right"><button className="btn btn-sm" onClick={() => setEdit(u)}>Edit</button></td>
                </tr>
              ))}
            </tbody>
          </table>
          <Pagination page={q.data.page} pageSize={q.data.pageSize} total={q.data.total} onPage={setPage} />
        </>
      )}
      {edit ? <UserDialog user={edit === 'new' ? null : edit} tenants={s.tenants} onClose={() => setEdit(null)} /> : null}
    </Card>
  );
}

/* ---------- Tenants ---------- */
function TenantsTab() {
  const qc = useQueryClient();
  const refresh = () => void qc.invalidateQueries();
  const q = useQuery({ queryKey: ['tenants'], queryFn: () => api<Tenant[]>('/tenants') });
  const [name, setName] = useState('');
  const [domain, setDomain] = useState('');
  const add = useMutation({ mutationFn: () => api('/tenants', { method: 'POST', body: { name, domain: domain || undefined } }), onSuccess: () => { setName(''); setDomain(''); refresh(); } });
  const del = useMutation({ mutationFn: (id: string) => api(`/tenants/${id}`, { method: 'DELETE' }), onSuccess: refresh });
  return (
    <div className="grid-fluid">
      <div className="span-2">
        <Card title="Tenants" bodyClass="p-0">
          {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : q.data.length === 0 ? <Empty title="No Tenants" /> : (
            <table className="tbl">
              <thead><tr><th>Name</th><th>Slug</th><th>Domain</th><th /></tr></thead>
              <tbody>
                {q.data.map((t) => (
                  <tr key={t.id}><td className="font-medium">{t.name}</td><td>{t.slug}</td><td>{t.domain ?? ''}</td>
                    <td className="text-right"><button className="btn btn-sm btn-danger" onClick={() => { if (window.confirm(`Delete tenant ${t.name} and all of its data?`)) del.mutate(t.id); }}>Delete</button></td></tr>
                ))}
              </tbody>
            </table>
          )}
          <Err e={del.error} />
        </Card>
      </div>
      <Card title="Add Tenant">
        <form className="flex flex-col gap-2" onSubmit={(e) => { e.preventDefault(); add.mutate(); }}>
          <Field label="Name"><input value={name} onChange={(e) => setName(e.target.value)} required /></Field>
          <Field label="Domain" hint="Optional, for example example.org"><input value={domain} onChange={(e) => setDomain(e.target.value)} /></Field>
          <div><button className="btn btn-primary" type="submit" disabled={add.isPending || !name.trim()}>Add Tenant</button></div>
          <Err e={add.error} />
        </form>
      </Card>
    </div>
  );
}

/* ---------- API keys ---------- */
function ApiKeysTab() {
  const s = useSession();
  const refresh = useRefresh('api-keys');
  const q = useQuery({ queryKey: ['api-keys'], queryFn: () => api<ApiKey[]>('/api-keys') });
  const [name, setName] = useState('');
  const [scopes, setScopes] = useState<string[]>(['read']);
  const [days, setDays] = useState('');
  const [shown, setShown] = useState<string | null>(null);
  const create = useMutation({
    mutationFn: () => api<{ key: string; apiKey: ApiKey }>('/api-keys', { method: 'POST', body: { name, scopes, expiresInDays: days ? Number(days) : undefined } }),
    onSuccess: (r) => { setShown(r.key); setName(''); refresh(); },
  });
  const revoke = useMutation({ mutationFn: (id: string) => api(`/api-keys/${id}`, { method: 'DELETE' }), onSuccess: refresh });
  const allowed = s.isAdmin ? ['read', 'write', 'import', 'admin'] : s.canWrite ? ['read', 'write', 'import'] : ['read'];
  return (
    <div className="grid-fluid">
      <div className="span-2">
        <Card title="Your API Keys" bodyClass="p-0">
          {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : q.data.length === 0 ? <Empty title="No API Keys">Create a key to automate imports or read data from scripts.</Empty> : (
            <table className="tbl">
              <thead><tr><th>Name</th><th>Prefix</th><th>Scopes</th><th>Last Used</th><th>Expires</th><th>Status</th><th /></tr></thead>
              <tbody>
                {q.data.map((k) => (
                  <tr key={k.id}><td className="font-medium">{k.name}</td><td><code>{k.prefix}</code></td><td>{k.scopes.map(titleCase).join(', ')}</td><td>{fmtDateTime(k.lastUsedAt)}</td><td>{fmtDateTime(k.expiresAt)}</td>
                    <td><span className="tag">{k.revoked ? 'Revoked' : 'Active'}</span></td>
                    <td className="text-right">{k.revoked ? null : <button className="btn btn-sm btn-danger" onClick={() => { if (window.confirm('Revoke this key?')) revoke.mutate(k.id); }}>Revoke</button>}</td></tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </div>
      <Card title="Create API Key">
        <form className="flex flex-col gap-2" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
          <Field label="Name"><input value={name} onChange={(e) => setName(e.target.value)} required /></Field>
          <div>
            <div className="label mb-1">Scopes</div>
            <div className="flex flex-wrap gap-3">{allowed.map((sc) => <label key={sc} className="flex items-center gap-1 text-sm"><input type="checkbox" checked={scopes.includes(sc)} onChange={() => setScopes(scopes.includes(sc) ? scopes.filter((x) => x !== sc) : [...scopes, sc])} /> {titleCase(sc)}</label>)}</div>
          </div>
          <Field label="Expires In Days" hint="Optional. Empty means the key does not expire."><input type="number" min={1} value={days} onChange={(e) => setDays(e.target.value)} /></Field>
          <div><button className="btn btn-primary" type="submit" disabled={create.isPending || !name.trim() || scopes.length === 0}>Create Key</button></div>
          <Err e={create.error} />
        </form>
      </Card>
      {shown ? (
        <Dialog title="Copy Your New API Key" onClose={() => setShown(null)} footer={<button className="btn btn-primary" onClick={() => setShown(null)}>I Have Copied It</button>}>
          <p className="text-sm">This key is shown only once. Store it somewhere safe.</p>
          <div className="flex items-center gap-2"><code className="break-all p-2 bg-subtle border border-line flex-1 text-sm" data-testid="new-api-key">{shown}</code><CopyButton text={shown} /></div>
        </Dialog>
      ) : null}
    </div>
  );
}

/* ---------- Integrations ---------- */
const INTEGRATION_FIELDS: Record<Integration['type'], { key: string; label: string; secret?: boolean }[]> = {
  jira: [{ key: 'baseUrl', label: 'Base URL' }, { key: 'email', label: 'Account Email' }, { key: 'apiToken', label: 'API Token', secret: true }, { key: 'projectKey', label: 'Project Key' }, { key: 'issueType', label: 'Issue Type' }],
  servicenow: [{ key: 'instanceUrl', label: 'Instance URL' }, { key: 'username', label: 'Username' }, { key: 'password', label: 'Password', secret: true }, { key: 'table', label: 'Table' }],
  github: [{ key: 'owner', label: 'Owner' }, { key: 'repo', label: 'Repository' }, { key: 'token', label: 'Access Token', secret: true }],
};
const TYPE_LABEL: Record<string, string> = { jira: 'Jira', servicenow: 'ServiceNow', github: 'GitHub' };

function IntegrationsTab() {
  const refresh = useRefresh('integrations');
  const q = useQuery({ queryKey: ['integrations'], queryFn: () => api<Integration[]>('/integrations') });
  const [type, setType] = useState<Integration['type']>('jira');
  const [name, setName] = useState('');
  const [cfg, setCfg] = useState<Record<string, string>>({});
  const [results, setResults] = useState<Record<string, string>>({});
  const create = useMutation({ mutationFn: () => api('/integrations', { method: 'POST', body: { type, name, config: cfg } }), onSuccess: () => { setName(''); setCfg({}); refresh(); } });
  const del = useMutation({ mutationFn: (id: string) => api(`/integrations/${id}`, { method: 'DELETE' }), onSuccess: refresh });
  const test = useMutation({
    mutationFn: (id: string) => api<{ ok: boolean; message: string }>(`/integrations/${id}/test`, { method: 'POST' }).then((r) => ({ id, r })),
    onSuccess: ({ id, r }) => setResults((p) => ({ ...p, [id]: `${r.ok ? 'Connected' : 'Failed'}: ${r.message}` })),
    onError: (e, id) => setResults((p) => ({ ...p, [id]: errMsg(e) })),
  });
  return (
    <div className="grid-fluid">
      <div className="span-2">
        <Card title="Integrations" bodyClass="p-0">
          {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : q.data.length === 0 ? <Empty title="No Integrations">Connect Jira, ServiceNow or GitHub to create tickets from findings and fix groups.</Empty> : (
            <table className="tbl">
              <thead><tr><th>Name</th><th>Type</th><th>Test Result</th><th /></tr></thead>
              <tbody>
                {q.data.map((i) => (
                  <tr key={i.id}><td className="font-medium">{i.name}</td><td>{TYPE_LABEL[i.type] ?? i.type}</td><td className="text-sm text-muted">{results[i.id] ?? ''}</td>
                    <td className="text-right whitespace-nowrap"><button className="btn btn-sm" onClick={() => test.mutate(i.id)}>Test</button>{' '}<button className="btn btn-sm btn-danger" onClick={() => { if (window.confirm(`Delete ${i.name}?`)) del.mutate(i.id); }}>Delete</button></td></tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </div>
      <Card title="Add Integration">
        <form className="flex flex-col gap-2" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
          <Field label="Type"><select value={type} onChange={(e) => { setType(e.target.value as Integration['type']); setCfg({}); }}>{Object.entries(TYPE_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></Field>
          <Field label="Name"><input value={name} onChange={(e) => setName(e.target.value)} required /></Field>
          {INTEGRATION_FIELDS[type].map((f) => (
            <Field key={f.key} label={f.label}><input type={f.secret ? 'password' : 'text'} autoComplete="off" value={cfg[f.key] ?? ''} onChange={(e) => setCfg({ ...cfg, [f.key]: e.target.value })} /></Field>
          ))}
          <div><button className="btn btn-primary" type="submit" disabled={create.isPending || !name.trim()}>Add Integration</button></div>
          <Err e={create.error} />
        </form>
      </Card>
    </div>
  );
}

/* ---------- Notifications ---------- */
const CHANNEL_FIELDS: Record<Channel['type'], { key: string; label: string; secret?: boolean }[]> = {
  email: [{ key: 'to', label: 'Recipients (Comma Separated)' }],
  slack: [{ key: 'webhookUrl', label: 'Webhook URL', secret: true }],
  teams: [{ key: 'webhookUrl', label: 'Webhook URL', secret: true }],
  webhook: [{ key: 'url', label: 'URL' }, { key: 'secret', label: 'Signing Secret', secret: true }],
};

function NotificationsTab() {
  const refresh = useRefresh('channels');
  const q = useQuery({ queryKey: ['channels'], queryFn: () => api<Channel[]>('/notification-channels') });
  const [type, setType] = useState<Channel['type']>('email');
  const [name, setName] = useState('');
  const [events, setEvents] = useState('');
  const [cfg, setCfg] = useState<Record<string, string>>({});
  const [msg, setMsg] = useState<Record<string, string>>({});
  const create = useMutation({
    mutationFn: () => {
      const config: Record<string, unknown> = { ...cfg };
      if (type === 'email') config.to = (cfg.to ?? '').split(',').map((x) => x.trim()).filter(Boolean);
      return api('/notification-channels', { method: 'POST', body: { type, name, config, events: events.split(',').map((x) => x.trim()).filter(Boolean) } });
    },
    onSuccess: () => { setName(''); setCfg({}); setEvents(''); refresh(); },
  });
  const del = useMutation({ mutationFn: (id: string) => api(`/notification-channels/${id}`, { method: 'DELETE' }), onSuccess: refresh });
  const test = useMutation({
    mutationFn: (id: string) => api<{ ok?: boolean; message?: string }>(`/notification-channels/${id}/test`, { method: 'POST' }).then((r) => ({ id, r })),
    onSuccess: ({ id, r }) => setMsg((p) => ({ ...p, [id]: r.message ?? (r.ok === false ? 'Failed' : 'Sent') })),
    onError: (e, id) => setMsg((p) => ({ ...p, [id]: errMsg(e) })),
  });
  return (
    <div className="grid-fluid">
      <div className="span-2">
        <Card title="Notification Channels" bodyClass="p-0">
          {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : q.data.length === 0 ? <Empty title="No Channels">Add email, Slack, Teams or a signed webhook to be told about new critical findings and feed changes.</Empty> : (
            <table className="tbl">
              <thead><tr><th>Name</th><th>Type</th><th>Events</th><th>Test Result</th><th /></tr></thead>
              <tbody>
                {q.data.map((c) => (
                  <tr key={c.id}><td className="font-medium">{c.name}</td><td>{titleCase(c.type)}</td><td>{c.events.map((e) => <span key={e} className="tag mr-1">{e}</span>)}</td><td className="text-sm text-muted">{msg[c.id] ?? ''}</td>
                    <td className="text-right whitespace-nowrap"><button className="btn btn-sm" onClick={() => test.mutate(c.id)}>Send Test</button>{' '}<button className="btn btn-sm btn-danger" onClick={() => { if (window.confirm(`Delete ${c.name}?`)) del.mutate(c.id); }}>Delete</button></td></tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </div>
      <Card title="Add Channel">
        <form className="flex flex-col gap-2" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
          <Field label="Type"><select value={type} onChange={(e) => { setType(e.target.value as Channel['type']); setCfg({}); }}>{(['email', 'slack', 'teams', 'webhook'] as const).map((t) => <option key={t} value={t}>{titleCase(t)}</option>)}</select></Field>
          <Field label="Name"><input value={name} onChange={(e) => setName(e.target.value)} required /></Field>
          {CHANNEL_FIELDS[type].map((f) => (
            <Field key={f.key} label={f.label}><input type={f.secret ? 'password' : 'text'} autoComplete="off" value={cfg[f.key] ?? ''} onChange={(e) => setCfg({ ...cfg, [f.key]: e.target.value })} /></Field>
          ))}
          <Field label="Events" hint="Comma separated event names."><input value={events} onChange={(e) => setEvents(e.target.value)} /></Field>
          <div><button className="btn btn-primary" type="submit" disabled={create.isPending || !name.trim()}>Add Channel</button></div>
          <Err e={create.error} />
        </form>
      </Card>
    </div>
  );
}

/* ---------- Feeds ---------- */
function FeedsTab() {
  const refresh = useRefresh('feeds');
  const q = useQuery({ queryKey: ['feeds'], queryFn: () => api<Feed[]>('/feeds'), refetchInterval: 15_000 });
  const run = useMutation({ mutationFn: (id: string) => api(`/feeds/${id}/run`, { method: 'POST' }), onSuccess: () => setTimeout(refresh, 1500) });
  const toggle = useMutation({ mutationFn: (f: Feed) => api(`/feeds/${f.id}`, { method: 'PATCH', body: { enabled: !f.enabled } }), onSuccess: refresh });
  const del = useMutation({ mutationFn: (id: string) => api(`/feeds/${id}`, { method: 'DELETE' }), onSuccess: refresh });
  const [name, setName] = useState('');
  const [url, setUrl] = useState('');
  const add = useMutation({ mutationFn: () => api('/feeds/rss', { method: 'POST', body: { name, url } }), onSuccess: () => { setName(''); setUrl(''); refresh(); } });
  return (
    <div className="grid-fluid">
      <div className="span-2">
        <Card title="Feed Health" bodyClass="p-0">
          {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : q.data.length === 0 ? <Empty title="No Feeds" /> : (
            <table className="tbl">
              <thead><tr><th>Feed</th><th>Status</th><th>Schedule</th><th>Last Run</th><th>Last Success</th><th>Items</th><th>Enabled</th><th /></tr></thead>
              <tbody>
                {q.data.map((f) => (
                  <tr key={f.id}>
                    <td><span className="font-medium">{f.name}</span><div className="text-xs text-muted">{titleCase(f.kind)}</div></td>
                    <td><StatusDot status={f.status} />{titleCase(f.status)}{f.lastError ? <div className="text-xs max-w-[260px] truncate" style={{ color: 'var(--sev-critical)' }} title={f.lastError}>{f.lastError}</div> : null}</td>
                    <td className="whitespace-nowrap font-mono text-xs">{f.schedule}</td>
                    <td className="whitespace-nowrap">{fmtDateTime(f.lastRunAt)}</td>
                    <td className="whitespace-nowrap">{fmtDateTime(f.lastSuccessAt)}</td>
                    <td className="tabular-nums">{f.itemsLastRun ?? ''}</td>
                    <td><input type="checkbox" aria-label={`Enable ${f.name}`} checked={f.enabled} onChange={() => toggle.mutate(f)} /></td>
                    <td className="text-right whitespace-nowrap">
                      <button className="btn btn-sm" disabled={run.isPending} onClick={() => run.mutate(f.id)}>Run Now</button>
                      {f.kind === 'rss' ? <>{' '}<button className="btn btn-sm btn-danger" onClick={() => { if (window.confirm(`Remove ${f.name}?`)) del.mutate(f.id); }}>Remove</button></> : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <Err e={run.error ?? toggle.error ?? del.error} />
        </Card>
      </div>
      <Card title="Add RSS Source">
        <form className="flex flex-col gap-2" onSubmit={(e) => { e.preventDefault(); add.mutate(); }}>
          <Field label="Name"><input value={name} onChange={(e) => setName(e.target.value)} required /></Field>
          <Field label="Feed URL"><input type="url" value={url} onChange={(e) => setUrl(e.target.value)} required placeholder="https://example.org/feed.xml" /></Field>
          <div><button className="btn btn-primary" type="submit" disabled={add.isPending}>Add Source</button></div>
          <Err e={add.error} />
        </form>
      </Card>
    </div>
  );
}

/* ---------- SLA ---------- */
function SlaTab() {
  const s = useSession();
  const refresh = useRefresh('sla');
  const q = useQuery({ queryKey: ['sla', s.tenantId], queryFn: () => api<SevCounts>('/sla-targets') });
  const rem = useQuery({ queryKey: ['remediation', s.tenantId], queryFn: () => api<Remediation>('/metrics/remediation') });
  const [v, setV] = useState<Record<string, string>>({});
  useEffect(() => {
    if (q.data) setV({ critical: String(q.data.critical), high: String(q.data.high), medium: String(q.data.medium), low: String(q.data.low) });
  }, [q.data]);
  const save = useMutation({
    mutationFn: () => api('/sla-targets', { method: 'PUT', body: { critical: Number(v.critical), high: Number(v.high), medium: Number(v.medium), low: Number(v.low), tenantId: s.tenantId ?? undefined } }),
    onSuccess: refresh,
  });
  return (
    <div className="grid-fluid">
      <Card title="SLA Targets In Days" actions={<span className="text-xs text-muted">{s.tenantId ? 'Tenant Override' : 'Global Default'}</span>}>
        {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : (
          <form className="flex flex-col gap-2" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
            {(['critical', 'high', 'medium', 'low'] as const).map((k) => (
              <Field key={k} label={titleCase(k)}><input type="number" min={1} value={v[k] ?? ''} onChange={(e) => setV({ ...v, [k]: e.target.value })} /></Field>
            ))}
            <div className="flex items-center gap-2"><button className="btn btn-primary" type="submit" disabled={save.isPending}>Save Targets</button>{save.isSuccess ? <span className="text-sm text-muted">Saved</span> : null}</div>
            <Err e={save.error} />
          </form>
        )}
      </Card>
      <Card title="Remediation Performance" bodyClass="p-0">
        {rem.isPending ? <Spinner /> : rem.isError ? <ErrorBox error={rem.error} /> : (
          <table className="tbl">
            <thead><tr><th>Severity</th><th>MTTR (Days)</th><th>Within SLA</th><th>Overdue</th></tr></thead>
            <tbody>
              {(['critical', 'high', 'medium', 'low'] as const).map((k) => (
                <tr key={k}><td>{titleCase(k)}</td><td className="tabular-nums">{rem.data.mttr[k]?.toFixed?.(1) ?? ''}</td><td className="tabular-nums">{rem.data.slaCompliance[k] ?? ''}%</td><td className="tabular-nums">{rem.data.overdue[k] ?? 0}</td></tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  );
}

/* ---------- Audit ---------- */
function AuditTab() {
  const [actor, setActor] = useState('');
  const [action, setAction] = useState('');
  const dA = useDebounced(actor, 300);
  const dB = useDebounced(action, 300);
  const [page, setPage] = useState(1);
  const q = useQuery({ queryKey: ['audit', dA, dB, page], queryFn: () => api<Paginated<AuditEntry>>('/audit', { query: { actor: dA || undefined, action: dB || undefined, page, pageSize: 50 } }), placeholderData: keepPreviousData });
  return (
    <Card title="Audit Log" actions={<a className="btn btn-sm" href={downloadUrl('/export/audit.csv', { actor: dA || undefined, action: dB || undefined })}>Export CSV</a>} bodyClass="p-0">
      <div className="flex gap-2 p-2 border-b border-line">
        <input aria-label="Actor" placeholder="Actor" value={actor} onChange={(e) => { setActor(e.target.value); setPage(1); }} />
        <input aria-label="Action" placeholder="Action" value={action} onChange={(e) => { setAction(e.target.value); setPage(1); }} />
      </div>
      {q.isPending ? <Spinner /> : q.isError ? <ErrorBox error={q.error} /> : q.data.items.length === 0 ? <Empty title="No Audit Entries" /> : (
        <>
          <table className="tbl">
            <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Details</th><th>Address</th></tr></thead>
            <tbody>
              {q.data.items.map((a) => (
                <tr key={a.id}><td className="whitespace-nowrap">{fmtDateTime(a.at)}</td><td>{a.actor ?? 'System'}</td><td>{a.action}</td><td>{a.targetType ?? ''} {a.targetId ?? ''}</td>
                  <td className="max-w-[360px] truncate text-xs text-muted" title={a.details == null ? '' : typeof a.details === 'string' ? a.details : JSON.stringify(a.details)}>{a.details == null ? '' : typeof a.details === 'string' ? a.details : JSON.stringify(a.details)}</td><td>{a.ip ?? ''}</td></tr>
              ))}
            </tbody>
          </table>
          <Pagination page={q.data.page} pageSize={q.data.pageSize} total={q.data.total} onPage={setPage} />
        </>
      )}
    </Card>
  );
}

export function SettingsPage() {
  const s = useSession();
  const [sp, setSp] = useSearchParams();
  const all = [
    { id: 'users', label: 'Users', admin: true },
    { id: 'tenants', label: 'Tenants', admin: true },
    { id: 'api-keys', label: 'API Keys', admin: false },
    { id: 'integrations', label: 'Integrations', admin: true },
    { id: 'notifications', label: 'Notifications', admin: true },
    { id: 'feeds', label: 'Feeds', admin: false },
    { id: 'sla', label: 'SLA Targets', admin: false },
    { id: 'audit', label: 'Audit Log', admin: true },
  ];
  const tabs = all.filter((t) => s.isAdmin || !t.admin);
  const cur = tabs.find((t) => t.id === sp.get('tab'))?.id ?? tabs[0].id;
  return (
    <div>
      <PageHeader title="Settings" />
      <Tabs tabs={tabs} value={cur} onChange={(id) => setSp({ tab: id })} />
      {cur === 'users' ? <UsersTab /> : null}
      {cur === 'tenants' ? <TenantsTab /> : null}
      {cur === 'api-keys' ? <ApiKeysTab /> : null}
      {cur === 'integrations' ? <IntegrationsTab /> : null}
      {cur === 'notifications' ? <NotificationsTab /> : null}
      {cur === 'feeds' ? <FeedsTab /> : null}
      {cur === 'sla' ? <SlaTab /> : null}
      {cur === 'audit' ? <AuditTab /> : null}
    </div>
  );
}
