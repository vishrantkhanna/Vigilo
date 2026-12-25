// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
export const API_BASE = '/api/v1';

let currentTenant: string | null = null;
export function setApiTenant(id: string | null): void {
  currentTenant = id;
}
export function getApiTenant(): string | null {
  return currentTenant;
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export type Params = Record<string, string | number | boolean | null | undefined | string[]>;

export function qs(params?: Params): string {
  if (!params) return '';
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === '') continue;
    if (Array.isArray(v)) {
      if (v.length) sp.set(k, v.join(','));
    } else sp.set(k, String(v));
  }
  const s = sp.toString();
  return s ? `?${s}` : '';
}

/** Link to an API download (CSV, PDF). The browser cannot send headers, so the tenant goes in the query. */
export function downloadUrl(path: string, params?: Params): string {
  const p: Params = { ...(params ?? {}) };
  if (currentTenant && !p.tenantId) p.tenantId = currentTenant;
  return `${API_BASE}${path}${qs(p)}`;
}

interface Opts {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: unknown;
  form?: FormData;
  query?: Params;
  noRedirect?: boolean;
}

export async function api<T>(path: string, opts: Opts = {}): Promise<T> {
  const method = opts.method ?? 'GET';
  const headers: Record<string, string> = {};
  if (method !== 'GET') headers['X-VIGILO-Csrf'] = '1';
  if (currentTenant) headers['X-Tenant-Id'] = currentTenant;
  let body: BodyInit | undefined;
  if (opts.form) body = opts.form;
  else if (opts.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(opts.body);
  }
  const res = await fetch(`${API_BASE}${path}${qs(opts.query)}`, { method, headers, body, credentials: 'include' });
  if (res.status === 401 && !opts.noRedirect) {
    if (!window.location.pathname.startsWith('/login')) window.location.assign('/login');
  }
  const text = await res.text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
  }
  if (!res.ok) {
    const msg = data && typeof data === 'object' && 'error' in data ? String((data as { error: unknown }).error) : `Request failed (${res.status})`;
    throw new ApiError(res.status, msg);
  }
  return data as T;
}
