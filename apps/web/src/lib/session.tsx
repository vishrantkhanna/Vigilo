// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react';
import { useQuery } from '@tanstack/react-query';
import { api, setApiTenant } from './api.js';
import type { AuthConfig, Me, Role, Tenant, User } from './types.js';

const TENANT_KEY = 'vigilo.tenant';

function readTenant(): string | null {
  try {
    return localStorage.getItem(TENANT_KEY);
  } catch {
    return null;
  }
}

interface Session {
  user: User;
  tenants: Tenant[];
  /** Selected tenant for MSP users, null means All Tenants. */
  tenantId: string | null;
  setTenantId: (id: string | null) => void;
  config: AuthConfig;
  canWrite: boolean;
  isAdmin: boolean;
  /** MSP users have no tenant of their own. */
  isMsp: boolean;
  refresh: () => void;
}

const SessionCtx = createContext<Session | null>(null);

export function useConfig() {
  return useQuery({
    queryKey: ['auth-config'],
    queryFn: () => api<AuthConfig>('/auth/config', { noRedirect: true }),
    staleTime: 5 * 60_000,
  });
}

export function SessionProvider({ children }: { children: ReactNode }) {
  const me = useQuery({ queryKey: ['me'], queryFn: () => api<Me>('/auth/me'), retry: false, staleTime: 60_000 });
  const config = useConfig();
  const [picked, setPicked] = useState<string | null>(readTenant);

  const setTenantId = useCallback((id: string | null) => {
    setPicked(id);
    try {
      if (id) localStorage.setItem(TENANT_KEY, id);
      else localStorage.removeItem(TENANT_KEY);
    } catch {
      /* storage unavailable */
    }
  }, []);

  const data = me.data;
  const effective = data ? (data.user.tenantId ? data.user.tenantId : data.tenants.some((t) => t.id === picked) ? picked : null) : null;
  setApiTenant(effective);

  const refetch = me.refetch;
  const refresh = useCallback(() => void refetch(), [refetch]);

  const value = useMemo<Session | null>(() => {
    if (!data) return null;
    const role: Role = data.user.role;
    return {
      user: data.user,
      tenants: data.tenants,
      tenantId: effective,
      setTenantId,
      config: config.data ?? { oidcEnabled: false, aiEnabled: false, version: '' },
      canWrite: role === 'admin' || role === 'analyst',
      isAdmin: role === 'admin',
      isMsp: data.user.tenantId === null,
      refresh,
    };
  }, [data, effective, setTenantId, config.data, refresh]);

  if (me.isPending) return <div className="p-8 text-muted">Loading...</div>;
  if (!value) {
    return (
      <div className="p-8 text-muted">
        {me.isError ? "Unable To Reach The Server. " : "Redirecting To Sign In..."}
        {me.isError ? <button className="btn btn-sm" onClick={() => void me.refetch()}>Retry</button> : null}
      </div>
    );
  }
  return <SessionCtx.Provider value={value}>{children}</SessionCtx.Provider>;
}

export function useSession(): Session {
  const s = useContext(SessionCtx);
  if (!s) throw new Error('No session');
  return s;
}
