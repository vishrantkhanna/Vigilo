// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import type { Role } from '@vigilo/shared';

export interface AuthUser { id: string; email: string; name: string; role: Role; tenantId: string | null; }

export interface AuthContext {
  kind: 'session' | 'apikey';
  user: AuthUser;
  /** Effective scopes: read, write, import, admin. */
  scopes: Set<string>;
  apiKeyPrefix?: string;
}

declare module 'fastify' {
  interface FastifyRequest {
    auth?: AuthContext;
    /**
     * Tenant IDs this request may touch. null = every tenant (MSP user with no narrowing).
     * Honours the X-Tenant-Id header for MSP users. Always use this for data queries.
     */
    tenantIds(): string[] | null;
  }
  interface FastifyContextConfig { public?: boolean; }
}
