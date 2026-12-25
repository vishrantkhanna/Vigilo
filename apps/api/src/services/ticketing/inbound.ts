// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { isClosedStatus, serviceNowState } from './providers.js';

export interface InboundEvent { externalId: string; status: string; closed: boolean; }

/** Normalises Jira, ServiceNow, GitHub and generic status webhooks. Returns null when nothing usable is present. */
export function parseInbound(type: string, body: unknown): InboundEvent | null {
  const b = (body ?? {}) as Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
  let externalId: string | undefined; let status: string | undefined;
  if (type === 'jira' && b.issue) {
    externalId = b.issue.key; status = b.issue.fields?.status?.name;
    if (b.issue.fields?.status?.statusCategory?.key === 'done') status = 'done';
  } else if (type === 'github' && b.issue) {
    externalId = b.issue.number != null ? String(b.issue.number) : undefined;
    status = b.action === 'closed' ? 'closed' : b.action === 'reopened' ? 'open' : b.issue.state;
  } else if (type === 'servicenow') {
    externalId = b.sys_id ?? b.externalId; status = b.state != null ? serviceNowState(b.state) : b.status;
  }
  externalId ??= b.externalId != null ? String(b.externalId) : undefined;
  status ??= typeof b.status === 'string' ? b.status : undefined;
  if (!externalId || !status) return null;
  return { externalId: String(externalId), status: String(status), closed: isClosedStatus(String(status)) };
}
