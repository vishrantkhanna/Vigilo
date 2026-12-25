// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { describe, expect, it } from 'vitest';
import { parseInbound } from './inbound.js';
import { MASK, isClosedStatus, maskConfig, mergeConfig, toAdf } from './providers.js';
import { buildTicketBody } from './service.js';
import { slackPayload, teamsPayload } from '../notify.js';

describe('inbound webhook parsing', () => {
  it('handles Jira', () => {
    expect(parseInbound('jira', { issue: { key: 'SEC-1', fields: { status: { name: 'Done' } } } })).toEqual({ externalId: 'SEC-1', status: 'Done', closed: true });
    expect(parseInbound('jira', { issue: { key: 'SEC-2', fields: { status: { name: 'In Progress' } } } })!.closed).toBe(false);
  });
  it('handles GitHub and ServiceNow', () => {
    expect(parseInbound('github', { action: 'closed', issue: { number: 7, state: 'closed' } })).toEqual({ externalId: '7', status: 'closed', closed: true });
    expect(parseInbound('github', { action: 'reopened', issue: { number: 7, state: 'open' } })!.closed).toBe(false);
    expect(parseInbound('servicenow', { sys_id: 'abc', state: '6' })).toEqual({ externalId: 'abc', status: 'resolved', closed: true });
    expect(parseInbound('servicenow', { sys_id: 'abc', state: '2' })!.closed).toBe(false);
  });
  it('handles generic payloads and rejects empty ones', () => {
    expect(parseInbound('jira', { externalId: 'X', status: 'resolved' })!.closed).toBe(true);
    expect(parseInbound('jira', {})).toBeNull();
  });
  it('classifies statuses', () => { for (const s of ['Closed', 'resolved', 'DONE']) expect(isClosedStatus(s)).toBe(true); expect(isClosedStatus('open')).toBe(false); });
});

describe('integration secrets', () => {
  it('masks and keeps stored secrets on update', () => {
    const stored = { baseUrl: 'https://x.example', apiToken: 'tok', email: 'a@x.example' };
    expect(maskConfig(stored)).toEqual({ baseUrl: 'https://x.example', apiToken: MASK, email: 'a@x.example' });
    expect(mergeConfig(stored, { baseUrl: 'https://y.example', apiToken: MASK }).apiToken).toBe('tok');
    expect(mergeConfig(stored, { apiToken: 'new' }).apiToken).toBe('new');
  });
  it('builds ADF', () => {
    const a = toAdf('Intro\n- one\n- two') as { content: { type: string }[] };
    expect(a.content.map((c) => c.type)).toEqual(['paragraph', 'bulletList']);
  });
  it('lists findings in the ticket body', () => {
    const b = buildTicketBody([{ id: '1', tenantId: 't', assetName: 'web-01.example', hostname: null, vulnId: 'CVE-2024-3400', title: 'x', severity: 'critical', riskScore: 91, fixDescription: 'Upgrade PAN-OS to 11.1.2', fixedVersion: null, component: null, fixKey: 'k' }]);
    expect(b.description).toContain('web-01.example | CVE-2024-3400 | risk 91');
    expect(b.description).toContain('Upgrade PAN-OS');
    expect(b.title).toContain('CVE-2024-3400');
  });
});

describe('notification payloads', () => {
  it('builds Slack blocks and a Teams card', () => {
    const s = slackPayload('feed.failed', { feed: 'NVD', error: 'HTTP 503' });
    expect(s.blocks[0]).toMatchObject({ type: 'header' });
    const t = teamsPayload('sla.breached', { newlyOverdue: 3 });
    expect(t['@type']).toBe('MessageCard');
  });
});
