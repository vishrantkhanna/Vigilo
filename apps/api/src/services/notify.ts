// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { and, eq, isNull, or, sql } from 'drizzle-orm';
import nodemailer from 'nodemailer';
import { db, schema } from '../db/index.js';
import { config } from '../config.js';
import { assertPublicUrl } from './auth/ssrf.js';
import { signBody } from './auth/hmac.js';

export type NotifyEvent = 'import.completed' | 'finding.kev' | 'finding.new_critical' | 'acceptance.expired' | 'sla.breached' | 'feed.failed';
export const NOTIFY_EVENTS: NotifyEvent[] = ['import.completed', 'finding.kev', 'finding.new_critical', 'acceptance.expired', 'sla.breached', 'feed.failed'];

type Channel = typeof schema.notificationChannels.$inferSelect;

const TITLES: Record<NotifyEvent | 'test', string> = {
  'import.completed': 'Import Completed',
  'finding.kev': 'Known Exploited Vulnerability Found',
  'finding.new_critical': 'New Critical Finding',
  'acceptance.expired': 'Risk Acceptance Expired',
  'sla.breached': 'SLA Breached',
  'feed.failed': 'Intelligence Feed Failed',
  test: 'Test Notification',
};

export function eventTitle(event: string): string { return (TITLES as Record<string, string>)[event] ?? event; }

export function summarize(event: string, payload: Record<string, unknown>): string {
  const parts = Object.entries(payload).filter(([, v]) => v == null || ['string', 'number', 'boolean'].includes(typeof v))
    .map(([k, v]) => `${k}: ${v}`);
  return `${eventTitle(event)}${parts.length ? ' | ' + parts.join(', ') : ''}`;
}

async function post(url: string, body: string, headers: Record<string, string> = {}): Promise<void> {
  await assertPublicUrl(url);
  const res = await fetch(url, {
    method: 'POST', body, redirect: 'manual',
    headers: { 'content-type': 'application/json', 'user-agent': 'VIGILO', ...headers },
    signal: AbortSignal.timeout(10_000),
  });
  if (res.status >= 300) throw new Error(`HTTP ${res.status}`);
}

export function slackPayload(event: string, payload: Record<string, unknown>) {
  const fields = Object.entries(payload).filter(([, v]) => ['string', 'number', 'boolean'].includes(typeof v))
    .slice(0, 10).map(([k, v]) => ({ type: 'mrkdwn', text: `*${k}*\n${String(v)}` }));
  return {
    text: summarize(event, payload),
    blocks: [
      { type: 'header', text: { type: 'plain_text', text: eventTitle(event) } },
      ...(fields.length ? [{ type: 'section', fields }] : []),
      { type: 'context', elements: [{ type: 'mrkdwn', text: 'VIGILO' }] },
    ],
  };
}

export function teamsPayload(event: string, payload: Record<string, unknown>) {
  return {
    '@type': 'MessageCard', '@context': 'http://schema.org/extensions', themeColor: '0F766E',
    summary: eventTitle(event), title: eventTitle(event),
    sections: [{ facts: Object.entries(payload).filter(([, v]) => ['string', 'number', 'boolean'].includes(typeof v)).slice(0, 10).map(([name, value]) => ({ name, value: String(value) })) }],
  };
}

export async function deliver(ch: Pick<Channel, 'type' | 'config'>, event: string, tenantId: string | null, payload: Record<string, unknown>): Promise<void> {
  const cfg = (ch.config ?? {}) as Record<string, unknown>;
  switch (ch.type) {
    case 'slack': await post(String(cfg.webhookUrl), JSON.stringify(slackPayload(event, payload))); break;
    case 'teams': await post(String(cfg.webhookUrl), JSON.stringify(teamsPayload(event, payload))); break;
    case 'webhook': {
      const body = JSON.stringify({ event, tenantId, at: new Date().toISOString(), payload });
      const headers: Record<string, string> = {};
      if (typeof cfg.secret === 'string' && cfg.secret) headers['X-VIGILO-Signature'] = signBody(cfg.secret, body);
      await post(String(cfg.url), body, headers);
      break;
    }
    case 'email': {
      if (!config.smtp.url) throw new Error('SMTP_URL is not configured');
      const to = Array.isArray(cfg.to) ? (cfg.to as string[]) : [];
      if (!to.length) throw new Error('No recipients');
      const tr = nodemailer.createTransport(config.smtp.url, { connectionTimeout: 10_000, socketTimeout: 10_000 } as never);
      await tr.sendMail({ from: config.smtp.from, to, subject: `[VIGILO] ${eventTitle(event)}`, text: summarize(event, payload) + '\n\n' + JSON.stringify(payload, null, 2) });
      break;
    }
    default: throw new Error(`Unknown channel type ${ch.type}`);
  }
}

/** Fan out an event to matching notification channels (tenant channels plus global ones). Never throws. */
export async function emit(event: NotifyEvent, tenantId: string | null, payload: Record<string, unknown>): Promise<void> {
  try {
    const chans = await db.select().from(schema.notificationChannels).where(and(
      eq(schema.notificationChannels.enabled, true),
      sql`${event} = any(${schema.notificationChannels.events})`,
      tenantId ? or(isNull(schema.notificationChannels.tenantId), eq(schema.notificationChannels.tenantId, tenantId)) : isNull(schema.notificationChannels.tenantId),
    ));
    await Promise.all(chans.map(async (ch) => {
      try { await deliver(ch, event, tenantId, payload); }
      catch (e) { console.error(`[notify] channel ${ch.name} failed: ${(e as Error).message}`); }
    }));
  } catch (e) { console.error(`[notify] emit failed: ${(e as Error).message}`); }
}
