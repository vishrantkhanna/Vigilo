// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import {
  pgTable, pgEnum, uuid, text, integer, boolean, timestamp, date, real, jsonb, bigserial, primaryKey, index, uniqueIndex, doublePrecision,
} from 'drizzle-orm/pg-core';
import { sql } from 'drizzle-orm';

export const roleEnum = pgEnum('role', ['admin', 'analyst', 'viewer', 'tenant_viewer']);
export const severityEnum = pgEnum('severity', ['critical', 'high', 'medium', 'low', 'info']);
export const findingStatusEnum = pgEnum('finding_status', ['new', 'open', 'reopened', 'fixed', 'risk_accepted']);
export const assetTypeEnum = pgEnum('asset_type', ['server', 'workstation', 'network', 'cloud', 'container', 'application', 'other']);

const ts = (name: string) => timestamp(name, { withTimezone: true });
const created = () => ts('created_at').notNull().defaultNow();

export const tenants = pgTable('tenants', {
  id: uuid('id').primaryKey().defaultRandom(),
  name: text('name').notNull(),
  slug: text('slug').notNull().unique(),
  domain: text('domain'),
  createdAt: created(),
});

export const users = pgTable('users', {
  id: uuid('id').primaryKey().defaultRandom(),
  email: text('email').notNull().unique(),
  name: text('name').notNull(),
  passwordHash: text('password_hash'),
  role: roleEnum('role').notNull().default('viewer'),
  /** null = MSP-level user who can see every tenant (admin/analyst/viewer). tenant_viewer must have one. */
  tenantId: uuid('tenant_id').references(() => tenants.id, { onDelete: 'cascade' }),
  totpSecret: text('totp_secret'),
  totpEnabled: boolean('totp_enabled').notNull().default(false),
  oidcSubject: text('oidc_subject').unique(),
  disabled: boolean('disabled').notNull().default(false),
  lastLoginAt: ts('last_login_at'),
  createdAt: created(),
});

export const sessions = pgTable('sessions', {
  id: text('id').primaryKey(), // sha256 of the cookie token
  userId: uuid('user_id').notNull().references(() => users.id, { onDelete: 'cascade' }),
  mfaPending: boolean('mfa_pending').notNull().default(false),
  expiresAt: ts('expires_at').notNull(),
  createdAt: created(),
});

export const apiKeys = pgTable('api_keys', {
  id: uuid('id').primaryKey().defaultRandom(),
  name: text('name').notNull(),
  prefix: text('prefix').notNull(), // first 12 chars, shown in UI
  keyHash: text('key_hash').notNull().unique(), // sha256
  userId: uuid('user_id').notNull().references(() => users.id, { onDelete: 'cascade' }),
  /** Scopes: 'read', 'write', 'import', 'admin'. */
  scopes: text('scopes').array().notNull().default(sql`'{read}'::text[]`),
  lastUsedAt: ts('last_used_at'),
  expiresAt: ts('expires_at'),
  revoked: boolean('revoked').notNull().default(false),
  createdAt: created(),
});

export const sites = pgTable('sites', {
  id: uuid('id').primaryKey().defaultRandom(),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.id, { onDelete: 'cascade' }),
  name: text('name').notNull(),
  city: text('city'),
  country: text('country'),
  lat: doublePrecision('lat'),
  lon: doublePrecision('lon'),
});

export const businessServices = pgTable('business_services', {
  id: uuid('id').primaryKey().defaultRandom(),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.id, { onDelete: 'cascade' }),
  name: text('name').notNull(),
  owner: text('owner'),
  description: text('description'),
});

export const assets = pgTable('assets', {
  id: uuid('id').primaryKey().defaultRandom(),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.id, { onDelete: 'cascade' }),
  hostname: text('hostname'),
  fqdn: text('fqdn'),
  ips: text('ips').array().notNull().default(sql`'{}'::text[]`),
  macs: text('macs').array().notNull().default(sql`'{}'::text[]`),
  cloudId: text('cloud_id'),
  os: text('os'),
  type: assetTypeEnum('type').notNull().default('server'),
  criticality: integer('criticality').notNull().default(3),
  internetFacing: boolean('internet_facing').notNull().default(false),
  owner: text('owner'),
  businessServiceId: uuid('business_service_id').references(() => businessServices.id, { onDelete: 'set null' }),
  siteId: uuid('site_id').references(() => sites.id, { onDelete: 'set null' }),
  tags: text('tags').array().notNull().default(sql`'{}'::text[]`),
  endOfSupport: date('end_of_support'),
  sources: text('sources').array().notNull().default(sql`'{}'::text[]`),
  firstSeen: ts('first_seen').notNull().defaultNow(),
  lastSeen: ts('last_seen').notNull().defaultNow(),
}, (t) => [index('assets_tenant_idx').on(t.tenantId), index('assets_hostname_idx').on(t.hostname)]);

/** Saved-query asset groups. query is an AssetQuery (see services/assetQuery.ts). */
export const assetGroups = pgTable('asset_groups', {
  id: uuid('id').primaryKey().defaultRandom(),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.id, { onDelete: 'cascade' }),
  name: text('name').notNull(),
  description: text('description'),
  query: jsonb('query').notNull(),
  createdAt: created(),
});

/** Global vulnerability knowledge (not tenant scoped). id is a CVE or "<scanner>:<pluginId>". */
export const vulnerabilities = pgTable('vulnerabilities', {
  id: text('id').primaryKey(),
  title: text('title'),
  description: text('description'),
  cvss3: real('cvss3'),
  cvss3Vector: text('cvss3_vector'),
  cvss4: real('cvss4'),
  cvss4Vector: text('cvss4_vector'),
  epss: real('epss'),
  epssPercentile: real('epss_percentile'),
  kev: boolean('kev').notNull().default(false),
  kevDateAdded: date('kev_date_added'),
  kevDueDate: date('kev_due_date'),
  kevRansomware: boolean('kev_ransomware').notNull().default(false),
  exploitAvailable: boolean('exploit_available').notNull().default(false),
  exploitRefs: text('exploit_refs').array().notNull().default(sql`'{}'::text[]`),
  cwes: text('cwes').array().notNull().default(sql`'{}'::text[]`),
  references: text('references').array().notNull().default(sql`'{}'::text[]`),
  vendor: text('vendor'),
  product: text('product'),
  inNews: boolean('in_news').notNull().default(false),
  publishedAt: ts('published_at'),
  modifiedAt: ts('modified_at'),
  sources: text('sources').array().notNull().default(sql`'{}'::text[]`),
  updatedAt: ts('updated_at').notNull().defaultNow(),
}, (t) => [index('vulns_kev_idx').on(t.kev), index('vulns_published_idx').on(t.publishedAt)]);

export const remediationProjects = pgTable('remediation_projects', {
  id: uuid('id').primaryKey().defaultRandom(),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.id, { onDelete: 'cascade' }),
  name: text('name').notNull(),
  description: text('description'),
  owner: text('owner'),
  dueDate: date('due_date'),
  status: text('status').notNull().default('active'), // active | done | cancelled
  createdAt: created(),
});

export const findings = pgTable('findings', {
  id: uuid('id').primaryKey().defaultRandom(),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.id, { onDelete: 'cascade' }),
  assetId: uuid('asset_id').notNull().references(() => assets.id, { onDelete: 'cascade' }),
  vulnId: text('vuln_id').notNull().references(() => vulnerabilities.id),
  cves: text('cves').array().notNull().default(sql`'{}'::text[]`),
  dedupKey: text('dedup_key').notNull(),
  title: text('title').notNull(),
  severity: severityEnum('severity').notNull(),
  scanner: text('scanner').notNull(),
  pluginId: text('plugin_id'),
  port: integer('port'),
  protocol: text('protocol'),
  component: text('component'),
  installedVersion: text('installed_version'),
  fixedVersion: text('fixed_version'),
  fixKey: text('fix_key').notNull(),
  fixDescription: text('fix_description'),
  evidence: text('evidence'),
  status: findingStatusEnum('status').notNull().default('new'),
  riskScore: integer('risk_score').notNull().default(0),
  riskBreakdown: jsonb('risk_breakdown'),
  firstSeen: ts('first_seen').notNull().defaultNow(),
  lastSeen: ts('last_seen').notNull().defaultNow(),
  fixedAt: ts('fixed_at'),
  reopenedCount: integer('reopened_count').notNull().default(0),
  dueDate: date('due_date'),
  projectId: uuid('project_id').references(() => remediationProjects.id, { onDelete: 'set null' }),
  owner: text('owner'),
}, (t) => [
  uniqueIndex('findings_dedup_idx').on(t.tenantId, t.dedupKey),
  index('findings_tenant_status_idx').on(t.tenantId, t.status),
  index('findings_asset_idx').on(t.assetId),
  index('findings_vuln_idx').on(t.vulnId),
  index('findings_fix_idx').on(t.fixKey),
]);

export const scans = pgTable('scans', {
  id: uuid('id').primaryKey().defaultRandom(),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.id, { onDelete: 'cascade' }),
  format: text('format').notNull(),
  scanner: text('scanner').notNull(),
  filename: text('filename'),
  importedBy: uuid('imported_by').references(() => users.id, { onDelete: 'set null' }),
  importedAt: ts('imported_at').notNull().defaultNow(),
  /** { assets, findings, new, reopened, existing, fixed, warnings: string[] } */
  stats: jsonb('stats').notNull().default({}),
  status: text('status').notNull().default('done'), // done | failed
});

export const scanFindings = pgTable('scan_findings', {
  scanId: uuid('scan_id').notNull().references(() => scans.id, { onDelete: 'cascade' }),
  findingId: uuid('finding_id').notNull().references(() => findings.id, { onDelete: 'cascade' }),
  change: text('change').notNull(), // new | existing | reopened | fixed
}, (t) => [primaryKey({ columns: [t.scanId, t.findingId] })]);

export const riskAcceptances = pgTable('risk_acceptances', {
  id: uuid('id').primaryKey().defaultRandom(),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.id, { onDelete: 'cascade' }),
  findingIds: uuid('finding_ids').array().notNull(),
  reason: text('reason').notNull(),
  requestedBy: uuid('requested_by').references(() => users.id, { onDelete: 'set null' }),
  approverId: uuid('approver_id').references(() => users.id, { onDelete: 'set null' }),
  expiresAt: ts('expires_at').notNull(),
  status: text('status').notNull().default('active'), // active | expired | revoked
  createdAt: created(),
});

/** Remediation targets in days. tenantId null = global default. */
export const slaTargets = pgTable('sla_targets', {
  id: uuid('id').primaryKey().defaultRandom(),
  tenantId: uuid('tenant_id').references(() => tenants.id, { onDelete: 'cascade' }),
  severity: severityEnum('severity').notNull(),
  days: integer('days').notNull(),
});

export const integrations = pgTable('integrations', {
  id: uuid('id').primaryKey().defaultRandom(),
  tenantId: uuid('tenant_id').references(() => tenants.id, { onDelete: 'cascade' }),
  type: text('type').notNull(), // jira | servicenow | github
  name: text('name').notNull(),
  config: jsonb('config').notNull().default({}),
  /** Shared secret used to verify inbound sync webhooks. */
  inboundSecret: text('inbound_secret'),
  enabled: boolean('enabled').notNull().default(true),
  createdAt: created(),
});

export const tickets = pgTable('tickets', {
  id: uuid('id').primaryKey().defaultRandom(),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.id, { onDelete: 'cascade' }),
  integrationId: uuid('integration_id').notNull().references(() => integrations.id, { onDelete: 'cascade' }),
  externalId: text('external_id').notNull(),
  url: text('url'),
  title: text('title').notNull(),
  status: text('status').notNull().default('open'),
  findingIds: uuid('finding_ids').array().notNull().default(sql`'{}'::uuid[]`),
  fixKey: text('fix_key'),
  projectId: uuid('project_id').references(() => remediationProjects.id, { onDelete: 'set null' }),
  lastSyncedAt: ts('last_synced_at'),
  createdAt: created(),
});

export const notificationChannels = pgTable('notification_channels', {
  id: uuid('id').primaryKey().defaultRandom(),
  tenantId: uuid('tenant_id').references(() => tenants.id, { onDelete: 'cascade' }),
  type: text('type').notNull(), // email | slack | teams | webhook
  name: text('name').notNull(),
  config: jsonb('config').notNull().default({}),
  /** Events: import.completed, finding.kev, finding.new_critical, acceptance.expired, sla.breached, feed.failed */
  events: text('events').array().notNull().default(sql`'{}'::text[]`),
  enabled: boolean('enabled').notNull().default(true),
  createdAt: created(),
});

export const feeds = pgTable('feeds', {
  id: text('id').primaryKey(), // nvd | cvelist | kev | epss | osv | ghsa | rss:<slug>
  name: text('name').notNull(),
  kind: text('kind').notNull(), // builtin | rss
  url: text('url'),
  /** cron expression used by pg-boss schedule */
  schedule: text('schedule').notNull(),
  enabled: boolean('enabled').notNull().default(true),
  status: text('status').notNull().default('never'), // never | ok | error | running
  lastRunAt: ts('last_run_at'),
  lastSuccessAt: ts('last_success_at'),
  lastError: text('last_error'),
  itemsLastRun: integer('items_last_run').notNull().default(0),
  cursor: jsonb('cursor'),
});

export const newsItems = pgTable('news_items', {
  id: uuid('id').primaryKey().defaultRandom(),
  feedId: text('feed_id').notNull().references(() => feeds.id, { onDelete: 'cascade' }),
  title: text('title').notNull(),
  url: text('url').notNull(),
  publishedAt: ts('published_at'),
  cves: text('cves').array().notNull().default(sql`'{}'::text[]`),
}, (t) => [uniqueIndex('news_url_idx').on(t.url)]);

export const auditLog = pgTable('audit_log', {
  id: bigserial('id', { mode: 'number' }).primaryKey(),
  at: ts('at').notNull().defaultNow(),
  tenantId: uuid('tenant_id'),
  userId: uuid('user_id'),
  actor: text('actor').notNull(), // email, "api-key:<prefix>" or "system"
  action: text('action').notNull(), // e.g. finding.update, import.create, auth.login
  targetType: text('target_type'),
  targetId: text('target_id'),
  details: jsonb('details'),
  ip: text('ip'),
}, (t) => [index('audit_at_idx').on(t.at)]);

/** Daily snapshot for trends. */
export const exposureHistory = pgTable('exposure_history', {
  tenantId: uuid('tenant_id').notNull().references(() => tenants.id, { onDelete: 'cascade' }),
  day: date('day').notNull(),
  score: integer('score').notNull(),
  grade: text('grade').notNull(),
  /** { critical, high, medium, low, kev, open, newCount, fixedCount } */
  counts: jsonb('counts').notNull(),
}, (t) => [primaryKey({ columns: [t.tenantId, t.day] })]);

export const settings = pgTable('settings', {
  key: text('key').primaryKey(),
  value: jsonb('value').notNull(),
});
