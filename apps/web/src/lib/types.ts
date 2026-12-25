// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
// Interfaces mirroring docs/architecture/api-contract.md

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type FindingStatus = 'new' | 'open' | 'reopened' | 'fixed' | 'risk_accepted';
export type Role = 'admin' | 'analyst' | 'viewer' | 'tenant_viewer';
export type Grade = 'A' | 'B' | 'C' | 'D' | 'F';

export interface Paginated<T> {
  items: T[];
  total: number;
  page: number;
  pageSize: number;
}

export interface RiskFactor {
  key: string;
  label: string;
  points: number;
  max: number;
  detail: string;
}
export interface Ssvc {
  exploitation: string;
  automatable: boolean;
  technicalImpact: string;
  mission: string;
  decision: string;
}
export interface RiskBreakdown {
  score: number;
  band: Severity;
  factors: RiskFactor[];
  ssvc: Ssvc;
}

export interface Tenant {
  id: string;
  name: string;
  slug: string;
  domain: string | null;
}
export interface User {
  id: string;
  email: string;
  name: string;
  role: Role;
  tenantId: string | null;
  totpEnabled: boolean;
}
export interface UserRow extends User {
  disabled: boolean;
  lastLoginAt: string | null;
}
export interface AuthConfig {
  oidcEnabled: boolean;
  aiEnabled: boolean;
  version: string;
}
export interface Me {
  user: User;
  tenants: Tenant[];
}

export interface AssetSummary {
  id: string;
  tenantId: string;
  tenantName: string;
  hostname: string;
  fqdn: string | null;
  ips: string[];
  os: string | null;
  type: string;
  criticality: number;
  internetFacing: boolean;
  owner: string | null;
  tags: string[];
  endOfSupport: string | null;
  businessService: string | null;
  site: string | null;
  openFindings: number;
  maxRisk: number;
  lastSeen: string;
}
export interface Asset extends AssetSummary {
  macs: string[];
  cloudId: string | null;
  sources: string[];
  firstSeen: string;
  businessServiceId: string | null;
  siteId: string | null;
  severityCounts: { critical: number; high: number; medium: number; low: number };
}

export interface FindingSummary {
  id: string;
  tenantId: string;
  tenantName: string;
  assetId: string;
  assetName: string;
  vulnId: string;
  cves: string[];
  title: string;
  severity: Severity;
  status: FindingStatus;
  riskScore: number;
  kev: boolean;
  epss: number | null;
  cvss: number | null;
  scanner: string;
  port: number | null;
  component: string | null;
  installedVersion: string | null;
  fixedVersion: string | null;
  fixKey: string | null;
  firstSeen: string;
  lastSeen: string;
  dueDate: string | null;
  overdue: boolean;
  projectId: string | null;
  owner: string | null;
}

export interface Vulnerability {
  id: string;
  title: string;
  description: string | null;
  cvss3: number | null;
  cvss3Vector: string | null;
  cvss4: number | null;
  cvss4Vector: string | null;
  epss: number | null;
  epssPercentile: number | null;
  kev: boolean;
  kevDateAdded: string | null;
  kevDueDate: string | null;
  kevRansomware: boolean;
  exploitAvailable: boolean;
  exploitRefs: string[];
  cwes: string[];
  references: string[];
  vendor: string | null;
  product: string | null;
  inNews: boolean;
  publishedAt: string | null;
  modifiedAt: string | null;
}

export interface AuditEntry {
  id: string;
  at: string;
  actor: string | null;
  action: string;
  targetType: string | null;
  targetId: string | null;
  details: unknown;
  ip: string | null;
}
export interface Ticket {
  id: string;
  integrationId: string;
  system: string;
  externalId: string;
  url: string | null;
  title: string;
  status: string;
  findingIds: string[];
  fixKey: string | null;
  projectId: string | null;
  lastSyncedAt: string | null;
}

export interface Finding extends FindingSummary {
  riskBreakdown: RiskBreakdown;
  description: string | null;
  evidence: string | null;
  fixDescription: string | null;
  protocol: string | null;
  pluginId: string | null;
  reopenedCount: number;
  fixedAt: string | null;
  asset: AssetSummary;
  vulnerability: Vulnerability | null;
  history: AuditEntry[];
  tickets: Ticket[];
}

export interface FixGroup {
  fixKey: string;
  description: string;
  findingCount: number;
  assetCount: number;
  riskRemoved: number;
  maxSeverity: Severity;
  kevCount: number;
  cves: string[];
  component: string | null;
  fixedVersion: string | null;
}

export interface Project {
  id: string;
  tenantId: string;
  name: string;
  description: string | null;
  owner: string | null;
  dueDate: string | null;
  status: string;
  findingCount: number;
  fixedCount: number;
  progress: number;
  createdAt: string;
}
export interface Acceptance {
  id: string;
  tenantId: string;
  findingIds: string[];
  reason: string;
  requestedBy: { id: string; name: string } | null;
  approver: { id: string; name: string } | null;
  expiresAt: string | null;
  status: string;
  createdAt: string;
}
export interface Scan {
  id: string;
  tenantId: string;
  tenantName: string;
  format: string;
  scanner: string;
  filename: string;
  importedAt: string;
  importedBy: string | null;
  stats: { assets: number; findings: number; new: number; reopened: number; existing: number; fixed: number; warnings: string[] };
  status: string;
}
export interface ScanDiff {
  scan: Scan;
  counts: { new: number; fixed: number; reopened: number; existing: number };
  items: (FindingSummary & { change: string })[];
  total: number;
}
export interface Feed {
  id: string;
  name: string;
  kind: string;
  url: string | null;
  schedule: string;
  enabled: boolean;
  status: string;
  lastRunAt: string | null;
  lastSuccessAt: string | null;
  lastError: string | null;
  itemsLastRun: number | null;
}
export interface AssetGroup {
  id: string;
  tenantId: string;
  name: string;
  description: string | null;
  query: AssetQuery;
  assetCount: number;
}
export interface AssetQuery {
  q?: string;
  type?: string;
  criticalityMin?: number;
  internetFacing?: boolean;
  tags?: string[];
  os?: string;
  businessServiceId?: string;
  siteId?: string;
}
export interface Site {
  id: string;
  tenantId: string;
  name: string;
  city: string | null;
  country: string | null;
  lat: number | null;
  lon: number | null;
  assetCount: number;
  openFindings: number;
  maxRisk: number;
}
export interface SevCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
}
export interface Overview {
  exposure: { score: number; grade: Grade; detail: unknown; trend: { day: string; score: number; grade: Grade }[] };
  tenants: { id: string; name: string; score: number; grade: Grade; openFindings: number }[];
  severity: SevCounts;
  kev: { open: number; overdue: number; assets: number };
  totals: { assets: number; openFindings: number; fixedLast30: number; newLast30: number; internetFacing: number };
  trend: { day: string; open: number; new: number; fixed: number }[];
  mttd: number;
  mttr: SevCounts & { overall: number };
  topFixes: FixGroup[];
  topRiskAssets: AssetSummary[];
  riskDistribution: { bucket: string; count: number }[];
}
export interface SearchResult {
  assets: AssetSummary[];
  findings: FindingSummary[];
  vulnerabilities: { id: string; title: string; kev: boolean }[];
}
export interface EmergingVuln extends Vulnerability {
  affectedAssets: number;
}
export interface Emerging {
  kevAdded: EmergingVuln[];
  highEpss: EmergingVuln[];
  news: { id: string; title: string; url: string; publishedAt: string | null; cves: string[]; feedName: string }[];
  newCves: EmergingVuln[];
}
export interface ApiKey {
  id: string;
  name: string;
  prefix: string;
  scopes: string[];
  lastUsedAt: string | null;
  expiresAt: string | null;
  revoked: boolean;
  createdAt: string;
}
export interface Integration {
  id: string;
  type: 'jira' | 'servicenow' | 'github';
  name: string;
  tenantId: string | null;
  config: Record<string, unknown>;
}
export interface Channel {
  id: string;
  type: 'email' | 'slack' | 'teams' | 'webhook';
  name: string;
  tenantId: string | null;
  config: Record<string, unknown>;
  events: string[];
}
export interface Remediation {
  mttr: SevCounts & { overall: number };
  mttd: number;
  slaCompliance: SevCounts;
  overdue: SevCounts;
}
export interface ChatMessage {
  role: 'user' | 'assistant';
  content: string;
}
export interface ChatReply {
  reply: string;
  toolCalls: { tool: string; args: unknown; resultSummary: string }[];
}
export interface ImportFormatInfo {
  id: string;
  name: string;
  extensions: string[];
}
export interface BusinessService {
  id: string;
  tenantId: string;
  name: string;
  owner: string | null;
}
