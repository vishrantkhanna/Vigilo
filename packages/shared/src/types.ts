// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export type Severity = (typeof SEVERITIES)[number];

export const FINDING_STATUSES = ['new', 'open', 'reopened', 'fixed', 'risk_accepted'] as const;
export type FindingStatus = (typeof FINDING_STATUSES)[number];
/** Statuses that count as "open" exposure. */
export const OPEN_STATUSES: FindingStatus[] = ['new', 'open', 'reopened'];

export const ROLES = ['admin', 'analyst', 'viewer', 'tenant_viewer'] as const;
export type Role = (typeof ROLES)[number];

export const ASSET_TYPES = ['server', 'workstation', 'network', 'cloud', 'container', 'application', 'other'] as const;
export type AssetType = (typeof ASSET_TYPES)[number];

export const IMPORT_FORMATS = ['nessus', 'qualys', 'openvas', 'nuclei', 'trivy', 'grype', 'sarif', 'csv', 'cyclonedx', 'spdx'] as const;
export type ImportFormat = (typeof IMPORT_FORMATS)[number];

/** Asset as reported by a scanner file, before merging into the inventory. */
export interface ParsedAsset {
  /** Key unique within one import file; findings reference it. */
  key: string;
  hostname?: string;
  fqdn?: string;
  ip?: string;
  mac?: string;
  cloudId?: string;
  os?: string;
  type?: AssetType;
}

/** Finding as reported by a scanner file. */
export interface ParsedFinding {
  assetKey: string;
  /** Primary identifier: first CVE if any, otherwise "<scanner>:<pluginId>" or rule id. */
  vulnId: string;
  cves: string[];
  title: string;
  description?: string;
  severity: Severity;
  cvss3?: number;
  cvss3Vector?: string;
  cvss4?: number;
  cvss4Vector?: string;
  scanner: string;
  pluginId?: string;
  port?: number;
  protocol?: string;
  /** Package or component name for SCA findings. */
  component?: string;
  ecosystem?: string;
  installedVersion?: string;
  fixedVersion?: string;
  /** Vendor solution text. */
  solution?: string;
  evidence?: string;
  references?: string[];
  exploitAvailable?: boolean;
}

/** SBOM component (CycloneDX / SPDX). */
export interface SbomComponent {
  name: string;
  version?: string;
  ecosystem?: string;
  purl?: string;
}

export interface ImportResult {
  format: ImportFormat;
  scanner: string;
  assets: ParsedAsset[];
  findings: ParsedFinding[];
  /** Only populated for SBOM formats; the API matches these through OSV. */
  components?: SbomComponent[];
  warnings: string[];
}

export interface CsvColumnMapping {
  hostname?: string;
  ip?: string;
  fqdn?: string;
  os?: string;
  vulnId?: string;
  cve?: string;
  title?: string;
  description?: string;
  severity?: string;
  cvss?: string;
  port?: string;
  protocol?: string;
  component?: string;
  installedVersion?: string;
  fixedVersion?: string;
  solution?: string;
}

export interface ImportOptions {
  csvMapping?: CsvColumnMapping;
  /** For SBOM / SCA formats with no host info: name of the asset the file describes. */
  assetName?: string;
}

/** Vulnerability intelligence used by the risk score. */
export interface VulnIntel {
  cvss3?: number | null;
  cvss3Vector?: string | null;
  cvss4?: number | null;
  cvss4Vector?: string | null;
  epss?: number | null;
  epssPercentile?: number | null;
  kev?: boolean | null;
  exploitAvailable?: boolean | null;
}

export interface AssetContext {
  criticality: number; // 1..5
  internetFacing: boolean;
}

export interface RiskFactor {
  key: 'severity' | 'threat' | 'ssvc' | 'criticality' | 'exposure';
  label: string;
  points: number;
  max: number;
  detail: string;
}

export interface RiskBreakdown {
  score: number;
  band: Severity;
  factors: RiskFactor[];
  ssvc: SsvcResult;
}

export type SsvcExploitation = 'none' | 'poc' | 'active';
export type SsvcTechnicalImpact = 'partial' | 'total';
export type SsvcDecision = 'Track' | 'Track*' | 'Attend' | 'Act';
export type MissionPrevalence = 'low' | 'medium' | 'high';

export interface SsvcResult {
  exploitation: SsvcExploitation;
  automatable: boolean;
  technicalImpact: SsvcTechnicalImpact;
  mission: MissionPrevalence;
  decision: SsvcDecision;
}

export type Grade = 'A' | 'B' | 'C' | 'D' | 'F';

export interface Paginated<T> {
  items: T[];
  total: number;
  page: number;
  pageSize: number;
}
