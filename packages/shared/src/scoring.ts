// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import type {
  AssetContext, Grade, MissionPrevalence, RiskBreakdown, RiskFactor, Severity,
  SsvcDecision, SsvcExploitation, SsvcResult, SsvcTechnicalImpact, VulnIntel,
} from './types.js';

/**
 * VIGILO Risk Score (0 to 100), additive so every point is explainable.
 *
 *   Severity     0..40  highest of CVSS v4 / v3.1 base score x 4 (or a severity fallback)
 *   Threat       0..35  KEV 20, public exploit 8 (only when not KEV), EPSS band 0..15
 *   SSVC         0..10  Act 10, Attend 6, Track* 3, Track 0
 *   Criticality  0..10  (asset criticality - 1) x 2.5
 *   Exposure     0..5   internet-facing asset
 */
export const RISK_WEIGHTS = { severity: 40, threat: 35, ssvc: 10, criticality: 10, exposure: 5 } as const;

const SEVERITY_FALLBACK_CVSS: Record<Severity, number> = { critical: 9.5, high: 7.5, medium: 5.0, low: 2.5, info: 0 };

export function severityFromCvss(score: number | null | undefined): Severity {
  if (score == null) return 'info';
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  if (score > 0) return 'low';
  return 'info';
}

export function epssPoints(epss: number | null | undefined): number {
  if (epss == null) return 0;
  if (epss >= 0.5) return 15;
  if (epss >= 0.1) return 10;
  if (epss >= 0.01) return 5;
  if (epss >= 0.001) return 2;
  return 0;
}

/** Parses "AV:N/AC:L/..." style CVSS vectors (v3.1 and v4) into a metric map. */
export function parseCvssVector(vector: string | null | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!vector) return out;
  for (const part of vector.split('/')) {
    const [k, v] = part.split(':');
    if (k && v && !k.startsWith('CVSS')) out[k] = v;
  }
  return out;
}

export function missionFromCriticality(criticality: number): MissionPrevalence {
  if (criticality >= 4) return 'high';
  if (criticality === 3) return 'medium';
  return 'low';
}

/** SSVC deployer tree, simplified (inspired by CISA SSVC, independently implemented). */
export function ssvcDecision(
  exploitation: SsvcExploitation, automatable: boolean, impact: SsvcTechnicalImpact, mission: MissionPrevalence,
): SsvcDecision {
  const strong = automatable && impact === 'total';
  const mid = automatable !== (impact === 'total'); // exactly one of the two
  if (exploitation === 'active') {
    if (strong) return 'Act';
    if (mid) return mission === 'high' ? 'Act' : 'Attend';
    return 'Attend';
  }
  if (exploitation === 'poc') {
    if (strong) return mission === 'high' ? 'Attend' : 'Track*';
    if (mid) return 'Track*';
    return 'Track';
  }
  if (strong && mission === 'high') return 'Track*';
  return 'Track';
}

export function computeSsvc(intel: VulnIntel, asset: AssetContext): SsvcResult {
  const exploitation: SsvcExploitation = intel.kev ? 'active'
    : intel.exploitAvailable || (intel.epss ?? 0) >= 0.1 ? 'poc' : 'none';
  const v4 = parseCvssVector(intel.cvss4Vector);
  const v3 = parseCvssVector(intel.cvss3Vector);
  let automatable = false;
  let impact: SsvcTechnicalImpact = 'partial';
  if (Object.keys(v4).length) {
    automatable = v4.AV === 'N' && v4.PR === 'N' && v4.UI === 'N' && v4.AT !== 'P';
    impact = v4.VC === 'H' && v4.VI === 'H' ? 'total' : 'partial';
  } else if (Object.keys(v3).length) {
    automatable = v3.AV === 'N' && v3.PR === 'N' && v3.UI === 'N' && v3.AC === 'L';
    impact = v3.C === 'H' && v3.I === 'H' ? 'total' : 'partial';
  } else {
    const base = intel.cvss4 ?? intel.cvss3 ?? 0;
    impact = base >= 9 ? 'total' : 'partial';
  }
  const mission = missionFromCriticality(asset.criticality);
  return { exploitation, automatable, technicalImpact: impact, mission, decision: ssvcDecision(exploitation, automatable, impact, mission) };
}

const SSVC_POINTS: Record<SsvcDecision, number> = { Act: 10, Attend: 6, 'Track*': 3, Track: 0 };

function round1(n: number) { return Math.round(n * 10) / 10; }

export function computeRisk(intel: VulnIntel, asset: AssetContext, fallbackSeverity: Severity = 'info'): RiskBreakdown {
  const crit = Math.min(5, Math.max(1, Math.round(asset.criticality || 3)));
  const cvssUsed = intel.cvss4 ?? intel.cvss3 ?? null;
  const cvssMax = Math.max(intel.cvss4 ?? 0, intel.cvss3 ?? 0);
  const base = cvssUsed != null ? cvssMax : SEVERITY_FALLBACK_CVSS[fallbackSeverity];
  const sevPts = round1(base * 4);
  const sevDetail = cvssUsed != null
    ? [intel.cvss4 != null ? `CVSS v4 ${intel.cvss4}` : null, intel.cvss3 != null ? `CVSS v3.1 ${intel.cvss3}` : null].filter(Boolean).join(', ') + ` (highest ${cvssMax} x 4)`
    : `No CVSS, scanner severity ${fallbackSeverity} treated as ${base}`;

  const kevPts = intel.kev ? 20 : 0;
  const exploitPts = !intel.kev && intel.exploitAvailable ? 8 : 0;
  const ePts = epssPoints(intel.epss);
  const threatPts = Math.min(RISK_WEIGHTS.threat, kevPts + exploitPts + ePts);
  const threatParts = [
    intel.kev ? 'In CISA KEV (+20)' : 'Not in KEV',
    exploitPts ? 'public exploit (+8)' : null,
    intel.epss != null ? `EPSS ${(intel.epss * 100).toFixed(2)}% (+${ePts})` : 'no EPSS data',
  ].filter(Boolean).join(', ');

  const ssvc = computeSsvc(intel, { criticality: crit, internetFacing: asset.internetFacing });
  const ssvcPts = SSVC_POINTS[ssvc.decision];
  const critPts = (crit - 1) * 2.5;
  const expPts = asset.internetFacing ? RISK_WEIGHTS.exposure : 0;

  const factors: RiskFactor[] = [
    { key: 'severity', label: 'Severity', points: sevPts, max: RISK_WEIGHTS.severity, detail: sevDetail },
    { key: 'threat', label: 'Threat', points: threatPts, max: RISK_WEIGHTS.threat, detail: threatParts },
    { key: 'ssvc', label: 'SSVC Decision', points: ssvcPts, max: RISK_WEIGHTS.ssvc,
      detail: `${ssvc.decision} (exploitation ${ssvc.exploitation}, automatable ${ssvc.automatable ? 'yes' : 'no'}, impact ${ssvc.technicalImpact}, mission ${ssvc.mission})` },
    { key: 'criticality', label: 'Asset Criticality', points: critPts, max: RISK_WEIGHTS.criticality, detail: `Criticality ${crit} of 5` },
    { key: 'exposure', label: 'Exposure', points: expPts, max: RISK_WEIGHTS.exposure, detail: asset.internetFacing ? 'Internet-facing' : 'Internal only' },
  ];
  const score = Math.min(100, Math.round(factors.reduce((s, f) => s + f.points, 0)));
  return { score, band: riskBand(score), factors, ssvc };
}

export function riskBand(score: number): Severity {
  if (score >= 80) return 'critical';
  if (score >= 60) return 'high';
  if (score >= 40) return 'medium';
  if (score > 0) return 'low';
  return 'info';
}

/**
 * Exposure Score per organisation, 0 (worst) to 100 (best), graded A to F.
 * Pressure counts only the severe tail: for each open finding, ((risk - 40) / 60) squared when risk is above 40,
 * summed and divided by the asset count. Low and medium findings do not move the grade; a few severe ones do.
 * Open KEV findings past their remediation target subtract up to 15 points, scaled by asset count.
 */
export interface ExposureInput { openRiskScores: number[]; assetCount: number; overdueKev: number; }
export interface ExposureResult { score: number; grade: Grade; pressure: number; penalty: number; detail: string; }

export const EXPOSURE_TUNING = { riskFloor: 40, decay: 4, kevPenaltyPerAsset: 10, kevPenaltyMax: 15 } as const;

export function computeExposure({ openRiskScores, assetCount, overdueKev }: ExposureInput): ExposureResult {
  const { riskFloor, decay, kevPenaltyPerAsset, kevPenaltyMax } = EXPOSURE_TUNING;
  const assets = Math.max(1, assetCount);
  const tail = openRiskScores.reduce((s, r) => s + (Math.max(0, r - riskFloor) / (100 - riskFloor)) ** 2, 0);
  const pressure = tail / assets;
  const base = 100 * Math.exp(-pressure / decay);
  const penalty = Math.round(Math.min(kevPenaltyMax, (kevPenaltyPerAsset * overdueKev) / assets) * 10) / 10;
  const score = Math.max(0, Math.round(base - penalty));
  return {
    score,
    grade: gradeFromScore(score),
    pressure: Math.round(pressure * 1000) / 1000,
    penalty,
    detail: `${openRiskScores.length} open findings over ${assetCount} assets (pressure ${pressure.toFixed(2)}), ${overdueKev} overdue KEV (-${penalty})`,
  };
}

export function gradeFromScore(score: number): Grade {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 60) return 'D';
  return 'F';
}

export const DEFAULT_SLA_DAYS: Record<Exclude<Severity, 'info'>, number> = { critical: 15, high: 30, medium: 90, low: 180 };
