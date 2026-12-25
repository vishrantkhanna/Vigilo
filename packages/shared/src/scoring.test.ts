// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { describe, expect, it } from 'vitest';
import { computeExposure, computeFixKey, computeRisk, ssvcDecision } from './index.js';

describe('computeRisk', () => {
  it('scores a KEV, internet-facing, critical-asset finding as critical', () => {
    const r = computeRisk({ cvss3: 10, kev: true, epss: 0.9, exploitAvailable: true }, { criticality: 5, internetFacing: true });
    expect(r.score).toBeGreaterThanOrEqual(80);
    expect(r.band).toBe('critical');
    expect(r.factors.map((f) => f.key)).toEqual(['severity', 'threat', 'ssvc', 'criticality', 'exposure']);
    expect(r.factors.find((f) => f.key === 'threat')!.points).toBe(35);
    expect(r.factors.find((f) => f.key === 'exposure')!.points).toBe(5);
  });
  it('falls back to scanner severity without CVSS', () => {
    const r = computeRisk({}, { criticality: 1, internetFacing: false }, 'high');
    expect(r.factors[0].points).toBe(30);
    expect(r.score).toBeLessThan(40);
  });
  it('is bounded 0..100 and monotonic in CVSS', () => {
    const lo = computeRisk({ cvss3: 3 }, { criticality: 3, internetFacing: false }).score;
    const hi = computeRisk({ cvss3: 9 }, { criticality: 3, internetFacing: false }).score;
    expect(hi).toBeGreaterThan(lo);
    expect(computeRisk({ cvss4: 10, kev: true, epss: 1 }, { criticality: 5, internetFacing: true }).score).toBeLessThanOrEqual(100);
  });
});

describe('ssvcDecision', () => {
  it('maps the tree', () => {
    expect(ssvcDecision('active', true, 'total', 'low')).toBe('Act');
    expect(ssvcDecision('active', true, 'partial', 'high')).toBe('Act');
    expect(ssvcDecision('active', true, 'partial', 'low')).toBe('Attend');
    expect(ssvcDecision('poc', true, 'total', 'high')).toBe('Attend');
    expect(ssvcDecision('poc', false, 'partial', 'high')).toBe('Track');
    expect(ssvcDecision('none', true, 'total', 'high')).toBe('Track*');
    expect(ssvcDecision('none', false, 'partial', 'low')).toBe('Track');
  });
});

describe('computeExposure', () => {
  it('is 100 and grade A with nothing open', () => {
    expect(computeExposure({ openRiskScores: [], assetCount: 10, overdueKev: 0 })).toMatchObject({ score: 100, grade: 'A' });
  });
  it('drops with severe findings and overdue KEV', () => {
    const a = computeExposure({ openRiskScores: [90, 85], assetCount: 2, overdueKev: 0 });
    const b = computeExposure({ openRiskScores: [90, 85], assetCount: 2, overdueKev: 5 });
    expect(a.score).toBeLessThan(100);
    expect(b.score).toBeLessThan(a.score);
    expect(['A', 'B', 'C', 'D', 'F']).toContain(b.grade);
  });
  it('weighs severity over volume', () => {
    const many = computeExposure({ openRiskScores: Array(10).fill(10), assetCount: 10, overdueKev: 0 });
    const few = computeExposure({ openRiskScores: [95, 95], assetCount: 10, overdueKev: 0 });
    expect(few.pressure).toBeGreaterThan(many.pressure);
  });
});

describe('computeFixKey', () => {
  it('groups by component upgrade', () => {
    const k = computeFixKey({ vulnId: 'CVE-2021-44228', component: 'log4j-core', fixedVersion: '2.17.1', ecosystem: 'maven' });
    expect(k.key).toBe('upgrade:maven/log4j-core@2.17.1');
    expect(k.description).toContain('2.17.1');
  });
  it('groups by normalised solution text', () => {
    const a = computeFixKey({ vulnId: 'a', solution: 'Upgrade to  Apache 2.4.51 or later.' });
    const b = computeFixKey({ vulnId: 'b', solution: 'upgrade to apache 2.4.51 or later.' });
    expect(a.key).toMatch(/^solution:[0-9a-f]{16}$/);
    expect(a.key).toBe(b.key);
  });
  it('falls back to the vuln id', () => {
    expect(computeFixKey({ vulnId: 'nessus:1', solution: 'n/a' }).key).toBe('vuln:nessus:1');
  });
});

describe('computeExposure tail weighting', () => {
  it('ignores findings at or below risk 40', () => {
    expect(computeExposure({ openRiskScores: Array(50).fill(40), assetCount: 5, overdueKev: 0 }).score).toBe(100);
  });
  it('matches the documented worked example', () => {
    expect(computeExposure({ openRiskScores: [90, 50, 20], assetCount: 2, overdueKev: 1 })).toMatchObject({ score: 86, grade: 'B', penalty: 5 });
  });
  it('caps the KEV penalty at 15', () => {
    expect(computeExposure({ openRiskScores: [], assetCount: 1, overdueKev: 100 }).penalty).toBe(15);
  });
});
