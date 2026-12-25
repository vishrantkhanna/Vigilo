// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { lazy, Suspense, useMemo } from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { api } from '../lib/api.js';
import { useSession } from '../lib/session.js';
import { fmtDays, fmtNum, gradeColor, riskBand, titleCase } from '../lib/format.js';
import type { Overview } from '../lib/types.js';
import { Card, Empty, ErrorBox, PageHeader, SeverityBadge, Spinner } from '../components/ui.js';
import { axisStyle, EChart } from '../components/EChart.js';
import { RiskScore } from '../components/RiskScore.js';

const MapCard = lazy(() => import('../components/MapCard.js'));

const SEVS = ['critical', 'high', 'medium', 'low'] as const;

function Tile({ label, value, to, tone }: { label: string; value: string | number; to?: string; tone?: string }) {
  const inner = (
    <div className="border border-line p-2.5 bg-bg h-full">
      <div className="text-xs text-muted">{label}</div>
      <div className="text-xl font-bold tabular-nums" style={tone ? { color: tone } : undefined}>{typeof value === 'number' ? fmtNum(value) : value}</div>
    </div>
  );
  return to ? <Link to={to} style={{ textDecoration: 'none', color: 'inherit' }}>{inner}</Link> : inner;
}

export function OverviewPage() {
  const s = useSession();
  const q = useQuery({ queryKey: ['overview', s.tenantId], queryFn: () => api<Overview>('/dashboard/overview') });
  const d = q.data;

  const sparkOption = useMemo(
    () => (c: (n: string) => string) => ({
      grid: { left: 4, right: 4, top: 6, bottom: 4 },
      xAxis: { type: 'category', show: false, data: d?.exposure.trend.map((t) => t.day) ?? [] },
      yAxis: { type: 'value', show: false, min: 0, max: 100 },
      tooltip: { trigger: 'axis', backgroundColor: c('surface'), borderColor: c('border-strong'), textStyle: { color: c('fg'), fontSize: 12 } },
      series: [{ type: 'line', data: d?.exposure.trend.map((t) => t.score) ?? [], showSymbol: false, lineStyle: { width: 2, color: c('accent') }, areaStyle: { color: c('accent-tint') } }],
    }),
    [d],
  );

  const donutOption = useMemo(
    () => (c: (n: string) => string) => ({
      tooltip: { trigger: 'item', backgroundColor: c('surface'), borderColor: c('border-strong'), textStyle: { color: c('fg'), fontSize: 12 } },
      series: [
        {
          type: 'pie',
          radius: ['55%', '85%'],
          label: { show: false },
          itemStyle: { borderColor: c('surface'), borderWidth: 2 },
          data: SEVS.map((k) => ({ name: titleCase(k), value: d?.severity[k] ?? 0, itemStyle: { color: c(`sev-${k}`) } })),
        },
      ],
    }),
    [d],
  );

  const trendOption = useMemo(
    () => (c: (n: string) => string) => ({
      grid: { left: 40, right: 12, top: 28, bottom: 24 },
      legend: { top: 0, right: 0, textStyle: { color: c('muted'), fontSize: 11 }, icon: 'rect', itemWidth: 10, itemHeight: 3 },
      tooltip: { trigger: 'axis', backgroundColor: c('surface'), borderColor: c('border-strong'), textStyle: { color: c('fg'), fontSize: 12 } },
      xAxis: { type: 'category', data: d?.trend.map((t) => t.day.slice(5)) ?? [], ...axisStyle(c), boundaryGap: false },
      yAxis: { type: 'value', ...axisStyle(c) },
      series: [
        { name: 'Open', type: 'line', showSymbol: false, data: d?.trend.map((t) => t.open) ?? [], lineStyle: { width: 2, color: c('fg') }, itemStyle: { color: c('fg') } },
        { name: 'New', type: 'line', showSymbol: false, data: d?.trend.map((t) => t.new) ?? [], lineStyle: { width: 2, color: c('sev-high') }, itemStyle: { color: c('sev-high') } },
        { name: 'Fixed', type: 'line', showSymbol: false, data: d?.trend.map((t) => t.fixed) ?? [], lineStyle: { width: 2, color: c('accent') }, itemStyle: { color: c('accent') } },
      ],
    }),
    [d],
  );

  const histOption = useMemo(
    () => (c: (n: string) => string) => ({
      grid: { left: 40, right: 8, top: 8, bottom: 24 },
      tooltip: { trigger: 'axis', backgroundColor: c('surface'), borderColor: c('border-strong'), textStyle: { color: c('fg'), fontSize: 12 } },
      xAxis: { type: 'category', data: d?.riskDistribution.map((r) => r.bucket) ?? [], ...axisStyle(c) },
      yAxis: { type: 'value', ...axisStyle(c) },
      series: [
        {
          type: 'bar',
          barCategoryGap: '15%',
          data: (d?.riskDistribution ?? []).map((r, i, a) => {
            const mid = (i + 0.5) * (100 / Math.max(1, a.length));
            return { value: r.count, itemStyle: { color: c(`sev-${riskBand(mid)}`) } };
          }),
        },
      ],
    }),
    [d],
  );

  if (q.isPending) return <Spinner label="Loading Overview" />;
  if (q.isError) return <ErrorBox error={q.error} />;
  if (!d) return null;

  const empty = d.totals.assets === 0 && d.totals.openFindings === 0;

  return (
    <div>
      <PageHeader title="Overview" sub={s.tenantId ? 'Showing one tenant' : s.isMsp ? 'Showing all tenants' : undefined}>
        <Link className="btn" to="/imports">Import Scan</Link>
      </PageHeader>
      {empty ? (
        <Card>
          <Empty title="No Data Yet">
            Import a scanner report to see your exposure score, trends and top fixes. <Link to="/imports">Go to Imports</Link>.
          </Empty>
        </Card>
      ) : null}
      <div className="overview-top">
      <div className="grid-fluid">
        <Card title="Exposure Score">
          <div className="flex items-center gap-4">
            <div className="flex flex-col items-center">
              <div className="text-[72px] leading-none font-bold" style={{ color: gradeColor(d.exposure.grade) }} data-testid="exposure-grade" aria-label={`Exposure grade ${d.exposure.grade}`}>
                {d.exposure.grade}
              </div>
              <div className="text-sm text-muted mt-1">{Math.round(d.exposure.score)} / 100</div>
            </div>
            <div className="flex-1 min-w-0">
              <div className="text-xs text-muted">Last 90 Days</div>
              <EChart option={sparkOption} height={80} label="Exposure score trend over 90 days" />
            </div>
          </div>
        </Card>

        <Card title="Open Findings By Severity" actions={<Link to="/findings" className="text-xs">View All</Link>}>
          <div className="flex items-center gap-3">
            <div style={{ width: 130 }}>
              <EChart option={donutOption} height={130} label="Open findings by severity" />
            </div>
            <ul className="list-none m-0 p-0 flex-1 flex flex-col gap-1">
              {SEVS.map((k) => (
                <li key={k} className="flex items-center justify-between text-sm">
                  <Link to={`/findings?severity=${k}`} className="flex items-center gap-2" style={{ color: 'var(--fg)' }}>
                    <SeverityBadge severity={k} />
                  </Link>
                  <span className="tabular-nums font-semibold">{fmtNum(d.severity[k])}</span>
                </li>
              ))}
            </ul>
          </div>
        </Card>

        <Card title="Known Exploited Vulnerabilities" actions={<Link to="/findings?kev=true" className="text-xs">View</Link>}>
          <div className="grid-tiles">
            <Tile label="Open KEV Findings" value={d.kev.open} to="/findings?kev=true" tone={d.kev.open ? 'var(--sev-critical)' : undefined} />
            <Tile label="Overdue" value={d.kev.overdue} to="/findings?kev=true&overdue=true" tone={d.kev.overdue ? 'var(--sev-critical)' : undefined} />
            <Tile label="Affected Assets" value={d.kev.assets} />
          </div>
        </Card>

        <Card title="Totals">
          <div className="grid-tiles">
            <Tile label="Assets" value={d.totals.assets} to="/assets" />
            <Tile label="Open Findings" value={d.totals.openFindings} to="/findings" />
            <Tile label="Internet Facing" value={d.totals.internetFacing} to="/assets?internetFacing=true" />
            <Tile label="New, 30 Days" value={d.totals.newLast30} />
            <Tile label="Fixed, 30 Days" value={d.totals.fixedLast30} />
          </div>
        </Card>

      </div>
        <Suspense fallback={null}>
          <MapCard large />
        </Suspense>
      </div>

      <div className="grid-fluid mt-3">
        <Card title="Open, New And Fixed Findings" className="span-2">
          <EChart option={trendOption} height={240} label="Open, new and fixed findings over 90 days" />
        </Card>

        <Card title="Time To Detect And Remediate">
          <div className="grid-tiles">
            <Tile label="Mean Time To Detect" value={fmtDays(d.mttd)} />
            <Tile label="Mean Time To Remediate" value={fmtDays(d.mttr.overall)} />
            {SEVS.map((k) => (
              <div key={k} className="border border-line p-2.5 bg-bg" style={{ borderLeft: `3px solid var(--sev-${k})` }}>
                <div className="text-xs text-muted">MTTR {titleCase(k)}</div>
                <div className="text-lg font-bold tabular-nums">{fmtDays(d.mttr[k])}</div>
              </div>
            ))}
          </div>
        </Card>

        <Card title="Top Fixes" actions={<Link to="/fix-groups" className="text-xs">All Fix Groups</Link>} bodyClass="p-0">
          {d.topFixes.length === 0 ? (
            <Empty title="No Fixes To Show">Fixes appear here once findings are imported.</Empty>
          ) : (
            <ol className="list-none m-0 p-0">
              {d.topFixes.map((f) => (
                <li key={f.fixKey} className="px-3 py-2 border-b border-line">
                  <div className="flex items-center gap-2">
                    <SeverityBadge severity={f.maxSeverity} />
                    <Link to={`/fix-groups?q=${encodeURIComponent(f.fixKey)}`} className="font-medium truncate">{f.description}</Link>
                  </div>
                  <div className="text-xs text-muted mt-0.5">
                    One fix resolves {fmtNum(f.findingCount)} findings on {fmtNum(f.assetCount)} assets, removes {Math.round(f.riskRemoved)} risk
                    {f.kevCount ? `, ${f.kevCount} KEV` : ''}
                  </div>
                </li>
              ))}
            </ol>
          )}
        </Card>

        <Card title="Top Risk Assets" actions={<Link to="/assets" className="text-xs">All Assets</Link>} bodyClass="p-0">
          {d.topRiskAssets.length === 0 ? (
            <Empty title="No Assets Yet">Imported assets with the highest risk appear here.</Empty>
          ) : (
            <table className="tbl">
              <thead><tr><th>Asset</th><th>Open</th><th>Max Risk</th></tr></thead>
              <tbody>
                {d.topRiskAssets.map((a) => (
                  <tr key={a.id}>
                    <td><Link to={`/assets/${a.id}`}>{a.hostname}</Link>{a.internetFacing ? <span className="tag ml-1.5">Internet Facing</span> : null}</td>
                    <td className="tabular-nums">{a.openFindings}</td>
                    <td><RiskScore score={a.maxRisk} assetId={a.id} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>

        <Card title="Risk Score Distribution">
          <EChart option={histOption} height={200} label="Distribution of open findings by risk score" />
        </Card>

        {s.isMsp && d.tenants.length > 1 ? (
          <Card title="Exposure By Tenant" bodyClass="p-0">
            <table className="tbl">
              <thead><tr><th>Tenant</th><th>Grade</th><th>Score</th><th>Open Findings</th></tr></thead>
              <tbody>
                {d.tenants.map((t) => (
                  <tr key={t.id}>
                    <td className="font-medium">{t.name}</td>
                    <td><span className="font-bold text-base" style={{ color: gradeColor(t.grade) }}>{t.grade}</span></td>
                    <td className="tabular-nums">{Math.round(t.score)}</td>
                    <td className="tabular-nums">{fmtNum(t.openFindings)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Card>
        ) : null}

      </div>
    </div>
  );
}
