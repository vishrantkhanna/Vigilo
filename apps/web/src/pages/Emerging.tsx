// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { api } from '../lib/api.js';
import { useSession } from '../lib/session.js';
import { fmtDate, fmtPct } from '../lib/format.js';
import type { Emerging, EmergingVuln } from '../lib/types.js';
import { Card, Empty, ErrorBox, KevTag, PageHeader, Spinner } from '../components/ui.js';

function VulnItem({ v, note }: { v: EmergingVuln; note: string }) {
  return (
    <li className="px-3 py-2 border-b border-line text-sm">
      <div className="flex items-center gap-2">
        <Link to={`/findings?q=${encodeURIComponent(v.id)}`} className="font-semibold">{v.id}</Link>
        {v.kev ? <KevTag /> : null}
        {v.affectedAssets > 0 ? <span className="tag" style={{ color: 'var(--accent)', borderColor: 'var(--accent)' }}>{v.affectedAssets} Of Your Assets</span> : null}
      </div>
      <div className="truncate">{v.title}</div>
      <div className="text-xs text-muted">{note}</div>
    </li>
  );
}

function Col({ title, count, children }: { title: string; count: number; children: React.ReactNode }) {
  return (
    <Card title={title} actions={<span className="text-xs text-muted">{count}</span>} bodyClass="p-0">
      {count === 0 ? <Empty title="Nothing Right Now">New items appear after the next feed run.</Empty> : <ul className="list-none m-0 p-0">{children}</ul>}
    </Card>
  );
}

export function EmergingPage() {
  const s = useSession();
  const q = useQuery({ queryKey: ['emerging', s.tenantId], queryFn: () => api<Emerging>('/emerging') });
  if (q.isPending) return <Spinner />;
  if (q.isError) return <ErrorBox error={q.error} />;
  const d = q.data;
  return (
    <div>
      <PageHeader title="Emerging Threats" sub="What changed in the threat landscape, matched against your assets." />
      <div className="grid gap-3 items-start" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))' }}>
        <Col title="KEV Additions" count={d.kevAdded.length}>
          {d.kevAdded.map((v) => <VulnItem key={v.id} v={v} note={`Added ${fmtDate(v.kevDateAdded)}, remediation due ${fmtDate(v.kevDueDate)}`} />)}
        </Col>
        <Col title="High EPSS" count={d.highEpss.length}>
          {d.highEpss.map((v) => <VulnItem key={v.id} v={v} note={`EPSS ${fmtPct(v.epss)}${v.epssPercentile !== null ? `, percentile ${fmtPct(v.epssPercentile, 0)}` : ''}`} />)}
        </Col>
        <Col title="In The News" count={d.news.length}>
          {d.news.map((n) => (
            <li key={n.id} className="px-3 py-2 border-b border-line text-sm">
              <a href={n.url} target="_blank" rel="noreferrer noopener" className="font-medium">{n.title}</a>
              <div className="text-xs text-muted">{n.feedName}{n.publishedAt ? `, ${fmtDate(n.publishedAt)}` : ''}</div>
              {n.cves.length ? <div className="flex flex-wrap gap-1 mt-1">{n.cves.slice(0, 5).map((c) => <Link key={c} to={`/findings?q=${encodeURIComponent(c)}`} className="tag">{c}</Link>)}</div> : null}
            </li>
          ))}
        </Col>
        <Col title="Newly Published" count={d.newCves.length}>
          {d.newCves.map((v) => <VulnItem key={v.id} v={v} note={`Published ${fmtDate(v.publishedAt)}${v.cvss3 !== null ? `, CVSS ${v.cvss3}` : ''}`} />)}
        </Col>
      </div>
    </div>
  );
}
