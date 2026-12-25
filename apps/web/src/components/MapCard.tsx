// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { useEffect, useRef, useState } from 'react';
import maplibregl from 'maplibre-gl';
import 'maplibre-gl/dist/maplibre-gl.css';
import { useQuery } from '@tanstack/react-query';
import { api } from '../lib/api.js';
import type { Site } from '../lib/types.js';
import { Card } from './ui.js';

const STYLE_URL = 'https://demotiles.maplibre.org/style.json';

/** Sites map. Hides itself when there are no located sites or the map cannot load. */
export default function MapCard({ large = false }: { large?: boolean }) {
  const sites = useQuery({ queryKey: ['sites'], queryFn: () => api<Site[]>('/sites') });
  const el = useRef<HTMLDivElement>(null);
  const [failed, setFailed] = useState(false);
  const located = (sites.data ?? []).filter((s) => s.lat !== null && s.lon !== null);

  useEffect(() => {
    if (!el.current || located.length === 0) return;
    let map: maplibregl.Map | null = null;
    try {
      map = new maplibregl.Map({ container: el.current, style: STYLE_URL, center: [10, 25], zoom: 0.8, attributionControl: { compact: true } });
    } catch {
      setFailed(true);
      return;
    }
    const m = map;
    m.on('error', (e) => {
      const status = (e as { error?: { status?: number } }).error?.status;
      if (status === undefined || status >= 400 || status === 0) setFailed(true);
    });
    m.on('load', () => {
      const max = Math.max(1, ...located.map((s) => s.openFindings));
      m.addSource('sites', {
        type: 'geojson',
        data: {
          type: 'FeatureCollection',
          features: located.map((s) => ({
            type: 'Feature' as const,
            geometry: { type: 'Point' as const, coordinates: [s.lon as number, s.lat as number] },
            properties: { name: s.name, open: s.openFindings, risk: s.maxRisk },
          })),
        },
      });
      m.addLayer({
        id: 'sites',
        type: 'circle',
        source: 'sites',
        paint: {
          'circle-radius': ['interpolate', ['linear'], ['get', 'open'], 0, 5, max, 22],
          'circle-color': '#0F766E',
          'circle-opacity': 0.65,
          'circle-stroke-color': '#0F766E',
          'circle-stroke-width': 1.5,
        },
      });
      const popup = new maplibregl.Popup({ closeButton: false, closeOnClick: false });
      m.on('mousemove', 'sites', (e) => {
        const f = e.features?.[0];
        if (!f) return;
        m.getCanvas().style.cursor = 'pointer';
        const p = f.properties as { name: string; open: number };
        const node = document.createElement('div');
        node.textContent = `${p.name}: ${p.open} open findings`;
        node.style.color = '#1a1f24';
        node.style.fontSize = '12px';
        popup.setLngLat((f.geometry as unknown as { coordinates: [number, number] }).coordinates).setDOMContent(node).addTo(m);
      });
      m.on('mouseleave', 'sites', () => {
        m.getCanvas().style.cursor = '';
        popup.remove();
      });
    });
    return () => m.remove();
    // Re-run only when the set of located sites changes.
  }, [sites.data]);

  if (sites.isError || failed || (sites.isSuccess && located.length === 0)) return null;
  return (
    <Card title="Sites" className={large ? 'map-card' : 'span-2'} bodyClass="p-0">
      <div ref={el} className={large ? 'map-large' : undefined} style={large ? undefined : { height: 300 }} role="img" aria-label="World map of sites sized by open findings" />
    </Card>
  );
}
