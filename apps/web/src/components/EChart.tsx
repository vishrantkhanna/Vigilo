// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { useEffect, useRef } from 'react';
import * as echarts from 'echarts/core';
import { BarChart, LineChart, PieChart } from 'echarts/charts';
import { GridComponent, LegendComponent, TooltipComponent } from 'echarts/components';
import { CanvasRenderer } from 'echarts/renderers';
import type { EChartsCoreOption } from 'echarts/core';
import { useTheme } from '../lib/theme.js';

echarts.use([BarChart, LineChart, PieChart, GridComponent, LegendComponent, TooltipComponent, CanvasRenderer]);

export function cssVar(name: string): string {
  return getComputedStyle(document.documentElement).getPropertyValue(`--${name}`).trim();
}

/** Theme-aware ECharts wrapper. Pass a function so CSS variable colours resolve at render time. */
export function EChart({ option, height = 220, label }: { option: (c: (name: string) => string) => EChartsCoreOption; height?: number; label: string }) {
  const el = useRef<HTMLDivElement>(null);
  const chart = useRef<echarts.ECharts | null>(null);
  const { theme } = useTheme();

  useEffect(() => {
    if (!el.current) return;
    const c = echarts.init(el.current, undefined, { renderer: 'canvas' });
    chart.current = c;
    const ro = new ResizeObserver(() => c.resize());
    ro.observe(el.current);
    return () => {
      ro.disconnect();
      c.dispose();
      chart.current = null;
    };
  }, []);

  useEffect(() => {
    const c = chart.current;
    if (!c) return;
    const base: EChartsCoreOption = {
      textStyle: { fontFamily: 'Inter, system-ui, sans-serif', color: cssVar('muted') },
      animation: false,
    };
    c.setOption({ ...base, ...option(cssVar) }, true);
  }, [option, theme]);

  return <div ref={el} role="img" aria-label={label} style={{ width: '100%', height }} />;
}

export function axisStyle(c: (n: string) => string) {
  return {
    axisLine: { lineStyle: { color: c('border-strong') } },
    axisTick: { show: false },
    axisLabel: { color: c('muted'), fontSize: 11 },
    splitLine: { lineStyle: { color: c('border') } },
  };
}
