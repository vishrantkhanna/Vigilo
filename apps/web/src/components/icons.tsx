// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
// Straight-line inline SVG icons. Stroke follows currentColor.
import type { ReactNode, SVGProps } from 'react';

function Svg({ children, size = 16, ...rest }: SVGProps<SVGSVGElement> & { size?: number; children: ReactNode }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="square"
      strokeLinejoin="miter"
      aria-hidden="true"
      focusable="false"
      {...rest}
    >
      {children}
    </svg>
  );
}
type P = { size?: number };

export const IconOverview = (p: P) => (
  <Svg {...p}><polyline points="2,2 7,2 7,7 2,7 2,2" /><polyline points="9,2 14,2 14,5 9,5 9,2" /><polyline points="9,7 14,7 14,14 9,14 9,7" /><polyline points="2,9 7,9 7,14 2,14 2,9" /></Svg>
);
export const IconFindings = (p: P) => (
  <Svg {...p}><polyline points="8,2 14,13 2,13 8,2" /><line x1="8" y1="6" x2="8" y2="9.5" /><line x1="8" y1="11" x2="8" y2="11.2" /></Svg>
);
export const IconAssets = (p: P) => (
  <Svg {...p}><polyline points="2,3 14,3 14,9 2,9 2,3" /><line x1="2" y1="12" x2="14" y2="12" /><line x1="6" y1="9" x2="6" y2="12" /><line x1="10" y1="9" x2="10" y2="12" /></Svg>
);
export const IconGroups = (p: P) => (
  <Svg {...p}><polyline points="2,2 8,2 8,8 2,8 2,2" /><polyline points="8,8 14,8 14,14 8,14 8,8" /></Svg>
);
export const IconFix = (p: P) => (
  <Svg {...p}><polyline points="2,8 6,12 14,3" /></Svg>
);
export const IconProject = (p: P) => (
  <Svg {...p}><polyline points="2,3 14,3 14,13 2,13 2,3" /><line x1="2" y1="6.5" x2="14" y2="6.5" /><line x1="5" y1="9.5" x2="9" y2="9.5" /></Svg>
);
export const IconShield = (p: P) => (
  <Svg {...p}><polyline points="8,1.5 13.5,3.5 13.5,8 8,14.5 2.5,8 2.5,3.5 8,1.5" /></Svg>
);
export const IconUpload = (p: P) => (
  <Svg {...p}><line x1="8" y1="11" x2="8" y2="2.5" /><polyline points="4.5,6 8,2.5 11.5,6" /><polyline points="2,10 2,14 14,14 14,10" /></Svg>
);
export const IconBolt = (p: P) => (
  <Svg {...p}><polyline points="9,1.5 3.5,9 8,9 7,14.5 12.5,7 8,7 9,1.5" /></Svg>
);
export const IconReport = (p: P) => (
  <Svg {...p}><polyline points="3,1.5 10,1.5 13,4.5 13,14.5 3,14.5 3,1.5" /><line x1="5.5" y1="8" x2="10.5" y2="8" /><line x1="5.5" y1="11" x2="10.5" y2="11" /></Svg>
);
export const IconSettings = (p: P) => (
  <Svg {...p}><line x1="2" y1="4" x2="14" y2="4" /><line x1="2" y1="8" x2="14" y2="8" /><line x1="2" y1="12" x2="14" y2="12" /><polyline points="5,2.5 5,5.5" /><polyline points="10,6.5 10,9.5" /><polyline points="6,10.5 6,13.5" /></Svg>
);
export const IconChat = (p: P) => (
  <Svg {...p}><polyline points="2,2.5 14,2.5 14,11 7,11 4,14 4,11 2,11 2,2.5" /></Svg>
);
export const IconSearch = (p: P) => (
  <Svg {...p}><polyline points="2,6.5 6.5,2 11,6.5 6.5,11 2,6.5" /><line x1="9.5" y1="9.5" x2="14" y2="14" /></Svg>
);
export const IconSun = (p: P) => (
  <Svg {...p}><polyline points="5,5 8,2.5 11,5 13.5,8 11,11 8,13.5 5,11 2.5,8 5,5" /></Svg>
);
export const IconMoon = (p: P) => (
  <Svg {...p}><polyline points="10,2 6,3 3,7 3,10 6,13.5 10,13.5 13.5,11 9,10 8,6 10,2" /></Svg>
);
export const IconMenu = (p: P) => (
  <Svg {...p}><line x1="2" y1="4" x2="14" y2="4" /><line x1="2" y1="8" x2="14" y2="8" /><line x1="2" y1="12" x2="14" y2="12" /></Svg>
);
export const IconChevronDown = (p: P) => (
  <Svg {...p}><polyline points="3.5,6 8,10.5 12.5,6" /></Svg>
);
export const IconArrowUp = (p: P) => (
  <Svg {...p}><polyline points="4,9 8,4.5 12,9" /></Svg>
);
export const IconArrowDown = (p: P) => (
  <Svg {...p}><polyline points="4,7 8,11.5 12,7" /></Svg>
);
export const IconClose = (p: P) => (
  <Svg {...p}><line x1="3" y1="3" x2="13" y2="13" /><line x1="13" y1="3" x2="3" y2="13" /></Svg>
);
export const IconDownload = (p: P) => (
  <Svg {...p}><line x1="8" y1="2" x2="8" y2="10.5" /><polyline points="4.5,7 8,10.5 11.5,7" /><polyline points="2,10 2,14 14,14 14,10" /></Svg>
);
export const IconLogo = ({ size = 22 }: P) => (
  <svg width={size} height={size} viewBox="0 0 32 32" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="square" strokeLinejoin="miter" aria-hidden="true" focusable="false">
    <polyline points="2,16 9,9 23,9 30,16" />
    <polyline points="2,16 9,23 23,23 30,16" />
    <polygon points="16,11.5 20.5,16 16,20.5 11.5,16" fill="var(--accent)" stroke="var(--accent)" />
  </svg>
);
