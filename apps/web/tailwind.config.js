// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
const v = (name) => `var(--${name})`;

/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'class',
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    borderRadius: { none: '0', DEFAULT: '0', sm: '0', md: '0', lg: '0', xl: '0', '2xl': '0', '3xl': '0', full: '9999px' },
    boxShadow: { none: 'none', DEFAULT: '0 0 0 1px var(--border)', sm: '0 0 0 1px var(--border)', md: '0 0 0 1px var(--border)', lg: '0 0 0 1px var(--border-strong)', xl: '0 0 0 1px var(--border-strong)' },
    fontFamily: { sans: ['Inter', 'system-ui', 'sans-serif'], mono: ['ui-monospace', 'SFMono-Regular', 'Menlo', 'monospace'] },
    extend: {
      colors: {
        bg: v('bg'),
        surface: v('surface'),
        subtle: v('subtle'),
        line: v('border'),
        'line-strong': v('border-strong'),
        fg: v('fg'),
        muted: v('muted'),
        faint: v('faint'),
        accent: { DEFAULT: v('accent'), hover: v('accent-hover'), tint: v('accent-tint'), fg: v('accent-fg') },
        sev: {
          critical: v('sev-critical'),
          high: v('sev-high'),
          medium: v('sev-medium'),
          low: v('sev-low'),
          info: v('sev-info'),
        },
      },
      fontSize: { xs: ['12px', '16px'], sm: ['13px', '18px'], base: ['14px', '20px'] },
    },
  },
  plugins: [],
};
