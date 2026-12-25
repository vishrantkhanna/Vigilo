# VIGILO Web Design System

Original design, implemented as CSS variables in `src/styles/tokens.css` and mapped into the Tailwind theme in `tailwind.config.js`.

## Principles

- Neutral greys plus one teal accent. No other accent colours.
- Sharp corners everywhere. All Tailwind radii are 0 except `full`, which is only used for status dots.
- Dense but readable. 1px borders, no drop shadows beyond a 1px hairline.
- Title Case for labels, headings and buttons. Severity is lowercase in data and Title Case in the UI.
- Inter (400, 500, 600, 700) via `@fontsource/inter`.

## Colour Tokens

| Token | Light | Dark | Use |
|---|---|---|---|
| `--bg` | #F4F5F6 | #0F1214 | Page background |
| `--surface` | #FFFFFF | #171B1E | Cards, inputs |
| `--subtle` | #ECEEF0 | #1F2428 | Table headers, hover |
| `--border` / `--border-strong` | #D9DDE1 / #B8BEC5 | #2C3338 / #46505A | Hairlines |
| `--fg` / `--muted` / `--faint` | #1A1F24 / #566069 / #8A949D | #E8EBED / #A0AAB3 / #6F7A84 | Text |
| `--accent` | #0F766E | #2AA198 | Primary actions, links, focus |
| `--accent-hover` | #115E59 | #46BDB3 | Hover state |
| `--accent-tint` | #DCEFED | #123532 | Selection, hover rows |

Severity: critical #E0242B, high #F26B5B, medium #F9A23B, low #F5D547 (dark text `--sev-on-low`), info #8A949D. Grade letters A to F use `--grade-a` to `--grade-f` built from the accent and the severity scale.

## Themes

Class strategy on `<html>` (`dark`). The toggle in the top bar stores the choice in `localStorage` (`vigilo.theme`, wrapped in try/catch) and defaults to `prefers-color-scheme`. An inline script in `index.html` applies it before first paint.

## Layout

- Collapsible left sidebar, top bar with global search (`/`), tenant switcher for users without a tenant, theme toggle and user menu.
- Dashboards use CSS grid `auto-fit` with `minmax`, so columns grow with width up to 5120px. There is no max content width. Wide cards use `.span-2` from 1800px.
- Tables are full width and scroll horizontally only when needed.

## Components

`src/components/ui.tsx` holds Card, Dialog, Tabs, MultiSelect, Pagination, SortTh, badges and progress bars. `RiskScore` shows the score with an inline bar and a breakdown popover on hover, focus or click, loading details lazily. `EChart` wraps ECharts core with only the line, bar and pie charts and re-reads CSS variables on theme change. Icons are inline SVG with straight lines (`icons.tsx`).

## Accessibility

Semantic tables with `aria-sort`, teal 2px focus outlines, aria labels on icon buttons, dialogs with focus handling and Escape to close, keyboard navigable search palette.

## Logo

Two polylines form an almond eye, a diamond pupil in teal. Strokes use `currentColor`. Files: `public/logo.svg`, `public/favicon.svg`. Wordmark is "VIGILO" in Inter 600.
