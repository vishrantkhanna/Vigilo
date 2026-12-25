// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
function bool(v: string | undefined, d: boolean) { return v == null || v === '' ? d : ['1', 'true', 'yes', 'on'].includes(v.toLowerCase()); }

export const config = {
  port: Number(process.env.PORT ?? 8080),
  host: process.env.HOST ?? '0.0.0.0',
  databaseUrl: process.env.DATABASE_URL ?? 'postgres://vigilo:vigilo@localhost:5432/vigilo',
  publicUrl: process.env.PUBLIC_URL ?? 'http://localhost:8080',
  cookieSecure: bool(process.env.COOKIE_SECURE, false),
  sessionHours: Number(process.env.SESSION_HOURS ?? 12),
  /** Directory with the built web app, served at "/". */
  webDist: process.env.WEB_DIST ?? '',
  seedOnStart: bool(process.env.SEED_SAMPLE_DATA, false),
  adminEmail: process.env.ADMIN_EMAIL ?? 'admin@vigilo.example',
  adminPassword: process.env.ADMIN_PASSWORD ?? '',
  jobsEnabled: bool(process.env.JOBS_ENABLED, true),
  feedsEnabled: bool(process.env.FEEDS_ENABLED, true),
  nvdApiKey: process.env.NVD_API_KEY ?? '',
  githubToken: process.env.GITHUB_TOKEN ?? '',
  rateLimitPerMinute: Number(process.env.RATE_LIMIT_PER_MINUTE ?? 600),
  ai: {
    enabled: bool(process.env.AI_ENABLED, false),
    ollamaUrl: process.env.OLLAMA_URL ?? 'http://ollama:11434',
    model: process.env.OLLAMA_MODEL ?? 'llama3.1:8b',
  },
  oidc: {
    issuer: process.env.OIDC_ISSUER ?? '',
    clientId: process.env.OIDC_CLIENT_ID ?? '',
    clientSecret: process.env.OIDC_CLIENT_SECRET ?? '',
    defaultRole: (process.env.OIDC_DEFAULT_ROLE ?? 'viewer') as 'admin' | 'analyst' | 'viewer',
  },
  smtp: {
    url: process.env.SMTP_URL ?? '',
    from: process.env.SMTP_FROM ?? 'vigilo@vigilo.example',
  },
  logLevel: process.env.LOG_LEVEL ?? 'info',
};
export type Config = typeof config;
