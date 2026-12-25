// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import bcrypt from 'bcryptjs';
import { count } from 'drizzle-orm';
import { config } from './config.js';
import { db, schema, runMigrations } from './db/index.js';
import { buildServer } from './server.js';
import { randomToken } from './lib/crypto.js';
import { seedSampleData } from './db/seed.js';
import { startJobs } from './jobs/index.js';

async function bootstrapAdmin(log: (m: string) => void) {
  const [{ n }] = await db.select({ n: count() }).from(schema.users);
  if (n > 0) return;
  const password = config.adminPassword || randomToken(12);
  await db.insert(schema.users).values({
    email: config.adminEmail, name: 'Administrator', role: 'admin', passwordHash: await bcrypt.hash(password, 12),
  });
  log(`Created admin user ${config.adminEmail}${config.adminPassword ? '' : ` with generated password: ${password}`}`);
}

async function main() {
  await runMigrations();
  const app = await buildServer();
  await bootstrapAdmin((m) => app.log.warn(m));
  if (config.seedOnStart) {
    const [{ n }] = await db.select({ n: count() }).from(schema.tenants);
    if (n === 0) { app.log.info('Seeding fictional sample data'); await seedSampleData(); }
  }
  if (config.jobsEnabled) await startJobs(app.log);
  await app.listen({ port: config.port, host: config.host });
}

main().catch((e) => { console.error(e); process.exit(1); });
