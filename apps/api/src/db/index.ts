// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import pg from 'pg';
import { drizzle } from 'drizzle-orm/node-postgres';
import { migrate } from 'drizzle-orm/node-postgres/migrator';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import * as schema from './schema.js';
import { config } from '../config.js';

export const pool = new pg.Pool({ connectionString: config.databaseUrl, max: 15 });
export const db = drizzle(pool, { schema });
export type Db = typeof db;
export { schema };

export async function runMigrations() {
  const here = path.dirname(fileURLToPath(import.meta.url));
  // works from src/db (tsx) and dist/db (node)
  const folder = path.resolve(here, '../../drizzle');
  await migrate(db, { migrationsFolder: folder });
}
