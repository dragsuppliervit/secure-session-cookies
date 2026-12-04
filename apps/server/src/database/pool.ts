import pg from 'pg';
import { drizzle, type NodePgDatabase } from 'drizzle-orm/node-postgres';
import type { AppConfig } from '../config/env.js';
import * as schema from './schema.js';

export { pg };

export type DbSchema = typeof schema;
export type AppDatabase = NodePgDatabase<DbSchema>;

export interface DatabaseBundle {
  pool: pg.Pool;
  db: AppDatabase;
}

export function createDatabase(config: AppConfig): DatabaseBundle {
  const ssl =
    config.DB_TLS_MODE === 'disable-local-only'
      ? false
      : config.DB_TLS_MODE === 'verify-full'
        ? { rejectUnauthorized: true }
        : { rejectUnauthorized: true };

  const pool = new pg.Pool({
    connectionString: config.DATABASE_URL,
    max: config.DB_POOL_MAX,
    idleTimeoutMillis: 15_000,
    connectionTimeoutMillis: 5_000,
    statement_timeout: 10_000,
    ssl,
  });

  const db = drizzle(pool, { schema });
  return { pool, db };
}

export async function withTransaction<T>(
  pool: pg.Pool,
  fn: (client: pg.PoolClient) => Promise<T>,
): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // Ignore rollback error if connection is broken
    }
    throw err;
  } finally {
    client.release();
  }
}
