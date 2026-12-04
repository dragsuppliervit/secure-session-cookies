import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { pg } from '../../apps/server/src/database/pool.js';
import { loadConfig, type AppConfig, type Clock } from '../../apps/server/src/config/env.js';
import { runMigrations } from '../../apps/server/src/database/migrate.js';
import { buildApp } from '../../apps/server/src/app.js';
import type { FastifyInstance } from 'fastify';

export class MutableTestClock implements Clock {
  private currentMs: number;

  constructor(initialDate: Date = new Date('2026-12-03T12:00:00.000Z')) {
    this.currentMs = initialDate.getTime();
  }

  now(): Date {
    return new Date(this.currentMs);
  }

  nowSeconds(): number {
    return Math.floor(this.currentMs / 1000);
  }

  advanceSeconds(seconds: number): void {
    this.currentMs += seconds * 1000;
  }

  setDate(dt: Date): void {
    this.currentMs = dt.getTime();
  }
}

function readLocalTestDsn(): string {
  if (process.env.TEST_DATABASE_URL) {
    return process.env.TEST_DATABASE_URL;
  }
  const envPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../.env');
  const envText = fs.readFileSync(envPath, 'utf8');
  const user = envText.match(/^POSTGRES_USER=(.+)$/m)?.[1]?.trim() ?? 'hassp';
  const pwd = envText.match(/^POSTGRES_PASSWORD=(.+)$/m)?.[1]?.trim() ?? '';
  return `postgresql://${user}:${encodeURIComponent(pwd)}@127.0.0.1:5433/hassp_test`;
}

export async function createTestHarness(overrides?: Partial<Record<string, string>>): Promise<{
  pool: pg.Pool;
  config: AppConfig;
  clock: MutableTestClock;
  app: FastifyInstance;
  cleanup: () => Promise<void>;
}> {
  const testDsn = readLocalTestDsn();
  const parsedUrl = new URL(testDsn);
  if (
    parsedUrl.hostname !== '127.0.0.1' &&
    parsedUrl.hostname !== 'localhost' &&
    !parsedUrl.pathname.endsWith('_test')
  ) {
    throw new Error('Refusing destructive test suite on non-local/non-test database');
  }

  // Ensure hassp_test database exists via admin connection to postgres
  const adminUrl = new URL(testDsn);
  adminUrl.pathname = '/hassp';
  const adminPool = new pg.Pool({ connectionString: adminUrl.toString(), max: 1 });
  try {
    const dbCheck = await adminPool.query(
      `SELECT 1 FROM pg_database WHERE datname = 'hassp_test'`,
    );
    if (dbCheck.rowCount === 0) {
      await adminPool.query(`CREATE DATABASE hassp_test`);
    }
  } finally {
    await adminPool.end();
  }

  const config = loadConfig({
    NODE_ENV: 'test',
    APP_MODE: 'local-demo',
    HOST: '127.0.0.1',
    PORT: '3099',
    APP_ORIGIN: 'https://hassp.localhost:8443',
    WEBAUTHN_RP_ID: 'hassp.localhost',
    WEBAUTHN_RP_NAME: 'HASSP Test',
    DATABASE_URL: testDsn,
    DB_TLS_MODE: 'disable-local-only',
    DB_POOL_MAX: '5',
    TRUST_PROXY_MODE: 'local-caddy',
    RISK_SIGNAL_SECRET: 'test-risk-signal-secret-32-bytes-min',
    ARGON2_MEMORY_KIB: '16384',
    ARGON2_TIME_COST: '1',
    ARGON2_PARALLELISM: '1',
    LOG_LEVEL: 'silent',
    ...overrides,
  });

  const pool = new pg.Pool({ connectionString: config.DATABASE_URL, max: 5 });
  await runMigrations(pool);
  // Start each harness clean by truncating tables (never drops schema)
  await pool.query(`TRUNCATE TABLE workspaces CASCADE`);

  const clock = new MutableTestClock();
  const app = await buildApp({
    pool,
    config,
    clock,
    isReady: () => true,
  });

  return {
    pool,
    config,
    clock,
    app,
    cleanup: async () => {
      await app.close();
      await pool.end();
    },
  };
}

export function extractSetCookies(res: { headers: Record<string, unknown> }): Record<string, string> {
  const raw = res.headers['set-cookie'];
  const arr = Array.isArray(raw) ? raw : typeof raw === 'string' ? [raw] : [];
  const out: Record<string, string> = {};
  for (const item of arr) {
    const first = String(item).split(';')[0] ?? '';
    const idx = first.indexOf('=');
    if (idx > 0) {
      const name = first.slice(0, idx);
      const val = first.slice(idx + 1);
      if (val === '' || String(item).includes('Max-Age=0')) {
        delete out[name];
      } else {
        out[name] = decodeURIComponent(val);
      }
    }
  }
  return out;
}

export function formatCookieHeader(cookies: Record<string, string>): string {
  return Object.entries(cookies)
    .map(([k, v]) => `${k}=${v}`)
    .join('; ');
}
