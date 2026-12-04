import { loadConfig } from '../config/env.js';
import { createDatabase } from './pool.js';
import { runMigrations } from './migrate.js';

async function main(): Promise<void> {
  const config = loadConfig();
  const { pool } = createDatabase(config);
  try {
    const applied = await runMigrations(pool);
    console.log(
      JSON.stringify({
        ok: true,
        appliedCount: applied.length,
        applied,
      }),
    );
  } finally {
    await pool.end();
  }
}

main().catch((err) => {
  console.error('Migration failed:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
