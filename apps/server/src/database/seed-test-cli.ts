import { loadConfig, systemClock } from '../config/env.js';
import { runMigrations } from './migrate.js';
import { createDatabase } from './pool.js';
import { createWorkspace } from '../modules/workspace/workspace.service.js';

async function main(): Promise<void> {
  const config = loadConfig();
  if (config.APP_MODE === 'hosted-demo') {
    console.error('Refusing to run test seed in hosted-demo mode');
    process.exit(1);
  }

  const { pool } = createDatabase(config);
  try {
    await runMigrations(pool);
    const ws = await createWorkspace(pool, config, systemClock, {
      labelPrefix: 'TestSeed',
      isLabFixture: false,
    });
    console.log(
      JSON.stringify({
        ok: true,
        workspaceId: ws.workspace.id,
        label: ws.workspace.label,
        expiresAt: ws.workspace.expiresAt,
      }),
    );
  } finally {
    await pool.end();
  }
}

main().catch((err) => {
  console.error('Seed failed:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
