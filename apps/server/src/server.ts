import { buildApp } from './app.js';
import { loadConfig, systemClock } from './config/env.js';
import { runMigrations } from './database/migrate.js';
import { createDatabase } from './database/pool.js';
import { startMaintenanceWorker } from './modules/maintenance/cleanup.js';

async function main(): Promise<void> {
  const config = loadConfig();
  const { pool } = createDatabase(config);
  let ready = false;

  const app = await buildApp({
    pool,
    config,
    clock: systemClock,
    isReady: () => ready,
  });

  try {
    await runMigrations(pool);
    ready = true;
  } catch (err) {
    app.log.fatal({ errName: (err as Error).name }, 'Startup migrations failed');
    await pool.end();
    process.exit(1);
  }

  const worker = startMaintenanceWorker(pool, config, systemClock);

  const shutdown = async (signal: string) => {
    app.log.info({ signal }, 'Graceful shutdown initiated');
    ready = false;
    worker.stop();
    try {
      await app.close();
    } finally {
      await pool.end();
      process.exit(0);
    }
  };

  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));

  await app.listen({ host: config.HOST, port: config.PORT });
  app.log.info({ port: config.PORT, origin: config.APP_ORIGIN }, 'HASSP server listening');
}

main().catch((err) => {
  console.error('Fatal server startup error:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
