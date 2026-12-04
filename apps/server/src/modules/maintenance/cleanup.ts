import type pg from 'pg';
import type { AppConfig, Clock } from '../../config/env.js';

export interface CleanupWorkerHandle {
  stop: () => void;
  runOnce: () => Promise<void>;
}

export function startMaintenanceWorker(
  pool: pg.Pool,
  config: AppConfig,
  clock: Clock,
): CleanupWorkerHandle {
  let running = false;

  const runOnce = async () => {
    if (running) return;
    running = true;
    try {
      const now = clock.now();
      const tenMinAgo = new Date(now.getTime() - 10 * 60_000);
      const workspaceGraceCutoff = new Date(now.getTime() - 60 * 60_000);

      // 1. Delete expired replay proof rows strictly after their retention window
      await pool.query(
        `DELETE FROM request_proofs
         WHERE id IN (
           SELECT id FROM request_proofs WHERE expires_at < $1 LIMIT 500
         )`,
        [now],
      );

      // 2. Delete expired login transactions, join grants, and challenges after short audit retention
      await pool.query(
        `DELETE FROM security_challenges
         WHERE id IN (
           SELECT id FROM security_challenges WHERE expires_at < $1 LIMIT 500
         )`,
        [tenMinAgo],
      );
      await pool.query(
        `DELETE FROM login_transactions
         WHERE id IN (
           SELECT id FROM login_transactions WHERE expires_at < $1 LIMIT 500
         )`,
        [tenMinAgo],
      );
      await pool.query(
        `DELETE FROM workspace_join_grants
         WHERE id IN (
           SELECT id FROM workspace_join_grants WHERE expires_at < $1 LIMIT 500
         )`,
        [tenMinAgo],
      );

      // 3. Expire overdue workspaces and delete old expired/revoked workspaces after grace
      await pool.query(
        `UPDATE workspaces SET status = 'EXPIRED'
         WHERE status = 'ACTIVE' AND expires_at <= $1`,
        [now],
      );
      await pool.query(
        `DELETE FROM workspaces
         WHERE id IN (
           SELECT id FROM workspaces
           WHERE (status = 'EXPIRED' AND expires_at < $1)
              OR (status = 'REVOKED' AND reset_at IS NOT NULL AND reset_at < $1)
           LIMIT 20
         )`,
        [workspaceGraceCutoff],
      );
    } catch {
      // Background cleanup is non-fatal; auth correctness never depends on it
    } finally {
      running = false;
    }
  };

  const timer = setInterval(() => {
    void runOnce();
  }, 60_000);
  timer.unref();

  return {
    stop: () => clearInterval(timer),
    runOnce,
  };
}
