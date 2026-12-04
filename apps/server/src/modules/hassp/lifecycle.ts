import type pg from 'pg';
import type { SessionState } from '@hassp/protocol';
import type { AppConfig, Clock } from '../../config/env.js';
import { insertSecurityEvent } from '../monitoring/events.js';

export interface LockedFamilyRow {
  id: string;
  workspace_id: string;
  user_id: string;
  device_id: string;
  state: SessionState;
  prior_state: 'DORMANT' | 'LOCKED' | null;
  current_generation: number;
  risk_score: number;
  risk_reasons: string[];
  recovery_count: number;
  created_at: Date;
  last_activity_at: Date;
  idle_deadline: Date;
  recovery_deadline: Date | null;
  absolute_expires_at: Date;
  last_verified_at: Date;
  terminated_at: Date | null;
  termination_reason: string | null;
  last_verified_ip_signal: Buffer | null;
  last_verified_ua_hash: Buffer | null;
}

export async function terminateFamilyInTx(
  client: pg.PoolClient,
  familyId: string,
  workspaceId: string,
  now: Date,
  reason: string,
): Promise<void> {
  await client.query(
    `UPDATE session_families
     SET state = 'TERMINATED',
         prior_state = NULL,
         terminated_at = $2,
         termination_reason = $3
     WHERE id = $1 AND state <> 'TERMINATED'`,
    [familyId, now, reason],
  );
  await client.query(
    `UPDATE session_generations
     SET status = 'REVOKED', revoked_at = $2, reason = $3
     WHERE family_id = $1 AND status = 'CURRENT'`,
    [familyId, now, reason],
  );
  await client.query(
    `UPDATE session_credentials
     SET status = 'REVOKED', revoked_at = $2
     WHERE generation_id IN (SELECT id FROM session_generations WHERE family_id = $1)
       AND status = 'ACTIVE'`,
    [familyId, now],
  );
  await client.query(
    `UPDATE security_challenges
     SET invalidated_at = $2
     WHERE generation_id IN (SELECT id FROM session_generations WHERE family_id = $1)
       AND consumed_at IS NULL AND invalidated_at IS NULL`,
    [familyId, now],
  );
  await client.query(
    `UPDATE transfer_intents
     SET state = 'INVALIDATED'
     WHERE family_id = $1 AND state IN ('PREPARED', 'AUTHORIZED')`,
    [familyId],
  );
  await insertSecurityEvent(client, {
    workspaceId,
    familyId,
    eventType: 'FAMILY_TERMINATED',
    severity: 'WARN',
    clientLabel: 'B',
    metadata: { reason },
  });
}

export async function lockFamilyInTx(
  client: pg.PoolClient,
  config: AppConfig,
  family: LockedFamilyRow,
  now: Date,
  reason: string,
): Promise<LockedFamilyRow> {
  if (family.state === 'TERMINATED') return family;
  const recoveryDeadline = new Date(
    Math.min(
      now.getTime() + config.RECOVERY_WINDOW_SECONDS * 1000,
      family.absolute_expires_at.getTime(),
    ),
  );
  if (now >= recoveryDeadline) {
    await terminateFamilyInTx(client, family.id, family.workspace_id, now, 'LOCK_WINDOW_EXPIRED');
    return {
      ...family,
      state: 'TERMINATED',
      prior_state: null,
      terminated_at: now,
      termination_reason: 'LOCK_WINDOW_EXPIRED',
    };
  }

  await client.query(
    `UPDATE session_families
     SET state = 'LOCKED', prior_state = NULL, recovery_deadline = $2
     WHERE id = $1`,
    [family.id, recoveryDeadline],
  );
  await client.query(
    `UPDATE session_credentials
     SET status = 'REVOKED', revoked_at = $2
     WHERE generation_id IN (SELECT id FROM session_generations WHERE family_id = $1 AND status = 'CURRENT')
       AND credential_type = 'ACCESS' AND status = 'ACTIVE'`,
    [family.id, now],
  );
  await client.query(
    `UPDATE transfer_intents
     SET state = 'INVALIDATED'
     WHERE family_id = $1 AND state IN ('PREPARED', 'AUTHORIZED')`,
    [family.id],
  );
  await insertSecurityEvent(client, {
    workspaceId: family.workspace_id,
    familyId: family.id,
    eventType: 'FAMILY_LOCKED',
    severity: 'HIGH',
    clientLabel: 'B',
    metadata: { reason, recoveryDeadline: recoveryDeadline.toISOString() },
  });

  return {
    ...family,
    state: 'LOCKED',
    prior_state: null,
    recovery_deadline: recoveryDeadline,
  };
}

/**
 * Normalizes family deadlines & state under family row lock (`FOR UPDATE`).
 * Precedence:
 * 1. Already TERMINATED / User or Device revoked
 * 2. Absolute hard expiry (now >= absolute_expires_at)
 * 3. Expired pending challenge -> rollback RECOVERING to prior_state (keep deadline!)
 * 4. ACTIVE idle deadline (now >= idle_deadline) -> DORMANT or TERMINATED if recovery_deadline elapsed
 * 5. DORMANT/LOCKED recovery deadline (now >= recovery_deadline) -> TERMINATED
 */
export async function normalizeFamilyStateInTx(
  client: pg.PoolClient,
  config: AppConfig,
  clock: Clock,
  familyId: string,
): Promise<LockedFamilyRow | null> {
  const res = await client.query<LockedFamilyRow & { user_status: string; device_status: string }>(
    `SELECT f.*, u.status AS user_status, d.status AS device_status
     FROM session_families f
     JOIN users u ON u.workspace_id = f.workspace_id AND u.id = f.user_id
     JOIN devices d ON d.workspace_id = f.workspace_id AND d.id = f.device_id
     WHERE f.id = $1
     FOR UPDATE OF f`,
    [familyId],
  );
  const row = res.rows[0];
  if (!row) return null;

  let family: LockedFamilyRow = row;
  const now = clock.now();

  if (family.state === 'TERMINATED') {
    return family;
  }

  if (row.user_status !== 'ACTIVE' || row.device_status !== 'ACTIVE') {
    await terminateFamilyInTx(client, family.id, family.workspace_id, now, 'PRINCIPAL_REVOKED');
    return {
      ...family,
      state: 'TERMINATED',
      prior_state: null,
      terminated_at: now,
      termination_reason: 'PRINCIPAL_REVOKED',
    };
  }

  // 2. Hard absolute deadline
  if (now >= family.absolute_expires_at) {
    await terminateFamilyInTx(client, family.id, family.workspace_id, now, 'ABSOLUTE_EXPIRED');
    return {
      ...family,
      state: 'TERMINATED',
      prior_state: null,
      terminated_at: now,
      termination_reason: 'ABSOLUTE_EXPIRED',
    };
  }

  // 3. Pending challenge expiry (expire old records before any decision)
  const expiredChalRes = await client.query<{ id: string; purpose: string }>(
    `UPDATE security_challenges
     SET invalidated_at = $2
     WHERE generation_id IN (SELECT id FROM session_generations WHERE family_id = $1)
       AND consumed_at IS NULL
       AND invalidated_at IS NULL
       AND expires_at <= $2
     RETURNING id, purpose`,
    [family.id, now],
  );

  if (expiredChalRes.rowCount && family.state === 'RECOVERING') {
    const hasRecExpire = expiredChalRes.rows.some(
      (c) => c.purpose === 'RECOVERY' || c.purpose === 'UNLOCK',
    );
    if (hasRecExpire) {
      const restoredState: SessionState = family.prior_state ?? 'DORMANT';
      await client.query(
        `UPDATE session_families SET state = $2, prior_state = NULL WHERE id = $1`,
        [family.id, restoredState],
      );
      await insertSecurityEvent(client, {
        workspaceId: family.workspace_id,
        familyId: family.id,
        eventType: 'RECOVERY_CHALLENGE_EXPIRED',
        severity: 'WARN',
        clientLabel: 'B',
        metadata: { restoredState },
      });
      family = { ...family, state: restoredState, prior_state: null };
    }
  }

  // 4. ACTIVE -> DORMANT (or TERMINATED if recovery window already elapsed)
  if (family.state === 'ACTIVE' && now >= family.idle_deadline) {
    const recoveryDeadline = new Date(
      Math.min(
        family.idle_deadline.getTime() + config.RECOVERY_WINDOW_SECONDS * 1000,
        family.absolute_expires_at.getTime(),
      ),
    );
    if (now >= recoveryDeadline) {
      await terminateFamilyInTx(
        client,
        family.id,
        family.workspace_id,
        now,
        'RECOVERY_WINDOW_EXPIRED',
      );
      return {
        ...family,
        state: 'TERMINATED',
        prior_state: null,
        terminated_at: now,
        termination_reason: 'RECOVERY_WINDOW_EXPIRED',
      };
    }

    await client.query(
      `UPDATE session_families
       SET state = 'DORMANT', prior_state = NULL, recovery_deadline = $2
       WHERE id = $1`,
      [family.id, recoveryDeadline],
    );
    // Immediately expire/revoke current ACCESS credential
    await client.query(
      `UPDATE session_credentials
       SET status = 'EXPIRED', revoked_at = $2
       WHERE generation_id IN (SELECT id FROM session_generations WHERE family_id = $1 AND status = 'CURRENT')
         AND credential_type = 'ACCESS' AND status = 'ACTIVE'`,
      [family.id, now],
    );
    await client.query(
      `UPDATE transfer_intents
       SET state = 'INVALIDATED'
       WHERE family_id = $1 AND state IN ('PREPARED', 'AUTHORIZED')`,
      [family.id],
    );
    await insertSecurityEvent(client, {
      workspaceId: family.workspace_id,
      familyId: family.id,
      eventType: 'SESSION_BECAME_DORMANT',
      severity: 'INFO',
      clientLabel: 'B',
      metadata: {
        idleDeadline: family.idle_deadline.toISOString(),
        recoveryDeadline: recoveryDeadline.toISOString(),
      },
    });
    family = {
      ...family,
      state: 'DORMANT',
      prior_state: null,
      recovery_deadline: recoveryDeadline,
    };
  }

  // 5. DORMANT / LOCKED / RECOVERING recovery deadline check
  if (
    (family.state === 'DORMANT' || family.state === 'LOCKED' || family.state === 'RECOVERING') &&
    family.recovery_deadline &&
    now >= family.recovery_deadline
  ) {
    await terminateFamilyInTx(
      client,
      family.id,
      family.workspace_id,
      now,
      'RECOVERY_WINDOW_EXPIRED',
    );
    return {
      ...family,
      state: 'TERMINATED',
      prior_state: null,
      terminated_at: now,
      termination_reason: 'RECOVERY_WINDOW_EXPIRED',
    };
  }

  return family;
}
