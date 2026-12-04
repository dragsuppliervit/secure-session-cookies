import crypto from 'node:crypto';
import type pg from 'pg';
import { ERROR_CODES, type JoinLabel } from '@hassp/protocol';
import type { AppConfig, Clock } from '../../config/env.js';
import { withTransaction } from '../../database/pool.js';
import {
  hashPassword,
  randomBytes32,
  randomToken32Base64url,
  sha256Buffer,
} from '../crypto/server-crypto.js';
import { insertSecurityEvent } from '../monitoring/events.js';
import { AppError } from '../../plugins/errors.js';

export interface ProvisionedWorkspaceResult {
  workspace: {
    id: string;
    label: string;
    expiresAt: string;
  };
  controllerToken: string;
  credentials: {
    traditional: { username: string; password: string };
    hassp: { username: string; password: string };
  };
}

function generateDemoPassword(): string {
  // 16 readable high-entropy characters (no ambiguous whitespace)
  return `Demo-${crypto.randomBytes(9).toString('base64url')}`;
}

async function provisionWorkspaceInTx(
  client: pg.PoolClient,
  config: AppConfig,
  clock: Clock,
  opts?: { labelPrefix?: string; isLabFixture?: boolean },
): Promise<ProvisionedWorkspaceResult> {
  const now = clock.now();
  const expiresAt = new Date(now.getTime() + config.WORKSPACE_TTL_SECONDS * 1000);
  const shortTag = crypto.randomBytes(3).toString('hex').toUpperCase();
  const label = `${opts?.labelPrefix ?? 'Demo'} ${shortTag}`;
  const isLabFixture = opts?.isLabFixture ?? false;

  if (!isLabFixture) {
    // Expire overdue workspaces opportunistically and enforce cap
    await client.query(
      `UPDATE workspaces SET status = 'EXPIRED'
       WHERE status = 'ACTIVE' AND expires_at <= $1`,
      [now],
    );
    const countRes = await client.query<{ cnt: string }>(
      `SELECT count(*)::text AS cnt FROM workspaces
       WHERE status = 'ACTIVE' AND is_lab_fixture = false AND expires_at > $1`,
      [now],
    );
    const activeCount = Number(countRes.rows[0]?.cnt ?? '0');
    if (activeCount >= config.MAX_ACTIVE_WORKSPACES) {
      throw new AppError({
        statusCode: 429,
        code: ERROR_CODES.RATE_LIMIT_EXCEEDED,
        message: 'Maximum active demo workspaces reached; try again later',
        retryAfterSeconds: 60,
      });
    }
  }

  const wsRes = await client.query<{ id: string; label: string; expires_at: Date }>(
    `INSERT INTO workspaces (label, is_lab_fixture, created_at, expires_at, status)
     VALUES ($1, $2, $3, $4, 'ACTIVE')
     RETURNING id, label, expires_at`,
    [label, isLabFixture, now, expiresAt],
  );
  const ws = wsRes.rows[0]!;

  const tradUsername = 'alice_trad';
  const hasspUsername = 'bob_hassp';
  const tradPassword = generateDemoPassword();
  const hasspPassword = generateDemoPassword();

  const [tradPasswordHash, hasspPasswordHash] = await Promise.all([
    hashPassword(tradPassword, config),
    hashPassword(hasspPassword, config),
  ]);

  const tradUserRes = await client.query<{ id: string }>(
    `INSERT INTO users (workspace_id, username, password_hash, display_name, mode, status, webauthn_user_handle, created_at)
     VALUES ($1, $2, $3, $4, 'TRADITIONAL', 'ACTIVE', $5, $6)
     RETURNING id`,
    [ws.id, tradUsername, tradPasswordHash, 'Alice (Traditional)', randomBytes32(), now],
  );
  const tradUserId = tradUserRes.rows[0]!.id;

  const hasspUserRes = await client.query<{ id: string }>(
    `INSERT INTO users (workspace_id, username, password_hash, display_name, mode, status, webauthn_user_handle, created_at)
     VALUES ($1, $2, $3, $4, 'HASSP', 'ACTIVE', $5, $6)
     RETURNING id`,
    [ws.id, hasspUsername, hasspPasswordHash, 'Bob (HASSP)', randomBytes32(), now],
  );
  const hasspUserId = hasspUserRes.rows[0]!.id;

  // Create identical starting dummy accounts & transaction history for fair comparison
  const tradAcctRes = await client.query<{ id: string }>(
    `INSERT INTO accounts (workspace_id, user_id, account_number, balance, currency, created_at)
     VALUES ($1, $2, $3, '25000.00', 'INR', $4)
     RETURNING id`,
    [ws.id, tradUserId, `TRAD-${shortTag}-01`, now],
  );
  const hasspAcctRes = await client.query<{ id: string }>(
    `INSERT INTO accounts (workspace_id, user_id, account_number, balance, currency, created_at)
     VALUES ($1, $2, $3, '25000.00', 'INR', $4)
     RETURNING id`,
    [ws.id, hasspUserId, `HASSP-${shortTag}-02`, now],
  );

  const seedTime1 = new Date(now.getTime() - 7200_000);
  const seedTime2 = new Date(now.getTime() - 3600_000);
  for (const acctId of [tradAcctRes.rows[0]!.id, hasspAcctRes.rows[0]!.id]) {
    await client.query(
      `INSERT INTO transactions (workspace_id, account_id, amount, direction, description, status, idempotency_key, created_at)
       VALUES
         ($1, $2, '26250.00', 'CREDIT', 'Opening Demo Deposit (Simulated)', 'COMPLETED', $3, $4),
         ($1, $2, '1250.00', 'DEBIT', 'Demo Utility Co. (Simulated)', 'COMPLETED', $5, $6)`,
      [ws.id, acctId, crypto.randomUUID(), seedTime1, crypto.randomUUID(), seedTime2],
    );
  }

  // Controller C membership
  const controllerToken = randomToken32Base64url();
  const controllerTokenHash = sha256Buffer(controllerToken);
  await client.query(
    `INSERT INTO workspace_members (workspace_id, token_hash, role, label, assigned_user_id, created_at, expires_at)
     VALUES ($1, $2, 'CONTROLLER', 'C', NULL, $3, $4)`,
    [ws.id, controllerTokenHash, now, expiresAt],
  );

  if (!isLabFixture) {
    await insertSecurityEvent(client, {
      workspaceId: ws.id,
      eventType: 'WORKSPACE_CREATED',
      severity: 'INFO',
      clientLabel: 'C',
      metadata: { label: ws.label },
    });
  }

  return {
    workspace: {
      id: ws.id,
      label: ws.label,
      expiresAt: ws.expires_at.toISOString(),
    },
    controllerToken,
    credentials: {
      traditional: { username: tradUsername, password: tradPassword },
      hassp: { username: hasspUsername, password: hasspPassword },
    },
  };
}

export async function createWorkspace(
  pool: pg.Pool,
  config: AppConfig,
  clock: Clock,
  opts?: { labelPrefix?: string; isLabFixture?: boolean },
): Promise<ProvisionedWorkspaceResult> {
  return withTransaction(pool, (client) => provisionWorkspaceInTx(client, config, clock, opts));
}

export async function createJoinGrant(
  pool: pg.Pool,
  config: AppConfig,
  clock: Clock,
  params: {
    workspaceId: string;
    controllerMemberId: string;
    label: JoinLabel;
  },
): Promise<{ label: JoinLabel; code: string; expiresAt: string }> {
  return withTransaction(pool, async (client) => {
    const now = clock.now();
    const wsRes = await client.query<{ status: string; expires_at: Date }>(
      `SELECT status, expires_at FROM workspaces WHERE id = $1 FOR KEY SHARE`,
      [params.workspaceId],
    );
    const ws = wsRes.rows[0];
    if (!ws || ws.status !== 'ACTIVE' || now >= ws.expires_at) {
      throw new AppError({
        statusCode: 410,
        code: ERROR_CODES.WORKSPACE_EXPIRED,
        message: 'Workspace expired or revoked',
      });
    }

    const expectedMode = params.label === 'A' ? 'TRADITIONAL' : 'HASSP';
    const userRes = await client.query<{ id: string }>(
      `SELECT id FROM users WHERE workspace_id = $1 AND mode = $2 AND status = 'ACTIVE' LIMIT 1`,
      [params.workspaceId, expectedMode],
    );
    const user = userRes.rows[0];
    if (!user) {
      throw new AppError({
        statusCode: 400,
        code: ERROR_CODES.INVALID_REQUEST,
        message: 'Target workspace demo user unavailable',
      });
    }

    const code = `HJOIN-${crypto.randomBytes(16).toString('base64url')}`;
    const codeHash = sha256Buffer(code);
    const grantExpires = new Date(
      Math.min(now.getTime() + config.JOIN_GRANT_TTL_SECONDS * 1000, ws.expires_at.getTime()),
    );

    await client.query(
      `INSERT INTO workspace_join_grants (workspace_id, code_hash, label, issued_by_member_id, assigned_user_id, created_at, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [params.workspaceId, codeHash, params.label, params.controllerMemberId, user.id, now, grantExpires],
    );

    await insertSecurityEvent(client, {
      workspaceId: params.workspaceId,
      eventType: 'JOIN_GRANT_ISSUED',
      severity: 'INFO',
      clientLabel: 'C',
      metadata: { targetLabel: params.label, mode: expectedMode.toLowerCase() },
    });

    return {
      label: params.label,
      code,
      expiresAt: grantExpires.toISOString(),
    };
  });
}

export async function consumeJoinGrant(
  pool: pg.Pool,
  clock: Clock,
  code: string,
): Promise<{
  workspaceId: string;
  label: JoinLabel;
  mode: 'traditional' | 'hassp';
  expiresAt: string;
  memberToken: string;
}> {
  return withTransaction(pool, async (client) => {
    const now = clock.now();
    const codeHash = sha256Buffer(code);

    // Conditional single-use consumption
    const grantRes = await client.query<{
      id: string;
      workspace_id: string;
      label: JoinLabel;
      assigned_user_id: string;
    }>(
      `UPDATE workspace_join_grants
       SET consumed_at = $1
       WHERE code_hash = $2 AND consumed_at IS NULL AND expires_at > $1
       RETURNING id, workspace_id, label, assigned_user_id`,
      [now, codeHash],
    );
    const grant = grantRes.rows[0];
    if (!grant) {
      throw new AppError({
        statusCode: 401,
        code: ERROR_CODES.INVALID_CREDENTIAL,
        message: 'Join code is invalid, expired, or already used',
      });
    }

    const wsRes = await client.query<{ status: string; expires_at: Date }>(
      `SELECT status, expires_at FROM workspaces WHERE id = $1 FOR KEY SHARE`,
      [grant.workspace_id],
    );
    const ws = wsRes.rows[0];
    if (!ws || ws.status !== 'ACTIVE' || now >= ws.expires_at) {
      throw new AppError({
        statusCode: 410,
        code: ERROR_CODES.WORKSPACE_EXPIRED,
        message: 'Workspace expired or revoked',
      });
    }

    const memberToken = randomToken32Base64url();
    const memberTokenHash = sha256Buffer(memberToken);
    await client.query(
      `INSERT INTO workspace_members (workspace_id, token_hash, role, label, assigned_user_id, created_at, expires_at)
       VALUES ($1, $2, 'MEMBER', $3, $4, $5, $6)`,
      [grant.workspace_id, memberTokenHash, grant.label, grant.assigned_user_id, now, ws.expires_at],
    );

    const mode = grant.label === 'A' ? 'traditional' : 'hassp';
    await insertSecurityEvent(client, {
      workspaceId: grant.workspace_id,
      eventType: 'MEMBER_JOINED',
      severity: 'INFO',
      clientLabel: grant.label,
      metadata: { label: grant.label, mode },
    });

    return {
      workspaceId: grant.workspace_id,
      label: grant.label,
      mode,
      expiresAt: ws.expires_at.toISOString(),
      memberToken,
    };
  });
}

export async function resetWorkspace(
  pool: pg.Pool,
  config: AppConfig,
  clock: Clock,
  oldWorkspaceId: string,
): Promise<ProvisionedWorkspaceResult> {
  return withTransaction(pool, async (client) => {
    const now = clock.now();
    // Lock the old workspace exclusively so no in-flight banking/recovery tx can commit after reset
    const lockRes = await client.query<{ id: string; status: string }>(
      `SELECT id, status FROM workspaces WHERE id = $1 FOR UPDATE`,
      [oldWorkspaceId],
    );
    const oldWs = lockRes.rows[0];
    if (!oldWs || oldWs.status === 'REVOKED') {
      throw new AppError({
        statusCode: 410,
        code: ERROR_CODES.WORKSPACE_EXPIRED,
        message: 'Workspace already reset or expired',
      });
    }

    await client.query(
      `UPDATE workspaces SET status = 'REVOKED', reset_at = $2 WHERE id = $1`,
      [oldWorkspaceId, now],
    );
    await client.query(
      `UPDATE workspace_members SET revoked_at = $2 WHERE workspace_id = $1 AND revoked_at IS NULL`,
      [oldWorkspaceId, now],
    );
    await client.query(
      `UPDATE traditional_sessions SET revoked_at = $2, revocation_reason = 'WORKSPACE_RESET'
       WHERE workspace_id = $1 AND revoked_at IS NULL`,
      [oldWorkspaceId, now],
    );
    await client.query(
      `UPDATE session_families
       SET state = 'TERMINATED', prior_state = NULL, terminated_at = $2, termination_reason = 'WORKSPACE_RESET'
       WHERE workspace_id = $1 AND state <> 'TERMINATED'`,
      [oldWorkspaceId, now],
    );
    await client.query(
      `UPDATE session_generations
       SET status = 'REVOKED', revoked_at = $2, reason = 'WORKSPACE_RESET'
       WHERE workspace_id = $1 AND status = 'CURRENT'`,
      [oldWorkspaceId, now],
    );
    await client.query(
      `UPDATE session_credentials
       SET status = 'REVOKED', revoked_at = $2
       WHERE workspace_id = $1 AND status = 'ACTIVE'`,
      [oldWorkspaceId, now],
    );
    await client.query(
      `UPDATE security_challenges
       SET invalidated_at = $2
       WHERE workspace_id = $1 AND consumed_at IS NULL AND invalidated_at IS NULL`,
      [oldWorkspaceId, now],
    );
    await client.query(
      `UPDATE transfer_intents
       SET state = 'INVALIDATED'
       WHERE workspace_id = $1 AND state IN ('PREPARED', 'AUTHORIZED')`,
      [oldWorkspaceId],
    );

    return provisionWorkspaceInTx(client, config, clock);
  });
}
