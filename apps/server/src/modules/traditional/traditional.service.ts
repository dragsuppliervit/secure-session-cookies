import type { FastifyRequest } from 'fastify';
import type pg from 'pg';
import {
  COOKIES,
  ERROR_CODES,
  isValidOpaque32Token,
  type TraditionalSessionMetadataDto,
} from '@hassp/protocol';
import type { AppConfig, Clock } from '../../config/env.js';
import type { WorkspaceMembershipPrincipal } from '../../middleware/workspace.js';
import { getSingleCookieOrThrow } from '../../plugins/cookies.js';
import { AppError, forbidden, unauthorized } from '../../plugins/errors.js';
import {
  fingerprintHex,
  randomToken32Base64url,
  sha256Buffer,
  verifyPassword,
} from '../crypto/server-crypto.js';
import { insertSecurityEvent } from '../monitoring/events.js';

export interface TraditionalPrincipal {
  workspaceId: string;
  userId: string;
  traditionalSessionId: string;
  sidFingerprint: string;
  idleExpiresAt: Date;
  absoluteExpiresAt: Date;
}

const DUMMY_ARGON2_HASH =
  '$argon2id$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';

export async function loginTraditionalInTx(
  client: pg.PoolClient,
  config: AppConfig,
  clock: Clock,
  ws: WorkspaceMembershipPrincipal,
  username: string,
  password: string,
): Promise<{
  token: string;
  sessionId: string;
  metadata: TraditionalSessionMetadataDto;
}> {
  if (ws.role !== 'MEMBER' || ws.assignedMode !== 'TRADITIONAL' || !ws.assignedUserId) {
    throw forbidden('Only Traditional member A may log in via traditional mode');
  }

  const now = clock.now();
  const userRes = await client.query<{
    id: string;
    username: string;
    password_hash: string;
    status: string;
  }>(
    `SELECT id, username, password_hash, status
     FROM users
     WHERE workspace_id = $1 AND id = $2 AND mode = 'TRADITIONAL'`,
    [ws.workspaceId, ws.assignedUserId],
  );
  const user = userRes.rows[0];

  if (!user || user.status !== 'ACTIVE' || user.username !== username) {
    await verifyPassword(DUMMY_ARGON2_HASH, password);
    throw unauthorized('Invalid username or password', ERROR_CODES.INVALID_CREDENTIAL);
  }

  const validPwd = await verifyPassword(user.password_hash, password);
  if (!validPwd) {
    throw unauthorized('Invalid username or password', ERROR_CODES.INVALID_CREDENTIAL);
  }

  // Revoke any previous active traditional sessions for this user
  await client.query(
    `UPDATE traditional_sessions
     SET revoked_at = $3, revocation_reason = 'NEW_LOGIN'
     WHERE workspace_id = $1 AND user_id = $2 AND revoked_at IS NULL`,
    [ws.workspaceId, user.id, now],
  );

  const token = randomToken32Base64url();
  const tokenHash = sha256Buffer(token);
  const sidFingerprint = fingerprintHex(tokenHash);
  const absExpires = new Date(
    Math.min(
      now.getTime() + config.ABSOLUTE_SESSION_TTL_SECONDS * 1000,
      ws.workspaceExpiresAt.getTime(),
    ),
  );
  const idleExpires = new Date(
    Math.min(now.getTime() + config.IDLE_TIMEOUT_SECONDS * 1000, absExpires.getTime()),
  );

  const insRes = await client.query<{ id: string }>(
    `INSERT INTO traditional_sessions (
       workspace_id, user_id, token_hash, created_at, last_activity_at, idle_expires_at, absolute_expires_at
     ) VALUES ($1, $2, $3, $4, $4, $5, $6)
     RETURNING id`,
    [ws.workspaceId, user.id, tokenHash, now, idleExpires, absExpires],
  );
  const sessionId = insRes.rows[0]!.id;

  await insertSecurityEvent(client, {
    workspaceId: ws.workspaceId,
    traditionalSessionId: sessionId,
    eventType: 'TRADITIONAL_LOGIN',
    severity: 'INFO',
    clientLabel: 'A',
    metadata: { sidFingerprint },
  });

  return {
    token,
    sessionId,
    metadata: {
      mode: 'traditional',
      state: 'ACTIVE',
      sidFingerprint,
      serverNow: now.toISOString(),
      idleDeadline: idleExpires.toISOString(),
      absoluteExpiresAt: absExpires.toISOString(),
    },
  };
}

export async function authenticateTraditionalInTx(
  client: pg.PoolClient,
  req: FastifyRequest,
  config: AppConfig,
  clock: Clock,
  ws: WorkspaceMembershipPrincipal,
  opts?: { updateActivity?: boolean },
): Promise<TraditionalPrincipal> {
  if (ws.role !== 'MEMBER' || ws.assignedMode !== 'TRADITIONAL' || !ws.assignedUserId) {
    if (req.telemetry) {
      req.telemetry.checks.push({
        label: 'Mode authorization',
        result: 'FAIL',
        reasonCode: 'MODE_MISMATCH',
      });
    }
    throw forbidden('Traditional session required');
  }

  const rawToken = getSingleCookieOrThrow(req.headers.cookie, COOKIES.TRADITIONAL);
  if (!rawToken || !isValidOpaque32Token(rawToken)) {
    if (req.telemetry) {
      req.telemetry.checks.push({
        label: 'Cookie & bearer token',
        result: 'FAIL',
        reasonCode: 'TRAD_COOKIE_MISSING_OR_MALFORMED',
      });
    }
    throw unauthorized('Traditional session cookie missing or invalid', ERROR_CODES.INVALID_CREDENTIAL);
  }

  const tokenHash = sha256Buffer(rawToken);
  const sidFingerprint = fingerprintHex(tokenHash);
  const now = clock.now();

  const sessRes = await client.query<{
    id: string;
    user_id: string;
    idle_expires_at: Date;
    absolute_expires_at: Date;
    revoked_at: Date | null;
    revocation_reason: string | null;
  }>(
    `SELECT id, user_id, idle_expires_at, absolute_expires_at, revoked_at, revocation_reason
     FROM traditional_sessions
     WHERE workspace_id = $1 AND user_id = $2 AND token_hash = $3
     FOR UPDATE`,
    [ws.workspaceId, ws.assignedUserId, tokenHash],
  );

  const sess = sessRes.rows[0];
  if (!sess) {
    if (req.telemetry) {
      req.telemetry.checks.push({
        label: 'Cookie & bearer token',
        result: 'FAIL',
        reasonCode: 'TRAD_TOKEN_UNKNOWN',
      });
    }
    throw unauthorized('Session not found', ERROR_CODES.INVALID_CREDENTIAL);
  }

  if (req.telemetry) {
    req.telemetry.traditionalSessionId = sess.id;
    req.telemetry.clientLabel = 'A';
    req.telemetry.mode = 'traditional';
    req.telemetry.checks.push({
      label: 'Cookie & bearer token',
      result: 'PASS',
    });
    req.telemetry.checks.push({
      label: 'Proof verification',
      result: 'NOT_APPLICABLE',
      reasonCode: 'BASELINE_BEARER_MODE',
    });
    req.telemetry.checks.push({
      label: 'Replay check',
      result: 'NOT_APPLICABLE',
      reasonCode: 'BASELINE_BEARER_MODE',
    });
  }

  if (sess.revoked_at) {
    if (req.telemetry) {
      req.telemetry.checks.push({
        label: 'Lifecycle & deadline',
        result: 'FAIL',
        reasonCode: sess.revocation_reason ?? 'REVOKED',
      });
    }
    throw new AppError({
      statusCode: 401,
      code: ERROR_CODES.CREDENTIAL_EXPIRED,
      message: 'Traditional session has ended; please sign in again',
      internalReason: sess.revocation_reason ?? 'REVOKED',
    });
  }

  if (now >= sess.absolute_expires_at) {
    await client.query(
      `UPDATE traditional_sessions SET revoked_at = $2, revocation_reason = 'ABSOLUTE_EXPIRED' WHERE id = $1`,
      [sess.id, now],
    );
    if (req.telemetry) {
      req.telemetry.checks.push({
        label: 'Lifecycle & deadline',
        result: 'FAIL',
        reasonCode: 'ABSOLUTE_EXPIRED',
      });
    }
    throw new AppError({
      statusCode: 401,
      code: ERROR_CODES.CREDENTIAL_EXPIRED,
      message: 'Traditional session absolute expiry reached; please sign in again',
      internalReason: 'ABSOLUTE_EXPIRED',
    });
  }

  if (now >= sess.idle_expires_at) {
    await client.query(
      `UPDATE traditional_sessions SET revoked_at = $2, revocation_reason = 'IDLE_EXPIRED' WHERE id = $1`,
      [sess.id, now],
    );
    if (req.telemetry) {
      req.telemetry.checks.push({
        label: 'Lifecycle & deadline',
        result: 'FAIL',
        reasonCode: 'IDLE_EXPIRED',
      });
    }
    throw new AppError({
      statusCode: 401,
      code: ERROR_CODES.CREDENTIAL_EXPIRED,
      message: 'Traditional session expired due to inactivity; please sign in again',
      internalReason: 'IDLE_EXPIRED',
    });
  }

  let nextIdle = sess.idle_expires_at;
  if (opts?.updateActivity) {
    nextIdle = new Date(
      Math.min(now.getTime() + config.IDLE_TIMEOUT_SECONDS * 1000, sess.absolute_expires_at.getTime()),
    );
    await client.query(
      `UPDATE traditional_sessions SET last_activity_at = $2, idle_expires_at = $3 WHERE id = $1`,
      [sess.id, now, nextIdle],
    );
  }

  if (req.telemetry) {
    req.telemetry.checks.push({
      label: 'Lifecycle & deadline',
      result: 'PASS',
    });
  }

  return {
    workspaceId: ws.workspaceId,
    userId: sess.user_id,
    traditionalSessionId: sess.id,
    sidFingerprint,
    idleExpiresAt: nextIdle,
    absoluteExpiresAt: sess.absolute_expires_at,
  };
}
