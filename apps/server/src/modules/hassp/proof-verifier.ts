import type { FastifyRequest } from 'fastify';
import type pg from 'pg';
import {
  COOKIES,
  ERROR_CODES,
  PROOF_HEADER,
  isValidHasspAccessToken,
  isValidHasspRecoveryToken,
  parseProofHeader,
  type NormalizedP256Jwk,
  type ProofPurpose,
  type RiskLevel,
} from '@hassp/protocol';
import type { AppConfig, Clock } from '../../config/env.js';
import type { WorkspaceMembershipPrincipal } from '../../middleware/workspace.js';
import { getSingleCookieOrThrow } from '../../plugins/cookies.js';
import { AppError, forbidden, unauthorized } from '../../plugins/errors.js';
import {
  sha256Base64urlNode,
  sha256Buffer,
  verifyP256SignatureNode,
} from '../crypto/server-crypto.js';
import { insertSecurityEvent } from '../monitoring/events.js';
import {
  lockFamilyInTx,
  normalizeFamilyStateInTx,
  terminateFamilyInTx,
  type LockedFamilyRow,
} from './lifecycle.js';
import { evaluateVerifiedRequestRiskInTx, scoreToRiskLevel } from './risk.js';

export interface VerifiedHasspPrincipal {
  workspaceId: string;
  userId: string;
  deviceId: string;
  devicePublicKey: NormalizedP256Jwk;
  family: LockedFamilyRow;
  generationId: string;
  sid: string;
  generationNumber: number;
  sessionPublicKey: NormalizedP256Jwk;
  credentialId: string;
  credentialType: 'ACCESS' | 'RECOVERY';
  credentialStatus: string;
  credentialExpiresAt: Date;
  riskScore: number;
  riskLevel: RiskLevel;
  riskReasons: string[];
  proofPurpose: ProofPurpose;
  proofRequestId: string;
}

const SESSION_KEY_PURPOSES = new Set<ProofPurpose>([
  'ACCESS',
  'ACTIVITY',
  'RENEW_START',
  'RENEW_COMPLETE',
  'STEP_UP_START',
  'STEP_UP_COMPLETE',
]);

const ACCESS_COOKIE_PURPOSES = new Set<ProofPurpose>([
  'ACCESS',
  'ACTIVITY',
  'STEP_UP_START',
  'STEP_UP_COMPLETE',
]);

/**
 * Validates raw HTTP target string strictly without path normalization or query reordering.
 * Rejects absolute-form URLs, backslashes, dot-segments, fragments, or invalid percent escapes.
 */
export function extractStrictOriginFormTarget(rawUrl: string | undefined): string {
  if (!rawUrl || !rawUrl.startsWith('/') || rawUrl.startsWith('//')) {
    throw new AppError({
      statusCode: 400,
      code: ERROR_CODES.INVALID_REQUEST,
      message: 'Malformed request target',
    });
  }
  if (rawUrl.includes('\\') || rawUrl.includes('#')) {
    throw new AppError({
      statusCode: 400,
      code: ERROR_CODES.INVALID_REQUEST,
      message: 'Invalid request target characters',
    });
  }
  const qIdx = rawUrl.indexOf('?');
  const pathPart = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
  const segments = pathPart.split('/');
  for (const seg of segments) {
    if (seg === '.' || seg === '..') {
      throw new AppError({
        statusCode: 400,
        code: ERROR_CODES.INVALID_REQUEST,
        message: 'Dot-segment path traversal rejected',
      });
    }
    try {
      const decoded = decodeURIComponent(seg);
      if (decoded === '.' || decoded === '..' || decoded.includes('/') || decoded.includes('\\')) {
        throw new Error('encoded traversal');
      }
    } catch {
      throw new AppError({
        statusCode: 400,
        code: ERROR_CODES.INVALID_REQUEST,
        message: 'Invalid percent encoding in target',
      });
    }
  }
  return rawUrl;
}

export type HasspGuardResult =
  | { ok: true; principal: VerifiedHasspPrincipal }
  | { ok: false; error: AppError };

/**
 * Evaluates all HASSP credential, proof, replay, lifecycle, and risk guards inside an open DB transaction.
 * IMPORTANT: Returns `{ ok: false, error }` instead of throwing for normalized state transitions so caller
 * can COMMIT persisted state transitions (e.g. ACTIVE -> DORMANT) and telemetry before responding!
 */
export async function authenticateHasspInTx(
  client: pg.PoolClient,
  req: FastifyRequest,
  config: AppConfig,
  clock: Clock,
  ws: WorkspaceMembershipPrincipal,
  opts: {
    allowedPurposes: ProofPurpose[];
    allowedStates: Array<'ACTIVE' | 'DORMANT' | 'RECOVERING' | 'LOCKED'>;
    updateActivity?: boolean;
    evaluateRisk?: boolean;
  },
): Promise<HasspGuardResult> {
  if (ws.role !== 'MEMBER' || ws.assignedMode !== 'HASSP' || !ws.assignedUserId) {
    req.telemetry?.checks.push({
      label: 'Mode authorization',
      result: 'FAIL',
      reasonCode: 'MODE_MISMATCH',
    });
    return { ok: false, error: forbidden('HASSP session required') };
  }

  if (req.telemetry) {
    req.telemetry.clientLabel = 'B';
    req.telemetry.mode = 'hassp';
  }

  // 1. Parse X-HASSP-Proof header strictly
  const rawProofHeader = req.headers[PROOF_HEADER];
  if (typeof rawProofHeader !== 'string' || rawProofHeader.length === 0) {
    req.telemetry?.checks.push({
      label: 'Request proof format',
      result: 'FAIL',
      reasonCode: 'PROOF_REQUIRED',
    });
    return {
      ok: false,
      error: unauthorized('Signed X-HASSP-Proof header required', ERROR_CODES.PROOF_REQUIRED),
    };
  }

  let parsedProof;
  try {
    parsedProof = parseProofHeader(rawProofHeader);
  } catch {
    req.telemetry?.checks.push({
      label: 'Request proof format',
      result: 'FAIL',
      reasonCode: 'INVALID_PROOF_FORMAT',
    });
    return {
      ok: false,
      error: unauthorized('Invalid X-HASSP-Proof header', ERROR_CODES.INVALID_PROOF),
    };
  }

  const { payload, payloadBytes, signatureBytes, rawHeaderBytes } = parsedProof;

  if (!opts.allowedPurposes.includes(payload.purpose)) {
    req.telemetry?.checks.push({
      label: 'Proof purpose & context',
      result: 'FAIL',
      reasonCode: 'PURPOSE_NOT_ALLOWED',
    });
    return {
      ok: false,
      error: unauthorized('Proof purpose not allowed for this endpoint', ERROR_CODES.INVALID_PROOF),
    };
  }

  // Verify origin, method, raw target, bodyHash, freshness BEFORE DB lookup
  const rawTarget = extractStrictOriginFormTarget(req.raw.url);
  const actualBodyHash = sha256Base64urlNode(req.rawBodyBuffer ?? Buffer.alloc(0));
  if (
    payload.origin !== config.APP_ORIGIN ||
    payload.method !== req.method.toUpperCase() ||
    payload.target !== rawTarget ||
    payload.bodyHash !== actualBodyHash
  ) {
    req.telemetry?.checks.push({
      label: 'Proof purpose & context',
      result: 'FAIL',
      reasonCode: 'CONTEXT_MISMATCH',
    });
    return {
      ok: false,
      error: unauthorized('Signed request context mismatch', ERROR_CODES.INVALID_PROOF),
    };
  }

  const nowSec = clock.nowSeconds();
  if (
    payload.iat < nowSec - config.REQUEST_PROOF_TTL_SECONDS ||
    payload.iat > nowSec + config.CLOCK_SKEW_SECONDS
  ) {
    req.telemetry?.checks.push({
      label: 'Proof freshness',
      result: 'FAIL',
      reasonCode: 'PROOF_EXPIRED_OR_FUTURE',
    });
    return {
      ok: false,
      error: unauthorized('Signed request timestamp out of window', ERROR_CODES.INVALID_PROOF),
    };
  }

  // 2. Select expected cookie by proof purpose
  const expectsAccessCookie = ACCESS_COOKIE_PURPOSES.has(payload.purpose);
  const expectedCookieName = expectsAccessCookie ? COOKIES.ACCESS : COOKIES.RECOVERY;
  const rawToken = getSingleCookieOrThrow(req.headers.cookie, expectedCookieName);
  const tokenValidFormat = rawToken
    ? expectsAccessCookie
      ? isValidHasspAccessToken(rawToken)
      : isValidHasspRecoveryToken(rawToken)
    : false;

  if (!rawToken || !tokenValidFormat) {
    req.telemetry?.checks.push({
      label: 'Credential cookie & type',
      result: 'FAIL',
      reasonCode: expectsAccessCookie ? 'AT_MISSING_OR_MALFORMED' : 'RT_MISSING_OR_MALFORMED',
    });
    return {
      ok: false,
      error: unauthorized('Required HASSP credential cookie missing or malformed', ERROR_CODES.INVALID_CREDENTIAL),
    };
  }

  const tokenHash = sha256Buffer(rawToken);
  const credLookup = await client.query<{
    cred_id: string;
    credential_type: 'ACCESS' | 'RECOVERY';
    cred_status: string;
    cred_expires_at: Date;
    gen_id: string;
    family_id: string;
    session_id: string;
    generation_number: number;
    session_public_key: NormalizedP256Jwk;
    gen_status: string;
    device_public_key: NormalizedP256Jwk;
    device_id: string;
  }>(
    `SELECT
       c.id AS cred_id,
       c.credential_type,
       c.status AS cred_status,
       c.expires_at AS cred_expires_at,
       g.id AS gen_id,
       g.family_id,
       g.session_id,
       g.generation_number,
       g.session_public_key,
       g.status AS gen_status,
       d.public_key AS device_public_key,
       d.id AS device_id
     FROM session_credentials c
     JOIN session_generations g ON g.workspace_id = c.workspace_id AND g.id = c.generation_id
     JOIN session_families f ON f.workspace_id = g.workspace_id AND f.id = g.family_id
     JOIN devices d ON d.workspace_id = f.workspace_id AND d.id = f.device_id
     WHERE c.workspace_id = $1
       AND f.user_id = $2
       AND c.token_hash = $3`,
    [ws.workspaceId, ws.assignedUserId, tokenHash],
  );

  const row = credLookup.rows[0];
  if (!row) {
    req.telemetry?.checks.push({
      label: 'Credential cookie & type',
      result: 'FAIL',
      reasonCode: 'CREDENTIAL_NOT_FOUND',
    });
    return {
      ok: false,
      error: unauthorized('Invalid credential', ERROR_CODES.INVALID_CREDENTIAL),
    };
  }

  const expectedType = expectsAccessCookie ? 'ACCESS' : 'RECOVERY';
  if (row.credential_type !== expectedType) {
    req.telemetry?.checks.push({
      label: 'Credential cookie & type',
      result: 'FAIL',
      reasonCode: 'CREDENTIAL_TYPE_MISMATCH',
    });
    return {
      ok: false,
      error: unauthorized('Wrong credential type for endpoint', ERROR_CODES.INVALID_CREDENTIAL),
    };
  }

  if (req.telemetry) {
    req.telemetry.familyId = row.family_id;
  }

  // 3. Lock family & normalize deadlines BEFORE checking credential validity
  const normalizedFamily = await normalizeFamilyStateInTx(client, config, clock, row.family_id);
  if (!normalizedFamily) {
    return {
      ok: false,
      error: unauthorized('Session family unavailable', ERROR_CODES.INVALID_CREDENTIAL),
    };
  }

  // 4. Verify binding of cid / sid / gen to actual cookie record
  if (
    row.cred_id !== payload.cid ||
    row.session_id !== payload.sid ||
    row.generation_number !== payload.gen
  ) {
    req.telemetry?.checks.push({
      label: 'Credential & generation binding',
      result: 'FAIL',
      reasonCode: 'PROOF_CREDENTIAL_MISMATCH',
    });
    return {
      ok: false,
      error: unauthorized('Proof metadata does not match credential', ERROR_CODES.INVALID_PROOF),
    };
  }

  // 5. Select signing key per purpose (session key vs device key) and verify ECDSA P-256 signature
  const usesSessionKey = SESSION_KEY_PURPOSES.has(payload.purpose);
  const signingKey = usesSessionKey ? row.session_public_key : row.device_public_key;
  const sigOk = verifyP256SignatureNode(signingKey, payloadBytes, signatureBytes);

  if (!sigOk) {
    req.telemetry?.checks.push({
      label: usesSessionKey ? 'Session key proof signature' : 'Device key proof signature',
      result: 'FAIL',
      reasonCode: 'SIGNATURE_INVALID',
    });
    return {
      ok: false,
      error: unauthorized('Cryptographic proof verification failed', ERROR_CODES.INVALID_PROOF),
    };
  }

  req.telemetry?.checks.push({
    label: usesSessionKey ? 'Session key proof signature' : 'Device key proof signature',
    result: 'PASS',
  });

  // 6. Signature verified! If family is TERMINATED, return 410 before generation mismatch
  if (normalizedFamily.state === 'TERMINATED') {
    req.telemetry?.checks.push({
      label: 'Session lifecycle & state',
      result: 'FAIL',
      reasonCode: normalizedFamily.termination_reason ?? 'SESSION_TERMINATED',
    });
    return {
      ok: false,
      error: new AppError({
        statusCode: 410,
        code: ERROR_CODES.SESSION_TERMINATED,
        message: 'Session has terminated; please sign in again',
      }),
    };
  }

  // Check current generation status
  if (row.gen_status !== 'CURRENT' || row.generation_number !== normalizedFamily.current_generation) {
    req.telemetry?.checks.push({
      label: 'Current generation check',
      result: 'FAIL',
      reasonCode: 'OLD_GENERATION_REVOKED',
    });
    return {
      ok: false,
      error: new AppError({
        statusCode: 409,
        code: ERROR_CODES.GENERATION_MISMATCH,
        message: 'Credential belongs to a revoked or superseded generation',
      }),
    };
  }

  // 7. Atomic replay ledger insert (ONLY after valid signature!)
  const now = clock.now();
  const replayExpiresAt = new Date(
    (payload.iat + Math.max(config.REPLAY_RETENTION_SECONDS, config.REQUEST_PROOF_TTL_SECONDS + config.CLOCK_SKEW_SECONDS)) *
      1000,
  );
  const proofHash = sha256Buffer(rawHeaderBytes);
  const replayRes = await client.query<{ id: string }>(
    `INSERT INTO request_proofs (
       workspace_id, generation_id, request_id, proof_hash, issued_at, accepted_at, expires_at, purpose
     ) VALUES ($1, $2, $3, $4, to_timestamp($5), $6, $7, $8)
     ON CONFLICT (generation_id, request_id) DO NOTHING
     RETURNING id`,
    [
      ws.workspaceId,
      row.gen_id,
      payload.rid,
      proofHash,
      payload.iat,
      now,
      replayExpiresAt,
      payload.purpose,
    ],
  );
  if (replayRes.rowCount !== 1) {
    req.telemetry?.checks.push({
      label: 'Replay uniqueness',
      result: 'FAIL',
      reasonCode: 'REPLAY_DETECTED',
    });
    await insertSecurityEvent(client, {
      workspaceId: ws.workspaceId,
      familyId: normalizedFamily.id,
      eventType: 'REPLAY_REJECTED',
      severity: 'WARN',
      clientLabel: 'B',
      metadata: { purpose: payload.purpose, rid: payload.rid },
    });
    return {
      ok: false,
      error: new AppError({
        statusCode: 409,
        code: ERROR_CODES.REPLAY_DETECTED,
        message: 'Duplicate request proof ID rejected',
      }),
    };
  }
  req.telemetry?.checks.push({ label: 'Replay uniqueness', result: 'PASS' });

  // 8. Reload credential status after normalization
  const freshCredRes = await client.query<{ status: string; expires_at: Date }>(
    `SELECT status, expires_at FROM session_credentials WHERE id = $1`,
    [row.cred_id],
  );
  const freshCred = freshCredRes.rows[0]!;

  // Check if presented credential expired / revoked
  const credExpiredByTime = now >= freshCred.expires_at;
  if (freshCred.status !== 'ACTIVE' || credExpiredByTime) {
    if (freshCred.status === 'ACTIVE' && credExpiredByTime) {
      await client.query(
        `UPDATE session_credentials SET status = 'EXPIRED', revoked_at = $2 WHERE id = $1`,
        [row.cred_id, now],
      );
    }
    if (normalizedFamily.state === 'DORMANT') {
      req.telemetry?.checks.push({
        label: 'Session lifecycle & state',
        result: 'FAIL',
        reasonCode: 'SESSION_DORMANT',
      });
      return {
        ok: false,
        error: forbidden('Session is dormant; verified recovery required', ERROR_CODES.SESSION_DORMANT),
      };
    }
    if (normalizedFamily.state === 'LOCKED') {
      req.telemetry?.checks.push({
        label: 'Session lifecycle & state',
        result: 'FAIL',
        reasonCode: 'SESSION_LOCKED',
      });
      return {
        ok: false,
        error: forbidden('Session is locked; verified unlock required', ERROR_CODES.SESSION_LOCKED),
      };
    }
    req.telemetry?.checks.push({
      label: 'Credential validity',
      result: 'FAIL',
      reasonCode: 'CREDENTIAL_EXPIRED',
    });
    return {
      ok: false,
      error: unauthorized('Credential expired or rotated', ERROR_CODES.CREDENTIAL_EXPIRED),
    };
  }

  // Check allowed states
  if (!opts.allowedStates.includes(normalizedFamily.state)) {
    req.telemetry?.checks.push({
      label: 'Session lifecycle & state',
      result: 'FAIL',
      reasonCode: `STATE_${normalizedFamily.state}`,
    });
    if (normalizedFamily.state === 'DORMANT') {
      return {
        ok: false,
        error: forbidden('Session is dormant; verified recovery required', ERROR_CODES.SESSION_DORMANT),
      };
    }
    if (normalizedFamily.state === 'LOCKED') {
      return {
        ok: false,
        error: forbidden('Session is locked; verified unlock required', ERROR_CODES.SESSION_LOCKED),
      };
    }
    return {
      ok: false,
      error: new AppError({
        statusCode: 409,
        code: ERROR_CODES.OPERATION_CONFLICT,
        message: `Operation not allowed while session is ${normalizedFamily.state}`,
      }),
    };
  }

  req.telemetry?.checks.push({
    label: 'Session lifecycle & state',
    result: 'PASS',
  });

  // 9. Risk evaluation (if enabled for this route)
  let currentFamily = normalizedFamily;
  let riskScore = normalizedFamily.risk_score;
  let riskLevel = scoreToRiskLevel(riskScore);
  let riskReasons = Array.isArray(normalizedFamily.risk_reasons)
    ? normalizedFamily.risk_reasons
    : [];

  if (opts.evaluateRisk ?? true) {
    const riskEval = await evaluateVerifiedRequestRiskInTx(client, req, config, now, {
      id: normalizedFamily.id,
      workspaceId: normalizedFamily.workspace_id,
      state: normalizedFamily.state,
      lastVerifiedIpSignal: normalizedFamily.last_verified_ip_signal,
      lastVerifiedUaHash: normalizedFamily.last_verified_ua_hash,
    });
    riskScore = riskEval.score;
    riskLevel = riskEval.level;
    riskReasons = riskEval.reasons;

    if (riskEval.shouldTerminate) {
      await terminateFamilyInTx(client, normalizedFamily.id, ws.workspaceId, now, 'CRITICAL_RISK');
      req.telemetry?.checks.push({
        label: 'Adaptive risk policy',
        result: 'FAIL',
        reasonCode: 'CRITICAL_RISK',
      });
      return {
        ok: false,
        error: new AppError({
          statusCode: 410,
          code: ERROR_CODES.SESSION_TERMINATED,
          message: 'Session terminated due to critical risk signal; sign in again',
        }),
      };
    }

    if (riskEval.shouldLock && normalizedFamily.state === 'ACTIVE') {
      await lockFamilyInTx(client, config, normalizedFamily, now, 'HIGH_RISK_SCORE');
      req.telemetry?.checks.push({
        label: 'Adaptive risk policy',
        result: 'FAIL',
        reasonCode: 'HIGH_RISK_LOCKED',
      });
      return {
        ok: false,
        error: forbidden('Session locked due to elevated risk; verified unlock required', ERROR_CODES.SESSION_LOCKED),
      };
    }

    req.telemetry?.checks.push({
      label: 'Adaptive risk policy',
      result: 'PASS',
      reasonCode: riskLevel,
    });
  }

  // 10. Explicit activity update only when ACTIVE & requested
  if (opts.updateActivity && currentFamily.state === 'ACTIVE') {
    const nextIdle = new Date(
      Math.min(
        now.getTime() + config.IDLE_TIMEOUT_SECONDS * 1000,
        currentFamily.absolute_expires_at.getTime(),
      ),
    );
    await client.query(
      `UPDATE session_families SET last_activity_at = $2, idle_deadline = $3 WHERE id = $1`,
      [currentFamily.id, now, nextIdle],
    );
    await client.query(`UPDATE devices SET last_seen_at = $2 WHERE id = $1`, [
      row.device_id,
      now,
    ]);
    currentFamily = { ...currentFamily, last_activity_at: now, idle_deadline: nextIdle };
  }

  return {
    ok: true,
    principal: {
      workspaceId: ws.workspaceId,
      userId: ws.assignedUserId,
      deviceId: row.device_id,
      devicePublicKey: row.device_public_key,
      family: currentFamily,
      generationId: row.gen_id,
      sid: row.session_id,
      generationNumber: row.generation_number,
      sessionPublicKey: row.session_public_key,
      credentialId: row.cred_id,
      credentialType: row.credential_type,
      credentialStatus: freshCred.status,
      credentialExpiresAt: freshCred.expires_at,
      riskScore,
      riskLevel,
      riskReasons,
      proofPurpose: payload.purpose,
      proofRequestId: payload.rid,
    },
  };
}

/**
 * Executes a HASSP-guarded transaction that ALWAYS commits normalized state transitions
 * (e.g. ACTIVE -> DORMANT, DORMANT -> TERMINATED) even when the guard denies the request.
 */
export async function executeHasspGuardedTx<T>(
  pool: pg.Pool,
  req: FastifyRequest,
  config: AppConfig,
  clock: Clock,
  wsOpts: { requiredRole: 'MEMBER' },
  guardOpts: {
    allowedPurposes: ProofPurpose[];
    allowedStates: Array<'ACTIVE' | 'DORMANT' | 'RECOVERING' | 'LOCKED'>;
    updateActivity?: boolean;
    evaluateRisk?: boolean;
  },
  resolveWs: (
    client: pg.PoolClient,
    req: FastifyRequest,
    clock: Clock,
    opts?: { requiredRole?: 'CONTROLLER' | 'MEMBER'; lockWorkspaceShare?: boolean },
  ) => Promise<WorkspaceMembershipPrincipal>,
  handler: (client: pg.PoolClient, principal: VerifiedHasspPrincipal) => Promise<T>,
): Promise<T> {
  const client = await pool.connect();
  let committed = false;
  try {
    await client.query('BEGIN');
    const ws = await resolveWs(client, req, clock, {
      requiredRole: wsOpts.requiredRole,
      lockWorkspaceShare: true,
    });
    const guard = await authenticateHasspInTx(client, req, config, clock, ws, guardOpts);
    if (!guard.ok) {
      await client.query('COMMIT');
      committed = true;
      if (req.telemetry) {
        req.telemetry.safeResultCode = guard.error.code;
      }
      throw guard.error;
    }
    const result = await handler(client, guard.principal);
    await client.query('COMMIT');
    committed = true;
    return result;
  } catch (err) {
    if (!committed) {
      if (err instanceof AppError && err.persistTx) {
        try {
          await client.query('COMMIT');
        } catch {
          // ignore
        }
      } else {
        try {
          await client.query('ROLLBACK');
        } catch {
          // ignore
        }
      }
    }
    if (err instanceof AppError && req.telemetry) {
      req.telemetry.safeResultCode = err.code;
    }
    throw err;
  } finally {
    client.release();
  }
}
