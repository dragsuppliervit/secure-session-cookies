import type { FastifyRequest } from 'fastify';
import type pg from 'pg';
import type { RiskLevel } from '@hassp/protocol';
import type { AppConfig } from '../../config/env.js';
import {
  computeCoarseIpDigest,
  computeUaDigest,
  constantTimeEqual,
} from '../crypto/server-crypto.js';
import { insertSecurityEvent } from '../monitoring/events.js';

export function scoreToRiskLevel(score: number): RiskLevel {
  if (score >= 80) return 'CRITICAL';
  if (score >= 50) return 'HIGH';
  if (score >= 20) return 'MEDIUM';
  return 'LOW';
}

export interface RiskEvaluationResult {
  score: number;
  level: RiskLevel;
  reasons: string[];
  shouldLock: boolean;
  shouldTerminate: boolean;
}

/**
 * Evaluates explainable risk signals ONLY on cryptographically verified requests.
 * Uses a bounded 5-minute sliding window from recent events (never unbounded accumulation).
 */
export async function evaluateVerifiedRequestRiskInTx(
  client: pg.PoolClient,
  req: FastifyRequest,
  config: AppConfig,
  now: Date,
  family: {
    id: string;
    workspaceId: string;
    state: string;
    lastVerifiedIpSignal: Buffer | null;
    lastVerifiedUaHash: Buffer | null;
  },
): Promise<RiskEvaluationResult> {
  const reasons: string[] = [];
  let score = 0;

  const currentIpDigest = computeCoarseIpDigest(req.ip || '127.0.0.1', config.RISK_SIGNAL_SECRET);
  const currentUaDigest = computeUaDigest(
    typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : '',
    config.RISK_SIGNAL_SECRET,
  );

  if (family.lastVerifiedIpSignal && !constantTimeEqual(family.lastVerifiedIpSignal, currentIpDigest)) {
    score += 10;
    reasons.push('COARSE_IP_CHANGE');
  }
  if (family.lastVerifiedUaHash && !constantTimeEqual(family.lastVerifiedUaHash, currentUaDigest)) {
    score += 15;
    reasons.push('USER_AGENT_CHANGE');
  }

  // Check recent verified request rate (last 60s) & recent verified recovery failures (last 5m)
  const fiveMinAgo = new Date(now.getTime() - 5 * 60_000);
  const oneMinAgo = new Date(now.getTime() - 60_000);

  const burstRes = await client.query<{ cnt: string }>(
    `SELECT count(*)::text AS cnt
     FROM request_proofs
     WHERE workspace_id = $1
       AND generation_id IN (SELECT id FROM session_generations WHERE family_id = $2)
       AND accepted_at >= $3`,
    [family.workspaceId, family.id, oneMinAgo],
  );
  const recentProofCount = Number(burstRes.rows[0]?.cnt ?? '0');
  if (recentProofCount > 45) {
    score += 20;
    reasons.push('HIGH_VERIFIED_REQUEST_RATE');
  }

  const failRes = await client.query<{ cnt: string }>(
    `SELECT count(*)::text AS cnt
     FROM security_events
     WHERE workspace_id = $1
       AND family_id = $2
       AND event_type IN ('VERIFIED_RECOVERY_FAILURE', 'VERIFIED_RISK_SIGNAL')
       AND created_at >= $3`,
    [family.workspaceId, family.id, fiveMinAgo],
  );
  const recentFailures = Number(failRes.rows[0]?.cnt ?? '0');
  if (recentFailures >= 2) {
    score += 30;
    reasons.push('REPEATED_RECOVERY_FAILURES');
  } else if (recentFailures === 1) {
    score += 15;
    reasons.push('PRIOR_RECOVERY_FAILURE');
  }

  // Check explicit server-side risk override events recorded by verified security anomalies
  const anomalyRes = await client.query<{ points: number; reason: string }>(
    `SELECT
       COALESCE((metadata->>'points')::int, 0) AS points,
       COALESCE(metadata->>'reason', 'SERVER_RISK_SIGNAL') AS reason
     FROM security_events
     WHERE workspace_id = $1
       AND family_id = $2
       AND event_type = 'SERVER_RISK_ANOMALY'
       AND created_at >= $3`,
    [family.workspaceId, family.id, fiveMinAgo],
  );
  for (const row of anomalyRes.rows) {
    score += Math.max(0, Math.min(100, row.points));
    reasons.push(row.reason);
  }

  score = Math.max(0, Math.min(100, score));
  const level = scoreToRiskLevel(score);
  const shouldTerminate = score >= 80;
  const shouldLock = score >= 50 && score < 80;

  await client.query(
    `UPDATE session_families
     SET risk_score = $2,
         risk_reasons = $3::jsonb,
         last_verified_ip_signal = $4,
         last_verified_ua_hash = $5
     WHERE id = $1`,
    [family.id, score, JSON.stringify(reasons), currentIpDigest, currentUaDigest],
  );

  if (reasons.length > 0 && (shouldLock || shouldTerminate)) {
    await insertSecurityEvent(client, {
      workspaceId: family.workspaceId,
      familyId: family.id,
      eventType: 'RISK_POLICY_TRIGGERED',
      severity: shouldTerminate ? 'CRITICAL' : 'HIGH',
      clientLabel: 'B',
      metadata: { score, level, reasons },
    });
  }

  return { score, level, reasons, shouldLock, shouldTerminate };
}
