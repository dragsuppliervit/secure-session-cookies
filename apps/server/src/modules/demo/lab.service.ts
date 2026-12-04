import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import type pg from 'pg';
import {
  COOKIES,
  PROOF_HEADER,
  PROTOCOL_VERSION,
  base64urlEncode,
  buildOperationChallengeBytes,
  buildProofHeaderValue,
  canonicalizeJsonBytes,
  computeJwkThumbprintBytes,
  sha256Base64url,
  type HasspProofPayload,
  type LabScenarioId,
  type LabTestResultDto,
  type NormalizedP256Jwk,
  type OperationChallengeMessage,
} from '@hassp/protocol';
import type { AppConfig, Clock } from '../../config/env.js';
import { withTransaction } from '../../database/pool.js';
import {
  fingerprintHex,
  randomHasspAccessToken,
  randomHasspRecoveryToken,
  randomToken32Base64url,
  sha256Buffer,
} from '../crypto/server-crypto.js';
import { insertSecurityEvent, workspaceEventBus } from '../monitoring/events.js';
import { createWorkspace } from '../workspace/workspace.service.js';

interface SyntheticPair {
  keyObject: crypto.KeyObject;
  privateKey: crypto.KeyObject;
  jwk: NormalizedP256Jwk;
}

function generateSyntheticP256Pair(): SyntheticPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'P-256',
  });
  const exported = publicKey.export({ format: 'jwk' }) as {
    kty: 'EC';
    crv: 'P-256';
    x: string;
    y: string;
  };
  return {
    keyObject: publicKey,
    privateKey,
    jwk: { kty: 'EC', crv: 'P-256', x: exported.x, y: exported.y },
  };
}

function signSyntheticP1363(privateKey: crypto.KeyObject, bytes: Uint8Array): Uint8Array {
  const sig = crypto.sign('sha256', Buffer.from(bytes), {
    key: privateKey,
    dsaEncoding: 'ieee-p1363',
  });
  return new Uint8Array(sig);
}

async function makeSignedHeader(
  privateKey: crypto.KeyObject,
  origin: string,
  opts: {
    purpose: HasspProofPayload['purpose'];
    sid: string;
    gen: number;
    cid: string;
    method: 'GET' | 'POST';
    target: string;
    bodyBytes?: Uint8Array;
    iat: number;
    rid?: string;
  },
): Promise<string> {
  const payload: HasspProofPayload = {
    v: PROTOCOL_VERSION,
    purpose: opts.purpose,
    sid: opts.sid,
    gen: opts.gen,
    cid: opts.cid,
    method: opts.method,
    origin,
    target: opts.target,
    bodyHash: await sha256Base64url(opts.bodyBytes ?? new Uint8Array(0)),
    iat: opts.iat,
    rid: opts.rid ?? crypto.randomUUID(),
  };
  const canonicalBytes = canonicalizeJsonBytes(payload);
  const sig = signSyntheticP1363(privateKey, canonicalBytes);
  return buildProofHeaderValue(payload, sig);
}

function parseEnvelopeCode(bodyText: string): string | undefined {
  try {
    const parsed = JSON.parse(bodyText) as { error?: { code?: string } };
    return parsed.error?.code;
  } catch {
    return undefined;
  }
}

/**
 * Runs an allowlisted security comparison scenario inside an ephemeral, isolated
 * synthetic fixture workspace using real HTTP requests (`app.inject`) through actual Fastify guards.
 * Never touches live user A/B sessions and never leaks raw fixture tokens.
 */
export async function runAllowlistedLabScenario(
  app: FastifyInstance,
  pool: pg.Pool,
  config: AppConfig,
  clock: Clock,
  liveWorkspaceId: string,
  scenarioId: LabScenarioId,
): Promise<LabTestResultDto> {
  const startedAt = process.hrtime.bigint();
  const runId = crypto.randomUUID();
  let fixtureWorkspaceId: string | null = null;

  try {
    // 1. Provision isolated ephemeral synthetic fixture workspace
    const provisioned = await createWorkspace(pool, config, clock, {
      labelPrefix: 'LAB_FIXTURE',
      isLabFixture: true,
    });
    fixtureWorkspaceId = provisioned.workspace.id;

    // 2. Provision synthetic member A & B cookies + synthetic HASSP family in DB
    const now = clock.now();
    const nowSec = clock.nowSeconds();
    const devicePair = generateSyntheticP256Pair();
    const sessionPair = generateSyntheticP256Pair();
    const devFp = Buffer.from(await computeJwkThumbprintBytes(devicePair.jwk));
    const sessFp = Buffer.from(await computeJwkThumbprintBytes(sessionPair.jwk));

    const memberAToken = randomToken32Base64url();
    const memberBToken = randomToken32Base64url();
    const attackerWsToken = randomToken32Base64url(); // independent same-workspace valid membership
    const tradSidToken = randomToken32Base64url();
    const hasspAtToken = randomHasspAccessToken();
    const hasspRtToken = randomHasspRecoveryToken();
    const sid = crypto.randomUUID();

    const fixtureData = await withTransaction(pool, async (client) => {
      const usersRes = await client.query<{ id: string; mode: 'TRADITIONAL' | 'HASSP' }>(
        `SELECT id, mode FROM users WHERE workspace_id = $1`,
        [fixtureWorkspaceId],
      );
      const tradUserId = usersRes.rows.find((u) => u.mode === 'TRADITIONAL')!.id;
      const hasspUserId = usersRes.rows.find((u) => u.mode === 'HASSP')!.id;
      const wsExp = new Date(provisioned.workspace.expiresAt);

      await client.query(
        `INSERT INTO workspace_members (workspace_id, token_hash, role, label, assigned_user_id, created_at, expires_at)
         VALUES
           ($1, $2, 'MEMBER', 'A', $3, $7, $8),
           ($1, $4, 'MEMBER', 'B', $5, $7, $8),
           ($1, $6, 'MEMBER', 'B', $5, $7, $8)`,
        [
          fixtureWorkspaceId,
          sha256Buffer(memberAToken),
          tradUserId,
          sha256Buffer(memberBToken),
          hasspUserId,
          sha256Buffer(attackerWsToken),
          now,
          wsExp,
        ],
      );

      const absExp = new Date(now.getTime() + config.ABSOLUTE_SESSION_TTL_SECONDS * 1000);
      const idleExp = new Date(now.getTime() + config.IDLE_TIMEOUT_SECONDS * 1000);
      await client.query(
        `INSERT INTO traditional_sessions (workspace_id, user_id, token_hash, created_at, last_activity_at, idle_expires_at, absolute_expires_at)
         VALUES ($1, $2, $3, $4, $4, $5, $6)`,
        [fixtureWorkspaceId, tradUserId, sha256Buffer(tradSidToken), now, idleExp, absExp],
      );

      const devRes = await client.query<{ id: string }>(
        `INSERT INTO devices (workspace_id, user_id, public_key, key_fingerprint, label, status, registered_at, last_seen_at)
         VALUES ($1, $2, $3::jsonb, $4, 'Lab Synthetic Device', 'ACTIVE', $5, $5)
         RETURNING id`,
        [fixtureWorkspaceId, hasspUserId, JSON.stringify(devicePair.jwk), devFp, now],
      );
      const famRes = await client.query<{ id: string }>(
        `INSERT INTO session_families (workspace_id, user_id, device_id, state, prior_state, current_generation, risk_score, risk_reasons, recovery_count, created_at, last_activity_at, idle_deadline, recovery_deadline, absolute_expires_at, last_verified_at)
         VALUES ($1, $2, $3, 'ACTIVE', NULL, 1, 0, '[]'::jsonb, 0, $4, $4, $5, NULL, $6, $4)
         RETURNING id`,
        [fixtureWorkspaceId, hasspUserId, devRes.rows[0]!.id, now, idleExp, absExp],
      );
      const familyId = famRes.rows[0]!.id;
      const genRes = await client.query<{ id: string }>(
        `INSERT INTO session_generations (workspace_id, family_id, session_id, generation_number, session_public_key, key_fingerprint, status, created_at)
         VALUES ($1, $2, $3, 1, $4::jsonb, $5, 'CURRENT', $6)
         RETURNING id`,
        [fixtureWorkspaceId, familyId, sid, JSON.stringify(sessionPair.jwk), sessFp, now],
      );
      const genId = genRes.rows[0]!.id;

      const atExp = new Date(now.getTime() + config.ACCESS_TOKEN_TTL_SECONDS * 1000);
      const atRes = await client.query<{ id: string }>(
        `INSERT INTO session_credentials (workspace_id, generation_id, credential_type, token_hash, status, issued_at, expires_at)
         VALUES ($1, $2, 'ACCESS', $3, 'ACTIVE', $4, $5)
         RETURNING id`,
        [fixtureWorkspaceId, genId, sha256Buffer(hasspAtToken), now, atExp],
      );
      const rtRes = await client.query<{ id: string }>(
        `INSERT INTO session_credentials (workspace_id, generation_id, credential_type, token_hash, status, issued_at, expires_at)
         VALUES ($1, $2, 'RECOVERY', $3, 'ACTIVE', $4, $5)
         RETURNING id`,
        [fixtureWorkspaceId, genId, sha256Buffer(hasspRtToken), now, absExp],
      );
      await client.query(
        `INSERT INTO session_contexts (workspace_id, family_id, last_route, ui_context, updated_at)
         VALUES ($1, $2, '/bank', '{"lastRoute":"/bank"}'::jsonb, $3)`,
        [fixtureWorkspaceId, familyId, now],
      );

      return {
        tradUserId,
        hasspUserId,
        familyId,
        genId,
        atCid: atRes.rows[0]!.id,
        rtCid: rtRes.rows[0]!.id,
      };
    });

    let result: LabTestResultDto;

    if (scenarioId === 'COOKIE_COPY') {
      const tradRes = await app.inject({
        method: 'GET',
        url: '/api/v1/banking/traditional/account',
        headers: {
          cookie: `${COOKIES.WORKSPACE}=${memberAToken}; ${COOKIES.TRADITIONAL}=${tradSidToken}`,
        },
      });
      const hasspNoKeyRes = await app.inject({
        method: 'GET',
        url: '/api/v1/banking/hassp/account',
        headers: {
          cookie: `${COOKIES.WORKSPACE}=${attackerWsToken}; ${COOKIES.ACCESS}=${hasspAtToken}`,
        },
      });
      const tradOk = tradRes.statusCode === 200;
      const hasspBlocked = hasspNoKeyRes.statusCode === 401;
      result = {
        runId,
        scenarioId,
        title: 'Cookie-Only Replay Comparison',
        evidenceLevel: 'HTTP_FIXTURE',
        hypothesis: 'Copied bearer cookie works in Baseline before expiry; HASSP denies cookie without private session key proof.',
        observedTraditional: { status: tradRes.statusCode, outcome: tradOk ? 'ALLOWED' : 'DENIED' },
        observedHassp: {
          status: hasspNoKeyRes.statusCode,
          outcome: hasspBlocked ? 'DENIED' : 'UNEXPECTED_ALLOW',
          code: parseEnvelopeCode(hasspNoKeyRes.body),
        },
        status: tradOk && hasspBlocked ? 'PASS' : 'FAIL',
        durationMs: Math.round(Number(process.hrtime.bigint() - startedAt) / 1_000_000),
        timestamp: clock.now().toISOString(),
        safeSummary: `Isolated fixture: Traditional returned ${tradRes.statusCode}; HASSP cookie-only returned ${hasspNoKeyRes.statusCode} (${parseEnvelopeCode(hasspNoKeyRes.body) ?? 'OK'}).`,
      };
    } else if (scenarioId === 'REPLAY') {
      const target = '/api/v1/banking/hassp/account';
      const proof = await makeSignedHeader(sessionPair.privateKey, config.APP_ORIGIN, {
        purpose: 'ACCESS',
        sid,
        gen: 1,
        cid: fixtureData.atCid,
        method: 'GET',
        target,
        iat: nowSec,
      });
      const headers = {
        cookie: `${COOKIES.WORKSPACE}=${memberBToken}; ${COOKIES.ACCESS}=${hasspAtToken}`,
        [PROOF_HEADER]: proof,
      };
      const first = await app.inject({ method: 'GET', url: target, headers });
      const second = await app.inject({ method: 'GET', url: target, headers });
      const pass = first.statusCode === 200 && second.statusCode === 409;
      result = {
        runId,
        scenarioId,
        title: 'Captured Signed Request Replay',
        evidenceLevel: 'HTTP_FIXTURE',
        hypothesis: 'Identical signed X-HASSP-Proof accepted once and rejected on replay via (generation_id, rid) ledger.',
        observedHassp: {
          status: second.statusCode,
          outcome: pass ? 'REPLAY_REJECTED' : 'FAILED',
          code: parseEnvelopeCode(second.body),
        },
        status: pass ? 'PASS' : 'FAIL',
        durationMs: Math.round(Number(process.hrtime.bigint() - startedAt) / 1_000_000),
        timestamp: clock.now().toISOString(),
        safeSummary: `First signed request: ${first.statusCode}; identical replay: ${second.statusCode} (${parseEnvelopeCode(second.body) ?? 'NONE'}).`,
      };
    } else if (scenarioId === 'OLD_GENERATION') {
      // Simulate committed gen-1 -> gen-2 rotation inside isolated fixture, then test gen-1 AT + proof
      const gen2Pair = generateSyntheticP256Pair();
      const gen2SessFp = Buffer.from(await computeJwkThumbprintBytes(gen2Pair.jwk));
      const newSid = crypto.randomUUID();
      await withTransaction(pool, async (client) => {
        await client.query(
          `UPDATE session_credentials SET status = 'REVOKED', revoked_at = $2 WHERE generation_id = $1`,
          [fixtureData.genId, now],
        );
        await client.query(
          `UPDATE session_generations SET status = 'REVOKED', revoked_at = $2, reason = 'LAB_ROTATION' WHERE id = $1`,
          [fixtureData.genId, now],
        );
        const g2 = await client.query<{ id: string }>(
          `INSERT INTO session_generations (workspace_id, family_id, session_id, generation_number, session_public_key, key_fingerprint, status, created_at)
           VALUES ($1, $2, $3, 2, $4::jsonb, $5, 'CURRENT', $6) RETURNING id`,
          [fixtureWorkspaceId, fixtureData.familyId, newSid, JSON.stringify(gen2Pair.jwk), gen2SessFp, now],
        );
        await client.query(`UPDATE session_families SET current_generation = 2 WHERE id = $1`, [
          fixtureData.familyId,
        ]);
        await client.query(
          `INSERT INTO session_credentials (workspace_id, generation_id, credential_type, token_hash, status, issued_at, expires_at)
           VALUES ($1, $2, 'ACCESS', $3, 'ACTIVE', $4, $5)`,
          [
            fixtureWorkspaceId,
            g2.rows[0]!.id,
            sha256Buffer(randomHasspAccessToken()),
            now,
            new Date(now.getTime() + config.ACCESS_TOKEN_TTL_SECONDS * 1000),
          ],
        );
      });
      const target = '/api/v1/banking/hassp/account';
      const oldProof = await makeSignedHeader(sessionPair.privateKey, config.APP_ORIGIN, {
        purpose: 'ACCESS',
        sid,
        gen: 1,
        cid: fixtureData.atCid,
        method: 'GET',
        target,
        iat: nowSec,
      });
      const oldRes = await app.inject({
        method: 'GET',
        url: target,
        headers: {
          cookie: `${COOKIES.WORKSPACE}=${memberBToken}; ${COOKIES.ACCESS}=${hasspAtToken}`,
          [PROOF_HEADER]: oldProof,
        },
      });
      const pass = oldRes.statusCode === 409 || oldRes.statusCode === 401;
      result = {
        runId,
        scenarioId,
        title: 'Old-Generation Credential Rejection',
        evidenceLevel: 'HTTP_FIXTURE',
        hypothesis: 'Revoked generation 1 AT + valid gen-1 key proof must be rejected once generation 2 is committed.',
        observedHassp: {
          status: oldRes.statusCode,
          outcome: pass ? 'OLD_GEN_REJECTED' : 'UNEXPECTED_ALLOW',
          code: parseEnvelopeCode(oldRes.body),
        },
        status: pass ? 'PASS' : 'FAIL',
        durationMs: Math.round(Number(process.hrtime.bigint() - startedAt) / 1_000_000),
        timestamp: clock.now().toISOString(),
        safeSummary: `Gen-1 AT against Gen-2 family returned ${oldRes.statusCode} (${parseEnvelopeCode(oldRes.body) ?? 'NONE'}).`,
      };
    } else if (scenarioId === 'WRONG_KEY') {
      const attackerPair = generateSyntheticP256Pair();
      const target = '/api/v1/banking/hassp/account';
      const wrongProof = await makeSignedHeader(attackerPair.privateKey, config.APP_ORIGIN, {
        purpose: 'ACCESS',
        sid,
        gen: 1,
        cid: fixtureData.atCid,
        method: 'GET',
        target,
        iat: nowSec,
      });
      const res = await app.inject({
        method: 'GET',
        url: target,
        headers: {
          cookie: `${COOKIES.WORKSPACE}=${memberBToken}; ${COOKIES.ACCESS}=${hasspAtToken}`,
          [PROOF_HEADER]: wrongProof,
        },
      });
      const pass = res.statusCode === 401;
      result = {
        runId,
        scenarioId,
        title: 'Wrong Session Key Proof Rejection',
        evidenceLevel: 'HTTP_FIXTURE',
        hypothesis: 'Valid AT signed with an unregistered P-256 key must be rejected with 401 INVALID_PROOF.',
        observedHassp: {
          status: res.statusCode,
          outcome: pass ? 'REJECTED' : 'UNEXPECTED',
          code: parseEnvelopeCode(res.body),
        },
        status: pass ? 'PASS' : 'FAIL',
        durationMs: Math.round(Number(process.hrtime.bigint() - startedAt) / 1_000_000),
        timestamp: clock.now().toISOString(),
        safeSummary: `Wrong-key proof returned ${res.statusCode} (${parseEnvelopeCode(res.body) ?? 'NONE'}).`,
      };
    } else if (scenarioId === 'WRONG_PURPOSE') {
      // Try using RT cookie + CONTROL proof on a protected banking endpoint
      const target = '/api/v1/banking/hassp/account';
      const rtControlProof = await makeSignedHeader(devicePair.privateKey, config.APP_ORIGIN, {
        purpose: 'CONTROL',
        sid,
        gen: 1,
        cid: fixtureData.rtCid,
        method: 'GET',
        target,
        iat: nowSec,
      });
      const res = await app.inject({
        method: 'GET',
        url: target,
        headers: {
          cookie: `${COOKIES.WORKSPACE}=${memberBToken}; ${COOKIES.RECOVERY}=${hasspRtToken}`,
          [PROOF_HEADER]: rtControlProof,
        },
      });
      const pass = res.statusCode === 401;
      result = {
        runId,
        scenarioId,
        title: 'RT / Wrong Purpose Rejection on Banking Route',
        evidenceLevel: 'HTTP_FIXTURE',
        hypothesis: 'Recovery token (RT) with CONTROL/device proof must never authorize protected banking routes.',
        observedHassp: {
          status: res.statusCode,
          outcome: pass ? 'REJECTED' : 'UNEXPECTED',
          code: parseEnvelopeCode(res.body),
        },
        status: pass ? 'PASS' : 'FAIL',
        durationMs: Math.round(Number(process.hrtime.bigint() - startedAt) / 1_000_000),
        timestamp: clock.now().toISOString(),
        safeSummary: `RT on /banking/hassp/account returned ${res.statusCode} (${parseEnvelopeCode(res.body) ?? 'NONE'}).`,
      };
    } else if (scenarioId === 'EXPIRED_PROOF') {
      const target = '/api/v1/banking/hassp/account';
      const staleProof = await makeSignedHeader(sessionPair.privateKey, config.APP_ORIGIN, {
        purpose: 'ACCESS',
        sid,
        gen: 1,
        cid: fixtureData.atCid,
        method: 'GET',
        target,
        iat: nowSec - (config.REQUEST_PROOF_TTL_SECONDS + 30),
      });
      const res = await app.inject({
        method: 'GET',
        url: target,
        headers: {
          cookie: `${COOKIES.WORKSPACE}=${memberBToken}; ${COOKIES.ACCESS}=${hasspAtToken}`,
          [PROOF_HEADER]: staleProof,
        },
      });
      const pass = res.statusCode === 401;
      result = {
        runId,
        scenarioId,
        title: 'Expired Request Proof Timestamp',
        evidenceLevel: 'HTTP_FIXTURE',
        hypothesis: 'Proof outside server freshness window (15s) must be rejected before replay insert.',
        observedHassp: {
          status: res.statusCode,
          outcome: pass ? 'REJECTED' : 'UNEXPECTED',
          code: parseEnvelopeCode(res.body),
        },
        status: pass ? 'PASS' : 'FAIL',
        durationMs: Math.round(Number(process.hrtime.bigint() - startedAt) / 1_000_000),
        timestamp: clock.now().toISOString(),
        safeSummary: `Expired iat proof returned ${res.statusCode} (${parseEnvelopeCode(res.body) ?? 'NONE'}).`,
      };
    } else {
      // CONCURRENT_ROTATION: two overlapping renew/complete HTTP requests against same single-use challenge
      const startTarget = '/api/v1/hassp/renew/start';
      const startBody = Buffer.from('{}', 'utf8');
      const startProof = await makeSignedHeader(sessionPair.privateKey, config.APP_ORIGIN, {
        purpose: 'RENEW_START',
        sid,
        gen: 1,
        cid: fixtureData.rtCid,
        method: 'POST',
        target: startTarget,
        bodyBytes: startBody,
        iat: nowSec,
      });
      const startRes = await app.inject({
        method: 'POST',
        url: startTarget,
        headers: {
          origin: config.APP_ORIGIN,
          'content-type': 'application/json',
          cookie: `${COOKIES.WORKSPACE}=${memberBToken}; ${COOKIES.RECOVERY}=${hasspRtToken}`,
          [PROOF_HEADER]: startProof,
        },
        payload: '{}',
      });
      const startJson = JSON.parse(startRes.body) as {
        ok: boolean;
        data?: { message: OperationChallengeMessage };
      };
      if (!startJson.ok || !startJson.data) {
        throw new Error(`Unexpected renew/start failure: ${startRes.statusCode}`);
      }
      const msg = startJson.data.message;
      const opSig = base64urlEncode(
        signSyntheticP1363(sessionPair.privateKey, buildOperationChallengeBytes(msg)),
      );
      const completeBodyObj = {
        challengeId: msg.challengeId,
        challenge: msg.challenge,
        sessionSignature: opSig,
      };
      const completeBodyStr = JSON.stringify(completeBodyObj);
      const completeBodyBytes = Buffer.from(completeBodyStr, 'utf8');
      const completeTarget = '/api/v1/hassp/renew/complete';

      const [proof1, proof2] = await Promise.all([
        makeSignedHeader(sessionPair.privateKey, config.APP_ORIGIN, {
          purpose: 'RENEW_COMPLETE',
          sid,
          gen: 1,
          cid: fixtureData.rtCid,
          method: 'POST',
          target: completeTarget,
          bodyBytes: completeBodyBytes,
          iat: nowSec,
        }),
        makeSignedHeader(sessionPair.privateKey, config.APP_ORIGIN, {
          purpose: 'RENEW_COMPLETE',
          sid,
          gen: 1,
          cid: fixtureData.rtCid,
          method: 'POST',
          target: completeTarget,
          bodyBytes: completeBodyBytes,
          iat: nowSec,
        }),
      ]);

      const [r1, r2] = await Promise.all([
        app.inject({
          method: 'POST',
          url: completeTarget,
          headers: {
            origin: config.APP_ORIGIN,
            'content-type': 'application/json',
            cookie: `${COOKIES.WORKSPACE}=${memberBToken}; ${COOKIES.RECOVERY}=${hasspRtToken}`,
            [PROOF_HEADER]: proof1,
          },
          payload: completeBodyStr,
        }),
        app.inject({
          method: 'POST',
          url: completeTarget,
          headers: {
            origin: config.APP_ORIGIN,
            'content-type': 'application/json',
            cookie: `${COOKIES.WORKSPACE}=${memberBToken}; ${COOKIES.RECOVERY}=${hasspRtToken}`,
            [PROOF_HEADER]: proof2,
          },
          payload: completeBodyStr,
        }),
      ]);
      const statuses = [r1.statusCode, r2.statusCode].sort((a, b) => a - b);
      const pass = statuses[0] === 200 && statuses[1] === 409;
      result = {
        runId,
        scenarioId,
        title: 'Concurrent Credential Rotation Race',
        evidenceLevel: 'HTTP_FIXTURE',
        hypothesis: 'Two overlapping valid rotation completions with distinct rid: exactly one commits (200) and one fails (409).',
        observedHassp: {
          status: statuses[1]!,
          outcome: pass ? 'ONE_WINNER' : 'RACE_FAILURE',
          code: `${statuses[0]} / ${statuses[1]}`,
        },
        status: pass ? 'PASS' : 'FAIL',
        durationMs: Math.round(Number(process.hrtime.bigint() - startedAt) / 1_000_000),
        timestamp: clock.now().toISOString(),
        safeSummary: `Parallel renew/complete statuses: [${r1.statusCode}, ${r2.statusCode}] under PostgreSQL row locks.`,
      };
    }

    // Record sanitized result in live controller workspace telemetry
    const persisted = await insertSecurityEvent(pool, {
      workspaceId: liveWorkspaceId,
      eventType: 'LAB_TEST_RESULT',
      severity: result.status === 'PASS' ? 'INFO' : 'WARN',
      clientLabel: 'LAB',
      metadata: result as unknown as Record<string, unknown>,
    });
    workspaceEventBus.publish(persisted);

    return result;
  } finally {
    if (fixtureWorkspaceId) {
      try {
        await pool.query(`DELETE FROM workspaces WHERE id = $1 AND is_lab_fixture = true`, [
          fixtureWorkspaceId,
        ]);
      } catch {
        // cleanup failure non-fatal
      }
    }
  }
}

export { fingerprintHex };
