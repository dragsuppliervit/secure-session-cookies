import type pg from 'pg';
import type {
  CredentialViewDto,
  LabTestResultDto,
  MonitorClientViewDto,
  MonitorSnapshotDto,
  RequestSummaryDto,
  RotationComparisonDto,
} from '@hassp/protocol';
import type { AppConfig, Clock } from '../../config/env.js';
import { computeJwkThumbprintBytes, type NormalizedP256Jwk } from '@hassp/protocol';
import { fingerprintHex, sha256Buffer } from '../crypto/server-crypto.js';
import { normalizeFamilyStateInTx } from '../hassp/lifecycle.js';
import { scoreToRiskLevel } from '../hassp/risk.js';

const ISSUANCE_POLICY = {
  secure: true,
  httpOnly: true,
  sameSite: 'Strict',
  path: '/',
  hostOnly: true,
};

export async function buildMonitorSnapshot(
  pool: pg.Pool,
  config: AppConfig,
  clock: Clock,
  workspaceId: string,
): Promise<MonitorSnapshotDto> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const now = clock.now();

    const wsRes = await client.query<{
      id: string;
      label: string;
      status: string;
      created_at: Date;
      expires_at: Date;
    }>(`SELECT id, label, status, created_at, expires_at FROM workspaces WHERE id = $1`, [
      workspaceId,
    ]);
    const ws = wsRes.rows[0]!;

    // Check member join status for A and B
    const memRes = await client.query<{ label: 'A' | 'B'; created_at: Date }>(
      `SELECT label, min(created_at) AS created_at
       FROM workspace_members
       WHERE workspace_id = $1 AND role = 'MEMBER' AND revoked_at IS NULL AND expires_at > $2
       GROUP BY label`,
      [workspaceId, now],
    );
    const joinedMap = new Map<'A' | 'B', Date>();
    for (const r of memRes.rows) {
      joinedMap.set(r.label, r.created_at);
    }

    // Traditional view (normalize deadlines on read)
    const tradRes = await client.query<{
      id: string;
      token_hash: Buffer;
      last_activity_at: Date;
      idle_expires_at: Date;
      absolute_expires_at: Date;
      revoked_at: Date | null;
      revocation_reason: string | null;
    }>(
      `SELECT id, token_hash, last_activity_at, idle_expires_at, absolute_expires_at, revoked_at, revocation_reason
       FROM traditional_sessions
       WHERE workspace_id = $1
       ORDER BY created_at DESC
       LIMIT 1`,
      [workspaceId],
    );
    let tradView: MonitorClientViewDto = {
      label: 'A',
      mode: 'traditional',
      joined: joinedMap.has('A'),
      joinedAt: joinedMap.get('A')?.toISOString() ?? null,
      authenticated: false,
      state: 'NOT_SIGNED_IN',
      lastActivityAt: null,
      idleDeadline: null,
      recoveryDeadline: null,
      absoluteExpiresAt: null,
      familyFingerprint: null,
      sidFingerprint: null,
      generation: null,
      sessionKeyFingerprint: null,
      deviceKeyFingerprint: null,
      webauthnEnrolled: false,
      webauthnLastVerifiedAt: null,
      riskLevel: null,
      riskScore: null,
      riskReasons: [],
      recoveryCount: null,
      credentials: [],
    };
    const trad = tradRes.rows[0];
    if (trad) {
      let state = 'ACTIVE';
      if (trad.revoked_at) {
        state = trad.revocation_reason === 'USER_LOGOUT' ? 'TERMINATED' : 'EXPIRED';
      } else if (now >= trad.absolute_expires_at || now >= trad.idle_expires_at) {
        const reason = now >= trad.absolute_expires_at ? 'ABSOLUTE_EXPIRED' : 'IDLE_EXPIRED';
        await client.query(
          `UPDATE traditional_sessions SET revoked_at = $2, revocation_reason = $3 WHERE id = $1`,
          [trad.id, now, reason],
        );
        state = 'EXPIRED';
      }
      const sidFp = fingerprintHex(trad.token_hash);
      tradView = {
        ...tradView,
        authenticated: state === 'ACTIVE',
        state,
        lastActivityAt: trad.last_activity_at.toISOString(),
        idleDeadline: trad.idle_expires_at.toISOString(),
        absoluteExpiresAt: trad.absolute_expires_at.toISOString(),
        sidFingerprint: sidFp,
        credentials: [
          {
            label: 'Traditional SID',
            cookieName: '__Host-TRAD-SID',
            fingerprint: sidFp,
            status: state,
            expiresAt: trad.absolute_expires_at.toISOString(),
            issuancePolicy: ISSUANCE_POLICY,
          },
        ],
      };
    }

    // HASSP view (normalize latest family on read)
    const hasspUserRes = await client.query<{ id: string }>(
      `SELECT id FROM users WHERE workspace_id = $1 AND mode = 'HASSP' LIMIT 1`,
      [workspaceId],
    );
    const hasspUserId = hasspUserRes.rows[0]?.id;
    let webauthnEnrolled = false;
    let webauthnLastVerifiedAt: Date | null = null;
    if (hasspUserId) {
      const authRes = await client.query<{ last_verified_at: Date | null }>(
        `SELECT last_verified_at FROM authenticators
         WHERE workspace_id = $1 AND user_id = $2 AND status = 'ACTIVE'
         ORDER BY created_at DESC LIMIT 1`,
        [workspaceId, hasspUserId],
      );
      if (authRes.rowCount && authRes.rowCount > 0) {
        webauthnEnrolled = true;
        webauthnLastVerifiedAt = authRes.rows[0]!.last_verified_at;
      }
    }

    const famLookup = await client.query<{ id: string }>(
      `SELECT id FROM session_families WHERE workspace_id = $1 ORDER BY created_at DESC LIMIT 1`,
      [workspaceId],
    );
    let hasspView: MonitorClientViewDto = {
      label: 'B',
      mode: 'hassp',
      joined: joinedMap.has('B'),
      joinedAt: joinedMap.get('B')?.toISOString() ?? null,
      authenticated: false,
      state: 'NOT_SIGNED_IN',
      lastActivityAt: null,
      idleDeadline: null,
      recoveryDeadline: null,
      absoluteExpiresAt: null,
      familyFingerprint: null,
      sidFingerprint: null,
      generation: null,
      sessionKeyFingerprint: null,
      deviceKeyFingerprint: null,
      webauthnEnrolled,
      webauthnLastVerifiedAt: webauthnLastVerifiedAt?.toISOString() ?? null,
      riskLevel: null,
      riskScore: null,
      riskReasons: [],
      recoveryCount: null,
      credentials: [],
    };

    if (famLookup.rows[0]) {
      const fam = await normalizeFamilyStateInTx(client, config, clock, famLookup.rows[0].id);
      if (fam) {
        const genRes = await client.query<{
          id: string;
          session_id: string;
          generation_number: number;
          key_fingerprint: Buffer;
        }>(
          `SELECT id, session_id, generation_number, key_fingerprint
           FROM session_generations
           WHERE family_id = $1
           ORDER BY generation_number DESC
           LIMIT 1`,
          [fam.id],
        );
        const gen = genRes.rows[0];
        const devRes = await client.query<{ key_fingerprint: Buffer; public_key: NormalizedP256Jwk }>(
          `SELECT key_fingerprint, public_key FROM devices WHERE id = $1`,
          [fam.device_id],
        );
        const dev = devRes.rows[0];
        const devFp = dev
          ? fingerprintHex(dev.key_fingerprint ?? Buffer.from(await computeJwkThumbprintBytes(dev.public_key)))
          : null;

        const creds: CredentialViewDto[] = [];
        if (gen) {
          const credRows = await client.query<{
            id: string;
            credential_type: 'ACCESS' | 'RECOVERY';
            token_hash: Buffer;
            status: string;
            expires_at: Date;
          }>(
            `SELECT DISTINCT ON (credential_type)
               id, credential_type, token_hash, status, expires_at
             FROM session_credentials
             WHERE generation_id = $1
             ORDER BY credential_type, issued_at DESC`,
            [gen.id],
          );
          for (const cr of credRows.rows) {
            creds.push({
              label: cr.credential_type === 'ACCESS' ? 'Access Token (AT)' : 'Recovery Token (RT)',
              cookieName: cr.credential_type === 'ACCESS' ? '__Host-HASSP-AT' : '__Host-HASSP-RT',
              fingerprint: fingerprintHex(cr.token_hash),
              status: cr.status,
              expiresAt: cr.expires_at.toISOString(),
              issuancePolicy: ISSUANCE_POLICY,
            });
          }
        }

        hasspView = {
          ...hasspView,
          authenticated: fam.state === 'ACTIVE',
          state: fam.state,
          lastActivityAt: fam.last_activity_at.toISOString(),
          idleDeadline: fam.idle_deadline.toISOString(),
          recoveryDeadline: fam.recovery_deadline ? fam.recovery_deadline.toISOString() : null,
          absoluteExpiresAt: fam.absolute_expires_at.toISOString(),
          familyFingerprint: fingerprintHex(sha256Buffer(fam.id)),
          sidFingerprint: gen ? fingerprintHex(sha256Buffer(gen.session_id)) : null,
          generation: fam.current_generation,
          sessionKeyFingerprint: gen ? fingerprintHex(gen.key_fingerprint) : null,
          deviceKeyFingerprint: devFp,
          webauthnLastVerifiedAt: fam.last_verified_at.toISOString(),
          riskLevel: scoreToRiskLevel(fam.risk_score),
          riskScore: fam.risk_score,
          riskReasons: Array.isArray(fam.risk_reasons) ? fam.risk_reasons : [],
          recoveryCount: fam.recovery_count,
          credentials: creds,
        };
      }
    }

    // Latest rotation committed
    const rotRes = await client.query<{
      id: string;
      sequence: string;
      metadata: Omit<RotationComparisonDto, 'id' | 'sequence'>;
    }>(
      `SELECT id, sequence::text, metadata
       FROM security_events
       WHERE workspace_id = $1 AND event_type = 'ROTATION_COMMITTED'
       ORDER BY sequence DESC
       LIMIT 1`,
      [workspaceId],
    );
    const latestRotation: RotationComparisonDto | null = rotRes.rows[0]
      ? {
          id: rotRes.rows[0].id,
          sequence: Number(rotRes.rows[0].sequence),
          ...rotRes.rows[0].metadata,
        }
      : null;

    // Recent request summaries (latest 50)
    const reqRes = await client.query<{
      sequence: string;
      metadata: Omit<RequestSummaryDto, 'sequence'>;
    }>(
      `SELECT sequence::text, metadata
       FROM security_events
       WHERE workspace_id = $1 AND event_type = 'REQUEST_COMPLETED'
       ORDER BY sequence DESC
       LIMIT 50`,
      [workspaceId],
    );
    const recentRequests: RequestSummaryDto[] = reqRes.rows.map((r) => ({
      ...r.metadata,
      sequence: Number(r.sequence),
    }));

    // Latest lab results per scenario
    const labRes = await client.query<{ metadata: LabTestResultDto }>(
      `SELECT DISTINCT ON (metadata->>'scenarioId') metadata
       FROM security_events
       WHERE workspace_id = $1 AND event_type = 'LAB_TEST_RESULT'
       ORDER BY metadata->>'scenarioId', sequence DESC`,
      [workspaceId],
    );
    const labResults = labRes.rows.map((r) => r.metadata);

    const maxSeqRes = await client.query<{ seq: string | null }>(
      `SELECT max(sequence)::text AS seq FROM security_events WHERE workspace_id = $1`,
      [workspaceId],
    );
    const latestSequence = Number(maxSeqRes.rows[0]?.seq ?? '0');

    await client.query('COMMIT');

    return {
      workspace: {
        id: ws.id,
        label: ws.label,
        status: ws.status,
        createdAt: ws.created_at.toISOString(),
        expiresAt: ws.expires_at.toISOString(),
        serverNow: now.toISOString(),
        appOrigin: config.APP_ORIGIN,
        environmentMode: config.APP_MODE,
        labEnabled: config.DEMO_LAB_ENABLED && config.DEMO_LAB_MODE === 'restricted',
        policy: {
          idleTimeoutSeconds: config.IDLE_TIMEOUT_SECONDS,
          accessTokenTtlSeconds: config.ACCESS_TOKEN_TTL_SECONDS,
          recoveryWindowSeconds: config.RECOVERY_WINDOW_SECONDS,
          absoluteSessionTtlSeconds: config.ABSOLUTE_SESSION_TTL_SECONDS,
          challengeTtlSeconds: config.CHALLENGE_TTL_SECONDS,
        },
      },
      clients: {
        traditional: tradView,
        hassp: hasspView,
      },
      latestRotation,
      recentRequests,
      labResults,
      latestSequence,
    };
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // ignore
    }
    throw err;
  } finally {
    client.release();
  }
}

export async function getMonitorMetrics(pool: pg.Pool, workspaceId: string) {
  const res = await pool.query<{
    mode: string;
    cnt: string;
    p50: string | null;
    p95: string | null;
    denied_cnt: string;
  }>(
    `SELECT
       metadata->>'mode' AS mode,
       count(*)::text AS cnt,
       percentile_cont(0.5) WITHIN GROUP (ORDER BY (metadata->>'elapsedMs')::double precision)::text AS p50,
       percentile_cont(0.95) WITHIN GROUP (ORDER BY (metadata->>'elapsedMs')::double precision)::text AS p95,
       count(*) FILTER (WHERE (metadata->>'httpStatus')::int >= 400)::text AS denied_cnt
     FROM security_events
     WHERE workspace_id = $1 AND event_type = 'REQUEST_COMPLETED'
       AND metadata->>'category' IN ('bank', 'auth', 'recovery', 'security')
     GROUP BY metadata->>'mode'`,
    [workspaceId],
  );

  const rotCountRes = await pool.query<{ reason: string; cnt: string }>(
    `SELECT metadata->>'reason' AS reason, count(*)::text AS cnt
     FROM security_events
     WHERE workspace_id = $1 AND event_type = 'ROTATION_COMMITTED'
     GROUP BY metadata->>'reason'`,
    [workspaceId],
  );

  return {
    requestsByMode: res.rows.map((r) => ({
      mode: r.mode,
      sampleCount: Number(r.cnt),
      deniedCount: Number(r.denied_cnt),
      p50Ms: r.p50 ? Math.round(Number(r.p50) * 100) / 100 : null,
      p95Ms: r.p95 ? Math.round(Number(r.p95) * 100) / 100 : null,
    })),
    rotationsByReason: rotCountRes.rows.map((r) => ({
      reason: r.reason,
      count: Number(r.cnt),
    })),
  };
}
