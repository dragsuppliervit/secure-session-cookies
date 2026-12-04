import type { FastifyInstance } from 'fastify';
import type pg from 'pg';
import {
  COOKIES,
  ERROR_CODES,
  emptyBodySchema,
  isValidOpaque32Token,
  traditionalLoginRequestSchema,
  traditionalStepUpRequestSchema,
} from '@hassp/protocol';
import type { AppConfig, Clock } from '../../config/env.js';
import { withTransaction } from '../../database/pool.js';
import { resolveWorkspaceMembership } from '../../middleware/workspace.js';
import {
  clearStrictHostCookie,
  getSingleCookieOrThrow,
  setStrictHostCookie,
} from '../../plugins/cookies.js';
import { AppError, badRequest, unauthorized } from '../../plugins/errors.js';
import { initTelemetry } from '../../plugins/telemetry.js';
import { sha256Buffer, verifyPassword } from '../crypto/server-crypto.js';
import { insertSecurityEvent } from '../monitoring/events.js';
import {
  authenticateTraditionalInTx,
  loginTraditionalInTx,
} from './traditional.service.js';

export interface TraditionalRouteDeps {
  pool: pg.Pool;
  config: AppConfig;
  clock: Clock;
}

export async function registerTraditionalRoutes(
  app: FastifyInstance,
  deps: TraditionalRouteDeps,
): Promise<void> {
  app.post(
    '/api/v1/traditional/login',
    {
      config: {
        rateLimit: { max: 20, timeWindow: '5 minutes' },
      },
    },
    async (req, reply) => {
      const telemetry = initTelemetry(req, {
        routeTemplate: '/api/v1/traditional/login',
        category: 'auth',
        mode: 'traditional',
        clientLabel: 'A',
      });
      const parsed = traditionalLoginRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        throw badRequest('Invalid login payload');
      }

      const result = await withTransaction(deps.pool, async (client) => {
        const ws = await resolveWorkspaceMembership(client, req, deps.clock, {
          requiredRole: 'MEMBER',
          lockWorkspaceShare: true,
        });
        const loginRes = await loginTraditionalInTx(
          client,
          deps.config,
          deps.clock,
          ws,
          parsed.data.username,
          parsed.data.password,
        );
        telemetry.traditionalSessionId = loginRes.sessionId;
        telemetry.checks.push({ label: 'Password verification', result: 'PASS' });
        telemetry.checks.push({ label: 'Authorization', result: 'PASS' });
        return loginRes;
      });

      const maxAge = Math.max(
        1,
        Math.floor(
          (new Date(result.metadata.absoluteExpiresAt).getTime() - deps.clock.now().getTime()) /
            1000,
        ),
      );
      setStrictHostCookie(reply, COOKIES.TRADITIONAL, result.token, maxAge);
      return reply.status(200).send({ ok: true, data: result.metadata });
    },
  );

  app.get('/api/v1/traditional/session', async (req, reply) => {
    initTelemetry(req, {
      routeTemplate: '/api/v1/traditional/session',
      category: 'passive',
      mode: 'traditional',
      clientLabel: 'A',
      suppressMonitorLog: true,
    });

    const outcome = await withTransaction(deps.pool, async (client) => {
      const ws = await resolveWorkspaceMembership(client, req, deps.clock, {
        requiredRole: 'MEMBER',
      });
      try {
        const principal = await authenticateTraditionalInTx(
          client,
          req,
          deps.config,
          deps.clock,
          ws,
          { updateActivity: false },
        );
        return { ok: true as const, principal };
      } catch (err) {
        if (err instanceof AppError && err.code === ERROR_CODES.CREDENTIAL_EXPIRED) {
          return { ok: false as const, error: err };
        }
        throw err;
      }
    });

    if (!outcome.ok) {
      clearStrictHostCookie(reply, COOKIES.TRADITIONAL);
      throw outcome.error;
    }

    const now = deps.clock.now();
    return reply.status(200).send({
      ok: true,
      data: {
        mode: 'traditional',
        state: 'ACTIVE',
        sidFingerprint: outcome.principal.sidFingerprint,
        serverNow: now.toISOString(),
        idleDeadline: outcome.principal.idleExpiresAt.toISOString(),
        absoluteExpiresAt: outcome.principal.absoluteExpiresAt.toISOString(),
      },
    });
  });

  app.post('/api/v1/traditional/activity', async (req, reply) => {
    const telemetry = initTelemetry(req, {
      routeTemplate: '/api/v1/traditional/activity',
      category: 'auth',
      mode: 'traditional',
      clientLabel: 'A',
    });
    const parsed = emptyBodySchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      throw badRequest('Invalid body');
    }

    const outcome = await withTransaction(deps.pool, async (client) => {
      const ws = await resolveWorkspaceMembership(client, req, deps.clock, {
        requiredRole: 'MEMBER',
        lockWorkspaceShare: true,
      });
      try {
        const principal = await authenticateTraditionalInTx(
          client,
          req,
          deps.config,
          deps.clock,
          ws,
          { updateActivity: true },
        );
        telemetry.checks.push({ label: 'Authorization', result: 'PASS' });
        return { ok: true as const, principal };
      } catch (err) {
        if (err instanceof AppError && err.code === ERROR_CODES.CREDENTIAL_EXPIRED) {
          return { ok: false as const, error: err };
        }
        throw err;
      }
    });

    if (!outcome.ok) {
      clearStrictHostCookie(reply, COOKIES.TRADITIONAL);
      throw outcome.error;
    }

    return reply.status(200).send({
      ok: true,
      data: {
        mode: 'traditional',
        state: 'ACTIVE',
        serverNow: deps.clock.now().toISOString(),
        idleDeadline: outcome.principal.idleExpiresAt.toISOString(),
        absoluteExpiresAt: outcome.principal.absoluteExpiresAt.toISOString(),
      },
    });
  });

  app.post('/api/v1/traditional/logout', async (req, reply) => {
    const telemetry = initTelemetry(req, {
      routeTemplate: '/api/v1/traditional/logout',
      category: 'auth',
      mode: 'traditional',
      clientLabel: 'A',
    });
    const parsed = emptyBodySchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      throw badRequest('Invalid logout body');
    }

    const serverRevoked = await withTransaction(deps.pool, async (client) => {
      const ws = await resolveWorkspaceMembership(client, req, deps.clock, {
        requiredRole: 'MEMBER',
        lockWorkspaceShare: true,
      });
      if (!ws.assignedUserId) return false;
      const rawToken = getSingleCookieOrThrow(req.headers.cookie, COOKIES.TRADITIONAL);
      if (!rawToken || !isValidOpaque32Token(rawToken)) {
        return false;
      }
      const tokenHash = sha256Buffer(rawToken);
      const now = deps.clock.now();
      const upd = await client.query<{ id: string }>(
        `UPDATE traditional_sessions
         SET revoked_at = $4, revocation_reason = 'USER_LOGOUT'
         WHERE workspace_id = $1 AND user_id = $2 AND token_hash = $3 AND revoked_at IS NULL
         RETURNING id`,
        [ws.workspaceId, ws.assignedUserId, tokenHash, now],
      );
      if (upd.rowCount === 1) {
        telemetry.traditionalSessionId = upd.rows[0]!.id;
        telemetry.checks.push({ label: 'Session revocation', result: 'PASS' });
        await insertSecurityEvent(client, {
          workspaceId: ws.workspaceId,
          traditionalSessionId: upd.rows[0]!.id,
          eventType: 'TRADITIONAL_LOGOUT',
          severity: 'INFO',
          clientLabel: 'A',
          metadata: {},
        });
        return true;
      }
      return false;
    });

    clearStrictHostCookie(reply, COOKIES.TRADITIONAL);
    return reply.status(200).send({
      ok: true,
      data: { loggedOut: true, serverRevoked },
    });
  });

  app.post('/api/v1/traditional/step-up', async (req, reply) => {
    const telemetry = initTelemetry(req, {
      routeTemplate: '/api/v1/traditional/step-up',
      category: 'security',
      mode: 'traditional',
      clientLabel: 'A',
    });
    const parsed = traditionalStepUpRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      throw badRequest('Invalid step-up request');
    }

    const outcome = await withTransaction(deps.pool, async (client) => {
      const ws = await resolveWorkspaceMembership(client, req, deps.clock, {
        requiredRole: 'MEMBER',
        lockWorkspaceShare: true,
      });
      const principal = await authenticateTraditionalInTx(
        client,
        req,
        deps.config,
        deps.clock,
        ws,
        { updateActivity: true },
      );

      const userRes = await client.query<{ password_hash: string }>(
        `SELECT password_hash FROM users WHERE workspace_id = $1 AND id = $2`,
        [principal.workspaceId, principal.userId],
      );
      const user = userRes.rows[0];
      if (!user || !(await verifyPassword(user.password_hash, parsed.data.password))) {
        telemetry.checks.push({
          label: 'Step-up password verification',
          result: 'FAIL',
          reasonCode: 'INVALID_PASSWORD',
        });
        throw unauthorized('Invalid password for transfer authorization', ERROR_CODES.INVALID_CREDENTIAL);
      }
      telemetry.checks.push({ label: 'Step-up password verification', result: 'PASS' });

      const now = deps.clock.now();
      const grantExpires = new Date(
        Math.min(
          now.getTime() + deps.config.STEP_UP_GRANT_TTL_SECONDS * 1000,
          principal.idleExpiresAt.getTime(),
          principal.absoluteExpiresAt.getTime(),
        ),
      );

      const intentUpd = await client.query<{ id: string }>(
        `UPDATE transfer_intents
         SET state = 'AUTHORIZED', authorized_at = $5, grant_expires_at = $6
         WHERE id = $1
           AND workspace_id = $2
           AND user_id = $3
           AND mode = 'TRADITIONAL'
           AND traditional_session_id = $4
           AND state = 'PREPARED'
           AND expires_at > $5
         RETURNING id`,
        [
          parsed.data.intentId,
          principal.workspaceId,
          principal.userId,
          principal.traditionalSessionId,
          now,
          grantExpires,
        ],
      );
      if (intentUpd.rowCount !== 1) {
        throw new AppError({
          statusCode: 409,
          code: ERROR_CODES.OPERATION_CONFLICT,
          message: 'Transfer intent is expired, invalid, or already authorized',
        });
      }

      telemetry.checks.push({ label: 'Authorization', result: 'PASS' });
      await insertSecurityEvent(client, {
        workspaceId: principal.workspaceId,
        traditionalSessionId: principal.traditionalSessionId,
        eventType: 'TRADITIONAL_STEP_UP',
        severity: 'INFO',
        clientLabel: 'A',
        metadata: { intentId: parsed.data.intentId },
      });

      return {
        intentId: parsed.data.intentId,
        grantExpiresAt: grantExpires.toISOString(),
      };
    });

    return reply.status(200).send({ ok: true, data: outcome });
  });
}
