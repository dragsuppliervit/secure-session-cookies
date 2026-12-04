import type { FastifyInstance } from 'fastify';
import type pg from 'pg';
import {
  COOKIES,
  emptyBodySchema,
  hasspLoginCompleteRequestSchema,
  hasspLoginKeysRequestSchema,
  hasspLoginStartRequestSchema,
  hasspStepUpCompleteRequestSchema,
  hasspStepUpStartRequestSchema,
  recoveryCompleteRequestSchema,
  recoveryStartRequestSchema,
  renewCompleteRequestSchema,
  sessionContextSchema,
  type SafeSessionContext,
} from '@hassp/protocol';
import type { AppConfig, Clock } from '../../config/env.js';
import { withTransaction } from '../../database/pool.js';
import { resolveWorkspaceMembership } from '../../middleware/workspace.js';
import { clearStrictHostCookie, setStrictHostCookie } from '../../plugins/cookies.js';
import { AppError, badRequest } from '../../plugins/errors.js';
import { initTelemetry } from '../../plugins/telemetry.js';
import {
  buildHasspSessionMetadataInTx,
  fullRegenerationCompleteInTx,
  loginCancelInTx,
  loginCompleteInTx,
  loginKeysInTx,
  loginStartInTx,
  recoveryOrUnlockStartInTx,
  renewCompleteInTx,
  renewStartInTx,
} from './hassp.service.js';
import { terminateFamilyInTx } from './lifecycle.js';
import { authenticateHasspInTx, executeHasspGuardedTx } from './proof-verifier.js';

export interface HasspRouteDeps {
  pool: pg.Pool;
  config: AppConfig;
  clock: Clock;
}

export async function registerHasspRoutes(
  app: FastifyInstance,
  deps: HasspRouteDeps,
): Promise<void> {
  app.post(
    '/api/v1/hassp/login/start',
    { config: { rateLimit: { max: 20, timeWindow: '5 minutes' } } },
    async (req, reply) => {
      const telemetry = initTelemetry(req, {
        routeTemplate: '/api/v1/hassp/login/start',
        category: 'auth',
        mode: 'hassp',
        clientLabel: 'B',
      });
      const parsed = hasspLoginStartRequestSchema.safeParse(req.body);
      if (!parsed.success) throw badRequest('Invalid login payload');

      const result = await withTransaction(deps.pool, async (client) => {
        const ws = await resolveWorkspaceMembership(client, req, deps.clock, {
          requiredRole: 'MEMBER',
          lockWorkspaceShare: true,
        });
        const out = await loginStartInTx(
          client,
          deps.config,
          deps.clock,
          ws,
          parsed.data.username,
          parsed.data.password,
        );
        telemetry.checks.push({ label: 'Password verification', result: 'PASS' });
        return out;
      });

      const maxAge = Math.max(
        1,
        Math.floor((new Date(result.expiresAt).getTime() - deps.clock.now().getTime()) / 1000),
      );
      setStrictHostCookie(reply, COOKIES.LOGIN_TX, result.loginToken, maxAge);
      return reply.status(200).send({
        ok: true,
        data: { loginId: result.loginId, expiresAt: result.expiresAt },
      });
    },
  );

  app.post('/api/v1/hassp/login/keys', async (req, reply) => {
    const telemetry = initTelemetry(req, {
      routeTemplate: '/api/v1/hassp/login/keys',
      category: 'auth',
      mode: 'hassp',
      clientLabel: 'B',
    });
    const parsed = hasspLoginKeysRequestSchema.safeParse(req.body);
    if (!parsed.success) throw badRequest('Invalid public keys payload');

    const result = await withTransaction(deps.pool, async (client) => {
      const ws = await resolveWorkspaceMembership(client, req, deps.clock, {
        requiredRole: 'MEMBER',
        lockWorkspaceShare: true,
      });
      const out = await loginKeysInTx(
        client,
        req,
        deps.config,
        deps.clock,
        ws,
        parsed.data.devicePublicKey,
        parsed.data.sessionPublicKey,
      );
      telemetry.checks.push({ label: 'P-256 JWK validation', result: 'PASS' });
      return out;
    });

    return reply.status(200).send({ ok: true, data: result });
  });

  app.post('/api/v1/hassp/login/complete', async (req, reply) => {
    initTelemetry(req, {
      routeTemplate: '/api/v1/hassp/login/complete',
      category: 'auth',
      mode: 'hassp',
      clientLabel: 'B',
    });
    const parsed = hasspLoginCompleteRequestSchema.safeParse(req.body);
    if (!parsed.success) throw badRequest('Invalid login completion payload');

    const result = await withTransaction(deps.pool, async (client) => {
      const ws = await resolveWorkspaceMembership(client, req, deps.clock, {
        requiredRole: 'MEMBER',
        lockWorkspaceShare: true,
      });
      return loginCompleteInTx(client, req, deps.config, deps.clock, ws, parsed.data);
    });

    clearStrictHostCookie(reply, COOKIES.LOGIN_TX);
    const nowMs = deps.clock.now().getTime();
    const atMaxAge = Math.max(
      1,
      Math.floor((new Date(result.metadata.access!.expiresAt).getTime() - nowMs) / 1000),
    );
    const rtMaxAge = Math.max(
      1,
      Math.floor((new Date(result.metadata.recovery.expiresAt).getTime() - nowMs) / 1000),
    );
    setStrictHostCookie(reply, COOKIES.ACCESS, result.accessToken, atMaxAge);
    setStrictHostCookie(reply, COOKIES.RECOVERY, result.recoveryToken, rtMaxAge);

    return reply.status(200).send({ ok: true, data: result.metadata });
  });

  app.post('/api/v1/hassp/login/cancel', async (req, reply) => {
    initTelemetry(req, {
      routeTemplate: '/api/v1/hassp/login/cancel',
      category: 'auth',
      mode: 'hassp',
      clientLabel: 'B',
    });
    const parsed = emptyBodySchema.safeParse(req.body ?? {});
    if (!parsed.success) throw badRequest('Invalid cancel payload');

    await withTransaction(deps.pool, async (client) => {
      const ws = await resolveWorkspaceMembership(client, req, deps.clock, {
        requiredRole: 'MEMBER',
        lockWorkspaceShare: true,
      });
      await loginCancelInTx(client, req, deps.clock, ws);
    });

    clearStrictHostCookie(reply, COOKIES.LOGIN_TX);
    return reply.status(200).send({ ok: true, data: { cancelled: true } });
  });

  app.get('/api/v1/hassp/session/status', async (req, reply) => {
    initTelemetry(req, {
      routeTemplate: '/api/v1/hassp/session/status',
      category: 'passive',
      mode: 'hassp',
      clientLabel: 'B',
      suppressMonitorLog: true,
    });

    const data = await executeHasspGuardedTx(
      deps.pool,
      req,
      deps.config,
      deps.clock,
      { requiredRole: 'MEMBER' },
      {
        allowedPurposes: ['CONTROL'],
        allowedStates: ['ACTIVE', 'DORMANT', 'RECOVERING', 'LOCKED'],
        updateActivity: false,
        evaluateRisk: false,
      },
      resolveWorkspaceMembership,
      (client, principal) => buildHasspSessionMetadataInTx(client, deps.clock, principal),
    );
    return reply.status(200).send({ ok: true, data });
  });

  app.post('/api/v1/hassp/session/activity', async (req, reply) => {
    initTelemetry(req, {
      routeTemplate: '/api/v1/hassp/session/activity',
      category: 'auth',
      mode: 'hassp',
      clientLabel: 'B',
      suppressMonitorLog: true,
    });
    const parsed = emptyBodySchema.safeParse(req.body ?? {});
    if (!parsed.success) throw badRequest('Invalid activity payload');

    const data = await executeHasspGuardedTx(
      deps.pool,
      req,
      deps.config,
      deps.clock,
      { requiredRole: 'MEMBER' },
      {
        allowedPurposes: ['ACTIVITY'],
        allowedStates: ['ACTIVE'],
        updateActivity: true,
        evaluateRisk: true,
      },
      resolveWorkspaceMembership,
      (client, principal) => buildHasspSessionMetadataInTx(client, deps.clock, principal),
    );
    return reply.status(200).send({ ok: true, data });
  });

  app.get('/api/v1/hassp/session/context', async (req, reply) => {
    initTelemetry(req, {
      routeTemplate: '/api/v1/hassp/session/context',
      category: 'auth',
      mode: 'hassp',
      clientLabel: 'B',
    });

    const data = await executeHasspGuardedTx(
      deps.pool,
      req,
      deps.config,
      deps.clock,
      { requiredRole: 'MEMBER' },
      {
        allowedPurposes: ['ACCESS'],
        allowedStates: ['ACTIVE'],
        updateActivity: false,
        evaluateRisk: true,
      },
      resolveWorkspaceMembership,
      async (client, principal) => {
        const res = await client.query<{ ui_context: SafeSessionContext }>(
          `SELECT ui_context FROM session_contexts WHERE family_id = $1`,
          [principal.family.id],
        );
        return res.rows[0]?.ui_context ?? { lastRoute: '/bank', selectedTab: 'balance', historyFilter: 'all' };
      },
    );
    return reply.status(200).send({ ok: true, data });
  });

  app.put('/api/v1/hassp/session/context', async (req, reply) => {
    initTelemetry(req, {
      routeTemplate: '/api/v1/hassp/session/context',
      category: 'auth',
      mode: 'hassp',
      clientLabel: 'B',
    });
    const parsed = sessionContextSchema.safeParse(req.body);
    if (!parsed.success) throw badRequest('Invalid session context payload');

    const data = await executeHasspGuardedTx(
      deps.pool,
      req,
      deps.config,
      deps.clock,
      { requiredRole: 'MEMBER' },
      {
        allowedPurposes: ['ACCESS'],
        allowedStates: ['ACTIVE'],
        updateActivity: true,
        evaluateRisk: true,
      },
      resolveWorkspaceMembership,
      async (client, principal) => {
        const now = deps.clock.now();
        await client.query(
          `UPDATE session_contexts SET last_route = $2, ui_context = $3::jsonb, updated_at = $4
           WHERE family_id = $1`,
          [principal.family.id, parsed.data.lastRoute, JSON.stringify(parsed.data), now],
        );
        return parsed.data;
      },
    );
    return reply.status(200).send({ ok: true, data });
  });

  app.post('/api/v1/hassp/session/logout', async (req, reply) => {
    const telemetry = initTelemetry(req, {
      routeTemplate: '/api/v1/hassp/session/logout',
      category: 'auth',
      mode: 'hassp',
      clientLabel: 'B',
    });
    const parsed = emptyBodySchema.safeParse(req.body ?? {});
    if (!parsed.success) throw badRequest('Invalid logout body');

    let serverRevoked = false;
    const client = await deps.pool.connect();
    let committed = false;
    try {
      await client.query('BEGIN');
      const ws = await resolveWorkspaceMembership(client, req, deps.clock, {
        requiredRole: 'MEMBER',
        lockWorkspaceShare: true,
      });
      const guard = await authenticateHasspInTx(client, req, deps.config, deps.clock, ws, {
        allowedPurposes: ['CONTROL', 'ACCESS'],
        allowedStates: ['ACTIVE', 'DORMANT', 'RECOVERING', 'LOCKED'],
        updateActivity: false,
        evaluateRisk: false,
      });
      if (guard.ok) {
        await terminateFamilyInTx(
          client,
          guard.principal.family.id,
          ws.workspaceId,
          deps.clock.now(),
          'USER_LOGOUT',
        );
        telemetry.checks.push({ label: 'Family revocation', result: 'PASS' });
        serverRevoked = true;
      }
      await client.query('COMMIT');
      committed = true;
    } catch (err) {
      if (!committed) {
        try {
          await client.query('ROLLBACK');
        } catch {
          // ignore
        }
      }
      if (err instanceof AppError && err.statusCode === 410) {
        throw err;
      }
    } finally {
      client.release();
    }

    clearStrictHostCookie(reply, COOKIES.ACCESS);
    clearStrictHostCookie(reply, COOKIES.RECOVERY);
    return reply.status(200).send({ ok: true, data: { loggedOut: true, serverRevoked } });
  });

  app.post('/api/v1/hassp/renew/start', async (req, reply) => {
    initTelemetry(req, {
      routeTemplate: '/api/v1/hassp/renew/start',
      category: 'auth',
      mode: 'hassp',
      clientLabel: 'B',
    });
    const parsed = emptyBodySchema.safeParse(req.body ?? {});
    if (!parsed.success) throw badRequest('Invalid renew start body');

    const data = await executeHasspGuardedTx(
      deps.pool,
      req,
      deps.config,
      deps.clock,
      { requiredRole: 'MEMBER' },
      {
        allowedPurposes: ['RENEW_START'],
        allowedStates: ['ACTIVE'],
        updateActivity: false,
        evaluateRisk: true,
      },
      resolveWorkspaceMembership,
      (client, principal) => renewStartInTx(client, deps.config, deps.clock, principal),
    );
    return reply.status(200).send({ ok: true, data });
  });

  app.post('/api/v1/hassp/renew/complete', async (req, reply) => {
    initTelemetry(req, {
      routeTemplate: '/api/v1/hassp/renew/complete',
      category: 'auth',
      mode: 'hassp',
      clientLabel: 'B',
    });
    const parsed = renewCompleteRequestSchema.safeParse(req.body);
    if (!parsed.success) throw badRequest('Invalid renew complete body');

    const result = await executeHasspGuardedTx(
      deps.pool,
      req,
      deps.config,
      deps.clock,
      { requiredRole: 'MEMBER' },
      {
        allowedPurposes: ['RENEW_COMPLETE'],
        allowedStates: ['ACTIVE'],
        updateActivity: false,
        evaluateRisk: true,
      },
      resolveWorkspaceMembership,
      (client, principal) =>
        renewCompleteInTx(client, req, deps.config, deps.clock, principal, parsed.data),
    );

    const nowMs = deps.clock.now().getTime();
    const atMaxAge = Math.max(
      1,
      Math.floor((new Date(result.metadata.access!.expiresAt).getTime() - nowMs) / 1000),
    );
    setStrictHostCookie(reply, COOKIES.ACCESS, result.accessToken, atMaxAge);
    return reply.status(200).send({ ok: true, data: result.metadata });
  });

  app.post(
    '/api/v1/hassp/recovery/start',
    { config: { rateLimit: { max: 20, timeWindow: '5 minutes' } } },
    async (req, reply) => {
      initTelemetry(req, {
        routeTemplate: '/api/v1/hassp/recovery/start',
        category: 'recovery',
        mode: 'hassp',
        clientLabel: 'B',
      });
      const parsed = recoveryStartRequestSchema.safeParse(req.body);
      if (!parsed.success) throw badRequest('Invalid recovery start payload');

      const data = await executeHasspGuardedTx(
        deps.pool,
        req,
        deps.config,
        deps.clock,
        { requiredRole: 'MEMBER' },
        {
          allowedPurposes: ['RECOVER_START'],
          allowedStates: ['DORMANT'],
          updateActivity: false,
          evaluateRisk: true,
        },
        resolveWorkspaceMembership,
        (client, principal) =>
          recoveryOrUnlockStartInTx(client, deps.config, deps.clock, principal, {
            kind: 'RECOVERY',
            newSessionPublicKeyRaw: parsed.data.newSessionPublicKey,
          }),
      );
      return reply.status(200).send({ ok: true, data });
    },
  );

  app.post(
    '/api/v1/hassp/recovery/complete',
    { config: { rateLimit: { max: 20, timeWindow: '5 minutes' } } },
    async (req, reply) => {
      initTelemetry(req, {
        routeTemplate: '/api/v1/hassp/recovery/complete',
        category: 'recovery',
        mode: 'hassp',
        clientLabel: 'B',
      });
      const parsed = recoveryCompleteRequestSchema.safeParse(req.body);
      if (!parsed.success) throw badRequest('Invalid recovery complete payload');

      const result = await executeHasspGuardedTx(
        deps.pool,
        req,
        deps.config,
        deps.clock,
        { requiredRole: 'MEMBER' },
        {
          allowedPurposes: ['RECOVER_COMPLETE'],
          allowedStates: ['RECOVERING'],
          updateActivity: false,
          evaluateRisk: true,
        },
        resolveWorkspaceMembership,
        (client, principal) =>
          fullRegenerationCompleteInTx(client, req, deps.config, deps.clock, principal, {
            kind: 'RECOVERY',
            ...parsed.data,
          }),
      );

      const nowMs = deps.clock.now().getTime();
      const atMaxAge = Math.max(
        1,
        Math.floor((new Date(result.metadata.access!.expiresAt).getTime() - nowMs) / 1000),
      );
      const rtMaxAge = Math.max(
        1,
        Math.floor((new Date(result.metadata.recovery.expiresAt).getTime() - nowMs) / 1000),
      );
      setStrictHostCookie(reply, COOKIES.ACCESS, result.accessToken, atMaxAge);
      setStrictHostCookie(reply, COOKIES.RECOVERY, result.recoveryToken, rtMaxAge);
      return reply.status(200).send({ ok: true, data: result.metadata });
    },
  );

  app.post('/api/v1/hassp/unlock/start', async (req, reply) => {
    initTelemetry(req, {
      routeTemplate: '/api/v1/hassp/unlock/start',
      category: 'recovery',
      mode: 'hassp',
      clientLabel: 'B',
    });
    const parsed = recoveryStartRequestSchema.safeParse(req.body);
    if (!parsed.success) throw badRequest('Invalid unlock start payload');

    const data = await executeHasspGuardedTx(
      deps.pool,
      req,
      deps.config,
      deps.clock,
      { requiredRole: 'MEMBER' },
      {
        allowedPurposes: ['UNLOCK_START'],
        allowedStates: ['LOCKED'],
        updateActivity: false,
        evaluateRisk: false,
      },
      resolveWorkspaceMembership,
      (client, principal) =>
        recoveryOrUnlockStartInTx(client, deps.config, deps.clock, principal, {
          kind: 'UNLOCK',
          newSessionPublicKeyRaw: parsed.data.newSessionPublicKey,
        }),
    );
    return reply.status(200).send({ ok: true, data });
  });

  app.post('/api/v1/hassp/unlock/complete', async (req, reply) => {
    initTelemetry(req, {
      routeTemplate: '/api/v1/hassp/unlock/complete',
      category: 'recovery',
      mode: 'hassp',
      clientLabel: 'B',
    });
    const parsed = recoveryCompleteRequestSchema.safeParse(req.body);
    if (!parsed.success) throw badRequest('Invalid unlock complete payload');

    const result = await executeHasspGuardedTx(
      deps.pool,
      req,
      deps.config,
      deps.clock,
      { requiredRole: 'MEMBER' },
      {
        allowedPurposes: ['UNLOCK_COMPLETE'],
        allowedStates: ['RECOVERING'],
        updateActivity: false,
        evaluateRisk: false,
      },
      resolveWorkspaceMembership,
      (client, principal) =>
        fullRegenerationCompleteInTx(client, req, deps.config, deps.clock, principal, {
          kind: 'UNLOCK',
          ...parsed.data,
        }),
    );

    const nowMs = deps.clock.now().getTime();
    const atMaxAge = Math.max(
      1,
      Math.floor((new Date(result.metadata.access!.expiresAt).getTime() - nowMs) / 1000),
    );
    const rtMaxAge = Math.max(
      1,
      Math.floor((new Date(result.metadata.recovery.expiresAt).getTime() - nowMs) / 1000),
    );
    setStrictHostCookie(reply, COOKIES.ACCESS, result.accessToken, atMaxAge);
    setStrictHostCookie(reply, COOKIES.RECOVERY, result.recoveryToken, rtMaxAge);
    return reply.status(200).send({ ok: true, data: result.metadata });
  });

  app.post('/api/v1/hassp/step-up/start', async (req, reply) => {
    initTelemetry(req, {
      routeTemplate: '/api/v1/hassp/step-up/start',
      category: 'security',
      mode: 'hassp',
      clientLabel: 'B',
    });
    const parsed = hasspStepUpStartRequestSchema.safeParse(req.body);
    if (!parsed.success) throw badRequest('Invalid step-up start payload');

    const data = await executeHasspGuardedTx(
      deps.pool,
      req,
      deps.config,
      deps.clock,
      { requiredRole: 'MEMBER' },
      {
        allowedPurposes: ['STEP_UP_START'],
        allowedStates: ['ACTIVE'],
        updateActivity: true,
        evaluateRisk: true,
      },
      resolveWorkspaceMembership,
      (client, principal) =>
        recoveryOrUnlockStartInTx(client, deps.config, deps.clock, principal, {
          kind: 'STEP_UP',
          newSessionPublicKeyRaw: parsed.data.newSessionPublicKey,
          intentId: parsed.data.intentId,
        }),
    );
    return reply.status(200).send({ ok: true, data });
  });

  app.post('/api/v1/hassp/step-up/complete', async (req, reply) => {
    initTelemetry(req, {
      routeTemplate: '/api/v1/hassp/step-up/complete',
      category: 'security',
      mode: 'hassp',
      clientLabel: 'B',
    });
    const parsed = hasspStepUpCompleteRequestSchema.safeParse(req.body);
    if (!parsed.success) throw badRequest('Invalid step-up complete payload');

    const result = await executeHasspGuardedTx(
      deps.pool,
      req,
      deps.config,
      deps.clock,
      { requiredRole: 'MEMBER' },
      {
        allowedPurposes: ['STEP_UP_COMPLETE'],
        allowedStates: ['ACTIVE'],
        updateActivity: false,
        evaluateRisk: true,
      },
      resolveWorkspaceMembership,
      (client, principal) =>
        fullRegenerationCompleteInTx(client, req, deps.config, deps.clock, principal, {
          kind: 'STEP_UP',
          ...parsed.data,
        }),
    );

    const nowMs = deps.clock.now().getTime();
    const atMaxAge = Math.max(
      1,
      Math.floor((new Date(result.metadata.access!.expiresAt).getTime() - nowMs) / 1000),
    );
    const rtMaxAge = Math.max(
      1,
      Math.floor((new Date(result.metadata.recovery.expiresAt).getTime() - nowMs) / 1000),
    );
    setStrictHostCookie(reply, COOKIES.ACCESS, result.accessToken, atMaxAge);
    setStrictHostCookie(reply, COOKIES.RECOVERY, result.recoveryToken, rtMaxAge);

    return reply.status(200).send({
      ok: true,
      data: {
        session: result.metadata,
        intentId: result.intentId,
        grantExpiresAt: result.grantExpiresAt,
      },
    });
  });
}
