import type { FastifyInstance } from 'fastify';
import type pg from 'pg';
import {
  COOKIES,
  createJoinGrantRequestSchema,
  joinWorkspaceRequestSchema,
  resetWorkspaceRequestSchema,
} from '@hassp/protocol';
import type { AppConfig, Clock } from '../../config/env.js';
import { resolveWorkspaceMembership } from '../../middleware/workspace.js';
import { clearStrictHostCookie, setStrictHostCookie } from '../../plugins/cookies.js';
import { badRequest } from '../../plugins/errors.js';
import { initTelemetry } from '../../plugins/telemetry.js';
import {
  consumeJoinGrant,
  createJoinGrant,
  createWorkspace,
  resetWorkspace,
} from './workspace.service.js';

export interface WorkspaceRouteDeps {
  pool: pg.Pool;
  config: AppConfig;
  clock: Clock;
}

export async function registerWorkspaceRoutes(
  app: FastifyInstance,
  deps: WorkspaceRouteDeps,
): Promise<void> {
  app.post(
    '/api/v1/demo/workspaces',
    {
      config: {
        rateLimit: { max: 30, timeWindow: '1 hour' },
      },
    },
    async (req, reply) => {
      const telemetry = initTelemetry(req, {
        routeTemplate: '/api/v1/demo/workspaces',
        category: 'auth',
        clientLabel: 'C',
        mode: 'unknown',
      });
      const result = await createWorkspace(deps.pool, deps.config, deps.clock);
      telemetry.workspaceId = result.workspace.id;
      telemetry.checks.push({ label: 'Workspace bootstrap', result: 'PASS' });

      setStrictHostCookie(
        reply,
        COOKIES.WORKSPACE,
        result.controllerToken,
        deps.config.WORKSPACE_TTL_SECONDS,
      );

      return reply.status(201).send({
        ok: true,
        data: {
          workspace: result.workspace,
          credentials: result.credentials,
        },
      });
    },
  );

  app.post('/api/v1/demo/join-grants', async (req, reply) => {
    initTelemetry(req, {
      routeTemplate: '/api/v1/demo/join-grants',
      category: 'auth',
      clientLabel: 'C',
      mode: 'unknown',
    });
    const parsed = createJoinGrantRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      throw badRequest('Invalid join grant request');
    }
    const ws = await resolveWorkspaceMembership(deps.pool, req, deps.clock, {
      requiredRole: 'CONTROLLER',
    });
    const grant = await createJoinGrant(deps.pool, deps.config, deps.clock, {
      workspaceId: ws.workspaceId,
      controllerMemberId: ws.memberId,
      label: parsed.data.label,
    });
    return reply.status(201).send({ ok: true, data: grant });
  });

  app.post(
    '/api/v1/demo/join',
    {
      config: {
        rateLimit: { max: 30, timeWindow: '1 minute' },
      },
    },
    async (req, reply) => {
      const telemetry = initTelemetry(req, {
        routeTemplate: '/api/v1/demo/join',
        category: 'auth',
        mode: 'unknown',
      });
      const parsed = joinWorkspaceRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        throw badRequest('Invalid join code format');
      }
      const joined = await consumeJoinGrant(deps.pool, deps.clock, parsed.data.code);
      telemetry.workspaceId = joined.workspaceId;
      telemetry.clientLabel = joined.label;
      telemetry.mode = joined.mode;
      telemetry.checks.push({ label: 'Join grant validation', result: 'PASS' });

      const ttlSeconds = Math.max(
        1,
        Math.floor((new Date(joined.expiresAt).getTime() - deps.clock.now().getTime()) / 1000),
      );
      setStrictHostCookie(reply, COOKIES.WORKSPACE, joined.memberToken, ttlSeconds);

      return reply.status(200).send({
        ok: true,
        data: {
          workspaceId: joined.workspaceId,
          label: joined.label,
          mode: joined.mode,
          expiresAt: joined.expiresAt,
        },
      });
    },
  );

  app.get('/api/v1/demo/workspace', async (req, reply) => {
    const telemetry = initTelemetry(req, {
      routeTemplate: '/api/v1/demo/workspace',
      category: 'passive',
      suppressMonitorLog: true,
    });
    const ws = await resolveWorkspaceMembership(deps.pool, req, deps.clock);
    telemetry.workspaceId = ws.workspaceId;
    return reply.status(200).send({
      ok: true,
      data: {
        workspaceId: ws.workspaceId,
        label: ws.workspaceLabel,
        memberLabel: ws.label,
        role: ws.role,
        mode: ws.assignedMode ? ws.assignedMode.toLowerCase() : null,
        expiresAt: ws.workspaceExpiresAt.toISOString(),
        appOrigin: deps.config.APP_ORIGIN,
        environmentMode: deps.config.APP_MODE,
        labEnabled: deps.config.DEMO_LAB_ENABLED && deps.config.DEMO_LAB_MODE === 'restricted',
      },
    });
  });

  app.post('/api/v1/demo/reset', async (req, reply) => {
    const telemetry = initTelemetry(req, {
      routeTemplate: '/api/v1/demo/reset',
      category: 'auth',
      clientLabel: 'C',
      suppressMonitorLog: true,
    });
    const parsed = resetWorkspaceRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      throw badRequest('Reset confirmation required');
    }
    const ws = await resolveWorkspaceMembership(deps.pool, req, deps.clock, {
      requiredRole: 'CONTROLLER',
    });
    const next = await resetWorkspace(deps.pool, deps.config, deps.clock, ws.workspaceId);
    telemetry.workspaceId = next.workspace.id;

    // Clear any banking auth cookies and issue new controller WS cookie
    clearStrictHostCookie(reply, COOKIES.ACCESS);
    clearStrictHostCookie(reply, COOKIES.RECOVERY);
    clearStrictHostCookie(reply, COOKIES.TRADITIONAL);
    clearStrictHostCookie(reply, COOKIES.LOGIN_TX);
    setStrictHostCookie(
      reply,
      COOKIES.WORKSPACE,
      next.controllerToken,
      deps.config.WORKSPACE_TTL_SECONDS,
    );

    return reply.status(200).send({
      ok: true,
      data: {
        workspace: next.workspace,
        credentials: next.credentials,
      },
    });
  });
}
