import type { FastifyInstance } from 'fastify';
import type pg from 'pg';
import { z } from 'zod';
import {
  ERROR_CODES,
  LAB_SCENARIOS,
  demoTestRunRequestSchema,
} from '@hassp/protocol';
import type { AppConfig, Clock } from '../../config/env.js';
import { resolveWorkspaceMembership } from '../../middleware/workspace.js';
import { AppError, badRequest } from '../../plugins/errors.js';
import { initTelemetry } from '../../plugins/telemetry.js';
import { runAllowlistedLabScenario } from './lab.service.js';

export interface LabRouteDeps {
  pool: pg.Pool;
  config: AppConfig;
  clock: Clock;
}

let labRunInFlight = false;

const resultsQuerySchema = z.object({
  scenarioId: z.enum(LAB_SCENARIOS).optional(),
});

export async function registerLabRoutes(app: FastifyInstance, deps: LabRouteDeps): Promise<void> {
  app.post(
    '/api/v1/demo/tests/run',
    { config: { rateLimit: { max: 20, timeWindow: '1 minute' } } },
    async (req, reply) => {
      const telemetry = initTelemetry(req, {
        routeTemplate: '/api/v1/demo/tests/run',
        category: 'lab',
        mode: 'lab',
        clientLabel: 'LAB',
      });
      const parsed = demoTestRunRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        throw badRequest('Invalid scenarioId');
      }
      const ws = await resolveWorkspaceMembership(deps.pool, req, deps.clock, {
        requiredRole: 'CONTROLLER',
      });

      if (!deps.config.DEMO_LAB_ENABLED || deps.config.DEMO_LAB_MODE !== 'restricted') {
        throw new AppError({
          statusCode: 503,
          code: ERROR_CODES.SCENARIO_UNAVAILABLE,
          message: 'Interactive lab runner is disabled in this environment',
        });
      }

      if (labRunInFlight) {
        throw new AppError({
          statusCode: 409,
          code: ERROR_CODES.OPERATION_CONFLICT,
          message: 'Another lab scenario is currently running',
        });
      }

      labRunInFlight = true;
      try {
        const result = await runAllowlistedLabScenario(
          app,
          deps.pool,
          deps.config,
          deps.clock,
          ws.workspaceId,
          parsed.data.scenarioId,
        );
        telemetry.checks.push({
          label: `Fixture scenario ${parsed.data.scenarioId}`,
          result: result.status === 'PASS' ? 'PASS' : 'FAIL',
        });
        return reply.status(200).send({ ok: true, data: result });
      } finally {
        labRunInFlight = false;
      }
    },
  );

  app.get('/api/v1/demo/results', async (req, reply) => {
    initTelemetry(req, {
      routeTemplate: '/api/v1/demo/results',
      category: 'passive',
      mode: 'lab',
      clientLabel: 'C',
      suppressMonitorLog: true,
    });
    const q = resultsQuerySchema.safeParse(req.query);
    if (!q.success) throw badRequest('Invalid scenarioId query');
    const ws = await resolveWorkspaceMembership(deps.pool, req, deps.clock, {
      requiredRole: 'CONTROLLER',
    });

    const rows = await deps.pool.query<{ metadata: Record<string, unknown> }>(
      q.data.scenarioId
        ? `SELECT metadata FROM security_events
           WHERE workspace_id = $1 AND event_type = 'LAB_TEST_RESULT' AND metadata->>'scenarioId' = $2
           ORDER BY sequence DESC LIMIT 20`
        : `SELECT metadata FROM security_events
           WHERE workspace_id = $1 AND event_type = 'LAB_TEST_RESULT'
           ORDER BY sequence DESC LIMIT 50`,
      q.data.scenarioId ? [ws.workspaceId, q.data.scenarioId] : [ws.workspaceId],
    );

    return reply.status(200).send({
      ok: true,
      data: { results: rows.rows.map((r) => r.metadata) },
    });
  });
}
