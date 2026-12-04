import type { FastifyInstance } from 'fastify';
import type pg from 'pg';
import { ERROR_CODES } from '@hassp/protocol';

export interface HealthDeps {
  pool: pg.Pool;
  isReady: () => boolean;
}

export async function registerHealthRoutes(
  app: FastifyInstance,
  deps: HealthDeps,
): Promise<void> {
  app.get('/api/v1/health/live', async (_req, reply) => {
    return reply.status(200).send({
      ok: true,
      data: { status: 'ok' },
    });
  });

  app.get('/api/v1/health/ready', async (req, reply) => {
    if (!deps.isReady()) {
      return reply.status(503).send({
        ok: false,
        error: {
          code: ERROR_CODES.SERVICE_UNAVAILABLE,
          message: 'Service is starting or shutting down',
          requestId: req.hasspRequestId,
        },
      });
    }
    try {
      const result = await deps.pool.query<{ ok: number }>(
        "SELECT 1 AS ok FROM _hassp_migrations WHERE name = '0001_initial.sql'",
      );
      if (result.rowCount !== 1) {
        return reply.status(503).send({
          ok: false,
          error: {
            code: ERROR_CODES.SERVICE_UNAVAILABLE,
            message: 'Database migrations not ready',
            requestId: req.hasspRequestId,
          },
        });
      }
      return reply.status(200).send({
        ok: true,
        data: { status: 'ready' },
      });
    } catch {
      return reply.status(503).send({
        ok: false,
        error: {
          code: ERROR_CODES.SERVICE_UNAVAILABLE,
          message: 'Database unavailable',
          requestId: req.hasspRequestId,
        },
      });
    }
  });
}
