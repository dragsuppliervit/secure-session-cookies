import type { FastifyInstance } from 'fastify';
import type pg from 'pg';
import { z } from 'zod';
import { ERROR_CODES } from '@hassp/protocol';
import type { AppConfig, Clock } from '../../config/env.js';
import { resolveWorkspaceMembership } from '../../middleware/workspace.js';
import { badRequest } from '../../plugins/errors.js';
import { initTelemetry } from '../../plugins/telemetry.js';
import { workspaceEventBus, type PersistedSecurityEvent } from './events.js';
import { buildMonitorSnapshot, getMonitorMetrics } from './monitoring.service.js';

export interface MonitoringRouteDeps {
  pool: pg.Pool;
  config: AppConfig;
  clock: Clock;
}

const cursorQuerySchema = z.object({
  after: z.coerce.number().int().min(0).default(0),
  limit: z.coerce.number().int().min(1).max(100).default(50),
});

export async function registerMonitoringRoutes(
  app: FastifyInstance,
  deps: MonitoringRouteDeps,
): Promise<void> {
  app.get('/api/v1/monitor/session', async (req, reply) => {
    initTelemetry(req, {
      routeTemplate: '/api/v1/monitor/session',
      category: 'passive',
      clientLabel: 'C',
      suppressMonitorLog: true,
    });
    const ws = await resolveWorkspaceMembership(deps.pool, req, deps.clock, {
      requiredRole: 'CONTROLLER',
    });
    const snapshot = await buildMonitorSnapshot(deps.pool, deps.config, deps.clock, ws.workspaceId);
    return reply.status(200).send({ ok: true, data: snapshot });
  });

  app.get('/api/v1/monitor/events', async (req, reply) => {
    initTelemetry(req, {
      routeTemplate: '/api/v1/monitor/events',
      category: 'passive',
      clientLabel: 'C',
      suppressMonitorLog: true,
    });
    const q = cursorQuerySchema.safeParse(req.query);
    if (!q.success) throw badRequest('Invalid cursor query');
    const ws = await resolveWorkspaceMembership(deps.pool, req, deps.clock, {
      requiredRole: 'CONTROLLER',
    });

    const rows = await deps.pool.query<{
      id: string;
      sequence: string;
      event_type: string;
      severity: string;
      client_label: string;
      metadata: Record<string, unknown>;
      created_at: Date;
    }>(
      `SELECT id, sequence::text, event_type, severity, client_label, metadata, created_at
       FROM security_events
       WHERE workspace_id = $1 AND sequence > $2
       ORDER BY sequence ASC
       LIMIT $3`,
      [ws.workspaceId, q.data.after, q.data.limit],
    );

    const events = rows.rows.map((r) => ({
      id: r.id,
      sequence: Number(r.sequence),
      eventType: r.event_type,
      severity: r.severity,
      clientLabel: r.client_label,
      metadata: r.metadata,
      createdAt: r.created_at.toISOString(),
    }));
    const latestSequence =
      events.length > 0 ? events[events.length - 1]!.sequence : q.data.after;

    return reply.status(200).send({
      ok: true,
      data: { events, latestSequence },
    });
  });

  app.get('/api/v1/monitor/requests', async (req, reply) => {
    initTelemetry(req, {
      routeTemplate: '/api/v1/monitor/requests',
      category: 'passive',
      clientLabel: 'C',
      suppressMonitorLog: true,
    });
    const q = cursorQuerySchema.safeParse(req.query);
    if (!q.success) throw badRequest('Invalid cursor query');
    const ws = await resolveWorkspaceMembership(deps.pool, req, deps.clock, {
      requiredRole: 'CONTROLLER',
    });

    const rows = await deps.pool.query<{
      sequence: string;
      metadata: Record<string, unknown>;
    }>(
      `SELECT sequence::text, metadata
       FROM security_events
       WHERE workspace_id = $1 AND event_type = 'REQUEST_COMPLETED' AND sequence > $2
       ORDER BY sequence DESC
       LIMIT $3`,
      [ws.workspaceId, q.data.after, q.data.limit],
    );

    return reply.status(200).send({
      ok: true,
      data: {
        requests: rows.rows.map((r) => ({ ...r.metadata, sequence: Number(r.sequence) })),
      },
    });
  });

  app.get('/api/v1/monitor/rotation', async (req, reply) => {
    initTelemetry(req, {
      routeTemplate: '/api/v1/monitor/rotation',
      category: 'passive',
      clientLabel: 'C',
      suppressMonitorLog: true,
    });
    const ws = await resolveWorkspaceMembership(deps.pool, req, deps.clock, {
      requiredRole: 'CONTROLLER',
    });
    const rows = await deps.pool.query<{
      id: string;
      sequence: string;
      metadata: Record<string, unknown>;
    }>(
      `SELECT id, sequence::text, metadata
       FROM security_events
       WHERE workspace_id = $1 AND event_type = 'ROTATION_COMMITTED'
       ORDER BY sequence DESC
       LIMIT 1`,
      [ws.workspaceId],
    );
    const latest = rows.rows[0]
      ? { id: rows.rows[0].id, sequence: Number(rows.rows[0].sequence), ...rows.rows[0].metadata }
      : null;
    return reply.status(200).send({ ok: true, data: { rotation: latest } });
  });

  app.get('/api/v1/monitor/metrics', async (req, reply) => {
    initTelemetry(req, {
      routeTemplate: '/api/v1/monitor/metrics',
      category: 'passive',
      clientLabel: 'C',
      suppressMonitorLog: true,
    });
    const ws = await resolveWorkspaceMembership(deps.pool, req, deps.clock, {
      requiredRole: 'CONTROLLER',
    });
    const metrics = await getMonitorMetrics(deps.pool, ws.workspaceId);
    return reply.status(200).send({ ok: true, data: metrics });
  });

  app.get(
    '/api/v1/monitor/stream',
    { config: { rateLimit: { max: 30, timeWindow: '1 minute' } } },
    async (req, reply) => {
      initTelemetry(req, {
        routeTemplate: '/api/v1/monitor/stream',
        category: 'passive',
        clientLabel: 'C',
        suppressMonitorLog: true,
      });
      const ws = await resolveWorkspaceMembership(deps.pool, req, deps.clock, {
        requiredRole: 'CONTROLLER',
      });

      const lastEventIdHeader = req.headers['last-event-id'];
      const afterQuery = (req.query as { after?: string }).after;
      const afterSeq = Math.max(
        0,
        Number.parseInt(
          typeof lastEventIdHeader === 'string'
            ? lastEventIdHeader
            : typeof afterQuery === 'string'
              ? afterQuery
              : '0',
          10,
        ) || 0,
      );

      reply.raw.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-store',
        Connection: 'keep-alive',
        'X-Accel-Buffering': 'no',
      });

      const sendEvent = (ev: PersistedSecurityEvent) => {
        if (reply.raw.writableEnded) return;
        reply.raw.write(`id: ${ev.sequence}\nevent: security_event\ndata: ${JSON.stringify(ev)}\n\n`);
      };

      // Initial backlog catch-up
      const backlog = await deps.pool.query<{
        id: string;
        workspace_id: string;
        sequence: string;
        event_type: string;
        severity: string;
        client_label: string;
        metadata: Record<string, unknown>;
        created_at: Date;
      }>(
        `SELECT id, workspace_id, sequence::text, event_type, severity, client_label, metadata, created_at
         FROM security_events
         WHERE workspace_id = $1 AND sequence > $2
         ORDER BY sequence ASC
         LIMIT 100`,
        [ws.workspaceId, afterSeq],
      );
      let highWater = afterSeq;
      for (const r of backlog.rows) {
        const seq = Number(r.sequence);
        highWater = Math.max(highWater, seq);
        sendEvent({
          id: r.id,
          workspaceId: r.workspace_id,
          sequence: seq,
          eventType: r.event_type,
          severity: r.severity,
          clientLabel: r.client_label,
          metadata: r.metadata,
          createdAt: r.created_at.toISOString(),
        });
      }

      const unsubscribe = workspaceEventBus.subscribe(ws.workspaceId, (ev) => {
        if (ev.sequence <= highWater) return;
        highWater = ev.sequence;
        sendEvent(ev);
      });

      let closed = false;
      const cleanup = () => {
        if (closed) return;
        closed = true;
        clearInterval(heartbeatTimer);
        clearTimeout(maxLifeTimer);
        unsubscribe();
        if (!reply.raw.writableEnded) {
          reply.raw.end();
        }
      };

      // Heartbeat every 15s rechecks controller workspace membership
      const heartbeatTimer = setInterval(async () => {
        if (closed) return;
        try {
          await resolveWorkspaceMembership(deps.pool, req, deps.clock, {
            requiredRole: 'CONTROLLER',
          });
          if (!reply.raw.writableEnded) {
            reply.raw.write(': heartbeat\n\n');
          }
        } catch {
          if (!reply.raw.writableEnded) {
            reply.raw.write(
              `event: stream_closed\ndata: ${JSON.stringify({ code: ERROR_CODES.WORKSPACE_EXPIRED })}\n\n`,
            );
          }
          cleanup();
        }
      }, 15_000);

      const maxLifeTimer = setTimeout(() => {
        if (!reply.raw.writableEnded) {
          reply.raw.write('event: stream_rotate\ndata: {"reason":"max_duration"}\n\n');
        }
        cleanup();
      }, deps.config.SSE_MAX_SECONDS * 1000);

      req.raw.on('close', cleanup);
      req.raw.on('error', cleanup);
    },
  );
}
