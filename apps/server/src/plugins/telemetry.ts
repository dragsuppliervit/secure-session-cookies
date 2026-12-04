import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type pg from 'pg';
import {
  recordRequestCompletedEvent,
  type RequestTelemetryContext,
} from '../modules/monitoring/events.js';

declare module 'fastify' {
  interface FastifyRequest {
    telemetry?: RequestTelemetryContext;
  }
}

export function initTelemetry(
  req: FastifyRequest,
  opts: {
    routeTemplate: string;
    category: RequestTelemetryContext['category'];
    mode?: RequestTelemetryContext['mode'];
    clientLabel?: RequestTelemetryContext['clientLabel'];
    bodyCategory?: string;
    suppressMonitorLog?: boolean;
  },
): RequestTelemetryContext {
  const ctx: RequestTelemetryContext = {
    clientLabel: opts.clientLabel ?? 'UNKNOWN',
    mode: opts.mode ?? 'unknown',
    routeTemplate: opts.routeTemplate,
    category: opts.category,
    checks: [],
    cookiePresent: Boolean(req.headers.cookie),
    proofPresent: Boolean(req.headers['x-hassp-proof']),
    bodyCategory: opts.bodyCategory ?? (req.method === 'GET' ? 'empty' : 'json'),
    suppressMonitorLog: opts.suppressMonitorLog,
  };
  req.telemetry = ctx;
  return ctx;
}

export function registerTelemetryHook(app: FastifyInstance, pool: pg.Pool): void {
  app.addHook('onResponse', async (req: FastifyRequest, reply: FastifyReply) => {
    const telemetry = req.telemetry;
    if (!telemetry || telemetry.suppressMonitorLog || !telemetry.workspaceId) {
      return;
    }
    const elapsedMs = req.requestStartTimeNs
      ? Number(process.hrtime.bigint() - req.requestStartTimeNs) / 1_000_000
      : 0;
    await recordRequestCompletedEvent(
      pool,
      req.hasspRequestId,
      req.method,
      reply.statusCode,
      elapsedMs,
      telemetry,
      telemetry.safeResultCode,
    );
  });
}
