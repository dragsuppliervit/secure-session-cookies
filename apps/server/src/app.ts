import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import Fastify, { type FastifyInstance } from 'fastify';
import fastifyStatic from '@fastify/static';
import type pg from 'pg';
import { ERROR_CODES } from '@hassp/protocol';
import type { AppConfig, Clock } from './config/env.js';
import { systemClock } from './config/env.js';
import { registerSecurityPlugins } from './plugins/security.js';
import { registerTelemetryHook } from './plugins/telemetry.js';
import { registerHealthRoutes } from './modules/health/health.routes.js';
import { registerWorkspaceRoutes } from './modules/workspace/workspace.routes.js';
import { registerTraditionalRoutes } from './modules/traditional/traditional.routes.js';
import { registerHasspRoutes } from './modules/hassp/hassp.routes.js';
import { registerBankingRoutes } from './modules/banking/banking.routes.js';
import { registerMonitoringRoutes } from './modules/monitoring/monitoring.routes.js';
import { registerLabRoutes } from './modules/demo/lab.routes.js';

export interface BuildAppOptions {
  pool: pg.Pool;
  config: AppConfig;
  clock?: Clock;
  isReady?: () => boolean;
  clientDistDir?: string;
}

export function resolveDefaultClientDistDir(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(here, '../../client/dist');
}

function resolveTrustProxy(
  mode: AppConfig['TRUST_PROXY_MODE'],
): boolean | ((address: string, hop: number) => boolean) {
  if (mode === 'local-caddy' || mode === 'render-proxy') {
    return (_address: string, hop: number) => hop === 0;
  }
  return false;
}

export async function buildApp(opts: BuildAppOptions): Promise<FastifyInstance> {
  const clock = opts.clock ?? systemClock;
  const isReady = opts.isReady ?? (() => true);

  const app = Fastify({
    trustProxy: resolveTrustProxy(opts.config.TRUST_PROXY_MODE),
    logger: {
      level: opts.config.LOG_LEVEL,
      redact: {
        paths: [
          'req.headers.cookie',
          'req.headers.authorization',
          'req.headers["x-hassp-proof"]',
          'res.headers["set-cookie"]',
          '*.password',
          '*.token',
          '*.code',
        ],
        censor: '[REDACTED]',
      },
    },
  });

  await registerSecurityPlugins(app, opts.config);
  registerTelemetryHook(app, opts.pool);

  await registerHealthRoutes(app, { pool: opts.pool, isReady });
  await registerWorkspaceRoutes(app, { pool: opts.pool, config: opts.config, clock });
  await registerTraditionalRoutes(app, { pool: opts.pool, config: opts.config, clock });
  await registerHasspRoutes(app, { pool: opts.pool, config: opts.config, clock });
  await registerBankingRoutes(app, { pool: opts.pool, config: opts.config, clock });
  await registerMonitoringRoutes(app, { pool: opts.pool, config: opts.config, clock });
  await registerLabRoutes(app, { pool: opts.pool, config: opts.config, clock });

  // Serve built React SPA assets if present
  const clientDistDir = opts.clientDistDir ?? resolveDefaultClientDistDir();
  if (fs.existsSync(clientDistDir)) {
    await app.register(fastifyStatic, {
      root: clientDistDir,
      wildcard: false,
    });
  }

  // API 404 always returns JSON, never HTML
  app.setNotFoundHandler((req, reply) => {
    if (req.url.startsWith('/api/')) {
      return reply.status(404).send({
        ok: false,
        error: {
          code: ERROR_CODES.INVALID_REQUEST,
          message: 'API route not found',
          requestId: req.hasspRequestId,
        },
      });
    }
    if (req.method === 'GET' && fs.existsSync(path.join(clientDistDir, 'index.html'))) {
      return reply.sendFile('index.html');
    }
    return reply.status(404).send({
      ok: false,
      error: {
        code: ERROR_CODES.INVALID_REQUEST,
        message: 'Not found',
        requestId: req.hasspRequestId,
      },
    });
  });

  return app;
}
