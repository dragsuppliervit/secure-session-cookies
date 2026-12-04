import crypto from 'node:crypto';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import fastifyCookie from '@fastify/cookie';
import fastifyHelmet from '@fastify/helmet';
import fastifyRateLimit from '@fastify/rate-limit';
import { ERROR_CODES, MAX_JSON_BODY_BYTES, PROOF_HEADER } from '@hassp/protocol';
import type { AppConfig } from '../config/env.js';
import { AppError } from './errors.js';
import { assertNoDuplicateSecurityCookies } from './cookies.js';

declare module 'fastify' {
  interface FastifyRequest {
    rawBodyBuffer?: Buffer;
    requestStartTimeNs?: bigint;
    hasspRequestId: string;
  }
}

const MUTATION_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export async function registerSecurityPlugins(
  app: FastifyInstance,
  config: AppConfig,
): Promise<void> {
  await app.register(fastifyCookie);

  const isDevVite = config.NODE_ENV === 'development';
  await app.register(fastifyHelmet, {
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: isDevVite ? ["'self'", "'unsafe-inline'"] : ["'self'"],
        styleSrc: isDevVite ? ["'self'", "'unsafe-inline'"] : ["'self'"],
        objectSrc: ["'none'"],
        baseUri: ["'none'"],
        frameAncestors: ["'none'"],
        connectSrc: isDevVite ? ["'self'", 'wss:'] : ["'self'"],
        imgSrc: ["'self'", 'data:'],
        formAction: ["'self'"],
      },
    },
    referrerPolicy: { policy: 'no-referrer' },
    crossOriginOpenerPolicy: { policy: 'same-origin' },
    hsts:
      config.APP_MODE === 'hosted-demo'
        ? { maxAge: 31536000, includeSubDomains: false }
        : false,
  });

  await app.register(fastifyRateLimit, {
    global: true,
    max: 300,
    timeWindow: '1 minute',
    errorResponseBuilder: (req, context) => ({
      ok: false,
      error: {
        code: ERROR_CODES.RATE_LIMIT_EXCEEDED,
        message: 'Too many requests, please retry later',
        requestId: req.hasspRequestId ?? crypto.randomUUID(),
        retryAfterSeconds: Math.ceil(context.ttl / 1000),
      },
    }),
  });

  // Strict JSON parser that captures exact raw bytes BEFORE parsing
  app.removeContentTypeParser('application/json');
  app.addContentTypeParser(
    'application/json',
    { parseAs: 'buffer', bodyLimit: MAX_JSON_BODY_BYTES },
    (req, body, done) => {
      const encoding = req.headers['content-encoding'];
      if (encoding && encoding !== 'identity') {
        done(
          new AppError({
            statusCode: 400,
            code: ERROR_CODES.INVALID_REQUEST,
            message: 'Unsupported content encoding',
          }),
        );
        return;
      }
      const buf = Buffer.isBuffer(body) ? body : Buffer.from(body);
      req.rawBodyBuffer = buf;
      if (buf.length === 0) {
        done(null, {});
        return;
      }
      try {
        const parsed: unknown = JSON.parse(buf.toString('utf8'));
        done(null, parsed);
      } catch {
        done(
          new AppError({
            statusCode: 400,
            code: ERROR_CODES.INVALID_REQUEST,
            message: 'Malformed JSON body',
          }),
        );
      }
    },
  );

  app.addHook('onRequest', async (req: FastifyRequest, reply: FastifyReply) => {
    req.hasspRequestId = crypto.randomUUID();
    req.requestStartTimeNs = process.hrtime.bigint();

    if (req.url.startsWith('/api/')) {
      reply.header('Cache-Control', 'no-store');
      reply.header('Pragma', 'no-cache');
      reply.header('X-Request-Id', req.hasspRequestId);
    }

    // Reject duplicate X-HASSP-Proof headers
    const rawProof = req.headers[PROOF_HEADER];
    if (Array.isArray(rawProof)) {
      throw new AppError({
        statusCode: 400,
        code: ERROR_CODES.INVALID_PROOF,
        message: 'Duplicate proof header',
        internalReason: 'DUPLICATE_PROOF_HEADER',
      });
    }

    // Reject ambiguous duplicate security cookies
    assertNoDuplicateSecurityCookies(req.headers.cookie);

    // Reject cross-site Fetch Metadata if present on API routes
    if (req.url.startsWith('/api/')) {
      const fetchSite = req.headers['sec-fetch-site'];
      if (typeof fetchSite === 'string' && fetchSite !== 'same-origin' && fetchSite !== 'none') {
        throw new AppError({
          statusCode: 403,
          code: ERROR_CODES.ORIGIN_REJECTED,
          message: 'Cross-site request rejected',
          internalReason: `FETCH_SITE:${fetchSite}`,
        });
      }

      // Require exact configured Origin on state-changing API routes
      if (MUTATION_METHODS.has(req.method)) {
        const origin = req.headers.origin;
        if (typeof origin !== 'string' || origin !== config.APP_ORIGIN) {
          throw new AppError({
            statusCode: 403,
            code: ERROR_CODES.ORIGIN_REJECTED,
            message: 'Invalid or missing Origin header',
            internalReason: origin ? 'ORIGIN_MISMATCH' : 'ORIGIN_MISSING',
          });
        }
      }
    }
  });

  app.setErrorHandler((error, req, reply) => {
    const requestId = req.hasspRequestId ?? crypto.randomUUID();

    if (error instanceof AppError) {
      if (error.retryAfterSeconds !== undefined) {
        reply.header('Retry-After', String(error.retryAfterSeconds));
      }
      return reply.status(error.statusCode).send({
        ok: false,
        error: {
          code: error.code,
          message: error.message,
          requestId,
          ...(error.retryAfterSeconds !== undefined
            ? { retryAfterSeconds: error.retryAfterSeconds }
            : {}),
        },
      });
    }

    // Handle Fastify body limit / rate-limit / validation errors safely
    const errWithStatus = error as { statusCode?: number; code?: string; message?: string };
    if (errWithStatus.statusCode === 413 || errWithStatus.code === 'FST_ERR_CTP_BODY_TOO_LARGE') {
      return reply.status(413).send({
        ok: false,
        error: {
          code: ERROR_CODES.PAYLOAD_TOO_LARGE,
          message: 'Request payload too large',
          requestId,
        },
      });
    }

    if (errWithStatus.statusCode === 429) {
      return reply.status(429).send({
        ok: false,
        error: {
          code: ERROR_CODES.RATE_LIMIT_EXCEEDED,
          message: 'Too many requests',
          requestId,
        },
      });
    }

    req.log.error({ requestId, errName: (error as Error).name }, 'Unhandled server error');
    return reply.status(500).send({
      ok: false,
      error: {
        code: ERROR_CODES.SERVICE_UNAVAILABLE,
        message: 'Internal server error',
        requestId,
      },
    });
  });
}
