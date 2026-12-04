import type { FastifyInstance, FastifyRequest } from 'fastify';
import type pg from 'pg';
import { z } from 'zod';
import {
  COOKIES,
  ERROR_CODES,
  modeParamSchema,
  transferConfirmRequestSchema,
  transferPrepareRequestSchema,
} from '@hassp/protocol';
import type { AppConfig, Clock } from '../../config/env.js';
import { resolveWorkspaceMembership } from '../../middleware/workspace.js';
import { clearStrictHostCookie } from '../../plugins/cookies.js';
import { AppError, badRequest } from '../../plugins/errors.js';
import { initTelemetry } from '../../plugins/telemetry.js';
import { executeHasspGuardedTx } from '../hassp/proof-verifier.js';
import { authenticateTraditionalInTx } from '../traditional/traditional.service.js';
import {
  confirmTransferIntentInTx,
  getAccountSummaryInTx,
  getTransactionsInTx,
  prepareTransferIntentInTx,
  type BankAuthPrincipal,
} from './banking.service.js';

export interface BankingRouteDeps {
  pool: pg.Pool;
  config: AppConfig;
  clock: Clock;
}

const txQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(50).default(20),
  cursor: z.string().min(4).max(256).optional(),
});

async function runBankOperation<T>(
  deps: BankingRouteDeps,
  req: FastifyRequest,
  mode: 'traditional' | 'hassp',
  routeTemplate: string,
  handler: (client: pg.PoolClient, principal: BankAuthPrincipal) => Promise<T>,
  onTraditionalExpired: () => void,
): Promise<T> {
  const telemetry = initTelemetry(req, {
    routeTemplate,
    category: 'bank',
    mode,
    clientLabel: mode === 'hassp' ? 'B' : 'A',
  });

  if (mode === 'traditional') {
    const client = await deps.pool.connect();
    let committed = false;
    try {
      await client.query('BEGIN');
      const ws = await resolveWorkspaceMembership(client, req, deps.clock, {
        requiredRole: 'MEMBER',
        lockWorkspaceShare: true,
      });
      const trad = await authenticateTraditionalInTx(
        client,
        req,
        deps.config,
        deps.clock,
        ws,
        { updateActivity: true },
      );
      const result = await handler(client, {
        workspaceId: trad.workspaceId,
        userId: trad.userId,
        mode: 'TRADITIONAL',
        traditionalSessionId: trad.traditionalSessionId,
        absoluteExpiresAt: trad.absoluteExpiresAt,
      });
      telemetry.checks.push({ label: 'Authorization', result: 'PASS' });
      await client.query('COMMIT');
      committed = true;
      return result;
    } catch (err) {
      if (!committed) {
        if (err instanceof AppError && err.code === ERROR_CODES.CREDENTIAL_EXPIRED) {
          try {
            await client.query('COMMIT');
            committed = true;
          } catch {
            // ignore
          }
          onTraditionalExpired();
        } else {
          try {
            await client.query('ROLLBACK');
          } catch {
            // ignore
          }
        }
      }
      if (err instanceof AppError) {
        telemetry.safeResultCode = err.code;
      }
      throw err;
    } finally {
      client.release();
    }
  }

  // HASSP mode
  return executeHasspGuardedTx(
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
    async (client, hassp) => {
      const result = await handler(client, {
        workspaceId: hassp.workspaceId,
        userId: hassp.userId,
        mode: 'HASSP',
        familyId: hassp.family.id,
        generationId: hassp.generationId,
        absoluteExpiresAt: hassp.family.absolute_expires_at,
      });
      telemetry.checks.push({ label: 'Authorization', result: 'PASS' });
      return result;
    },
  );
}

export async function registerBankingRoutes(
  app: FastifyInstance,
  deps: BankingRouteDeps,
): Promise<void> {
  app.get('/api/v1/banking/:mode/account', async (req, reply) => {
    const modeParsed = modeParamSchema.safeParse((req.params as { mode?: string }).mode);
    if (!modeParsed.success) throw badRequest('Invalid banking mode');

    const data = await runBankOperation(
      deps,
      req,
      modeParsed.data,
      `/api/v1/banking/${modeParsed.data}/account`,
      (client, principal) => getAccountSummaryInTx(client, principal),
      () => clearStrictHostCookie(reply, COOKIES.TRADITIONAL),
    );
    return reply.status(200).send({ ok: true, data });
  });

  app.get('/api/v1/banking/:mode/transactions', async (req, reply) => {
    const modeParsed = modeParamSchema.safeParse((req.params as { mode?: string }).mode);
    if (!modeParsed.success) throw badRequest('Invalid banking mode');
    const qParsed = txQuerySchema.safeParse(req.query);
    if (!qParsed.success) throw badRequest('Invalid pagination parameters');

    const data = await runBankOperation(
      deps,
      req,
      modeParsed.data,
      `/api/v1/banking/${modeParsed.data}/transactions`,
      (client, principal) => getTransactionsInTx(client, principal, qParsed.data),
      () => clearStrictHostCookie(reply, COOKIES.TRADITIONAL),
    );
    return reply.status(200).send({ ok: true, data });
  });

  app.post('/api/v1/banking/:mode/transfer/prepare', async (req, reply) => {
    const modeParsed = modeParamSchema.safeParse((req.params as { mode?: string }).mode);
    if (!modeParsed.success) throw badRequest('Invalid banking mode');
    const bodyParsed = transferPrepareRequestSchema.safeParse(req.body);
    if (!bodyParsed.success) {
      throw badRequest('Invalid transfer details', ERROR_CODES.INVALID_AMOUNT);
    }

    const data = await runBankOperation(
      deps,
      req,
      modeParsed.data,
      `/api/v1/banking/${modeParsed.data}/transfer/prepare`,
      (client, principal) =>
        prepareTransferIntentInTx(client, deps.config, deps.clock, principal, bodyParsed.data),
      () => clearStrictHostCookie(reply, COOKIES.TRADITIONAL),
    );
    return reply.status(200).send({ ok: true, data });
  });

  app.post('/api/v1/banking/:mode/transfer/confirm', async (req, reply) => {
    const modeParsed = modeParamSchema.safeParse((req.params as { mode?: string }).mode);
    if (!modeParsed.success) throw badRequest('Invalid banking mode');
    const bodyParsed = transferConfirmRequestSchema.safeParse(req.body);
    if (!bodyParsed.success) throw badRequest('Invalid confirm payload');

    const data = await runBankOperation(
      deps,
      req,
      modeParsed.data,
      `/api/v1/banking/${modeParsed.data}/transfer/confirm`,
      (client, principal) =>
        confirmTransferIntentInTx(client, deps.clock, principal, bodyParsed.data.intentId),
      () => clearStrictHostCookie(reply, COOKIES.TRADITIONAL),
    );
    return reply.status(200).send({ ok: true, data });
  });
}
