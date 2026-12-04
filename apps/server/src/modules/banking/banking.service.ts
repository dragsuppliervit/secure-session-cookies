import crypto from 'node:crypto';
import type pg from 'pg';
import {
  ALLOWLISTED_DESTINATIONS,
  DEMO_CURRENCY,
  ERROR_CODES,
  base64urlDecode,
  base64urlEncode,
  canonicalizeJsonBytes,
  uuidV4Schema,
  type TransferIntentCanonical,
} from '@hassp/protocol';
import type { AppConfig, Clock } from '../../config/env.js';
import { AppError, badRequest, conflict } from '../../plugins/errors.js';
import { sha256Buffer } from '../crypto/server-crypto.js';
import { insertSecurityEvent } from '../monitoring/events.js';

export interface BankAuthPrincipal {
  workspaceId: string;
  userId: string;
  mode: 'TRADITIONAL' | 'HASSP';
  familyId?: string;
  generationId?: string;
  traditionalSessionId?: string;
  absoluteExpiresAt: Date;
}

function maskAccountNumber(raw: string): string {
  const tail = raw.slice(-4);
  return `••••-${tail}`;
}

export async function getAccountSummaryInTx(
  client: pg.PoolClient,
  principal: BankAuthPrincipal,
): Promise<{
  accountNumber: string;
  balance: string;
  currency: string;
  displayName: string;
  mode: 'traditional' | 'hassp';
}> {
  const res = await client.query<{
    account_number: string;
    balance: string;
    currency: string;
    display_name: string;
  }>(
    `SELECT a.account_number, a.balance::text AS balance, a.currency, u.display_name
     FROM accounts a
     JOIN users u ON u.workspace_id = a.workspace_id AND u.id = a.user_id
     WHERE a.workspace_id = $1 AND a.user_id = $2
     LIMIT 1`,
    [principal.workspaceId, principal.userId],
  );
  const row = res.rows[0];
  if (!row) {
    throw new AppError({
      statusCode: 404,
      code: ERROR_CODES.INVALID_REQUEST,
      message: 'Account not found',
    });
  }
  return {
    accountNumber: maskAccountNumber(row.account_number),
    balance: row.balance,
    currency: row.currency,
    displayName: row.display_name,
    mode: principal.mode === 'HASSP' ? 'hassp' : 'traditional',
  };
}

interface ParsedCursor {
  createdAt: Date;
  id: string;
}

function parseTransactionCursor(rawCursor: string): ParsedCursor {
  try {
    const decoded = Buffer.from(base64urlDecode(rawCursor)).toString('utf8');
    const [iso, id] = decoded.split('|');
    if (!iso || !id) throw new Error('bad cursor');
    const dt = new Date(iso);
    if (Number.isNaN(dt.getTime())) throw new Error('bad date');
    uuidV4Schema.parse(id);
    return { createdAt: dt, id };
  } catch {
    throw badRequest('Invalid pagination cursor');
  }
}

function encodeTransactionCursor(createdAt: Date, id: string): string {
  return base64urlEncode(Buffer.from(`${createdAt.toISOString()}|${id}`, 'utf8'));
}

export async function getTransactionsInTx(
  client: pg.PoolClient,
  principal: BankAuthPrincipal,
  opts: { limit: number; cursor?: string },
): Promise<{
  transactions: Array<{
    id: string;
    amount: string;
    direction: 'DEBIT' | 'CREDIT';
    description: string;
    status: string;
    createdAt: string;
  }>;
  nextCursor: string | null;
}> {
  const acctRes = await client.query<{ id: string }>(
    `SELECT id FROM accounts WHERE workspace_id = $1 AND user_id = $2 LIMIT 1`,
    [principal.workspaceId, principal.userId],
  );
  const acct = acctRes.rows[0];
  if (!acct) {
    throw badRequest('Account not found');
  }

  const parsedCursor = opts.cursor ? parseTransactionCursor(opts.cursor) : null;
  const fetchLimit = opts.limit + 1;

  const rowsRes = await client.query<{
    id: string;
    amount: string;
    direction: 'DEBIT' | 'CREDIT';
    description: string;
    status: string;
    created_at: Date;
  }>(
    parsedCursor
      ? `SELECT id, amount::text AS amount, direction, description, status, created_at
         FROM transactions
         WHERE workspace_id = $1 AND account_id = $2
           AND (created_at < $3 OR (created_at = $3 AND id < $4))
         ORDER BY created_at DESC, id DESC
         LIMIT $5`
      : `SELECT id, amount::text AS amount, direction, description, status, created_at
         FROM transactions
         WHERE workspace_id = $1 AND account_id = $2
         ORDER BY created_at DESC, id DESC
         LIMIT $3`,
    parsedCursor
      ? [principal.workspaceId, acct.id, parsedCursor.createdAt, parsedCursor.id, fetchLimit]
      : [principal.workspaceId, acct.id, fetchLimit],
  );

  const hasMore = rowsRes.rows.length > opts.limit;
  const slice = rowsRes.rows.slice(0, opts.limit);
  const last = slice[slice.length - 1];

  return {
    transactions: slice.map((r) => ({
      id: r.id,
      amount: r.amount,
      direction: r.direction,
      description: r.description,
      status: r.status,
      createdAt: r.created_at.toISOString(),
    })),
    nextCursor: hasMore && last ? encodeTransactionCursor(last.created_at, last.id) : null,
  };
}

export async function prepareTransferIntentInTx(
  client: pg.PoolClient,
  config: AppConfig,
  clock: Clock,
  principal: BankAuthPrincipal,
  input: {
    destinationCode: string;
    amount: string;
    idempotencyKey: string;
  },
): Promise<{
  intentId: string;
  amount: string;
  currency: string;
  destinationCode: string;
  destinationLabel: string;
  expiresAt: string;
  stepUpRequired: true;
}> {
  const destinationLabel = ALLOWLISTED_DESTINATIONS[input.destinationCode];
  if (!destinationLabel) {
    throw badRequest('Invalid destination code');
  }

  const now = clock.now();
  const acctRes = await client.query<{ id: string; balance: string }>(
    `SELECT id, balance::text AS balance FROM accounts
     WHERE workspace_id = $1 AND user_id = $2 LIMIT 1`,
    [principal.workspaceId, principal.userId],
  );
  const acct = acctRes.rows[0];
  if (!acct) {
    throw badRequest('Account not found');
  }

  // Check for existing intent with same idempotencyKey
  const existingRes = await client.query<{
    id: string;
    destination_code: string;
    amount: string;
    state: string;
    expires_at: Date;
  }>(
    `SELECT id, destination_code, amount::text AS amount, state, expires_at
     FROM transfer_intents
     WHERE workspace_id = $1 AND user_id = $2 AND idempotency_key = $3`,
    [principal.workspaceId, principal.userId, input.idempotencyKey],
  );
  const existing = existingRes.rows[0];
  if (existing) {
    if (
      existing.destination_code === input.destinationCode &&
      existing.amount === input.amount &&
      existing.state === 'PREPARED' &&
      now < existing.expires_at
    ) {
      return {
        intentId: existing.id,
        amount: existing.amount,
        currency: DEMO_CURRENCY,
        destinationCode: existing.destination_code,
        destinationLabel,
        expiresAt: existing.expires_at.toISOString(),
        stepUpRequired: true,
      };
    }
    throw conflict('Idempotency key already used with different state or parameters');
  }

  const intentId = crypto.randomUUID();
  const canonicalIntent: TransferIntentCanonical = {
    v: 1,
    intentId,
    workspaceId: principal.workspaceId,
    userId: principal.userId,
    accountId: acct.id,
    destinationCode: input.destinationCode,
    amount: input.amount,
    currency: DEMO_CURRENCY,
    idempotencyKey: input.idempotencyKey,
  };
  const operationHash = sha256Buffer(canonicalizeJsonBytes(canonicalIntent));
  const expiresAt = new Date(
    Math.min(
      now.getTime() + config.TRANSFER_INTENT_TTL_SECONDS * 1000,
      principal.absoluteExpiresAt.getTime(),
    ),
  );

  await client.query(
    `INSERT INTO transfer_intents (
       id, workspace_id, user_id, account_id, mode,
       family_id, generation_id, traditional_session_id,
       destination_code, amount, currency, idempotency_key,
       operation_hash, state, created_at, expires_at
     ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::numeric(15,2), $11, $12, $13, 'PREPARED', $14, $15)`,
    [
      intentId,
      principal.workspaceId,
      principal.userId,
      acct.id,
      principal.mode,
      principal.mode === 'HASSP' ? principal.familyId : null,
      principal.mode === 'HASSP' ? principal.generationId : null,
      principal.mode === 'TRADITIONAL' ? principal.traditionalSessionId : null,
      input.destinationCode,
      input.amount,
      DEMO_CURRENCY,
      input.idempotencyKey,
      operationHash,
      now,
      expiresAt,
    ],
  );

  await insertSecurityEvent(client, {
    workspaceId: principal.workspaceId,
    familyId: principal.familyId ?? null,
    traditionalSessionId: principal.traditionalSessionId ?? null,
    eventType: 'TRANSFER_PREPARED',
    severity: 'INFO',
    clientLabel: principal.mode === 'HASSP' ? 'B' : 'A',
    metadata: { intentId, destinationCode: input.destinationCode, amount: input.amount },
  });

  return {
    intentId,
    amount: input.amount,
    currency: DEMO_CURRENCY,
    destinationCode: input.destinationCode,
    destinationLabel,
    expiresAt: expiresAt.toISOString(),
    stepUpRequired: true,
  };
}

export async function confirmTransferIntentInTx(
  client: pg.PoolClient,
  clock: Clock,
  principal: BankAuthPrincipal,
  intentId: string,
): Promise<{
  transactionId: string;
  intentId: string;
  amount: string;
  currency: string;
  balanceAfter: string;
  destinationLabel: string;
  createdAt: string;
}> {
  const now = clock.now();

  // Lock intent first (session/family already locked by auth middleware)
  const intentRes = await client.query<{
    id: string;
    account_id: string;
    mode: string;
    family_id: string | null;
    generation_id: string | null;
    traditional_session_id: string | null;
    destination_code: string;
    amount: string;
    currency: string;
    idempotency_key: string;
    state: string;
    expires_at: Date;
    grant_expires_at: Date | null;
  }>(
    `SELECT id, account_id, mode, family_id, generation_id, traditional_session_id,
            destination_code, amount::text AS amount, currency, idempotency_key,
            state, expires_at, grant_expires_at
     FROM transfer_intents
     WHERE workspace_id = $1 AND user_id = $2 AND id = $3
     FOR UPDATE`,
    [principal.workspaceId, principal.userId, intentId],
  );

  const intent = intentRes.rows[0];
  if (!intent || intent.mode !== principal.mode) {
    throw conflict('Transfer intent not found for current mode');
  }

  if (principal.mode === 'HASSP') {
    if (
      intent.family_id !== principal.familyId ||
      intent.generation_id !== principal.generationId
    ) {
      throw conflict('Transfer intent is not bound to current generation');
    }
  } else if (intent.traditional_session_id !== principal.traditionalSessionId) {
    throw conflict('Transfer intent is not bound to current traditional session');
  }

  if (intent.state === 'PREPARED') {
    throw new AppError({
      statusCode: 403,
      code: ERROR_CODES.STEP_UP_REQUIRED,
      message: 'Step-up verification is required before confirming this transfer',
    });
  }

  if (intent.state !== 'AUTHORIZED') {
    throw conflict('Transfer intent was already consumed or invalidated');
  }

  if (now >= intent.expires_at || !intent.grant_expires_at || now >= intent.grant_expires_at) {
    await client.query(`UPDATE transfer_intents SET state = 'INVALIDATED' WHERE id = $1`, [
      intent.id,
    ]);
    throw new AppError({
      statusCode: 403,
      code: ERROR_CODES.STEP_UP_REQUIRED,
      message: 'Step-up authorization expired; prepare a new transfer',
    });
  }

  // Lock account & debit atomically
  const acctUpdate = await client.query<{ balance: string }>(
    `UPDATE accounts
     SET balance = balance - $1::numeric(15,2)
     WHERE workspace_id = $2 AND id = $3 AND balance >= $1::numeric(15,2)
     RETURNING balance::text AS balance`,
    [intent.amount, principal.workspaceId, intent.account_id],
  );
  const updatedAcct = acctUpdate.rows[0];
  if (!updatedAcct) {
    throw new AppError({
      statusCode: 409,
      code: ERROR_CODES.INSUFFICIENT_FUNDS,
      message: 'Insufficient dummy account balance',
    });
  }

  const consumeRes = await client.query<{ id: string }>(
    `UPDATE transfer_intents
     SET state = 'CONSUMED', consumed_at = $2
     WHERE id = $1 AND state = 'AUTHORIZED'
     RETURNING id`,
    [intent.id, now],
  );
  if (consumeRes.rowCount !== 1) {
    throw conflict('Transfer intent concurrently consumed');
  }

  const destinationLabel = ALLOWLISTED_DESTINATIONS[intent.destination_code] ?? 'Demo Payee';
  const txRes = await client.query<{ id: string; created_at: Date }>(
    `INSERT INTO transactions (
       workspace_id, account_id, amount, direction, description, status, idempotency_key, transfer_intent_id, created_at
     ) VALUES ($1, $2, $3::numeric(15,2), 'DEBIT', $4, 'COMPLETED', $5, $6, $7)
     RETURNING id, created_at`,
    [
      principal.workspaceId,
      intent.account_id,
      intent.amount,
      `${destinationLabel} (Simulated Transfer)`,
      intent.idempotency_key,
      intent.id,
      now,
    ],
  );
  const txRow = txRes.rows[0]!;

  await insertSecurityEvent(client, {
    workspaceId: principal.workspaceId,
    familyId: principal.familyId ?? null,
    traditionalSessionId: principal.traditionalSessionId ?? null,
    eventType: 'TRANSFER_CONFIRMED',
    severity: 'INFO',
    clientLabel: principal.mode === 'HASSP' ? 'B' : 'A',
    metadata: {
      intentId: intent.id,
      transactionId: txRow.id,
      amount: intent.amount,
      destinationCode: intent.destination_code,
    },
  });

  return {
    transactionId: txRow.id,
    intentId: intent.id,
    amount: intent.amount,
    currency: intent.currency,
    balanceAfter: updatedAcct.balance,
    destinationLabel,
    createdAt: txRow.created_at.toISOString(),
  };
}
