import type { FastifyRequest } from 'fastify';
import type pg from 'pg';
import { COOKIES, ERROR_CODES, type UserMode } from '@hassp/protocol';
import type { Clock } from '../config/env.js';
import { sha256Buffer } from '../modules/crypto/server-crypto.js';
import { getSingleCookieOrThrow } from '../plugins/cookies.js';
import { AppError } from '../plugins/errors.js';

export interface WorkspaceMembershipPrincipal {
  workspaceId: string;
  workspaceLabel: string;
  workspaceExpiresAt: Date;
  memberId: string;
  role: 'CONTROLLER' | 'MEMBER';
  label: 'A' | 'B' | 'C';
  assignedUserId: string | null;
  assignedMode: UserMode | null;
}

export async function resolveWorkspaceMembership(
  client: pg.Pool | pg.PoolClient,
  req: FastifyRequest,
  clock: Clock,
  opts?: { requiredRole?: 'CONTROLLER' | 'MEMBER'; lockWorkspaceShare?: boolean },
): Promise<WorkspaceMembershipPrincipal> {
  const token = getSingleCookieOrThrow(req.headers.cookie, COOKIES.WORKSPACE);
  if (!token || token.length < 16) {
    if (req.telemetry) {
      req.telemetry.checks.push({
        label: 'Workspace membership',
        result: 'FAIL',
        reasonCode: 'WS_COOKIE_MISSING',
      });
    }
    throw new AppError({
      statusCode: 401,
      code: ERROR_CODES.INVALID_CREDENTIAL,
      message: 'Workspace membership required',
      internalReason: 'WS_COOKIE_MISSING',
    });
  }

  const tokenHash = sha256Buffer(token);
  const now = clock.now();
  const lockClause = opts?.lockWorkspaceShare ? 'FOR KEY SHARE OF w' : '';

  const result = await client.query<{
    workspace_id: string;
    workspace_label: string;
    workspace_expires_at: Date;
    workspace_status: string;
    member_id: string;
    role: 'CONTROLLER' | 'MEMBER';
    label: 'A' | 'B' | 'C';
    assigned_user_id: string | null;
    member_expires_at: Date;
    revoked_at: Date | null;
    user_mode: UserMode | null;
  }>(
    `SELECT
       w.id AS workspace_id,
       w.label AS workspace_label,
       w.expires_at AS workspace_expires_at,
       w.status AS workspace_status,
       m.id AS member_id,
       m.role,
       m.label,
       m.assigned_user_id,
       m.expires_at AS member_expires_at,
       m.revoked_at,
       u.mode AS user_mode
     FROM workspace_members m
     JOIN workspaces w ON w.id = m.workspace_id
     LEFT JOIN users u ON u.workspace_id = m.workspace_id AND u.id = m.assigned_user_id
     WHERE m.token_hash = $1
     ${lockClause}`,
    [tokenHash],
  );

  const row = result.rows[0];
  if (!row) {
    if (req.telemetry) {
      req.telemetry.checks.push({
        label: 'Workspace membership',
        result: 'FAIL',
        reasonCode: 'WS_TOKEN_UNKNOWN',
      });
    }
    throw new AppError({
      statusCode: 401,
      code: ERROR_CODES.INVALID_CREDENTIAL,
      message: 'Workspace membership invalid',
      internalReason: 'WS_TOKEN_UNKNOWN',
    });
  }

  if (row.revoked_at || row.workspace_status === 'REVOKED') {
    if (req.telemetry) {
      req.telemetry.workspaceId = row.workspace_id;
      req.telemetry.clientLabel = row.label;
      req.telemetry.checks.push({
        label: 'Workspace membership',
        result: 'FAIL',
        reasonCode: 'WS_REVOKED',
      });
    }
    throw new AppError({
      statusCode: 410,
      code: ERROR_CODES.WORKSPACE_EXPIRED,
      message: 'Workspace has been reset or revoked',
      internalReason: 'WS_REVOKED',
    });
  }

  if (
    row.workspace_status !== 'ACTIVE' ||
    now >= row.workspace_expires_at ||
    now >= row.member_expires_at
  ) {
    if (req.telemetry) {
      req.telemetry.workspaceId = row.workspace_id;
      req.telemetry.clientLabel = row.label;
      req.telemetry.checks.push({
        label: 'Workspace membership',
        result: 'FAIL',
        reasonCode: 'WS_EXPIRED',
      });
    }
    throw new AppError({
      statusCode: 410,
      code: ERROR_CODES.WORKSPACE_EXPIRED,
      message: 'Workspace membership expired',
      internalReason: 'WS_EXPIRED',
    });
  }

  if (opts?.requiredRole && row.role !== opts.requiredRole) {
    if (req.telemetry) {
      req.telemetry.workspaceId = row.workspace_id;
      req.telemetry.clientLabel = row.label;
      req.telemetry.checks.push({
        label: 'Workspace role',
        result: 'FAIL',
        reasonCode: 'ROLE_FORBIDDEN',
      });
    }
    throw new AppError({
      statusCode: 403,
      code: ERROR_CODES.FORBIDDEN,
      message: 'Insufficient workspace role',
      internalReason: 'ROLE_FORBIDDEN',
    });
  }

  if (req.telemetry) {
    req.telemetry.workspaceId = row.workspace_id;
    if (req.telemetry.clientLabel === 'UNKNOWN') {
      req.telemetry.clientLabel = row.label;
    }
    req.telemetry.checks.push({
      label: 'Workspace membership',
      result: 'PASS',
    });
  }

  return {
    workspaceId: row.workspace_id,
    workspaceLabel: row.workspace_label,
    workspaceExpiresAt: row.workspace_expires_at,
    memberId: row.member_id,
    role: row.role,
    label: row.label,
    assignedUserId: row.assigned_user_id,
    assignedMode: row.user_mode,
  };
}
