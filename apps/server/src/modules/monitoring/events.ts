import { EventEmitter } from 'node:events';
import type pg from 'pg';
import type {
  RequestSummaryDto,
  RotationComparisonDto,
  SafeCheck,
} from '@hassp/protocol';

export interface EmitSecurityEventInput {
  workspaceId: string;
  familyId?: string | null;
  traditionalSessionId?: string | null;
  eventType: string;
  severity: 'INFO' | 'WARN' | 'HIGH' | 'CRITICAL';
  clientLabel: 'A' | 'B' | 'C' | 'LAB' | 'UNKNOWN';
  metadata: Record<string, unknown>;
}

export interface RequestTelemetryContext {
  workspaceId?: string;
  familyId?: string | null;
  traditionalSessionId?: string | null;
  clientLabel: 'A' | 'B' | 'C' | 'LAB' | 'UNKNOWN';
  mode: 'traditional' | 'hassp' | 'lab' | 'unknown';
  routeTemplate: string;
  category: 'bank' | 'auth' | 'recovery' | 'security' | 'passive' | 'lab';
  checks: SafeCheck[];
  safeResultCode?: string;
  cookiePresent: boolean;
  proofPresent: boolean;
  bodyCategory: string;
  suppressMonitorLog?: boolean;
}

export interface PersistedSecurityEvent {
  id: string;
  workspaceId: string;
  sequence: number;
  eventType: string;
  severity: string;
  clientLabel: string;
  metadata: Record<string, unknown>;
  createdAt: string;
}

class WorkspaceEventBus {
  private readonly emitter = new EventEmitter();

  constructor() {
    this.emitter.setMaxListeners(100);
  }

  publish(event: PersistedSecurityEvent): void {
    this.emitter.emit(`ws:${event.workspaceId}`, event);
  }

  subscribe(workspaceId: string, handler: (event: PersistedSecurityEvent) => void): () => void {
    const channel = `ws:${workspaceId}`;
    this.emitter.on(channel, handler);
    return () => {
      this.emitter.off(channel, handler);
    };
  }
}

export const workspaceEventBus = new WorkspaceEventBus();

export async function insertSecurityEvent(
  client: pg.PoolClient | pg.Pool,
  input: EmitSecurityEventInput,
): Promise<PersistedSecurityEvent> {
  const res = await client.query<{
    id: string;
    workspace_id: string;
    sequence: string;
    event_type: string;
    severity: string;
    client_label: string;
    metadata: Record<string, unknown>;
    created_at: Date;
  }>(
    `INSERT INTO security_events (
      workspace_id, family_id, traditional_session_id, event_type, severity, client_label, metadata
    ) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)
    RETURNING id, workspace_id, sequence::text, event_type, severity, client_label, metadata, created_at`,
    [
      input.workspaceId,
      input.familyId ?? null,
      input.traditionalSessionId ?? null,
      input.eventType,
      input.severity,
      input.clientLabel,
      JSON.stringify(input.metadata),
    ],
  );
  const row = res.rows[0]!;
  return {
    id: row.id,
    workspaceId: row.workspace_id,
    sequence: Number(row.sequence),
    eventType: row.event_type,
    severity: row.severity,
    clientLabel: row.client_label,
    metadata: row.metadata,
    createdAt: row.created_at.toISOString(),
  };
}

export async function recordRequestCompletedEvent(
  pool: pg.Pool,
  requestId: string,
  method: string,
  httpStatus: number,
  elapsedMs: number,
  telemetry: RequestTelemetryContext,
  errorCode?: string,
): Promise<void> {
  if (!telemetry.workspaceId || telemetry.suppressMonitorLog) {
    return;
  }

  const summary: Omit<RequestSummaryDto, 'sequence'> = {
    id: requestId,
    at: new Date().toISOString(),
    clientLabel: telemetry.clientLabel,
    mode: telemetry.mode,
    method,
    routeTemplate: telemetry.routeTemplate,
    httpStatus,
    elapsedMs: Math.round(elapsedMs * 100) / 100,
    category: telemetry.category,
    checks: telemetry.checks,
    safeResultCode: telemetry.safeResultCode ?? errorCode ?? (httpStatus < 400 ? 'OK' : 'DENIED'),
    safeRequestMeta: {
      cookiePresent: telemetry.cookiePresent,
      proofPresent: telemetry.proofPresent,
      bodyCategory: telemetry.bodyCategory,
    },
    safeResponseMeta: {
      ...(errorCode ? { errorCode } : {}),
      resultLabel: httpStatus < 400 ? 'Allowed' : 'Denied',
    },
  };

  const severity = httpStatus >= 500 ? 'HIGH' : httpStatus >= 400 ? 'WARN' : 'INFO';
  try {
    const persisted = await insertSecurityEvent(pool, {
      workspaceId: telemetry.workspaceId,
      familyId: telemetry.familyId ?? null,
      traditionalSessionId: telemetry.traditionalSessionId ?? null,
      eventType: 'REQUEST_COMPLETED',
      severity,
      clientLabel: telemetry.clientLabel,
      metadata: summary as unknown as Record<string, unknown>,
    });
    workspaceEventBus.publish(persisted);
  } catch {
    // Do not break client response if telemetry insert fails
  }
}

export async function insertRotationCommittedEvent(
  client: pg.PoolClient,
  workspaceId: string,
  familyId: string,
  rotation: Omit<RotationComparisonDto, 'id' | 'sequence'>,
): Promise<PersistedSecurityEvent> {
  return insertSecurityEvent(client, {
    workspaceId,
    familyId,
    eventType: 'ROTATION_COMMITTED',
    severity: 'INFO',
    clientLabel: 'B',
    metadata: rotation as unknown as Record<string, unknown>,
  });
}
