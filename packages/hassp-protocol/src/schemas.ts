import { z } from 'zod';
import {
  ALLOWLISTED_CONTEXT_ROUTES,
  ALLOWLISTED_DESTINATIONS,
  ALLOWLISTED_HISTORY_FILTERS,
  ALLOWLISTED_TABS,
  DEMO_CURRENCY,
  DEMO_MODES,
  LAB_SCENARIOS,
  RISK_LEVELS,
  SESSION_STATES,
} from './constants.js';
import { base64urlDecode, isCanonicalBase64url32 } from './encoding.js';
import { p256PublicJwkSchema } from './jwk.js';
import { operationChallengeMessageSchema, uuidV4Schema } from './proof.js';

export const joinLabelSchema = z.enum(['A', 'B']);
export type JoinLabel = z.infer<typeof joinLabelSchema>;

export const createWorkspaceRequestSchema = z.object({}).strict();
export const createJoinGrantRequestSchema = z
  .object({
    label: joinLabelSchema,
  })
  .strict();

export const joinWorkspaceRequestSchema = z
  .object({
    code: z.string().min(16).max(128),
  })
  .strict();

export const resetWorkspaceRequestSchema = z
  .object({
    confirm: z.literal(true),
  })
  .strict();

export const usernameSchema = z
  .string()
  .min(3)
  .max(64)
  .regex(/^[A-Za-z0-9_.-]+$/, 'Invalid username characters');

export const passwordSchema = z
  .string()
  .min(8)
  .max(128)
  .refine((p) => new TextEncoder().encode(p).length <= 128, 'Password exceeds 128 UTF-8 bytes');

export const traditionalLoginRequestSchema = z
  .object({
    username: usernameSchema,
    password: passwordSchema,
  })
  .strict();

export const hasspLoginStartRequestSchema = z
  .object({
    username: usernameSchema,
    password: passwordSchema,
  })
  .strict();

export const hasspLoginKeysRequestSchema = z
  .object({
    devicePublicKey: p256PublicJwkSchema,
    sessionPublicKey: p256PublicJwkSchema,
  })
  .strict();

export function isValidBase64urlSignature64(sig: string): boolean {
  try {
    return base64urlDecode(sig).length === 64;
  } catch {
    return false;
  }
}

export const base64urlSig64Schema = z
  .string()
  .refine(isValidBase64urlSignature64, 'Must be 64-byte base64url signature');

export const base64url32Schema = z
  .string()
  .refine(isCanonicalBase64url32, 'Must be 32-byte canonical base64url');

export const hasspLoginCompleteRequestSchema = z
  .object({
    challengeId: uuidV4Schema,
    challenge: base64url32Schema,
    deviceSignature: base64urlSig64Schema,
    newSessionSignature: base64urlSig64Schema,
    webauthnResponse: z.record(z.string(), z.unknown()),
  })
  .strict();

export const emptyBodySchema = z.object({}).strict();

export const renewCompleteRequestSchema = z
  .object({
    challengeId: uuidV4Schema,
    challenge: base64url32Schema,
    sessionSignature: base64urlSig64Schema,
  })
  .strict();

export const recoveryStartRequestSchema = z
  .object({
    newSessionPublicKey: p256PublicJwkSchema,
  })
  .strict();

export const recoveryCompleteRequestSchema = z
  .object({
    challengeId: uuidV4Schema,
    challenge: base64url32Schema,
    deviceSignature: base64urlSig64Schema,
    newSessionSignature: base64urlSig64Schema,
    webauthnResponse: z.record(z.string(), z.unknown()),
  })
  .strict();

export const sessionContextSchema = z
  .object({
    lastRoute: z.enum(ALLOWLISTED_CONTEXT_ROUTES),
    selectedTab: z.enum(ALLOWLISTED_TABS).optional(),
    historyFilter: z.enum(ALLOWLISTED_HISTORY_FILTERS).optional(),
  })
  .strict();

export type SafeSessionContext = z.infer<typeof sessionContextSchema>;

export const decimalAmountSchema = z
  .string()
  .regex(/^(?:0|[1-9]\d{0,4})\.\d{2}$/, 'Amount must be positive decimal with 2 fractional digits')
  .refine((val) => {
    const cents = Number(val.replace('.', ''));
    return Number.isSafeInteger(cents) && cents > 0 && cents <= 1000000;
  }, 'Amount must be between 0.01 and 10000.00');

export const destinationCodeSchema = z
  .string()
  .refine((code) => Object.prototype.hasOwnProperty.call(ALLOWLISTED_DESTINATIONS, code), 'Unknown destination');

export const transferPrepareRequestSchema = z
  .object({
    destinationCode: destinationCodeSchema,
    amount: decimalAmountSchema,
    idempotencyKey: uuidV4Schema,
  })
  .strict();

export const transferConfirmRequestSchema = z
  .object({
    intentId: uuidV4Schema,
  })
  .strict();

export const traditionalStepUpRequestSchema = z
  .object({
    intentId: uuidV4Schema,
    password: passwordSchema,
  })
  .strict();

export const hasspStepUpStartRequestSchema = z
  .object({
    intentId: uuidV4Schema,
    newSessionPublicKey: p256PublicJwkSchema,
  })
  .strict();

export const hasspStepUpCompleteRequestSchema = recoveryCompleteRequestSchema;

export const demoTestRunRequestSchema = z
  .object({
    scenarioId: z.enum(LAB_SCENARIOS),
  })
  .strict();

export const modeParamSchema = z.enum(DEMO_MODES);

export interface TransferIntentCanonical {
  v: 1;
  intentId: string;
  workspaceId: string;
  userId: string;
  accountId: string;
  destinationCode: string;
  amount: string;
  currency: typeof DEMO_CURRENCY;
  idempotencyKey: string;
}

// Telemetry / UI DTOs (sanitized, no raw secrets)
export type Decision = 'PASS' | 'FAIL' | 'NOT_EVALUATED' | 'NOT_APPLICABLE' | 'UNKNOWN';

export interface SafeCheck {
  label: string;
  result: Decision;
  reasonCode?: string;
}

export interface RequestSummaryDto {
  id: string;
  sequence: number;
  at: string;
  clientLabel: 'A' | 'B' | 'C' | 'LAB' | 'UNKNOWN';
  mode: 'traditional' | 'hassp' | 'lab' | 'unknown';
  method: string;
  routeTemplate: string;
  httpStatus: number;
  elapsedMs: number;
  category: 'bank' | 'auth' | 'recovery' | 'security' | 'passive' | 'lab';
  checks: SafeCheck[];
  safeResultCode?: string;
  safeRequestMeta?: {
    cookiePresent: boolean;
    proofPresent: boolean;
    bodyCategory: string;
  };
  safeResponseMeta?: {
    errorCode?: string;
    resultLabel: string;
  };
}

export interface CredentialViewDto {
  label: string;
  cookieName: string;
  fingerprint?: string;
  status: string;
  expiresAt?: string;
  issuancePolicy?: {
    secure: boolean;
    httpOnly: boolean;
    sameSite: string;
    path: string;
    hostOnly: boolean;
  };
}

export interface RotationSnapshotSideDto {
  sidFingerprint: string | null;
  accessCid: string | null;
  recoveryCid: string | null;
  sessionKeyFingerprint: string | null;
  generation: number | null;
  deviceKeyFingerprint: string | null;
  absoluteExpiresAt: string | null;
  contextRoute: string | null;
}

export interface RotationComparisonDto {
  id: string;
  sequence: number;
  committedAt: string;
  reason: 'RSR_RECOVERY' | 'UNLOCK' | 'STEP_UP' | 'AT_RENEWAL';
  before: RotationSnapshotSideDto;
  after: RotationSnapshotSideDto;
  oldGenerationRevoked: boolean;
  hardExpiryUnchanged: boolean;
  deviceKeyUnchanged: boolean;
}

export interface HasspSessionMetadataDto {
  mode: 'hassp';
  state: (typeof SESSION_STATES)[number];
  sid: string;
  generation: number;
  access: {
    cid: string;
    expiresAt: string;
    status: string;
  } | null;
  recovery: {
    cid: string;
    expiresAt: string;
    status: string;
  };
  serverNow: string;
  idleDeadline: string;
  recoveryDeadline: string | null;
  absoluteExpiresAt: string;
  riskLevel: (typeof RISK_LEVELS)[number];
  riskScore: number;
  recoveryCount: number;
  context: SafeSessionContext;
}

export interface TraditionalSessionMetadataDto {
  mode: 'traditional';
  state: 'ACTIVE' | 'EXPIRED' | 'REVOKED';
  sidFingerprint: string;
  serverNow: string;
  idleDeadline: string;
  absoluteExpiresAt: string;
}

export interface MonitorClientViewDto {
  label: 'A' | 'B';
  mode: 'traditional' | 'hassp';
  joined: boolean;
  joinedAt: string | null;
  authenticated: boolean;
  state: string;
  lastActivityAt: string | null;
  idleDeadline: string | null;
  recoveryDeadline: string | null;
  absoluteExpiresAt: string | null;
  familyFingerprint: string | null;
  sidFingerprint: string | null;
  generation: number | null;
  sessionKeyFingerprint: string | null;
  deviceKeyFingerprint: string | null;
  webauthnEnrolled: boolean;
  webauthnLastVerifiedAt: string | null;
  riskLevel: (typeof RISK_LEVELS)[number] | null;
  riskScore: number | null;
  riskReasons: string[];
  recoveryCount: number | null;
  credentials: CredentialViewDto[];
}

export interface LabTestResultDto {
  runId: string;
  scenarioId: (typeof LAB_SCENARIOS)[number];
  title: string;
  evidenceLevel: 'HTTP_FIXTURE' | 'SERVICE_FIXTURE' | 'AUTOMATED_E2E' | 'MANUAL_OBSERVED';
  hypothesis: string;
  observedTraditional?: {
    status: number;
    outcome: string;
    code?: string;
  };
  observedHassp?: {
    status: number;
    outcome: string;
    code?: string;
  };
  status: 'PASS' | 'FAIL' | 'BLOCKED' | 'NOT_RUN';
  durationMs: number;
  timestamp: string;
  safeSummary: string;
}

export interface MonitorSnapshotDto {
  workspace: {
    id: string;
    label: string;
    status: string;
    createdAt: string;
    expiresAt: string;
    serverNow: string;
    appOrigin: string;
    environmentMode: string;
    labEnabled: boolean;
    policy: {
      idleTimeoutSeconds: number;
      accessTokenTtlSeconds: number;
      recoveryWindowSeconds: number;
      absoluteSessionTtlSeconds: number;
      challengeTtlSeconds: number;
    };
  };
  clients: {
    traditional: MonitorClientViewDto;
    hassp: MonitorClientViewDto;
  };
  latestRotation: RotationComparisonDto | null;
  recentRequests: RequestSummaryDto[];
  labResults: LabTestResultDto[];
  latestSequence: number;
}

export { operationChallengeMessageSchema };
