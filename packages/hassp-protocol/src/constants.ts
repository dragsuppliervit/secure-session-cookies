export const PROTOCOL_VERSION = 1 as const;
export const PROTOCOL_PREFIX = 'HASSP1' as const;

export const COOKIES = {
  ACCESS: '__Host-HASSP-AT',
  RECOVERY: '__Host-HASSP-RT',
  TRADITIONAL: '__Host-TRAD-SID',
  WORKSPACE: '__Host-HASSP-WS',
  LOGIN_TX: '__Host-HASSP-LT',
} as const;

export const PROOF_HEADER = 'x-hassp-proof' as const;
export const MAX_PROOF_HEADER_BYTES = 4096;
export const MAX_JSON_BODY_BYTES = 65536;

export const PROOF_PURPOSES = [
  'ACCESS',
  'ACTIVITY',
  'CONTROL',
  'RENEW_START',
  'RENEW_COMPLETE',
  'RECOVER_START',
  'RECOVER_COMPLETE',
  'UNLOCK_START',
  'UNLOCK_COMPLETE',
  'STEP_UP_START',
  'STEP_UP_COMPLETE',
] as const;

export type ProofPurpose = (typeof PROOF_PURPOSES)[number];

export const CHALLENGE_PURPOSES = [
  'LOGIN',
  'RENEWAL',
  'RECOVERY',
  'UNLOCK',
  'STEP_UP',
] as const;

export type ChallengePurpose = (typeof CHALLENGE_PURPOSES)[number];

export const SESSION_STATES = [
  'ACTIVE',
  'DORMANT',
  'RECOVERING',
  'LOCKED',
  'TERMINATED',
] as const;

export type SessionState = (typeof SESSION_STATES)[number];

export const DEMO_MODES = ['traditional', 'hassp'] as const;
export type DemoMode = (typeof DEMO_MODES)[number];

export const USER_MODES = ['TRADITIONAL', 'HASSP'] as const;
export type UserMode = (typeof USER_MODES)[number];

export const RISK_LEVELS = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const;
export type RiskLevel = (typeof RISK_LEVELS)[number];

export const ALLOWLISTED_DESTINATIONS: Record<string, string> = {
  DEMO_PAYEE_01: 'Demo Utility Co.',
  DEMO_PAYEE_02: 'College Bookstore Demo',
  DEMO_PAYEE_03: 'Campus Cafe Demo',
};

export const ALLOWLISTED_CONTEXT_ROUTES = [
  '/bank',
  '/bank/balance',
  '/bank/history',
  '/bank/transfer',
] as const;

export type AllowlistedContextRoute = (typeof ALLOWLISTED_CONTEXT_ROUTES)[number];

export const ALLOWLISTED_TABS = ['balance', 'history', 'transfer'] as const;
export type AllowlistedTab = (typeof ALLOWLISTED_TABS)[number];

export const ALLOWLISTED_HISTORY_FILTERS = ['all', 'DEBIT', 'CREDIT'] as const;
export type AllowlistedHistoryFilter = (typeof ALLOWLISTED_HISTORY_FILTERS)[number];

export const LAB_SCENARIOS = [
  'COOKIE_COPY',
  'REPLAY',
  'OLD_GENERATION',
  'WRONG_KEY',
  'WRONG_PURPOSE',
  'EXPIRED_PROOF',
  'CONCURRENT_ROTATION',
] as const;

export type LabScenarioId = (typeof LAB_SCENARIOS)[number];

export const ERROR_CODES = {
  INVALID_REQUEST: 'INVALID_REQUEST',
  INVALID_AMOUNT: 'INVALID_AMOUNT',
  INVALID_CREDENTIAL: 'INVALID_CREDENTIAL',
  PROOF_REQUIRED: 'PROOF_REQUIRED',
  INVALID_PROOF: 'INVALID_PROOF',
  CREDENTIAL_EXPIRED: 'CREDENTIAL_EXPIRED',
  SESSION_DORMANT: 'SESSION_DORMANT',
  SESSION_LOCKED: 'SESSION_LOCKED',
  STEP_UP_REQUIRED: 'STEP_UP_REQUIRED',
  FORBIDDEN: 'FORBIDDEN',
  ORIGIN_REJECTED: 'ORIGIN_REJECTED',
  REPLAY_DETECTED: 'REPLAY_DETECTED',
  GENERATION_MISMATCH: 'GENERATION_MISMATCH',
  CHALLENGE_CONSUMED: 'CHALLENGE_CONSUMED',
  OPERATION_CONFLICT: 'OPERATION_CONFLICT',
  INSUFFICIENT_FUNDS: 'INSUFFICIENT_FUNDS',
  SESSION_TERMINATED: 'SESSION_TERMINATED',
  WORKSPACE_EXPIRED: 'WORKSPACE_EXPIRED',
  CHALLENGE_EXPIRED: 'CHALLENGE_EXPIRED',
  PAYLOAD_TOO_LARGE: 'PAYLOAD_TOO_LARGE',
  RATE_LIMIT_EXCEEDED: 'RATE_LIMIT_EXCEEDED',
  SERVICE_UNAVAILABLE: 'SERVICE_UNAVAILABLE',
  SCENARIO_UNAVAILABLE: 'SCENARIO_UNAVAILABLE',
} as const;

export type ErrorCode = (typeof ERROR_CODES)[keyof typeof ERROR_CODES];

export const MAX_TRANSFER_AMOUNT_STR = '10000.00';
export const DEMO_CURRENCY = 'INR' as const;
export const UUID_V4_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
