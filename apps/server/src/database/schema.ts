import {
  bigint,
  boolean,
  char,
  customType,
  integer,
  jsonb,
  numeric,
  pgTable,
  smallint,
  text,
  timestamp,
  uuid,
} from 'drizzle-orm/pg-core';

const bytea = customType<{ data: Buffer; driverData: Buffer }>({
  dataType() {
    return 'bytea';
  },
});

export const workspaces = pgTable('workspaces', {
  id: uuid('id').primaryKey().defaultRandom(),
  label: text('label').notNull(),
  isLabFixture: boolean('is_lab_fixture').notNull().default(false),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  status: text('status').notNull(),
  resetAt: timestamp('reset_at', { withTimezone: true }),
});

export const users = pgTable('users', {
  id: uuid('id').primaryKey().defaultRandom(),
  workspaceId: uuid('workspace_id').notNull(),
  username: text('username').notNull(),
  passwordHash: text('password_hash').notNull(),
  displayName: text('display_name').notNull(),
  mode: text('mode').notNull(),
  status: text('status').notNull(),
  webauthnUserHandle: bytea('webauthn_user_handle').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});

export const workspaceMembers = pgTable('workspace_members', {
  id: uuid('id').primaryKey().defaultRandom(),
  workspaceId: uuid('workspace_id').notNull(),
  tokenHash: bytea('token_hash').notNull(),
  role: text('role').notNull(),
  label: text('label').notNull(),
  assignedUserId: uuid('assigned_user_id'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  revokedAt: timestamp('revoked_at', { withTimezone: true }),
});

export const workspaceJoinGrants = pgTable('workspace_join_grants', {
  id: uuid('id').primaryKey().defaultRandom(),
  workspaceId: uuid('workspace_id').notNull(),
  codeHash: bytea('code_hash').notNull(),
  label: text('label').notNull(),
  issuedByMemberId: uuid('issued_by_member_id').notNull(),
  assignedUserId: uuid('assigned_user_id').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  consumedAt: timestamp('consumed_at', { withTimezone: true }),
});

export const accounts = pgTable('accounts', {
  id: uuid('id').primaryKey().defaultRandom(),
  workspaceId: uuid('workspace_id').notNull(),
  userId: uuid('user_id').notNull(),
  accountNumber: text('account_number').notNull(),
  balance: numeric('balance', { precision: 15, scale: 2 }).notNull(),
  currency: char('currency', { length: 3 }).notNull().default('INR'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});

export const devices = pgTable('devices', {
  id: uuid('id').primaryKey().defaultRandom(),
  workspaceId: uuid('workspace_id').notNull(),
  userId: uuid('user_id').notNull(),
  publicKey: jsonb('public_key').notNull(),
  keyFingerprint: bytea('key_fingerprint').notNull(),
  label: text('label').notNull(),
  status: text('status').notNull(),
  registeredAt: timestamp('registered_at', { withTimezone: true }).notNull().defaultNow(),
  lastSeenAt: timestamp('last_seen_at', { withTimezone: true }).notNull().defaultNow(),
  revokedAt: timestamp('revoked_at', { withTimezone: true }),
});

export const authenticators = pgTable('authenticators', {
  id: uuid('id').primaryKey().defaultRandom(),
  workspaceId: uuid('workspace_id').notNull(),
  userId: uuid('user_id').notNull(),
  credentialId: bytea('credential_id').notNull(),
  publicKey: bytea('public_key').notNull(),
  signatureCounter: bigint('signature_counter', { mode: 'number' }).notNull(),
  transports: jsonb('transports').notNull().default([]),
  backupEligible: boolean('backup_eligible').notNull().default(false),
  backupState: boolean('backup_state').notNull().default(false),
  status: text('status').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  lastVerifiedAt: timestamp('last_verified_at', { withTimezone: true }),
  revokedAt: timestamp('revoked_at', { withTimezone: true }),
});

export const traditionalSessions = pgTable('traditional_sessions', {
  id: uuid('id').primaryKey().defaultRandom(),
  workspaceId: uuid('workspace_id').notNull(),
  userId: uuid('user_id').notNull(),
  tokenHash: bytea('token_hash').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  lastActivityAt: timestamp('last_activity_at', { withTimezone: true }).notNull().defaultNow(),
  idleExpiresAt: timestamp('idle_expires_at', { withTimezone: true }).notNull(),
  absoluteExpiresAt: timestamp('absolute_expires_at', { withTimezone: true }).notNull(),
  revokedAt: timestamp('revoked_at', { withTimezone: true }),
  revocationReason: text('revocation_reason'),
});

export const loginTransactions = pgTable('login_transactions', {
  id: uuid('id').primaryKey().defaultRandom(),
  workspaceId: uuid('workspace_id').notNull(),
  userId: uuid('user_id').notNull(),
  tokenHash: bytea('token_hash').notNull(),
  state: text('state').notNull(),
  devicePublicKey: jsonb('device_public_key'),
  sessionPublicKey: jsonb('session_public_key'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  consumedAt: timestamp('consumed_at', { withTimezone: true }),
  failedAttempts: integer('failed_attempts').notNull().default(0),
});

export const sessionFamilies = pgTable('session_families', {
  id: uuid('id').primaryKey().defaultRandom(),
  workspaceId: uuid('workspace_id').notNull(),
  userId: uuid('user_id').notNull(),
  deviceId: uuid('device_id').notNull(),
  state: text('state').notNull(),
  priorState: text('prior_state'),
  currentGeneration: integer('current_generation').notNull(),
  riskScore: smallint('risk_score').notNull().default(0),
  riskReasons: jsonb('risk_reasons').notNull().default([]),
  recoveryCount: integer('recovery_count').notNull().default(0),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  lastActivityAt: timestamp('last_activity_at', { withTimezone: true }).notNull().defaultNow(),
  idleDeadline: timestamp('idle_deadline', { withTimezone: true }).notNull(),
  recoveryDeadline: timestamp('recovery_deadline', { withTimezone: true }),
  absoluteExpiresAt: timestamp('absolute_expires_at', { withTimezone: true }).notNull(),
  lastVerifiedAt: timestamp('last_verified_at', { withTimezone: true }).notNull().defaultNow(),
  terminatedAt: timestamp('terminated_at', { withTimezone: true }),
  terminationReason: text('termination_reason'),
  lastVerifiedIpSignal: bytea('last_verified_ip_signal'),
  lastVerifiedUaHash: bytea('last_verified_ua_hash'),
});

export const sessionGenerations = pgTable('session_generations', {
  id: uuid('id').primaryKey().defaultRandom(),
  workspaceId: uuid('workspace_id').notNull(),
  familyId: uuid('family_id').notNull(),
  sessionId: uuid('session_id').notNull(),
  generationNumber: integer('generation_number').notNull(),
  sessionPublicKey: jsonb('session_public_key').notNull(),
  keyFingerprint: bytea('key_fingerprint').notNull(),
  status: text('status').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  revokedAt: timestamp('revoked_at', { withTimezone: true }),
  reason: text('reason'),
});

export const sessionCredentials = pgTable('session_credentials', {
  id: uuid('id').primaryKey().defaultRandom(),
  workspaceId: uuid('workspace_id').notNull(),
  generationId: uuid('generation_id').notNull(),
  credentialType: text('credential_type').notNull(),
  tokenHash: bytea('token_hash').notNull(),
  status: text('status').notNull(),
  issuedAt: timestamp('issued_at', { withTimezone: true }).notNull().defaultNow(),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  revokedAt: timestamp('revoked_at', { withTimezone: true }),
  replacedBy: uuid('replaced_by'),
});

export const sessionContexts = pgTable('session_contexts', {
  id: uuid('id').primaryKey().defaultRandom(),
  workspaceId: uuid('workspace_id').notNull(),
  familyId: uuid('family_id').notNull(),
  lastRoute: text('last_route').notNull().default('/bank'),
  uiContext: jsonb('ui_context').notNull().default({}),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
});

export const securityChallenges = pgTable('security_challenges', {
  id: uuid('id').primaryKey().defaultRandom(),
  workspaceId: uuid('workspace_id').notNull(),
  generationId: uuid('generation_id'),
  loginId: uuid('login_id'),
  purpose: text('purpose').notNull(),
  challengeHash: bytea('challenge_hash').notNull(),
  webauthnChallengeHash: bytea('webauthn_challenge_hash'),
  bindingContext: jsonb('binding_context').notNull(),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  consumedAt: timestamp('consumed_at', { withTimezone: true }),
  invalidatedAt: timestamp('invalidated_at', { withTimezone: true }),
  failedAttempts: integer('failed_attempts').notNull().default(0),
});

export const requestProofs = pgTable('request_proofs', {
  id: uuid('id').primaryKey().defaultRandom(),
  workspaceId: uuid('workspace_id').notNull(),
  generationId: uuid('generation_id').notNull(),
  requestId: uuid('request_id').notNull(),
  proofHash: bytea('proof_hash').notNull(),
  issuedAt: timestamp('issued_at', { withTimezone: true }).notNull(),
  acceptedAt: timestamp('accepted_at', { withTimezone: true }).notNull().defaultNow(),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  purpose: text('purpose').notNull(),
});

export const transferIntents = pgTable('transfer_intents', {
  id: uuid('id').primaryKey().defaultRandom(),
  workspaceId: uuid('workspace_id').notNull(),
  userId: uuid('user_id').notNull(),
  accountId: uuid('account_id').notNull(),
  mode: text('mode').notNull(),
  familyId: uuid('family_id'),
  generationId: uuid('generation_id'),
  traditionalSessionId: uuid('traditional_session_id'),
  destinationCode: text('destination_code').notNull(),
  amount: numeric('amount', { precision: 15, scale: 2 }).notNull(),
  currency: char('currency', { length: 3 }).notNull().default('INR'),
  idempotencyKey: uuid('idempotency_key').notNull(),
  operationHash: bytea('operation_hash').notNull(),
  state: text('state').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  authorizedAt: timestamp('authorized_at', { withTimezone: true }),
  grantExpiresAt: timestamp('grant_expires_at', { withTimezone: true }),
  consumedAt: timestamp('consumed_at', { withTimezone: true }),
});

export const transactions = pgTable('transactions', {
  id: uuid('id').primaryKey().defaultRandom(),
  workspaceId: uuid('workspace_id').notNull(),
  accountId: uuid('account_id').notNull(),
  amount: numeric('amount', { precision: 15, scale: 2 }).notNull(),
  direction: text('direction').notNull(),
  description: text('description').notNull(),
  status: text('status').notNull(),
  idempotencyKey: uuid('idempotency_key').notNull(),
  transferIntentId: uuid('transfer_intent_id'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});

export const securityEvents = pgTable('security_events', {
  id: uuid('id').primaryKey().defaultRandom(),
  workspaceId: uuid('workspace_id').notNull(),
  familyId: uuid('family_id'),
  traditionalSessionId: uuid('traditional_session_id'),
  eventType: text('event_type').notNull(),
  severity: text('severity').notNull(),
  clientLabel: text('client_label').notNull(),
  metadata: jsonb('metadata').notNull().default({}),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  sequence: bigint('sequence', { mode: 'number' }).notNull(),
});
