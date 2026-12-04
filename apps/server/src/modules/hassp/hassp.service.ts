import crypto from 'node:crypto';
import type { FastifyRequest } from 'fastify';
import type pg from 'pg';
import type {
  AuthenticationResponseJSON,
  RegistrationResponseJSON,
} from '@simplewebauthn/server';
import {
  COOKIES,
  ERROR_CODES,
  PROTOCOL_VERSION,
  base64urlDecode,
  base64urlEncode,
  buildOperationChallengeBytes,
  computeJwkThumbprint,
  computeJwkThumbprintBytes,
  isValidOpaque32Token,
  validateP256PublicJwk,
  type HasspSessionMetadataDto,
  type NormalizedP256Jwk,
  type OperationChallengeMessage,
  type RotationComparisonDto,
  type SafeSessionContext,
} from '@hassp/protocol';
import type { AppConfig, Clock } from '../../config/env.js';
import type { WorkspaceMembershipPrincipal } from '../../middleware/workspace.js';
import { getSingleCookieOrThrow } from '../../plugins/cookies.js';
import { AppError, badRequest, conflict, forbidden, unauthorized } from '../../plugins/errors.js';
import {
  computeCoarseIpDigest,
  computeUaDigest,
  constantTimeEqual,
  fingerprintHex,
  randomBytes32,
  randomHasspAccessToken,
  randomHasspRecoveryToken,
  randomToken32Base64url,
  sha256Buffer,
  verifyP256SignatureNode,
  verifyPassword,
} from '../crypto/server-crypto.js';
import {
  insertRotationCommittedEvent,
  insertSecurityEvent,
  workspaceEventBus,
} from '../monitoring/events.js';
import {
  createWebAuthnAuthenticationOptions,
  createWebAuthnRegistrationOptions,
  verifyWebAuthnAuthentication,
  verifyWebAuthnRegistration,
  type StoredAuthenticatorRecord,
} from '../webauthn/webauthn.adapter.js';
import { terminateFamilyInTx } from './lifecycle.js';
import type { VerifiedHasspPrincipal } from './proof-verifier.js';
import { scoreToRiskLevel } from './risk.js';

const DUMMY_ARGON2_HASH =
  '$argon2id$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';

async function loadActiveAuthenticators(
  client: pg.PoolClient,
  workspaceId: string,
  userId: string,
): Promise<StoredAuthenticatorRecord[]> {
  const res = await client.query<{
    id: string;
    credential_id: Buffer;
    public_key: Buffer;
    signature_counter: string;
    transports: string[];
    backup_eligible: boolean;
    backup_state: boolean;
  }>(
    `SELECT id, credential_id, public_key, signature_counter::text, transports, backup_eligible, backup_state
     FROM authenticators
     WHERE workspace_id = $1 AND user_id = $2 AND status = 'ACTIVE'`,
    [workspaceId, userId],
  );
  return res.rows.map((r) => ({
    id: r.id,
    credentialId: r.credential_id,
    publicKey: r.public_key,
    signatureCounter: Number(r.signature_counter),
    transports: Array.isArray(r.transports) ? r.transports : [],
    backupEligible: r.backup_eligible,
    backupState: r.backup_state,
  }));
}

export async function loginStartInTx(
  client: pg.PoolClient,
  config: AppConfig,
  clock: Clock,
  ws: WorkspaceMembershipPrincipal,
  username: string,
  password: string,
): Promise<{ loginToken: string; loginId: string; expiresAt: string }> {
  if (ws.role !== 'MEMBER' || ws.assignedMode !== 'HASSP' || !ws.assignedUserId) {
    throw forbidden('Only HASSP member B may start HASSP login');
  }

  const now = clock.now();
  const userRes = await client.query<{
    id: string;
    username: string;
    password_hash: string;
    status: string;
  }>(
    `SELECT id, username, password_hash, status
     FROM users
     WHERE workspace_id = $1 AND id = $2 AND mode = 'HASSP'`,
    [ws.workspaceId, ws.assignedUserId],
  );
  const user = userRes.rows[0];

  if (!user || user.status !== 'ACTIVE' || user.username !== username) {
    await verifyPassword(DUMMY_ARGON2_HASH, password);
    throw unauthorized('Invalid username or password', ERROR_CODES.INVALID_CREDENTIAL);
  }
  if (!(await verifyPassword(user.password_hash, password))) {
    throw unauthorized('Invalid username or password', ERROR_CODES.INVALID_CREDENTIAL);
  }

  // Cancel any prior pending login transactions for this user
  await client.query(
    `UPDATE login_transactions
     SET state = 'CANCELLED'
     WHERE workspace_id = $1 AND user_id = $2 AND state IN ('PASSWORD_VERIFIED', 'KEYS_PENDING')`,
    [ws.workspaceId, user.id],
  );

  const loginToken = randomToken32Base64url();
  const tokenHash = sha256Buffer(loginToken);
  const expiresAt = new Date(
    Math.min(
      now.getTime() + config.LOGIN_TRANSACTION_TTL_SECONDS * 1000,
      ws.workspaceExpiresAt.getTime(),
    ),
  );

  const ins = await client.query<{ id: string }>(
    `INSERT INTO login_transactions (workspace_id, user_id, token_hash, state, created_at, expires_at)
     VALUES ($1, $2, $3, 'PASSWORD_VERIFIED', $4, $5)
     RETURNING id`,
    [ws.workspaceId, user.id, tokenHash, now, expiresAt],
  );

  return {
    loginToken,
    loginId: ins.rows[0]!.id,
    expiresAt: expiresAt.toISOString(),
  };
}

async function resolvePendingLoginTx(
  client: pg.PoolClient,
  req: FastifyRequest,
  clock: Clock,
  ws: WorkspaceMembershipPrincipal,
) {
  if (ws.role !== 'MEMBER' || ws.assignedMode !== 'HASSP' || !ws.assignedUserId) {
    throw forbidden('HASSP login transaction required');
  }
  const rawLt = getSingleCookieOrThrow(req.headers.cookie, COOKIES.LOGIN_TX);
  if (!rawLt || !isValidOpaque32Token(rawLt)) {
    throw unauthorized('Pending login transaction cookie missing or invalid');
  }
  const ltHash = sha256Buffer(rawLt);
  const now = clock.now();

  const res = await client.query<{
    id: string;
    user_id: string;
    state: string;
    device_public_key: NormalizedP256Jwk | null;
    session_public_key: NormalizedP256Jwk | null;
    expires_at: Date;
    failed_attempts: number;
  }>(
    `SELECT id, user_id, state, device_public_key, session_public_key, expires_at, failed_attempts
     FROM login_transactions
     WHERE workspace_id = $1 AND user_id = $2 AND token_hash = $3
     FOR UPDATE`,
    [ws.workspaceId, ws.assignedUserId, ltHash],
  );
  const tx = res.rows[0];
  if (!tx) {
    throw unauthorized('Pending login transaction not found');
  }
  if (tx.state === 'CONSUMED' || tx.state === 'CANCELLED') {
    throw new AppError({
      statusCode: 409,
      code: ERROR_CODES.OPERATION_CONFLICT,
      message: 'Login transaction already completed or cancelled',
    });
  }
  if (now >= tx.expires_at) {
    await client.query(`UPDATE login_transactions SET state = 'CANCELLED' WHERE id = $1`, [tx.id]);
    throw new AppError({
      statusCode: 410,
      code: ERROR_CODES.CHALLENGE_EXPIRED,
      message: 'Login transaction expired; please restart sign-in',
    });
  }
  return tx;
}

export async function loginKeysInTx(
  client: pg.PoolClient,
  req: FastifyRequest,
  config: AppConfig,
  clock: Clock,
  ws: WorkspaceMembershipPrincipal,
  deviceKeyRaw: unknown,
  sessionKeyRaw: unknown,
) {
  const tx = await resolvePendingLoginTx(client, req, clock, ws);
  if (tx.state !== 'PASSWORD_VERIFIED' && tx.state !== 'KEYS_PENDING') {
    throw conflict('Invalid login transaction state');
  }

  let devicePublicKey: NormalizedP256Jwk;
  let sessionPublicKey: NormalizedP256Jwk;
  try {
    devicePublicKey = await validateP256PublicJwk(deviceKeyRaw);
    sessionPublicKey = await validateP256PublicJwk(sessionKeyRaw);
  } catch {
    throw badRequest('Invalid P-256 JWK public key');
  }

  const deviceThumb = await computeJwkThumbprint(devicePublicKey);
  const sessionThumb = await computeJwkThumbprint(sessionPublicKey);
  if (deviceThumb === sessionThumb) {
    throw badRequest('Session key must be distinct from device identity key');
  }

  // Ensure device key is not revoked
  const deviceFpBytes = Buffer.from(await computeJwkThumbprintBytes(devicePublicKey));
  const existingDev = await client.query<{ id: string; status: string }>(
    `SELECT id, status FROM devices WHERE workspace_id = $1 AND user_id = $2 AND key_fingerprint = $3`,
    [ws.workspaceId, tx.user_id, deviceFpBytes],
  );
  if (existingDev.rows[0]?.status === 'REVOKED') {
    throw forbidden('This browser device key has been revoked');
  }

  const now = clock.now();
  // Invalidate any prior open challenge on this login tx
  await client.query(
    `UPDATE security_challenges SET invalidated_at = $2
     WHERE login_id = $1 AND consumed_at IS NULL AND invalidated_at IS NULL`,
    [tx.id, now],
  );

  await client.query(
    `UPDATE login_transactions
     SET state = 'KEYS_PENDING', device_public_key = $2::jsonb, session_public_key = $3::jsonb
     WHERE id = $1`,
    [tx.id, JSON.stringify(devicePublicKey), JSON.stringify(sessionPublicKey)],
  );

  const userRes = await client.query<{
    username: string;
    display_name: string;
    webauthn_user_handle: Buffer;
  }>(
    `SELECT username, display_name, webauthn_user_handle FROM users WHERE workspace_id = $1 AND id = $2`,
    [ws.workspaceId, tx.user_id],
  );
  const user = userRes.rows[0]!;
  const authenticators = await loadActiveAuthenticators(client, ws.workspaceId, tx.user_id);

  const challengeId = crypto.randomUUID();
  const challenge = randomToken32Base64url();
  const challengeHash = sha256Buffer(challenge);
  const webauthnChallengeBytes = randomBytes32();
  const webauthnChallengeB64 = base64urlEncode(webauthnChallengeBytes);
  const webauthnChallengeHash = sha256Buffer(webauthnChallengeB64);
  const webAuthnChallengeHashB64 = webauthnChallengeHash.toString('base64url');

  const expiresAtDate = new Date(
    Math.min(now.getTime() + config.CHALLENGE_TTL_SECONDS * 1000, tx.expires_at.getTime()),
  );
  const expiresAtSec = Math.floor(expiresAtDate.getTime() / 1000);

  const message: OperationChallengeMessage = {
    v: PROTOCOL_VERSION,
    purpose: 'LOGIN',
    loginId: tx.id,
    challengeId,
    challenge,
    workspaceId: ws.workspaceId,
    userId: tx.user_id,
    familyId: null,
    sid: null,
    gen: null,
    cid: null,
    deviceKeyThumb: deviceThumb,
    newSessionKeyThumb: sessionThumb,
    operationHash: null,
    webAuthnChallengeHash: webAuthnChallengeHashB64,
    origin: config.APP_ORIGIN,
    expiresAt: expiresAtSec,
  };

  const kind = authenticators.length === 0 ? ('registration' as const) : ('authentication' as const);
  const options =
    kind === 'registration'
      ? await createWebAuthnRegistrationOptions({
          config,
          username: user.username,
          displayName: user.display_name,
          userHandle: user.webauthn_user_handle,
          challengeBytes: webauthnChallengeBytes,
        })
      : await createWebAuthnAuthenticationOptions({
          config,
          challengeBytes: webauthnChallengeBytes,
          authenticators,
        });

  const bindingContext = {
    ...message,
    challenge: undefined, // never store raw challenge in binding_context
    webAuthnKind: kind,
    allowedCredentialIds: authenticators.map((a) => a.credentialId.toString('base64url')),
  };

  await client.query(
    `INSERT INTO security_challenges (
       id, workspace_id, login_id, purpose, challenge_hash, webauthn_challenge_hash,
       binding_context, expires_at, created_at
     ) VALUES ($1, $2, $3, 'LOGIN', $4, $5, $6::jsonb, $7, $8)`,
    [
      challengeId,
      ws.workspaceId,
      tx.id,
      challengeHash,
      webauthnChallengeHash,
      JSON.stringify(bindingContext),
      expiresAtDate,
      now,
    ],
  );

  return {
    message,
    webauthn: {
      kind,
      options,
    },
  };
}

export async function loginCompleteInTx(
  client: pg.PoolClient,
  req: FastifyRequest,
  config: AppConfig,
  clock: Clock,
  ws: WorkspaceMembershipPrincipal,
  input: {
    challengeId: string;
    challenge: string;
    deviceSignature: string;
    newSessionSignature: string;
    webauthnResponse: Record<string, unknown>;
  },
): Promise<{
  accessToken: string;
  recoveryToken: string;
  metadata: HasspSessionMetadataDto;
  familyId: string;
}> {
  const tx = await resolvePendingLoginTx(client, req, clock, ws);
  if (tx.state !== 'KEYS_PENDING' || !tx.device_public_key || !tx.session_public_key) {
    throw conflict('Keys must be submitted before completing login');
  }

  // Lock user row to prevent concurrent first-enrollment races (T45/T48)
  await client.query(`SELECT id FROM users WHERE id = $1 FOR UPDATE`, [tx.user_id]);

  const now = clock.now();
  const chalRes = await client.query<{
    id: string;
    challenge_hash: Buffer;
    webauthn_challenge_hash: Buffer | null;
    binding_context: Record<string, unknown>;
    expires_at: Date;
    consumed_at: Date | null;
    invalidated_at: Date | null;
  }>(
    `SELECT id, challenge_hash, webauthn_challenge_hash, binding_context, expires_at, consumed_at, invalidated_at
     FROM security_challenges
     WHERE workspace_id = $1 AND login_id = $2 AND id = $3 AND purpose = 'LOGIN'
     FOR UPDATE`,
    [ws.workspaceId, tx.id, input.challengeId],
  );
  const chal = chalRes.rows[0];
  if (!chal) {
    throw unauthorized('Login challenge not found');
  }
  if (chal.consumed_at || chal.invalidated_at) {
    throw new AppError({
      statusCode: 409,
      code: ERROR_CODES.CHALLENGE_CONSUMED,
      message: 'Login challenge already used or invalidated',
    });
  }
  if (now >= chal.expires_at) {
    await client.query(`UPDATE security_challenges SET invalidated_at = $2 WHERE id = $1`, [
      chal.id,
      now,
    ]);
    throw new AppError({
      statusCode: 410,
      code: ERROR_CODES.CHALLENGE_EXPIRED,
      message: 'Login challenge expired; please restart',
    });
  }

  const submittedChallengeHash = sha256Buffer(input.challenge);
  if (!constantTimeEqual(submittedChallengeHash, chal.challenge_hash) || !chal.webauthn_challenge_hash) {
    throw unauthorized('Invalid challenge value', ERROR_CODES.INVALID_PROOF);
  }

  const bc = chal.binding_context;
  const reconstructed: OperationChallengeMessage = {
    v: PROTOCOL_VERSION,
    purpose: 'LOGIN',
    loginId: tx.id,
    challengeId: chal.id,
    challenge: input.challenge,
    workspaceId: ws.workspaceId,
    userId: tx.user_id,
    familyId: null,
    sid: null,
    gen: null,
    cid: null,
    deviceKeyThumb: String(bc.deviceKeyThumb),
    newSessionKeyThumb: String(bc.newSessionKeyThumb),
    operationHash: null,
    webAuthnChallengeHash: String(bc.webAuthnChallengeHash),
    origin: String(bc.origin),
    expiresAt: Number(bc.expiresAt),
  };

  if (reconstructed.origin !== config.APP_ORIGIN) {
    throw unauthorized('Challenge origin mismatch');
  }

  const msgBytes = buildOperationChallengeBytes(reconstructed);
  const devSigBytes = base64urlDecode(input.deviceSignature);
  const sessSigBytes = base64urlDecode(input.newSessionSignature);

  if (
    !verifyP256SignatureNode(tx.device_public_key, msgBytes, devSigBytes) ||
    !verifyP256SignatureNode(tx.session_public_key, msgBytes, sessSigBytes)
  ) {
    req.telemetry?.checks.push({
      label: 'Key possession proofs',
      result: 'FAIL',
      reasonCode: 'OPERATION_SIGNATURE_INVALID',
    });
    throw unauthorized('Key possession signature verification failed', ERROR_CODES.INVALID_PROOF);
  }
  req.telemetry?.checks.push({ label: 'Key possession proofs', result: 'PASS' });

  // Verify WebAuthn (registration if none exists; otherwise authentication only!)
  const authenticators = await loadActiveAuthenticators(client, ws.workspaceId, tx.user_id);
  const webAuthnKind = String(bc.webAuthnKind);

  if (webAuthnKind === 'registration') {
    if (authenticators.length > 0) {
      throw conflict('Authenticator already enrolled; sign in with enrolled passkey');
    }
    let regResult;
    try {
      regResult = await verifyWebAuthnRegistration({
        config,
        response: input.webauthnResponse as unknown as RegistrationResponseJSON,
        expectedWebAuthnChallengeHash: chal.webauthn_challenge_hash,
      });
    } catch {
      req.telemetry?.checks.push({
        label: 'WebAuthn UV registration',
        result: 'FAIL',
        reasonCode: 'WEBAUTHN_REG_FAILED',
      });
      throw unauthorized('WebAuthn registration verification failed', ERROR_CODES.INVALID_PROOF);
    }
    if (!regResult.verified || !regResult.registrationInfo.userVerified) {
      req.telemetry?.checks.push({
        label: 'WebAuthn UV registration',
        result: 'FAIL',
        reasonCode: 'UV_NOT_VERIFIED',
      });
      throw unauthorized('WebAuthn user verification required', ERROR_CODES.INVALID_PROOF);
    }
    const cred = regResult.registrationInfo.credential;
    const credIdBytes = Buffer.from(base64urlDecode(cred.id));
    await client.query(
      `INSERT INTO authenticators (
         workspace_id, user_id, credential_id, public_key, signature_counter,
         transports, backup_eligible, backup_state, status, created_at, last_verified_at
       ) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, 'ACTIVE', $9, $9)`,
      [
        ws.workspaceId,
        tx.user_id,
        credIdBytes,
        Buffer.from(cred.publicKey),
        cred.counter,
        JSON.stringify(cred.transports ?? []),
        regResult.registrationInfo.credentialDeviceType === 'multiDevice',
        regResult.registrationInfo.credentialBackedUp,
        now,
      ],
    );
    req.telemetry?.checks.push({ label: 'WebAuthn UV registration', result: 'PASS' });
  } else {
    if (authenticators.length === 0) {
      throw unauthorized('No enrolled authenticator found');
    }
    const resp = input.webauthnResponse as unknown as AuthenticationResponseJSON;
    const matchedAuth = authenticators.find(
      (a) => a.credentialId.toString('base64url') === resp.id,
    );
    if (!matchedAuth) {
      req.telemetry?.checks.push({
        label: 'WebAuthn UV authentication',
        result: 'FAIL',
        reasonCode: 'AUTHENTICATOR_UNKNOWN',
      });
      throw unauthorized('Authenticator not recognized for this account', ERROR_CODES.INVALID_PROOF);
    }
    let authResult;
    try {
      authResult = await verifyWebAuthnAuthentication({
        config,
        response: resp,
        expectedWebAuthnChallengeHash: chal.webauthn_challenge_hash,
        authenticator: matchedAuth,
      });
    } catch {
      req.telemetry?.checks.push({
        label: 'WebAuthn UV authentication',
        result: 'FAIL',
        reasonCode: 'WEBAUTHN_AUTH_FAILED',
      });
      throw unauthorized('WebAuthn authentication failed', ERROR_CODES.INVALID_PROOF);
    }
    if (!authResult.verified || !authResult.authenticationInfo.userVerified) {
      req.telemetry?.checks.push({
        label: 'WebAuthn UV authentication',
        result: 'FAIL',
        reasonCode: 'UV_NOT_VERIFIED',
      });
      throw unauthorized('WebAuthn user verification required', ERROR_CODES.INVALID_PROOF);
    }
    await client.query(
      `UPDATE authenticators
       SET signature_counter = $2, backup_state = $3, last_verified_at = $4
       WHERE id = $1`,
      [
        matchedAuth.id,
        authResult.authenticationInfo.newCounter,
        authResult.authenticationInfo.credentialBackedUp,
        now,
      ],
    );
    req.telemetry?.checks.push({ label: 'WebAuthn UV authentication', result: 'PASS' });
  }

  // Consume challenge & login tx atomically
  const consumeRes = await client.query<{ id: string }>(
    `UPDATE security_challenges
     SET consumed_at = $2
     WHERE id = $1 AND consumed_at IS NULL AND invalidated_at IS NULL AND expires_at > $2
     RETURNING id`,
    [chal.id, now],
  );
  if (consumeRes.rowCount !== 1) {
    throw conflict('Challenge concurrently consumed');
  }
  await client.query(
    `UPDATE login_transactions SET state = 'CONSUMED', consumed_at = $2 WHERE id = $1`,
    [tx.id, now],
  );

  // Insert or reuse device key
  const deviceFp = Buffer.from(await computeJwkThumbprintBytes(tx.device_public_key));
  const sessionFp = Buffer.from(await computeJwkThumbprintBytes(tx.session_public_key));
  const devUpsert = await client.query<{ id: string; status: string }>(
    `INSERT INTO devices (workspace_id, user_id, public_key, key_fingerprint, label, status, registered_at, last_seen_at)
     VALUES ($1, $2, $3::jsonb, $4, 'Browser Device B', 'ACTIVE', $5, $5)
     ON CONFLICT (workspace_id, user_id, key_fingerprint)
     DO UPDATE SET last_seen_at = EXCLUDED.last_seen_at
     RETURNING id, status`,
    [ws.workspaceId, tx.user_id, JSON.stringify(tx.device_public_key), deviceFp, now],
  );
  const deviceRow = devUpsert.rows[0]!;
  if (deviceRow.status !== 'ACTIVE') {
    throw forbidden('Device key revoked');
  }

  // Terminate any prior nonterminal HASSP families for this user so no orphaned credentials survive
  const oldFamilies = await client.query<{ id: string }>(
    `SELECT id FROM session_families WHERE workspace_id = $1 AND user_id = $2 AND state <> 'TERMINATED' FOR UPDATE`,
    [ws.workspaceId, tx.user_id],
  );
  for (const oldFam of oldFamilies.rows) {
    await terminateFamilyInTx(client, oldFam.id, ws.workspaceId, now, 'NEW_LOGIN');
  }

  const absExpires = new Date(
    Math.min(
      now.getTime() + config.ABSOLUTE_SESSION_TTL_SECONDS * 1000,
      ws.workspaceExpiresAt.getTime(),
    ),
  );
  const idleDeadline = new Date(
    Math.min(now.getTime() + config.IDLE_TIMEOUT_SECONDS * 1000, absExpires.getTime()),
  );
  const ipDigest = computeCoarseIpDigest(req.ip || '127.0.0.1', config.RISK_SIGNAL_SECRET);
  const uaDigest = computeUaDigest(
    typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : '',
    config.RISK_SIGNAL_SECRET,
  );

  const famRes = await client.query<{ id: string }>(
    `INSERT INTO session_families (
       workspace_id, user_id, device_id, state, prior_state, current_generation,
       risk_score, risk_reasons, recovery_count, created_at, last_activity_at,
       idle_deadline, recovery_deadline, absolute_expires_at, last_verified_at,
       last_verified_ip_signal, last_verified_ua_hash
     ) VALUES ($1, $2, $3, 'ACTIVE', NULL, 1, 0, '[]'::jsonb, 0, $4, $4, $5, NULL, $6, $4, $7, $8)
     RETURNING id`,
    [ws.workspaceId, tx.user_id, deviceRow.id, now, idleDeadline, absExpires, ipDigest, uaDigest],
  );
  const familyId = famRes.rows[0]!.id;

  const sid = crypto.randomUUID();
  const genRes = await client.query<{ id: string }>(
    `INSERT INTO session_generations (
       workspace_id, family_id, session_id, generation_number, session_public_key, key_fingerprint, status, created_at
     ) VALUES ($1, $2, $3, 1, $4::jsonb, $5, 'CURRENT', $6)
     RETURNING id`,
    [ws.workspaceId, familyId, sid, JSON.stringify(tx.session_public_key), sessionFp, now],
  );
  const generationId = genRes.rows[0]!.id;

  const accessToken = randomHasspAccessToken();
  const recoveryToken = randomHasspRecoveryToken();
  const atExpires = new Date(
    Math.min(now.getTime() + config.ACCESS_TOKEN_TTL_SECONDS * 1000, absExpires.getTime()),
  );

  const atRes = await client.query<{ id: string }>(
    `INSERT INTO session_credentials (
       workspace_id, generation_id, credential_type, token_hash, status, issued_at, expires_at
     ) VALUES ($1, $2, 'ACCESS', $3, 'ACTIVE', $4, $5)
     RETURNING id`,
    [ws.workspaceId, generationId, sha256Buffer(accessToken), now, atExpires],
  );
  const rtRes = await client.query<{ id: string }>(
    `INSERT INTO session_credentials (
       workspace_id, generation_id, credential_type, token_hash, status, issued_at, expires_at
     ) VALUES ($1, $2, 'RECOVERY', $3, 'ACTIVE', $4, $5)
     RETURNING id`,
    [ws.workspaceId, generationId, sha256Buffer(recoveryToken), now, absExpires],
  );

  const defaultContext: SafeSessionContext = {
    lastRoute: '/bank',
    selectedTab: 'balance',
    historyFilter: 'all',
  };
  await client.query(
    `INSERT INTO session_contexts (workspace_id, family_id, last_route, ui_context, updated_at)
     VALUES ($1, $2, $3, $4::jsonb, $5)`,
    [ws.workspaceId, familyId, defaultContext.lastRoute, JSON.stringify(defaultContext), now],
  );

  await insertSecurityEvent(client, {
    workspaceId: ws.workspaceId,
    familyId,
    eventType: 'HASSP_LOGIN_COMPLETED',
    severity: 'INFO',
    clientLabel: 'B',
    metadata: {
      sidFingerprint: fingerprintHex(sha256Buffer(sid)),
      generation: 1,
      deviceKeyFingerprint: fingerprintHex(deviceFp),
      sessionKeyFingerprint: fingerprintHex(sessionFp),
    },
  });

  if (req.telemetry) {
    req.telemetry.familyId = familyId;
  }
  req.telemetry?.checks.push({ label: 'Authorization', result: 'PASS' });

  return {
    accessToken,
    recoveryToken,
    familyId,
    metadata: {
      mode: 'hassp',
      state: 'ACTIVE',
      sid,
      generation: 1,
      access: {
        cid: atRes.rows[0]!.id,
        expiresAt: atExpires.toISOString(),
        status: 'ACTIVE',
      },
      recovery: {
        cid: rtRes.rows[0]!.id,
        expiresAt: absExpires.toISOString(),
        status: 'ACTIVE',
      },
      serverNow: now.toISOString(),
      idleDeadline: idleDeadline.toISOString(),
      recoveryDeadline: null,
      absoluteExpiresAt: absExpires.toISOString(),
      riskLevel: 'LOW',
      riskScore: 0,
      recoveryCount: 0,
      context: defaultContext,
    },
  };
}

export async function loginCancelInTx(
  client: pg.PoolClient,
  req: FastifyRequest,
  clock: Clock,
  ws: WorkspaceMembershipPrincipal,
): Promise<void> {
  const rawLt = getSingleCookieOrThrow(req.headers.cookie, COOKIES.LOGIN_TX);
  if (!rawLt || !isValidOpaque32Token(rawLt) || !ws.assignedUserId) {
    return;
  }
  const now = clock.now();
  const ltRes = await client.query<{ id: string }>(
    `UPDATE login_transactions
     SET state = 'CANCELLED'
     WHERE workspace_id = $1 AND user_id = $2 AND token_hash = $3 AND state IN ('PASSWORD_VERIFIED', 'KEYS_PENDING')
     RETURNING id`,
    [ws.workspaceId, ws.assignedUserId, sha256Buffer(rawLt)],
  );
  if (ltRes.rows[0]) {
    await client.query(
      `UPDATE security_challenges
       SET invalidated_at = $2
       WHERE login_id = $1 AND consumed_at IS NULL AND invalidated_at IS NULL`,
      [ltRes.rows[0].id, now],
    );
  }
}

export async function buildHasspSessionMetadataInTx(
  client: pg.PoolClient,
  clock: Clock,
  principal: VerifiedHasspPrincipal,
): Promise<HasspSessionMetadataDto> {
  const atRes = await client.query<{ id: string; expires_at: Date; status: string }>(
    `SELECT id, expires_at, status
     FROM session_credentials
     WHERE generation_id = $1 AND credential_type = 'ACCESS'
     ORDER BY issued_at DESC
     LIMIT 1`,
    [principal.generationId],
  );
  const rtRes = await client.query<{ id: string; expires_at: Date; status: string }>(
    `SELECT id, expires_at, status
     FROM session_credentials
     WHERE generation_id = $1 AND credential_type = 'RECOVERY'
     ORDER BY issued_at DESC
     LIMIT 1`,
    [principal.generationId],
  );
  const ctxRes = await client.query<{ last_route: string; ui_context: SafeSessionContext }>(
    `SELECT last_route, ui_context FROM session_contexts WHERE family_id = $1`,
    [principal.family.id],
  );

  const atRow = atRes.rows[0];
  const rtRow = rtRes.rows[0]!;
  const isActive = principal.family.state === 'ACTIVE';
  const safeContext: SafeSessionContext = isActive
    ? (ctxRes.rows[0]?.ui_context ?? { lastRoute: '/bank', selectedTab: 'balance', historyFilter: 'all' })
    : { lastRoute: '/bank' };

  return {
    mode: 'hassp',
    state: principal.family.state,
    sid: principal.sid,
    generation: principal.generationNumber,
    access: atRow
      ? {
          cid: atRow.id,
          expiresAt: atRow.expires_at.toISOString(),
          status: atRow.status,
        }
      : null,
    recovery: {
      cid: rtRow.id,
      expiresAt: rtRow.expires_at.toISOString(),
      status: rtRow.status,
    },
    serverNow: clock.now().toISOString(),
    idleDeadline: principal.family.idle_deadline.toISOString(),
    recoveryDeadline: principal.family.recovery_deadline
      ? principal.family.recovery_deadline.toISOString()
      : null,
    absoluteExpiresAt: principal.family.absolute_expires_at.toISOString(),
    riskLevel: scoreToRiskLevel(principal.family.risk_score),
    riskScore: principal.family.risk_score,
    recoveryCount: principal.family.recovery_count,
    context: safeContext,
  };
}

export async function renewStartInTx(
  client: pg.PoolClient,
  config: AppConfig,
  clock: Clock,
  principal: VerifiedHasspPrincipal,
): Promise<{ message: OperationChallengeMessage }> {
  const now = clock.now();
  await client.query(
    `UPDATE security_challenges
     SET invalidated_at = $2
     WHERE generation_id = $1 AND purpose = 'RENEWAL' AND consumed_at IS NULL AND invalidated_at IS NULL`,
    [principal.generationId, now],
  );

  const challengeId = crypto.randomUUID();
  const challenge = randomToken32Base64url();
  const challengeHash = sha256Buffer(challenge);
  const deviceKeyThumb = await computeJwkThumbprint(principal.devicePublicKey);
  const expiresAtDate = new Date(
    Math.min(
      now.getTime() + config.CHALLENGE_TTL_SECONDS * 1000,
      principal.family.idle_deadline.getTime(),
      principal.family.absolute_expires_at.getTime(),
    ),
  );
  const expiresAtSec = Math.floor(expiresAtDate.getTime() / 1000);

  const message: OperationChallengeMessage = {
    v: PROTOCOL_VERSION,
    purpose: 'RENEWAL',
    loginId: null,
    challengeId,
    challenge,
    workspaceId: principal.workspaceId,
    userId: principal.userId,
    familyId: principal.family.id,
    sid: principal.sid,
    gen: principal.generationNumber,
    cid: principal.credentialId,
    deviceKeyThumb,
    newSessionKeyThumb: null,
    operationHash: null,
    webAuthnChallengeHash: null,
    origin: config.APP_ORIGIN,
    expiresAt: expiresAtSec,
  };

  await client.query(
    `INSERT INTO security_challenges (
       id, workspace_id, generation_id, purpose, challenge_hash, binding_context, expires_at, created_at
     ) VALUES ($1, $2, $3, 'RENEWAL', $4, $5::jsonb, $6, $7)`,
    [
      challengeId,
      principal.workspaceId,
      principal.generationId,
      challengeHash,
      JSON.stringify({ ...message, challenge: undefined }),
      expiresAtDate,
      now,
    ],
  );

  return { message };
}

export async function renewCompleteInTx(
  client: pg.PoolClient,
  req: FastifyRequest,
  config: AppConfig,
  clock: Clock,
  principal: VerifiedHasspPrincipal,
  input: {
    challengeId: string;
    challenge: string;
    sessionSignature: string;
  },
): Promise<{ accessToken: string; metadata: HasspSessionMetadataDto }> {
  const now = clock.now();
  const chalRes = await client.query<{
    id: string;
    challenge_hash: Buffer;
    binding_context: Record<string, unknown>;
    expires_at: Date;
    consumed_at: Date | null;
    invalidated_at: Date | null;
  }>(
    `SELECT id, challenge_hash, binding_context, expires_at, consumed_at, invalidated_at
     FROM security_challenges
     WHERE workspace_id = $1 AND generation_id = $2 AND id = $3 AND purpose = 'RENEWAL'
     FOR UPDATE`,
    [principal.workspaceId, principal.generationId, input.challengeId],
  );
  const chal = chalRes.rows[0];
  if (!chal) throw unauthorized('Renewal challenge not found');
  if (chal.consumed_at || chal.invalidated_at) {
    throw conflict('Renewal challenge already consumed or invalidated', ERROR_CODES.CHALLENGE_CONSUMED);
  }
  if (now >= chal.expires_at) {
    await client.query(`UPDATE security_challenges SET invalidated_at = $2 WHERE id = $1`, [
      chal.id,
      now,
    ]);
    throw new AppError({
      statusCode: 410,
      code: ERROR_CODES.CHALLENGE_EXPIRED,
      message: 'Renewal challenge expired',
    });
  }

  if (!constantTimeEqual(sha256Buffer(input.challenge), chal.challenge_hash)) {
    throw unauthorized('Renewal challenge mismatch', ERROR_CODES.INVALID_PROOF);
  }

  const bc = chal.binding_context;
  const reconstructed: OperationChallengeMessage = {
    v: PROTOCOL_VERSION,
    purpose: 'RENEWAL',
    loginId: null,
    challengeId: chal.id,
    challenge: input.challenge,
    workspaceId: principal.workspaceId,
    userId: principal.userId,
    familyId: principal.family.id,
    sid: principal.sid,
    gen: principal.generationNumber,
    cid: String(bc.cid),
    deviceKeyThumb: String(bc.deviceKeyThumb),
    newSessionKeyThumb: null,
    operationHash: null,
    webAuthnChallengeHash: null,
    origin: String(bc.origin),
    expiresAt: Number(bc.expiresAt),
  };

  if (reconstructed.cid !== principal.credentialId || reconstructed.origin !== config.APP_ORIGIN) {
    throw unauthorized('Renewal challenge context mismatch', ERROR_CODES.INVALID_PROOF);
  }

  const msgBytes = buildOperationChallengeBytes(reconstructed);
  if (!verifyP256SignatureNode(principal.sessionPublicKey, msgBytes, base64urlDecode(input.sessionSignature))) {
    req.telemetry?.checks.push({
      label: 'Operation session key signature',
      result: 'FAIL',
      reasonCode: 'INVALID_OPERATION_SIG',
    });
    throw unauthorized('Renewal signature invalid', ERROR_CODES.INVALID_PROOF);
  }
  req.telemetry?.checks.push({ label: 'Operation session key signature', result: 'PASS' });

  const consumeRes = await client.query<{ id: string }>(
    `UPDATE security_challenges SET consumed_at = $2
     WHERE id = $1 AND consumed_at IS NULL AND invalidated_at IS NULL AND expires_at > $2
     RETURNING id`,
    [chal.id, now],
  );
  if (consumeRes.rowCount !== 1) {
    throw conflict('Challenge concurrently consumed');
  }

  // Snapshot before state for ROTATION_COMMITTED (AT-only renewal!)
  const oldAtRes = await client.query<{ id: string }>(
    `SELECT id FROM session_credentials
     WHERE generation_id = $1 AND credential_type = 'ACCESS'
     ORDER BY issued_at DESC LIMIT 1`,
    [principal.generationId],
  );
  const oldAtId = oldAtRes.rows[0]?.id ?? null;

  const newAccessToken = randomHasspAccessToken();
  const newAtHash = sha256Buffer(newAccessToken);
  const newAtExpires = new Date(
    Math.min(
      now.getTime() + config.ACCESS_TOKEN_TTL_SECONDS * 1000,
      principal.family.absolute_expires_at.getTime(),
    ),
  );

  // Mark old ACTIVE AT as ROTATED first (partial unique index allows only 1 ACTIVE ACCESS per gen)
  await client.query(
    `UPDATE session_credentials
     SET status = 'ROTATED', revoked_at = $2
     WHERE generation_id = $1 AND credential_type = 'ACCESS' AND status = 'ACTIVE'`,
    [principal.generationId, now],
  );

  const insAt = await client.query<{ id: string }>(
    `INSERT INTO session_credentials (
       workspace_id, generation_id, credential_type, token_hash, status, issued_at, expires_at
     ) VALUES ($1, $2, 'ACCESS', $3, 'ACTIVE', $4, $5)
     RETURNING id`,
    [principal.workspaceId, principal.generationId, newAtHash, now, newAtExpires],
  );
  const newAtId = insAt.rows[0]!.id;

  if (oldAtId) {
    await client.query(`UPDATE session_credentials SET replaced_by = $2 WHERE id = $1`, [
      oldAtId,
      newAtId,
    ]);
  }

  const sidFp = fingerprintHex(sha256Buffer(principal.sid));
  const sessKeyFp = fingerprintHex(Buffer.from(await computeJwkThumbprintBytes(principal.sessionPublicKey)));
  const devKeyFp = fingerprintHex(Buffer.from(await computeJwkThumbprintBytes(principal.devicePublicKey)));
  const ctxRes = await client.query<{ last_route: string }>(
    `SELECT last_route FROM session_contexts WHERE family_id = $1`,
    [principal.family.id],
  );
  const ctxRoute = ctxRes.rows[0]?.last_route ?? '/bank';

  const rotPayload: Omit<RotationComparisonDto, 'id' | 'sequence'> = {
    committedAt: now.toISOString(),
    reason: 'AT_RENEWAL',
    before: {
      sidFingerprint: sidFp,
      accessCid: oldAtId,
      recoveryCid: principal.credentialId,
      sessionKeyFingerprint: sessKeyFp,
      generation: principal.generationNumber,
      deviceKeyFingerprint: devKeyFp,
      absoluteExpiresAt: principal.family.absolute_expires_at.toISOString(),
      contextRoute: ctxRoute,
    },
    after: {
      sidFingerprint: sidFp,
      accessCid: newAtId,
      recoveryCid: principal.credentialId,
      sessionKeyFingerprint: sessKeyFp,
      generation: principal.generationNumber,
      deviceKeyFingerprint: devKeyFp,
      absoluteExpiresAt: principal.family.absolute_expires_at.toISOString(),
      contextRoute: ctxRoute,
    },
    oldGenerationRevoked: false,
    hardExpiryUnchanged: true,
    deviceKeyUnchanged: true,
  };
  const rotEv = await insertRotationCommittedEvent(
    client,
    principal.workspaceId,
    principal.family.id,
    rotPayload,
  );
  workspaceEventBus.publish(rotEv);

  const metadata = await buildHasspSessionMetadataInTx(client, clock, principal);
  req.telemetry?.checks.push({ label: 'Authorization', result: 'PASS' });
  return { accessToken: newAccessToken, metadata };
}

export async function recoveryOrUnlockStartInTx(
  client: pg.PoolClient,
  config: AppConfig,
  clock: Clock,
  principal: VerifiedHasspPrincipal,
  opts: {
    kind: 'RECOVERY' | 'UNLOCK' | 'STEP_UP';
    newSessionPublicKeyRaw: unknown;
    intentId?: string;
  },
) {
  let newSessionKey: NormalizedP256Jwk;
  try {
    newSessionKey = await validateP256PublicJwk(opts.newSessionPublicKeyRaw);
  } catch {
    throw badRequest('Invalid newSessionPublicKey JWK');
  }

  const deviceThumb = await computeJwkThumbprint(principal.devicePublicKey);
  const newSessionThumb = await computeJwkThumbprint(newSessionKey);
  if (newSessionThumb === deviceThumb) {
    throw badRequest('New session key must differ from device key');
  }

  // Reject reused session key within this family
  const newSessFpBytes = Buffer.from(await computeJwkThumbprintBytes(newSessionKey));
  const reused = await client.query<{ id: string }>(
    `SELECT id FROM session_generations WHERE family_id = $1 AND key_fingerprint = $2`,
    [principal.family.id, newSessFpBytes],
  );
  if (reused.rowCount && reused.rowCount > 0) {
    throw badRequest('New session key was already used in this session family');
  }

  const now = clock.now();
  let operationHashB64: string | null = null;
  if (opts.kind === 'STEP_UP') {
    if (!opts.intentId) throw badRequest('intentId required for step-up');
    const intentRes = await client.query<{
      id: string;
      operation_hash: Buffer;
      state: string;
      expires_at: Date;
    }>(
      `SELECT id, operation_hash, state, expires_at
       FROM transfer_intents
       WHERE workspace_id = $1 AND user_id = $2 AND family_id = $3 AND generation_id = $4 AND id = $5
       FOR UPDATE`,
      [principal.workspaceId, principal.userId, principal.family.id, principal.generationId, opts.intentId],
    );
    const intent = intentRes.rows[0];
    if (!intent || intent.state !== 'PREPARED' || now >= intent.expires_at) {
      throw conflict('Transfer intent unavailable or expired for step-up');
    }
    operationHashB64 = intent.operation_hash.toString('base64url');
  }

  const authenticators = await loadActiveAuthenticators(client, principal.workspaceId, principal.userId);
  if (authenticators.length === 0) {
    throw conflict('No enrolled WebAuthn authenticator available');
  }

  // Invalidate any older open challenge of this purpose
  await client.query(
    `UPDATE security_challenges
     SET invalidated_at = $3
     WHERE generation_id = $1 AND purpose = $2 AND consumed_at IS NULL AND invalidated_at IS NULL`,
    [principal.generationId, opts.kind, now],
  );

  // For RECOVERY / UNLOCK, mark family RECOVERING while preserving prior_state and deadline
  if (opts.kind === 'RECOVERY' || opts.kind === 'UNLOCK') {
    const prior = opts.kind === 'RECOVERY' ? 'DORMANT' : 'LOCKED';
    await client.query(
      `UPDATE session_families SET state = 'RECOVERING', prior_state = $2 WHERE id = $1`,
      [principal.family.id, prior],
    );
  }

  const challengeId = crypto.randomUUID();
  const challenge = randomToken32Base64url();
  const challengeHash = sha256Buffer(challenge);
  const webauthnChallengeBytes = randomBytes32();
  const webauthnChallengeB64 = base64urlEncode(webauthnChallengeBytes);
  const webauthnChallengeHash = sha256Buffer(webauthnChallengeB64);
  const webAuthnChallengeHashB64 = webauthnChallengeHash.toString('base64url');

  const capDeadline =
    opts.kind === 'STEP_UP'
      ? Math.min(principal.family.idle_deadline.getTime(), principal.family.absolute_expires_at.getTime())
      : Math.min(
          principal.family.recovery_deadline?.getTime() ?? principal.family.absolute_expires_at.getTime(),
          principal.family.absolute_expires_at.getTime(),
        );
  const expiresAtDate = new Date(
    Math.min(now.getTime() + config.CHALLENGE_TTL_SECONDS * 1000, capDeadline),
  );
  const expiresAtSec = Math.floor(expiresAtDate.getTime() / 1000);

  const message: OperationChallengeMessage = {
    v: PROTOCOL_VERSION,
    purpose: opts.kind,
    loginId: null,
    challengeId,
    challenge,
    workspaceId: principal.workspaceId,
    userId: principal.userId,
    familyId: principal.family.id,
    sid: principal.sid,
    gen: principal.generationNumber,
    cid: principal.credentialId,
    deviceKeyThumb: deviceThumb,
    newSessionKeyThumb: newSessionThumb,
    operationHash: operationHashB64,
    webAuthnChallengeHash: webAuthnChallengeHashB64,
    origin: config.APP_ORIGIN,
    expiresAt: expiresAtSec,
  };

  const options = await createWebAuthnAuthenticationOptions({
    config,
    challengeBytes: webauthnChallengeBytes,
    authenticators,
  });

  const bindingContext = {
    ...message,
    challenge: undefined,
    newSessionPublicKey: newSessionKey,
    intentId: opts.intentId ?? null,
  };

  await client.query(
    `INSERT INTO security_challenges (
       id, workspace_id, generation_id, purpose, challenge_hash, webauthn_challenge_hash,
       binding_context, expires_at, created_at
     ) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9)`,
    [
      challengeId,
      principal.workspaceId,
      principal.generationId,
      opts.kind,
      challengeHash,
      webauthnChallengeHash,
      JSON.stringify(bindingContext),
      expiresAtDate,
      now,
    ],
  );

  return {
    message,
    webauthn: {
      kind: 'authentication' as const,
      options,
    },
  };
}

export async function fullRegenerationCompleteInTx(
  client: pg.PoolClient,
  req: FastifyRequest,
  config: AppConfig,
  clock: Clock,
  principal: VerifiedHasspPrincipal,
  opts: {
    kind: 'RECOVERY' | 'UNLOCK' | 'STEP_UP';
    challengeId: string;
    challenge: string;
    deviceSignature: string;
    newSessionSignature: string;
    webauthnResponse: Record<string, unknown>;
  },
): Promise<{
  accessToken: string;
  recoveryToken: string;
  metadata: HasspSessionMetadataDto;
  intentId?: string;
  grantExpiresAt?: string;
}> {
  const now = clock.now();
  if (opts.kind === 'RECOVERY' && principal.family.prior_state !== 'DORMANT') {
    throw conflict('Family is not in dormant recovery state');
  }
  if (opts.kind === 'UNLOCK' && principal.family.prior_state !== 'LOCKED') {
    throw conflict('Family is not in locked unlock state');
  }

  const chalRes = await client.query<{
    id: string;
    challenge_hash: Buffer;
    webauthn_challenge_hash: Buffer | null;
    binding_context: Record<string, unknown>;
    expires_at: Date;
    consumed_at: Date | null;
    invalidated_at: Date | null;
    failed_attempts: number;
  }>(
    `SELECT id, challenge_hash, webauthn_challenge_hash, binding_context, expires_at,
            consumed_at, invalidated_at, failed_attempts
     FROM security_challenges
     WHERE workspace_id = $1 AND generation_id = $2 AND id = $3 AND purpose = $4
     FOR UPDATE`,
    [principal.workspaceId, principal.generationId, opts.challengeId, opts.kind],
  );
  const chal = chalRes.rows[0];
  if (!chal) throw unauthorized('Operation challenge not found');
  if (chal.consumed_at || chal.invalidated_at) {
    throw conflict('Challenge already consumed or invalidated', ERROR_CODES.CHALLENGE_CONSUMED);
  }
  if (now >= chal.expires_at) {
    await client.query(`UPDATE security_challenges SET invalidated_at = $2 WHERE id = $1`, [
      chal.id,
      now,
    ]);
    if (opts.kind === 'RECOVERY' || opts.kind === 'UNLOCK') {
      const prior = principal.family.prior_state ?? 'DORMANT';
      await client.query(`UPDATE session_families SET state = $2, prior_state = NULL WHERE id = $1`, [
        principal.family.id,
        prior,
      ]);
    }
    throw new AppError({
      statusCode: 410,
      code: ERROR_CODES.CHALLENGE_EXPIRED,
      message: 'Operation challenge expired',
      persistTx: true,
    });
  }

  const recordVerifiedFailure = async (reason: string) => {
    const nextFails = chal.failed_attempts + 1;
    await client.query(
      `UPDATE security_challenges
       SET failed_attempts = $2, invalidated_at = CASE WHEN $2 >= 3 THEN $3 ELSE invalidated_at END
       WHERE id = $1`,
      [chal.id, nextFails, now],
    );
    if (nextFails >= 3 && (opts.kind === 'RECOVERY' || opts.kind === 'UNLOCK')) {
      const prior = principal.family.prior_state ?? 'DORMANT';
      await client.query(`UPDATE session_families SET state = $2, prior_state = NULL WHERE id = $1`, [
        principal.family.id,
        prior,
      ]);
    }
    await insertSecurityEvent(client, {
      workspaceId: principal.workspaceId,
      familyId: principal.family.id,
      eventType: 'VERIFIED_RECOVERY_FAILURE',
      severity: 'WARN',
      clientLabel: 'B',
      metadata: { purpose: opts.kind, reason },
    });
  };

  if (
    !constantTimeEqual(sha256Buffer(opts.challenge), chal.challenge_hash) ||
    !chal.webauthn_challenge_hash
  ) {
    await recordVerifiedFailure('CHALLENGE_MISMATCH');
    throw new AppError({ statusCode: 401, code: ERROR_CODES.INVALID_PROOF, message: 'Challenge mismatch', persistTx: true });
  }

  const bc = chal.binding_context;
  const newSessionKey = bc.newSessionPublicKey as NormalizedP256Jwk;
  const reconstructed: OperationChallengeMessage = {
    v: PROTOCOL_VERSION,
    purpose: opts.kind,
    loginId: null,
    challengeId: chal.id,
    challenge: opts.challenge,
    workspaceId: principal.workspaceId,
    userId: principal.userId,
    familyId: principal.family.id,
    sid: principal.sid,
    gen: principal.generationNumber,
    cid: String(bc.cid),
    deviceKeyThumb: String(bc.deviceKeyThumb),
    newSessionKeyThumb: String(bc.newSessionKeyThumb),
    operationHash: bc.operationHash ? String(bc.operationHash) : null,
    webAuthnChallengeHash: String(bc.webAuthnChallengeHash),
    origin: String(bc.origin),
    expiresAt: Number(bc.expiresAt),
  };

  if (reconstructed.cid !== principal.credentialId || reconstructed.origin !== config.APP_ORIGIN) {
    await recordVerifiedFailure('BINDING_MISMATCH');
    throw new AppError({ statusCode: 401, code: ERROR_CODES.INVALID_PROOF, message: 'Challenge context mismatch', persistTx: true });
  }

  const msgBytes = buildOperationChallengeBytes(reconstructed);
  if (
    !verifyP256SignatureNode(principal.devicePublicKey, msgBytes, base64urlDecode(opts.deviceSignature)) ||
    !verifyP256SignatureNode(newSessionKey, msgBytes, base64urlDecode(opts.newSessionSignature))
  ) {
    req.telemetry?.checks.push({
      label: 'Device & new key possession',
      result: 'FAIL',
      reasonCode: 'INVALID_OPERATION_SIG',
    });
    await recordVerifiedFailure('INVALID_OPERATION_SIG');
    throw new AppError({ statusCode: 401, code: ERROR_CODES.INVALID_PROOF, message: 'Operation key signature invalid', persistTx: true });
  }
  req.telemetry?.checks.push({ label: 'Device & new key possession', result: 'PASS' });

  // Verify WebAuthn authentication with UV required
  const authenticators = await loadActiveAuthenticators(client, principal.workspaceId, principal.userId);
  const resp = opts.webauthnResponse as unknown as AuthenticationResponseJSON;
  const matchedAuth = authenticators.find((a) => a.credentialId.toString('base64url') === resp.id);
  if (!matchedAuth) {
    req.telemetry?.checks.push({
      label: 'WebAuthn UV verification',
      result: 'FAIL',
      reasonCode: 'AUTHENTICATOR_UNKNOWN',
    });
    await recordVerifiedFailure('AUTHENTICATOR_UNKNOWN');
    throw new AppError({ statusCode: 401, code: ERROR_CODES.INVALID_PROOF, message: 'Authenticator not recognized', persistTx: true });
  }

  let authResult;
  try {
    authResult = await verifyWebAuthnAuthentication({
      config,
      response: resp,
      expectedWebAuthnChallengeHash: chal.webauthn_challenge_hash,
      authenticator: matchedAuth,
    });
  } catch {
    req.telemetry?.checks.push({
      label: 'WebAuthn UV verification',
      result: 'FAIL',
      reasonCode: 'WEBAUTHN_AUTH_FAILED',
    });
    await recordVerifiedFailure('WEBAUTHN_AUTH_FAILED');
    throw new AppError({ statusCode: 401, code: ERROR_CODES.INVALID_PROOF, message: 'WebAuthn verification failed', persistTx: true });
  }

  if (!authResult.verified || !authResult.authenticationInfo.userVerified) {
    req.telemetry?.checks.push({
      label: 'WebAuthn UV verification',
      result: 'FAIL',
      reasonCode: 'UV_NOT_VERIFIED',
    });
    await recordVerifiedFailure('UV_NOT_VERIFIED');
    throw new AppError({ statusCode: 401, code: ERROR_CODES.INVALID_PROOF, message: 'User verification (UV) is required', persistTx: true });
  }
  req.telemetry?.checks.push({ label: 'WebAuthn UV verification', result: 'PASS' });

  // All cryptographic + UV checks passed! Proceed with atomic regeneration:
  await client.query(
    `UPDATE authenticators SET signature_counter = $2, backup_state = $3, last_verified_at = $4 WHERE id = $1`,
    [
      matchedAuth.id,
      authResult.authenticationInfo.newCounter,
      authResult.authenticationInfo.credentialBackedUp,
      now,
    ],
  );

  // Conditional single-use consume
  const consumeRes = await client.query<{ id: string }>(
    `UPDATE security_challenges
     SET consumed_at = $2
     WHERE id = $1 AND consumed_at IS NULL AND invalidated_at IS NULL AND expires_at > $2
     RETURNING id`,
    [chal.id, now],
  );
  if (consumeRes.rowCount !== 1) {
    throw conflict('Challenge concurrently consumed', ERROR_CODES.CHALLENGE_CONSUMED);
  }

  // Snapshot old credentials for before/after comparison
  const oldAtRes = await client.query<{ id: string }>(
    `SELECT id FROM session_credentials
     WHERE generation_id = $1 AND credential_type = 'ACCESS'
     ORDER BY issued_at DESC LIMIT 1`,
    [principal.generationId],
  );
  const oldRtRes = await client.query<{ id: string }>(
    `SELECT id FROM session_credentials
     WHERE generation_id = $1 AND credential_type = 'RECOVERY'
     ORDER BY issued_at DESC LIMIT 1`,
    [principal.generationId],
  );

  // 1. Revoke ALL credentials of prior generation & invalidate other challenges
  await client.query(
    `UPDATE session_credentials
     SET status = 'REVOKED', revoked_at = $2
     WHERE generation_id = $1 AND status IN ('ACTIVE', 'EXPIRED')`,
    [principal.generationId, now],
  );
  await client.query(
    `UPDATE security_challenges
     SET invalidated_at = $2
     WHERE generation_id IN (SELECT id FROM session_generations WHERE family_id = $1)
       AND id <> $3 AND consumed_at IS NULL AND invalidated_at IS NULL`,
    [principal.family.id, now, chal.id],
  );

  // 2. Revoke previous CURRENT generation BEFORE inserting new CURRENT generation
  const reasonLabel = opts.kind === 'RECOVERY' ? 'RSR_RECOVERY' : opts.kind === 'UNLOCK' ? 'UNLOCK' : 'STEP_UP';
  await client.query(
    `UPDATE session_generations
     SET status = 'REVOKED', revoked_at = $2, reason = $3
     WHERE family_id = $1 AND status = 'CURRENT'`,
    [principal.family.id, now, reasonLabel],
  );

  // 3. Create new SID, generation n+1, new session key, fresh AT + RT
  const nextGenNumber = principal.generationNumber + 1;
  const newSid = crypto.randomUUID();
  const newSessionFp = Buffer.from(await computeJwkThumbprintBytes(newSessionKey));
  const genRes = await client.query<{ id: string }>(
    `INSERT INTO session_generations (
       workspace_id, family_id, session_id, generation_number, session_public_key, key_fingerprint, status, created_at
     ) VALUES ($1, $2, $3, $4, $5::jsonb, $6, 'CURRENT', $7)
     RETURNING id`,
    [
      principal.workspaceId,
      principal.family.id,
      newSid,
      nextGenNumber,
      JSON.stringify(newSessionKey),
      newSessionFp,
      now,
    ],
  );
  const newGenerationId = genRes.rows[0]!.id;

  const newAccessToken = randomHasspAccessToken();
  const newRecoveryToken = randomHasspRecoveryToken();
  const newAtExpires = new Date(
    Math.min(
      now.getTime() + config.ACCESS_TOKEN_TTL_SECONDS * 1000,
      principal.family.absolute_expires_at.getTime(),
    ),
  );

  const newAtRes = await client.query<{ id: string }>(
    `INSERT INTO session_credentials (
       workspace_id, generation_id, credential_type, token_hash, status, issued_at, expires_at
     ) VALUES ($1, $2, 'ACCESS', $3, 'ACTIVE', $4, $5)
     RETURNING id`,
    [principal.workspaceId, newGenerationId, sha256Buffer(newAccessToken), now, newAtExpires],
  );
  const newRtRes = await client.query<{ id: string }>(
    `INSERT INTO session_credentials (
       workspace_id, generation_id, credential_type, token_hash, status, issued_at, expires_at
     ) VALUES ($1, $2, 'RECOVERY', $3, 'ACTIVE', $4, $5)
     RETURNING id`,
    [
      principal.workspaceId,
      newGenerationId,
      sha256Buffer(newRecoveryToken),
      now,
      principal.family.absolute_expires_at,
    ],
  );
  const newAtId = newAtRes.rows[0]!.id;
  const newRtId = newRtRes.rows[0]!.id;

  // Link replaced_by from old credentials to new credentials
  if (oldAtRes.rows[0]) {
    await client.query(`UPDATE session_credentials SET replaced_by = $2 WHERE id = $1`, [
      oldAtRes.rows[0].id,
      newAtId,
    ]);
  }
  if (oldRtRes.rows[0]) {
    await client.query(`UPDATE session_credentials SET replaced_by = $2 WHERE id = $1`, [
      oldRtRes.rows[0].id,
      newRtId,
    ]);
  }

  // 4. Update family: ACTIVE, reset idle_deadline, clear recovery_deadline & transient risk (if recovery/unlock), preserve absolute_expires_at!
  const newIdleDeadline = new Date(
    Math.min(
      now.getTime() + config.IDLE_TIMEOUT_SECONDS * 1000,
      principal.family.absolute_expires_at.getTime(),
    ),
  );
  const nextRecoveryCount =
    opts.kind === 'RECOVERY' || opts.kind === 'UNLOCK'
      ? principal.family.recovery_count + 1
      : principal.family.recovery_count;

  await client.query(
    `UPDATE session_families
     SET state = 'ACTIVE',
         prior_state = NULL,
         current_generation = $2,
         recovery_count = $3,
         last_activity_at = $4,
         idle_deadline = $5,
         recovery_deadline = NULL,
         last_verified_at = $4,
         risk_score = 0,
         risk_reasons = '[]'::jsonb
     WHERE id = $1`,
    [principal.family.id, nextGenNumber, nextRecoveryCount, now, newIdleDeadline],
  );

  // 5. Handle transfer intents: invalidate others; if STEP_UP, rebind exact intent & authorize!
  let boundIntentId: string | undefined;
  let grantExpiresAtIso: string | undefined;
  if (opts.kind === 'STEP_UP' && bc.intentId) {
    const targetIntentId = String(bc.intentId);
    const grantExpiresAt = new Date(
      Math.min(
        now.getTime() + config.STEP_UP_GRANT_TTL_SECONDS * 1000,
        newIdleDeadline.getTime(),
        principal.family.absolute_expires_at.getTime(),
      ),
    );
    await client.query(
      `UPDATE transfer_intents SET state = 'INVALIDATED'
       WHERE family_id = $1 AND id <> $2 AND state IN ('PREPARED', 'AUTHORIZED')`,
      [principal.family.id, targetIntentId],
    );
    const intentUpd = await client.query<{ id: string }>(
      `UPDATE transfer_intents
       SET generation_id = $2,
           state = 'AUTHORIZED',
           authorized_at = $3,
           grant_expires_at = $4
       WHERE id = $1 AND family_id = $5 AND state = 'PREPARED' AND expires_at > $3
       RETURNING id`,
      [targetIntentId, newGenerationId, now, grantExpiresAt, principal.family.id],
    );
    if (intentUpd.rowCount !== 1) {
      throw conflict('Transfer intent expired before step-up completion');
    }
    boundIntentId = targetIntentId;
    grantExpiresAtIso = grantExpiresAt.toISOString();
  } else {
    await client.query(
      `UPDATE transfer_intents SET state = 'INVALIDATED'
       WHERE family_id = $1 AND state IN ('PREPARED', 'AUTHORIZED')`,
      [principal.family.id],
    );
  }

  // 6. Append ROTATION_COMMITTED inside the same transaction
  const oldSessFp = fingerprintHex(Buffer.from(await computeJwkThumbprintBytes(principal.sessionPublicKey)));
  const newSessFpHex = fingerprintHex(newSessionFp);
  const devKeyFp = fingerprintHex(Buffer.from(await computeJwkThumbprintBytes(principal.devicePublicKey)));
  const ctxRes = await client.query<{ last_route: string; ui_context: SafeSessionContext }>(
    `SELECT last_route, ui_context FROM session_contexts WHERE family_id = $1`,
    [principal.family.id],
  );
  const ctxRoute = ctxRes.rows[0]?.last_route ?? '/bank';
  const safeContext = ctxRes.rows[0]?.ui_context ?? {
    lastRoute: '/bank',
    selectedTab: 'balance',
    historyFilter: 'all',
  };

  const rotPayload: Omit<RotationComparisonDto, 'id' | 'sequence'> = {
    committedAt: now.toISOString(),
    reason: reasonLabel,
    before: {
      sidFingerprint: fingerprintHex(sha256Buffer(principal.sid)),
      accessCid: oldAtRes.rows[0]?.id ?? null,
      recoveryCid: oldRtRes.rows[0]?.id ?? null,
      sessionKeyFingerprint: oldSessFp,
      generation: principal.generationNumber,
      deviceKeyFingerprint: devKeyFp,
      absoluteExpiresAt: principal.family.absolute_expires_at.toISOString(),
      contextRoute: ctxRoute,
    },
    after: {
      sidFingerprint: fingerprintHex(sha256Buffer(newSid)),
      accessCid: newAtId,
      recoveryCid: newRtId,
      sessionKeyFingerprint: newSessFpHex,
      generation: nextGenNumber,
      deviceKeyFingerprint: devKeyFp,
      absoluteExpiresAt: principal.family.absolute_expires_at.toISOString(),
      contextRoute: ctxRoute,
    },
    oldGenerationRevoked: true,
    hardExpiryUnchanged: true,
    deviceKeyUnchanged: true,
  };
  const rotEv = await insertRotationCommittedEvent(
    client,
    principal.workspaceId,
    principal.family.id,
    rotPayload,
  );
  workspaceEventBus.publish(rotEv);

  req.telemetry?.checks.push({ label: 'Atomic credential rotation', result: 'PASS' });

  return {
    accessToken: newAccessToken,
    recoveryToken: newRecoveryToken,
    intentId: boundIntentId,
    grantExpiresAt: grantExpiresAtIso,
    metadata: {
      mode: 'hassp',
      state: 'ACTIVE',
      sid: newSid,
      generation: nextGenNumber,
      access: {
        cid: newAtId,
        expiresAt: newAtExpires.toISOString(),
        status: 'ACTIVE',
      },
      recovery: {
        cid: newRtId,
        expiresAt: principal.family.absolute_expires_at.toISOString(),
        status: 'ACTIVE',
      },
      serverNow: now.toISOString(),
      idleDeadline: newIdleDeadline.toISOString(),
      recoveryDeadline: null,
      absoluteExpiresAt: principal.family.absolute_expires_at.toISOString(),
      riskLevel: 'LOW',
      riskScore: 0,
      recoveryCount: nextRecoveryCount,
      context: safeContext,
    },
  };
}
