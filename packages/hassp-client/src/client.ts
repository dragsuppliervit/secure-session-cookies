import {
  startAuthentication,
  startRegistration,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
} from '@simplewebauthn/browser';
import {
  PROOF_HEADER,
  PROTOCOL_VERSION,
  base64urlEncode,
  buildOperationChallengeBytes,
  buildProofHeaderValue,
  canonicalizeJsonBytes,
  sha256Base64url,
  utf8Encode,
  type HasspProofPayload,
  type HasspSessionMetadataDto,
  type LabScenarioId,
  type LabTestResultDto,
  type MonitorSnapshotDto,
  type OperationChallengeMessage,
  type ProofPurpose,
  type SafeSessionContext,
  type TraditionalSessionMetadataDto,
} from '@hassp/protocol';
import { generateNonExportableP256KeyPair, signP256P1363 } from './crypto.js';
import { HasspKeyStore, type StoredWorkspaceClientState } from './keyStore.js';
import { TabCoordinator, type TabBroadcastMessage } from './tabCoordinator.js';

export class HasspApiError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly requestId?: string;
  public readonly retryAfterSeconds?: number;

  constructor(opts: {
    status: number;
    code: string;
    message: string;
    requestId?: string;
    retryAfterSeconds?: number;
  }) {
    super(opts.message);
    this.name = 'HasspApiError';
    this.status = opts.status;
    this.code = opts.code;
    this.requestId = opts.requestId;
    this.retryAfterSeconds = opts.retryAfterSeconds;
  }
}

interface ApiEnvelope<T> {
  ok: boolean;
  data?: T;
  error?: {
    code: string;
    message: string;
    requestId?: string;
    retryAfterSeconds?: number;
  };
}

export interface WorkspaceInfo {
  workspaceId: string;
  label: string;
  memberLabel: 'A' | 'B' | 'C';
  role: 'CONTROLLER' | 'MEMBER';
  mode: 'traditional' | 'hassp' | null;
  expiresAt: string;
  appOrigin: string;
  environmentMode: string;
  labEnabled: boolean;
}

export class HasspClient {
  public readonly origin: string;
  public readonly keyStore = new HasspKeyStore();
  private coordinator: TabCoordinator | null = null;
  private workspaceIdCache: string | null = null;

  constructor(origin: string = globalThis.location?.origin ?? 'https://hassp.localhost:8443') {
    this.origin = origin.replace(/\/$/, '');
  }

  initTabSync(workspaceId: string, onMessage?: (msg: TabBroadcastMessage) => void): void {
    this.workspaceIdCache = workspaceId;
    this.coordinator?.close();
    this.coordinator = new TabCoordinator(workspaceId, onMessage);
  }

  destroy(): void {
    this.coordinator?.close();
    this.coordinator = null;
  }

  private async requestJson<T>(
    pathAndQuery: string,
    opts?: {
      method?: 'GET' | 'POST' | 'PUT' | 'DELETE';
      body?: unknown;
      extraHeaders?: Record<string, string>;
      preEncodedBodyBytes?: Uint8Array;
    },
  ): Promise<T> {
    const method = opts?.method ?? 'GET';
    const url = new URL(pathAndQuery, this.origin);
    if (url.origin !== this.origin) {
      throw new Error('Cross-origin requests are forbidden');
    }

    const headers: Record<string, string> = {
      ...(opts?.extraHeaders ?? {}),
    };

    let bodyToSend: BodyInit | undefined;
    if (opts?.preEncodedBodyBytes !== undefined) {
      headers['Content-Type'] = 'application/json';
      const copy = new Uint8Array(opts.preEncodedBodyBytes.byteLength);
      copy.set(opts.preEncodedBodyBytes);
      bodyToSend = copy;
    } else if (opts?.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      bodyToSend = utf8Encode(JSON.stringify(opts.body)) as unknown as BodyInit;
    }

    const res = await fetch(url.toString(), {
      method,
      headers,
      body: bodyToSend,
      credentials: 'same-origin',
      redirect: 'error',
    });

    const json = (await res.json()) as ApiEnvelope<T>;
    if (!res.ok || !json.ok || json.data === undefined) {
      throw new HasspApiError({
        status: res.status,
        code: json.error?.code ?? 'UNKNOWN_ERROR',
        message: json.error?.message ?? `Request failed (${res.status})`,
        requestId: json.error?.requestId,
        retryAfterSeconds: json.error?.retryAfterSeconds,
      });
    }
    return json.data;
  }

  private async signedRequest<T>(
    workspaceId: string,
    pathAndQuery: string,
    opts: {
      method: 'GET' | 'POST' | 'PUT' | 'DELETE';
      purpose: ProofPurpose;
      keyRole: 'session' | 'device';
      credRole: 'access' | 'recovery';
      body?: unknown;
    },
  ): Promise<T> {
    const state = await this.keyStore.getState(this.origin, workspaceId);
    if (!state?.activeSession || !state.deviceKeyPair) {
      throw new HasspApiError({
        status: 401,
        code: 'PROOF_REQUIRED',
        message: 'Local browser keys missing; fresh sign-in required',
      });
    }

    const url = new URL(pathAndQuery, this.origin);
    if (url.origin !== this.origin) {
      throw new Error('Cross-origin request rejected');
    }
    const target = `${url.pathname}${url.search}`;

    const bodyBytes =
      opts.body !== undefined ? utf8Encode(JSON.stringify(opts.body)) : new Uint8Array(0);
    const bodyHash = await sha256Base64url(bodyBytes);

    const cid =
      opts.credRole === 'access'
        ? state.activeSession.accessCid
        : state.activeSession.recoveryCid;
    if (!cid) {
      throw new HasspApiError({
        status: 401,
        code: 'CREDENTIAL_EXPIRED',
        message: 'Missing access credential ID; renewal required',
      });
    }

    const payload: HasspProofPayload = {
      v: PROTOCOL_VERSION,
      purpose: opts.purpose,
      sid: state.activeSession.sid,
      gen: state.activeSession.gen,
      cid,
      method: opts.method,
      origin: this.origin,
      target,
      bodyHash,
      iat: Math.floor(Date.now() / 1000),
      rid: globalThis.crypto.randomUUID(),
    };

    const signingKey =
      opts.keyRole === 'session'
        ? state.activeSession.keyBundle.privateKey
        : state.deviceKeyPair.privateKey;
    const sigBytes = await signP256P1363(signingKey, canonicalizeJsonBytes(payload));
    const proofHeader = buildProofHeaderValue(payload, sigBytes);

    return this.requestJson<T>(target, {
      method: opts.method,
      extraHeaders: { [PROOF_HEADER]: proofHeader },
      preEncodedBodyBytes: opts.body !== undefined ? bodyBytes : undefined,
    });
  }

  // --- Health & Workspace ---

  async getReady(): Promise<{ status: string }> {
    return this.requestJson('/api/v1/health/ready');
  }

  async createWorkspace(): Promise<{
    workspace: { id: string; label: string; expiresAt: string };
    credentials: {
      traditional: { username: string; password: string };
      hassp: { username: string; password: string };
    };
  }> {
    return this.requestJson('/api/v1/demo/workspaces', { method: 'POST', body: {} });
  }

  async getWorkspace(): Promise<WorkspaceInfo> {
    const ws = await this.requestJson<WorkspaceInfo>('/api/v1/demo/workspace');
    this.workspaceIdCache = ws.workspaceId;
    return ws;
  }

  async createJoinGrant(label: 'A' | 'B'): Promise<{ label: 'A' | 'B'; code: string; expiresAt: string }> {
    return this.requestJson('/api/v1/demo/join-grants', {
      method: 'POST',
      body: { label },
    });
  }

  async joinWorkspace(code: string): Promise<{
    workspaceId: string;
    label: 'A' | 'B';
    mode: 'traditional' | 'hassp';
    expiresAt: string;
  }> {
    const res = await this.requestJson<{
      workspaceId: string;
      label: 'A' | 'B';
      mode: 'traditional' | 'hassp';
      expiresAt: string;
    }>('/api/v1/demo/join', {
      method: 'POST',
      body: { code },
    });
    this.workspaceIdCache = res.workspaceId;
    return res;
  }

  async resetWorkspace(): Promise<{
    workspace: { id: string; label: string; expiresAt: string };
    credentials: {
      traditional: { username: string; password: string };
      hassp: { username: string; password: string };
    };
  }> {
    if (this.workspaceIdCache) {
      await this.keyStore.clearState(this.origin, this.workspaceIdCache);
    }
    return this.requestJson('/api/v1/demo/reset', {
      method: 'POST',
      body: { confirm: true },
    });
  }

  // --- Traditional Baseline ---

  async traditionalLogin(username: string, password: string): Promise<TraditionalSessionMetadataDto> {
    return this.requestJson('/api/v1/traditional/login', {
      method: 'POST',
      body: { username, password },
    });
  }

  async traditionalSession(): Promise<TraditionalSessionMetadataDto> {
    return this.requestJson('/api/v1/traditional/session');
  }

  async traditionalActivity(): Promise<TraditionalSessionMetadataDto> {
    return this.requestJson('/api/v1/traditional/activity', { method: 'POST', body: {} });
  }

  async traditionalLogout(): Promise<{ loggedOut: boolean; serverRevoked: boolean }> {
    return this.requestJson('/api/v1/traditional/logout', { method: 'POST', body: {} });
  }

  async traditionalStepUp(
    intentId: string,
    password: string,
  ): Promise<{ intentId: string; grantExpiresAt: string }> {
    return this.requestJson('/api/v1/traditional/step-up', {
      method: 'POST',
      body: { intentId, password },
    });
  }

  // --- HASSP Protocol ---

  async hasLocalKeys(workspaceId: string): Promise<boolean> {
    const st = await this.keyStore.getState(this.origin, workspaceId);
    return Boolean(st?.deviceKeyPair && st?.activeSession);
  }

  async hasspLogin(
    workspaceId: string,
    username: string,
    password: string,
    onStage?: (stage: string) => void,
  ): Promise<HasspSessionMetadataDto> {
    onStage?.('Verifying credentials...');
    await this.requestJson<{ loginId: string; expiresAt: string }>('/api/v1/hassp/login/start', {
      method: 'POST',
      body: { username, password },
    });

    try {
      onStage?.('Preparing browser cryptographic keys...');
      const existing = (await this.keyStore.getState(this.origin, workspaceId)) ?? {
        id: `${this.origin}::${workspaceId}`,
        updatedAt: Date.now(),
      };
      const deviceKeyPair = existing.deviceKeyPair ?? (await generateNonExportableP256KeyPair());
      const sessionKeyPair = await generateNonExportableP256KeyPair();

      await this.keyStore.putState(this.origin, workspaceId, {
        deviceKeyPair,
        activeSession: existing.activeSession,
        pendingSession: sessionKeyPair,
      });

      const keysRes = await this.requestJson<{
        message: OperationChallengeMessage;
        webauthn: {
          kind: 'registration' | 'authentication';
          options: PublicKeyCredentialCreationOptionsJSON | PublicKeyCredentialRequestOptionsJSON;
        };
      }>('/api/v1/hassp/login/keys', {
        method: 'POST',
        body: {
          devicePublicKey: deviceKeyPair.jwk,
          sessionPublicKey: sessionKeyPair.jwk,
        },
      });

      onStage?.(
        keysRes.webauthn.kind === 'registration'
          ? 'Waiting for passkey enrollment (UV)...'
          : 'Waiting for authenticator user verification...',
      );

      const webauthnResponse =
        keysRes.webauthn.kind === 'registration'
          ? await startRegistration({
              optionsJSON: keysRes.webauthn.options as PublicKeyCredentialCreationOptionsJSON,
            })
          : await startAuthentication({
              optionsJSON: keysRes.webauthn.options as PublicKeyCredentialRequestOptionsJSON,
            });

      onStage?.('Signing operation proofs and completing login...');
      const msgBytes = buildOperationChallengeBytes(keysRes.message);
      const deviceSig = base64urlEncode(await signP256P1363(deviceKeyPair.privateKey, msgBytes));
      const sessSig = base64urlEncode(await signP256P1363(sessionKeyPair.privateKey, msgBytes));

      const meta = await this.requestJson<HasspSessionMetadataDto>('/api/v1/hassp/login/complete', {
        method: 'POST',
        body: {
          challengeId: keysRes.message.challengeId,
          challenge: keysRes.message.challenge,
          deviceSignature: deviceSig,
          newSessionSignature: sessSig,
          webauthnResponse,
        },
      });

      await this.keyStore.putState(this.origin, workspaceId, {
        deviceKeyPair,
        activeSession: {
          sid: meta.sid,
          gen: meta.generation,
          accessCid: meta.access?.cid ?? null,
          recoveryCid: meta.recovery.cid,
          keyBundle: sessionKeyPair,
        },
        pendingSession: undefined,
      });

      this.coordinator?.broadcast({
        type: 'METADATA_UPDATED',
        sid: meta.sid,
        gen: meta.generation,
        state: meta.state,
      });

      return meta;
    } catch (err) {
      try {
        await this.requestJson('/api/v1/hassp/login/cancel', { method: 'POST', body: {} });
      } catch {
        // ignore cancel failure
      }
      throw err;
    }
  }

  async hasspStatus(workspaceId: string): Promise<HasspSessionMetadataDto> {
    const meta = await this.signedRequest<HasspSessionMetadataDto>(
      workspaceId,
      '/api/v1/hassp/session/status',
      {
        method: 'GET',
        purpose: 'CONTROL',
        keyRole: 'device',
        credRole: 'recovery',
      },
    );
    // Reconcile nonsecret accessCid/gen if AT-only renewal occurred on another tab
    const st = await this.keyStore.getState(this.origin, workspaceId);
    if (st?.activeSession && st.activeSession.gen === meta.generation) {
      await this.keyStore.putState(this.origin, workspaceId, {
        deviceKeyPair: st.deviceKeyPair,
        activeSession: {
          ...st.activeSession,
          accessCid: meta.access?.cid ?? st.activeSession.accessCid,
          recoveryCid: meta.recovery.cid,
        },
        pendingSession: st.pendingSession,
      });
    }
    return meta;
  }

  async hasspSendActivity(workspaceId: string): Promise<HasspSessionMetadataDto> {
    return this.signedRequest<HasspSessionMetadataDto>(
      workspaceId,
      '/api/v1/hassp/session/activity',
      {
        method: 'POST',
        purpose: 'ACTIVITY',
        keyRole: 'session',
        credRole: 'access',
        body: {},
      },
    );
  }

  async hasspPutContext(
    workspaceId: string,
    ctx: SafeSessionContext,
  ): Promise<SafeSessionContext> {
    return this.signedRequest<SafeSessionContext>(workspaceId, '/api/v1/hassp/session/context', {
      method: 'PUT',
      purpose: 'ACCESS',
      keyRole: 'session',
      credRole: 'access',
      body: ctx,
    });
  }

  async hasspRenew(workspaceId: string): Promise<HasspSessionMetadataDto> {
    const run = async () => {
      const startRes = await this.signedRequest<{ message: OperationChallengeMessage }>(
        workspaceId,
        '/api/v1/hassp/renew/start',
        {
          method: 'POST',
          purpose: 'RENEW_START',
          keyRole: 'session',
          credRole: 'recovery',
          body: {},
        },
      );
      const st = await this.keyStore.getState(this.origin, workspaceId);
      if (!st?.activeSession) {
        throw new HasspApiError({
          status: 401,
          code: 'PROOF_REQUIRED',
          message: 'Missing local session key',
        });
      }
      const opSig = base64urlEncode(
        await signP256P1363(
          st.activeSession.keyBundle.privateKey,
          buildOperationChallengeBytes(startRes.message),
        ),
      );
      const meta = await this.signedRequest<HasspSessionMetadataDto>(
        workspaceId,
        '/api/v1/hassp/renew/complete',
        {
          method: 'POST',
          purpose: 'RENEW_COMPLETE',
          keyRole: 'session',
          credRole: 'recovery',
          body: {
            challengeId: startRes.message.challengeId,
            challenge: startRes.message.challenge,
            sessionSignature: opSig,
          },
        },
      );

      await this.keyStore.putState(this.origin, workspaceId, {
        deviceKeyPair: st.deviceKeyPair,
        activeSession: {
          ...st.activeSession,
          accessCid: meta.access?.cid ?? null,
        },
        pendingSession: st.pendingSession,
      });
      this.coordinator?.broadcast({
        type: 'METADATA_UPDATED',
        sid: meta.sid,
        gen: meta.generation,
        state: meta.state,
      });
      return meta;
    };

    return this.coordinator ? this.coordinator.withLock('renew', run) : run();
  }

  async hasspRecoverOrUnlock(
    workspaceId: string,
    kind: 'recovery' | 'unlock',
    onStage?: (stage: string) => void,
  ): Promise<HasspSessionMetadataDto> {
    const run = async () => {
      onStage?.('Generating fresh generation P-256 session key...');
      const st = await this.keyStore.getState(this.origin, workspaceId);
      if (!st?.deviceKeyPair || !st.activeSession) {
        throw new HasspApiError({
          status: 401,
          code: 'PROOF_REQUIRED',
          message: 'Browser device key missing; sign in again',
        });
      }
      const newSessionKey = await generateNonExportableP256KeyPair();
      await this.keyStore.putState(this.origin, workspaceId, {
        ...st,
        pendingSession: newSessionKey,
      });

      const startPath =
        kind === 'recovery' ? '/api/v1/hassp/recovery/start' : '/api/v1/hassp/unlock/start';
      const completePath =
        kind === 'recovery' ? '/api/v1/hassp/recovery/complete' : '/api/v1/hassp/unlock/complete';

      const startRes = await this.signedRequest<{
        message: OperationChallengeMessage;
        webauthn: { kind: 'authentication'; options: PublicKeyCredentialRequestOptionsJSON };
      }>(workspaceId, startPath, {
        method: 'POST',
        purpose: kind === 'recovery' ? 'RECOVER_START' : 'UNLOCK_START',
        keyRole: 'device',
        credRole: 'recovery',
        body: { newSessionPublicKey: newSessionKey.jwk },
      });

      onStage?.('Waiting for authenticator user verification...');
      const webauthnResponse = await startAuthentication({
        optionsJSON: startRes.webauthn.options,
      });

      onStage?.('Completing atomic server rotation...');
      const msgBytes = buildOperationChallengeBytes(startRes.message);
      const devSig = base64urlEncode(
        await signP256P1363(st.deviceKeyPair.privateKey, msgBytes),
      );
      const newSessSig = base64urlEncode(
        await signP256P1363(newSessionKey.privateKey, msgBytes),
      );

      const meta = await this.signedRequest<HasspSessionMetadataDto>(workspaceId, completePath, {
        method: 'POST',
        purpose: kind === 'recovery' ? 'RECOVER_COMPLETE' : 'UNLOCK_COMPLETE',
        keyRole: 'device',
        credRole: 'recovery',
        body: {
          challengeId: startRes.message.challengeId,
          challenge: startRes.message.challenge,
          deviceSignature: devSig,
          newSessionSignature: newSessSig,
          webauthnResponse,
        },
      });

      // Only after server commit succeeds: activate new key and drop old generation key
      const updated: Omit<StoredWorkspaceClientState, 'id' | 'updatedAt'> = {
        deviceKeyPair: st.deviceKeyPair,
        activeSession: {
          sid: meta.sid,
          gen: meta.generation,
          accessCid: meta.access?.cid ?? null,
          recoveryCid: meta.recovery.cid,
          keyBundle: newSessionKey,
        },
        pendingSession: undefined,
      };
      await this.keyStore.putState(this.origin, workspaceId, updated);
      this.coordinator?.broadcast({
        type: 'METADATA_UPDATED',
        sid: meta.sid,
        gen: meta.generation,
        state: meta.state,
      });
      return meta;
    };

    return this.coordinator ? this.coordinator.withLock('recovery', run) : run();
  }

  async hasspStepUp(
    workspaceId: string,
    intentId: string,
    onStage?: (stage: string) => void,
  ): Promise<{ session: HasspSessionMetadataDto; intentId: string; grantExpiresAt: string }> {
    onStage?.('Generating fresh session key for step-up...');
    const st = await this.keyStore.getState(this.origin, workspaceId);
    if (!st?.deviceKeyPair || !st.activeSession) {
      throw new HasspApiError({
        status: 401,
        code: 'PROOF_REQUIRED',
        message: 'Browser keys missing; sign in again',
      });
    }
    const newSessionKey = await generateNonExportableP256KeyPair();
    await this.keyStore.putState(this.origin, workspaceId, {
      ...st,
      pendingSession: newSessionKey,
    });

    const startRes = await this.signedRequest<{
      message: OperationChallengeMessage;
      webauthn: { kind: 'authentication'; options: PublicKeyCredentialRequestOptionsJSON };
    }>(workspaceId, '/api/v1/hassp/step-up/start', {
      method: 'POST',
      purpose: 'STEP_UP_START',
      keyRole: 'session',
      credRole: 'access',
      body: { intentId, newSessionPublicKey: newSessionKey.jwk },
    });

    onStage?.('Waiting for authenticator user verification...');
    const webauthnResponse = await startAuthentication({
      optionsJSON: startRes.webauthn.options,
    });

    onStage?.('Rotating credentials & binding transfer grant...');
    const msgBytes = buildOperationChallengeBytes(startRes.message);
    const devSig = base64urlEncode(await signP256P1363(st.deviceKeyPair.privateKey, msgBytes));
    const newSessSig = base64urlEncode(await signP256P1363(newSessionKey.privateKey, msgBytes));

    const completeRes = await this.signedRequest<{
      session: HasspSessionMetadataDto;
      intentId: string;
      grantExpiresAt: string;
    }>(workspaceId, '/api/v1/hassp/step-up/complete', {
      method: 'POST',
      purpose: 'STEP_UP_COMPLETE',
      keyRole: 'session',
      credRole: 'access',
      body: {
        challengeId: startRes.message.challengeId,
        challenge: startRes.message.challenge,
        deviceSignature: devSig,
        newSessionSignature: newSessSig,
        webauthnResponse,
      },
    });

    await this.keyStore.putState(this.origin, workspaceId, {
      deviceKeyPair: st.deviceKeyPair,
      activeSession: {
        sid: completeRes.session.sid,
        gen: completeRes.session.generation,
        accessCid: completeRes.session.access?.cid ?? null,
        recoveryCid: completeRes.session.recovery.cid,
        keyBundle: newSessionKey,
      },
      pendingSession: undefined,
    });
    this.coordinator?.broadcast({
      type: 'METADATA_UPDATED',
      sid: completeRes.session.sid,
      gen: completeRes.session.generation,
      state: completeRes.session.state,
    });
    return completeRes;
  }

  async hasspLogout(workspaceId: string): Promise<{ loggedOut: boolean; serverRevoked: boolean }> {
    let result: { loggedOut: boolean; serverRevoked: boolean };
    try {
      const st = await this.keyStore.getState(this.origin, workspaceId);
      if (st?.deviceKeyPair && st.activeSession) {
        result = await this.signedRequest<{ loggedOut: boolean; serverRevoked: boolean }>(
          workspaceId,
          '/api/v1/hassp/session/logout',
          {
            method: 'POST',
            purpose: 'CONTROL',
            keyRole: 'device',
            credRole: 'recovery',
            body: {},
          },
        );
      } else {
        result = await this.requestJson('/api/v1/hassp/session/logout', {
          method: 'POST',
          body: {},
        });
      }
    } finally {
      const st = await this.keyStore.getState(this.origin, workspaceId);
      // Retain device key in IndexedDB for future logins on this browser instance, clear session key
      await this.keyStore.putState(this.origin, workspaceId, {
        deviceKeyPair: st?.deviceKeyPair,
        activeSession: undefined,
        pendingSession: undefined,
      });
      this.coordinator?.broadcast({ type: 'SESSION_ENDED', reason: 'LOGOUT' });
    }
    return result;
  }

  // --- Banking (both modes, safe GET renewal retry only) ---

  private async hasspBankGetWithRenewalRetry<T>(
    workspaceId: string,
    target: string,
  ): Promise<T> {
    try {
      return await this.signedRequest<T>(workspaceId, target, {
        method: 'GET',
        purpose: 'ACCESS',
        keyRole: 'session',
        credRole: 'access',
      });
    } catch (err) {
      if (err instanceof HasspApiError && err.code === 'CREDENTIAL_EXPIRED') {
        await this.hasspRenew(workspaceId);
        // At most one safe GET retry with fresh rid
        return await this.signedRequest<T>(workspaceId, target, {
          method: 'GET',
          purpose: 'ACCESS',
          keyRole: 'session',
          credRole: 'access',
        });
      }
      throw err;
    }
  }

  async getAccount(
    mode: 'traditional' | 'hassp',
    workspaceId: string,
  ): Promise<{
    accountNumber: string;
    balance: string;
    currency: string;
    displayName: string;
    mode: 'traditional' | 'hassp';
  }> {
    const path = `/api/v1/banking/${mode}/account`;
    if (mode === 'traditional') {
      return this.requestJson(path);
    }
    return this.hasspBankGetWithRenewalRetry(workspaceId, path);
  }

  async getTransactions(
    mode: 'traditional' | 'hassp',
    workspaceId: string,
    limit = 20,
    cursor?: string,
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
    const qs = new URLSearchParams({ limit: String(limit) });
    if (cursor) qs.set('cursor', cursor);
    const path = `/api/v1/banking/${mode}/transactions?${qs.toString()}`;
    if (mode === 'traditional') {
      return this.requestJson(path);
    }
    return this.hasspBankGetWithRenewalRetry(workspaceId, path);
  }

  async prepareTransfer(
    mode: 'traditional' | 'hassp',
    workspaceId: string,
    input: { destinationCode: string; amount: string; idempotencyKey: string },
  ): Promise<{
    intentId: string;
    amount: string;
    currency: string;
    destinationCode: string;
    destinationLabel: string;
    expiresAt: string;
    stepUpRequired: true;
  }> {
    const path = `/api/v1/banking/${mode}/transfer/prepare`;
    if (mode === 'traditional') {
      return this.requestJson(path, { method: 'POST', body: input });
    }
    return this.signedRequest(workspaceId, path, {
      method: 'POST',
      purpose: 'ACCESS',
      keyRole: 'session',
      credRole: 'access',
      body: input,
    });
  }

  async confirmTransfer(
    mode: 'traditional' | 'hassp',
    workspaceId: string,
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
    const path = `/api/v1/banking/${mode}/transfer/confirm`;
    if (mode === 'traditional') {
      return this.requestJson(path, { method: 'POST', body: { intentId } });
    }
    return this.signedRequest(workspaceId, path, {
      method: 'POST',
      purpose: 'ACCESS',
      keyRole: 'session',
      credRole: 'access',
      body: { intentId },
    });
  }

  // --- Controller Monitoring & Lab ---

  async getMonitorSnapshot(): Promise<MonitorSnapshotDto> {
    return this.requestJson('/api/v1/monitor/session');
  }

  async getMonitorMetrics(): Promise<{
    requestsByMode: Array<{
      mode: string;
      sampleCount: number;
      deniedCount: number;
      p50Ms: number | null;
      p95Ms: number | null;
    }>;
    rotationsByReason: Array<{ reason: string; count: number }>;
  }> {
    return this.requestJson('/api/v1/monitor/metrics');
  }

  async runLabScenario(scenarioId: LabScenarioId): Promise<LabTestResultDto> {
    return this.requestJson('/api/v1/demo/tests/run', {
      method: 'POST',
      body: { scenarioId },
    });
  }
}
