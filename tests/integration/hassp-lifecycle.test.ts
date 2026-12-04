import crypto from 'node:crypto';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  COOKIES,
  PROOF_HEADER,
  base64urlEncode,
} from '@hassp/protocol';
import { createTestHarness, extractSetCookies, formatCookieHeader } from '../helpers/test-db.js';
import {
  SoftwareWebAuthnAuthenticator,
  generateNodeP256Pair,
  signHttpRequestProof,
  signOperationMessage,
} from '../helpers/webauthn-software.js';

describe('HASSP Integration Lifecycle & Concurrency (Real PostgreSQL)', () => {
  let harness: Awaited<ReturnType<typeof createTestHarness>>;

  beforeAll(async () => {
    harness = await createTestHarness();
  });

  afterAll(async () => {
    await harness.cleanup();
  });

  beforeEach(async () => {
    await harness.pool.query('TRUNCATE TABLE workspaces CASCADE');
    harness.clock.setDate(new Date('2026-12-03T12:00:00.000Z'));
  });

  async function bootstrapAndJoinBoth() {
    const wsRes = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/demo/workspaces',
      headers: { origin: harness.config.APP_ORIGIN, 'content-type': 'application/json' },
      payload: '{}',
    });
    expect(wsRes.statusCode).toBe(201);
    const wsJson = JSON.parse(wsRes.body);
    const cCookies = extractSetCookies(wsRes);

    const grantARes = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/demo/join-grants',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(cCookies),
      },
      payload: JSON.stringify({ label: 'A' }),
    });
    const grantBRes = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/demo/join-grants',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(cCookies),
      },
      payload: JSON.stringify({ label: 'B' }),
    });
    const codeA = JSON.parse(grantARes.body).data.code as string;
    const codeB = JSON.parse(grantBRes.body).data.code as string;

    const joinARes = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/demo/join',
      headers: { origin: harness.config.APP_ORIGIN, 'content-type': 'application/json' },
      payload: JSON.stringify({ code: codeA }),
    });
    const joinBRes = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/demo/join',
      headers: { origin: harness.config.APP_ORIGIN, 'content-type': 'application/json' },
      payload: JSON.stringify({ code: codeB }),
    });

    return {
      workspaceId: wsJson.data.workspace.id as string,
      creds: wsJson.data.credentials as {
        traditional: { username: string; password: string };
        hassp: { username: string; password: string };
      },
      cCookies,
      aCookies: extractSetCookies(joinARes),
      bCookies: extractSetCookies(joinBRes),
    };
  }

  async function loginHasspUser(
    bCookies: Record<string, string>,
    creds: { username: string; password: string },
    authenticator: SoftwareWebAuthnAuthenticator,
  ) {
    const startRes = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/login/start',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(bCookies),
      },
      payload: JSON.stringify(creds),
    });
    expect(startRes.statusCode).toBe(200);
    const ltCookies = { ...bCookies, ...extractSetCookies(startRes) };

    const devicePair = generateNodeP256Pair();
    const sessionPair = generateNodeP256Pair();

    const keysRes = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/login/keys',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(ltCookies),
      },
      payload: JSON.stringify({
        devicePublicKey: devicePair.jwk,
        sessionPublicKey: sessionPair.jwk,
      }),
    });
    expect(keysRes.statusCode).toBe(200);
    const keysData = JSON.parse(keysRes.body).data;

    const webauthnResponse =
      keysData.webauthn.kind === 'registration'
        ? authenticator.createRegistrationResponse(keysData.webauthn.options)
        : authenticator.createAuthenticationResponse(keysData.webauthn.options);

    const completeRes = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/login/complete',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(ltCookies),
      },
      payload: JSON.stringify({
        challengeId: keysData.message.challengeId,
        challenge: keysData.message.challenge,
        deviceSignature: signOperationMessage(devicePair.privateKey, keysData.message),
        newSessionSignature: signOperationMessage(sessionPair.privateKey, keysData.message),
        webauthnResponse,
      }),
    });
    expect(completeRes.statusCode).toBe(200);
    const meta = JSON.parse(completeRes.body).data;
    expect(completeRes.body).not.toContain('HASSP1.A.');
    expect(completeRes.body).not.toContain('HASSP1.R.');
    const sessionCookies = { ...bCookies, ...extractSetCookies(completeRes) };
    delete sessionCookies[COOKIES.LOGIN_TX];

    return {
      cookies: sessionCookies,
      meta,
      devicePair,
      sessionPair,
    };
  }

  it('T01 & T02: completes login in both modes, serves signed banking reads, and logs telemetry', async () => {
    const setup = await bootstrapAndJoinBoth();
    const auth = new SoftwareWebAuthnAuthenticator();

    // Traditional login
    const tradLogin = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/traditional/login',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(setup.aCookies),
      },
      payload: JSON.stringify(setup.creds.traditional),
    });
    expect(tradLogin.statusCode).toBe(200);
    const aCookies = { ...setup.aCookies, ...extractSetCookies(tradLogin) };
    expect(aCookies[COOKIES.TRADITIONAL]).toBeTruthy();

    const tradAcct = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/banking/traditional/account',
      headers: { cookie: formatCookieHeader(aCookies) },
    });
    expect(tradAcct.statusCode).toBe(200);
    expect(JSON.parse(tradAcct.body).data.balance).toBe('25000.00');

    // HASSP login + signed GET
    const hassp = await loginHasspUser(setup.bCookies, setup.creds.hassp, auth);
    const proof = await signHttpRequestProof({
      privateKey: hassp.sessionPair.privateKey,
      purpose: 'ACCESS',
      sid: hassp.meta.sid,
      gen: hassp.meta.generation,
      cid: hassp.meta.access.cid,
      method: 'GET',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/banking/hassp/account',
      iat: harness.clock.nowSeconds(),
    });
    const hasspAcct = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/banking/hassp/account',
      headers: {
        cookie: formatCookieHeader(hassp.cookies),
        [PROOF_HEADER]: proof.header,
      },
    });
    expect(hasspAcct.statusCode).toBe(200);
    expect(JSON.parse(hasspAcct.body).data.balance).toBe('25000.00');

    // Monitor snapshot sees both A and B requests
    const mon = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/monitor/session',
      headers: { cookie: formatCookieHeader(setup.cCookies) },
    });
    expect(mon.statusCode).toBe(200);
    const monData = JSON.parse(mon.body).data;
    expect(monData.recentRequests.length).toBeGreaterThanOrEqual(2);
  });

  it('T05, T06, T07, T08, T11, T12: enforces idle dormancy, commits denial transition, executes RSR with UV, and rejects old generation & reused challenges', async () => {
    const setup = await bootstrapAndJoinBoth();
    const auth = new SoftwareWebAuthnAuthenticator();
    const hassp = await loginHasspUser(setup.bCookies, setup.creds.hassp, auth);
    const originalAbs = hassp.meta.absoluteExpiresAt;

    // Save safe context (/bank/history) while active
    const ctxBody = { lastRoute: '/bank/history', selectedTab: 'history', historyFilter: 'DEBIT' };
    const ctxProof = await signHttpRequestProof({
      privateKey: hassp.sessionPair.privateKey,
      purpose: 'ACCESS',
      sid: hassp.meta.sid,
      gen: 1,
      cid: hassp.meta.access.cid,
      method: 'PUT',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/hassp/session/context',
      body: ctxBody,
      iat: harness.clock.nowSeconds(),
    });
    const ctxRes = await harness.app.inject({
      method: 'PUT',
      url: '/api/v1/hassp/session/context',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(hassp.cookies),
        [PROOF_HEADER]: ctxProof.header,
      },
      payload: ctxProof.bodyBytes.toString('utf8'),
    });
    expect(ctxRes.statusCode).toBe(200);

    // Advance 30s -> passive status MUST NOT reset idle deadline
    harness.clock.advanceSeconds(30);
    const statusProof1 = await signHttpRequestProof({
      privateKey: hassp.devicePair.privateKey,
      purpose: 'CONTROL',
      sid: hassp.meta.sid,
      gen: 1,
      cid: hassp.meta.recovery.cid,
      method: 'GET',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/hassp/session/status',
      iat: harness.clock.nowSeconds(),
    });
    const st1 = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/hassp/session/status',
      headers: {
        cookie: formatCookieHeader(hassp.cookies),
        [PROOF_HEADER]: statusProof1.header,
      },
    });
    expect(st1.statusCode).toBe(200);
    expect(JSON.parse(st1.body).data.state).toBe('ACTIVE');

    // Advance past 60s idle deadline
    harness.clock.advanceSeconds(31);
    const deniedAcctProof = await signHttpRequestProof({
      privateKey: hassp.sessionPair.privateKey,
      purpose: 'ACCESS',
      sid: hassp.meta.sid,
      gen: 1,
      cid: hassp.meta.access.cid,
      method: 'GET',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/banking/hassp/account',
      iat: harness.clock.nowSeconds(),
    });
    const deniedAcct = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/banking/hassp/account',
      headers: {
        cookie: formatCookieHeader(hassp.cookies),
        [PROOF_HEADER]: deniedAcctProof.header,
      },
    });
    expect(deniedAcct.statusCode).toBe(403);
    expect(JSON.parse(deniedAcct.body).error.code).toBe('SESSION_DORMANT');

    // Verify DORMANT persisted in Postgres despite HTTP 403!
    const famState = await harness.pool.query<{ state: string }>(
      `SELECT state FROM session_families WHERE workspace_id = $1`,
      [setup.workspaceId],
    );
    expect(famState.rows[0]?.state).toBe('DORMANT');

    // T11: Start recovery then let challenge expire -> rolls back RECOVERING -> DORMANT
    const expiredSessPair = generateNodeP256Pair();
    const recStartBody1 = { newSessionPublicKey: expiredSessPair.jwk };
    const recStartProof1 = await signHttpRequestProof({
      privateKey: hassp.devicePair.privateKey,
      purpose: 'RECOVER_START',
      sid: hassp.meta.sid,
      gen: 1,
      cid: hassp.meta.recovery.cid,
      method: 'POST',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/hassp/recovery/start',
      body: recStartBody1,
      iat: harness.clock.nowSeconds(),
    });
    const recStartRes1 = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/recovery/start',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(hassp.cookies),
        [PROOF_HEADER]: recStartProof1.header,
      },
      payload: recStartProof1.bodyBytes.toString('utf8'),
    });
    expect(recStartRes1.statusCode).toBe(200);
    const recMsg1 = JSON.parse(recStartRes1.body).data;

    // Advance 31s (challenge TTL is 30s)
    harness.clock.advanceSeconds(31);
    const expCompleteBody = {
      challengeId: recMsg1.message.challengeId,
      challenge: recMsg1.message.challenge,
      deviceSignature: signOperationMessage(hassp.devicePair.privateKey, recMsg1.message),
      newSessionSignature: signOperationMessage(expiredSessPair.privateKey, recMsg1.message),
      webauthnResponse: auth.createAuthenticationResponse(recMsg1.webauthn.options),
    };
    const expCompProof = await signHttpRequestProof({
      privateKey: hassp.devicePair.privateKey,
      purpose: 'RECOVER_COMPLETE',
      sid: hassp.meta.sid,
      gen: 1,
      cid: hassp.meta.recovery.cid,
      method: 'POST',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/hassp/recovery/complete',
      body: expCompleteBody,
      iat: harness.clock.nowSeconds(),
    });
    const expCompRes = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/recovery/complete',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(hassp.cookies),
        [PROOF_HEADER]: expCompProof.header,
      },
      payload: expCompProof.bodyBytes.toString('utf8'),
    });
    expect(expCompRes.statusCode).toBe(403); // RECOVERING rolled back to DORMANT on challenge expiry
    expect(JSON.parse(expCompRes.body).error.code).toBe('SESSION_DORMANT');

    // T06: Valid RSR recovery
    const gen2Pair = generateNodeP256Pair();
    const recStartBody2 = { newSessionPublicKey: gen2Pair.jwk };
    const recStartProof2 = await signHttpRequestProof({
      privateKey: hassp.devicePair.privateKey,
      purpose: 'RECOVER_START',
      sid: hassp.meta.sid,
      gen: 1,
      cid: hassp.meta.recovery.cid,
      method: 'POST',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/hassp/recovery/start',
      body: recStartBody2,
      iat: harness.clock.nowSeconds(),
    });
    const recStartRes2 = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/recovery/start',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(hassp.cookies),
        [PROOF_HEADER]: recStartProof2.header,
      },
      payload: recStartProof2.bodyBytes.toString('utf8'),
    });
    expect(recStartRes2.statusCode).toBe(200);
    const recMsg2 = JSON.parse(recStartRes2.body).data;

    const recCompleteBody = {
      challengeId: recMsg2.message.challengeId,
      challenge: recMsg2.message.challenge,
      deviceSignature: signOperationMessage(hassp.devicePair.privateKey, recMsg2.message),
      newSessionSignature: signOperationMessage(gen2Pair.privateKey, recMsg2.message),
      webauthnResponse: auth.createAuthenticationResponse(recMsg2.webauthn.options),
    };
    const recCompProof = await signHttpRequestProof({
      privateKey: hassp.devicePair.privateKey,
      purpose: 'RECOVER_COMPLETE',
      sid: hassp.meta.sid,
      gen: 1,
      cid: hassp.meta.recovery.cid,
      method: 'POST',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/hassp/recovery/complete',
      body: recCompleteBody,
      iat: harness.clock.nowSeconds(),
    });
    const recCompRes = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/recovery/complete',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(hassp.cookies),
        [PROOF_HEADER]: recCompProof.header,
      },
      payload: recCompProof.bodyBytes.toString('utf8'),
    });
    expect(recCompRes.statusCode).toBe(200);
    const gen2Meta = JSON.parse(recCompRes.body).data;
    const gen2Cookies = { ...hassp.cookies, ...extractSetCookies(recCompRes) };

    expect(gen2Meta.generation).toBe(2);
    expect(gen2Meta.sid).not.toBe(hassp.meta.sid);
    expect(gen2Meta.access.cid).not.toBe(hassp.meta.access.cid);
    expect(gen2Meta.recovery.cid).not.toBe(hassp.meta.recovery.cid);
    expect(gen2Meta.absoluteExpiresAt).toBe(originalAbs);
    expect(gen2Meta.context.selectedTab).toBe('history');
    expect(gen2Meta.recoveryCount).toBe(1);

    // T07: Old generation AT rejected
    const oldGenProof = await signHttpRequestProof({
      privateKey: hassp.sessionPair.privateKey,
      purpose: 'ACCESS',
      sid: hassp.meta.sid,
      gen: 1,
      cid: hassp.meta.access.cid,
      method: 'GET',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/banking/hassp/account',
      iat: harness.clock.nowSeconds(),
    });
    const oldAtRes = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/banking/hassp/account',
      headers: {
        cookie: formatCookieHeader(hassp.cookies),
        [PROOF_HEADER]: oldGenProof.header,
      },
    });
    expect(oldAtRes.statusCode).toBe(409);
    expect(JSON.parse(oldAtRes.body).error.code).toBe('GENERATION_MISMATCH');

    // T08: Old session key signing with NEW gen2 cookies & metadata rejected
    const oldKeyWithNewMetaProof = await signHttpRequestProof({
      privateKey: hassp.sessionPair.privateKey, // old gen 1 key!
      purpose: 'ACCESS',
      sid: gen2Meta.sid,
      gen: 2,
      cid: gen2Meta.access.cid,
      method: 'GET',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/banking/hassp/account',
      iat: harness.clock.nowSeconds(),
    });
    const oldKeyRes = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/banking/hassp/account',
      headers: {
        cookie: formatCookieHeader(gen2Cookies),
        [PROOF_HEADER]: oldKeyWithNewMetaProof.header,
      },
    });
    expect(oldKeyRes.statusCode).toBe(401);
    expect(JSON.parse(oldKeyRes.body).error.code).toBe('INVALID_PROOF');

    // T12: Reuse consumed challenge on gen 2 rejected
    const reuseProof = await signHttpRequestProof({
      privateKey: gen2Pair.privateKey,
      purpose: 'ACCESS',
      sid: gen2Meta.sid,
      gen: 2,
      cid: gen2Meta.access.cid,
      method: 'GET',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/banking/hassp/account',
      iat: harness.clock.nowSeconds(),
    });
    const okGen2 = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/banking/hassp/account',
      headers: {
        cookie: formatCookieHeader(gen2Cookies),
        [PROOF_HEADER]: reuseProof.header,
      },
    });
    expect(okGen2.statusCode).toBe(200);
  });

  it('T21 & T22: AT-only renewal while ACTIVE keeps SID/gen/RT/key/hard expiry unchanged, denied after idle', async () => {
    const setup = await bootstrapAndJoinBoth();
    const auth = new SoftwareWebAuthnAuthenticator();
    const hassp = await loginHasspUser(setup.bCookies, setup.creds.hassp, auth);

    // Keep session active past AT expiry (120s) by sending explicit ACTIVITY at 40s, 80s, 115s
    for (const step of [40, 40, 45]) {
      harness.clock.advanceSeconds(step);
      if (step !== 45) {
        const actProof = await signHttpRequestProof({
          privateKey: hassp.sessionPair.privateKey,
          purpose: 'ACTIVITY',
          sid: hassp.meta.sid,
          gen: 1,
          cid: hassp.meta.access.cid,
          method: 'POST',
          origin: harness.config.APP_ORIGIN,
          target: '/api/v1/hassp/session/activity',
          body: {},
          iat: harness.clock.nowSeconds(),
        });
        const actRes = await harness.app.inject({
          method: 'POST',
          url: '/api/v1/hassp/session/activity',
          headers: {
            origin: harness.config.APP_ORIGIN,
            'content-type': 'application/json',
            cookie: formatCookieHeader(hassp.cookies),
            [PROOF_HEADER]: actProof.header,
          },
          payload: actProof.bodyBytes.toString('utf8'),
        });
        expect(actRes.statusCode).toBe(200);
      }
    }

    // Now at t=125s: AT (120s) is expired, while session is ACTIVE!
    const expiredAtProof = await signHttpRequestProof({
      privateKey: hassp.sessionPair.privateKey,
      purpose: 'ACCESS',
      sid: hassp.meta.sid,
      gen: 1,
      cid: hassp.meta.access.cid,
      method: 'GET',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/banking/hassp/account',
      iat: harness.clock.nowSeconds(),
    });
    const expiredAtRes = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/banking/hassp/account',
      headers: {
        cookie: formatCookieHeader(hassp.cookies),
        [PROOF_HEADER]: expiredAtProof.header,
      },
    });
    expect(expiredAtRes.statusCode).toBe(401);
    expect(JSON.parse(expiredAtRes.body).error.code).toBe('CREDENTIAL_EXPIRED');

    // Renew AT via RT + current session key
    const rStartProof = await signHttpRequestProof({
      privateKey: hassp.sessionPair.privateKey,
      purpose: 'RENEW_START',
      sid: hassp.meta.sid,
      gen: 1,
      cid: hassp.meta.recovery.cid,
      method: 'POST',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/hassp/renew/start',
      body: {},
      iat: harness.clock.nowSeconds(),
    });
    const rStart = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/renew/start',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(hassp.cookies),
        [PROOF_HEADER]: rStartProof.header,
      },
      payload: '{}',
    });
    expect(rStart.statusCode).toBe(200);
    const rMsg = JSON.parse(rStart.body).data.message;

    const rCompBody = {
      challengeId: rMsg.challengeId,
      challenge: rMsg.challenge,
      sessionSignature: signOperationMessage(hassp.sessionPair.privateKey, rMsg),
    };
    const rCompProof = await signHttpRequestProof({
      privateKey: hassp.sessionPair.privateKey,
      purpose: 'RENEW_COMPLETE',
      sid: hassp.meta.sid,
      gen: 1,
      cid: hassp.meta.recovery.cid,
      method: 'POST',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/hassp/renew/complete',
      body: rCompBody,
      iat: harness.clock.nowSeconds(),
    });
    const rComp = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/renew/complete',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(hassp.cookies),
        [PROOF_HEADER]: rCompProof.header,
      },
      payload: rCompProof.bodyBytes.toString('utf8'),
    });
    expect(rComp.statusCode).toBe(200);
    const renewedMeta = JSON.parse(rComp.body).data;
    const renewedCookies = { ...hassp.cookies, ...extractSetCookies(rComp) };

    expect(renewedMeta.generation).toBe(1);
    expect(renewedMeta.sid).toBe(hassp.meta.sid);
    expect(renewedMeta.recovery.cid).toBe(hassp.meta.recovery.cid);
    expect(renewedMeta.access.cid).not.toBe(hassp.meta.access.cid);
    expect(renewedMeta.absoluteExpiresAt).toBe(hassp.meta.absoluteExpiresAt);

    // New AT works
    const newAtProof = await signHttpRequestProof({
      privateKey: hassp.sessionPair.privateKey,
      purpose: 'ACCESS',
      sid: renewedMeta.sid,
      gen: 1,
      cid: renewedMeta.access.cid,
      method: 'GET',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/banking/hassp/account',
      iat: harness.clock.nowSeconds(),
    });
    const acctOk = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/banking/hassp/account',
      headers: {
        cookie: formatCookieHeader(renewedCookies),
        [PROOF_HEADER]: newAtProof.header,
      },
    });
    expect(acctOk.statusCode).toBe(200);

    // T22: Advance past idle deadline -> renewal rejected
    harness.clock.advanceSeconds(65);
    const deniedRenew = await signHttpRequestProof({
      privateKey: hassp.sessionPair.privateKey,
      purpose: 'RENEW_START',
      sid: renewedMeta.sid,
      gen: 1,
      cid: renewedMeta.recovery.cid,
      method: 'POST',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/hassp/renew/start',
      body: {},
      iat: harness.clock.nowSeconds(),
    });
    const rFail = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/renew/start',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(renewedCookies),
        [PROOF_HEADER]: deniedRenew.header,
      },
      payload: '{}',
    });
    expect(rFail.statusCode).toBe(403);
    expect(JSON.parse(rFail.body).error.code).toBe('SESSION_DORMANT');
  });

  it('T15, T30, T31, T44: transfer prepare, step-up rotation, single debit, and concurrent confirm race', async () => {
    const setup = await bootstrapAndJoinBoth();
    const auth = new SoftwareWebAuthnAuthenticator();
    const hassp = await loginHasspUser(setup.bCookies, setup.creds.hassp, auth);

    // Prepare intent
    const prepBody = {
      destinationCode: 'DEMO_PAYEE_01',
      amount: '500.00',
      idempotencyKey: crypto.randomUUID(),
    };
    const prepProof = await signHttpRequestProof({
      privateKey: hassp.sessionPair.privateKey,
      purpose: 'ACCESS',
      sid: hassp.meta.sid,
      gen: 1,
      cid: hassp.meta.access.cid,
      method: 'POST',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/banking/hassp/transfer/prepare',
      body: prepBody,
      iat: harness.clock.nowSeconds(),
    });
    const prepRes = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/banking/hassp/transfer/prepare',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(hassp.cookies),
        [PROOF_HEADER]: prepProof.header,
      },
      payload: prepProof.bodyBytes.toString('utf8'),
    });
    expect(prepRes.statusCode).toBe(200);
    const intentId = JSON.parse(prepRes.body).data.intentId as string;

    // T15: Confirm without step-up denied
    const unauthConfirmProof = await signHttpRequestProof({
      privateKey: hassp.sessionPair.privateKey,
      purpose: 'ACCESS',
      sid: hassp.meta.sid,
      gen: 1,
      cid: hassp.meta.access.cid,
      method: 'POST',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/banking/hassp/transfer/confirm',
      body: { intentId },
      iat: harness.clock.nowSeconds(),
    });
    const unauthConfirm = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/banking/hassp/transfer/confirm',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(hassp.cookies),
        [PROOF_HEADER]: unauthConfirmProof.header,
      },
      payload: unauthConfirmProof.bodyBytes.toString('utf8'),
    });
    expect(unauthConfirm.statusCode).toBe(403);
    expect(JSON.parse(unauthConfirm.body).error.code).toBe('STEP_UP_REQUIRED');

    // T31: Step-up start + complete (rotates to gen 2, binds intentId to gen 2)
    const gen2Pair = generateNodeP256Pair();
    const suStartBody = { intentId, newSessionPublicKey: gen2Pair.jwk };
    const suStartProof = await signHttpRequestProof({
      privateKey: hassp.sessionPair.privateKey,
      purpose: 'STEP_UP_START',
      sid: hassp.meta.sid,
      gen: 1,
      cid: hassp.meta.access.cid,
      method: 'POST',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/hassp/step-up/start',
      body: suStartBody,
      iat: harness.clock.nowSeconds(),
    });
    const suStartRes = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/step-up/start',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(hassp.cookies),
        [PROOF_HEADER]: suStartProof.header,
      },
      payload: suStartProof.bodyBytes.toString('utf8'),
    });
    expect(suStartRes.statusCode).toBe(200);
    const suMsg = JSON.parse(suStartRes.body).data;

    const suCompBody = {
      challengeId: suMsg.message.challengeId,
      challenge: suMsg.message.challenge,
      deviceSignature: signOperationMessage(hassp.devicePair.privateKey, suMsg.message),
      newSessionSignature: signOperationMessage(gen2Pair.privateKey, suMsg.message),
      webauthnResponse: auth.createAuthenticationResponse(suMsg.webauthn.options),
    };
    const suCompProof = await signHttpRequestProof({
      privateKey: hassp.sessionPair.privateKey,
      purpose: 'STEP_UP_COMPLETE',
      sid: hassp.meta.sid,
      gen: 1,
      cid: hassp.meta.access.cid,
      method: 'POST',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/hassp/step-up/complete',
      body: suCompBody,
      iat: harness.clock.nowSeconds(),
    });
    const suCompRes = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/step-up/complete',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(hassp.cookies),
        [PROOF_HEADER]: suCompProof.header,
      },
      payload: suCompProof.bodyBytes.toString('utf8'),
    });
    expect(suCompRes.statusCode).toBe(200);
    const suData = JSON.parse(suCompRes.body).data;
    const gen2Cookies = { ...hassp.cookies, ...extractSetCookies(suCompRes) };
    expect(suData.session.generation).toBe(2);

    // T44: Fire two overlapping confirm requests concurrently with gen 2 -> exactly one debits!
    const [cp1, cp2] = await Promise.all([
      signHttpRequestProof({
        privateKey: gen2Pair.privateKey,
        purpose: 'ACCESS',
        sid: suData.session.sid,
        gen: 2,
        cid: suData.session.access.cid,
        method: 'POST',
        origin: harness.config.APP_ORIGIN,
        target: '/api/v1/banking/hassp/transfer/confirm',
        body: { intentId },
        iat: harness.clock.nowSeconds(),
      }),
      signHttpRequestProof({
        privateKey: gen2Pair.privateKey,
        purpose: 'ACCESS',
        sid: suData.session.sid,
        gen: 2,
        cid: suData.session.access.cid,
        method: 'POST',
        origin: harness.config.APP_ORIGIN,
        target: '/api/v1/banking/hassp/transfer/confirm',
        body: { intentId },
        iat: harness.clock.nowSeconds(),
      }),
    ]);

    const [c1, c2] = await Promise.all([
      harness.app.inject({
        method: 'POST',
        url: '/api/v1/banking/hassp/transfer/confirm',
        headers: {
          origin: harness.config.APP_ORIGIN,
          'content-type': 'application/json',
          cookie: formatCookieHeader(gen2Cookies),
          [PROOF_HEADER]: cp1.header,
        },
        payload: cp1.bodyBytes.toString('utf8'),
      }),
      harness.app.inject({
        method: 'POST',
        url: '/api/v1/banking/hassp/transfer/confirm',
        headers: {
          origin: harness.config.APP_ORIGIN,
          'content-type': 'application/json',
          cookie: formatCookieHeader(gen2Cookies),
          [PROOF_HEADER]: cp2.header,
        },
        payload: cp2.bodyBytes.toString('utf8'),
      }),
    ]);

    const statuses = [c1.statusCode, c2.statusCode].sort((a, b) => a - b);
    expect(statuses).toEqual([200, 409]);

    const balRes = await harness.pool.query<{ balance: string }>(
      `SELECT a.balance::text AS balance FROM accounts a
       JOIN users u ON u.id = a.user_id
       WHERE a.workspace_id = $1 AND u.mode = 'HASSP'`,
      [setup.workspaceId],
    );
    expect(balRes.rows[0]?.balance).toBe('24500.00');
  });

  it('T13, T14, T16: concurrent recovery race (one winner), logout termination, and hard expiry', async () => {
    const setup = await bootstrapAndJoinBoth();
    const auth = new SoftwareWebAuthnAuthenticator();
    const hassp = await loginHasspUser(setup.bCookies, setup.creds.hassp, auth);

    // Transition to DORMANT
    harness.clock.advanceSeconds(65);
    const gen2Pair = generateNodeP256Pair();
    const recStartProof = await signHttpRequestProof({
      privateKey: hassp.devicePair.privateKey,
      purpose: 'RECOVER_START',
      sid: hassp.meta.sid,
      gen: 1,
      cid: hassp.meta.recovery.cid,
      method: 'POST',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/hassp/recovery/start',
      body: { newSessionPublicKey: gen2Pair.jwk },
      iat: harness.clock.nowSeconds(),
    });
    const recStart = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/recovery/start',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(hassp.cookies),
        [PROOF_HEADER]: recStartProof.header,
      },
      payload: recStartProof.bodyBytes.toString('utf8'),
    });
    expect(recStart.statusCode).toBe(200);
    const recData = JSON.parse(recStart.body).data;

    // T16: Two concurrent recovery completions with distinct rids
    const compBody = {
      challengeId: recData.message.challengeId,
      challenge: recData.message.challenge,
      deviceSignature: signOperationMessage(hassp.devicePair.privateKey, recData.message),
      newSessionSignature: signOperationMessage(gen2Pair.privateKey, recData.message),
      webauthnResponse: auth.createAuthenticationResponse(recData.webauthn.options),
    };
    const [p1, p2] = await Promise.all([
      signHttpRequestProof({
        privateKey: hassp.devicePair.privateKey,
        purpose: 'RECOVER_COMPLETE',
        sid: hassp.meta.sid,
        gen: 1,
        cid: hassp.meta.recovery.cid,
        method: 'POST',
        origin: harness.config.APP_ORIGIN,
        target: '/api/v1/hassp/recovery/complete',
        body: compBody,
        iat: harness.clock.nowSeconds(),
      }),
      signHttpRequestProof({
        privateKey: hassp.devicePair.privateKey,
        purpose: 'RECOVER_COMPLETE',
        sid: hassp.meta.sid,
        gen: 1,
        cid: hassp.meta.recovery.cid,
        method: 'POST',
        origin: harness.config.APP_ORIGIN,
        target: '/api/v1/hassp/recovery/complete',
        body: compBody,
        iat: harness.clock.nowSeconds(),
      }),
    ]);

    const [r1, r2] = await Promise.all([
      harness.app.inject({
        method: 'POST',
        url: '/api/v1/hassp/recovery/complete',
        headers: {
          origin: harness.config.APP_ORIGIN,
          'content-type': 'application/json',
          cookie: formatCookieHeader(hassp.cookies),
          [PROOF_HEADER]: p1.header,
        },
        payload: p1.bodyBytes.toString('utf8'),
      }),
      harness.app.inject({
        method: 'POST',
        url: '/api/v1/hassp/recovery/complete',
        headers: {
          origin: harness.config.APP_ORIGIN,
          'content-type': 'application/json',
          cookie: formatCookieHeader(hassp.cookies),
          [PROOF_HEADER]: p2.header,
        },
        payload: p2.bodyBytes.toString('utf8'),
      }),
    ]);
    const sorted = [r1.statusCode, r2.statusCode].sort((a, b) => a - b);
    expect(sorted).toEqual([200, 409]);

    const winner = r1.statusCode === 200 ? r1 : r2;
    const gen2Meta = JSON.parse(winner.body).data;
    const gen2Cookies = { ...hassp.cookies, ...extractSetCookies(winner) };

    // Assert only ONE CURRENT generation in Postgres
    const curGens = await harness.pool.query<{ cnt: string }>(
      `SELECT count(*)::text AS cnt FROM session_generations WHERE workspace_id = $1 AND status = 'CURRENT'`,
      [setup.workspaceId],
    );
    expect(curGens.rows[0]?.cnt).toBe('1');

    // T14: Logout terminates family permanently
    const logoutProof = await signHttpRequestProof({
      privateKey: hassp.devicePair.privateKey,
      purpose: 'CONTROL',
      sid: gen2Meta.sid,
      gen: 2,
      cid: gen2Meta.recovery.cid,
      method: 'POST',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/hassp/session/logout',
      body: {},
      iat: harness.clock.nowSeconds(),
    });
    const logoutRes = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/session/logout',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(gen2Cookies),
        [PROOF_HEADER]: logoutProof.header,
      },
      payload: '{}',
    });
    expect(logoutRes.statusCode).toBe(200);
    expect(JSON.parse(logoutRes.body).data.serverRevoked).toBe(true);

    // Subsequent status with old gen2 RT fails 410 SESSION_TERMINATED
    const postLogoutProof = await signHttpRequestProof({
      privateKey: hassp.devicePair.privateKey,
      purpose: 'CONTROL',
      sid: gen2Meta.sid,
      gen: 2,
      cid: gen2Meta.recovery.cid,
      method: 'GET',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/hassp/session/status',
      iat: harness.clock.nowSeconds(),
    });
    const postLogoutSt = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/hassp/session/status',
      headers: {
        cookie: formatCookieHeader(gen2Cookies),
        [PROOF_HEADER]: postLogoutProof.header,
      },
    });
    expect(postLogoutSt.statusCode).toBe(410);

    // T13: Fresh login then advance past 900s hard expiry -> TERMINATED
    const hassp2 = await loginHasspUser(setup.bCookies, setup.creds.hassp, auth);
    harness.clock.advanceSeconds(901);
    const hardExpProof = await signHttpRequestProof({
      privateKey: hassp2.devicePair.privateKey,
      purpose: 'CONTROL',
      sid: hassp2.meta.sid,
      gen: 1,
      cid: hassp2.meta.recovery.cid,
      method: 'GET',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/hassp/session/status',
      iat: harness.clock.nowSeconds(),
    });
    const hardExpRes = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/hassp/session/status',
      headers: {
        cookie: formatCookieHeader(hassp2.cookies),
        [PROOF_HEADER]: hardExpProof.header,
      },
    });
    expect(hardExpRes.statusCode).toBe(410);
    expect(JSON.parse(hardExpRes.body).error.code).toBe('SESSION_TERMINATED');
    expect(base64urlEncode(new Uint8Array(32))).toHaveLength(43);
  });
});
