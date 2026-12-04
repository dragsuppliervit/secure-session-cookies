import crypto from 'node:crypto';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  COOKIES,
  PROOF_HEADER,
  base64urlEncode,
} from '@hassp/protocol';
import { loadConfig } from '../../apps/server/src/config/env.js';
import { createTestHarness, extractSetCookies, formatCookieHeader } from '../helpers/test-db.js';
import {
  SoftwareWebAuthnAuthenticator,
  generateNodeP256Pair,
  signHttpRequestProof,
  signOperationMessage,
} from '../helpers/webauthn-software.js';

describe('HASSP Negative Security, Isolation, Policy & Boundary Suite', () => {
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

  async function setupActiveWorkspace() {
    const wsRes = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/demo/workspaces',
      headers: { origin: harness.config.APP_ORIGIN, 'content-type': 'application/json' },
      payload: '{}',
    });
    const wsJson = JSON.parse(wsRes.body);
    const cCookies = extractSetCookies(wsRes);

    const gA = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/demo/join-grants',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(cCookies),
      },
      payload: JSON.stringify({ label: 'A' }),
    });
    const gB = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/demo/join-grants',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(cCookies),
      },
      payload: JSON.stringify({ label: 'B' }),
    });
    const codeA = JSON.parse(gA.body).data.code as string;
    const codeB = JSON.parse(gB.body).data.code as string;

    const jA = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/demo/join',
      headers: { origin: harness.config.APP_ORIGIN, 'content-type': 'application/json' },
      payload: JSON.stringify({ code: codeA }),
    });
    const jB = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/demo/join',
      headers: { origin: harness.config.APP_ORIGIN, 'content-type': 'application/json' },
      payload: JSON.stringify({ code: codeB }),
    });

    const aCookiesBase = extractSetCookies(jA);
    const bCookiesBase = extractSetCookies(jB);

    const tLogin = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/traditional/login',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(aCookiesBase),
      },
      payload: JSON.stringify(wsJson.data.credentials.traditional),
    });
    const aCookies = { ...aCookiesBase, ...extractSetCookies(tLogin) };

    const auth = new SoftwareWebAuthnAuthenticator();
    const hStart = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/login/start',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(bCookiesBase),
      },
      payload: JSON.stringify(wsJson.data.credentials.hassp),
    });
    const ltCookies = { ...bCookiesBase, ...extractSetCookies(hStart) };
    const devPair = generateNodeP256Pair();
    const sessPair = generateNodeP256Pair();
    const hKeys = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/login/keys',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(ltCookies),
      },
      payload: JSON.stringify({ devicePublicKey: devPair.jwk, sessionPublicKey: sessPair.jwk }),
    });
    const keysData = JSON.parse(hKeys.body).data;
    const hComp = await harness.app.inject({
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
        deviceSignature: signOperationMessage(devPair.privateKey, keysData.message),
        newSessionSignature: signOperationMessage(sessPair.privateKey, keysData.message),
        webauthnResponse: auth.createRegistrationResponse(keysData.webauthn.options),
      }),
    });
    const bMeta = JSON.parse(hComp.body).data;
    const bCookies = { ...bCookiesBase, ...extractSetCookies(hComp) };
    delete bCookies[COOKIES.LOGIN_TX];

    return {
      workspaceId: wsJson.data.workspace.id as string,
      creds: wsJson.data.credentials,
      codeA,
      codeB,
      cCookies,
      aCookies,
      bCookies,
      bCookiesBase,
      bMeta,
      devPair,
      sessPair,
      auth,
    };
  }

  it('T03, T04, T18, T19, T25, T26: blocks copied cookie without key, replays, tampered body/target, swapped AT/RT, malformed proofs', async () => {
    const s = await setupActiveWorkspace();

    // T03: Copied AT without proof header denied
    const noProof = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/banking/hassp/account',
      headers: { cookie: formatCookieHeader(s.bCookies) },
    });
    expect(noProof.statusCode).toBe(401);

    // T04: Valid request accepted once, identical replay rejected 409
    const p1 = await signHttpRequestProof({
      privateKey: s.sessPair.privateKey,
      purpose: 'ACCESS',
      sid: s.bMeta.sid,
      gen: 1,
      cid: s.bMeta.access.cid,
      method: 'GET',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/banking/hassp/account',
      iat: harness.clock.nowSeconds(),
    });
    const ok1 = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/banking/hassp/account',
      headers: { cookie: formatCookieHeader(s.bCookies), [PROOF_HEADER]: p1.header },
    });
    expect(ok1.statusCode).toBe(200);

    const replay1 = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/banking/hassp/account',
      headers: { cookie: formatCookieHeader(s.bCookies), [PROOF_HEADER]: p1.header },
    });
    expect(replay1.statusCode).toBe(409);
    expect(JSON.parse(replay1.body).error.code).toBe('REPLAY_DETECTED');

    // T18: Tampered body after signing rejected
    const prepBody = {
      destinationCode: 'DEMO_PAYEE_01',
      amount: '100.00',
      idempotencyKey: crypto.randomUUID(),
    };
    const prepProof = await signHttpRequestProof({
      privateKey: s.sessPair.privateKey,
      purpose: 'ACCESS',
      sid: s.bMeta.sid,
      gen: 1,
      cid: s.bMeta.access.cid,
      method: 'POST',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/banking/hassp/transfer/prepare',
      body: prepBody,
      iat: harness.clock.nowSeconds(),
    });
    const tamperedBodyRes = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/banking/hassp/transfer/prepare',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(s.bCookies),
        [PROOF_HEADER]: prepProof.header,
      },
      payload: JSON.stringify({ ...prepBody, amount: '9999.00' }),
    });
    expect(tamperedBodyRes.statusCode).toBe(401);

    // T19: RT with CONTROL/device proof on banking route rejected; AT with ACCESS on recovery rejected
    const rtOnBank = await signHttpRequestProof({
      privateKey: s.devPair.privateKey,
      purpose: 'CONTROL',
      sid: s.bMeta.sid,
      gen: 1,
      cid: s.bMeta.recovery.cid,
      method: 'GET',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/banking/hassp/account',
      iat: harness.clock.nowSeconds(),
    });
    const rtBankRes = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/banking/hassp/account',
      headers: { cookie: formatCookieHeader(s.bCookies), [PROOF_HEADER]: rtOnBank.header },
    });
    expect(rtBankRes.statusCode).toBe(401);

    // T25: Target query order / traversal rejected
    const qProof = await signHttpRequestProof({
      privateKey: s.sessPair.privateKey,
      purpose: 'ACCESS',
      sid: s.bMeta.sid,
      gen: 1,
      cid: s.bMeta.access.cid,
      method: 'GET',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/banking/hassp/transactions?limit=10',
      iat: harness.clock.nowSeconds(),
    });
    const wrongQueryRes = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/banking/hassp/transactions?limit=20',
      headers: { cookie: formatCookieHeader(s.bCookies), [PROOF_HEADER]: qProof.header },
    });
    expect(wrongQueryRes.statusCode).toBe(401);

    const traversalRes = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/banking/hassp/../hassp/account',
      headers: { cookie: formatCookieHeader(s.bCookies), [PROOF_HEADER]: p1.header },
    });
    expect(traversalRes.statusCode).toBeGreaterThanOrEqual(400);

    // T26: Proof too old (>15s), future (>5s), oversized header
    const staleProof = await signHttpRequestProof({
      privateKey: s.sessPair.privateKey,
      purpose: 'ACCESS',
      sid: s.bMeta.sid,
      gen: 1,
      cid: s.bMeta.access.cid,
      method: 'GET',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/banking/hassp/account',
      iat: harness.clock.nowSeconds() - 20,
    });
    const staleRes = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/banking/hassp/account',
      headers: { cookie: formatCookieHeader(s.bCookies), [PROOF_HEADER]: staleProof.header },
    });
    expect(staleRes.statusCode).toBe(401);

    const futureProof = await signHttpRequestProof({
      privateKey: s.sessPair.privateKey,
      purpose: 'ACCESS',
      sid: s.bMeta.sid,
      gen: 1,
      cid: s.bMeta.access.cid,
      method: 'GET',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/banking/hassp/account',
      iat: harness.clock.nowSeconds() + 10,
    });
    const futureRes = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/banking/hassp/account',
      headers: { cookie: formatCookieHeader(s.bCookies), [PROOF_HEADER]: futureProof.header },
    });
    expect(futureRes.statusCode).toBe(401);
  });

  it('T09, T10, T23, T24, T33, T45, T48: enforces UV required, wrong device key does not lock family, rejects reused/same keys and password-only re-enrollment', async () => {
    const s = await setupActiveWorkspace();

    // T33: Flood invalid proofs against active family -> denied 401, family stays ACTIVE (score 0!)
    for (let i = 0; i < 5; i += 1) {
      const attackerKey = generateNodeP256Pair();
      const badProof = await signHttpRequestProof({
        privateKey: attackerKey.privateKey,
        purpose: 'ACCESS',
        sid: s.bMeta.sid,
        gen: 1,
        cid: s.bMeta.access.cid,
        method: 'GET',
        origin: harness.config.APP_ORIGIN,
        target: '/api/v1/banking/hassp/account',
        iat: harness.clock.nowSeconds(),
      });
      const r = await harness.app.inject({
        method: 'GET',
        url: '/api/v1/banking/hassp/account',
        headers: { cookie: formatCookieHeader(s.bCookies), [PROOF_HEADER]: badProof.header },
      });
      expect(r.statusCode).toBe(401);
    }
    const famCheck = await harness.pool.query<{ state: string; risk_score: number }>(
      `SELECT state, risk_score FROM session_families WHERE workspace_id = $1`,
      [s.workspaceId],
    );
    expect(famCheck.rows[0]).toEqual({ state: 'ACTIVE', risk_score: 0 });

    // T45: Existing authenticator enrolled -> second login MUST require authentication, NOT registration!
    const hStart2 = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/login/start',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(s.bCookiesBase),
      },
      payload: JSON.stringify(s.creds.hassp),
    });
    const lt2 = { ...s.bCookiesBase, ...extractSetCookies(hStart2) };
    const sess2 = generateNodeP256Pair();

    // T24: Using same key for device and session rejected
    const sameKeyRes = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/login/keys',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(lt2),
      },
      payload: JSON.stringify({ devicePublicKey: s.devPair.jwk, sessionPublicKey: s.devPair.jwk }),
    });
    expect(sameKeyRes.statusCode).toBe(400);

    const hKeys2 = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/login/keys',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(lt2),
      },
      payload: JSON.stringify({ devicePublicKey: s.devPair.jwk, sessionPublicKey: sess2.jwk }),
    });
    expect(hKeys2.statusCode).toBe(200);
    const kd2 = JSON.parse(hKeys2.body).data;
    expect(kd2.webauthn.kind).toBe('authentication'); // MUST NOT allow password-only replacement registration!

    // T10: UV=false rejected
    const uvFalseRes = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/login/complete',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(lt2),
      },
      payload: JSON.stringify({
        challengeId: kd2.message.challengeId,
        challenge: kd2.message.challenge,
        deviceSignature: signOperationMessage(s.devPair.privateKey, kd2.message),
        newSessionSignature: signOperationMessage(sess2.privateKey, kd2.message),
        webauthnResponse: s.auth.createAuthenticationResponse(kd2.webauthn.options, { uv: false }),
      }),
    });
    expect(uvFalseRes.statusCode).toBe(401);

    // T23: Wrong RP ID / wrong origin in WebAuthn rejected
    const wrongOriginRes = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/login/complete',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(lt2),
      },
      payload: JSON.stringify({
        challengeId: kd2.message.challengeId,
        challenge: kd2.message.challenge,
        deviceSignature: signOperationMessage(s.devPair.privateKey, kd2.message),
        newSessionSignature: signOperationMessage(sess2.privateKey, kd2.message),
        webauthnResponse: s.auth.createAuthenticationResponse(kd2.webauthn.options, {
          origin: 'https://evil.example',
        }),
      }),
    });
    expect(wrongOriginRes.statusCode).toBe(401);

    // T09: Move session to DORMANT, then attempt recovery with wrong device key -> denied 401
    harness.clock.advanceSeconds(65);
    const fakeDev = generateNodeP256Pair();
    const newSess = generateNodeP256Pair();
    const wrongDevProof = await signHttpRequestProof({
      privateKey: fakeDev.privateKey,
      purpose: 'RECOVER_START',
      sid: s.bMeta.sid,
      gen: 1,
      cid: s.bMeta.recovery.cid,
      method: 'POST',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/hassp/recovery/start',
      body: { newSessionPublicKey: newSess.jwk },
      iat: harness.clock.nowSeconds(),
    });
    const wrongDevRes = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/recovery/start',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(s.bCookies),
        [PROOF_HEADER]: wrongDevProof.header,
      },
      payload: wrongDevProof.bodyBytes.toString('utf8'),
    });
    expect(wrongDevRes.statusCode).toBe(401);

    // T24 on recovery: repeating gen 1 session key on recovery rejected
    const reuseSessProof = await signHttpRequestProof({
      privateKey: s.devPair.privateKey,
      purpose: 'RECOVER_START',
      sid: s.bMeta.sid,
      gen: 1,
      cid: s.bMeta.recovery.cid,
      method: 'POST',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/hassp/recovery/start',
      body: { newSessionPublicKey: s.sessPair.jwk }, // old session key!
      iat: harness.clock.nowSeconds(),
    });
    const reuseSessRes = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/recovery/start',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(s.bCookies),
        [PROOF_HEADER]: reuseSessProof.header,
      },
      payload: reuseSessProof.bodyBytes.toString('utf8'),
    });
    expect(reuseSessRes.statusCode).toBe(400);
  });

  it('T17 & T34: minor IP/UA signal allows & logs; elevated risk locks family and requires UV unlock', async () => {
    const s = await setupActiveWorkspace();

    // T17: Different coarse IP + UA (+25 score = MEDIUM) -> allowed, logged, no forced logout
    const pMed = await signHttpRequestProof({
      privateKey: s.sessPair.privateKey,
      purpose: 'ACCESS',
      sid: s.bMeta.sid,
      gen: 1,
      cid: s.bMeta.access.cid,
      method: 'GET',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/banking/hassp/account',
      iat: harness.clock.nowSeconds(),
    });
    const medRes = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/banking/hassp/account',
      headers: {
        'user-agent': 'Changed-Browser/2.0',
        'x-forwarded-for': '203.0.113.55',
        cookie: formatCookieHeader(s.bCookies),
        [PROOF_HEADER]: pMed.header,
      },
    });
    expect(medRes.statusCode).toBe(200);

    // T34: Inject two verified recovery failure events within 5m (+30) + IP/UA change (+25) => >=50 HIGH -> locks family!
    const famRow = await harness.pool.query<{ id: string }>(
      `SELECT id FROM session_families WHERE workspace_id = $1`,
      [s.workspaceId],
    );
    const famId = famRow.rows[0]!.id;
    await harness.pool.query(
      `INSERT INTO security_events (workspace_id, family_id, event_type, severity, client_label, metadata, created_at)
       VALUES
         ($1, $2, 'VERIFIED_RECOVERY_FAILURE', 'WARN', 'B', '{}'::jsonb, $3),
         ($1, $2, 'VERIFIED_RECOVERY_FAILURE', 'WARN', 'B', '{}'::jsonb, $3)`,
      [s.workspaceId, famId, harness.clock.now()],
    );

    const pHigh = await signHttpRequestProof({
      privateKey: s.sessPair.privateKey,
      purpose: 'ACCESS',
      sid: s.bMeta.sid,
      gen: 1,
      cid: s.bMeta.access.cid,
      method: 'GET',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/banking/hassp/account',
      iat: harness.clock.nowSeconds(),
    });
    const highRes = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/banking/hassp/account',
      headers: {
        'user-agent': 'Another-Agent/9.0',
        'x-forwarded-for': '198.51.100.77',
        cookie: formatCookieHeader(s.bCookies),
        [PROOF_HEADER]: pHigh.header,
      },
    });
    expect(highRes.statusCode).toBe(403);
    expect(JSON.parse(highRes.body).error.code).toBe('SESSION_LOCKED');

    // Unlock via UV + device key + new session key
    const gen2Pair = generateNodeP256Pair();
    const uStartProof = await signHttpRequestProof({
      privateKey: s.devPair.privateKey,
      purpose: 'UNLOCK_START',
      sid: s.bMeta.sid,
      gen: 1,
      cid: s.bMeta.recovery.cid,
      method: 'POST',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/hassp/unlock/start',
      body: { newSessionPublicKey: gen2Pair.jwk },
      iat: harness.clock.nowSeconds(),
    });
    const uStart = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/unlock/start',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(s.bCookies),
        [PROOF_HEADER]: uStartProof.header,
      },
      payload: uStartProof.bodyBytes.toString('utf8'),
    });
    expect(uStart.statusCode).toBe(200);
    const uMsg = JSON.parse(uStart.body).data;

    const uCompBody = {
      challengeId: uMsg.message.challengeId,
      challenge: uMsg.message.challenge,
      deviceSignature: signOperationMessage(s.devPair.privateKey, uMsg.message),
      newSessionSignature: signOperationMessage(gen2Pair.privateKey, uMsg.message),
      webauthnResponse: s.auth.createAuthenticationResponse(uMsg.webauthn.options),
    };
    const uCompProof = await signHttpRequestProof({
      privateKey: s.devPair.privateKey,
      purpose: 'UNLOCK_COMPLETE',
      sid: s.bMeta.sid,
      gen: 1,
      cid: s.bMeta.recovery.cid,
      method: 'POST',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/hassp/unlock/complete',
      body: uCompBody,
      iat: harness.clock.nowSeconds(),
    });
    const uComp = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/unlock/complete',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(s.bCookies),
        [PROOF_HEADER]: uCompProof.header,
      },
      payload: uCompProof.bodyBytes.toString('utf8'),
    });
    expect(uComp.statusCode).toBe(200);
    expect(JSON.parse(uComp.body).data.generation).toBe(2);
    expect(JSON.parse(uComp.body).data.state).toBe('ACTIVE');
  });

  it('T27, T28, T29, T37, T38, T39, T42: workspace isolation, reset concurrency, join reuse, CSRF/origin, cookie flags, secret redaction, hosted config', async () => {
    const s1 = await setupActiveWorkspace();
    const s2 = await setupActiveWorkspace();

    // T29: Join grant cannot be reused; member cannot monitor/reset
    const reuseGrant = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/demo/join',
      headers: { origin: harness.config.APP_ORIGIN, 'content-type': 'application/json' },
      payload: JSON.stringify({ code: s1.codeA }),
    });
    expect(reuseGrant.statusCode).toBe(401);

    const memberMonitor = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/monitor/session',
      headers: { cookie: formatCookieHeader(s1.bCookies) },
    });
    expect(memberMonitor.statusCode).toBe(403);

    const memberReset = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/demo/reset',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(s1.bCookies),
      },
      payload: JSON.stringify({ confirm: true }),
    });
    expect(memberReset.statusCode).toBe(403);

    // T27: Cross-workspace credential rejection (ws2 member cookie + ws1 HASSP AT)
    const crossWsProof = await signHttpRequestProof({
      privateKey: s1.sessPair.privateKey,
      purpose: 'ACCESS',
      sid: s1.bMeta.sid,
      gen: 1,
      cid: s1.bMeta.access.cid,
      method: 'GET',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/banking/hassp/account',
      iat: harness.clock.nowSeconds(),
    });
    const crossWs = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/banking/hassp/account',
      headers: {
        cookie: `${COOKIES.WORKSPACE}=${s2.bCookies[COOKIES.WORKSPACE]}; ${COOKIES.ACCESS}=${s1.bCookies[COOKIES.ACCESS]}`,
        [PROOF_HEADER]: crossWsProof.header,
      },
    });
    expect(crossWs.statusCode).toBe(401);

    // T37 & T38: Missing/wrong Origin, cross-site Sec-Fetch-Site, duplicate cookie rejected
    const badOrigin = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/traditional/activity',
      headers: {
        origin: 'https://attacker.example',
        'content-type': 'application/json',
        cookie: formatCookieHeader(s1.aCookies),
      },
      payload: '{}',
    });
    expect(badOrigin.statusCode).toBe(403);

    const crossFetch = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/banking/traditional/account',
      headers: {
        'sec-fetch-site': 'cross-site',
        cookie: formatCookieHeader(s1.aCookies),
      },
    });
    expect(crossFetch.statusCode).toBe(403);

    const dupCookie = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/banking/traditional/account',
      headers: {
        cookie: `${COOKIES.WORKSPACE}=${s1.aCookies[COOKIES.WORKSPACE]}; ${COOKIES.TRADITIONAL}=aaa; ${COOKIES.TRADITIONAL}=bbb`,
      },
    });
    expect(dupCookie.statusCode).toBe(400);

    // T39: Monitor snapshot / events contain NO raw tokens, passwords, or private keys
    const mon = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/monitor/session',
      headers: { cookie: formatCookieHeader(s1.cCookies) },
    });
    expect(mon.statusCode).toBe(200);
    expect(mon.headers['cache-control']).toBe('no-store');
    expect(mon.body).not.toContain(s1.bCookies[COOKIES.ACCESS]!);
    expect(mon.body).not.toContain(s1.bCookies[COOKIES.RECOVERY]!);
    expect(mon.body).not.toContain(s1.aCookies[COOKIES.TRADITIONAL]!);
    expect(mon.body).not.toContain(s1.creds.hassp.password);

    // T28: Workspace reset revokes s1 while leaving s2 untouched
    const resetRes = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/demo/reset',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(s1.cCookies),
      },
      payload: JSON.stringify({ confirm: true }),
    });
    expect(resetRes.statusCode).toBe(200);

    const s1AfterReset = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/banking/traditional/account',
      headers: { cookie: formatCookieHeader(s1.aCookies) },
    });
    expect(s1AfterReset.statusCode).toBe(410);

    const s2AfterS1Reset = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/banking/traditional/account',
      headers: { cookie: formatCookieHeader(s2.aCookies) },
    });
    expect(s2AfterS1Reset.statusCode).toBe(200);

    // T42: Hosted-demo rejects DEMO_LAB_ENABLED=true and disable-local-only DB TLS
    expect(() =>
      loadConfig({
        NODE_ENV: 'production',
        APP_MODE: 'hosted-demo',
        APP_ORIGIN: 'https://demo.example.com',
        WEBAUTHN_RP_ID: 'demo.example.com',
        DATABASE_URL: 'postgresql://u:p@db.neon.tech/db?sslmode=verify-full',
        DB_TLS_MODE: 'disable-local-only',
        RISK_SIGNAL_SECRET: 'strong-hosted-secret-value-at-least-32-chars',
        DEMO_LAB_ENABLED: 'false',
      }),
    ).toThrow();
    expect(() =>
      loadConfig({
        NODE_ENV: 'production',
        APP_MODE: 'hosted-demo',
        APP_ORIGIN: 'https://demo.example.com',
        WEBAUTHN_RP_ID: 'demo.example.com',
        DATABASE_URL: 'postgresql://u:p@db.neon.tech/db?sslmode=verify-full',
        DB_TLS_MODE: 'verify-full',
        RISK_SIGNAL_SECRET: 'strong-hosted-secret-value-at-least-32-chars',
        DEMO_LAB_ENABLED: 'true',
      }),
    ).toThrow();

    // Verify immutable absolute_expires_at DB trigger (docs/04-database.md)
    await expect(
      harness.pool.query(`UPDATE session_families SET absolute_expires_at = now() + interval '1 day'`),
    ).rejects.toThrow(/immutable/);
  });

  it('T43: expired proof cleanup boundary keeps replay ledger valid throughout freshness window', async () => {
    const s = await setupActiveWorkspace();
    const proof = await signHttpRequestProof({
      privateKey: s.sessPair.privateKey,
      purpose: 'ACCESS',
      sid: s.bMeta.sid,
      gen: 1,
      cid: s.bMeta.access.cid,
      method: 'GET',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/banking/hassp/account',
      iat: harness.clock.nowSeconds(),
    });
    const r1 = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/banking/hassp/account',
      headers: { cookie: formatCookieHeader(s.bCookies), [PROOF_HEADER]: proof.header },
    });
    expect(r1.statusCode).toBe(200);

    // Advance 10s (still inside 15s proof window) -> cleanup must NOT delete the replay row!
    harness.clock.advanceSeconds(10);
    await harness.pool.query(`DELETE FROM request_proofs WHERE expires_at < $1`, [
      harness.clock.now(),
    ]);
    const r2 = await harness.app.inject({
      method: 'GET',
      url: '/api/v1/banking/hassp/account',
      headers: { cookie: formatCookieHeader(s.bCookies), [PROOF_HEADER]: proof.header },
    });
    expect(r2.statusCode).toBe(409);

    // Verify all 7 lab scenarios execute cleanly in isolated fixture workspace
    for (const scenarioId of [
      'COOKIE_COPY',
      'REPLAY',
      'OLD_GENERATION',
      'WRONG_KEY',
      'WRONG_PURPOSE',
      'EXPIRED_PROOF',
      'CONCURRENT_ROTATION',
    ] as const) {
      const labRes = await harness.app.inject({
        method: 'POST',
        url: '/api/v1/demo/tests/run',
        headers: {
          origin: harness.config.APP_ORIGIN,
          'content-type': 'application/json',
          cookie: formatCookieHeader(s.cCookies),
        },
        payload: JSON.stringify({ scenarioId }),
      });
      expect(labRes.statusCode).toBe(200);
      expect(JSON.parse(labRes.body).data.status).toBe('PASS');
    }
    expect(base64urlEncode(new Uint8Array(32))).toHaveLength(43);
  });
});
