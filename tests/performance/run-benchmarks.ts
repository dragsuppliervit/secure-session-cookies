import { performance } from 'node:perf_hooks';
import { COOKIES, PROOF_HEADER } from '../../packages/hassp-protocol/src/index.js';
import { createTestHarness, extractSetCookies, formatCookieHeader } from '../helpers/test-db.js';
import {
  SoftwareWebAuthnAuthenticator,
  generateNodeP256Pair,
  signHttpRequestProof,
  signOperationMessage,
} from '../helpers/webauthn-software.js';

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor(p * (sorted.length - 1)));
  return Math.round(sorted[idx]! * 1000) / 1000;
}

async function main(): Promise<void> {
  const harness = await createTestHarness();
  try {
    // Setup workspace and both sessions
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
    const jA = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/demo/join',
      headers: { origin: harness.config.APP_ORIGIN, 'content-type': 'application/json' },
      payload: JSON.stringify({ code: JSON.parse(gA.body).data.code }),
    });
    const jB = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/demo/join',
      headers: { origin: harness.config.APP_ORIGIN, 'content-type': 'application/json' },
      payload: JSON.stringify({ code: JSON.parse(gB.body).data.code }),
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
    const kd = JSON.parse(hKeys.body).data;
    const hComp = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/login/complete',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(ltCookies),
      },
      payload: JSON.stringify({
        challengeId: kd.message.challengeId,
        challenge: kd.message.challenge,
        deviceSignature: signOperationMessage(devPair.privateKey, kd.message),
        newSessionSignature: signOperationMessage(sessPair.privateKey, kd.message),
        webauthnResponse: auth.createRegistrationResponse(kd.webauthn.options),
      }),
    });
    const bMeta = JSON.parse(hComp.body).data;
    const bCookies = { ...bCookiesBase, ...extractSetCookies(hComp) };
    delete bCookies[COOKIES.LOGIN_TX];

    // Warmup 10 requests per mode
    for (let i = 0; i < 10; i += 1) {
      await harness.app.inject({
        method: 'GET',
        url: '/api/v1/banking/traditional/account',
        headers: { cookie: formatCookieHeader(aCookies) },
      });
      const wp = await signHttpRequestProof({
        privateKey: sessPair.privateKey,
        purpose: 'ACCESS',
        sid: bMeta.sid,
        gen: 1,
        cid: bMeta.access.cid,
        method: 'GET',
        origin: harness.config.APP_ORIGIN,
        target: '/api/v1/banking/hassp/account',
        iat: harness.clock.nowSeconds(),
      });
      await harness.app.inject({
        method: 'GET',
        url: '/api/v1/banking/hassp/account',
        headers: { cookie: formatCookieHeader(bCookies), [PROOF_HEADER]: wp.header },
      });
    }

    // Measure 100 sequential GETs for Traditional vs HASSP
    const SAMPLES = 100;
    const tradTimes: number[] = [];
    for (let i = 0; i < SAMPLES; i += 1) {
      const t0 = performance.now();
      const res = await harness.app.inject({
        method: 'GET',
        url: '/api/v1/banking/traditional/account',
        headers: { cookie: formatCookieHeader(aCookies) },
      });
      const dt = performance.now() - t0;
      if (res.statusCode !== 200) throw new Error(`Trad failed at ${i}: ${res.statusCode}`);
      tradTimes.push(dt);
    }

    const hasspTimes: number[] = [];
    const signTimes: number[] = [];
    let proofBytesSample = 0;
    for (let i = 0; i < SAMPLES; i += 1) {
      const s0 = performance.now();
      const proof = await signHttpRequestProof({
        privateKey: sessPair.privateKey,
        purpose: 'ACCESS',
        sid: bMeta.sid,
        gen: 1,
        cid: bMeta.access.cid,
        method: 'GET',
        origin: harness.config.APP_ORIGIN,
        target: '/api/v1/banking/hassp/account',
        iat: harness.clock.nowSeconds(),
      });
      signTimes.push(performance.now() - s0);
      if (i === 0) proofBytesSample = Buffer.byteLength(proof.header, 'utf8');

      const t0 = performance.now();
      const res = await harness.app.inject({
        method: 'GET',
        url: '/api/v1/banking/hassp/account',
        headers: { cookie: formatCookieHeader(bCookies), [PROOF_HEADER]: proof.header },
      });
      const dt = performance.now() - t0;
      if (res.statusCode !== 200) throw new Error(`HASSP failed at ${i}: ${res.statusCode}`);
      hasspTimes.push(dt);
    }

    // Measure full RSR duration
    harness.clock.advanceSeconds(65);
    const rsrStart0 = performance.now();
    const gen2Pair = generateNodeP256Pair();
    const rsProof = await signHttpRequestProof({
      privateKey: devPair.privateKey,
      purpose: 'RECOVER_START',
      sid: bMeta.sid,
      gen: 1,
      cid: bMeta.recovery.cid,
      method: 'POST',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/hassp/recovery/start',
      body: { newSessionPublicKey: gen2Pair.jwk },
      iat: harness.clock.nowSeconds(),
    });
    const rsRes = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/recovery/start',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(bCookies),
        [PROOF_HEADER]: rsProof.header,
      },
      payload: rsProof.bodyBytes.toString('utf8'),
    });
    const rsData = JSON.parse(rsRes.body).data;
    const rcBody = {
      challengeId: rsData.message.challengeId,
      challenge: rsData.message.challenge,
      deviceSignature: signOperationMessage(devPair.privateKey, rsData.message),
      newSessionSignature: signOperationMessage(gen2Pair.privateKey, rsData.message),
      webauthnResponse: auth.createAuthenticationResponse(rsData.webauthn.options),
    };
    const rcProof = await signHttpRequestProof({
      privateKey: devPair.privateKey,
      purpose: 'RECOVER_COMPLETE',
      sid: bMeta.sid,
      gen: 1,
      cid: bMeta.recovery.cid,
      method: 'POST',
      origin: harness.config.APP_ORIGIN,
      target: '/api/v1/hassp/recovery/complete',
      body: rcBody,
      iat: harness.clock.nowSeconds(),
    });
    const rcRes = await harness.app.inject({
      method: 'POST',
      url: '/api/v1/hassp/recovery/complete',
      headers: {
        origin: harness.config.APP_ORIGIN,
        'content-type': 'application/json',
        cookie: formatCookieHeader(bCookies),
        [PROOF_HEADER]: rcProof.header,
      },
      payload: rcProof.bodyBytes.toString('utf8'),
    });
    if (rcRes.statusCode !== 200) throw new Error(`RSR failed: ${rcRes.statusCode}`);
    const rsrDurationMs = Math.round((performance.now() - rsrStart0) * 100) / 100;

    // Storage overhead via pg_total_relation_size
    const storageRes = await harness.pool.query<{ relname: string; total_bytes: string }>(
      `SELECT relname, pg_total_relation_size(relid)::text AS total_bytes
       FROM pg_stat_user_tables
       ORDER BY pg_total_relation_size(relid) DESC`,
    );

    tradTimes.sort((a, b) => a - b);
    hasspTimes.sort((a, b) => a - b);
    signTimes.sort((a, b) => a - b);

    const tradCookieBytes = Buffer.byteLength(formatCookieHeader(aCookies), 'utf8');
    const hasspCookieBytes = Buffer.byteLength(formatCookieHeader(bCookies), 'utf8');

    console.log(
      JSON.stringify(
        {
          sampleCount: SAMPLES,
          warmupCount: 10,
          traditionalGetMs: {
            median: percentile(tradTimes, 0.5),
            p95: percentile(tradTimes, 0.95),
          },
          hasspGetMs: {
            median: percentile(hasspTimes, 0.5),
            p95: percentile(hasspTimes, 0.95),
          },
          hasspSignMs: {
            median: percentile(signTimes, 0.5),
            p95: percentile(signTimes, 0.95),
          },
          rsrEndToEndInjectMs: rsrDurationMs,
          wireBytes: {
            proofHeaderBytes: proofBytesSample,
            traditionalCookieHeaderBytes: tradCookieBytes,
            hasspCookieHeaderBytes: hasspCookieBytes,
          },
          pgTableSizesBytes: storageRes.rows.map((r) => ({
            table: r.relname,
            bytes: Number(r.total_bytes),
          })),
        },
        null,
        2,
      ),
    );
  } finally {
    await harness.cleanup();
  }
}

main().catch((err) => {
  console.error('Benchmark failed:', err);
  process.exit(1);
});
