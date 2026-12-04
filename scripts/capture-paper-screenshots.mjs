/* global console, crypto, indexedDB */
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const distDir = path.join(rootDir, 'apps', 'client', 'dist');
const outDir = path.join(rootDir, 'docs', 'research', 'figures');
fs.mkdirSync(outDir, { recursive: true });

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
};

function startStaticServer() {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const urlPath = (req.url || '/').split('?')[0];
      let filePath = path.join(distDir, urlPath === '/' ? 'index.html' : urlPath);
      if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
        filePath = path.join(distDir, 'index.html');
      }
      const ext = path.extname(filePath);
      res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
      fs.createReadStream(filePath).pipe(res);
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, port: addr.port });
    });
  });
}

const WS_ID = '11111111-1111-4111-8111-111111111111';
const NOW = '2026-12-04T15:30:00.000Z';
const IDLE_DL = '2026-12-04T15:30:52.000Z';
const REC_DL = '2026-12-04T15:34:40.000Z';
const ABS_DL = '2026-12-04T15:43:20.000Z';

const SNAPSHOT_DTO = {
  workspace: {
    id: WS_ID,
    label: 'Demo A4F29C',
    status: 'ACTIVE',
    createdAt: '2026-12-04T15:28:20.000Z',
    expiresAt: '2026-12-05T15:28:20.000Z',
    serverNow: NOW,
    appOrigin: 'https://hassp.localhost:8443',
    environmentMode: 'local-demo',
    labEnabled: true,
    policy: {
      idleTimeoutSeconds: 60,
      accessTokenTtlSeconds: 120,
      recoveryWindowSeconds: 300,
      absoluteSessionTtlSeconds: 900,
      challengeTtlSeconds: 30,
    },
  },
  clients: {
    traditional: {
      label: 'A',
      mode: 'traditional',
      joined: true,
      joinedAt: '2026-12-04T15:28:35.000Z',
      authenticated: true,
      state: 'ACTIVE',
      lastActivityAt: '2026-12-04T15:29:45.000Z',
      idleDeadline: IDLE_DL,
      recoveryDeadline: null,
      absoluteExpiresAt: ABS_DL,
      familyFingerprint: null,
      sidFingerprint: '7c91e04b',
      generation: null,
      sessionKeyFingerprint: null,
      deviceKeyFingerprint: null,
      webauthnEnrolled: false,
      webauthnLastVerifiedAt: null,
      riskLevel: null,
      riskScore: null,
      riskReasons: [],
      recoveryCount: null,
      credentials: [
        {
          label: 'Traditional SID',
          cookieName: '__Host-TRAD-SID',
          fingerprint: '7c91e04b',
          status: 'ACTIVE',
          expiresAt: ABS_DL,
          issuancePolicy: { secure: true, httpOnly: true, sameSite: 'Strict', path: '/', hostOnly: true },
        },
      ],
    },
    hassp: {
      label: 'B',
      mode: 'hassp',
      joined: true,
      joinedAt: '2026-12-04T15:28:40.000Z',
      authenticated: true,
      state: 'ACTIVE',
      lastActivityAt: '2026-12-04T15:29:52.000Z',
      idleDeadline: IDLE_DL,
      recoveryDeadline: null,
      absoluteExpiresAt: ABS_DL,
      familyFingerprint: '4e18b2a0',
      sidFingerprint: 'c390fd12',
      generation: 2,
      sessionKeyFingerprint: '9a77e1c4',
      deviceKeyFingerprint: '2f04d819',
      webauthnEnrolled: true,
      webauthnLastVerifiedAt: '2026-12-04T15:29:50.000Z',
      riskLevel: 'LOW',
      riskScore: 0,
      riskReasons: [],
      recoveryCount: 1,
      credentials: [
        {
          label: 'Access Token (AT)',
          cookieName: '__Host-HASSP-AT',
          fingerprint: '8b21a904',
          status: 'ACTIVE',
          expiresAt: '2026-12-04T15:31:50.000Z',
          issuancePolicy: { secure: true, httpOnly: true, sameSite: 'Strict', path: '/', hostOnly: true },
        },
        {
          label: 'Recovery Token (RT)',
          cookieName: '__Host-HASSP-RT',
          fingerprint: '5d44c3e8',
          status: 'ACTIVE',
          expiresAt: ABS_DL,
          issuancePolicy: { secure: true, httpOnly: true, sameSite: 'Strict', path: '/', hostOnly: true },
        },
      ],
    },
  },
  latestRotation: {
    id: '22222222-2222-4222-8222-222222222222',
    sequence: 14,
    committedAt: '2026-12-04T15:29:50.000Z',
    reason: 'RSR_RECOVERY',
    before: {
      sidFingerprint: 'a104bc88',
      accessCid: '1a88c001-0001',
      recoveryCid: '2b99d001-0001',
      sessionKeyFingerprint: '6d12f09a',
      generation: 1,
      deviceKeyFingerprint: '2f04d819',
      absoluteExpiresAt: ABS_DL,
      contextRoute: '/bank/history',
    },
    after: {
      sidFingerprint: 'c390fd12',
      accessCid: '7f42e002-0002',
      recoveryCid: '8e53f002-0002',
      sessionKeyFingerprint: '9a77e1c4',
      generation: 2,
      deviceKeyFingerprint: '2f04d819',
      absoluteExpiresAt: ABS_DL,
      contextRoute: '/bank/history',
    },
    oldGenerationRevoked: true,
    hardExpiryUnchanged: true,
    deviceKeyUnchanged: true,
  },
  recentRequests: [
    {
      id: 'req-4',
      sequence: 16,
      at: '2026-12-04T15:29:52.000Z',
      clientLabel: 'B',
      mode: 'hassp',
      method: 'GET',
      routeTemplate: '/api/v1/banking/hassp/account',
      httpStatus: 200,
      elapsedMs: 18.4,
      category: 'bank',
      safeResultCode: 'OK',
      checks: [
        { label: 'Workspace membership', result: 'PASS' },
        { label: 'Session key proof signature', result: 'PASS' },
        { label: 'Replay uniqueness', result: 'PASS' },
        { label: 'Session lifecycle & state', result: 'PASS' },
        { label: 'Adaptive risk policy', result: 'PASS', reasonCode: 'LOW' },
        { label: 'Authorization', result: 'PASS' },
      ],
    },
    {
      id: 'req-3',
      sequence: 15,
      at: '2026-12-04T15:29:50.000Z',
      clientLabel: 'B',
      mode: 'hassp',
      method: 'POST',
      routeTemplate: '/api/v1/hassp/recovery/complete',
      httpStatus: 200,
      elapsedMs: 41.2,
      category: 'recovery',
      safeResultCode: 'OK',
      checks: [
        { label: 'Device key proof signature', result: 'PASS' },
        { label: 'WebAuthn UV verification', result: 'PASS' },
        { label: 'Atomic credential rotation', result: 'PASS' },
      ],
    },
    {
      id: 'req-2',
      sequence: 12,
      at: '2026-12-04T15:29:38.000Z',
      clientLabel: 'B',
      mode: 'hassp',
      method: 'GET',
      routeTemplate: '/api/v1/banking/hassp/account',
      httpStatus: 403,
      elapsedMs: 9.1,
      category: 'bank',
      safeResultCode: 'SESSION_DORMANT',
      checks: [
        { label: 'Session key proof signature', result: 'PASS' },
        { label: 'Replay uniqueness', result: 'PASS' },
        { label: 'Session lifecycle & state', result: 'FAIL', reasonCode: 'SESSION_DORMANT' },
      ],
    },
    {
      id: 'req-1',
      sequence: 8,
      at: '2026-12-04T15:28:55.000Z',
      clientLabel: 'A',
      mode: 'traditional',
      method: 'GET',
      routeTemplate: '/api/v1/banking/traditional/account',
      httpStatus: 200,
      elapsedMs: 11.3,
      category: 'bank',
      safeResultCode: 'OK',
      checks: [
        { label: 'Cookie & bearer token', result: 'PASS' },
        { label: 'Proof verification', result: 'NOT_APPLICABLE', reasonCode: 'BASELINE_BEARER_MODE' },
        { label: 'Replay check', result: 'NOT_APPLICABLE', reasonCode: 'BASELINE_BEARER_MODE' },
        { label: 'Lifecycle & deadline', result: 'PASS' },
      ],
    },
  ],
  labResults: [
    {
      runId: 'lab-1',
      scenarioId: 'COOKIE_COPY',
      title: 'Cookie-Only Replay Comparison',
      evidenceLevel: 'HTTP_FIXTURE',
      hypothesis: 'Copied bearer cookie works in Baseline before expiry; HASSP denies cookie without private session key proof.',
      status: 'PASS',
      durationMs: 28,
      timestamp: NOW,
      safeSummary: 'Isolated fixture: Traditional returned 200; HASSP cookie-only returned 401 (PROOF_REQUIRED).',
    },
  ],
  latestSequence: 16,
};

const { server, port } = await startStaticServer();
const origin = `http://127.0.0.1:${port}`;
const browser = await chromium.launch({ channel: 'chrome', headless: true });

try {
  // 1. Capture ConsolePage
  const ctxC = await browser.newContext({ viewport: { width: 1220, height: 880 } });
  const pageC = await ctxC.newPage();
  await pageC.route('**/api/v1/**', async (route) => {
    const url = route.request().url();
    if (url.includes('/health/ready')) {
      return route.fulfill({ json: { ok: true, data: { status: 'ready' } } });
    }
    if (url.includes('/monitor/session')) {
      return route.fulfill({ json: { ok: true, data: SNAPSHOT_DTO } });
    }
    if (url.includes('/monitor/stream')) {
      return route.fulfill({
        status: 200,
        headers: { 'Content-Type': 'text/event-stream' },
        body: ': heartbeat\n\n',
      });
    }
    return route.fulfill({ json: { ok: true, data: {} } });
  });
  await pageC.goto(`${origin}/console`);
  await pageC.getByText('Full RSR Rotation Committed').waitFor();
  await pageC.waitForTimeout(300);
  await pageC.screenshot({ path: path.join(outDir, 'ui_console.png') });
  await ctxC.close();

  // Helper to seed IndexedDB non-exportable P-256 keys for BankPage
  const seedIdbKeys = async (page) => {
    await page.evaluate(async ({ originStr, wsId }) => {
      const dev = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
      const sess = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
      const db = await new Promise((resolve, reject) => {
        const r = indexedDB.open('hassp_sdk_store', 1);
        r.onupgradeneeded = () => {
          if (!r.result.objectStoreNames.contains('client_keys')) {
            r.result.createObjectStore('client_keys', { keyPath: 'id' });
          }
        };
        r.onsuccess = () => resolve(r.result);
        r.onerror = () => reject(r.error);
      });
      await new Promise((resolve, reject) => {
        const tx = db.transaction('client_keys', 'readwrite');
        tx.objectStore('client_keys').put({
          id: `${originStr}::${wsId}`,
          deviceKeyPair: { privateKey: dev.privateKey, publicKey: dev.publicKey, jwk: { kty: 'EC', crv: 'P-256', x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', y: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }, thumbprint: '2f04d819' },
          activeSession: {
            sid: 'c390fd12-1111-4111-8111-111111111111',
            gen: 2,
            accessCid: '33333333-0002-4000-8000-000000000002',
            recoveryCid: '44444444-0002-4000-8000-000000000002',
            keyBundle: { privateKey: sess.privateKey, publicKey: sess.publicKey, jwk: { kty: 'EC', crv: 'P-256', x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', y: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }, thumbprint: '9a77e1c4' },
          },
          updatedAt: Date.now(),
        });
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      });
      db.close();
    }, { originStr: origin, wsId: WS_ID });
  };

  // 2. Capture BankPage ACTIVE (with balance + history)
  const ctxB1 = await browser.newContext({ viewport: { width: 640, height: 640 } });
  const pageB1 = await ctxB1.newPage();
  await pageB1.route('**/api/v1/**', async (route) => {
    const url = route.request().url();
    if (url.includes('/demo/workspace')) {
      return route.fulfill({
        json: {
          ok: true,
          data: {
            workspaceId: WS_ID,
            label: 'Demo A4F29C',
            memberLabel: 'B',
            role: 'MEMBER',
            mode: 'hassp',
            expiresAt: '2026-12-05T15:28:20.000Z',
            appOrigin: origin,
            environmentMode: 'local-demo',
            labEnabled: true,
          },
        },
      });
    }
    if (url.includes('/hassp/session/status')) {
      return route.fulfill({
        json: {
          ok: true,
          data: {
            mode: 'hassp',
            state: 'ACTIVE',
            sid: 'c390fd12-1111-4111-8111-111111111111',
            generation: 2,
            access: { cid: '33333333-0002-4000-8000-000000000002', expiresAt: '2026-12-04T15:31:50.000Z', status: 'ACTIVE' },
            recovery: { cid: '44444444-0002-4000-8000-000000000002', expiresAt: ABS_DL, status: 'ACTIVE' },
            serverNow: NOW,
            idleDeadline: IDLE_DL,
            recoveryDeadline: null,
            absoluteExpiresAt: ABS_DL,
            riskLevel: 'LOW',
            riskScore: 0,
            recoveryCount: 1,
            context: { lastRoute: '/bank/history', selectedTab: 'history', historyFilter: 'all' },
          },
        },
      });
    }
    if (url.includes('/banking/hassp/account')) {
      return route.fulfill({
        json: {
          ok: true,
          data: {
            accountNumber: '••••-02',
            balance: '25000.00',
            currency: 'INR',
            displayName: 'Bob (HASSP)',
            mode: 'hassp',
          },
        },
      });
    }
    if (url.includes('/banking/hassp/transactions')) {
      return route.fulfill({
        json: {
          ok: true,
          data: {
            transactions: [
              { id: 't1', amount: '1250.00', direction: 'DEBIT', description: 'Demo Utility Co. (Simulated)', status: 'COMPLETED', createdAt: '2026-12-04T14:30:00.000Z' },
              { id: 't2', amount: '26250.00', direction: 'CREDIT', description: 'Opening Demo Deposit (Simulated)', status: 'COMPLETED', createdAt: '2026-12-04T13:30:00.000Z' },
            ],
            nextCursor: null,
          },
        },
      });
    }
    return route.fulfill({ json: { ok: true, data: {} } });
  });

  await pageB1.goto(`${origin}/bank`);
  await seedIdbKeys(pageB1);
  await pageB1.reload();
  await pageB1.getByRole('button', { name: 'Check balance' }).waitFor();
  await pageB1.getByRole('button', { name: 'Check balance' }).click();
  await pageB1.getByRole('button', { name: 'View history' }).click();
  await pageB1.getByText('₹ 25000.00').waitFor();
  await pageB1.getByText('Demo Utility Co. (Simulated)').waitFor();
  await pageB1.waitForTimeout(200);
  await pageB1.screenshot({ path: path.join(outDir, 'ui_bank_active.png') });
  await ctxB1.close();

  // 3. Capture BankPage DORMANT
  const ctxB2 = await browser.newContext({ viewport: { width: 640, height: 420 } });
  const pageB2 = await ctxB2.newPage();
  await pageB2.route('**/api/v1/**', async (route) => {
    const url = route.request().url();
    if (url.includes('/demo/workspace')) {
      return route.fulfill({
        json: {
          ok: true,
          data: {
            workspaceId: WS_ID,
            label: 'Demo A4F29C',
            memberLabel: 'B',
            role: 'MEMBER',
            mode: 'hassp',
            expiresAt: '2026-12-05T15:28:20.000Z',
            appOrigin: origin,
            environmentMode: 'local-demo',
            labEnabled: true,
          },
        },
      });
    }
    if (url.includes('/hassp/session/status')) {
      return route.fulfill({
        json: {
          ok: true,
          data: {
            mode: 'hassp',
            state: 'DORMANT',
            sid: 'a104bc88-1111-4111-8111-111111111111',
            generation: 1,
            access: { cid: '33333333-0001-4000-8000-000000000001', expiresAt: NOW, status: 'EXPIRED' },
            recovery: { cid: '44444444-0001-4000-8000-000000000001', expiresAt: ABS_DL, status: 'ACTIVE' },
            serverNow: NOW,
            idleDeadline: NOW,
            recoveryDeadline: REC_DL,
            absoluteExpiresAt: ABS_DL,
            riskLevel: 'LOW',
            riskScore: 0,
            recoveryCount: 0,
            context: { lastRoute: '/bank/history' },
          },
        },
      });
    }
    return route.fulfill({ json: { ok: true, data: {} } });
  });
  await pageB2.goto(`${origin}/bank`);
  await seedIdbKeys(pageB2);
  await pageB2.reload();
  await pageB2.getByText('SESSION PAUSED — HASSP').waitFor();
  await pageB2.waitForTimeout(200);
  await pageB2.screenshot({ path: path.join(outDir, 'ui_bank_dormant.png') });
  await ctxB2.close();
  console.log('Captured UI screenshots successfully.');
} finally {
  await browser.close();
  server.close();
}
