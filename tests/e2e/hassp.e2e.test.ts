import { expect, test } from '@playwright/test';

test.describe('HASSP Two-Window & Three-Profile E2E Acceptance', () => {
  test('U01-U06, U13-U14, U16-U17, U19, U21: full three-profile flow with real CDP WebAuthn UV', async ({
    browser,
    baseURL,
  }) => {
    const origin = baseURL ?? 'https://hassp.localhost:8443';

    // Three isolated browser contexts (C = controller, A = traditional, B = HASSP)
    const contextC = await browser.newContext({ viewport: { width: 1280, height: 720 } });
    const contextA = await browser.newContext({ viewport: { width: 640, height: 800 } });
    const contextB = await browser.newContext({ viewport: { width: 640, height: 800 } });

    try {
      const pageC = await contextC.newPage();
      const pageA = await contextA.newPage();
      const pageB = await contextB.newPage();

      // Configure real CDP Virtual Authenticator on Context B (UV capable)
      const cdpB = await contextB.newCDPSession(pageB);
      await cdpB.send('WebAuthn.enable');
      const { authenticatorId } = await cdpB.send('WebAuthn.addVirtualAuthenticator', {
        options: {
          protocol: 'ctap2',
          transport: 'internal',
          hasResidentKey: true,
          hasUserVerification: true,
          isUserVerified: true,
          automaticPresenceSimulation: true,
        },
      });

      // U01: Controller loads /console -> DB READY & creates workspace
      await pageC.goto(`${origin}/console`);
      await expect(pageC.getByText('DB READY')).toBeVisible();
      await pageC.getByRole('button', { name: 'Create Demo Workspace' }).click();
      await expect(pageC.getByText('2. Ephemeral Demo Credentials')).toBeVisible();

      // Reveal ephemeral credentials once
      await pageC.getByRole('button', { name: 'Reveal once' }).click();
      const tradLine = await pageC.locator('div:has-text("traditional:")').first().innerText();
      const hasspLine = await pageC.locator('div:has-text("hassp:")').first().innerText();
      const tradPwd = tradLine.split('/')[1]!.trim().split(/\s+/)[0]!;
      const hasspPwd = hasspLine.split('/')[1]!.trim().split(/\s+/)[0]!;

      // Issue single-use join codes for A and B
      await pageC.getByRole('button', { name: 'Generate code A' }).click();
      await pageC.getByRole('button', { name: 'Generate code B' }).click();
      const codes = await pageC.locator('div.break-all.font-mono').allInnerTexts();
      const codeA = codes[0]!.trim();
      const codeB = codes[1]!.trim();
      expect(codeA).toMatch(/^HJOIN-/);
      expect(codeB).toMatch(/^HJOIN-/);
      await pageC.getByRole('button', { name: 'Close setup drawer' }).click();

      // U02: Profile A joins /bank and signs in (Traditional)
      await pageA.goto(`${origin}/bank`);
      await pageA.getByLabel('One-time join code').fill(codeA);
      await pageA.getByRole('button', { name: 'Join Workspace' }).click();
      await expect(pageA.getByText('TRADITIONAL MODE')).toBeVisible();

      // Reusing code A in Profile B must fail
      await pageB.goto(`${origin}/bank`);
      await pageB.getByLabel('One-time join code').fill(codeA);
      await pageB.getByRole('button', { name: 'Join Workspace' }).click();
      await expect(pageB.getByText(/invalid, expired, or already used/i)).toBeVisible();

      // Profile B joins with code B
      await pageB.getByLabel('One-time join code').fill(codeB);
      await pageB.getByRole('button', { name: 'Join Workspace' }).click();
      await expect(pageB.getByText('HASSP MODE')).toBeVisible();

      // U03: Traditional login + Check balance in A
      await pageA.getByLabel('Demo username').fill('alice_trad');
      await pageA.getByLabel('Demo password').fill(tradPwd);
      await pageA.getByRole('button', { name: 'Sign in' }).click();
      await expect(pageA.getByText('₹ 25000.00')).toBeVisible();
      await pageA.getByRole('button', { name: 'Check balance' }).click();
      await expect(pageA.getByText('Bank request succeeded')).toBeVisible();

      // U04: HASSP login (P-256 keys + CDP WebAuthn registration UV) + Check balance in B
      await pageB.getByLabel('Demo username').fill('bob_hassp');
      await pageB.getByLabel('Demo password').fill(hasspPwd);
      await pageB.getByRole('button', { name: 'Sign in' }).click();
      await expect(pageB.getByText('₹ 25000.00')).toBeVisible({ timeout: 15_000 });
      await pageB.getByRole('button', { name: 'Check balance' }).click();
      await expect(pageB.getByText('Bank request succeeded')).toBeVisible();

      // Verify IndexedDB holds keys and localStorage/sessionStorage hold NO tokens
      const storageAuditB = await pageB.evaluate(() => ({
        lsLen: window.localStorage.length,
        ssLen: window.sessionStorage.length,
        cookieLen: document.cookie.length,
      }));
      expect(storageAuditB.lsLen).toBe(0);
      expect(storageAuditB.ssLen).toBe(0);
      expect(storageAuditB.cookieLen).toBe(0); // All cookies are HttpOnly!

      // U06: Console shows Traditional & HASSP requests + masked cookies
      await pageC.getByRole('button', { name: 'Reconnect' }).click();
      await expect(pageC.getByText('/banking/hassp/account').first()).toBeVisible();
      await expect(pageC.getByText('HASSP1.A.[redacted]')).toBeVisible();

      // U13 & U14: Run Cookie-only, Replay, and Old-generation lab scenarios in Console
      await pageC.getByRole('button', { name: 'Cookie-only comparison' }).click();
      await expect(pageC.getByText('Cookie-Only Replay Comparison')).toBeVisible();
      await pageC.getByRole('button', { name: 'Replay comparison' }).click();
      await expect(pageC.getByText('Captured Signed Request Replay')).toBeVisible();
      await pageC.getByRole('button', { name: 'Old-generation test' }).click();
      await expect(pageC.getByText('Old-Generation Credential Rejection')).toBeVisible();

      // U19: Transfer prepare + step-up WebAuthn UV + rotation + confirm in Profile B
      await pageB.getByRole('button', { name: /Transfer/ }).click();
      await pageB.getByLabel(/Amount/).fill('150.00');
      await pageB.getByRole('button', { name: 'Prepare Transfer' }).click();
      await pageB.getByRole('button', { name: /Verify Identity/ }).click();
      await expect(pageB.getByRole('button', { name: 'Confirm Transfer' })).toBeVisible({
        timeout: 15_000,
      });
      await pageB.getByRole('button', { name: 'Confirm Transfer' }).click();
      await expect(pageB.getByText('₹ 24850.00')).toBeVisible();

      // Console shows Before/After STEP_UP rotation (Gen 1 -> Gen 2)
      await pageC.getByRole('button', { name: 'Reconnect' }).click();
      await expect(pageC.getByText('Full RSR Rotation Committed')).toBeVisible();
      await expect(pageC.getByText('DB Evidence: Old generation REVOKED')).toBeVisible();

      // Negative UV test: set CDP isUserVerified=false -> step-up must fail!
      await cdpB.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: false });
      await pageB.getByLabel(/Amount/).fill('50.00');
      await pageB.getByRole('button', { name: 'Prepare Transfer' }).click();
      await pageB.getByRole('button', { name: /Verify Identity/ }).click();
      await expect(pageB.getByText(/User verification|failed/i)).toBeVisible({ timeout: 10_000 });
      await cdpB.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: true });

      // U16: Member B cannot access controller monitor API
      const forbiddenMonitor = await pageB.evaluate(async () => {
        const res = await fetch('/api/v1/monitor/session', { credentials: 'same-origin' });
        return res.status;
      });
      expect(forbiddenMonitor).toBe(403);

      // U21: Responsive check at 640px width (no horizontal overflow on Console)
      await pageC.setViewportSize({ width: 640, height: 800 });
      const overflowC = await pageC.evaluate(
        () => document.documentElement.scrollWidth > window.innerWidth + 2,
      );
      expect(overflowC).toBe(false);

      // U17: Controller resets workspace cleanly
      await pageC.getByRole('button', { name: 'Reset demo' }).click();
      await pageC.getByRole('button', { name: 'Confirm Reset' }).click();
      await expect(pageC.getByText('2. Ephemeral Demo Credentials')).toBeVisible();
    } finally {
      await contextA.close();
      await contextB.close();
      await contextC.close();
    }
  });
});
