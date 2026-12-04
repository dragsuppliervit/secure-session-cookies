import { loadConfig } from '../apps/server/src/config/env.js';

async function main(): Promise<void> {
  const origin = process.env.APP_ORIGIN ?? 'https://hassp.localhost:8443';
  const cfg = loadConfig({
    ...process.env,
    DATABASE_URL: process.env.DATABASE_URL ?? 'postgresql://hassp:placeholder@db:5432/hassp',
    RISK_SIGNAL_SECRET: process.env.RISK_SIGNAL_SECRET ?? 'smoke-placeholder-secret-value-1234',
  });

  const liveRes = await fetch(`${origin}/api/v1/health/live`);
  if (!liveRes.ok) throw new Error(`health/live failed: ${liveRes.status}`);

  const readyRes = await fetch(`${origin}/api/v1/health/ready`);
  if (!readyRes.ok) throw new Error(`health/ready failed: ${readyRes.status}`);

  const consoleRes = await fetch(`${origin}/console`);
  const bankRes = await fetch(`${origin}/bank`);
  if (!consoleRes.ok || !bankRes.ok) {
    throw new Error(`SPA routes failed: console=${consoleRes.status} bank=${bankRes.status}`);
  }

  console.log(
    JSON.stringify({
      ok: true,
      origin,
      rpId: cfg.WEBAUTHN_RP_ID,
      live: liveRes.status,
      ready: readyRes.status,
      console: consoleRes.status,
      bank: bankRes.status,
    }),
  );
}

main().catch((err) => {
  console.error('Smoke test failed:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
