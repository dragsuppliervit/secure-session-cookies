# HASSP — Hybrid Adaptive Secure Session Protocol (Prototype)

An educational cybersecurity demonstrator comparing a conventional secure-cookie session baseline (**Traditional A**) against **HASSP (B)** with browser-bound P-256 request proofs, idle dormancy, WebAuthn user-verified Regenerative Session Recovery (RSR), and live telemetry in a **Server Console (C)**.

> **Disclaimer:** Educational prototype with simulated dummy INR accounts only. Not for real banking, real funds, or production security claims.

## Shortest Startup Path (Local HTTPS)

1. **Prerequisites:** Docker Desktop (running), Node 24 LTS + pnpm (or Corepack), Google Chrome / Microsoft Edge.
2. **Environment setup (first time):**
   Copy `.env.example` to `.env` and replace `CHANGE_LOCAL_PASSWORD` and `CHANGE_TO_RANDOM_SECRET` with random values.
   - Note: By default this project uses `COMPOSE_PROJECT_NAME=hassp-final` and `https://hassp.localhost:8443` so it does not collide with any service on port 443. Set `HTTPS_PORT=443` and `APP_ORIGIN=https://hassp.localhost` in `.env` if port 443 is free.
3. **Start the stack (one command):**
   ```powershell
   docker compose up --build -d
   ```
4. **Export & inspect Caddy's public root CA (one time, before trusting):**
   ```powershell
   docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./local-hassp-root.crt
   certutil -hashfile ./local-hassp-root.crt SHA256
   ```
   After verifying the SHA-256 fingerprint matches your Caddy container, install it into your **Current User** Root store (requires your explicit approval; never export or trust a private key):
   ```powershell
   certutil -user -addstore Root .\local-hassp-root.crt
   ```
   To remove trust later by fingerprint:
   ```powershell
   certutil -user -delstore Root <SHA256_FINGERPRINT>
   ```

## Two-Window / Three-Profile Setup & Demo

Open three **separate browser profiles** (not tabs in the same profile):
1. **Profile C (Left Window — Server Console):** Open `https://hassp.localhost:8443/console` -> Click **Setup clients** -> **Create Demo Workspace** -> Reveal one-time dummy credentials -> Generate join codes for **A** and **B**.
2. **Profile A (Traditional Bank):** Open `https://hassp.localhost:8443/bank` -> Paste join code **A** -> Sign in as `alice_trad`.
3. **Profile B (HASSP Bank):** Open `https://hassp.localhost:8443/bank` -> Paste join code **B** -> Sign in as `bob_hassp` and complete the WebAuthn authenticator prompt (requires device PIN/biometric/passkey).

### 7-Step Live Presentation
1. In **Profile A**, click **Check balance** -> Console shows HTTP `200`, cookie guard `PASS`, proof `N/A`.
2. In **Profile B**, click **Check balance** -> Console shows HTTP `200`, session key proof, replay uniqueness, lifecycle, and risk `PASS`.
3. In **Console**, click **Cookie-only comparison** -> Shows isolated synthetic fixture outcomes without exposing raw tokens.
4. In **Profile B**, click **View history**, then stop interacting until server idle expires (`60s` default) -> Balance/history disappear; Console shows `DORMANT`.
5. In **Profile B**, click **Verify & Resume**, complete WebAuthn UV -> History restores; Console shows committed Before/After rotation (SID/AT/RT/session key changed, old generation revoked, hard expiry unchanged).
6. In **Console**, click **Old-generation test** and **Replay comparison** -> Negative fixture evidence shows `409`/`401` rejections.
7. Compare Before/After rotation metadata and measured latencies in Console.

## Testing & Verification Commands

```powershell
corepack pnpm -r typecheck
corepack pnpm exec eslint .
corepack pnpm exec vitest run tests/unit
# Start loopback test DB port for integration/security/performance suites:
docker compose -f compose.yaml -f compose.test.yaml up -d db
corepack pnpm exec vitest run tests/integration tests/security
corepack pnpm exec tsx tests/performance/run-benchmarks.ts
# After trusting ./local-hassp-root.crt:
corepack pnpm exec playwright test
```

## Safe Shutdown & Troubleshooting

- Stop stack (preserve DB and Caddy CA): `docker compose down`
- Destructive local wipe (deletes local DB & CA volumes): `docker compose down -v`
- If `ERR_CERT_AUTHORITY_INVALID` appears, verify `./local-hassp-root.crt` is trusted in CurrentUser Root store.
- If WebAuthn fails, verify your Windows Hello PIN / biometric or security key is configured and `APP_ORIGIN` matches the browser URL.

## Future Hosted Deployment Readiness (Render + Neon)

Currently **NOT DEPLOYED**. The codebase supports `APP_MODE=hosted-demo`, `DB_TLS_MODE=verify-full`, `TRUST_PROXY_MODE=render-proxy`, and `DEMO_LAB_ENABLED=false` using the same Dockerfile and SQL migrations (`apps/server/migrations/`). See [docs/10-deployment.md](docs/10-deployment.md) before any authorized deployment.
