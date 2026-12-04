# IMPLEMENTATION_STATUS

- **Revision/commit:** Fresh start implementation (2026-12-03)
- **Environment:**
  - OS: Windows
  - Node: `v24.19.0`
  - pnpm: `12.25.1` (via Corepack)
  - Docker: `29.10.1`, Compose `v5.8.1`
  - DB image: `postgres:18.4`
  - Proxy image: `caddy:2-alpine`
  - Browsers installed: Google Chrome, Microsoft Edge
- **Approved scope and spec deviations:**
  - Port 443 is currently occupied by an unrelated existing Docker Compose container (`hassp-caddy-1`). Per `docs/10-deployment.md`, this fresh repository uses a distinct Compose project name (`hassp-final`), separate volumes (`hassp_final_pgdata`, `hassp_final_caddy_data`, `hassp_final_caddy_config`), and defaults to `https://hassp.localhost:8443` (`HTTPS_PORT=8443`, `WEBAUTHN_RP_ID=hassp.localhost`) so no existing containers, volumes, or CA trust are modified.
  - Local Caddy public root CA exported to `./local-hassp-root.crt` (`SHA256: 692df228e51032d9eb191df34bf204a13819bf2c767958a804e5556abf98b875`), **NOT** installed into Windows trust store pending explicit user approval.

## Gates G01–G08

| Gate | Status | Summary |
|---|---|---|
| G01 | PASSED | Monorepo, Compose/Caddy (`https://hassp.localhost:8443`), 18-table SQL migration, Fastify + React `/console` and `/bank` healthy |
| G02 | PASSED | Cross-runtime Web Crypto <-> Node P-256 IEEE P1363 + DER negative test, JCS canonicalization, IndexedDB SDK, SimpleWebAuthn v14 adapter |
| G03 | PASSED | Workspace bootstrap/join/reset, Traditional baseline, shared banking routes, console snapshot + polling |
| G04 | PASSED | HASSP login, opaque AT/RT, `X-HASSP-Proof` verification, `(generation_id, rid)` replay ledger, AT-only renewal |
| G05 | PASSED | Lifecycle deadline normalization (persisted on denial), RSR & unlock, operation-bound WebAuthn UV, atomic regeneration, safe context restore |
| G06 | PASSED | Explainable 0–100 risk policy, transfer prepare/step-up/confirm, 7-scenario isolated HTTP fixture lab, bounded SSE + reconnect/fallback, Setup & Guide drawers |
| G07 | BLOCKED | Unit (8/8), Integration (5/5), Security (5/5), Benchmarks, and HTTPS Smoke PASS; Playwright trusted-CA E2E (`U01–U21`, `T35`, `T36`, `T41`, `T47`) blocked on `ERR_CERT_AUTHORITY_INVALID` awaiting user CA trust approval; `T46`/`U24` manual physical UV pending user run |
| G08 | PASSED | Concise `README.md`, `docs/testing/results.md`, `docs/research/evaluation-report.md`, and Render/Neon `hosted-demo` env validation ready |

## Security & UI Acceptance Summary
See [docs/testing/results.md](docs/testing/results.md) for the full item-by-item ledger:
- `T01–T48`: 42 PASS, 0 FAIL, 1 BLOCKED (`T47` browser CA trust), 5 NOT RUN (`T35`, `T36`, `T41`, `T46` manual physical UV, plus browser portion of `T47`)
- `U01–U24`: 2 PASS (`U22`, `U23`), 0 FAIL, 21 BLOCKED (`U01–U21` browser CA trust), 1 NOT RUN (`U24` manual dry run)

## Local Startup Steps
1. Ensure `.env` exists (already generated locally from `.env.example`; never committed).
2. Run `docker compose up --build -d` (currently running and healthy at `https://hassp.localhost:8443`).
3. **One-time CA trust (requires your explicit approval):**
   - Verify SHA-256 of `./local-hassp-root.crt` is `692df228e51032d9eb191df34bf204a13819bf2c767958a804e5556abf98b875`.
   - Run: `certutil -user -addstore Root .\local-hassp-root.crt`

## Hosted Readiness
- Config verified locally (`APP_MODE=hosted-demo` Zod checks + Dockerfile + migrations): YES
- Public URL deployed: NO (not deployed; no cloud account/cost incurred)

## Next Concrete Actions
1. Review and trust `./local-hassp-root.crt` in CurrentUser Root store (`certutil -user -addstore Root .\local-hassp-root.crt`).
2. Run `corepack pnpm exec playwright test` to complete `U01–U21` and `T35/T36/T41/T47` with trusted HTTPS.
3. Open `https://hassp.localhost:8443/console` and `https://hassp.localhost:8443/bank` across 3 Chrome profiles to complete `T46` (physical WebAuthn UV) and `U24` (7-step dry run).
