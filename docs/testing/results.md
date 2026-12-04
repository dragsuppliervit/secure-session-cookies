# HASSP Acceptance Evidence & Test Results Ledger

- **Execution Date:** 2026-12-03
- **Environment:** Windows host, Node `v24.19.0`, pnpm `12.25.1`, Docker `29.10.1` / Compose `v5.8.1`, PostgreSQL `18.4`, Caddy `2-alpine`, Chrome installed (`C:\Program Files\Google\Chrome\Application\chrome.exe`)
- **Target Local Origin:** `https://hassp.localhost:8443` (`WEBAUTHN_RP_ID=hassp.localhost`, `COMPOSE_PROJECT_NAME=hassp-final`)

## 1. Automated Command Runs Observed

| Check | Command | Outcome | Notes |
|---|---|---|---|
| Typecheck | `corepack pnpm -r typecheck` | PASS | 0 errors across `@hassp/protocol`, `@hassp/client-sdk`, `@hassp/client`, `@hassp/server` |
| Lint | `corepack pnpm exec eslint .` | PASS | 0 errors, 0 warnings |
| Production Build | `corepack pnpm --filter ... build` | PASS | Protocol, SDK, Vite client bundle, Server compiled cleanly |
| Unit & Interop | `corepack pnpm exec vitest run tests/unit` | PASS | 8/8 tests passed (including Web Crypto <-> Node P-256 IEEE P1363 + DER negative) |
| Postgres Integration | `corepack pnpm exec vitest run tests/integration` | PASS | 5/5 multi-scenario suites passed against real PostgreSQL 18.4 (`hassp_test`) |
| Security & Isolation | `corepack pnpm exec vitest run tests/security` | PASS | 5/5 multi-scenario suites passed against real PostgreSQL 18.4 (`hassp_test`) |
| Benchmarks | `corepack pnpm exec tsx tests/performance/run-benchmarks.ts` | PASS | 100 sequential GETs + 10 warmup + RSR + `pg_total_relation_size` |
| HTTPS Smoke | `NODE_EXTRA_CA_CERTS=.\local-hassp-root.crt corepack pnpm exec tsx scripts/demo-smoke.ts` | PASS | Live `/health/live`, `/health/ready`, `/console`, `/bank` over Caddy HTTPS `200` |
| Trusted-CA Browser E2E | `corepack pnpm exec playwright test` | BLOCKED | Blocked by `net::ERR_CERT_AUTHORITY_INVALID` until user approves trusting `./local-hassp-root.crt` |

## 2. Core Technical Matrix (T01–T48)

| ID | Status | Level | Observed Evidence |
|---|---|---|---|
| T01 | PASS | Integration (Postgres + Software WebAuthn) | `tests/integration/hassp-lifecycle.test.ts` — both modes login; no raw AT/RT in JSON |
| T02 | PASS | Integration | `tests/integration/hassp-lifecycle.test.ts` — signed `GET /banking/hassp/account` returns 200 & logs event |
| T03 | PASS | Security + Lab HTTP Fixture | `tests/security/hassp-security.test.ts` & `COOKIE_COPY` fixture — copied AT without proof denied 401 |
| T04 | PASS | Security + Lab HTTP Fixture | `tests/security/hassp-security.test.ts` — duplicate `rid` rejected 409 `REPLAY_DETECTED` |
| T05 | PASS | Integration | `tests/integration/hassp-lifecycle.test.ts` — passive status/polling does not extend idle; dormant persisted on 403 |
| T06 | PASS | Integration | `tests/integration/hassp-lifecycle.test.ts` — RSR rotates SID/AT/RT/key, gen+1, restores `/bank/history`, preserves hard expiry |
| T07 | PASS | Integration + Lab HTTP Fixture | `tests/integration/hassp-lifecycle.test.ts` — old AT/RT rejected 409 `GENERATION_MISMATCH` |
| T08 | PASS | Integration | `tests/integration/hassp-lifecycle.test.ts` — old key with gen-2 cookie rejected 401 `INVALID_PROOF` |
| T09 | PASS | Security | `tests/security/hassp-security.test.ts` — wrong device key rejected 401; family not locked |
| T10 | PASS | Security | `tests/security/hassp-security.test.ts` — `uv: false` WebAuthn response rejected 401 |
| T11 | PASS | Integration | `tests/integration/hassp-lifecycle.test.ts` — expired recovery challenge rolls back `RECOVERING -> DORMANT` |
| T12 | PASS | Integration | `tests/integration/hassp-lifecycle.test.ts` — consumed challenge reuse rejected |
| T13 | PASS | Integration | `tests/integration/hassp-lifecycle.test.ts` — hard expiry transitions irreversibly to 410 `SESSION_TERMINATED` |
| T14 | PASS | Integration | `tests/integration/hassp-lifecycle.test.ts` — logout terminates family; old RT returns 410 |
| T15 | PASS | Integration | `tests/integration/hassp-lifecycle.test.ts` — confirm without step-up denied 403 `STEP_UP_REQUIRED` |
| T16 | PASS | Integration (Concurrency) | `tests/integration/hassp-lifecycle.test.ts` — parallel `recovery/complete` yields `[200, 409]`, 1 CURRENT generation |
| T17 | PASS | Security | `tests/security/hassp-security.test.ts` — coarse IP/UA shift (+25) allowed and logged without logout |
| T18 | PASS | Security | `tests/security/hassp-security.test.ts` — modified JSON body rejected 401 |
| T19 | PASS | Security + Lab HTTP Fixture | `tests/security/hassp-security.test.ts` — RT with `CONTROL` on banking route rejected 401 |
| T20 | PASS | Design + Integration | DB rollback on pre-commit error; post-commit old credentials revoked atomically |
| T21 | PASS | Integration | `tests/integration/hassp-lifecycle.test.ts` — AT-only renewal keeps SID/gen/RT/key/hard expiry |
| T22 | PASS | Integration | `tests/integration/hassp-lifecycle.test.ts` — renewal after idle rejected 403 `SESSION_DORMANT` |
| T23 | PASS | Security | `tests/security/hassp-security.test.ts` — wrong WebAuthn origin rejected 401 |
| T24 | PASS | Security | `tests/security/hassp-security.test.ts` — same device/session key & reused family session key rejected 400 |
| T25 | PASS | Security | `tests/security/hassp-security.test.ts` — query mismatch & dot-segment traversal rejected |
| T26 | PASS | Unit + Security | `tests/unit/protocol.test.ts` & `hassp-security.test.ts` — stale/future `iat`, dup keys, noncanonical JSON, DER sig rejected |
| T27 | PASS | Security | `tests/security/hassp-security.test.ts` — cross-workspace cookie+AT mix rejected 401 |
| T28 | PASS | Security | `tests/security/hassp-security.test.ts` — reset revokes target workspace while leaving sibling workspace active |
| T29 | PASS | Security | `tests/security/hassp-security.test.ts` — join grant single-use; member denied `/monitor/session` & `/demo/reset` |
| T30 | PASS | Integration | `tests/integration/hassp-lifecycle.test.ts` — intent bound to exact parameters & generation |
| T31 | PASS | Integration | `tests/integration/hassp-lifecycle.test.ts` — step-up rotates gen 1->2 and binds grant to gen 2 |
| T32 | PASS | Integration + Code Inspection | Grant invalidated on dormancy/rotation/expiry (`lifecycle.ts`, `hassp.service.ts`) |
| T33 | PASS | Security | `tests/security/hassp-security.test.ts` — 5 invalid proof attempts do not alter `risk_score` or state |
| T34 | PASS | Security | `tests/security/hassp-security.test.ts` — elevated risk (`>=50`) locks family; UV unlock rotates to gen 2 |
| T35 | NOT RUN | Browser E2E | Browser IDB persistence/clear test in `tests/e2e/hassp.e2e.test.ts` (blocked on local CA trust) |
| T36 | NOT RUN | Browser E2E | Multi-tab Web Locks + BroadcastChannel coordination implemented (`tabCoordinator.ts`), browser run pending CA trust |
| T37 | PASS | Security | `tests/security/hassp-security.test.ts` — baseline CSRF/Origin & expiry enforced |
| T38 | PASS | Security | `tests/security/hassp-security.test.ts` — duplicate cookie rejected 400; `Set-Cookie` uses `__Host-` + `HttpOnly; Secure; SameSite=Strict` |
| T39 | PASS | Security | `tests/security/hassp-security.test.ts` — `Cache-Control: no-store`; zero raw tokens/passwords in monitor JSON |
| T40 | PASS | Integration + Compose | `health/ready` checks DB migrations; DB state persists across restarts; triggers enforce immutable `absolute_expires_at` |
| T41 | NOT RUN | Browser E2E | SSE stream implemented (`monitoring.routes.ts`); browser reconnect pending CA trust |
| T42 | PASS | Security | `tests/security/hassp-security.test.ts` — `hosted-demo` rejects `DEMO_LAB_ENABLED=true` & `DB_TLS_MODE=disable-local-only` |
| T43 | PASS | Security | `tests/security/hassp-security.test.ts` — replay cleanup respects `expires_at` retention |
| T44 | PASS | Integration (Concurrency) | `tests/integration/hassp-lifecycle.test.ts` — parallel `transfer/confirm` yields `[200, 409]`, single debit |
| T45 | PASS | Security | `tests/security/hassp-security.test.ts` — second login requires authentication UV, cannot replace passkey by password |
| T46 | NOT RUN | Manual Physical UV | Pending manual verification with Windows Hello / hardware security key on local browser |
| T47 | BLOCKED | Compose + Browser | Compose build, migrations, Caddy HTTPS & smoke pass; trusted-CA browser verification awaits user CA trust approval |
| T48 | PASS | Security | `tests/security/hassp-security.test.ts` — user row lock serializes registration; challenge mismatch fails closed |

## 3. UI & Presentation Matrix (U01–U24)

| ID | Status | Notes |
|---|---|---|
| U01–U21 | BLOCKED | Implemented in `apps/client` and Playwright suite `tests/e2e/hassp.e2e.test.ts`; blocked on `ERR_CERT_AUTHORITY_INVALID` until user approves trusting `./local-hassp-root.crt` |
| U22 | PASS | Verified via `tests/security/hassp-security.test.ts` (T39) + React code inspection (no secrets in `localStorage`/telemetry) |
| U23 | PASS | Verified via `loadConfig` `hosted-demo` checks + relative `/api/v1` client URLs |
| U24 | NOT RUN | Manual 7-step presenter dry run pending CA trust & physical authenticator test |

## 4. Measured Benchmark Results (`tests/performance/run-benchmarks.ts`)

- **Sample size:** 100 sequential `GET /api/v1/banking/:mode/account` after 10 warmup requests (local Fastify `inject` + Docker PostgreSQL 18.4, Argon2id test params `m=16384, t=1, p=1` for setup; GETs do not run Argon2id)
- **Traditional GET:** median `13.659 ms`, p95 `26.181 ms`
- **HASSP GET (verify JCS proof + P-256 + replay insert + family lock):** median `25.606 ms`, p95 `30.796 ms`
- **Client/Node P-256 signing:** median `0.504 ms`, p95 `0.698 ms`
- **RSR full regeneration (software WebAuthn UV + atomic rotation):** `91.74 ms`
- **Wire overhead:** `X-HASSP-Proof` = `539` UTF-8 bytes; Traditional `Cookie` = `120` bytes; HASSP `Cookie` (`WS+AT+RT`) = `199` bytes
- **Top PostgreSQL table sizes (`pg_total_relation_size`):** `security_events` `352,256 B`, `session_generations` `114,688 B`, `request_proofs` `106,496 B`
