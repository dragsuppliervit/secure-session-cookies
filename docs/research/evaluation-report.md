# HASSP Research & Engineering Evaluation Report

## 1. Abstract & Scope
HASSP (Hybrid Adaptive Secure Session Protocol) is an educational application-level session management prototype combining separated access (`HASSP1.A.*`) and recovery (`HASSP1.R.*`) opaque bearer cookies, non-exportable browser P-256 device and per-generation session keys, RFC 8785 canonical signed HTTP request proofs (`X-HASSP-Proof`), PostgreSQL transactional replay/lifecycle enforcement, and WebAuthn user-verified Regenerative Session Recovery (RSR). This prototype compares HASSP against a conventional secure-cookie baseline (`__Host-TRAD-SID`) in an isolated two-window dummy bank demonstrator. It is not a production banking standard and makes no claim of global novelty or defense against full client/XSS compromise.

## 2. Implemented Architecture & Protocol Invariants
- **Single-origin HTTPS:** Caddy terminates TLS -> Fastify v5 serves React/Vite SPA and `/api/v1/*` -> PostgreSQL 18.4 (18 tables, composite `(workspace_id, id)` foreign keys, immutable `absolute_expires_at` triggers).
- **Dual-Credential Architecture (DCA):** `ACCESS` tokens expire every 120s and authorize banking routes only while `ACTIVE` with current session key proof. `RECOVERY` tokens are capped at the 900s hard deadline, never authorize banking data, and authorize `CONTROL` (device key), `RENEW_*` (session key while `ACTIVE`), and `RECOVER_*`/`UNLOCK_*` (device key + new session key + WebAuthn UV).
- **Atomic RSR:** Consumes one-time challenge, inserts unique `(generation_id, request_id)` replay proof, revokes prior generation and all credentials, creates generation `n+1`, new `SID`, new session key, fresh `AT`/`RT`, restores allowlisted safe UI context, and preserves original `absolute_expires_at`.

## 3. Observed Evaluation Summary
- **Security tests:** All implemented unit (8/8), real PostgreSQL integration (5/5 suites), and negative security/isolation tests (5/5 suites) passed after final fixes. See [results.md](../testing/results.md).
- **Latency & Wire Overhead (100 samples + 10 warmup, Fastify inject + Postgres 18.4):**
  - Traditional GET: `13.659 ms` median (`26.181 ms` p95); `120` cookie bytes.
  - HASSP GET: `25.606 ms` median (`30.796 ms` p95, `+11.95 ms` median server overhead for P-256 verification, replay insert, and family row locking); `539` proof header bytes + `199` cookie bytes; P-256 signing `0.504 ms` median.
- **Fairness & Friction Caveat:** Initial HASSP login requires WebAuthn registration/authentication UV, and HASSP transfer step-up uses WebAuthn UV + full rotation whereas the Traditional baseline uses password re-verification. Strength and latency are therefore not equivalent and are reported separately.

## 4. Known Limitations & Pending Manual Gates
- Same-origin XSS or compromised OS/browser runtime can still invoke non-exportable Web Crypto keys and read/submit requests from the victim's origin.
- Syncable platform passkeys do not guarantee strict physical hardware binding; the separate IndexedDB P-256 device key provides browser-profile continuity.
- **Pending manual gates:** Host CurrentUser trust approval for `./local-hassp-root.crt` (unblocking trusted-CA Playwright E2E `U01–U21`) and `T46` manual physical authenticator verification.
- **Hosted deployment:** `NOT DEPLOYED` (Render + Neon configuration is ready via `APP_MODE=hosted-demo`, `DB_TLS_MODE=verify-full`, `DEMO_LAB_ENABLED=false`).
