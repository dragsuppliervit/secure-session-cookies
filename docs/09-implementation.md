# 09 — Technology stack, code structure and implementation sequence

## Stack (approved direction)

| Layer | Selection | Notes |
|---|---|---|
| Runtime | Node.js supported LTS, TypeScript | Verify current supported LTS and dependencies; pin Node image, package manager and lockfile |
| UI | React, Vite, React Router, Tailwind CSS | Lucide React, Recharts only when useful |
| Server | Fastify, @fastify/cookie, @fastify/helmet, @fastify/rate-limit, @fastify/static | Match major versions; same-origin production build; no CORS plugin unless justified |
| Database | PostgreSQL, `pg`, Drizzle ORM, drizzle-kit | SQL migrations, constraints, locks, small connection pool |
| Crypto | browser Web Crypto, Node crypto, Argon2id (`argon2`), RFC8785 canonicalization library | P-256 / SHA-256, CSPRNG, no custom primitives |
| UV | @simplewebauthn/browser + @simplewebauthn/server | Verify current APIs, exact origin/RP, required UV |
| Validation/log | Zod, Pino (Fastify logger) | Shared strict schemas; log allowlist/redaction |
| Browser storage | IndexedDB native or minimal vetted wrapper | Non-exportable CryptoKey structured clone; no tokens |
| Build/test | pnpm workspaces, ESLint, Prettier, Vitest, Playwright | CDP virtual authenticator in tests; OWASP ZAP local scan optional tool availability |
| Local deployment | Docker Compose, Caddy local TLS, Postgres | Same compiled app as hosted |
| Future deployment | Render Node/Docker web service + Neon Postgres | Verify free tier / SSE / connection limits before publishing; GitHub repo optional |

Do not invent latest versions. Inspect official package docs and verify resolved compatibility with a small spike, check Node engine requirements and lock exact tested versions via pnpm lock. Record `node --version`, `pnpm --version`, DB image, OS/browser version. Avoid dependency-heavy wrappers and major upgrades after demo is stable. No Redis, JWT, microservices, or separate frontend host needed. Keep Fastify plugins scoped and small. Prefer one Node process and PostgreSQL. Build dev/watch optional; production Compose uses compiled client and server.

## Repository layout (target, adapt without empty placeholders)

```text
hassp/
├── AGENTS.md
├── BUILD_PROMPT.md
├── README.md
├── IMPLEMENTATION_STATUS.md
├── package.json
├── pnpm-workspace.yaml
├── pnpm-lock.yaml
├── tsconfig.base.json
├── .env.example
├── .gitignore
├── .dockerignore
├── compose.yaml
├── Dockerfile
├── apps/
│   ├── client/
│   │   ├── package.json
│   │   ├── vite.config.ts
│   │   └── src/
│   │       ├── main.tsx / App.tsx
│   │       ├── pages/ (ConsolePage, BankPage; inline join/login/recovery)
│   │       ├── features/ (auth, banking, session, monitoring, tests)
│   │       ├── components/ (timers, state, credential fingerprints, event list)
│   │       ├── hooks/ (session, recovery, events)
│   │       └── styles/
│   └── server/
│       ├── package.json
│       ├── drizzle.config.ts
│       ├── migrations/
│       └── src/
│           ├── app.ts (buildApp dependencies, testable)
│           ├── server.ts (listen, startup, graceful shutdown)
│           ├── config/ (validated env, clock)
│           ├── database/ (schema, pool, migration, transaction helpers)
│           ├── plugins/ (cookie, helmet, rate limit, raw body, error handler)
│           ├── middleware/ (workspace, origin, principal, route guards)
│           └── modules/
│               ├── workspace/ (bootstrap, join, isolation, reset)
│               ├── traditional/ (login, baseline sessions, step-up)
│               ├── hassp/
│               │   ├── authentication/ (pending login and key/UV flow)
│               │   ├── credentials/ (tokens, cookies, rotation)
│               │   ├── cryptography/ (proof, key, challenge verification)
│               │   ├── devices/ (registration and revocation)
│               │   ├── sessions/ (family, lifecycle, deadlines)
│               │   ├── recovery/ (RSR, unlock, atomic regeneration)
│               │   ├── renewal/ (AT-only renewal)
│               │   ├── risk/ (rules and policy)
│               │   ├── replay/ (unique request IDs)
│               │   └── authorization/ (access and step-up)
│               ├── webauthn/ (library adapter, no generic auth grant)
│               ├── banking/ (dummy account/history/intents/confirm)
│               ├── monitoring/ (redacted events, SSE, metrics)
│               └── demo/ (allowlisted fixtures, results)
├── packages/
│   ├── hassp-protocol/src/ (types, schemas, constants, JCS, error codes)
│   └── hassp-client/src/ (client, key store, signer, transport, tab coordinator)
├── tests/ (unit, integration, security, e2e, performance)
├── infrastructure/ (caddy, docker/optional, render/optional)
├── scripts/ (migrate, seed test, smoke, cleanup, demo)
└── docs/ (this specification plus research, architecture, testing, ADRs)
```

Names illustrative; group tiny modules instead of one function per file if clearer. Enforce dependency direction, no circular imports. Shared protocol package exports browser-compatible types and JCS; Node-only crypto in server. Use ESM or coherent chosen module format; verify package exports and build order in monorepo. Fastify app factory injects DB/clock/logger for test, no listen on import. Unit tests independent of DB; integration tests explicitly use real DB. Avoid shipping test helpers in runtime image. UI route lazy-loading optional. `pnpm build` compiles packages in dependency order, server serves correct built assets path regardless working directory. SPA fallback only non-API GET; `/api` 404 JSON, never HTML error page.

## Implementation milestones — build vertically, keep UI visible

Do not implement eighteen isolated backend modules before a usable screen. Use the following eight gates, each with an observable UI action or independently executable test. Keep the same approved backend and stack. Create only needed files. All gates initially NOT STARTED.

| Gate | Build | Visible/testable completion |
|---|---|---|
| G01 | Workspace, local HTTPS, PostgreSQL migrations, React/Fastify, route skeleton | `/console` shows actual API and DB readiness; `/bank` shows real join/login availability (not fake active state); Compose health and TLS verified or explicit blocker |
| G02 | Browser crypto and UV feasibility, IndexedDB, P1363, actual WebAuthn library | Real cross-runtime signature and UV tests; no app login shortcuts; verify on chosen origin |
| G03 | Workspace creation/join/reset, traditional baseline, dummy account/history, basic controller polling/event feed | Open C/A; login and Check balance; console shows actual 200, cookie issuance policy and proof N/A; baseline expiry and logout work |
| G04 | HASSP login, keys, opaque credentials, signed access and replay checks, SDK, status/activity/renewal | Open C/B; login and Check balance; actual per-check detail, correct key and generation metadata; owned fixture denies missing proof; renewal keeps hard deadline |
| G05 | Lifecycle, RSR/unlock, operation-bound UV, atomic regeneration, safe context and key sync | Actual idle hides bank data; Verify & Resume restores history and console shows committed before/after; old gen rejected; concurrency and lost response tests |
| G06 | Risk, transfer/step-up, scoped local test runner, SSE and fallback, console polish | Real fixture comparison, replay result, optional risk/transfer controls, controller reset, guide, no extra screen; two-window manual dry run |
| G07 | Full security and UI regression, physical authenticator manual gate, benchmarks, secret diagnostics audit | T01–T48 and U01–U24 ledger; actual metrics; fail/blocked gates explicit; fresh local build; no credential leakage |
| G08 | Local handover, future hosting readiness and academic documentation | Short README, startup/stop/troubleshoot, preflight, provider configuration, evidence and known limitations; no public deployment |

G01/G02 may overlap; avoid polishing visuals while guards are incomplete. G03 must produce actual visible backend behavior early. No fake telemetry. Do not wait until G06 to render security fields that already exist. Add capability only after real backing route exists; disabled/Not implemented label during development, not fake sample data. Use real DB integration and browser testing for each security slice. For missing infrastructure, continue independent work but do not claim integrated success. Keep acceptance matrix detailed; no optional features before core gates.

## Project scripts and developer ergonomics

Root commands (document actual flags/paths): `pnpm install`, `pnpm dev` (optional secure reverse proxy), `pnpm build`, `pnpm start`, `pnpm lint`, `pnpm typecheck`, `pnpm test`, `pnpm test:integration`, `pnpm test:security`, `pnpm test:e2e`, `pnpm test:performance`, `pnpm db:migrate`, `pnpm db:seed:test`, `pnpm format:check`. `docker compose up --build` primary demo; `docker compose down` leaves volume, `docker compose down -v` explicitly destructive local-only. Provide `pnpm demo:smoke` for owned local stack. Test scripts refuse unsafe hosted DB. `.env.example` nonsecret placeholders. No secrets committed. Graceful shutdown closes SSE, worker and DB pool; readiness false during startup/migration or DB outage. Migrations run once at startup with advisory lock (or explicit migrate service) and fail readiness on error. No runtime schema push/drop.

## Implementation status template

```markdown
# IMPLEMENTATION_STATUS
- Revision/commit:
- Environment: OS, Node, pnpm, Docker, DB, browser
- Approved scope and spec deviations:
- Gate G01..G08: NOT STARTED / IN PROGRESS / PASSED / BLOCKED
- For each: changed files, commands run, observed output summary, tests, blockers
- Security test matrix: link to results, actual pass/fail/not run counts
- Manual browser evidence: authenticator, secure origin, three profiles
- Local startup steps and known limitations
- Hosted readiness: config verified? public URL deployed? (default NO)
- Next concrete actions
```

Do not write PASS before executing. If package API mismatch or unexpected behavior, check official docs, write a minimal reproduction, choose compatible pinned versions or justified alternative; maintain protocol security. If a required tool cannot run, report exact failure and steps to reproduce; do not fabricate. User owns deployment decision. Final response from Codex should summarize what exists, run commands, observed tests, blockers, and no unverified hosting claim.
