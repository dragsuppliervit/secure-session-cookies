# 02 — System architecture and trust boundaries

## Topology

```mermaid
flowchart LR
 A[Profile A: traditional] --> H[Same-origin HTTPS]
 B[Profile B: HASSP] --> H
 C[Profile C: controller / lab] --> H
 H --> S[Fastify modular monolith]
 S --> T[Traditional authentication]
 S --> P[HASSP protocol engine]
 S --> M[Banking / monitoring / demo]
 T --> DB[(PostgreSQL)]
 P --> DB
 M --> DB
 B --> K[IndexedDB non-exportable browser keys]
 B --> W[WebAuthn authenticator]
```

Local: Caddy terminates TLS, forwards to private Fastify; Fastify serves built React assets and `/api/v1/*`. Postgres private Docker network. Hosted: provider TLS/reverse proxy -> same Fastify service -> managed Postgres over TLS. Browser origin is configured per environment. No separate frontend domain, CDN requirement, external auth server, or second session service. Production startup is independent of local Compose and CA. Do not bind internal DB port publicly by default.

## Responsibility boundaries

| Component | Responsibilities | Must not do |
|---|---|---|
| React | Render state, explicit user interaction, recovery dialog, masked diagnostics | Decide authorization, expose keys/tokens, fake results |
| Client SDK | IndexedDB, cryptographic signing, exact wire bytes, metadata sync, WebAuthn ceremony, concurrency | Read HttpOnly tokens, store secrets in localStorage, auto-retry transfers |
| Shared protocol package | Version, strict schemas, errors, canonicalization, domain-separated message definitions | Depend on Node-only APIs in browser exports |
| Fastify transport | Cookie parsing, raw body capture, strict input size, request ID, origin, security headers, routes | Trust arbitrary forwarded headers or client risk/roles |
| HASSP engine | Credential validation, proof/challenge checks, lifecycle, risk, renewal, RSR, authorization | Use RT as banking access; extend hard expiry |
| Traditional engine | Random opaque bearer credential, expiry, CSRF controls, login/logout/step-up | Intentionally weaken baseline cookies or password checks |
| Banking module | Dummy accounts/history/transfers scoped to identity/workspace | Know raw credential material, automatically execute resumed transfers |
| Demo & monitor | Workspace bootstrap, membership, predefined tests, redacted events | Leak raw cookies, test third-party targets, reset global DB via browser |
| PostgreSQL | Persistent authority for state, replay uniqueness, transactions, workspace integrity | Store plaintext tokens, private keys or actual finance data |

## Workspace isolation and three clients

Use workspace isolation locally too; avoiding a special local-only data model prevents migration surprises. A workspace has random UUID, expiration (default 24h), two dummy accounts/users (one traditional A, one HASSP B), and membership records. Generate random dummy passwords on workspace creation and return once to controller over HTTPS, never log or persist plaintext. Show them as demo-only credentials and allow controller to copy them locally; do not reuse real passwords. Seed a CLI-only deterministic fixture for automated tests; never expose seeded credentials on hosted runtime. Workspace creator is controller C; controller is monitor/setup/lab only, not a banking principal. No hardcoded global demo account.

Controller creates short-lived one-time join codes for A and B (default 5 min; at least 128-bit random). Exchange code in POST body, not URL/query, for random membership cookie `__Host-HASSP-WS` (SHA-256 hash server-side; `HttpOnly; Secure; SameSite=Strict; Path=/`). Controller membership cookie is never shared with A/B. All membership requests require unexpired workspace/member; only controller can issue join codes, run tests, read workspace-wide logs, reset. Members may see own authenticated banking data and minimally necessary own status; no workspace-wide logs. Workspace cookie alone is not banking authorization. Controller is allowed to monitor security metadata even when B is dormant. Bank memberships A and B are scoped to their assigned demo mode and user. For a fair baseline bearer-only comparison, the local fixture uses an authorized synthetic same-mode membership in a separate context, not a controller or a real user session. Enforce the same membership assumptions in both modes. No banking route accepts an arbitrary workspace/user/account ID as authority. Use separate users and matching starting balances for comparable modes. Controller tests use independent synthetic fixtures, not A/B active user tokens.

Browser roles: A and B in separate real browser profiles or independent Playwright contexts (not two tabs in the same profile). C in a third. All point to same configured origin. Demonstrate real interactive A/B behavior plus controlled lab tests in C. Controller may be the dashboard on projector; no separate server per client. If controller cookie is lost, create new workspace rather than recovering controller rights without authentication. For public demo, workspace creation is rate limited and capped; cleanup expired workspaces. Reset invalidates old workspace/members/sessions/challenges, provisions a new workspace and returns new controller membership; do not silently restore old sessions. For a shared-host demo, avoid global admin endpoints entirely.

## Trust boundaries and deployment portability

- Browser storage, network input, frontend countdown, IP/UA and client action claims are untrusted. Server can verify signed origin-specific proof, not human attention or physical device identity.
- TLS protects traffic; same-origin and Strict cookies reduce CSRF, but XSS or local malware may use browser keys and cookies without exporting them. No claim of hardware attestation.
- Configured public origin is the source of truth for WebAuthn origin, RP ID and request proof origin. Do not derive these from attacker-controlled Host headers. Trust proxy only for known topology; sanitize headers at proxy; no app auth decisions based solely on client IP.
- Browser-held keys are origin scoped; local-to-hosted migration requires new registration/login, not copying keys/credentials. Each hosted workspace starts fresh dummy data.
- Store auth state in database rather than process memory; restart preserves valid sessions until their server deadlines. Ephemeral metrics may be process-local only if labeled. Monitoring reconnect uses event cursor. No reliance on a single local filesystem or in-memory timer for security.
- All endpoint queries scoped to membership workspace AND authenticated user/family where applicable. Use explicit workspace predicates and composite FK constraints, not just unguessable IDs. Tests cover cross-workspace ID collisions/access attempts.

## Module interfaces and dependency direction

Shared types -> client/server. Route handlers -> services -> transaction/repository helpers -> Postgres. Authentication services return an internal principal `{ workspaceId, userId, familyId?, generationId?, mode, verifiedAt? }`, not raw request body identity. Bank handlers consume principal and run in the same transaction as protected mutating authorization. Use injected `Clock` internally for tests (not an API), one source of time for consistency. Authentication middleware must not separately commit state-changing authorization and then execute business action in a different transaction. Use explicit transaction boundary and per-family lock ordering. Read-only requests may also lock family for simplicity and snapshot consistency. Do not hold DB locks across browser user interaction or network streaming.

## Visible application routes
`/` redirects to `/console` (or a small two-link launcher, no separate product landing page); `/console` is controller-only after workspace bootstrap; `/bank` is the isolated A or B join/login/active/recovery surface. Mode comes from server membership, not an untrusted query string. One bank view template; no separate recovery, comparison, lab or admin application. SPA routes do not bypass API authorization. See UI contract.
