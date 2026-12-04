# 06c — Backend integration and telemetry contract

## Non-negotiable boundaries

Implement Fastify/PostgreSQL, security modules, Drizzle migrations, Web Crypto SDK, SimpleWebAuthn, Caddy/Compose, same-origin architecture and workspace isolation. No raw cookie exposure or access to protected data via controller. Preserve protocol version and exact canonicalization, proof purpose/key choice, expiry, single-use challenge, transactional replay and rotation rules. Do not weaken Origin checks, CSRF, CSP, TLS validation, cookie attributes or authenticator UV. No separate authentication mode for demo convenience. No duplicate DB or new service. Build from an empty repository; integrate telemetry with the actual guards from the first baseline request.

## Route inventory (fresh implementation)

Paths are relative to `/api/v1`; docs/05-api.md is normative. Implement the SDK and actual routes together; avoid redundant endpoints.

| UI action | Required API contract |
|---|---|
| Health | GET `/health/live`, `/health/ready` |
| Create/join/reset | POST `/demo/workspaces`, `/demo/join-grants`, `/demo/join`, `/demo/reset`; GET `/demo/workspace` |
| Traditional login/status/activity/logout | `/traditional/login`, `/traditional/session`, `/traditional/activity`, `/traditional/logout` |
| HASSP login | `/hassp/login/start`, `/hassp/login/keys`, `/hassp/login/complete`, `/hassp/login/cancel` |
| HASSP passive status | GET `/hassp/session/status` via RT/CONTROL and device proof |
| Context/activity | `/hassp/session/context`, `/hassp/session/activity` |
| Renew | `/hassp/renew/start`, `/hassp/renew/complete` |
| Recover/unlock | `/hassp/recovery/start`, `/hassp/recovery/complete`, `/hassp/unlock/start`, `/hassp/unlock/complete` |
| Logout | `/hassp/session/logout` with valid scoped proof |
| Balance/history/transfer | `/banking/:mode/account`, `/banking/:mode/transactions`, specified prepare/step-up/confirm routes |
| Console | `/monitor/*`, `/demo/tests/run`, results as specified |

Implement SDK: protected requests signed using exact body bytes and actual cookie-bound CID, server rechecks all state and deadline predicates; no direct unauthenticated fetch from UI. Context restore contains allowlisted route/filter only. New session generation and credentials installed only after successful server rotation and response reconciliation. Protect pending/committed key lifecycle and multiple-tab coordination. No automatic retry of sensitive writes. Monitor controller authenticated independently; never use the bank user's credentials to subscribe to controller stream.

## Safe server console data contract (proposed read-model, adapt to current implementation)

Use workspace-scoped monitor snapshot/event tables and SSE. Use security audit rows; supplement request summaries only where necessary. If introducing a DTO or additive endpoint, keep it controller-only, same origin, no-store, bounded and strict. Do not expose DB entities directly. Example conceptual types (not a new normative wire protocol):

```ts
type Decision = 'PASS' | 'FAIL' | 'NOT_EVALUATED' | 'NOT_APPLICABLE' | 'UNKNOWN';
type SafeCheck = { label: string; result: Decision; reasonCode?: string };
type RequestSummary = {
  id: string; at: string; clientLabel: string; mode: 'traditional' | 'hassp' | 'lab' | 'unknown';
  method: string; routeTemplate: string; httpStatus: number; elapsedMs: number;
  category: 'bank' | 'auth' | 'recovery' | 'security' | 'passive' | 'lab';
  checks: SafeCheck[]; safeResultCode?: string;
};
type CredentialView = {
  label: string; fingerprint?: string; status: string; expiresAt?: string;
  issuancePolicy?: { secure: boolean; httpOnly: boolean; sameSite: string; path: string; hostOnly: boolean };
};
```

These fields are display metadata only. No client can set them to influence access. Public identifiers fingerprinted according to original rules. No raw token hash, actual headers, body, URL query, passwords, authenticator response, full proof or challenge, IP, filesystem path, database error, raw identifiers of other tenants. Route templates rather than URL query text. Credentials derive from current database records, not from browser guesses. Do not infer check pass from a 200 alone: only emit if guard actually evaluated. Record actual final status/duration via request lifecycle hooks; do not include raw request object. Associate request only after verified membership or known isolated fixture ownership; unknown unauthorized requests must not leak data across workspaces. If request cannot safely be associated, keep generic server logs outside tenant view. Render masked reason categories with appropriate authorization. Never display public health request body or secrets.

### Rotation evidence

Use real transaction audit evidence and current records to build a before/after read model. Use revocation/generation audit rows and public fingerprints; do not retain old raw credentials. Capture committed rotation metadata from actual transaction, not from UI click or precommit provisional event. Include reason, previous/new generation, before/after SID and credential fingerprints, session key fingerprint, device fingerprint, hard expiry, revocation status, safe context, commit time. If audit data doesn't record enough, include sanitized metadata at the transactional event emission point; define schema in initial migrations. Mark unavailable fields as unknown. AT-only renewal may retain SID/gen/session key/RT; show that difference. Distinguish actual session revoked status from negative tests run on synthetic fixture. Verify the original invariant remains true in PostgreSQL with integration tests.

### Stream behavior and retention

Implement controller-only bounded SSE with polling fallback; start with polling for the first runnable slice (target 1–2 seconds), then add SSE before final acceptance. Do not add WebSockets just for appearance. Stream/poll controller membership only, not bank session activity. Authorize each request and bound stream lifetime, terminate on workspace expiry/reset/revocation; reconnect with backoff and safe cursor. Deduplicate IDs, order deterministically, show last received timestamp. Fetch a current snapshot on reconnect and distinguish stale/offline. Limit recent events (e.g. latest 50–100 in UI; retention policy/caps on server), page history. Filter passive status/health/monitor traffic; avoid logging monitor requests into their own live stream. Limit per-workspace telemetry and test rate; no unbounded memory arrays. Never expose global server logs to hosted visitors. Keep security audit independent of UI convenience; do not drop required security events.

## Simplified client state contract

UI derives bank screen from actual SDK state + last authoritative server metadata. Maintain separate transport state (online/stale/unknown) and auth state. On idle visual timer zero, hide protected data pending server confirmation; use verified status request, not a mutation. On successful recovery, reconcile committed key/cookies through SDK, update safe context and fetch data anew. On status errors, distinguish expired/dormant/locked/invalid/terminated based on authorized codes; unverified generic errors show sign-in or retry guidance, not sensitive internal state. Keep safe redirects allowlisted. On logout clear local protected state; distinguish confirmed revocation vs local sign-out if server not reachable. On workspace reset/expiry discard console cache and client state. No persisted sensitive React/query cache. Keep session-specific keys non-exportable in IndexedDB, raw authentication secrets only in secure cookie issuance.

## Security and hosted constraints

No public diagnostics or admin-style unrestricted introspection. All console requests scope controller's workspace, role verified on server. Monitor does not reveal other visitor data, live bank balance, raw identifiers or grant codes. Setup credential reveal remains limited to own workspace's issuance flow, not telemetry. Rate limits, Origin validation, CSP, no-store, server-owned policy, and database tenant filters stay enforced. Test UI uses bounded allowlisted fixture scenarios; hosted disable by default unless explicitly proven safe. Keep local launcher and virtual authenticator tooling out of public build/runtime. Future Render/Neon uses configured public origin/RP ID, HTTPS, PostgreSQL TLS, approved proxy policy and same migrations. No local CA keys/certs baked into hosted artifact. No system trust change without explicit approval; no public deployment in this build.

### Concrete persistence and UI contract
Use `security_events` for typed REQUEST_COMPLETED and ROTATION_COMMITTED events with workspace sequence. Store final HTTP status after actual response decision; append committed rotation snapshot inside the rotation transaction. Controller snapshot resolves state at server time, uses safe fingerprints and reports observed time. Request summaries have fixed allowlisted fields; keep latest 50–100 visible, older bounded by cursor. Unknown workspace requests are never attached to a tenant. No new service, global admin dashboard or raw wire capture. Use real fixture results, not UI-generated test outcomes.
