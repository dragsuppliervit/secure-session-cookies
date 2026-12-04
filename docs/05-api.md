# 05 — REST API contract

Base `/api/v1`. JSON UTF-8, strict Zod schemas, size limits, same-origin fetch with cookies. Use configured origin and reject cross-site mutations; require exact Origin for browser state-changing POST/PATCH/DELETE, reject cross-site Fetch Metadata where present; no wildcard CORS. All routes except health, workspace bootstrap/join and static assets require valid workspace membership; authenticated routes additionally require corresponding mode credentials. No generic third-party target URL or raw-token input routes. Public responses no-store where stateful. Response envelope `{ok:true,data:...}` or `{ok:false,error:{code,message,requestId,retryAfterSeconds?}}`, server-generated requestId not proof rid. Never echo secrets, raw proofs, passwords or DB errors. Cookie headers only, no tokens in JSON. All UUIDs strict lowercase canonical UUIDv4; timestamps UTC ISO8601 except proof/challenge epoch seconds. API versions/paths defined here; update SDK/types/test docs together if changing.

## 1. Authentication labels

- Public: no membership (health/bootstrap/join only); origin + rate limit for mutations.
- WS: active workspace membership. C: controller membership (workspace-wide monitoring/lab only).
- LT: WS + pending login cookie. T: WS + valid baseline session cookie, server-side expiry. AT(P): WS + AT plus current session proof of purpose P. RT(P): WS + RT plus purpose P and key selected in protocol. No banking access via WS/LT/RT alone.
- Banking routes mode explicit using `/banking/:mode/...` where mode is `traditional` or `hassp`; validate and enforce mode. Never silently fall back to T if HASSP proof invalid. Same dummy business service behind different guards.

## 2. Health and workspace

| Method/path | Auth | Request | Successful data |
|---|---|---|---|
| GET `/health/live` | Public | none | `{status:"ok"}` minimal |
| GET `/health/ready` | Public | none | `{status:"ready"}` if migrations and DB ready; 503 otherwise |
| POST `/demo/workspaces` | Public | `{}` | workspace label, expiry, demo-only usernames/passwords once; Set-Cookie WS controller |
| POST `/demo/join-grants` | C | `{label:"A"|"B"}` | one-time join code and expiry |
| POST `/demo/join` | Public | `{code}` | role/member label, workspace expiry; WS member cookie |
| GET `/demo/workspace` | WS | none | own label, role, expiry; never other membership secrets |
| POST `/demo/reset` | C | `{confirm:true}` | new workspace data and new controller cookie, revoke old workspace; clear auth cookies in controller |

Join codes POST only. Rate-limit creation and join attempts, cap active workspaces. Workspace password returned only once; controller can reset if lost. No global reset. Membership not a user identity. For reset, workspace lock prevents concurrent banking mutation or recovery from committing after revocation. Expired membership/workspace rejects all requests.

## 3. Traditional baseline

| Method/path | Auth | Request | Data/effects |
|---|---|---|---|
| POST `/traditional/login` | WS | `{username,password}` | password verify, fresh random bearer session, Set-Cookie TRAD-SID; `{mode,state,serverNow,idleDeadline,absoluteExpiresAt}` |
| GET `/traditional/session` | T | none | state/deadlines; passive no activity |
| POST `/traditional/activity` | T | `{}` | explicit throttled interaction; updated deadline |
| POST `/traditional/logout` | WS + T if valid | `{}` | revoke current session if valid, clear cookie; generic response |
| POST `/traditional/step-up` | T | `{intentId,password}` | verify fresh password and bind one-use grant to exact intent/session; expiry |

T cookie is opaque SHA-256 hashed at rest, same secure attributes, expiry checks and rate limits as applicable. Idle expiration is irreversible for baseline; no RT or key proof. Login always fresh session token to avoid fixation. Protected read/write and activity update baseline idle deadline only when interactive; passive polling does not. Origin/CSRF controls same as HASSP. Traditional step-up password vs HASSP WebAuthn is a declared experimental difference, not proof all conventional systems are weaker.

## 4. HASSP login and authenticator enrollment

| Method/path | Auth | Request | Data/effects |
|---|---|---|---|
| POST `/hassp/login/start` | WS | `{username,password}` | pending LT cookie, `{loginId,expiresAt}`; generic credential failure |
| POST `/hassp/login/keys` | LT | `{devicePublicKey,sessionPublicKey}` | `{message,webauthn:{kind:"registration"|"authentication",options}}` bound to pending login |
| POST `/hassp/login/complete` | LT | `{challengeId,challenge,deviceSignature,newSessionSignature,webauthnResponse}` | verify possession + UV, atomically create family/generation, clear LT, Set-Cookie AT/RT, session metadata |
| POST `/hassp/login/cancel` | LT | `{}` | invalidate pending login, clear LT |

`message` exact canonical operation fields from protocol doc; browser signs canonical bytes, not arbitrary server string; ensure expected purpose/origin/key thumbprints match local keys. Options are actual SimpleWebAuthn JSON objects, shared type from installed compatible library; enforce response size/schema and verify via server library. Registration first enrollment only after password; existing account requires authentication UV, no replacement by password alone. Do not expose separate generic `/webauthn/*` endpoints; ceremonies are embedded in purpose-specific endpoints to prevent detached/reusable verification. Login challenge TTL 30s (configurable for demo/hardware; document actual), pending LT 180s. User cancels -> no session issuance; can retry fresh login. Device and session JWK normalized as protocol. Password max e.g. 128 UTF-8 bytes, username max 64; reject oversized input before expensive hash. Do not trim password. Avoid username enumeration through generic errors and reasonable timing controls.

## 5. HASSP metadata, activity and logout

| Method/path | Auth | Request | Data/effects |
|---|---|---|---|
| GET `/hassp/session/status` | RT(CONTROL), device key | none | own minimal metadata + current state/deadlines, safe context only if ACTIVE (context fetched via AT preferred); no banking data, passive |
| POST `/hassp/session/activity` | AT(ACTIVITY) | `{}` | update idle deadline only while ACTIVE |
| GET `/hassp/session/context` | AT(ACCESS) | none | allowlisted route, selected tab/filter |
| PUT `/hassp/session/context` | AT(ACCESS) | `{lastRoute,selectedTab?,historyFilter?}` | validated allowlisted safe context only; explicit action, not polling |
| POST `/hassp/session/logout` | RT(CONTROL) or AT(ACCESS) | `{}` | revoke family and all generation credentials/challenges/grants; clear cookies |

Session metadata shape (all IDs nonsecret, but only returned to authenticated client): `{mode:"hassp",state:"ACTIVE"|"DORMANT"|"RECOVERING"|"LOCKED",sid,generation,access:{cid,expiresAt,status},recovery:{cid,expiresAt},serverNow,idleDeadline,recoveryDeadline:null|string,absoluteExpiresAt,riskLevel,recoveryCount}`. Return AT cid only if current credential record exists (may be expired/rotated; return current latest with status; no token). RT current record required. Device identity stored in SDK local index keyed by configured origin/workspace/user; metadata returned after login/recovery/renewal. Status cannot return data based on raw cookie alone. If RT absent/invalid or local key/meta missing, show fresh login; do not expose identifier discovery endpoint. On verified expired family return TERMINATED code with no sensitive details, otherwise generic 401. Logout must not report server revocation if no verifiable family; clear local cookies and state with generic result; UI distinguish local sign-out vs confirmed server logout where verifiable.

## 6. Renewal and recovery operations

| Method/path | Auth | Request | Data/effects |
|---|---|---|---|
| POST `/hassp/renew/start` | RT(RENEW_START), session key | `{}` | `{message}` one-use renewal challenge; ACTIVE only, before idle/hard |
| POST `/hassp/renew/complete` | RT(RENEW_COMPLETE), session key | `{challengeId,challenge,sessionSignature}` | rotate AT only, Set-Cookie AT, metadata |
| POST `/hassp/recovery/start` | RT(RECOVER_START), device key | `{newSessionPublicKey}` | DORMANT only, `{message,webauthn:{kind:"authentication",options}}`; RECOVERING |
| POST `/hassp/recovery/complete` | RT(RECOVER_COMPLETE), device key | `{challengeId,challenge,deviceSignature,newSessionSignature,webauthnResponse}` | verify exact challenge, UV and proofs, atomic regeneration, Set-Cookie AT/RT, metadata |
| POST `/hassp/unlock/start` | RT(UNLOCK_START), device key | `{newSessionPublicKey}` | LOCKED only; operation bound, RECOVERING |
| POST `/hassp/unlock/complete` | RT(UNLOCK_COMPLETE), device key | same recovery complete fields | verify and regenerate, or require fresh login per policy |

Complete body contains no arbitrary user/family/key IDs; binding reconstructed from server challenge. Header proof covers all bytes. Use session metadata of *old* generation until full regeneration succeeds; new session signature proves possession of proposed new key. Challenge can expire, retry by starting after previous invalidation. At most one completion. Conflict if stale/current state mismatch. No public cancel that restores ACTIVE; if user cancels WebAuthn, pending recovery expires and previous dormant/locked state restored, or optional device-verified cancel returns only prior nonactive state with no new deadline. No access during RECOVERING.

## 7. Dummy banking and sensitive operations

| Method/path | Auth | Request | Data/effects |
|---|---|---|---|
| GET `/banking/:mode/account` | T or AT(ACCESS) by explicit mode | none | own dummy account number masked, balance decimal string, currency, displayName |
| GET `/banking/:mode/transactions` | same | `?limit=20&cursor=...` optional opaque validated cursor | own records, pagination, decimal strings |
| POST `/banking/:mode/transfer/prepare` | same | `{destinationCode,amount,idempotencyKey}` | immutable intent `{intentId,amount,currency,destinationLabel,expiresAt,stepUpRequired:true}` |
| POST `/hassp/step-up/start` | AT(STEP_UP_START) | `{intentId,newSessionPublicKey}` | exact intent challenge + WebAuthn options, no transfer effect |
| POST `/hassp/step-up/complete` | AT(STEP_UP_COMPLETE) | `{challengeId,challenge,deviceSignature,newSessionSignature,webauthnResponse}` | verify UV and key possession, regenerate, rebind one grant to new gen, Set-Cookie AT/RT, `{session,intentId,grantExpiresAt}` |
| POST `/banking/:mode/transfer/confirm` | T or AT(ACCESS) by mode | `{intentId}` | consume valid grant + debit dummy account once; transaction ID and updated dummy balance |

Prepare does not debit. Server computes operation hash and validates amount exact positive decimal, two fractional digits, capped to 10000.00 demo units, sufficient balance on confirmation, allowlisted fake destination (e.g. DEMO_PAYEE_01). Confirm cannot change amount/destination; step-up verification is for that exact intent. Same session/family + current generation and workspace/user required. Step-up rotation invalidates old AT/RT/SID/key; UI uses new metadata for confirm. No silent retries or automatic execution after recovery. Read-only requests explicitly initiated by user may count activity; background polling must use passive status endpoints, not account reads. Context only restore navigation/filter; not transfer intent approvals.

## 8. Monitoring and test lab

| Method/path | Auth | Request | Data/effects |
|---|---|---|---|
| GET `/monitor/session` | C | optional mode filter allowlisted | sanitized state of workspace demo sessions: fingerprint/gen/deadlines/counts |
| GET `/monitor/events` | C | `after`, `limit` capped | redacted workspace events ordered by sequence |
| GET `/monitor/metrics` | C | none | actual aggregated counts/latencies and sample counts |
| GET `/monitor/stream` | C | `after` cursor or Last-Event-ID | SSE scoped to workspace, recheck membership periodically, bounded stream |
| POST `/demo/tests/run` | C | `{scenarioId}` enum only | execute bounded synthetic fixture test(s), real observed result, durations, event IDs |
| GET `/demo/results` | C | optional validated scenario enum | previous scoped results or events derived from actual run |

Controller uses WS membership on monitor stream, not banking credentials, so it can see B dormant while B remains protected. Native EventSource okay for this controller-only stream (same-origin membership cookie, no proof header); other future authenticated HASSP streams would need signed fetch and stream lifetime policy. SSE `Content-Type:text/event-stream`, `Cache-Control:no-store`, disable buffering where supported, heartbeat comment every 15–25s, cursor `id:` from event sequence, bounded duration e.g. 60s then reconnect with backoff; verify workspace/membership every heartbeat, immediately stop on known revoke/expiry. On disconnect clear timers/listeners. Fallback polling `/monitor/events?after=...` every 2–5s with backoff, no effect on bank idle timer. DB is durable event authority; do not depend on process-only SSE state. No raw proof, token, password, full IP/UA or private data in event payload. Fingerprints e.g. first 8 hex chars of hash for masked display; never full stored token hash. Restrict event/metric size and request rates.

Lab scenarios enum e.g. `COOKIE_COPY`, `REPLAY`, `OLD_GENERATION`, `WRONG_KEY`, `WRONG_PURPOSE`, `EXPIRED_PROOF`, `CONCURRENT_ROTATION` where fixtures permit real cryptographic/auth transitions. Use test-owned synthetic credentials only, not arbitrary raw input or real user session extraction. Scenarios requiring interactive real WebAuthn shown via B manual workflow or automated browser tests; hosted test runner must not use a UV bypass. Hosted interactive test runner is disabled by default. If a scenario cannot safely run in hosted mode return `SCENARIO_UNAVAILABLE` and show manual/automated alternative. No URL, script, arbitrary headers/body or token inputs. Actual baseline vs HASSP HTTP/guard outcomes captured; if fixture invokes service rather than real HTTP, label level. Bound time/concurrency; cleanup fixture records. See docs/06-experience.md, docs/06c-telemetry.md and docs/08-testing.md.

## 9. Error contract

| Status | Codes | Meaning / behavior |
|---|---|---|
| 400 | INVALID_REQUEST, INVALID_AMOUNT | malformed schema, generic validation |
| 401 | INVALID_CREDENTIAL, PROOF_REQUIRED, INVALID_PROOF, CREDENTIAL_EXPIRED | generic unauthorized for unverified clients; no existence oracle |
| 403 | SESSION_DORMANT, SESSION_LOCKED, STEP_UP_REQUIRED, FORBIDDEN, ORIGIN_REJECTED | specific only after sufficient authentication/context; otherwise generic |
| 409 | REPLAY_DETECTED, GENERATION_MISMATCH, CHALLENGE_CONSUMED, OPERATION_CONFLICT, INSUFFICIENT_FUNDS | conflicts, no retry of writes automatically |
| 410 | SESSION_TERMINATED, WORKSPACE_EXPIRED, CHALLENGE_EXPIRED | only detail if verified; fresh login/workspace or fresh challenge |
| 413 | PAYLOAD_TOO_LARGE | reject early |
| 429 | RATE_LIMIT_EXCEEDED | Retry-After and generic message |
| 503 | SERVICE_UNAVAILABLE, SCENARIO_UNAVAILABLE | DB unavailable or restricted scenario; fail closed |

Specific proof errors may be visible in authorized controller logs without raw secrets; unauthenticated public response generic. Never leak token hash lookup success, stack trace, DB driver message or detailed WebAuthn account discovery. Use appropriate status for actual route; record internal reason distinct from outward error. Health route no version/schema/secret details. Configure request timeout and graceful shutdown.

## 10. Activity, caching and idempotency contract

Always `credentials:'same-origin'`; no query tokens, redirects or external URL. `Cache-Control:no-store` on sensitive API responses and service worker must not cache them (no service worker needed). Server deadlines authoritative; `serverNow` helps UI estimate countdown, does not override checks. Status and monitor reads passive. Explicit context update/interaction and banking operations count as activity only after valid authorization; renewal/status cannot keep session alive. API error handling never auto-replays POST/PUT transfer or recovery; one safe GET retry after verified renewal with fresh rid is acceptable. Transfer prepare idempotency key unique per user/workspace, same key with changed operation rejected. Confirm exactly once via transaction. Lost response -> show unknown outcome, refresh history after authorization, never duplicate transfer.

## 11. Fresh-start UI additions
Use the existing contract in this document as the implementation target, not a description of pre-existing code. Add `GET /monitor/requests?after=&limit=` and `GET /monitor/rotation` (C only) if not represented by typed event feed; return bounded sanitized DTOs from docs/06c-telemetry.md. Prefer one snapshot and one event feed over redundant routes. Mode and assigned user in WS membership are authoritative for bank login; deny controller bank login. Join and login remain separate explicit steps; membership never grants bank access. Hosted lab disabled by default.
