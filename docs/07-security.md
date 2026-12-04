# 07 — Threat model, security controls and failure handling

## 1. Assets, actors, assumptions

Assets: session authority, device/session private keys, recovery tokens, WebAuthn verification, user identity, dummy account data, workspace separation, integrity of security events/results. Legitimate A/B/C clients, remote cookie-only attacker, replay attacker, malicious visitor/controller of own workspace, network observer, compromised browser/script, DB reader, server operator. TLS trusted, server and DB integrity assumed for normal claims, correct browser/crypto libraries assumed. Demonstrate on own dummy data only. Do not claim production readiness or universal attack prevention.

| Threat | Control | Residual / limits |
|---|---|---|
| Stolen access cookie | Session P-256 proof, generation/cid binding, freshness | Same-origin malware can request signatures; live stolen full signed request race possible |
| Stolen RT | Device proof and operation-bound UV for recovery; active renewal also session key | Compromised browser plus authenticator access defeats assumptions |
| Replay | Exact method/target/body, unique rid, short timestamp, single-use challenge, DB uniqueness | First accepted captured request may win; not a defense against compromised endpoint |
| Session fixation | Fresh CSPRNG cookie/SID after login and regeneration | Browser/OS compromise outside scope |
| Idle bypass | Server state/clock, no background polling as activity, hard expiry immutable | Signed activity is not strong evidence of human presence |
| Unauthorized recovery | DORMANT/LOCKED state, bounded window, device key, new key proof, WebAuthn UV | Syncable passkeys not strict physical-device binding; compromised authenticator/browser |
| Race/old credential reuse | Atomic row locks, generation constraints, grant invalidation | Availability impact, network-loss fresh login fallback |
| CSRF | Strict cookies, exact Origin on mutations, Fetch Metadata, signed requests | Same-origin XSS not stopped by CSRF controls |
| XSS | CSP, escape text, no unsafe HTML, no auth secrets in JS storage | HttpOnly/non-exportable keys do not prevent malicious same-origin code issuing requests |
| DB read leak | Argon2id passwords, high-entropy token hashes, public keys only, no real data | DB write/server compromise can subvert system, not protected |
| Password attack | Generic failures, rate limits, bounded Argon2 work, HASSP UV | DoS, weak dummy password practices, no production identity proofing |
| Tenant leakage | Scoped workspace/member and principal checks, composite FK, controller-only monitor | Must test every route including SSE and reset; UUID secrecy not access control |
| Risk abuse / lockout | Invalid evidence not trusted risk; authenticated thresholds, decay, rate limits | Heuristics not calibrated; false positives/negatives possible |
| Transfer duplication | Immutable intent, fresh operation-bound UV, one-use grant and idempotency | Simulated operation, no real bank controls/compliance |
| Log exposure | Schema allowlist, redaction, truncated fingerprints, retention | Metadata still sensitive within workspace; no raw token/proof export |
| Denial of service | Size limits, bounded rate, pool/workspace/stream caps, fail closed | Free hosting capacity limited; no DDoS guarantee |

## 2. Security engineering controls

Transport: HTTPS with trusted local CA/public certificate; never disable validation in normal runtime. Host allowlist, exact configured origin and RP ID, proxy trust restricted; no CORS by default. Use Helmet CSP in production: default-src self; script-src self (no unsafe-inline/eval); object-src none; base-uri none/self as needed; frame-ancestors none; connect-src self; style-src self (verify component styles and use least allowance); img-src self/data if needed; form-action self. React escapes normal text; no dangerouslySetInnerHTML with untrusted input. Strict security headers, referrer policy no-referrer, X-Content-Type-Options nosniff, permissions policy as supported, HSTS hosted only after HTTPS verified. Dev Vite HMR may need narrowly scoped development CSP; never carry relaxed dev settings hosted. No external analytics/scripts/fonts required. Cache-control no-store for sensitive data. Cookie security and exact proof format in protocol.

Secrets: environment variables / Docker secrets, `.env` gitignored, `.env.example` placeholders. No real passwords or tokens in screenshots, logs, seed SQL, Git or browser-visible metadata. Pino redaction for `req.headers.cookie`, authorization, X-HASSP-Proof, set-cookie, request password, join codes, operation signatures, WebAuthn responses, database URL. Prefer allowlisted log properties rather than relying only on redaction. Error handlers avoid raw request or SQL stack logs. Server never stores device/session private keys. Test log snapshots for leaks. Do not store generated dummy passwords after bootstrap response. Password hashing Argon2id; expensive operations concurrency-limited; generic error. Rotate any accidentally committed secret outside this prototype.

Authorization: workspace membership not banking auth; controller monitor not bank auth. Explicit mode, no fallback. Query only own account from principal. No RT on resource route, no access during nonactive state. All state transitions based on trusted clock/DB. Apply hard deadline before any action and recheck immediately before commit when relevant. Authorize state-changing operations and commit atomically. Validate all inputs and route sizes; parameterized SQL and ORM; avoid dynamic raw SQL from untrusted strings. `Origin` checks on state changes; tests for missing and wrong Origin. Challenge purpose/context and authenticated user binding; require actual WebAuthn UV, not frontend flag. Require exact credential type, key thumbprints, generation and proof fields. Reject ambiguous cookies/headers and oversized inputs early. Time-limited grants and replay retention. Do not restore TERMINATED or extend original absolute expiry.

Rate limits: start with workspace creation 5/IP/hour, join 10/IP/min, login 5 per workspace+username/IP per 5min, recovery starts/completes 5 per verified family/5min, proof-heavy routes 60/min per workspace+member and additional IP cap, test runs 5/controller/min and at most one in progress, SSE 2/controller; tune from actual tests. IP only defense-in-depth, proxy correctness important, shared network may cause false positives. Multi-instance counters not necessary for demo single service; DB-backed limits for security-critical challenge attempts/workspace quotas; in-memory transport rate limit lost on restart is documented. Challenge invalidation after bounded verified failures; do not let invalid remote requests lock legitimate user. Max workspace cap (e.g. 20 local/50 hosted configurable), 24h lifetime, event retention cap. Error 429 with Retry-After. Avoid logging full IP/UA; use coarse IP change signal or short-lived keyed digest with deployment secret (not raw addresses). No fingerprinting beyond demonstration signals.

## 3. Critical failure handling matrix

| Condition | Required behavior |
|---|---|
| Missing/invalid cookie or membership | Generic deny, no data or session discovery |
| Missing/wrong signature, modified body/target | Deny before side effects, no idle update, no forced logout from unverified traffic |
| Duplicate rid | Atomic conflict/deny, no repeated effect |
| AT expired, family active | RT+current session key renewal only; no direct access |
| Idle expired | DORMANT/TERMINATED depending deadline, revoke access, UI redact |
| RT expired/hard expiry | No recovery; fresh login only |
| Recovery cancelled/timeout | Remain/revert to prior dormant/locked; no access, deadline unchanged |
| New key missing or same fingerprint | Reject full regeneration |
| Invalid WebAuthn origin/RP/UV/challenge | Reject, no session issuance/rotation |
| Concurrent recovery | At most one commit; stale generation rejected |
| DB error mid-rotation | Rollback; no Set-Cookie, no half generation |
| Commit OK, response lost | New credentials only valid; fail closed/fresh login if cannot reconcile |
| Old request racing regeneration | Serialize; authorized effects before rotation permitted; after revocation no stale mutating commit |
| Cross-tab stale metadata | Coordinate, RT status reconciliation if valid, no write retries |
| Key store cleared | Fresh login and authorized registration; no weak fallback |
| User/device/workspace revoked | Deny and terminate affected families |
| Server/database unavailable | 503, no cached authorization, UI offline/locked state |
| SSE disconnect/reset/expiry | Stop stream, reconnect only with valid controller membership; no data leak |
| Hosted cold start | Retry safe readiness/status requests with backoff; server deadlines still enforced |
| Unsupported authenticator | Explain prerequisites; no fake biometric, no downgraded UV |
| Transfer response lost | Query history after auth; no automatic resubmission |

## 4. Secure development checklist

- Test both positive and negative paths, including actual two-connection concurrency and workspace cross-access. Do not skip tests to achieve a green status. Use virtual authenticator only in automated test context; real manual UV test required when available.
- Scan dependencies and container image where tools available, record date and known issues, avoid unsupported versions. No blanket suppression of audit findings. Do not claim scan is exhaustive.
- OWASP ZAP baseline scan only against owned local disposable stack; avoid active external scans. Treat findings individually and document fixes/remaining risk. Do not deploy insecure test hooks, debug routes or virtual auth.
- Threat model is research prototype scope. Explain limitations in report and UI: no defense guarantee for full client/server compromise, real-time relay, malware/XSS, authenticator compromise, production-scale load or financial regulation. No claim of legal compliance or novelty without verification.
