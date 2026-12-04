# 08 — Test strategy, acceptance matrix and measurement

## Strategy and evidence

Use Vitest (unit), Fastify inject + real disposable Postgres (integration), Playwright Chromium independent browser contexts (E2E), real trusted HTTPS and CDP virtual authenticator for automated WebAuthn, manual actual authenticator test, controlled local security scan. Test crypto using real Web Crypto/Node verification, not mocks; use known vector/cross-runtime verification. Mock only transport edges/fault injection in tests. Never enable test time or fixture endpoints in runtime. Use injectable clock internally for deterministic state tests; browser integration tests may use shorter documented TTL env (e.g. 5–10s) and real elapsed time. Use dedicated test DB, refuse production connection for destructive tests. Actual results in `docs/testing/results.md` with environment, commit, commands, date, counts, failures, skipped reasons; expected results below are not observations.

Define scripts `pnpm lint`, `pnpm typecheck`, `pnpm test`, `pnpm test:integration`, `pnpm test:security`, `pnpm test:e2e`, `pnpm test:performance`, `pnpm build`, `pnpm db:migrate`. Tests use migration from empty DB and independent fixture workspace per case. Clean up without global hosted reset. Concurrency tests use separate DB connections and actual overlapping requests, not sequential calls in Promise wrappers that share one transaction. Use deterministic barriers test-only where needed.

## Core test matrix (mandatory)

| ID | Scenario / method | Expected actual outcome |
|---|---|---|
| T01 | Correct dummy login both modes; HASSP actual key enrollment + UV | Valid cookies/state; no raw token in JSON; baseline independent |
| T02 | Correct signed protected request | 200, own data only, correct state/event |
| T03 | Same-workspace independent context with copied synthetic AT but no session key | HASSP deny; baseline fixture bearer accepted before expiry, using independent valid membership |
| T04 | Send identical accepted proof/request twice, also parallel duplicate | second/one duplicate rejected, at most one effect |
| T05 | Inactivity; passive status/SSE continues | server DORMANT, AT denied; baseline expires; passive polling not activity |
| T06 | Actual valid RSR with UV and device/new key proofs | fresh SID/AT/RT/key, gen+1, safe context restored, hard deadline unchanged |
| T07 | Old AT/RT after recovery (fixture only) | both rejected, old generation revoked |
| T08 | Old session key signs with current metadata/cookie | invalid signature, deny |
| T09 | Valid RT without device proof or wrong device key | deny; no family lockout solely from unverified traffic |
| T10 | Missing/false UV, wrong authenticator or invalid WebAuthn response | deny, no generation change |
| T11 | Expired challenge; exact boundary | deny, return prior nonactive state or terminate if deadline |
| T12 | Reused consumed challenge with fresh rid | deny, no second rotation |
| T13 | Hard expiry while ACTIVE, DORMANT, LOCKED, RECOVERING | irreversible terminal, no renewal/recovery |
| T14 | Logout then recovery/control with old RT | deny, family terminated; workspace remains |
| T15 | Transfer confirm without valid step-up grant | deny, balance unchanged |
| T16 | Two overlapping valid recovery completions, different rid | one commit, one current gen and RT/AT, no partial state |
| T17 | Verified minor network signal change | allow and log; no unnecessary logout |
| T18 | Modify signed request bytes after signing | deny, no effects |
| T19 | Swap AT/RT types or wrong purpose/key | deny, RT never grants banking access |
| T20 | Inject failure before commit and simulate response loss after commit | rollback all before commit; after commit old invalid, fallback fresh login if necessary |
| T21 | AT expired while active (explicit activity before idle) | RT+session proof renewal works; AT changes only; old rejected; hard/idle deadlines unchanged |
| T22 | Attempt renewal after idle deadline | reject, requires user-verified RSR |
| T23 | WebAuthn wrong RP ID/origin/challenge, registration with no pending password transaction | reject; no authenticator enrollment or session issuance |
| T24 | Same public key for device/session or repeated old session key on recovery | reject, fresh distinct key required |
| T25 | Body target/method/origin/cid/gen/rid altered; query encoding/order; empty body | only exact canonical match accepted |
| T26 | Proof too old/future, duplicate fields, noncanonical encoding, oversized header, invalid curve/signature size | strict reject before side effects |
| T27 | Wrong workspace/member/role on all auth, bank, monitor, reset, lab routes | 401/403; no cross-tenant events or data |
| T28 | Workspace reset concurrent with protected write/rotation | revoked old workspace, no old mutation commits after revoke |
| T29 | Join grant reused or expired; controller cookie not shared | reject, one use; member cannot monitor/reset |
| T30 | Step-up for intent A applied to B; change amount/destination; consume twice | reject; exact intent only; one debit at most |
| T31 | Step-up full rotation success | fresh all session-specific credentials, grant bound to new gen, transfer not yet executed |
| T32 | Grant expires or session becomes dormant/locked/rotated before confirm | reject, no debit |
| T33 | Invalid proof flood against valid family | deny/rate limit, no trusted score/forced revocation from invalid evidence |
| T34 | Verified elevated risk policy and valid unlock | lock/no access; UV and fresh generation required; critical policy may require login |
| T35 | Browser refresh retains non-exportable keys; clear IndexedDB | refresh works; missing keys fail closed, fresh login |
| T36 | Multiple tabs race AT renewal/recovery, stale metadata | one winner, verified reconcile/fresh login; no old writes or unsafe retries |
| T37 | Baseline fixation, expiration, logout, CSRF | new cookie, old/expired denied, wrong origin rejected |
| T38 | Cookie attributes, missing/wrong Origin, cross-site request, duplicate cookie | correct __Host flags, deny unauthorized requests |
| T39 | Secret/log/cache test | no raw tokens/passwords/proofs/private keys in JSON/logs/UI/storage, no-store headers |
| T40 | DB unavailable, server restart, stale deadlines | fail closed while unavailable; valid DB-backed state persists and expires correctly |
| T41 | SSE reconnect cursor, membership expiry and reset | correct scoped events, no leakage, stop on revoke/expiry |
| T42 | Hosted config check and lab enum misuse | no insecure test hooks, no arbitrary targets/credentials, exact origin, TLS DB |
| T43 | Expired proof cleanup boundary, challenge cleanup and workspace retention | no replay window reopened; bounded storage |
| T44 | Concurrent transfer/rotation, rollback after grant consume | serialization, no stale gen effect after revocation, atomic grant/debit |
| T45 | Password-only attempt to enroll replacement authenticator after existing enrollment | deny without enrolled UV; registration race safe |
| T46 | Actual manual authenticator setup and recovery on target machine | browser UV prompt and actual server verification; report blocked if hardware unavailable |
| T47 | Fresh checkout Compose build, migrations, trusted HTTPS and 3 profiles | reproducible working app; no external runtime dependency once built |
| T48 | Login/challenge key mismatch, expired LT, cancellation, parallel enrollment | no partial family or bypass; only valid enrollment wins |

## Unit and integration details

Unit: token generation/canonical decode/hash; key import/normalize/thumbprint; JCS canonicalization and proof validation; deadline equality and state machine; allowed purpose mapping; risk scoring/decay; context/amount schema; error redaction. Include cross-runtime ECDSA signature interoperability, P1363 vs DER negative test. Property/fuzz tests for malformed proof/cookie parsing (bounded). Integration: SQL constraints and migration, replay unique insert, family lock order, challenge conditional consume, immutable absolute expiry, transaction rollback, scoped query tests for each table/route, step-up intent/idempotency, no session resurrection. Test actual raw body capture before parsing and proxy target preservation. Test rejection persistence (idle expiry committed even when API denies). Mock clock only server-side test dependency, not client request.

E2E: Chromium independent contexts for A/B/C, configure virtual authenticator using installed Playwright/CDP supported API, enable user verification in virtual device and require actual library UV verification. Test `isUserVerified=false` denial when feasible; no fake server flag. Browser sees real secure cookies, IndexedDB keys, recovery page hides bank data, new fingerprints, actual event monitor, transfer step-up, reset isolation. Manual actual passkey on target machine (Windows Hello/Touch ID/security key or platform-supported PIN) and compare to automation. Browser compatibility Chrome/Edge first; report actual versions, other browsers optional. Trust local CA; do not use TLS verification bypass flags for the acceptance run. Run real HTTPS browser test at least once with trusted cert.

## Performance and convenience evaluation

Use same machine, server build, DB, network and workload for both modes, separate comparable dummy accounts. Warm-up 10 requests; run e.g. 100 sequential authenticated GETs per mode (repeat at least 3 runs), then optional small concurrency (5 clients) with unique proof IDs. Record client end-to-end and server processing durations separately (monotonic clock), median/p95, sample count, errors. Never include a cold-start run silently; label separately. Measure browser signing duration, proof header bytes (UTF-8), total cookie bytes (measure test fixture only, not expose raw values), server verification latency, rotation transaction duration, storage overhead with `pg_total_relation_size` on controlled DB and baseline empty overhead. Use performance scripts not insecure runtime hooks.

Convenience: fixed task sequence login, interactive read, idle timeout, resume, read, sensitive transfer. Count full login prompts/password entries, UV prompts, successful task completion, completion time. For at least 5 repeated manual/synthetic comparable trials report median and range; distinguish human trials from automated virtual-authenticator timing. Baseline full login vs HASSP UV not equivalent strength; report difference and avoid generalizing. False restrictions: defined legitimate network change/normal activity scenarios, count unexpected locks/denials / total; not population estimate. Security acceptance rate = unauthorized successes / attempted defined tests, report numerator/denominator, not general real-world probability. Record failures transparently.

Results schema: `scenarioId, mode, level(unit/integration/browser/manual), expected, observed, pass(boolean|null), durationMs, timestamp, commit, notes`. `null` = NOT RUN/BLOCKED. Integrated Server Console comparison uses real recorded observations only; no default green state. Include raw aggregate CSV/JSON without secrets if useful; actual security proof contents not exported.

## Release gates

G01–G02: trusted HTTPS, DB, P-256, IDB and WebAuthn feasibility. G03: baseline portions of T01/T05/T37/T38 and U01–U03. G04: T02–04/T18/T19/T21/T25/T26/T35/T36 and U04–U06/U12/U13. G05: T05–14/T16/T20/T22–24/T43/T45/T48 and U07–U11/U18/U20. G06: risk, transfer, isolation, monitor and lab (T15/T17/T27–34/T39–42/T44 and remaining applicable UI cases). G07: execute every T01–T48 and U01–U24, including physical UV manual gate, full local browser workflow, security artifact audit and measured performance. G08: deliver handover and hosted configuration review. This mapping guides execution; no test is waived by omission from an intermediate gate. Do not declare local acceptance complete if a mandatory test fails or is not run. Hosted release additionally requires separate approval, real public origin smoke tests, visitor isolation, DB TLS and provider limits verified, and no unsafe test routes. Local complete does not imply hosted deployed.
