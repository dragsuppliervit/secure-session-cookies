# 12 — Decision log, traceability and unresolved validation

## Approved conversation decisions preserved

Hybrid E (HASSP), RSR, dual credentials, opaque cookie values, standard secure attributes, device/session key architecture, WebAuthn, family/generation, request proof, adaptive risk, baseline comparison, simple dummy bank, React/TS/Fastify/Postgres/Drizzle, local Compose HTTPS, three isolated clients, controller live monitor, local-first and future online deployment, Render + Neon candidate. Recovery must change SID/AT/RT/session key and invalidate old generation; persistent device and authenticator identity keys normally remain. No real bank, no custom crypto, no new browser standard.

## Additional design decisions made in this engineering pack (reviewable; not previously individually approved)

| ADR | Decision | Rationale / impact |
|---|---|---|
| D01 | RT expiry capped at hard deadline, separate recovery deadline calculated from actual idle/lock deadline | Avoid ambiguity about active renewal after AT expires and no extension from delayed detection |
| D02 | RT for renewal only while ACTIVE with current session key; device-key CONTROL only for status/logout | Enables expired AT renewal without granting RT access or silent dormant recovery |
| D03 | Public credential ID, SID, generation in proof; exact canonical wire format, raw target/body | Binds proof to actual HttpOnly cookie without JS reading token |
| D04 | Pending login LT and purpose-specific WebAuthn endpoints; first enrollment password-verified, subsequent login enrolled UV | Prevents detached reusable UV flag and password-only replacement; adds login friction, measure it |
| D05 | `INITIAL` transient login state; RECOVERING has prior state and bounded challenge; deadline normalization even on denial | Clear lifecycle and fail-closed transitions |
| D06 | Workspace/member/join-grant isolation locally AND hosted, controller membership separate from bank auth, random dummy accounts | Avoid future hosting rewrite and cross-visitor reset/log leakage; adds a small bootstrap workflow and tables |
| D07 | Explicit banking mode route segment, no auth fallback; exact immutable transfer intent and one-use grant; step-up rotates full generation | Fair business logic, avoids confused deputy and stale authorization; additional intent table |
| D08 | Controller-only SSE with membership cookie, cursor/reconnect/poll fallback | Earlier proposal used signed fetch streaming for bank session; controller is separate and must monitor dormant users safely |
| D09 | Hosted lab disabled by default; any later enabled lab restricted to allowlisted safe synthetic fixtures, no runtime UV bypass; manual/automated evidence for scenarios requiring real UV | Avoid public attack utility or fake tests, not all tests need a public button |
| D10 | Web Locks + BroadcastChannel metadata only, DB remains concurrency authority; fail closed on lost rotation response | Practical multi-tab handling without old credential grace period |
| D11 | No unauthenticated invalid-proof-triggered session lock/termination; risk uses verified evidence, bounded scores/decay | Avoid denial-of-service via copied cookie or guessed request |
| D12 | Local HTTPS candidate hassp.localhost, verified localhost fallback; configurable origin/RP/DB/proxy; public deployment deferred | Supports future public HTTPS without hardcoded local assumptions |
| D13 | Expanded prior 13 core tables with 4 supporting tables (workspace, membership, join, pending login) plus transfer intent = 18 total target tables | Isolation, one-time authentication and transfer authorization need explicit persistence; can combine small tables only with equivalent invariants/tests |
| D14 | Stronger initial HASSP login requires WebAuthn UV, baseline password login; baseline sensitive operation fresh password | Research fairness limitation explicitly reported; no false claim identical auth strength |
| D15 | 48 mandatory test scenarios including previous 20, plus explicit release gates | Makes accepted features and future hosting constraints verifiable |

Do not treat these decisions as tested implementation. Codex may adjust concrete schema/library/API details only if necessary while retaining invariants, record reason and update docs/tests. Material security or product changes require user review.

## Requirements to implementation and acceptance traceability

| Requirement | Main implementation | Tests |
|---|---|---|
| F01/F02 custom dual cookies | credentials, guards, protocol | T01,T19,T38,T39 |
| F03/F04 key binding and proof | client key store, proof verifier, auth | T02,T03,T08,T18,T24–26,T35 |
| F05 AT renewal | renewal service, transaction | T21,T22,T36 |
| F06 dormant state | lifecycle normalization | T05,T11,T13,T22 |
| F07/F08 RSR regeneration | recovery/unlock + WebAuthn | T06–12,T16,T20,T23,T24,T45,T46,T48 |
| F09 family/generation | DB constraints/rotation | T07,T08,T16,T20,T31,T44 |
| F10 replay/challenge | proof ledger, challenges | T04,T11,T12,T16,T26,T43 |
| F11 risk | rules/policy | T17,T33,T34 |
| F12 sensitive operation | step-up and intent transaction | T15,T30–32,T44 |
| F13 expiry/revocation | lifecycle/logout | T13,T14,T20,T37,T40 |
| F14 live audit | events, controller monitor | T27,T39,T41 |
| F15 baseline/test lab | traditional, lab, comparison | T03,T05,T37,T42, performance |
| F16 local server/clients | Compose, frontend, workspace join | T29,T35,T46,T47 |
| F17 future hosted | workspace scoping, config/health | T27–29,T39–42,T47, future public smoke |
| F18 safe context | context allowlist, recovery UI | T06,T15,T30,T32,T39 |

## Pending verification / blockers to track

- No code, Docker image, database, server or website has been built by this documentation pack. This is a specification for a coding agent, not finished implementation.
- No live web verification of dependency versions, provider free quotas or current standards/DBSC status; verify actual docs during build/deploy. Global novelty remains unestablished.
- Local authenticator/UV compatibility, secure context and RP ID on target OS/browser, certificate trust, IDB key persistence, exact ECDSA/JCS interoperability, raw body preservation and signature library API must be verified early.
- Actual Postgres constraints/transaction behavior, concurrency, response loss, multi-tab state, workspace isolation, SSE behavior and hosted DB TLS/limits need actual tests. No security outcome or performance metric is known yet.
- Thirty-second challenge may be tight for manual setup/UV; configurable and bounded to session deadline, document tested value. Do not extend expired challenge or bypass UV for convenience.
- Hosting is a later action. Local setup requires Docker/Node/browser permissions and actual hardware; no guarantee the coding agent environment can run them. If blocked, provide reproducible steps, not fake outputs.

## Final invariant checklist

AT only for bank access; RT never for bank access; actual current key proof; exact raw request binding; one-use replay ID and operation challenge; dormant has no protected access; UV + device + fresh key proof for RSR; atomic SID/AT/RT/session-key renewal; old generation revoked; same family/context and hard expiry; terminal irreversible; tenant isolation; no raw secrets; actual test evidence; local-first with future configurable HTTPS hosting. Any change violating these is a material redesign, not a routine code fix.

## Fresh-start decisions superseding earlier UI planning
- D20: New repository, no previous code or test results assumed. All evidence starts NOT RUN.
- D21: Two visible windows, three isolated profiles. Server Console is the main presentation; Bank Client is minimal. Mode switching means switching real bank profile, not changing a shared session.
- D22: Build visible vertical slices early; real telemetry at baseline stage rather than after all crypto.
- D23: Controller is setup/monitor/lab only. A/B assigned mode and identity enforced; synthetic same-mode membership used for fair controlled tests.
- D24: Hosted interactive lab disabled by default, local lab fixtures only, no arbitrary cookie import or external target.
- D25: Trust changes require explicit approval; normal certificate validation mandatory for acceptance.
These are new implementation decisions based on the user’s request for a fresh, simpler demonstrator. The technical invariants remain unchanged. See docs/06-experience.md, docs/06b-demo-runbook.md and docs/08b-ui-acceptance.md.
