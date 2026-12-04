# 08b — UI and presentation acceptance

Run these additional acceptance gates after relevant implementation milestones. All begin NOT RUN. Technical tests in docs/08-testing.md remain mandatory.

## New UI acceptance matrix

| ID | Required test | Expected behavior |
|---|---|---|
| U01 | Controller console first load | Real health, workspace setup, disconnected/unknown status if appropriate |
| U02 | Join A and B in independent contexts | Separate cookies/storage and mode; single-use grants enforced; no secret in URL |
| U03 | Traditional login + balance | Actual API success and corresponding console request; proof N/A |
| U04 | HASSP login + balance | Actual valid proof and matching server decision event |
| U05 | Request denied by real guard | Actual status/reason; not evaluated checks correctly distinguished |
| U06 | Cookie inspector | Masked identifiers, accurate issuance policy; no raw cookies or complete hashes |
| U07 | Idle timeout with console open | No passive refresh of idle deadline; bank data disappears; server denies access |
| U08 | Traditional return after expiry | Full login required; no recovery UI |
| U09 | HASSP recovery with UV | New SID/AT/RT/key, gen increments, old generation revoked, same hard deadline, safe history view restored |
| U10 | Recovery cancel/timeout | No unauthorized access, clear retry/fresh login guidance |
| U11 | Old-generation evidence | Actual revoked record plus separately labeled negative fixture outcome if run |
| U12 | AT-only renewal | AT change only; no false full RSR indicator |
| U13 | Cookie-only comparison | Actual isolated fixture result, expected separate from observed; no raw credential output |
| U14 | Replay comparison | Actual negative test outcome, repeated proof rejected; safe fixture scope |
| U15 | Stream disconnect/reconnect | Stale indicator, bounded reconnect, no duplicate events or fake live state |
| U16 | Cross-workspace and member role | Console/lab/reset denied; no other workspace data in snapshot or stream |
| U17 | Reset workspace | Explicit scoped confirmation, stale state cleared, new setup; other workspace unchanged |
| U18 | Logout/hard expiry/locked | No protected data or illegal recovery; correct next action; no expiry extension |
| U19 | Transfer/step-up | Actual operation-specific verification and explicit confirmation, no duplicate execution |
| U20 | Overlapping tabs and lost recovery response | No unauthorized revival or stale-key acceptance; clear UX |
| U21 | Responsive display | 1280×720 and 1440×900, half-window widths, keyboard navigation, readable selected request |
| U22 | Logging/artifacts | No reusable credentials in console, network-safe DTOs, logs, traces, reports/screenshots |
| U23 | Hosted build configuration | No local-only launcher/unsafe test endpoints, no hardcoded origin, controller isolation preserved |
| U24 | Presenter dry run | Seven primary steps repeatable, ordinary Chrome TLS validation, actual UI data and no manual DB edits |

Use real PostgreSQL integration tests and real local HTTPS browser tests for applicable gates. Virtual authenticator allowed in isolated automated tests only; actual physical UV is a separate manual gate. Automated profile contexts must actually isolate storage. Use sanitized screenshots (console with actual selected request, bank active, bank dormant, recovery before/after). Do not retain traces containing raw auth headers, cookies, passwords, assertions, proofs or join codes. If diagnostics cannot be safely redacted, do not retain them. Define and run `pnpm` scripts for frozen install if needed, lint, typecheck, unit, security, integration, e2e, production build, Compose startup/health, plus new UI tests. Maintain separate T01–T48 and U01–U24 evidence; UI checks do not establish complete security verification. Use PASS/FAIL/BLOCKED/NOT RUN with evidence and environment.

## Final manual demonstration readiness

README must put the shortest actual startup path first (one command after one-time setup), then exact URL, profile setup and join steps, one-time WebAuthn requirement, two-window arrangement, seven-step demo and troubleshooting. Include safe shutdown and CA removal instructions; do not change trust store automatically. Separate setup time from presentation time. A user must not need to run curl, inspect DB or modify code to show basic demo. Document optional command-line test harness only as secondary. No auto-login as controller or bypasses. If setup requires physical interaction, clearly ask only for that action, and retain manual status as unverified until performed.

## Final report (short, evidence-based)

Return URL and running status; implemented components and API contract; concise two-window operation; actual observed test summary; screenshots if safe; remaining security/physical authenticator/benchmark gates; any changes to dependency or schema; hosted readiness limitations. Include exact manual action(s) still necessary. Preserve the project scope and future Render/Neon readiness; no public deployment or charges. The build is done when the demonstration can be operated and understood, not when the dashboard merely looks polished.

## Design decisions and research limitation

The two-window presentation, compact setup drawer, isolated fixture lab, request decision inspector, before/after read model and light functional layout are new design proposals derived from user feedback. The original three contexts and all security constraints remain. This is a fresh implementation specification, not an audit of prior Windows code. The implementing agent must verify its own current library APIs, environment, and actual results. No live web research was available; established concepts are referenced by docs/11-research-and-delivery.md (OWASP Session Management Cheat Sheet, W3C WebAuthn, RFC 9449 for proof-of-possession concepts, RFC 8785 for canonical JSON). No claim of global novelty or production security. No new implementation or tests are claimed by this specification.
