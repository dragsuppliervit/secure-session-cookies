# 01 — Project charter, requirements and research scope

## Identity and purpose

**HASSP:** Hybrid Adaptive Secure Session Protocol. **RSR:** Regenerative Session Recovery. **DCA:** Dual-Credential Architecture. Domain: web authentication and cybersecurity. Type: experimental application-level security protocol plus working educational prototype. User-facing context: a dummy bank, not a banking product. Local-first with an eventual public demonstration. No actual financial data, funds or integrations.

Problem: bearer session cookies can be replayed if stolen; short inactivity/hard timeouts reduce exposure but interrupt legitimate users. Existing standards provide cookie attributes, token renewal, proof of possession, adaptive authentication and passkeys, but combining them into a bounded, verifiable recovery lifecycle is the proposed research exercise. Do not claim the combination is globally unique. Compare against established mechanisms and a fair baseline.

Formal statement: design, implement and evaluate an application-level session protocol that separates access from recovery, constrains credential use to a registered browser key, denies access during inactivity, and restores authorized nonsensitive context only after user-verified recovery regenerates session-specific credentials. Evaluate defined security cases and convenience/overhead without bypassing absolute expiry or sensitive-operation authorization.

## Problems and hypotheses

| ID | Problem | Hypothesis to test |
|---|---|---|
| P01 | Copied bearer session token usable elsewhere | A token alone cannot authorize HASSP requests without the current proof key |
| P02 | Idle expiration causes repetitive full login | Bounded WebAuthn-based resume requires fewer full logins and may reduce completion time |
| P03 | Captured requests/old credentials reused | Freshness, unique IDs and generation revocation reject defined replays |
| P04 | Fixed risk policies cause interruptions | Explainable rules can avoid lockout for minor changes while requiring stronger verification for elevated risk |

## Functional requirements (mandatory)

| ID | Requirement |
|---|---|
| F01 | Opaque versioned access/recovery cookie format with standard security attributes |
| F02 | Distinct credential privileges and lifetimes; recovery never grants banking access |
| F03 | Registered browser identity key and current generation session proof key |
| F04 | Signed per-request proofs for protected HASSP APIs |
| F05 | Access-only renewal while active; event-based credential rotation |
| F06 | Server-enforced dormant state with bounded recovery window |
| F07 | RSR requiring registered device/browser possession and WebAuthn UV |
| F08 | New SID, AT, RT and session proof key on recovery/unlock/full regeneration |
| F09 | Stable family and monotonic generation tracking, revocation of previous generation |
| F10 | One-time challenges, replay-resistant proofs and concurrency safety |
| F11 | Explainable adaptive risk scoring and policy, no risk bypass of hard security checks |
| F12 | Operation-bound step-up authentication for simulated sensitive transfer |
| F13 | Idle and absolute expiry, explicit logout and family/device revocation |
| F14 | Masked, isolated real security logs, live monitoring and metrics |
| F15 | Comparable traditional baseline, controlled test lab and comparison |
| F16 | Local HTTPS single-app server, PostgreSQL, three independent browser contexts |
| F17 | Hosted-ready configuration and per-visitor workspace isolation |
| F18 | Safe application context restoration, no financial authorization restoration |

Nonfunctional: reproducible Docker setup, TypeScript type safety, deterministic tests where appropriate, no runtime external dependency for local use, no raw tokens/PII in UI/logs, bounded storage and rate limits, reliable fail-closed transitions, accessible UI, documentation and honest measurement. Avoid unnecessary services.

## Approved scope

One React app and one Fastify backend, one PostgreSQL database, three isolated browser profiles/contexts (traditional A, HASSP B, lab C), controller Server Console in C. Standard secure baseline with no proof-of-possession or recovery (by design, not intentionally insecure). Account balance, history, fake transfer, logout, a minimal Bank Client with inline recovery, plus one Server Console with integrated live comparison and tests. All data dummy. User can see state, credential fingerprints and generation, never raw secrets.

Out of scope: browser fork or new standardized cookie attributes, custom crypto, real bank integration, arbitrary-target security scanning, production SLA/compliance, AI/ML risk, microservices, Redis, blockchain, native mobile app, real payments, public credential copying utilities, full identity federation. Optional after core: additional charts, downloadable reports, multiple device management UI. Do not add optional complexity before acceptance gates.

## Success criteria

All defined unauthorized-use tests reject; no acceptance claims beyond tested threat model. Legitimate recovery preserves safe context, changes all session-specific credentials, maintains absolute expiry and reduces full-login count relative to baseline scenario. Measure latency, proof size, storage, recovery and false restrictions; report actual measurements rather than target numbers. WebAuthn recovery may not always be faster; report if it is not. Do not extrapolate demo timing to actual banking policy.

## Terminology

- Browser instance: an origin-scoped browser profile/key store, not guaranteed physical-device identity. Device means registered browser in this prototype.
- Family: one authenticated lineage with fixed hard expiry. Generation: one SID and session key within a family. Credential: random opaque AT or RT, stored hashed on server.
- Dormant: no protected access; eligible for verified recovery. Locked: security restriction requiring stronger verified recovery. Terminated: irreversible. Recovering: in-flight operation, never authorizes protected data.
- User verification (UV): WebAuthn authenticator-verified PIN/biometric or equivalent; not app PIN or JavaScript confirmation. WebAuthn may use synced passkeys; independent device key provides browser-instance binding.
- Workspace: isolated dummy environment and controller membership, not bank authentication. See docs/02-architecture.md.

## Product acceptance takes priority
The primary product is a two-window teaching instrument, not a feature-rich bank. The Server Console and Bank Client are mandatory from the first usable vertical slice. Seven standalone application screens, a separate lab page, and a comparison dashboard are not required. All core operation must be possible from these surfaces; tests and secondary controls are folded into the console. See docs/06-experience.md and docs/06b-demo-runbook.md.
