# 11 — Research framing, documentation and college presentation

## 1. Research positioning

Title: **HASSP: Hybrid Adaptive Secure Session Protocol with Regenerative Session Recovery**. Proposed research contribution is the integrated application-level lifecycle, dual credentials, browser-instance binding, user-verified recovery, and atomic regeneration of session-specific credentials while preserving nonsensitive context. Do not present HASSP, RSR or DCA as established standards; these are project-defined names. Do not assert global novelty, superiority over all modern banking systems, or guaranteed prevention of hijacking. Existing systems can already combine these mechanisms; the research value is a demonstrable design and bounded comparative evaluation.

| Mechanism | Relevant established idea | HASSP comparison scope |
|---|---|---|
| HTTP cookies | standard attributes and transport/storage scope | opaque structured values + server-side lifecycle; browser standard unchanged |
| Server sessions | centralized expiry/revocation | separate access/recovery capabilities, proof-bound generations |
| OAuth refresh rotation | credential renewal/reuse mitigation | bounded dormant recovery with fresh key + user verification |
| DPoP | sender-constrained token proofs | custom application protocol proof binds raw request and actual cookie record; not a DPoP implementation |
| DBSC | device-bound browser session credentials | application-level browser-key binding, recovery UX, generation tracking; not a DBSC implementation or hardware guarantee |
| WebAuthn | public-key authentication with UV | operation-specific recovery and step-up, not a replacement session protocol |
| Adaptive auth | risk-based verification | simple explainable demo policy plus hard expiry; not validated production model |

### References for Codex to verify before research claims

- OWASP Session Management Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
- OWASP Authentication Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
- OWASP CSRF Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
- RFC 6265 (HTTP State Management Mechanism): https://www.rfc-editor.org/rfc/rfc6265 — check subsequent revisions and browser cookie prefix/attribute docs separately.
- RFC 9449 (DPoP): https://www.rfc-editor.org/rfc/rfc9449
- RFC 9700 (OAuth 2.0 Security BCP): https://www.rfc-editor.org/rfc/rfc9700
- RFC 8785 (JCS): https://www.rfc-editor.org/rfc/rfc8785
- RFC 7638 (JWK Thumbprint): https://www.rfc-editor.org/rfc/rfc7638
- WebAuthn Level 2: https://www.w3.org/TR/webauthn-2/ — verify current relevant spec and implementation.
- W3C DBSC work: https://w3c.github.io/webappsec-dbsc/ — verify current status, document draft/implementation distinction.
- NIST SP 800-63B-4: https://pages.nist.gov/800-63-4/sp800-63b.html — verify applicability; no compliance claim.
- MDN Web Crypto and Set-Cookie: https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API and https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie

These are known references, not live-verified current literature in this handoff. If internet access available, check publication/revision date and current status, compare more recent related academic work, record access date and exact evidence. Never invent research paper titles, authors, citations, vulnerabilities or standards requirements. If unavailable, label preliminary research review and note novelty unverified.

## 2. Required project documentation output

- Root developer README: overview, architecture, prerequisites, actual installation/start commands, environment, trust local certificate, demo client instructions, testing, troubleshooting, limitations, future hosted deployment, no real data.
- Architecture/protocol: maintain these handoff docs, update implemented wire format/schema and ADRs, produce ER diagram and state sequence diagram. Document any deviations and security rationale.
- Research report (Markdown sufficient unless later asked otherwise): abstract, introduction, problem statement, objectives, literature review and gaps, methodology, system design, implementation, test cases, measured results, limitations, ethical scope, future work, conclusion, verified references.
- Testing results: actual security test outcomes (including negative cases), performance measurement procedure and sample size, reproducible commands and environment, failures/skips, screenshots only if safe. Never put credentials or full proofs in images or report. Include comparison with baseline and explicitly document differing step-up/login methods.
- Demo runbook: actual local startup and three-profile workflow, timing, preflight, recovery/rotation evidence, backup plan for internet outage/authenticator issue. If a scenario cannot run live, show recorded actual test evidence with clear label; never fake a successful live result.
- Hosted-readiness checklist: provider config, isolation, quotas, HTTPS/RP, DB TLS, startup/health, stream fallback, current hosted status `NOT DEPLOYED` until authorized and verified.

## 3. Suggested presentation sequence (8–12 minutes including explanation; core demo 3–5 minutes after setup)

1. Problem (1 min): bearer cookie theft vs repeated login; demo scope and fair baseline.
2. Architecture (1 min): standard cookies, browser proof, dual credentials, family/generation and fixed expiry. Explain not a new browser standard.
3. Show Server Console on left and Bank Client on right (1 min). Use preconfigured separate A and B profiles and controller C; switch the bank window only when needed. Setup and real authenticator enrollment happen before presentation; no test bypass.
4. Show controlled synthetic cookie-copy/replay test (1 min), actual observed result and threat model. A copied bearer fixture can succeed before expiry if workspace membership also present; B cookie alone not sufficient.
5. Let both idle, use C monitor while waiting (1 min). A requires fresh login, B DORMANT and data blocked. Resume B via actual authenticator (1 min). Show generation, SID/AT/RT/key fingerprints changed, old revoked, hard deadline same, safe context restored. Demonstrate old generation rejection via test evidence.
6. Optional extended demonstration: show operation-specific UV on dummy transfer, rotation then explicit confirm (1 min). No auto-payment. Show one-use grant/duplicate deny result.
7. Show comparison metrics, known limitations and future hosted readiness (1–2 min). Do not overstate security or measured results. Answer questions.

Preflight: cache local images and dependencies; test browser and platform authenticator, cert trust, display, system clock, DB health, workspace reset, sample metrics. Ensure local server reachable on same machine even if college Wi-Fi fails. Have screenshots/recording from actual tests for fallback, with credentials masked. Short demo configuration must be documented, not a hidden expiry bypass. Hard expiry can be shown using second workspace with shorter configured TTL or actual wait; no public clock manipulation.

## 4. Evaluation and viva questions

- Why not just make cookies long-lived? Increases bearer exposure; RSR disables access while dormant and reauthenticates before fresh credentials.
- Why two credentials? Least privilege: RT is only for control/renewal/recovery, never direct bank access. AT is shorter-lived and proof-bound.
- Why retain device key? It is registered browser continuity proof; session key is regenerated, device/UV key retained unless compromised. Rotate session ID/AT/RT/key, not every identity credential.
- Why not encrypt cookie? Opaque random high-entropy value carries no sensitive claims; encryption alone doesn't prevent replay of valid bearer. Hash server-side; proof prevents cookie-only use in tested scenario.
- Does this prevent XSS/malware? No. Malicious same-origin scripts can invoke non-exportable keys. CSP and application controls reduce risk; full client/server compromise outside claims.
- Why use WebAuthn? User-verified cryptographic recovery without retyping password, bounded by existing hard expiry. Synced passkeys aren't strict physical-device binding; separate browser key provides registered-instance proof.
- Why PostgreSQL? Transactions, row locks and unique constraints make concurrency/replay invariants demonstrable. One DB keeps local/hosted parity.
- Is HASSP new globally? Not established. Integration and evaluation are proposed contribution; compare existing mechanisms and verify literature.
- What happens on network loss after rotation? Old credentials remain revoked; verified reconciliation where possible, fresh login otherwise. Fail closed, not restoring old tokens.
- How to host free? Render + Neon candidate, current plans unverified. Same code and origin config; actual deployment separate and authorized.

## 5. Honest final delivery summary

Provide exact build/start instructions, actual test counts, actual measured values with units and sample sizes, unresolved issues and whether manual browser UV was tested. Distinguish code implemented vs test verified vs deployed. No invented live URL, no claim that all requirements pass if tests skipped. This is a prototype with defined threats and limits, not a certified banking product.
