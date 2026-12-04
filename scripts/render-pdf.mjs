/* global console */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const figDir = path.join(root, 'docs', 'research', 'figures');
const outPdf = path.join(root, 'docs', 'research', 'HASSP_IEEE_Conference_Paper.pdf');

function imgDataUri(name) {
  const b = fs.readFileSync(path.join(figDir, name));
  return `data:image/png;base64,${b.toString('base64')}`;
}

const html = `<!doctype html>
<html>
<head>
<meta charset="utf-8" />
<style>
  @page {
    size: letter;
    margin: 0.75in 0.625in 1.0in 0.625in;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: "Times New Roman", Times, serif;
    font-size: 10pt;
    line-height: 1.12;
    color: #000;
  }
  .title {
    font-size: 24pt;
    line-height: 1.08;
    text-align: center;
    margin: 0 0 10pt 0;
  }
  .authors {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 8pt;
    text-align: center;
    margin-bottom: 10pt;
  }
  .author-name { font-size: 11pt; }
  .author-affil { font-size: 10pt; font-style: italic; }
  .author-email { font-size: 9pt; }
  .two-col {
    column-count: 2;
    column-gap: 0.25in;
    text-align: justify;
  }
  .span-all {
    column-span: all;
    margin: 6pt 0;
  }
  .abstract, .keywords {
    font-size: 9pt;
    font-weight: bold;
    line-height: 1.1;
    margin: 0 0 4pt 0;
    text-align: justify;
  }
  .runin { font-style: italic; }
  h1 {
    font-size: 10pt;
    font-weight: normal;
    font-variant: small-caps;
    text-align: center;
    margin: 8pt 0 3.5pt 0;
    break-after: avoid;
  }
  h2 {
    font-size: 10pt;
    font-weight: normal;
    font-style: italic;
    text-align: left;
    margin: 6pt 0 2.5pt 0;
    break-after: avoid;
  }
  p.body {
    margin: 0 0 3pt 0;
    text-indent: 0.16in;
  }
  p.body.noindent { text-indent: 0; }
  .eq-row {
    display: grid;
    grid-template-columns: 1fr auto 1fr;
    align-items: center;
    margin: 4pt 0;
    break-inside: avoid;
  }
  .eq-body { grid-column: 2; text-align: center; }
  .eq-num { grid-column: 3; text-align: right; }
  .fig {
    margin: 5pt 0 6pt 0;
    break-inside: avoid;
  }
  .fig img {
    width: 100%;
    height: auto;
    display: block;
  }
  .fig-cap {
    font-size: 8pt;
    line-height: 1.08;
    margin-top: 2.5pt;
    text-align: left;
  }
  .tbl-wrap {
    margin: 5pt 0 6pt 0;
    break-inside: avoid;
  }
  .tbl-num { font-size: 8pt; text-align: center; margin: 0; }
  .tbl-title { font-size: 8pt; text-align: center; font-variant: small-caps; margin: 0 0 2.5pt 0; }
  table.ieee {
    width: 100%;
    border-collapse: collapse;
    font-size: 7.8pt;
    line-height: 1.06;
    border-top: 1.5pt solid #000;
    border-bottom: 1.5pt solid #000;
  }
  table.ieee th {
    text-align: left;
    font-weight: bold;
    padding: 2pt 3.5pt;
    border-bottom: 0.75pt solid #000;
  }
  table.ieee td {
    text-align: left;
    padding: 1.8pt 3.5pt;
    vertical-align: top;
  }
  .refs {
    font-size: 8pt;
    line-height: 1.08;
  }
  .ref-item {
    padding-left: 0.22in;
    text-indent: -0.22in;
    margin: 0 0 2pt 0;
    text-align: justify;
    overflow-wrap: anywhere;
  }
</style>
</head>
<body>
  <div class="title">Hybrid Adaptive Secure Session Protocol With Browser Key Binding and Regenerative Session Recovery</div>
  <div class="authors">
    <div>
      <div class="author-name">1st Given Name Surname</div>
      <div class="author-affil">Dept. of Computer Science &amp; Engineering<br/>Name of Organization / College<br/>City, Country</div>
      <div class="author-email">email1@institution.edu</div>
    </div>
    <div>
      <div class="author-name">2nd Given Name Surname</div>
      <div class="author-affil">Dept. of Computer Science &amp; Engineering<br/>Name of Organization / College<br/>City, Country</div>
      <div class="author-email">email2@institution.edu</div>
    </div>
    <div>
      <div class="author-name">3rd Given Name Surname</div>
      <div class="author-affil">Dept. of Computer Science &amp; Engineering<br/>Name of Organization / College<br/>City, Country</div>
      <div class="author-email">email3@institution.edu</div>
    </div>
  </div>

  <div class="two-col">
    <p class="abstract"><span class="runin">Abstract&mdash;</span>Conventional web applications rely on opaque bearer session cookies that remain valid if copied prior to expiration, while short inactivity timeouts force users to repeat full password logins. This paper presents the design, implementation, and evaluation of the Hybrid Adaptive Secure Session Protocol (HASSP), an application-level session management protocol integrating dual-privilege opaque cookies, non-exportable browser P-256 key possession, canonical signed request proofs, transactional replay prevention, and Regenerative Session Recovery (RSR). Upon idle expiration, HASSP revokes access credentials while retaining a bounded recovery capability that restores safe user context only after WebAuthn user verification and atomic regeneration of the session identifier, access token, recovery token, and per-generation session key without extending absolute expiry. We implement the complete prototype using Fastify, React, Web Crypto, SimpleWebAuthn, and PostgreSQL 18.4, and evaluate it against a conventional bearer-cookie baseline in a two-window demonstrator. Automated PostgreSQL integration and negative security tests pass across 18 suites covering replay, old-generation rejection, concurrent rotation races, and workspace isolation. Across 100 sequential reads, HASSP exhibits a median server latency of 25.61 ms compared with 13.66 ms for the baseline, adding 539 bytes of request proof overhead while blocking cookie-only replay and old-generation reuse.</p>

    <p class="keywords"><span class="runin">Keywords&mdash;</span>session management, proof of possession, WebAuthn, regenerative session recovery, dual-credential architecture, replay prevention</p>

    <h1>I. Introduction</h1>
    <p class="body">Web session management presents a persistent tradeoff between security exposure and user friction. Standard bearer session cookies, even when hardened with Secure, HttpOnly, SameSite=Strict, and __Host- prefix attributes alongside same-origin checks [1]&ndash;[3], authorize requests solely by possession of an opaque secret. If a bearer cookie is intercepted prior to expiration, an attacker can replay it from another client until server expiry. Conversely, short inactivity timeouts (such as 60 s to 180 s in financial portals) limit the exposure window but disrupt legitimate workflows by forcing repeated password re-entry.</p>
    <p class="body">Established standards address complementary pieces of this problem. OAuth 2.0 Demonstrating Proof-of-Possession (DPoP) binds access tokens to asymmetric client keys [4], WebAuthn provides phishing-resistant user verification (UV) [5], and Device Bound Session Credentials (DBSC) propose native browser-level cookie refresh [6]. However, browser-level protocols remain under standardization and do not alone specify a fail-closed application session lifecycle that revokes active access on inactivity and atomically rotates every session-specific identifier, secret, and signing key upon verified recovery.</p>
    <p class="body">To evaluate such a lifecycle concretely, we design and implement the Hybrid Adaptive Secure Session Protocol (HASSP) with Regenerative Session Recovery (RSR) in a single-origin simulated banking demonstrator. We do not claim novelty over underlying cryptographic primitives, nor defense against compromised endpoints or same-origin cross-site scripting (XSS). Our contributions are: (1) an application-layer dual-credential protocol separating short-lived access tokens (AT) from non-access recovery tokens (RT) with canonical signed proofs; (2) an atomic PostgreSQL transaction model for RSR that revokes prior generations, enforces unique session keys, preserves immutable absolute expiry, and resolves concurrent rotation races; and (3) an observable two-window prototype (Server Console and Dummy Bank Client) evaluated against a hardened bearer-cookie baseline across negative security tests and request benchmarks.</p>

    <h1>II. Related Work and Threat Model</h1>
    <h2>A. Comparison With Existing Standards</h2>
    <p class="body">HASSP adheres strictly to established security guidelines without custom ciphers or non-standard cookie flags. Cookie scoping follows RFC 6265 and OWASP session and cross-site request forgery controls [1]&ndash;[3]. Request proofs adopt the sender-constrained principles of RFC 9449 [4] and RFC 9700 [7], while lifecycle reauthentication and time-limited recovery align with NIST SP 800-63B-4 guidelines [8]. Payloads serialize deterministically using RFC 8785 JSON Canonicalization Scheme (JCS) [9], and private signing keys reside as non-exportable handles in the W3C Web Cryptography API [10] inside unmodified browsers. Table I summarizes how HASSP complements these mechanisms.</p>

    <div class="tbl-wrap">
      <div class="tbl-num">TABLE I</div>
      <div class="tbl-title">Comparison With Existing Session Mechanisms</div>
      <table class="ieee">
        <thead><tr><th>Capability</th><th>Hardened Cookies [1]</th><th>OAuth DPoP [4]</th><th>W3C DBSC [6]</th><th>HASSP-RSR</th></tr></thead>
        <tbody>
          <tr><td>Request Key Binding</td><td>No</td><td>Yes (header)</td><td>Cookie refresh only</td><td>Yes (11-field JCS)</td></tr>
          <tr><td>Separate Non-Access RT</td><td>No</td><td>OAuth RT (sep.)</td><td>Bound refresh</td><td>Yes (CONTROL only)</td></tr>
          <tr><td>Idle Dormancy + UV</td><td>Logout</td><td>App-defined</td><td>Silent refresh</td><td>Yes (300 s + UV)</td></tr>
          <tr><td>Full SID/Keys Rotation</td><td>Opt. login</td><td>Token only</td><td>Secret only</td><td>Atomic gen <i>n</i>+1</td></tr>
          <tr><td>Immutable Hard Expiry</td><td>Server logic</td><td>Client-agnostic</td><td>Session-based</td><td>DB trigger enforced</td></tr>
          <tr><td>Unmodified Browser Run</td><td>Yes</td><td>Yes</td><td>Draft API</td><td>Yes (WebCrypto+IDB)</td></tr>
        </tbody>
      </table>
    </div>

    <h2>B. Threat Model, Assumptions, and Residual Risks</h2>
    <p class="body">We consider four active threat classes in a single-origin HTTPS origin: (1) a cookie-only attacker possessing copied AT or RT cookies without the browser non-exportable key; (2) a replay attacker capturing and re-transmitting a valid signed request; (3) a stale-generation attacker replaying pre-rotation tokens or keys after RSR; and (4) a cross-tenant or privilege-escalation actor targeting another workspace or controller endpoint.</p>
    <p class="body">Trusted components are TLS transport, the Fastify server, PostgreSQL transactional constraints, and standard browser storage isolation. Because same-origin XSS scripts share DOM execution privilege, they can invoke existing Web Crypto signing handles without exporting keys; similarly, an intercepted valid request raced ahead of the legitimate sender could win the first replay slot. Finally, because platform passkeys may synchronize across user devices, the browser-stored device key ensures per-profile continuity rather than physical hardware attestation.</p>

    <h1>III. HASSP Protocol Architecture</h1>
    <p class="body">Fig. 1 presents the single-origin deployment topology separating three isolated browser profiles: Profile A (Traditional bearer baseline), Profile B (HASSP), and Profile C (Controller observing the Server Console). All profiles traverse Caddy HTTPS to a single Fastify modular monolith backed by PostgreSQL 18.4.</p>

    <div class="fig">
      <img src="${imgDataUri('fig1_architecture.png')}" alt="System topology" />
      <div class="fig-cap">Fig. 1. Single-origin HTTPS system topology, isolated browser profiles (A, B, C), Fastify modular monolith, and PostgreSQL 18.4 persistence.</div>
    </div>

    <h2>A. Dual-Credential Architecture and Key Hierarchy</h2>
    <p class="body">HASSP splits session authority across two 32-byte cookies generated via a cryptographically secure pseudorandom number generator (CSPRNG) and stored solely as SHA-256 digests in PostgreSQL, paired with two independent non-exportable ECDSA P-256 browser keypairs. The device keypair (<i>K</i><sub>dev</sub>) identifies the browser profile and persists across normal recoveries. Each generation <i>n</i> generates a fresh session keypair (<i>K</i><sub>sess,<i>n</i></sub>) distinct from <i>K</i><sub>dev</sub> and all prior session keys in that family, enforced by a unique database constraint on RFC 7638 JSON Web Key (JWK) thumbprints [11].</p>

    <div class="tbl-wrap">
      <div class="tbl-num">TABLE II</div>
      <div class="tbl-title">HASSP Credential and Proof Purpose Matrix</div>
      <table class="ieee">
        <thead><tr><th>Purpose</th><th>Cookie</th><th>Signing Key</th><th>Allowed States &amp; Effect</th></tr></thead>
        <tbody>
          <tr><td>ACCESS</td><td>AT</td><td>Session <i>K</i><sub>sess,<i>n</i></sub></td><td>ACTIVE; bank reads/writes</td></tr>
          <tr><td>ACTIVITY</td><td>AT</td><td>Session <i>K</i><sub>sess,<i>n</i></sub></td><td>ACTIVE; explicit user idle reset</td></tr>
          <tr><td>CONTROL</td><td>RT</td><td>Device <i>K</i><sub>dev</sub></td><td>ACTIVE/DORMANT/LOCKED; status/logout</td></tr>
          <tr><td>RENEW_*</td><td>RT</td><td>Session <i>K</i><sub>sess,<i>n</i></sub></td><td>ACTIVE; rotates AT only (no UV)</td></tr>
          <tr><td>RECOVER_*</td><td>RT</td><td>Device <i>K</i><sub>dev</sub></td><td>DORMANT/RECOVERING; full RSR + UV</td></tr>
          <tr><td>UNLOCK_*</td><td>RT</td><td>Device <i>K</i><sub>dev</sub></td><td>LOCKED/RECOVERING; full RSR + UV</td></tr>
          <tr><td>STEP_UP_*</td><td>AT</td><td>Session <i>K</i><sub>sess,<i>n</i></sub></td><td>ACTIVE; full rotation + transfer grant</td></tr>
        </tbody>
      </table>
    </div>

    <p class="body">As shown in Table II, AT (HASSP1.A.&lt;b64url32&gt;, 120 s time-to-live (TTL)) authorizes protected banking routes, whereas RT (HASSP1.R.&lt;b64url32&gt;, capped at the 900 s family ceiling) never authorizes financial data. Presenting RT to any banking handler or mismatching the route proof purpose fails closed with HTTP 401.</p>

    <h2>B. Canonical Signed Proofs and Fail-Closed Verification</h2>
    <p class="body">Every guarded request includes an X-HASSP-Proof header formatted as base64url(UTF8(JCS(<i>P</i>))) concatenated by a period with a 64-byte IEEE P1363 ECDSA P-256 SHA-256 signature. Payload <i>P</i> fixes 11 fields: protocol version <i>v</i>=1, allowlisted purpose, public session identifier (SID), generation <i>n</i>, public credential identifier (CID), uppercase HTTP method, origin, raw origin-form target (pathname plus query), SHA-256 digest of raw body bytes, Unix second timestamp <i>iat</i>, and UUIDv4 request identifier <i>rid</i>. As shown in Fig. 2, server middleware captures raw body bytes before JSON parsing, rejects duplicate headers or cookies, checks strict JCS byte equality against re-canonicalized <i>P</i>, and verifies freshness against server time <i>t</i><sub>srv</sub> via (1):</p>
    <div class="eq-row">
      <div class="eq-body"><i>t</i><sub>srv</sub> &minus; &Delta;<sub>past</sub> &le; <i>iat</i> &le; <i>t</i><sub>srv</sub> + &Delta;<sub>skew</sub></div>
      <div class="eq-num">(1)</div>
    </div>
    <p class="body noindent">where &Delta;<sub>past</sub> = 15 s and &Delta;<sub>skew</sub> = 5 s. Crucially, Stage 6 inserts (generation_id, <i>rid</i>) into the request_proofs ledger using ON CONFLICT DO NOTHING strictly after ECDSA signature verification (Stage 4) and row-locked deadline checks (Stage 5). Consequently, unauthenticated floods never consume legitimate request identifiers or increment family risk.</p>

    <div class="fig">
      <img src="${imgDataUri('fig_proof_pipeline.png')}" alt="Proof wire format and guard pipeline" />
      <div class="fig-cap">Fig. 2. Canonical X-HASSP-Proof wire format and six-stage fail-closed verification and replay prevention pipeline.</div>
    </div>

    <h2>C. Server State Machine and Regenerative Session Recovery</h2>
    <p class="body">Fig. 3 depicts the authoritative lifecycle. Initial sign-in issues a temporary login transaction cookie (__Host-HASSP-LT, 180 s TTL) allowing WebAuthn registration only after password check when no active passkey exists for that user. Subsequent sign-ins always require WebAuthn UV assertions (userVerification="required").</p>

    <div class="fig">
      <img src="${imgDataUri('fig2_state_machine.png')}" alt="HASSP state machine" />
      <div class="fig-cap">Fig. 3. HASSP server-enforced session family state machine and bounded deadlines.</div>
    </div>

    <p class="body">Inside a per-family PostgreSQL FOR UPDATE lock, guarded requests normalize deadlines prior to route authorization. When inactivity passes idle_deadline (60 s default), the family transitions to DORMANT, revokes AT, and sets recovery deadline <i>t</i><sub>rec</sub> bounded by (2):</p>
    <div class="eq-row">
      <div class="eq-body"><i>t</i><sub>rec</sub> = min(<i>t</i><sub>idle</sub> + <i>W</i><sub>rec</sub>, <i>t</i><sub>abs</sub>)</div>
      <div class="eq-num">(2)</div>
    </div>
    <p class="body noindent">where <i>W</i><sub>rec</sub> = 300 s and <i>t</i><sub>abs</sub> equals immutable creation time plus 900 s. Notably, <i>t</i><sub>rec</sub> anchors to the original <i>t</i><sub>idle</sub> rather than detection time, and the dormant transition commits even when denying HTTP 403 SESSION_DORMANT.</p>
    <p class="body">Fig. 4 traces the 10-step RSR protocol. After verifying RT and <i>K</i><sub>dev</sub> on /recovery/start, the server moves DORMANT to RECOVERING and issues a 30 s single-use OperationChallengeMessage binding challengeId, workspace, user, family, generation, <i>K</i><sub>dev</sub> thumbprint, proposed <i>K</i><sub>sess,<i>n</i>+1</sub> thumbprint, and the SHA-256 hash of the WebAuthn challenge. On /recovery/complete, the client supplies dual signatures (<i>K</i><sub>dev</sub> and <i>K</i><sub>sess,<i>n</i>+1</sub>) and the UV assertion. In one atomic transaction, the server validates UV, consumes the challenge, revokes generation <i>n</i>, creates generation <i>n</i>+1 with new SID, AT, RT, and <i>K</i><sub>sess,<i>n</i>+1</sub>, resets idle_deadline without changing <i>t</i><sub>abs</sub>, and logs ROTATION_COMMITTED before returning Set-Cookie headers.</p>

    <div class="fig">
      <img src="${imgDataUri('fig3_rsr_sequence.png')}" alt="RSR sequence" />
      <div class="fig-cap">Fig. 4. Regenerative Session Recovery (RSR) sequence across browser SDK, WebAuthn authenticator, Fastify, and PostgreSQL.</div>
    </div>

    <h2>D. Adaptive Risk Policy and Step-Up Transfers</h2>
    <p class="body">HASSP computes a bounded risk score <i>R</i> in [0, 100] exclusively on verified requests over a 5-minute window combining coarse HMAC IP-prefix shifts (+10), User-Agent changes (+15), high verified burst rates (+20), and verified recovery failures (+30), defined in (3):</p>
    <div class="eq-row">
      <div class="eq-body"><i>R</i> = min(100, <i>w</i><sub>ip</sub> + <i>w</i><sub>ua</sub> + <i>w</i><sub>rate</sub> + <i>w</i><sub>fail</sub>)</div>
      <div class="eq-num">(3)</div>
    </div>
    <p class="body noindent">Table III lists the policy thresholds: HIGH risk (50&ndash;79) locks the family until UV unlock, while CRITICAL (&ge;80) terminates it irreversibly. Simulated transfers prepare a JCS-hashed intent via /transfer/prepare; HASSP step-up rotates generation <i>n</i>+1 and attaches a single-use 60 s grant consumed atomically with balance idempotency checks.</p>

    <div class="tbl-wrap">
      <div class="tbl-num">TABLE III</div>
      <div class="tbl-title">Explainable Adaptive Risk Policy Thresholds</div>
      <table class="ieee">
        <thead><tr><th>Score <i>R</i></th><th>Level</th><th>Server Enforcement Action</th></tr></thead>
        <tbody>
          <tr><td>0 &ndash; 19</td><td>LOW</td><td>Allow; standard idle/access policy</td></tr>
          <tr><td>20 &ndash; 49</td><td>MEDIUM</td><td>Allow reads and log; UV required on recovery/step-up</td></tr>
          <tr><td>50 &ndash; 79</td><td>HIGH</td><td>Lock family, revoke AT; UV unlock rotation required</td></tr>
          <tr><td>80 &ndash; 100</td><td>CRITICAL</td><td>Terminate family; full sign-in required</td></tr>
        </tbody>
      </table>
    </div>

    <h1>IV. Prototype Implementation and Demonstrator</h1>
    <h2>A. Monorepo Architecture and Persistence Invariants</h2>
    <p class="body">The prototype is built as a TypeScript pnpm monorepo comprising @hassp/protocol (schemas, RFC 8785 JCS, proof validation), @hassp/client-sdk (IndexedDB CryptoKey storage, Web Locks and BroadcastChannel tab synchronization, and single-retry AT renewal for safe GETs), @hassp/server (Fastify v5, Argon2id per RFC 9106 [12], SimpleWebAuthn v14, pg/Drizzle), and @hassp/client (React 19, Vite 8, Tailwind CSS). Across 18 PostgreSQL tables, every tenant record enforces composite foreign keys (workspace_id, id), triggers reject mutations to absolute_expires_at, and partial unique indexes guarantee at most one CURRENT generation per family. No raw tokens, passwords, or private keys appear in JSON responses or Pino logs.</p>

    <h2>B. Two-Window Classroom Demonstrator</h2>
    <p class="body">The classroom demonstrator splits into two visible windows across Profiles A, B, and C: Profile C inspects live guard decisions (distinguishing PASS, FAIL, and NOT_APPLICABLE for baseline proofs) via bounded Server-Sent Events (SSE) with polling fallback and an isolated seven-case synthetic HTTP lab runner (Fig. 5), while Profiles A and B operate the minimal Dummy Bank Client (Fig. 6) in separate profile stores.</p>

    <div class="fig span-all">
      <img src="${imgDataUri('fig5_ui_console.png')}" style="max-height:3.65in; width:auto; margin:0 auto;" alt="Server Console" />
      <div class="fig-cap">Fig. 5. Prototype Server Console (Profile C) displaying real-time guard check evaluations, masked cookie issuance policies, and committed before/after RSR generation rotation from Generation 1 to Generation 2 (rendered from the compiled React interface with sanitized fixture DTOs).</div>
    </div>

    <div class="fig span-all">
      <img src="${imgDataUri('fig6_ui_bank_states.png')}" style="max-height:2.25in; width:auto; margin:0 auto;" alt="Dummy Bank UI" />
      <div class="fig-cap">Fig. 6. Minimal Dummy Bank Client (Profile B) rendered from the compiled React SPA: (a) Active state showing simulated balance and restored history after RSR; (b) Dormant state clearing sensitive DOM state and prompting WebAuthn recovery.</div>
    </div>

    <h1>V. Security and Performance Evaluation</h1>
    <h2>A. Automated Security and Concurrency Verification</h2>
    <p class="body">Evaluation ran on Node v24.19.0 against PostgreSQL 18.4 using Fastify HTTP injection and software-backed P-256 WebAuthn keys verified by unmodified SimpleWebAuthn server handlers. All 8 unit tests (validating Web Crypto P1363 interoperability and rejecting DER signatures) and all 10 multi-scenario integration and negative security suites passed, covering 42 of 48 defined verification cases (Table IV).</p>

    <div class="tbl-wrap">
      <div class="tbl-num">TABLE IV</div>
      <div class="tbl-title">Summary of Verified Security and Concurrency Cases</div>
      <table class="ieee">
        <thead><tr><th>Test Group (IDs)</th><th>Level &amp; Mechanism</th><th>Observed Outcome</th></tr></thead>
        <tbody>
          <tr><td>Crypto &amp; JCS (T26, G02)</td><td>Unit (Web Crypto/Node)</td><td>8/8 PASS; DER &amp; dup keys rejected</td></tr>
          <tr><td>Cookie Copy &amp; Purpose (T03, T19)</td><td>Security + Lab HTTP</td><td>PASS; Trad 200 vs HASSP 401</td></tr>
          <tr><td>Replay &amp; Tampering (T04, T18, T25)</td><td>Security (Postgres)</td><td>PASS; 2nd rid rejected 409</td></tr>
          <tr><td>Dormancy &amp; RSR (T05&ndash;T08, T11&ndash;T14)</td><td>Integration (Postgres)</td><td>PASS; 403 persisted; gen+1</td></tr>
          <tr><td>Concurrent Races (T16, T44)</td><td>2-Conn Promise.all</td><td>PASS; [200, 409] single winner</td></tr>
          <tr><td>UV=false &amp; Re-Enroll (T10, T23, T45)</td><td>Security + SimpleWebAuthn</td><td>PASS; 401/400 fail-closed</td></tr>
          <tr><td>Risk Lock &amp; Isolation (T17, T27&ndash;34)</td><td>Security (Postgres)</td><td>PASS; score&ge;50 locks; reset isolated</td></tr>
          <tr><td>Browser CA &amp; Hardware UV (T46&ndash;47)</td><td>Playwright / Manual</td><td>BLOCKED/NOT RUN (pending CA trust)</td></tr>
        </tbody>
      </table>
    </div>

    <p class="body">Parallel database transactions for recovery completion (T16) and transfer confirmation (T44) yielded exact [200, 409] race outcomes with one active generation and one balance debit. Five consecutive unauthenticated proof failures (T33) returned HTTP 401 while keeping family risk_score at 0. Browser end-to-end runs on https://hassp.localhost:8443 remain blocked on ERR_CERT_AUTHORITY_INVALID awaiting user root-CA trust approval, and hardware biometric trials (T46) remain a separate manual gate.</p>

    <h2>B. Measured Latency, Wire, and Storage Overhead</h2>
    <p class="body">Across 100 sequential GET /banking/:mode/account requests after 10 warmup calls on identical dummy accounts (Fig. 7 and Table V), the Traditional path achieved 13.66 ms median latency (p95: 26.18 ms) versus 25.61 ms for HASSP (p95: 30.80 ms)&mdash;adding 11.95 ms per request for JCS canonicalization, P-256 verification, replay insertion, and row locking. Client/Node P-256 signing averaged 0.50 ms median (0.70 ms p95), and software-WebAuthn RSR took 91.74 ms end-to-end. Wire headers grew from 120 B (Traditional) to 738 B (199 B cookies plus 539 B X-HASSP-Proof). PostgreSQL storage remained compact at 352.3 kB for security_events, 114.7 kB for session_generations, and 106.5 kB for request_proofs.</p>

    <div class="fig">
      <img src="${imgDataUri('fig4_benchmarks.png')}" alt="Benchmarks" />
      <div class="fig-cap">Fig. 7. Measured server latency (a) and HTTP request header overhead (b) across 100 sequential reads after 10 warmup requests.</div>
    </div>

    <div class="tbl-wrap">
      <div class="tbl-num">TABLE V</div>
      <div class="tbl-title">Measured Prototype Overhead (n = 100 Reads, Local Stack)</div>
      <table class="ieee">
        <thead><tr><th>Metric</th><th>Traditional Baseline</th><th>HASSP Prototype</th></tr></thead>
        <tbody>
          <tr><td>GET Latency (Median / p95)</td><td>13.66 ms / 26.18 ms</td><td>25.61 ms / 30.80 ms</td></tr>
          <tr><td>P-256 Proof Signing (Med / p95)</td><td>N/A</td><td>0.50 ms / 0.70 ms</td></tr>
          <tr><td>RSR Regeneration (Software UV)</td><td>Full Password Login</td><td>91.74 ms (end-to-end)</td></tr>
          <tr><td>Request Cookie + Proof Bytes</td><td>120 B + 0 B</td><td>199 B + 539 B (738 B)</td></tr>
          <tr><td>Replay &amp; Gen Ledger (Postgres)</td><td>1 session table (no proofs)</td><td>221.2 kB (gen + proofs)</td></tr>
        </tbody>
      </table>
    </div>

    <p class="body">As an experimental caveat, Traditional sign-in and transfer checks rely on Argon2id password hashing [12] rather than WebAuthn UV; accordingly, interactive biometric or PIN completion times in physical browsers will exceed the 91.74 ms software-WebAuthn measurement.</p>

    <h1>VI. Limitations and Future Work</h1>
    <p class="body">Four limitations apply to this prototype. First, same-origin XSS scripts can still exercise non-exportable Web Crypto keys within the compromised tab, motivating strict Content Security Policy headers. Second, the risk weights in (3) are uncalibrated educational heuristics. Third, trusted-CA Chromium acceptance (U01&ndash;U21) and physical hardware UV tests (T46) await explicit host CA trust. Fourth, cloud cold-start latency and SSE reconnect behavior remain to be profiled on managed Render and Neon deployments.</p>

    <h1>VII. Conclusion</h1>
    <p class="body">We designed, built, and evaluated HASSP with Regenerative Session Recovery, uniting __Host- cookies, non-exportable P-256 browser keys, RFC 8785 JCS request proofs, WebAuthn user verification, and row-locked PostgreSQL transactions. The prototype prevents cookie-only replay and pre-rotation credential reuse with a +11.95 ms median read overhead and 539 B proof header cost, passing all 42 automated security, isolation, and concurrency checks.</p>

    <h1>Acknowledgment</h1>
    <p class="body noindent">The authors thank the faculty advisors of the Department of Computer Science and Engineering for guidance on threat modeling, cryptographic verification, and experimental methodology.</p>

    <h1>References</h1>
    <div class="refs">
      <div class="ref-item">[1] A. Barth, "HTTP State Management Mechanism," IETF RFC 6265, Apr. 2011. [Online]. Available: https://www.rfc-editor.org/rfc/rfc6265</div>
      <div class="ref-item">[2] OWASP Foundation, "Session Management Cheat Sheet," OWASP Cheat Sheet Series. [Online]. Available: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html</div>
      <div class="ref-item">[3] OWASP Foundation, "Cross-Site Request Forgery Prevention Cheat Sheet," OWASP Cheat Sheet Series. [Online]. Available: https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html</div>
      <div class="ref-item">[4] D. Fett, B. Campbell, J. Bradley, T. Lodderstedt, M. Jones, and D. Waite, "OAuth 2.0 Demonstrating Proof of Possession (DPoP)," IETF RFC 9449, Sep. 2023. [Online]. Available: https://www.rfc-editor.org/rfc/rfc9449</div>
      <div class="ref-item">[5] J. Hodges, J. C. Jones, M. B. Jones, A. Kumar, and E. Lundberg, Eds., "Web Authentication: An API for accessing Public Key Credentials Level 2," W3C Recommendation, Apr. 2021. [Online]. Available: https://www.w3.org/TR/webauthn-2/</div>
      <div class="ref-item">[6] W3C WebAppSec Working Group, "Device Bound Session Credentials (DBSC)," W3C Draft Specification. [Online]. Available: https://w3c.github.io/webappsec-dbsc/</div>
      <div class="ref-item">[7] T. Lodderstedt, J. Bradley, A. Labunets, and D. Fett, "Best Current Practice for OAuth 2.0 Security," IETF RFC 9700, Jan. 2025. [Online]. Available: https://www.rfc-editor.org/rfc/rfc9700</div>
      <div class="ref-item">[8] D. Temoshok, J. Fenton, Y.-Y. Choong, N. Lefkovitz, A. Regenscheid, and J. Richer, "Digital Identity Guidelines: Authentication and Authenticator Management," NIST Special Publication 800-63B-4, Jul. 2025. [Online]. Available: https://pages.nist.gov/800-63-4/sp800-63b.html</div>
      <div class="ref-item">[9] A. Rundgren, B. Jordan, and S. Erdtman, "JSON Canonicalization Scheme (JCS)," IETF RFC 8785, Jun. 2020. [Online]. Available: https://www.rfc-editor.org/rfc/rfc8785</div>
      <div class="ref-item">[10] M. Watson, Ed., "Web Cryptography API," W3C Recommendation, Jan. 2017. [Online]. Available: https://www.w3.org/TR/WebCryptoAPI/</div>
      <div class="ref-item">[11] M. Jones and N. Sakimura, "JSON Web Key (JWK) Thumbprint," IETF RFC 7638, Sep. 2015. [Online]. Available: https://www.rfc-editor.org/rfc/rfc7638</div>
      <div class="ref-item">[12] A. Biryukov, D. Dinu, D. Khovratovich, and S. Josefsson, "Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications," IETF RFC 9106, Sep. 2021. [Online]. Available: https://www.rfc-editor.org/rfc/rfc9106</div>
    </div>
  </div>
</body>
</html>`;

const browser = await chromium.launch({ channel: 'chrome', headless: true });
try {
  const page = await browser.newPage();
  await page.setContent(html, { waitUntil: 'load' });
  await page.pdf({
    path: outPdf,
    format: 'Letter',
    margin: { top: '0.75in', bottom: '1.0in', left: '0.625in', right: '0.625in' },
    printBackground: true,
  });
  console.log('Generated PDF:', outPdf);
} finally {
  await browser.close();
}
