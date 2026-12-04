# 06 — Experience and visual contract

## Product decision — build this first

The frontend is the demonstrator of the security protocol. Keep two primary surfaces, not seven navigation destinations. The server console and bank client are two views of the same running system, not two separate backends. Design at 1440×900 and 1280×720; support side-by-side windows down to about 640 px each, stacking internal panels as needed. Use a light neutral UI, dark text, thin dividers, readable monospace for fingerprints/routes, restrained status colors plus text labels. No decorative gradients, animated shields, fake traffic, unnecessary banking graphics or charts. Ensure keyboard navigation, focus, accessible status announcements and adequate contrast. Use simple reusable components with Tailwind or plain CSS; no elaborate design system.

## A. Server Console (primary presenter window)

```text
HASSP / SERVER CONSOLE                     LOCAL HTTPS · DB READY
Workspace: Demo …       [Setup clients] [Reset demo] [Guide]

Clients: Traditional ● ACTIVE | HASSP ● ACTIVE | Lab: ready
Selected: HASSP                         Gen 02 | Risk LOW
Idle 00:42  |  Recovery —  |  Hard expiry 12:34

REQUESTS (latest first)             SELECTED REQUEST
GET /banking/hassp/account  200     Method / path / status / duration
POST …/recovery/complete    200     Cookie: present, access credential valid
GET …/account              403     Device/session proof: verified
                                   Replay: fresh ID accepted
                                   State: ACTIVE; deadline: valid
                                   Authorization: allowed
                                   [Safe request] [Safe response]

SESSION & COOKIES                  RECOVERY / ROTATION
Traditional | HASSP               Before          After
SID fingerprint  …                 SID …           SID …
AT/RT status     …                 AT …            AT …
Proof key        …                 RT …            RT …
Cookie attributes …                Key …           Key …
                                   Gen 1           Gen 2
                                   Old revoked | Hard expiry unchanged

[Cookie-only comparison] [Replay comparison] [Old-generation test]
Last actual results: Traditional … | HASSP … | evidence level …
[Expand event history / performance / technical fields]
```

Wireframe is a priority hierarchy, not rigid pixels. On narrow screens keep live state and selected request visible first; fold secondary fields and history. On projector use a readable zoom/font size and full-screen browser support, no horizontal scrolling for core content. A single screen should show the selected client, latest requests and recovery comparison without navigating. Sticky concise header; avoid a huge sidebar. Separate actual infrastructure health from client/session status; if stream disconnected show stale timestamp and reconnect button. A stopped server cannot truthfully show live health.

### Header and setup

- System status: API reachable, DB readiness from real health check, HTTPS origin, local/hosted environment from trusted configuration. Display unknown if not observable. Never show DB URL, host secrets or internal network info in public UI.
- Setup drawer: workspace creation if missing, existing workspace state, Traditional/HASSP readiness, generate one-time grant for each actual isolated profile, short explicit join steps, authenticator prerequisite. Bank login credentials issued by workspace flow only; keep ephemeral, hide by default, avoid screenshots and logs. Do not auto-log bank clients in as controller. Show a link or instructions to open bank URL in each profile; opening a new ordinary tab is not isolation. A connected membership is not an authenticated bank session.
- Reset: confirm scope and consequences, controller-authorized workspace reset only; stop test runs, clear stale views and rejoin as required. Do not reset database globally or silently remove passkeys.

### Session and cookie inspector

Traditional: state, last activity, idle deadline, absolute deadline, cookie present/status, masked SID, secure attributes; no fake device verification. HASSP: same fields plus family fingerprint, current gen, SID fingerprint, access/recovery credential fingerprints and expiry/status, session key public fingerprint, device key public fingerprint, WebAuthn last verified state/time, risk level and verified reason categories. Use shortened public identifier fingerprints or approved safe derived fingerprints; no raw tokens, full private key, complete proof or challenge. Never call public key fingerprint a private key value. Distinguish browser cookie expiry vs server-side credential expiry vs idle/hard expiry. Label attributes as **server issuance policy** unless independently observed from actual browser testing; `HttpOnly` cookies cannot be read by JS. Token structure may be shown as `HASSP1.A.[redacted]` / `HASSP1.R.[redacted]`, not actual values. Use actual cookie names and config. For fields not meaningful show N/A, and unavailable show Unknown, not zero or Failed.

### Request detail

One selectable row per relevant actual HTTP request with time, mode/client, method, sanitized path, final HTTP status, duration and concise result. Filters: selected bank / all bank / lab; security decisions; exclude passive health/status/monitor chatter by default, expandable. A compact ordered check list shows actual evaluated checks only: workspace, credential type and validity, proof verification, freshness/replay, lifecycle/deadline, risk/step-up and final result. Not evaluated is distinct from failed; traditional proof is N/A. Don't fabricate guard ordering. Safe request/response view uses an explicit allowlist, e.g. method, path template, cookie/proof presence, body category, safe error code, status, duration; no raw headers/body, auth material or banking personal data. Use server request ID or safe alias to correlate. A server-side block must still show a final denial even if client UI fails.

### Recovery comparison

Persist latest *actual* successful rotation observation per displayed session family within the workspace. Show BEFORE/AFTER columns for SID, AT, RT, session-key fingerprint, generation, device identity fingerprint, absolute expiry, context route/filter and old-generation state. Show exact reason (idle recovery / unlock / step-up / AT-only renewal). AT-only renewal must not falsely appear as full RSR. Use `Changed`, `Unchanged`, `Revoked`, `Not observed` based on evidence. Device identity and hard deadline should stay unchanged for RSR; if actual values differ, show an error and flag acceptance, don't paint green. Old-generation rejection must distinguish database revocation evidence from a separately executed negative request test. No extra verification action merely to refresh the visual comparison.

## B. Bank Client (separate isolated browser profile)

```text
DEMO BANK                          HASSP MODE · ACTIVE
Educational simulation — no real money          [Sign out]
Session idle: 00:42   Hard expiry: 12:34

Hello, Demo User
Available balance     ₹ [actual dummy balance]
[Check balance]       [View history]       [Transfer ▸]

Recent transactions (only if selected; actual dummy records)
Last action: Bank request succeeded / Recover required / …
```

Traditional bank uses identical layout, labels Traditional mode and normal login again on expiry. HASSP has real recovery control when dormant. No multi-step dashboard navigation, account setup pages or unrelated bank features. Explicit Check balance action useful to produce an actual visible API request; View history uses actual safe context-saving flow and actual data retrieval. Transfer implementation remains mandatory per F12, but its presentation is optional and its UI is a secondary expandable control using specified prepare/step-up/confirm flow; never execute automatically after verification. Login view: dummy username/password, mode badge, one primary Sign in button; clearly explain WebAuthn prompt for HASSP. Keep credentials out of persistent JS storage. If physical authenticator unavailable, show specific guidance rather than bypass.

```text
SESSION PAUSED — HASSP
Your banking data is hidden.
Verify your identity to resume this session.
Recovery available: 03:21      Hard expiry: 10:11
[Verify & Resume]             [End session]
```

Locked state uses Verify & Unlock if eligible. Recovering shows progress text (checking device, waiting for authenticator, completing server recovery) only when that stage actually occurs; disable duplicate actions, handle cancelled prompt, expired challenge, stale tab, key loss, network loss. Never show success before server confirms. Terminated or unknown credentials show fresh login, no misleading recovery button. Traditional expired screen: login again. During stale or uncertain state, hide protected data, revalidate via SDK; do not restore cached bank data from memory or history. Resume restores safe view only, fetches newly authorized data. Timer is display only; server controls expiry. Passive status requests and console monitoring do not count as bank activity. Real input/activity and authorized business requests follow protocol rules.

## C. Controls and information hierarchy

Must have: Start/setup, view clients, real request inspection, real session snapshot, bank login/check balance/history/logout, recovery, baseline/HASSP comparison, bounded test controls, reset and guide. Secondary: transfer, risk details, full event history, performance summary, old test ledger. Keep secondary features reachable without clutter. Do not create duplicated primary screens or a large navigation system. Secondary features belong in collapsible panels or dialogs. No new extension, no third-party cookie workflow, no independent admin platform.

## Implementation-ready layout and interaction rules
Use `/console` and `/bank`. Console default view on a 1280×720 display: compact 48–64px header, client cards, a two-column request list/details grid (stack below ~800px), a compact cookie/session card and before/after card, and a test strip. At half-screen 640px width, use a single column with the selected request, state and rotation near the top; keep other panels collapsible, not separate pages. No fixed height that clips at browser zoom. Make status readable by text, not color alone. Use visible buttons with verb labels; disabled controls explain why. On the Bank Client, top bar mode/state, one prominent balance card, three simple actions; no sidebar, ads, bank branding or decorative graphs. On initial load show a short join form if no membership; after joining show login. Never show dummy balance until real authorized response. On dormant/locked/unknown state remove balance/history from visible DOM and clear sensitive cache. On active state return to a newly authorized safe view.
A small console guide drawer contains the seven demo steps and actual observed readiness. The presenter should need no terminal commands after startup, no database editing, and no DevTools for the main flow. One-time join/enrollment is explicitly separate from live presentation. A local-only test scenario is not a live user's session; label that visibly. Default locale English with INR formatting and clear technical labels; do not build translations as a prerequisite.
