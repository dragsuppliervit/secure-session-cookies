# HASSP — Final fresh-start specification

**Purpose:** give this entire folder to a new coding AI and build a new project from zero. No original repository, old ZIP, prior Codex output or chat transcript is needed. This is the consolidated source of truth; it is not application source code. No previous pass/fail result carries over.

## For the project owner
1. Create an empty folder, e.g. `HASSP-Final`.
2. Extract this ZIP into it so `AGENTS.md`, `BUILD_PROMPT.md`, `README.md`, `START_HERE.md` and `docs/` are at the root.
3. Open that folder in your coding agent. Give it the short prompt below. Allow normal project-file edits and tests. Approve privileged installations, certificate trust, or external actions separately. Do not paste real passwords or real cookies.
4. Ask the agent to implement and actually run the project. It should deliver a working local URL, not just documentation. Keep the previous project separately if desired; do not merge these specifications with old prompts.

## Copy/paste into the new AI

> Read AGENTS.md, START_HERE.md, BUILD_PROMPT.md, README.md, and every Markdown file in docs/ completely. This folder is the complete and final HASSP specification for a fresh build; do not assume any previous code exists. Implement the project end-to-end, starting with a real local server, minimal Bank Client and live Server Console, then integrate the actual security protocol. Follow G01–G08, run real tests and update evidence. Do not stop at planning or scaffolding. Keep the two-window demonstration simple, preserve every security invariant, use only isolated project-owned dummy fixtures, and keep future hosted deployment configuration ready. Do not publicly deploy or incur costs. Start implementation now.

## For the implementing agent
Read in this order: root files; docs/01, 02, 03, 04, 05; docs/06, 06b, 06c; docs/07, 08, 08b; docs/09, 10, 11, 12. The only UI surfaces are Console and Bank. Start by checking actual tool availability and dependencies. Use the technical contracts and the UI spec together; no separate legacy phase is needed. Build real visible baseline first, then protected mode and RSR. Do not substitute a framework or mock security backend silently. Keep the human walkthrough short.

## Final deliverable
Runnable local HTTPS project with one-command startup after one-time setup, a simple two-window workflow, actual security verification, safe controller telemetry, reproducible tests, and future hosting configuration. The specification is not proof that the system works; implementation and acceptance must be executed anew.
