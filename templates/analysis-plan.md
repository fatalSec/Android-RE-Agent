<!--
Per-target ANALYSIS PLAN — the agent's durable plan of record. See AGENTS.md -> "Recon -> plan -> review".
Copy to the target workspace beside the APK (<apk-dir>/<apk-name>_analysis/plan.md — never the agent home).

HOW THIS IS USED (do not make the user open this file):
  1. Fill it AFTER bounded, read-only recon (never plan a target blind).
  2. Present the Plan section IN CHAT as the numbered, stable-id steps below.
  3. The user reviews IN CHAT by step id ("2: skip", "4: also check X", "ok except 3").
     Transcribe each comment into the step's `review:` line, flip Status, replay the diff, re-confirm.
  4. Execute ONLY after Status = approved. Keep step ids STABLE as the plan evolves (append P7, P8…; never renumber).
Flag every step that will hit a locked/expensive decision in `gate:` so review doubles as advance consent notice.
If recon sees thin native strings, a stripped JNI_OnLoad-only .so, or packing/loaders, note a conditional unidbg emulation step (`gate: adhoc_script (locked) + expensive_step`) up front so P3 proposes emulation instead of reimplementing ciphers/stubs statically. (Plan approval never pre-approves a locked gate.)
-->

# Analysis plan — <app label / package>

- Target APK: <path>  ·  SHA-256: <hash>
- Request (verbatim): "<what the user asked>"
- Scope: <full | targeted: areas>            <!-- resolves analysis_scope -->
- Status: **draft → proposed → approved**     <!-- execution starts only at approved -->
- Last updated: <YYYY-MM-DD>

## Recon (read-only, already done — this is what the plan is built on)
<!-- cheap metadata-only facts that justify each step; no locked gate crossed here -->
- <e.g. 5 DEX, CFF-obfuscated smali, 2 native libs (libX.so 7MB dynamic RegisterNatives, libY.so 31MB 0 exports)>
- <e.g. manifest: exported components …, minSdk/targetSdk …>
- KB grounding: <kb_search queries run / "KB empty/absent">

## Plan (review these in chat by id)
<!-- id | what | why it's worth doing | gate it will hit | review (user's comment, verbatim) | state -->

- **P1 — <step>**
  - why: <what it answers / the finding it targets>
  - gate: <none | expensive_step | adhoc_script (locked) | modify_target (locked) | …>
  - review: <user comment, or "—">
  - state: pending

- **P2 — <step>**
  - why: <…>
  - gate: <…>
  - review: <…>
  - state: pending

<!-- add P3, P4 … one per real step; group mentally by phase (triage → Java → native → synthesis/report) -->

## Open questions for the user
- <anything the plan can't decide without input — authorization, scope edges, which fork>

## Change log
<!-- every revision after a chat comment, so the plan's history is auditable -->
- <YYYY-MM-DD> proposed P1–Pn
- <YYYY-MM-DD> revised: <P2 dropped per user; added P5 "check X"> → re-proposed
- <YYYY-MM-DD> approved (logged in notes.md Decisions as `analysis_plan`)
