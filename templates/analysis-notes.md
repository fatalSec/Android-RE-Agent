<!--
Per-target case notes (the agent's durable working memory). See AGENTS.md → Working memory.
Copy this file to the target workspace beside the APK (<apk-dir>/<apk-name>_analysis/notes.md — never
into the agent home), then APPEND as you confirm
facts and RE-READ before reasoning/answering. Keep offsets/opcodes/FQNs VERBATIM.
Provenance markers: [V: src] secondary · [I] inferred · [U] unverified · [VS: ver] version-specific
· [X: …] contradicted · [AI Synthesis] model knowledge. Never write release keystore passwords here.
Every finding is EVIDENCE-BACKED & manually reviewable (the tool+query that produced it, a verbatim
excerpt, and jadx/Ghidra/r2 coordinates). [User] = reported by the user, not yet tool-confirmed. The final human-facing report is generated from THIS file via
templates/analysis-report.md.
-->

# Analysis notes — <app label / package>

## Target
- Package: <com.example.app>
- Version: <versionName> (versionCode <n>) · minSdk <n> / targetSdk <n>
- APK file: <path>
- APK SHA-256: <hash>
- Native address map (per library; ELF/r2 = Ghidra − image base, base READ from Ghidra):
  - `lib/<abi>/<x>.so` · SHA-256 <hash> · image base <0x…> · anchor `<JNI_OnLoad>` Ghidra <0x…> = ELF/r2 <0x…>
- Protector / packer: <name or "none identified"> [provenance]
- Analysis started: <YYYY-MM-DD> · last updated: <YYYY-MM-DD>

## Decisions
<!-- Every HITL decision point reached (asked or auto-resolved), so a later session can PROPOSE the
     same choice instead of re-deciding differently — ask/locked decisions are still re-asked. See AGENTS.md -> Decision policy. -->
- <YYYY-MM-DD> `analysis_plan` → <proposed|revised|approved>; plan.md P1–Pn (<revisions from chat>) (<asked>)
- <YYYY-MM-DD> `analysis_scope` → <full|targeted: areas> (<asked|auto; subsumed by analysis_plan when a plan was made>)
- <YYYY-MM-DD> `prior_workspace_exists` → <reuse|fresh|compare> (<asked|auto>)

## Resolved map (obfuscated → meaning)
<!-- de-obfuscated names so you don't re-resolve them; exact FQNs -->
- `a.b.c` → string decryptor, `a.b.c.d(int): String`
- `x.y.Z` → root-check aggregator
- Entry points: Application=`…`, main Activity=`…`

## Findings
<!-- one entry per confirmed finding, EVIDENCE-BACKED & manually reviewable: exact location
     (Class#method [classesN.dex] / lib.so FUN_… with Ghidra AND ELF/r2 address), the tool+query that produced it, a verbatim
     evidence id (→ Evidence log, or evidence/<id>.txt for big dumps), how to reach it in jadx/Ghidra/r2,
     confidence, KB cross-ref. Use the SAME F-id as the card shown in chat. The final report (templates/analysis-report.md) is generated from these. -->
### RASP
- F<n> <technique> — `Class#method` [classesN.dex] (or `lib/<abi>/x.so` FUN_… · Ghidra 0x… · r2 0x…) → <detection vector> → <on-detection action>. Evidence: <E-id> · Review: <jadx/Ghidra/r2 steps> · Confidence: <high/med> [provenance] · KB: <article link or "no coverage">

### Anti-analysis / obfuscation
- F<n> <encrypted strings / reflection / MBA / opaque predicate / packed classes> — `location`, <algorithm/key/notes> [provenance]

### Native (.so)
- F<n> `lib/arm64-v8a/<name>.so` — <JNI_OnLoad / `.init_array` constructor / SVC syscall> at Ghidra `0x…` · r2 `0x…` → <meaning> [provenance]

### JNI binding map
<!-- Java native method ↔ native implementation. One row per binding; fill fn_ptr once a unidbg harness captures the RegisterNatives binding (or emulation resolves it). -->
- `Class#nativeMethod(sig)` → <static Java_… | RegisterNatives | JNA> → `lib/<abi>/x.so` fn_ptr Ghidra `0x…` · r2 `0x…` [provenance]

### Resolved SVCs
<!-- direct syscalls (no libc import). Number → name via svc_tools.py; args/target filled after string recovery. -->
- `svc` @ `lib/<abi>/x.so` Ghidra `0x…` · r2 `0x…` → nr <n> (`<name>`) → <args/target/meaning> [provenance]

### Unpacked blobs
<!-- regions decrypted at runtime (dumped from a unidbg harness) and re-imported into Ghidra. -->
- <src range> → `evidence/<id>.bin` (unidbg harness `unidbg/<id>Harness.java` + log) → re-imported: <yes/no> → <what it contained>

### Attack surface
- Exported components, custom schemes, `networkSecurityConfig`, `debuggable`, bundled assets of interest.

## User findings & corrections
<!-- what the user reported or disputed; re-check it with the engines before building on it -->
- <YYYY-MM-DD> [User] <claim @ location> → re-check: <E-id> → <confirmed|corrected|disputed> → affects F<n>

## Recovered strings / keys
- "<decoded value>" ← `decryptor` (Ghidra 0x… · r2 0x…) [I/U if not confirmed]

## Modifications & signing
<!-- record what was patched and how it was resigned — NEVER the password -->
- Patches: <files/smali changed, why>
- Resign: mode=<debug|release> · keystore=<path> · alias=<alias> · output=<signed.apk> · SHA-256=<hash> · verified=<yes/no>

## Evidence log
<!-- Reproducibility index: one line per evidence item so the report can cite it and a human can
     re-run it. Short output inline in the finding; large raw dumps → <ws>/evidence/<id>.txt.
     Keep the tool + exact args/query VERBATIM. -->
- E1 — `jadx-headless get_method_smali(class=…, method=…)` → F<n> → evidence/E1.txt
- E2 — `ghidra-mcp get_functions(address=0x…, fields="decompiled_code")` → F<n> → inline
- E3 — unidbg harness `unidbg/E3Harness.java` (log evidence/E3-harness.log) → F<n> → captured RegisterNatives / decrypted output

## Open questions / next steps
- [ ] <e.g. dump decrypted DEX at runtime (Frida) — classes not present statically>
- [ ] <trace native check offloaded to .so>
