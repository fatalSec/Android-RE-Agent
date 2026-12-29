---
name: java-analysis
description: Static Android Java and Smali reverse engineering via jadx-headless MCP — manifest/entry-point triage, quick-win findings (secrets, flags, exported components, WebView/crypto), RASP detection (debug/root/emulation/hook/tamper/pinning/UI/cloning), and anti-analysis (packing, encrypted strings, reflection, MBA, opaque predicates/CFF) with Smali fallback. Use when analyzing DEX/Java/Smali inside an APK. Do not use for native .so binaries (use native-analysis) or APK rebuilding/resigning (use apk-repack).
---

# Java & Smali Reverse Engineering (`java-analysis`)

Static analysis via `jadx-headless` MCP (reads the APK in place via `load_apk`). Global scope, workspace, reporting, and KB rules: `AGENTS.md`.

## Rules
- **Use exact tool schemas.** There is **no** `search_code`, `search_text`, or `get_manifest`. Use `search_classes_by_keyword(search_in="code")`, `get_android_manifest(section=...)`, and `get_strings` (**only** for `res/values/strings*.xml`, not code literals).
- **Cheap → expensive; drill down, don't dump.** Metadata scopes (`class`/`method`/`field`, `search_method_by_name`) first. Always pass `package=` on `code`-scope searches of large APKs. Use `resolve_class` → `get_class_summary` → `get_method_body` before whole-class reads (`offset` + `max_bytes`).
- **Filter boilerplate SDKs** (`androidx.*`, `kotlin.*`, `com.google.*`), but inspect renamed/flattened packages (`a.b.c`, root package).
- **Missing-content heuristic:** sparse/absent expected strings or APIs (RASP markers, URLs, crypto, device-ID APIs) in a non-trivial app signal anti-analysis—pivot to **all three** branches of `references/anti-analysis.md` (§1 packed classes, §2 encrypted strings, §3 reflection). Never report "absent" from a clean plaintext sweep.
- **Native handoff:** values computed in `.so` code go to `native-analysis` (offline unidbg emulation).

## Decision Points (`hitl-policy.yaml`)
Run the session-start gate (`AGENTS.md`) even on resumed/narrow requests:
- `→ Decision point: prior_workspace_exists` (ask) — reuse / fresh / compare.
- `→ Decision point: analysis_plan` (ask) — recon read-only, propose `P1..` in chat, execute on go.
- `→ Decision point: kb_grounding` (auto) — invoke `knowledge-base` before sweeps or recall-based claims; record `KB:` line on every finding.
- `→ Decision point: expensive_step` (auto) — announce `code`-scope searches on large APKs.
- `→ Decision point: findings_checkpoint` (ask) — end of triage and Java phases.
- `→ Decision point: user_finding` (auto) — re-check user claims/disputes against the APK.

## Workflow
1. **Triage (metadata first):**
   - `load_apk`, then `status` — verify path/SHA-256 matches **this** target (backend persists across sessions).
   - `get_app_info` — package, version, `minSdk`/`targetSdk`, permissions.
   - `get_android_manifest(section=...)` — exported components, schemes, `networkSecurityConfig`, `debuggable`.
   - `get_main_activity_class` / `get_main_application_classes_names`.
   - `list_resource_files` — bundled `.dex`, certs, configs under `assets/` / `res/raw/`.
   - Read `references/quick-wins.md` and log hits in `notes.md`. Pause at `findings_checkpoint`.
2. **Deep analysis (RASP / anti-analysis):**
   - Query `knowledge-base` **first** (`kb_search("<vendor>", topic="protectors")`, technique terms) to drive search literals.
   - Load matching playbook from the table below.
   - On sparse hits, pivot to `references/anti-analysis.md` (§1–§3) or `native-analysis` when `System.loadLibrary` / `native` methods exist.
3. **Merge & synthesize:** re-read `notes.md` across Java + native findings, link Java caller ↔ `fnPtr` ↔ decoded string, emit finding cards, pause at `findings_checkpoint`.
4. **Final report:** generate `<ws>/report.md` via [templates/analysis-report.md](../../../templates/analysis-report.md).

## Minimal Drill-Down Example
```text
1. load_apk(path="/abs/path/app.apk")  →  status()
2. resolve_class(name="a.b.c")  →  get_class_summary(class_name="a.b.c")
3. get_method_body(class_name="a.b.c", method_name="d")   # auto-falls back to smali
4. get_xrefs_to_method(class_name="a.b.c", method_name="d")
```

## Smali Fallback & Failure Handling
- `get_class_source` / `get_method_by_name` / `get_method_body` auto-fall back to smali on anti-decompile stubs (reports `mode`/`fell_back`). On `/* Decompiler error */`, `/* JADX WARNING */`, or ~90 s timeouts, **do not** re-dump the class—call `get_method_smali` (disassembly never times out).
- `get_method_smali` has `max_bytes` but no `offset`; for giant methods, raise `max_bytes` or page `get_smali_of_class(offset, max_bytes)`. Narrow with `get_class_summary` and `get_xrefs_to_*`.
- **Absent class/method** (not a stub) = packing / runtime DEX loading (`references/anti-analysis.md` §1) → static boundary; propose dynamic DEX dump to the user.
- Truncated `code`-scope results → re-run with `package=`.
- KB absent/empty → proceed without blocking (`AGENTS.md`).

## Playbooks (load on demand)
| Task | Read |
| :--- | :--- |
| First pass: secrets, manifest flags, exported components, deep links, WebView, crypto, logging | `references/quick-wins.md` |
| RASP: anti-debug, root, emulation, hook (Frida/Xposed), integrity/attestation, SSL pinning, UI/tapjacking, accessibility/IME, cloning | `references/rasp.md` |
| Anti-analysis: packed DEX, encrypted strings, reflection, MBA, opaque predicates / CFF | `references/anti-analysis.md` |

## Reporting
Emit finding cards in chat and log in `<ws>/notes.md` with jadx coordinates `Class#method [classesN.dex]`, exact tool + query, verbatim excerpt, and `KB:` line (`AGENTS.md` → Working Memory & Reporting). If plaintext RASP is absent but string encryption/reflection is present, state that explicitly and trace the decryptor before concluding.
