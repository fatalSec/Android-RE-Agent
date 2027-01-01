---
name: native-analysis
description: Static Android native (.so) reverse engineering via headless ghidra-mcp — ELF triage/hardening, Java↔native mapping (static JNI, RegisterNatives, JNA), anti-analysis (string recovery, SVC syscalls, BRK/SIGTRAP, opaque predicates, CFF, indirect branches, MBA via unidbg emulation + z3/SiMBA), and native RASP (anti-root/debug/hook/Frida, .text integrity). Use when analyzing .so libraries from an APK. Do not use for Java/Smali (use java-analysis) or APK rebuilding/resigning (use apk-repack).
---

# Android Native (`.so`) RE (`native-analysis`)

Static analysis via headless `ghidra-mcp` plus deterministic helpers (`jni_tools.py`, `svc_tools.py`) and offline **unidbg** emulation (`references/unidbg-harness.md`). Global scope, workspace, reporting, and KB rules: `AGENTS.md`.

## Rules
- **Engines & helpers only.** Do not shell `analyzeHeadless`, write substitute ELF/string parsers, hand-scan bytes for `bl`/`blr`, or hand-roll Unicorn emulators. Use `ghidra-mcp`, `jni_tools.py`, `svc_tools.py`, and **unidbg** harnesses (`unidbg` is a provisioned primary engine; authoring/running a harness stays `adhoc_script`-locked because it runs authored Java/native code).
- **Emulate, don't reimplement (stop trigger).** Whenever Ghidra or triage reveals ANY of:
  1. a **non-trivial string decryptor** (rolling key, S-box/table lookup, block/stream cipher, CFF, MBA, or init keygen — anything beyond a verified byte-trivial single-byte/static XOR),
  2. a **self-decrypting / self-unpacking loader** (`mmap`/`mprotect` RWX + `DC CVAU`/`IC IVAU` cache flush + indirect `blr`),
  3. an **obfuscated `JNI_OnLoad`**, encrypted `name`/`sig`, or computed/XOR-masked `RegisterNatives` `fnPtr`s,
  4. a **computed `svc` syscall number** (`w8`/`r7` not a dominating immediate) or trap-driven control flow (`brk`/`bkpt`),
  → **STOP** manually reversing/reimplementing the cipher or stub. **Read** `references/unidbg-harness.md` (+ the matching playbook below), check `unidbg-all.jar` is present, and ask `adhoc_script` (locked) to run a unidbg harness. Do **not** grind through static reimplementation just to avoid asking the gate.
- **No mid-session installs/builds** of Ghidra or unidbg (`install.sh` owns both).
- **Focus ABI:** `arm64-v8a` (fall back to `armeabi-v7a` if absent).
- **Untrusted input:** extract only to `<ws>/lib/<abi>/` via absolute paths; never run commands inside extracted dirs.

## Decision Points (`hitl-policy.yaml`)
Run the session-start gate (`AGENTS.md`) even on resumed/narrow requests:
- `→ Decision point: prior_workspace_exists` (ask) — `fresh` requires a new `<ws>/ghidra/` project and ignoring stale loaded programs.
- `→ Decision point: analysis_plan` (ask) — recon read-only, propose `P1..` in chat, execute on go.
- `→ Decision point: expensive_step` (auto) — large `.so` import, first unidbg build, long emulation run.
- `→ Decision point: optional_tool_install` (ask) — missing CLI helper (`checksec`, `llvm`/`binutils`, `z3`/`SiMBA`).
- `→ Decision point: split_apk_merge` (ask) — native libs live in a config split.
- `→ Decision point: adhoc_script` (locked) — authoring/running any script or unidbg harness (re-ask every session).
- `→ Decision point: emu_env_seed` (ask) — seeding environment files/properties or handling harness `abort`/`exit`/`kill` (default `skip_or_patch`).
- `→ Decision point: investigation_fork` (ask) — comparable divergent paths (e.g. `.so` vs Java decryptor vs loader).
- `→ Decision point: kb_grounding` (auto) — query `knowledge-base` before sweeps or recall-based claims; record `KB:` on every finding.
- `→ Decision point: findings_checkpoint` (ask) / `→ Decision point: user_finding` (auto).

## Workflow
1. **Obtain `.so` files (reuse before extracting):**
   - Check `apk-repack` `detect` if `lib/` is empty or missing an ABI (likely a config split).
   - Reuse `<ws>/apktool/lib/<abi>/*.so` if already unpacked; otherwise `unzip` only `lib/` (never run full `apktool d` just for `.so` files).
2. **Optional CLI triage** (skip straight to Ghidra if GNU/LLVM ELF tools are absent):
   - `file`, `checksec` / `readelf -hld` (`llvm-readelf` on macOS) — NX, PIE, RELRO, canary, `NEEDED`, `RUNPATH`.
   - `nm -D --defined-only` / `readelf --dyn-syms` — `Java_*` (static JNI), `JNI_OnLoad` (`RegisterNatives`), plain C (JNA), and RASP imports (`ptrace`, `fork`, `prctl`, `dl_iterate_phdr`, `__system_property_get`, `pthread_create`, `dlopen`).
   - `strings -a -n 6` — thin/junk strings ⇒ string encryption (`references/string-recovery.md`).
   - High entropy / RWX segments / tiny `.text` ⇒ self-unpacking loader (`references/unidbg-harness.md`).
   - Read `references/quick-wins.md` and log hits in `notes.md`. Pause at `findings_checkpoint` if triage is standalone.
3. **Load in Ghidra (`ghidra-mcp`) & check emulation readiness:**
   - Probe readiness once (`list_instances` / `check_tools`).
   - Check `unidbg-all.jar` on disk (see Commands below) — `unidbg` has no static MCP entry, so checking here keeps it visible during P3.
   - `connect_instance` → `import_file` (always pass your program handle explicitly; ignore any stale/foreign loaded program from prior sessions).
   - **Load hidden tool groups:** only `listing`, `function`, `program` load by default. Call `load_tool_group("xref")` for xrefs/call graph (plus `analysis`, `malware`, `emulation`, `datatype`, `symbol` as needed).
   - Record `get_metadata` → `base_address` and one anchor export (e.g. `JNI_OnLoad`) in both Ghidra and ELF/r2 views.
4. **Constructors & JNI mapping (read the playbook — don't improvise):**
   - Check `.init_array` / `.init` / `DT_INIT` **first** (often run before `JNI_OnLoad`).
   - When `JNI_OnLoad` exists without `Java_*` exports, **read `references/jni-mapping.md` now** and follow it: static JNI (`jni_tools.py`), dynamic `RegisterNatives` (`envslot` + `JNINativeMethod[]`), JNA, or — if `name`/`sig` are encrypted, `fnPtr`s are computed/XOR-masked, or `.init_array` unpacks code — **read `references/unidbg-harness.md` now** and ask `adhoc_script` to run `app.load()`.
5. **Deep analysis & synthesis (read the matching playbook before diving in):**
   - Query `knowledge-base` first (`topic="protectors"` + technique terms).
   - Thin/junk strings or a high-xref decryptor routine found in Ghidra → **read `references/string-recovery.md` now** (emulate non-trivial schemes; don't reimplement).
   - Direct `svc`, `brk`/`bkpt`, CFF, opaque predicates, indirect `br`/`blr`, MBA, or self-decrypting RWX stub found in Ghidra → **read `references/anti-analysis.md` + `references/unidbg-harness.md` now**.
   - Pivot per `AGENTS.md` Pivot Matrix; if any **Emulate, don't reimplement** trigger fires, stop static decoding and ask `adhoc_script` for unidbg (or report the exact blocker if `unidbg-all.jar` is absent).
   - Merge all `notes.md` sections, emit finding cards, pause at `findings_checkpoint`, generate `<ws>/report.md`.

## Minimal Ghidra-MCP Call Sequence
```text
1. list_instances()  →  connect_instance(...)  →  import_file(path="/abs/ws/lib/arm64-v8a/libfoo.so")
2. get_metadata()                               # capture base_address for Ghidra ↔ ELF/r2 mapping
3. load_tool_group("xref")                      # unlocks get_xrefs_to, get_full_call_graph
4. get_functions(address="0x...", fields="decompiled_code")
```

## Commands
```bash
unzip -l </abs/path/app.apk> "lib/*"
unzip -q -j </abs/path/app.apk> "lib/arm64-v8a/*.so" -d <ws>/lib/arm64-v8a/
python3 .claude/skills/native-analysis/jni_tools.py demangle <Java_…symbol>
python3 .claude/skills/native-analysis/jni_tools.py mangle <fqcn> <method> [--sig '(…)…']
python3 .claude/skills/native-analysis/jni_tools.py envslot RegisterNatives
python3 .claude/skills/native-analysis/svc_tools.py nr arm64 0xac
# Check unidbg engine availability (engine-only; no MCP tool entry in registry):
ls -lh "${ANDRE_HOME:-$HOME/.android-re-agent}/.mcp-tools/unidbg/unidbg-all.jar"
```

## `ghidra-mcp` Tool Groups (17 lazy groups; ~200 tools)
- **Default:** `program` (`import_file`, `run_analysis`, `get_metadata`), `listing` (`find_functions`, `list_strings`, `search_strings`), `function` (`get_functions` with `fields=decompiled_code`).
- **Load on demand via `load_tool_group("<name>")`:**
  - `xref` — `get_xrefs_to`, `get_full_call_graph`, `get_function_call_graph`, `analyze_call_graph`.
  - `malware` — `find_anti_analysis_techniques`, `detect_crypto_constants`, `analyze_api_call_chains`.
  - `analysis` — `search_byte_patterns`, `search_instructions`, `get_function_pcode`.
  - `datatype` / `symbol` — reconstruct JNI/JNA structs, signatures, renames.
  - `emulation` — `emulate_function` for tiny pure-register slices **only**; anything touching memory allocation (`mmap`/`mprotect`), syscalls, `libc`, `.init_array`, or `JNIEnv` goes to **unidbg** (`references/unidbg-harness.md`).

Use `list_tool_groups`, `search_tools("<kw>")`, and `check_tools` for authoritative tool names.

## Failure Handling
- **`ghidra-mcp` absent** → run `manage_mcp.py doctor`; relay `blocker`/`fix` verbatim (restart vs `./install.sh --ghidra <dir>`).
- **Ready probe errors** → backend not ready: check `.mcp-tools/ghidra-headless.log` or re-run `./install.sh --ghidra <dir>`.
- **`decompiler_present: false`** → `manage_mcp.py build-ghidra-natives` (JDK 21+, C++ compiler) or Ghidra build with natives.
- **unidbg absent / HTTP `:9239` unreachable** → absent = `./install.sh`; unreachable = no live harness started `mcp` yet.
- **Missing xref/call-graph tool** → call `load_tool_group("xref")`.
- **One bounded check, then stop** (`AGENTS.md` Rule 8).

## Playbooks (load on demand)
| Task | Read |
| :--- | :--- |
| Static JNI, `RegisterNatives`, JNA mapping (`jni_tools.py`) | `references/jni-mapping.md` |
| First pass: secrets, weak crypto, dangerous imports, hardening, logging | `references/quick-wins.md` |
| Anti-analysis: SVC, BRK, opaque predicates, CFF, indirect branches, MBA | `references/anti-analysis.md` |
| unidbg harness authoring, environment seeding, live MCP debugger | `references/unidbg-harness.md` |
| Encrypted string recovery schemes & batch emulation | `references/string-recovery.md` |
| Native RASP: root, debug, emulator, Frida, Xposed/Zygisk, inline-hook, `.text` & APK integrity, boot | `references/rasp.md` |

## Reporting
Emit finding cards and record in `<ws>/notes.md` with `lib/<abi>/x.so`, function, **both** Ghidra `0x…` and ELF/r2 `0x…`, exact tool + query, verbatim excerpt, harness + env patches (with source of each value), and `KB:` line (`AGENTS.md` → Working Memory & Reporting). Finish with `<ws>/report.md` via [templates/analysis-report.md](../../../templates/analysis-report.md).
