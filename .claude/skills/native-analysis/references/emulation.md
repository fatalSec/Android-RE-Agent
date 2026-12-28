# Unicorn Emulation Playbook (`.so`)

Loaded on demand from `native-analysis` / `anti-analysis.md`. Concrete CPU emulation of a
small slice to resolve what static reading can't: a string decryptor's output, an opaque
predicate's truth value, a CFF dispatcher's real successors, an indirect branch target, an
MBA value. Driven by the harness **`emu_tools.py`** — you do **not** hand-write Unicorn Python.

**Unicorn is OPTIONAL — `→ Decision point: optional_tool_install`.** `emu_tools.py` prints an
install hint and exits if Unicorn is absent; install `unicorn` (per policy: install / point at
an existing one / skip and say what that blocks) or fall back to static decompiler reasoning.
A long run is also `→ Decision point: expensive_step` (announce it).

## What is deterministic vs your judgment
The whole point of the harness is this split — keep it:

| Your judgment (from Ghidra + reasoning) | The harness does (deterministic) |
| :--- | :--- |
| **Which** slice to run; its `start`/`stop` addresses | map page-aligned memory, load the bytes |
| The **initial state** to seed — which registers/memory, with what values | seed registers; set up a stack + SP |
| Which `bl`/`svc` to **stub**, and the return value | install hooks: unmapped-access, `svc`/intr stub, call stub, trace |
| **What the result means** (decrypted? branch taken? target?) | run under instruction/time caps; read back registers/memory |

You express the judgment as a **JSON spec**; the harness executes it and returns register/memory
results + status. It never invents data: an access to memory you didn't seed stops the run and
reports the fault address. **Verify every emulated value against the binary before reporting it**
(`no_fabrication`); the spec + result is the reproducible evidence.

**A clean `status: "ok"` is NOT proof the run was faithful.** Two failure modes look different:
an **unmapped read faults** and announces itself (`status` ≠ `ok`, with `fault.addr`) — but a
**stubbed `svc`/import/JNI call returns silently** (the default `0` unless you set
`svc_stubs`/`jni_stub_rets`/`stub_calls`) and the run sails on to `ok` with a **hollow** result.
The result reports **`stubbed_returns`** (counts of returns the harness *supplied* vs the target
*computed*, by category: `svc`/`imports`/`jni`/`forced_calls`) plus the `jni_calls`/`import_calls`/
`stub_calls` logs. **If your `read_regs`/result rides on any supplied return, the run is not
faithful:** model the real value (`jni_stub_rets`/`svc_stubs`/`stub_calls`) and re-run, or mark it
`[U]` and propose the dynamic step — **never report a stub default (e.g. a bare `0`) as the
function's output.** (A result that only exists because you fed a fake input is the
`steering_checkpoint` "faking inputs" trip.)

**`fake_jni` is for *capturing* JNI interactions, not for *computing* a return.** Its product is
`out["register_natives"]` (the decrypted `name`/`signature`/`fn_ptr`) and the `jni_calls` log — judge
a `fake_jni` run by **what it captured**, never by what the emulated function returned. Unmodeled
`JNIEnv` slots return `0` by design (and show up in `unmodeled_jni_slots_hit`): a function that just
"returns 0" under `fake_jni` almost always rode on those stubs — that is **not** emulating it. To get
a function's real computed output you must seed the JNI returns it consumes (or run a slice that
doesn't depend on JNI at all).

## Build the spec from Ghidra
Gather, from the decompiler/listing:
1. **Code** — the byte range of the slice and its **load address** (`code.addr` = the real VMA, so
   internal branches resolve). Paste as `bytes_hex`, or save to a file and use `file`.
2. **Entry state** — the registers the slice reads on entry (e.g. `x0`=ciphertext ptr, `x1`=len,
   `x2`=key ptr) and any memory they point at (`mem` seeds; `maps` for the regions). This is the
   step that decides whether the run is faithful — seed everything the slice reads.
3. **Boundaries** — `start`, and `stop` at the branch / `ret` / output write you care about. Always
   rely on the `count` and `timeout_ms` caps too (they're enforced regardless).
4. **Stubs** — `stub_svc` (intercept `svc`/`brk`, set the return reg to `svc_ret`) so the slice
   doesn't attempt real I/O; `stub_calls` (force-return at a callee entry with a chosen value) to
   skip externals/`bl` you don't want to emulate.
5. **Outputs** — `read_regs` and `read_mem` (the decrypted buffer, the computed target, the predicate reg).

Run it:
```bash
python3 .claude/skills/native-analysis/emu_tools.py run --spec <ws>/evidence/emu-<id>.json
# or:  … emu_tools.py run   < spec.json
python3 .claude/skills/native-analysis/emu_tools.py selftest    # sanity-check the harness
```
Keep the spec in `<ws>/evidence/` — it and the JSON result are the finding's evidence.

## The seed-and-retry loop (honest limits)
First runs usually stop with `status: "unmapped-access"` and a `fault.addr` — that's the harness
telling you the slice read state you didn't seed. **Add a `maps`/`mem`/`regs` seed for that address
and re-run.** Converge until `status: "ok"` — but each reseed must be driven by a *fault address the harness reported*, never a guess. If the **same slice keeps faulting after ~3 reseeds**, or you find yourself inventing a value to get past a check, that is **`→ Decision point: steering_checkpoint`**: stop, show what you seeded and where it still faults, and let the user redirect rather than digging on. If a fault address depends on a prior computation you
can't reconstruct statically (heap/TLS/global written elsewhere), the slice is **not** faithfully
emulable in isolation — say so, mark the result `[U]`, and either widen the slice or propose the
dynamic step (dump that state at runtime). Never seed a *guessed* value to force a clean run.

## Deterministic ARM features built into `emu_tools.py` (no ad-hoc harnesses!)
`emu_tools.py` supports **`arm64`, `arm32`, and `thumb`** (automatically setting `start | 1` for Thumb) and includes the mechanics that previously forced custom scripts. These are **generic** — point them at any `.so`:
- **Whole-library load (`"elf_file"` + `"load_bias"`):** maps every `PT_LOAD` segment with its real bytes (and bss) at the bias, so reads hit actual code/data and only genuinely-unseeded addresses fault. With `elf_file`, `"code"` is optional and `start`/`stop` are absolute VAs (`load_bias + rva`).
- **All Android relocation forms (auto with `elf_file`, or an explicit `"relocs"` list):** base-relative (`RELATIVE`), compact **`RELR`**, **Android-packed `APS2`** (`DT_ANDROID_REL`/`RELA`), and symbol-based **`JUMP_SLOT`/`GLOB_DAT`/`ABS64`** — defined symbols resolve to their own address; **imported** symbols point at a per-symbol `ret` stub (see `stub_imports`). Reported under `relocs_applied` (`count`, `by_type`, `imports_stubbed`, `symbols_defined`, `skipped`). Never shift `r_info` by hand; genuinely-unknown types are counted in `skipped`, never guessed.
- **Import satisfaction (`"stub_imports": true`, default):** imported libc/C++ calls go to logged `ret` stubs instead of crashing at `0x0`, so `JNI_OnLoad` runs to completion. Each call is recorded in `out["import_calls"]` (symbol + args). Seed a real return with `stub_calls`/`svc_stubs` when a specific import's value matters.
- **Thread pointer:** a TLS block is auto-mapped and `TPIDR_EL0` (arm64) / `TPIDRURO` (arm32) seeded whenever `elf_file`/`fake_jni` is set (or seed `regs.tls` explicitly). Real prologues read the stack guard from TLS immediately, so without this every run faults at offset `~0x28`.
- **Fake `JavaVM` / `JNIEnv` trap table (`"fake_jni": true`, optional `"inject_jni": true`, `"jni_entry": "vm"|"env"`):** imports `ENV_SLOTS`/`VM_SLOTS` from `jni_tools.py`. Intercepts `GetEnv`, `FindClass`, `RegisterNatives` (walks `JNINativeMethod[]` and emits `out["register_natives"]` with decrypted `name`, `signature`, `fn_ptr`), `GetMethodID`/`GetStaticMethodID`/`GetFieldID`/`GetStaticFieldID`, `NewStringUTF`, `GetStringUTFChars`, `ExceptionCheck`/`Clear`, and logs unmodeled slots. `"jni_stub_rets"` overrides any slot's return (by index or name) — the override wins even for a modelled call.
- **Per-syscall stubs & unpack mode:** `"svc_stubs": {"56": "0x3"}` returns per-syscall values keyed by `w8`/`r7`; `"svc_mode": "unpack"` wires a bump-allocating `mmap`/`mprotect`/`munmap`/`madvise` handler (honouring `MAP_FIXED` + hint address) and reports `svc_counts` + `mmap_ops`. `svc` vs `brk`/`bkpt` is told apart by interrupt number; traps stop cleanly with `status: "interrupt"` unless `"stub_brk": true` (which advances past the trap so it can't loop).
- **Seedable virtual files (`"files"` + `"files_default"`):** `openat`/`openat2`/`open`/`read`/`pread64`/`close`/`lseek` are modelled against a tiny per-run VFS, so code that inspects its environment reads **content you choose** instead of a zero/garbage buffer. `"files": {"/proc/self/maps": {"file":"/abs/fake.txt"}, "/x.jrn": {"bytes_hex":"…"}, "/system/bin/su": "enoent"}`; an unlisted path falls back to `"files_default"` (`"enoent"` default, or `"empty"`). Opened/served and unseeded paths are reported under `out["files"]`. **What to put in a file is NOT deterministic — it is the `emu_env_seed` decision (next section).**
- **Clean stop on self-terminate:** a process-control syscall (`exit`/`exit_group`/`kill`/`tkill`/`tgkill`) or a noreturn libc import (`abort`/`_exit`/`__stack_chk_fail`/`__assert*`/`__fortify_fatal`) stops the run as **`status: "halted"`** with `out["halt"]` (`kind`, `via`, `pc`, `last_file`) — instead of a 0-stub falling through into garbage or a bogus unmapped jump. A `halted` run is almost always an anti-tamper reaction to an unseeded environment, not an engine failure.
- **`stub_calls` logs args:** each forced-return records the argument registers it saw (`out["stub_calls"]`) — the generic "observe a call through any function pointer/table" primitive.
- **Honest run status:** reaching `stop` → `ok`; an unseeded read → `unmapped-access` with `fault.addr`; a `stop` never reached before the instruction/time cap → **`incomplete`** (never `ok`). `read_mem` includes `ascii_lossy` alongside raw `hex`; `trace` reports `trace_truncated`/`trace_cap_hit`.
- **Runs under plain `python3`:** if Unicorn isn't importable it re-execs into the optional-tools venv recorded in `.mcp-tools/venv.conf`; if that lacks it too, it prints the install hint (`optional_tool_install`).

## Emulated code that reads its environment (seed it — don't let it read garbage)
Anti-tamper / anti-analysis code commonly **opens a file and checks its contents** (`/proc/self/maps` for injected/`rwx` regions, `/proc/self/status` for `TracerPid`, an app cache/journal it hashes) or reads an env syscall, then **`abort`/`kill`s on a mismatch**. If the read returns nothing, the check fails and the slice self-terminates — `emu_tools.py` surfaces this as `status: "halted"` (not a crash). This is **not** the seed-and-retry fault loop above (that is unmapped *memory*); it is the environment the code expects to observe. Handle it as a loop:

1. **Run once and read what it touched.** Look at `out["files"]` (`opened` with the bytes served, `unseeded` with `-ENOENT`) and `out["halt"]` (`last_file` names the path read just before it died). Now you know *which* source gates the check — from the binary, not a guess.
2. **`→ Decision point: emu_env_seed`** — the content is the **user's call**, because fabricating it to pass a check is faking environment data (`steering_checkpoint` / `no_fabrication`). Present what the code reads and halts on, and offer:
   - **seed_fake** — supply fabricated content via `"files": {"<path>": {"bytes_hex":"…"}}` (e.g. a clean `/proc/self/maps` you synthesize from the run's own memory map — no injected libs, no `rwx` anomalies) or `{"file":"/abs/fake.txt"}`.
   - **seed_capture** — point `"files"` at a **real** captured copy of the file (from an authorized device/image).
   - **skip_or_patch** — set a benign `"files_default"` (`"enoent"`/`"empty"`) so the check takes its file-absent path, or Ghidra-patch the `abort`/branch and re-run. Often you don't need the content at all — you just want past the gate.
3. **Re-run and converge**, exactly like the fault loop, until the check passes or you've patched it. Record the choice in `notes.md` Decisions as `emu_env_seed`.

If the check gates a **value the code then uses** (a key derived from the file's bytes), not merely a branch, and that value can't be known statically → it's **runtime-only**: say so and propose concrete device steps, don't fabricate. Cross-refs: `rasp.md` (anti-tamper §, the static find-step) and `no_fabrication`.

## Per-technique use (see `anti-analysis.md` for the static find-step)
_This playbook is the shared engine the others pivot to: **`string-recovery.md`** (run the decryptor), **`jni-mapping.md`** (`fake_jni` for obfuscated `RegisterNatives`), **`anti-analysis.md`** §2/§4–§7 (computed `svc`, opaque predicates, CFF, indirect branches, MBA), and **`rasp.md`** (resolve a check's verdict). Feed every recovered value back into the caller and `notes.md`._
- **Obfuscated `JNI_OnLoad` / `RegisterNatives`:** set `"fake_jni": true`, `"inject_jni": true`, `"jni_entry": "vm"`, plus `"elf_file"`/`"load_bias"` (if stub tables are zero-filled). Pass captured `signature` strings through `jni_tools.py sig` and cross-check `Class#method` in jadx.
- **Self-unpacking loader:** set `"elf_file"`/`"load_bias"` + `"svc_mode": "unpack"`, stop after the decrypt loop, dump the unpacked region via `read_mem` (or file export), re-import into Ghidra, and re-run triage (`jni-mapping`, `string-recovery`, `rasp`).
- **String decryptor (§1):** seed the ciphertext pointer + key/length, `stop` after the output write, `read_mem` the output buffer. Enumerate call-site args to batch-decode.
- **Opaque predicate (§4):** emulate the predicate block, `read_regs` the condition/flag register; the concrete value marks the dead branch.
- **CFF dispatcher (§5):** drive the dispatcher across state values (seed the state var, read the next state) to recover the real block-to-block transitions.
- **Indirect branch (§6):** emulate the slice that computes `Xn`/`Rn`, `read_regs` the target register (iterate an index for a jump table).
- **MBA (§7):** emulate over a small input domain to confirm the simplified value (cross-check z3/SiMBA).

## KB grounding & reporting
`→ Decision point: kb_grounding` — before assuming a decryptor shape, a syscall's effect, or a
predicate pattern from memory, check the KB (`kb_search`) and verify against the run. Report each
emulated finding evidence-backed: the **spec + harness result** (store large ones under
`<ws>/evidence/`), the coordinates (`lib.so`, Ghidra and ELF/r2 address; say which one the spec's `code.addr` uses) so the user can re-extract the bytes and
re-run, and the confidence. Unresolved (un-seedable) slices go in the report's dynamic-follow-ups as proposals.
