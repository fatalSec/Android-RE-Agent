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
and re-run.** Converge until `status: "ok"`. If a fault address depends on a prior computation you
can't reconstruct statically (heap/TLS/global written elsewhere), the slice is **not** faithfully
emulable in isolation — say so, mark the result `[U]`, and either widen the slice or propose the
dynamic step (dump that state at runtime). Never seed a *guessed* value to force a clean run.

## Per-technique use (see `anti-analysis.md` for the static find-step)
- **String decryptor (§1):** seed the ciphertext pointer + key/length, `stop` after the output write,
  `read_mem` the output buffer. Enumerate call-site args to batch-decode.
- **Opaque predicate (§4):** emulate the predicate block, `read_regs` the condition/flag register;
  the concrete value marks the dead branch.
- **CFF dispatcher (§5):** drive the dispatcher across state values (seed the state var, read the next
  state) to recover the real block-to-block transitions.
- **Indirect branch (§6):** emulate the slice that computes `Xn`, `read_regs` the target register
  (iterate an index for a jump table).
- **MBA (§7):** emulate over a small input domain to confirm the simplified value (cross-check z3/SiMBA).

## KB grounding & reporting
`→ Decision point: kb_grounding` — before assuming a decryptor shape, a syscall's effect, or a
predicate pattern from memory, check the KB (`kb_search`) and verify against the run. Report each
emulated finding evidence-backed: the **spec + harness result** (store large ones under
`<ws>/evidence/`), the coordinates (`lib.so`, Ghidra and ELF/r2 address; say which one the spec's `code.addr` uses) so the user can re-extract the bytes and
re-run, and the confidence. Unresolved (un-seedable) slices go in the report's dynamic-follow-ups as proposals.
