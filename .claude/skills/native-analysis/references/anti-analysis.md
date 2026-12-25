# Native Anti-Analysis & Obfuscation Playbook (`.so`)

Loaded on demand from `native-analysis`. Assumes the SKILL.md triage, the Ghidra-bridge prerequisite, and KB-grounding rules. Ghidra (`ghidra-mcp`) gives disassembly / decompilation / xrefs; the **resolution** steps below need tools Ghidra does not provide. The `llm-re-wiki` KB is **optional** — when its `kb_*` tools aren't registered, skip every KB step here and rely on direct analysis. Write any files only into the target workspace beside the APK (`<apk-dir>/<apk-name>_analysis/`, see `AGENTS.md`), never into the agent home.

**KB first (when the KB is registered).** Before resolving syscalls, decryptors, or obfuscation by hand, invoke the `knowledge-base` skill for the technique/architecture — `kb_search("arm64 syscall table")`, `kb_search("svc 0 arm64")`, `kb_search("string decryption <packer>")`, `kb_search("control flow flattening <protector>")`, `kb_search("<vendor>", topic="protectors")`. The KB often holds the full syscall table, known SVC stubs, documented decryptor shapes, and protector-specific CFF/MBA patterns — use them to drive the analysis instead of rediscovering them. (KB not registered → proceed with the Ghidra-driven steps below.)

**External tooling (not `ghidra-mcp`) — `→ Decision point: optional_tool_install`.** Emulation and MBA/SMT solving run via Bash on bytes/addresses/registers you extract from Ghidra:
- **Unicorn Engine** (`pip install unicorn`) — concrete CPU emulation of a block/function (opaque predicates, CFF, indirect branches, string decryptors). **Driven by the `emu_tools.py` harness — see `references/emulation.md`; don't hand-write Unicorn Python.**
- **z3** (`pip install z3-solver`) — SMT: prove equivalence / simplify MBA.
- **SiMBA** (`DenuvoSoftwareSolutions/SiMBA`, from source) — fast linear-MBA simplifier.
- **gooMBA / gooMBA++** — MBA simplifier (Hex-Rays/IDA plugin; use if you have IDA — for a Ghidra flow prefer z3/SiMBA).
Resolve a missing one via the Decision policy (install / path / skip). A long emulation or build run is also **`→ Decision point: expensive_step`** (announce it). If one is unavailable, say what that blocks and fall back to static decompiler reasoning where you can.

**Emulation method (shared by opaque predicates / CFF / indirect branches / string decryptors) → full procedure in `references/emulation.md`.** The split: *you* decide the slice, its start/stop, the register/memory state to seed, and what the result means (judgment from Ghidra); the **`emu_tools.py`** harness does the mechanics (map at the real VMA, seed, stub `svc`/`bl`, run under caps, read back) from a JSON spec. Emulate the *smallest* self-contained slice. Honest limit: a slice that reads global/heap/TLS state you didn't seed won't emulate faithfully — the harness stops at the unmapped access and reports the address (seed it and re-run); if it can't be seeded statically, say so and propose the dynamic step. Never trust (or report) an emulated value you didn't verify against the binary.

---

## 1. String encryption
**What:** no plaintext in `.rodata`; strings are built on the stack byte-by-byte or decrypted on first use (XOR / add / table), so a `strings` sweep (SKILL triage) comes back thin — itself a signal.

**Find:** Ghidra — functions with tight loops over a byte/dword array doing `eor`/`add`/`sub` and writing to a stack buffer; xrefs from many call sites into one small routine (the decryptor); large `.rodata`/`.data` blobs of high entropy.

**Recover → full procedure in `references/string-recovery.md`** (every scheme — XOR/ARX/S-box/block/keystream/stack-string/encoding/packed — with its recovery route). In short: read the decryptor if byte-trivial (and **verify**); otherwise **emulate the real decryptor** (`references/emulation.md`) — seed ct pointer + key + len, dump the output buffer — never reimplement the cipher. Enumerate call-site args and batch-decode. Device/runtime-keyed strings are the static boundary → propose the dynamic step, don't guess. Mark `[I]`/`[U]` if inferred.

**KB:** `kb_search("<protector> string encryption")`, `kb_search("stack string obfuscation arm64")`.

## 2. Direct syscalls (SVC) — identify & resolve
Protectors issue inline **`SVC`** to bypass libc hooks (Frida on `openat`/`ptrace`). `svc #0` = `0xd4000001`.

**Enumerate every `svc` site with the engine — don't scan bytes by hand.** Load the `analysis` tool group and use `search_instructions("svc")` (matches the mnemonic, so it catches `svc #N` for any immediate — preferred); `search_byte_patterns` is the fallback (`01 00 00 d4` arm64, `00 00 00 ef` arm32, `00 df` thumb — a raw pattern only catches the exact `svc #0` encoding). That gives the full site list to answer "which functions are reached via `svc`." Do **not** write a disassembly/byte scanner for this — finding `svc` and tracing `w8`/`r7` is instruction-search + data-flow, which `ghidra-mcp` (and `emu_tools.py` for the hard case) already do (`AGENTS.md` Rule 8).

**Fetch the syscall table from the KB** (authoritative, per-arch): `kb_search("arm64 syscall table")` / `kb_read` the article, and `kb_search("<syscall name>")` for RASP usage. **Map a resolved number deterministically — never from memory** — with the local resolver. It carries the **complete** arm64 (asm-generic) and arm32 (EABI) tables, generated from the kernel syscall tables, so it won't guess; an unknown number means reserved/unassigned or newer than its snapshot:
```bash
python3 .claude/skills/native-analysis/svc_tools.py nr arm64 0xac     # -> getpid
python3 .claude/skills/native-analysis/svc_tools.py name arm64 mprotect
```
The RASP-relevant core, for at-a-glance *meaning* (the resolver above has the full table; this maps numbers to how they're abused):

| arm64 nr | name | RASP use |
| :-- | :-- | :-- |
| 56 `openat` · 63 `read` · 57 `close` | file I/O | stealth-open `/proc/self/maps`, `/system/bin/su` |
| 117 `ptrace` | debug | `PTRACE_TRACEME` (x0=0) anti-debug |
| 129 `kill` · 130/131 `tkill`/`tgkill` | signal | `SIGKILL` on tamper |
| 167 `prctl` | | `PR_SET_DUMPABLE 0` |
| 226 `mprotect` · 222 `mmap` | memory | RWX for unpacking / patch own `.text` |
| 78 `readlinkat` · 26/27 `inotify*` | | `/proc/self/exe`, watch maps/mem |

(ARM32 `armeabi-v7a`: nr in `r7`; `openat`=322, `ptrace`=26, `kill`=37, `mprotect`=125. Encodings: `svc #0` = ARM64 `0xd4000001`, ARM32 `0xef000000` `[AI Synthesis]`, Thumb `0xdf00` `[AI Synthesis]`.)

**Resolve (ARM64):** nr in `w8`/`x8`, args `x0`–`x5`, return `x0`. 1) enumerate every `svc` (above); 2) for each, look at how `w8` reaches it and **classify**:
   - **Plain** — a constant `mov w8,#N` (or `mov x8,#N`) dominates the `svc` with nothing in between touching `w8`: read `N` straight from Ghidra and resolve it with `svc_tools.py nr`. No emulation.
   - **Obfuscated/computed** — `w8` is *derived*: arithmetic (`mov w8,#100; sub w8,w8,#44` → 56), an `eor`/`add`/`sub` chain, a table or memory load, or a different value on each predecessor block. **This is the emulation case** → pivot to `references/emulation.md` and run the setup slice through `emu_tools.py` (read back `w8` before the `svc`); then resolve the recovered number with `svc_tools.py`. Never hand-evaluate the chain from memory.
3) decode args (`w8==56` → `x1` = path string; `w8==117` → `x0==0` = `TRACEME`; `w8==129` → `x1==9` = `SIGKILL`); 4) note the `svc` offset for patching (`nop`=`0x1f2003d5`) — but see RASP §7 (`.text` integrity) first, patching may itself be detected. **Feed back:** a resolved syscall + its decoded action reclassifies the RASP vector it belongs to → re-run **`references/rasp.md`** on it, and record both in `notes.md`.

(ARM32/Thumb: nr in `r7`; same classify rule, emulate when `r7` is computed.)

**KB:** `kb_search("svc 0 arm64")`, `kb_search("direct syscall anti-debug")`.

## 3. BRK / BKPT instruction presence
**What:** `brk #imm` (AArch64, encoding `0xD420xxxx`; ARM32 `bkpt #0` = `0xe1200070` `[AI Synthesis]`, Thumb `bkpt #imm8` = `0xbeXX` `[AI Synthesis]`) raises `SIGTRAP`. Used for **anti-debug** (a `SIGTRAP` handler runs the app's own logic; if a debugger swallows the trap instead, the app detects it), breakpoint/trap-based dispatch, and self-debugging. The `#imm` often selects which branch/handler runs.

**Find & resolve:** search disassembly for `brk`; check for a `sigaction`/`signal` handler registered for `SIGTRAP` (that handler is the real continuation — read it). If control flow depends on the trap, **emulate** (Unicorn's interrupt hook) or read the handler to learn the taken path. Report each `brk` offset, its `#imm`, and the handler.

**KB:** `kb_search("brk SIGTRAP anti-debug")`.

## 4. Opaque predicates
**What:** a branch condition that is always true/false but looks data-dependent, creating dead/bogus blocks (often paired with CFF).

**Resolve:** **emulate the predicate block with Unicorn** to get its concrete truth value (seed any inputs it reads), or constant-propagate in the decompiler. Then mark the never-taken side as dead. Verify against disassembly — don't trust a decompiler that already "cleaned" it. Report the predicate, its constant value, and the dead branch.

**KB:** `kb_search("opaque predicate <protector>")`.

## 5. Control-flow flattening (CFF) recovery
**What:** the real basic blocks are hidden behind a dispatcher loop keyed on a state variable (`while(1){ switch(state){…} }`); static order is destroyed.

**Recover:** **emulate the dispatcher with Unicorn**, driving it across state values to record the real block-to-block transitions, or extract the state-transition table/constants statically. Rebuild the original CFG from the observed successors; annotate blocks in Ghidra so decompilation re-flows. Report the dispatcher, state var, and recovered order.

**KB:** `kb_search("control flow flattening <protector>")`, `kb_search("OLLVM flattening")`.

## 6. Indirect branch resolution
**What:** computed `br Xn` / `blr Xn` (jump tables, obfuscated dispatch) leave Ghidra unable to see successors, so functions look truncated.

**Resolve:** recover the jump table from Ghidra if it's a simple table-load; otherwise **emulate** the slice that computes the target register to get the concrete destination(s) (iterate the index for a table). Set the targets in Ghidra (data/xref) so auto-analysis continues into the real code. Report each indirect site and its resolved target(s).

**KB:** `kb_search("indirect branch obfuscation arm64")`.

## 7. Mixed Boolean-Arithmetic (MBA)
**What:** simple ops/constants rewritten as long chains mixing boolean (`& | ^ ~`) and arithmetic (`+ - * << >>`) — e.g. `x+y` as `(x^y)+2*(x&y)` — to hide keys, predicates, comparisons. Appears as dense arithmetic with no I/O feeding a compare/return.

**Resolve with SMT/MBA tools** (external, above): extract the expression from the Ghidra decompilation, express it for the solver, and simplify —
- **z3**: prove the obfuscated form equals a candidate, or simplify; good default in a Ghidra/Python flow.
- **SiMBA**: fast for linear MBA; feed the expression, get the reduced form.
- **gooMBA/gooMBA++**: if you're in IDA Hex-Rays.
For a small input domain you can also brute-force/evaluate (emulate) to confirm the reduced value. MBA is **not** simplified inside Ghidra — don't claim a reduced value you didn't verify (`[I]`/`[U]`). Feed the result back into §4 (predicates) or key recovery.

**KB:** `kb_search("MBA")`, `kb_search("mixed boolean arithmetic simplification")`.

---

## Reporting
Per finding: **technique → function@offset (`lib.so`, Ghidra `0x…` · ELF/r2 `0x…`) → what it hides/does → how resolved (which tool/emulation) → confidence**. Keep offsets/opcodes/registers verbatim, cross-check against the KB and cite on agreement, and record in the case notes (`notes.md`). If a resolution needed a tool that wasn't available, say so and what remains unresolved.
