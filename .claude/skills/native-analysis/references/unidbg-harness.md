# Emulation with unidbg — harness + live MCP

**Contents:** [Decision points](#decision-points-hitl-policyyaml) · [Prerequisite](#prerequisite-unidbg-is-provisioned) · [Layout & running](#where-harnesses-go-and-how-to-run-them) · [Minimal harness](#minimal-harness-generic) · [Live MCP](#live-analysis--the-unidbg-mcp) · [Reporting](#reporting-same-rules-as-every-finding)

unidbg is this agent's emulation engine for Android native code: a maintained ELF
loader + real Android `libc`/`libdl`/… + a simulated Android environment (syscalls,
a virtual filesystem, system properties, a Dalvik VM that captures `RegisterNatives`)
running on a Unicorn2 / Dynarmic / Apple-Silicon-Hypervisor CPU backend. It is **offline
CPU emulation** — no device, no Android, no running app — so it is in scope (`AGENTS.md`
→ Scope).

You use it two ways, in order:

1. **Author a harness** — a few lines of Java that build the emulator, load the target
   and call one function (or just run `JNI_OnLoad`).
2. **补环境 / patch the environment** — run, read the **first** failure, supply the one
   thing it asks for with a value taken from the real device, run again, until the output
   matches the device's for the same input.

The exhaustive upstream reference (the full patching loop, the symptom→fix table, every
JNI override, syscall handlers, properties, virtual modules, Frida) is unidbg's own
`unidbg-harness` skill, upstream at `github.com/zhkl0228/unidbg` @ `eee3367`, under
`.claude/skills/unidbg-harness/` (`SKILL.md` + `android.md`) — consult it for the hard
cases (iOS `ios.md` is out of scope). This file is the *agent integration*: the common
workflow, where harnesses live, how to build/run them against the prebuilt, the live MCP,
and how it all maps onto our policy and reporting.

---

## Decision points (`hitl-policy.yaml`)

- **`→ Decision point: adhoc_script` (locked, ask)** — **authoring and running a harness is
  the locked `adhoc_script` decision.** A harness is a Java program you write and run, so it
  is re-asked **every session**, including re-running one a prior session wrote. The Decisions
  log tells you what was chosen so you can *propose the same thing*, never skip the ask.
  (This is the deliberate trade for not having a bespoke runner: emulation is harness-authored.)
- **`→ Decision point: emu_env_seed` (ask)** — when the emulated code reads its environment
  (a file like `/proc/self/maps`, a property, a syscall result) and the value changes the
  outcome: seed a real value / seed a fabricated value / skip (patch the check). Default
  **skip** so autonomous runs never silently fabricate. See `rasp.md`.
- **`→ Decision point: expensive_step` (auto)** — a long emulation run: announce it.

**Honesty rules (from unidbg's own skill — they ARE our `no_fabrication` + `emu_env_seed`):**
patch only what a failure asks for; let unknowns stay loud (unhandled JNI falls through to
`super` and throws with the signature; an `IOResolver` returns `null` for paths it does not
handle — never answer an unseen call with `0`/`null`/`""`); every value a patch returns
comes from the device, not imagination; pin time and randomness. A patch nobody reads is a
false statement about the target.

---

## Prerequisite: unidbg is provisioned

`install.sh` downloads a pinned, **SHA-256-verified** prebuilt — a single fat jar
`unidbg-all.jar` (~29 MB, all backends + deps bundled) — into the toolkit home. No Maven,
no source build. Confirm:

```bash
python3 .claude/skills/mcp-lifecycle/manage_mcp.py doctor      # unidbg: state ok | not_installed
ls ~/.android-re-agent/.mcp-tools/unidbg/unidbg-all.jar        # present?
```

If it is `not_installed`, stop and report the fix (`./install.sh` downloads it) — do **not**
build or fetch unidbg yourself mid-analysis (same rule as Ghidra; provisioning is
`install.sh`'s job).

---

## Where harnesses go and how to run them

Keep the harness **with the target**, in its workspace: `<ws>/unidbg/<Name>Harness.java`.
The target `.so`/APK stays at `<ws>/lib/...` and is referenced by **absolute path**
(read-only; unidbg maps it, it is not modified).

Compile and run against the single prebuilt jar — **no Maven, one classpath entry**:

```bash
JAR=~/.android-re-agent/.mcp-tools/unidbg/unidbg-all.jar
# 1) compile the harness
javac -cp "$JAR" -d "<ws>/unidbg/classes" "<ws>/unidbg/<Name>Harness.java"
# 2) run it; </dev/null stops a stray debugger waiting on console input
java -cp "<ws>/unidbg/classes:$JAR" com.androidre.<pkg>.<Name>Harness < /dev/null
```

After editing only the harness, re-run steps 1–2.

---

## Minimal harness (generic)

A ready-to-copy, compile-verified version of the call-mode harness below is committed at
[`examples/CallHarness.java`](examples/CallHarness.java) (the `tests/run.sh` suite compiles it
against the prebuilt jar). Copy it into `<ws>/unidbg/`, rename, and adapt.

```java
package com.androidre.sample;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.IOResolver;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.android.AndroidApp;
import com.github.unidbg.linux.android.dvm.AbstractJni;

public class SampleHarness extends AbstractJni implements IOResolver<AndroidFileIO> {
    private final AndroidApp app;
    SampleHarness(String so) {
        app = AndroidApp.open(so);   // an APK is better when available (real pkg/signature/assets)
        app.setJni(this);
        app.setVerbose(true);        // logs every JNI call + every file open/read/close
        app.addIOResolver(this);     // observe/serve files; return null => unidbg's real default
        app.load();                  // maps + relocates + runs .init_array + JNI_OnLoad
    }
    @Override public FileResult<AndroidFileIO> resolve(Emulator<AndroidFileIO> e, String path, int oflags) {
        return null;                 // unseen path -> unidbg default (incl. synthesized /proc/self/maps)
    }
    public static void main(String[] a) {
        SampleHarness h = new SampleHarness(a[0]);
        // h.app.callJni("com/x/Native", "sign(Ljava/lang/String;)Ljava/lang/String;", "input");
        h.app.close();
    }
}
```

- **`RegisterNatives` & self-decrypting init run automatically in `app.load()`** —
  `app.load()` maps, relocates, and executes `.init_array` + `JNI_OnLoad` (including RWX
  `mmap`/`mprotect` + cache-flush self-decrypting stubs and runtime-populated/XOR-masked
  `fnPtr` tables). `setVerbose(true)` prints each
  `RegisterNative(class, name(sig), RX@0x..[lib]0xoffset)`; the trailing `0xoffset` is the
  ELF/library offset (r2 value; Ghidra = that + image base).
- **Calling bound JNI or unexported internal slices:**
  - Bound method: `app.callJni(class, sig, args...)`.
  - Exported symbol or unexported offset (e.g. a string decryptor after `app.load()` unlocked
    its key/flag): `CallResult r = app.call(offset, args...)` (or `app.call(module, offset, args...)`),
    then read back `r.getString()`, `r.getBytes(len)`, `r.getPointer()`, `r.intValue()`, or
    `r.longValue()`. (Use `app.getEmulator()` for direct memory/register/breakpoint access.)
- **`/proc/self/maps`, `/proc/self/status`, etc. are synthesized** from the real emulated
  memory by default — only override (an `IOResolver` returning a `ByteArrayFileIO`) when the
  target scans for *specific* lines (Frida/Xposed/APK path). That override is the
  `emu_env_seed` decision.
- A failed run **throws the first real gap** at the `callJni`/`load` call (its cause is the
  precise missing JNI method / file / syscall / property) — a patchable finding, not an
  opaque abort. `JNI_OnLoad` returning a bad version throws *after* registration, so the
  bindings are already available.

---

## Live analysis — the unidbg MCP

For iterative work — re-running a function with many inputs, following a wild pointer,
inspecting memory/registers mid-run — start unidbg's **MCP debugger** instead of re-running:

- In the harness, break (`emulator.attach().addBreakPoint(module.base + off)`) and type
  `mcp` in the console, **or** register `McpToolkit` tools so the process stays alive after
  load and re-runs the target function per request.
- It speaks Streamable HTTP at `http://localhost:9239/mcp`, and exists **only while a harness is
  live and has started it**. It is therefore **not registered as a static MCP** (an idle remote
  entry would just show "failed"); instead the agent drives it **over HTTP with `curl`** (below)
  once a harness is up — no registration, no host config, no enable step, identical on OpenCode
  and Claude Code. The common harness workflow needs no MCP at all.

Run a long/alive harness in the background:

```bash
JAR=~/.android-re-agent/.mcp-tools/unidbg/unidbg-all.jar
echo mcp | java -cp "<ws>/unidbg/classes:$JAR" com.androidre.<pkg>.<Name>Harness > <ws>/unidbg/harness.log 2>&1 &
# ready when the log says: MCP server started on port 9239
```

Then drive it over HTTP without touching host MCP config — one POST per call:

```bash
curl -s http://localhost:9239/mcp -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
```

---

## Reporting (same rules as every finding)

Emit a finding card when you confirm something (`AGENTS.md` → Reporting). For native
bindings/addresses give the **ELF/library offset** and name the image base once as an
anchor (`JNI_OnLoad` in both views). Save the harness + its log as evidence
(`<ws>/unidbg/`, cited by id) so the user can reproduce. Record in `notes.md`: the harness
path, each env patch **with where its value came from**, the captured `RegisterNatives`
bindings, and anything still unresolved. The `KB:` line is required — ground the technique
(the protector, the check, the obfuscation) via the `knowledge-base` skill, not recall.
