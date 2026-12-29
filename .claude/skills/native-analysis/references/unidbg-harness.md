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

The upstream, authoritative procedure ships **on disk after provisioning** (not present
until `install.sh` builds unidbg), under
`~/.android-re-agent/.mcp-tools/unidbg/.claude/skills/unidbg-harness/` — `SKILL.md` (the
patching loop + the symptom→fix table) and `android.md` (the Android specifics: JNI
patches, `IOResolver`, syscalls, properties, virtual modules, Frida). **Read those before
writing a harness.** This file is the *agent integration*: where harnesses live, how to
build/run them here, the live MCP, and how this maps onto our policy and reporting. iOS
(`ios.md`) is out of scope for this agent.

---

## Decision points (`hitl-policy.yaml`)

- **`→ Decision point: adhoc_script` (locked, ask)** — **authoring and running a harness is
  the locked `adhoc_script` decision.** A harness is a Java program you write and run, so it
  is re-asked **every session**, including re-running one a prior session wrote. The Decisions
  log tells you what was chosen so you can *propose the same thing*, never skip the ask.
  (This is the deliberate trade for dropping the old deterministic runner: emulation is now
  always harness-authored.)
- **`→ Decision point: emu_env_seed` (ask)** — when the emulated code reads its environment
  (a file like `/proc/self/maps`, a property, a syscall result) and the value changes the
  outcome: seed a real value / seed a fabricated value / skip (patch the check). Default
  **skip** so autonomous runs never silently fabricate. See `rasp.md`.
- **`→ Decision point: expensive_step` (auto)** — a long emulation run or first-time unidbg
  build: announce it.
- **`→ Decision point: network_egress` (locked)** — only install-time (`install.sh` builds
  unidbg); never during analysis.

**Honesty rules (from unidbg's SKILL.md — they ARE our `no_fabrication` + `emu_env_seed`):**
patch only what a failure asks for; let unknowns stay loud (unhandled JNI falls through to
`super` and throws with the signature; an `IOResolver` returns `null` for paths it does not
handle — never answer an unseen call with `0`/`null`/`""`); every value a patch returns
comes from the device, not imagination; pin time and randomness. A patch nobody reads is a
false statement about the target.

---

## Prerequisite: unidbg is provisioned

`install.sh` clones + builds unidbg at the pinned ref into the toolkit home (see
`UNIDBG_REF` in `install.sh`; built with `-Dmaven.test.skip -Dgpg.skip=true`). Confirm:

```bash
python3 .claude/skills/mcp-lifecycle/manage_mcp.py doctor   # unidbg: state=ready|degraded|absent
ls ~/.android-re-agent/.mcp-tools/unidbg/unidbg-android/target/classes   # built?
```

If it is `absent`, stop and report the fix (`install.sh`) — do **not** clone or build unidbg
yourself mid-analysis (same rule as Ghidra; provisioning is `install.sh`'s job).

---

## Where harnesses go and how to run them

Keep the harness **with the target**, in its workspace (never inside the shared unidbg
clone): `<ws>/unidbg/<Name>Harness.java`. The target `.so`/APK stays at `<ws>/lib/...` and
is referenced by **absolute path** (read-only; unidbg maps it, it is not modified).

Resolve the classpath once (the unidbg build is cached), then compile and run:

```bash
UNIDBG=~/.android-re-agent/.mcp-tools/unidbg
# 1) dependency classpath (once per machine; cached)
mvn -q -f "$UNIDBG/pom.xml" -pl unidbg-android dependency:build-classpath \
    -Dmdep.outputFile="$UNIDBG/cp-android.txt"
CP="$UNIDBG/unidbg-android/target/classes:$UNIDBG/unidbg-api/target/classes:$(cat "$UNIDBG/cp-android.txt")"
# 2) compile the harness (keep it out of the clone)
javac -cp "$CP" -d "<ws>/unidbg/classes" "<ws>/unidbg/<Name>Harness.java"
# 3) run it; </dev/null stops a stray debugger waiting on console input
java -cp "<ws>/unidbg/classes:$CP" com.androidre.<pkg>.<Name>Harness < /dev/null
```

unidbg's own skill instead puts the harness in `unidbg-android/src/test/java/...` and runs
via `mvn test-compile` — that works too, but the workspace-local layout above keeps the
clone pristine and the harness beside the evidence it produced. After editing only the
harness, re-run steps 2–3.

---

## Minimal harness (generic)

A ready-to-copy, compile-verified version of the call-mode harness below is committed at
[`examples/CallHarness.java`](examples/CallHarness.java) (the `tests/run.sh` suite compiles it
against the provisioned unidbg). Copy it into `<ws>/unidbg/`, rename, and adapt.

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

- **`RegisterNatives` are captured automatically** — `setVerbose(true)` prints each
  `RegisterNative(class, name(sig), RX@0x..[lib]0xoffset)`; the trailing `0xoffset` is the
  ELF/library offset (r2 value; Ghidra = that + image base). Call a bound method with
  `app.callJni(class, sig, args...)`.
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
- It speaks Streamable HTTP at `http://localhost:9239/mcp`. The agent reaches it through the
  registered **`unidbg-mcp`** server (registered by `install.sh` / `mcp-lifecycle`);
  it is **ready only while a harness is live and has started it** (`doctor` reports this).

Run a long/alive harness in the background:

```bash
echo mcp | java -cp "<ws>/unidbg/classes:$CP" com.androidre.<pkg>.<Name>Harness > <ws>/unidbg/harness.log 2>&1 &
# ready when the log says: MCP server started on port 9239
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
