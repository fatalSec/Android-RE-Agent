# Native RASP Playbook (`.so`)

Loaded on demand from `native-analysis`. Rules, workspace paths, and optional-KB handling: `AGENTS.md` / `SKILL.md`.

**Contents:** [Cross-cutting](#cross-cutting-read-before-the-per-technique-sections) · [Triggers & reactions](#how-checks-are-triggered--how-they-react-applies-to-every-section) · [§1 Anti-debug](#1-anti-debug) · [§2 Anti-root](#2-anti-root) · [§3 Anti-emulator](#3-anti-emulator--environment) · [§4 Anti-Frida](#4-anti-frida) · [§5 Frameworks](#5-anti-instrumentation-frameworks-xposed--zygisk--riru--lsposed) · [§6 Anti-hook](#6-anti-hook--trampoline--inline-hook-detection) · [§7 `.text` integrity](#7-anti-tamper--text-integrity-the-hooking-vs-hash-case) · [§8 APK integrity](#8-apk--dex-signature--repackaging-integrity-native-driven) · [§9 Boot integrity](#9-device--boot-integrity) · [§10 Niche](#10-other--niche-vectors) · [Reporting](#reporting-all-native-rasp)

**Scope:** native (`.so`)-layer RASP. Java/Smali-layer RASP (manifest flags, `RootBeer`, Java signature checks, Play Integrity/SafetyNet, Java-side emulator checks) lives in the **`java-analysis`** skill's `references/rasp.md`; check both layers — hardened apps split checks across them, and native checks are the ones that survive Java-layer patching.

**Authorized testing only** (`authorization_unclear` is a locked decision — confirm per the Decision policy if in doubt). This skill *locates and explains* checks; actually **neutralizing** one (patch/NOP) is **`→ Decision point: modify_target`** (locked). Reporting stays factual (which function/offset or branch), not a cracking recipe.

**KB first (when the KB is registered).** Before you sweep the `.so` for RASP symbols/imports, invoke the `knowledge-base` skill for the technique or named product — `kb_search("frida detection native")`, `kb_search("magisk detection native")`, `kb_search("ptrace")`, `kb_search("text section integrity check")`, `kb_search("emulator detection")`, `kb_search("zygisk detection")`, `kb_search("verified boot state")`, `kb_search("<vendor>", topic="protectors")`. Let the exact `/proc` paths, import names, syscall stubs, prop names, and offsets it returns drive where you look; don't sweep from memory first. (KB not registered → use the vectors below directly.)

## Cross-cutting (read before the per-technique sections)
- **Direct `SVC`, not libc.** Native RASP routinely issues inline **`svc`** for `openat`/`read`/`ptrace`/`__NR_*` to dodge Frida hooks on the libc wrappers → **`→ Pivot:`** `references/anti-analysis.md` §2 + `svc_tools.py nr arm64|arm32 <n>` (and a unidbg harness if `w8`/`r7` is computed via arithmetic). An xref sweep for `ptrace`/`openat` **misses** these; also enumerate `svc` sites.
- **Indicators are usually encrypted.** The apps with serious native RASP are exactly the ones that **string-encrypt** their indicators (`/system/bin/su`, `TracerPid`, `frida`, prop names, expected digests). A clean `strings`/Ghidra-strings sweep returning *nothing* is a signal of encryption, **not** absence of the check (SKILL §2 triage). **`→ Pivot:`** recover them first via **`references/string-recovery.md`** (run the decryptor under a unidbg harness), then re-run this RASP sweep on the recovered literals. Never conclude "no X check" from an empty plaintext sweep on a protected lib.
- **Detection is decoupled from reaction.** Enumerate every consumer of a verdict (Ghidra xrefs) before assuming one patch neutralizes it.
- **The per-section vectors are a checklist + examples, not the full or authoritative set.** The specific paths, prop names, lib names, and ports below are illustrative — the **KB** (current, product-specific) or, KB-less, **your own reasoning about what each check must touch** owns the authoritative set. Widen from these via the KB; never treat an example's absence as the check's absence (missing-content heuristic), and confirm every indicator in the binary before reporting it.

## How checks are triggered & how they react (applies to every section)
**Triggers / scheduling** — determine *when* each check fires; a single init-time patch rarely covers all:
- **`.init_array` constructors** — run on `dlopen`, *before* `JNI_OnLoad` and before any Java code (common for the earliest gate/unpacker).
- **`JNI_OnLoad`** — on `System.loadLibrary`.
- **Lazy** — on the first sensitive call (login, key use, payment).
- **Watchdog thread** — `pthread_create` loop re-checking on a timer; `timer_create`/`alarm`.
- **Per-action** — re-verified at specific UI/network events.

**Reactions** — catalogue the response, because many are *silent/deferred* and look like unrelated bugs:
- Immediate kill: `kill(getpid(), SIGKILL)` (often via `svc`), `abort`, `_exit`, `raise(SIGABRT)`, `exit(0)`.
- **Silent corruption** — zero/scramble a key or buffer so later crypto/parsing fails "randomly"; flip a global that subtly degrades behavior.
- **Deferred** — set a flag now, crash/branch minutes later far from the check.
- **Report** — send a verdict to a backend (socket/HTTP); the app keeps running but is flagged server-side.
- Infinite loop / `while(1)`, or a fake "success" path that returns wrong data.

**Resolving a check's verdict by running it** — to confirm what a gate decides, run it under a unidbg harness (`references/unidbg-harness.md`). Many native checks **read an environment file** (`/proc/self/maps`, `/proc/self/status`, an app journal) and `abort`/`kill` on a mismatch; under the harness unidbg's verbose log shows the exact `File opened '…' … from <lib>+offset` and the `abort` surfaces at the call. Feeding that file realistic content is the **`→ Decision point: emu_env_seed`** (seed fake / seed a real capture / skip-or-patch) — unidbg synthesizes `/proc/self/maps` from real memory by default; override only specific lines with an `IOResolver`. Never fabricate the content silently to force a pass.

---

## 1. Anti-debug
**Vectors:**
- `ptrace(PTRACE_TRACEME,0,0,0)` — via libc or direct `svc #117` (x0=0). A second attach then fails, blocking debuggers.
- **Self-debugging fork**: the lib `fork()`s and the child `ptrace`-attaches the parent, occupying the single tracer slot.
- `/proc/self/status` → parse **`TracerPid`** (non-zero = traced); `/proc/self/stat` field 2 (state `t`/`T`); `/proc/self/task/*/status` per-thread. Often read via `openat`+`read` SVC.
- `prctl(PR_SET_DUMPABLE, 0)`; `SIGTRAP`/`brk` tricks (see anti-analysis §3).
- Timing: `clock_gettime`/`gettimeofday`/`clock()` deltas bracketing a block (single-stepping inflates them).
- `/proc/self/wchan`, open-fd anomalies, or a self-`ptrace` to read its own state.

**Find:** Ghidra xrefs to `ptrace`, `fork`, `prctl`, `__system_property_get`; `svc` sites (anti-analysis §2); strings `TracerPid`, `/proc/self/status` (recover first if encrypted).

**Report:** function@offset, vector, reaction (immediate/deferred), and the boolean/return to flip for testing. `[I]`/`[U]` if behind obfuscation.

**KB:** `kb_search("TracerPid")`, `kb_search("ptrace anti-debug")`, `kb_search("self debugging fork ptrace")`.

## 2. Anti-root
**Vectors:** `stat`/`access`/`openat` on su & Magisk artifacts (`/system/bin/su`, `/sbin/su`, `/sbin/.magisk`, `/data/adb/magisk`, `/data/adb/modules`, `magisk` sockets/`magiskd`), often via **SVC** to evade hooks; `__system_property_get` for `ro.build.tags` (`test-keys`), `ro.debuggable`, `ro.secure`, `service.adb.root`; reading `/proc/mounts`/`/proc/self/mountinfo` for a rw `/system` or magisk mounts; `dl_iterate_phdr`/maps for root-framework libs; checking for the Magisk **DenyList**/`zygisk` (ties to §5).

**Find:** Ghidra strings for the su/Magisk paths and prop names; xrefs to `__system_property_get`, `stat`, `access`; `svc openat` sites. Recover encrypted paths first.

**Report:** the paths/props checked, the aggregator, and the reaction. **KB:** `kb_search("magisk detection native")`, `kb_search("su path")`, `kb_search("ro.build.tags")`.

## 3. Anti-emulator / environment
**What:** detect an emulator/sandbox/analysis VM — native code reads device identity instead of (or as well as) the Java `Build` fields, so it survives Java-layer spoofing.

**Vectors:**
- `__system_property_get` on `ro.kernel.qemu`(=1), `ro.hardware` (`goldfish`/`ranchu`/`vbox86`), `ro.product.{model,manufacturer,brand,device}` (`generic`/`sdk`/`Emulator`/`Genymotion`), `ro.bootloader`, `ro.serialno`, `qemu.sf.fake_camera`.
- Emulator files/nodes: `/dev/qemu_pipe`, `/dev/socket/qemud`, `/dev/goldfish_pipe`, `/system/lib/libc_malloc_debug_qemu.so`, `/sys/qemu_trace`, `qemud`/`goldfish` under `/system/bin`.
- `/proc/cpuinfo`, `/proc/tty/drivers` (goldfish), `/proc/ioports`, CPU count / core features; absence of real sensors or telephony; MAC/IMEI patterns.
- `uname` kernel string; `/proc/self/maps` for emulator libs; checking hypervisor/CPUID-like cues.

**Find:** Ghidra xrefs to `__system_property_get` + the prop-name strings; `openat`/`stat` on the emulator nodes; `uname`. Recover encrypted prop names/paths first.

**Report:** which properties/files/nodes are checked, the aggregator, the reaction. **KB:** `kb_search("emulator detection")`, `kb_search("goldfish ranchu")`, `kb_search("qemu props")`.

## 4. Anti-Frida
**Vectors:**
- Scan `/proc/self/maps` (or `/proc/<pid>/maps`) for `frida-agent`, `frida-gadget`, `libgadget`, `linjector` — usually `openat`+`read` **SVC** to dodge libc hooks.
- `dl_iterate_phdr` / walking the loaded-module list for Frida libraries.
- Default port **27042/27043** connect-probe; D-Bus auth strings; thread names `gum-js-loop`, `pool-frida`, `gmain`.
- Scanning memory for Frida/GumJS signatures; checking `/data/local/tmp` for `re.frida.server`.
- Strings `frida`, `LIBFRIDA`, `gum-js-loop`.

**Find:** Ghidra strings + xrefs to `dl_iterate_phdr`, socket/`connect`, the maps-reading routine (anti-analysis §2). Recover encrypted strings first.

**Report:** each vector, where it lives, and the reaction. **KB:** `kb_search("frida detection native")`, `kb_search("/proc/self/maps frida")`.

## 5. Anti-instrumentation frameworks (Xposed / Zygisk / Riru / LSPosed)
**What:** detection of hooking *frameworks* by their artifacts — distinct from Frida (§4) and from inline-hook byte inspection (§6).

**Vectors:**
- Loaded-module / maps scan for `XposedBridge`, `liblspd`, `libriru`, `libzygisk`, `libmemtrack` shims, `de.robv.android.xposed`, `edxp`, `lspatch`.
- Files/dirs: `/data/adb/modules`, `/data/adb/riru`, `/data/adb/lspd`, `/data/misc/riru`, `/system/framework/XposedBridge.jar`, `zygisk` sockets.
- Zygote / zygisk injection cues: unexpected mapped `.so` in the app process, `/proc/self/maps` entries outside expected libs, companion sockets.
- Props / `classpath` env (`XPOSED_*`), checking for the Riru "hide" shims.

**Find:** Ghidra strings for the framework paths/lib names; xrefs to `dl_iterate_phdr`/maps parsing; `openat`/`stat` on the `/data/adb/*` paths. Recover encrypted strings first.

**Report:** which frameworks are probed, by what artifact, and the reaction. **KB:** `kb_search("xposed detection")`, `kb_search("zygisk detection")`, `kb_search("riru detection")`.

## 6. Anti-hook — trampoline / inline-hook detection
**What:** inline hooking frameworks (Frida Interceptor, Dobby, Substrate, xHook/SHADOWHOOK) overwrite a function **prologue** with a branch to a trampoline. Native RASP detects this by inspecting its own code.

**Vectors:**
- **Prologue inspection**: read the first few instructions of sensitive functions and check for an injected branch — `B`/`BR`, or the classic `LDR x16,#8 ; BR x16 ; <abs addr>` trampoline — instead of the expected prologue.
- **PLT/GOT integrity**: verify GOT entries resolve inside the expected library, not into an injected `.so`.
- **Known-good compare**: compare live bytes against an embedded copy/hash of the original prologue.
- Detecting breakpoints: scanning own `.text` for `brk`/`0xCC`-equivalent traps (ties to anti-analysis §3).

**Find:** Ghidra — routines that read executable addresses and compare the first bytes against constants, references to `/proc/self/maps` to locate module bases, and loops over a function-pointer list.

**Report:** which functions are self-checked, the detection method, and the reaction. **KB:** `kb_search("inline hook detection")`, `kb_search("trampoline detection arm64")`.

## 7. Anti-tamper / `.text` integrity (the hooking-vs-hash case)
**What:** the lib computes a hash/CRC over its own **`.text`** (or the executable pages from `/proc/self/maps`) and compares it to an **embedded expected digest**. Two things change those bytes and so trip it: a **binary patch** (e.g. your `nop`-ing an `svc`), and an **inline method hook** — Frida/Dobby rewriting a prologue literally mutates `.text`, so the hash no longer matches. This is why hooking a protected function can silently crash the app even though your hook "worked".

**Vectors / find in Ghidra:**
- A routine that resolves its own module base (via `dl_iterate_phdr` or parsing `/proc/self/maps`), walks the `.text` range, and feeds it to CRC32/MD5/SHA or a custom checksum.
- An embedded expected digest/const it compares against; the compare + branch to the tamper response.
- May run **periodically on a watchdog thread** (`pthread_create`) — not just once at init.

**Analysis/report:** the hashing function@offset, the `.text` range it covers, the expected digest, and the reaction. **Critical for this agent:** flag that (a) any native patch you make and (b) any inline hook on a covered function will trip this — so neutralizing it (or hooking outside the hashed range / restoring bytes after read) is a prerequisite for dynamic work. Cross-link §6 (same self-reading machinery). Note native integrity checks complement Java-layer signature checks (`java-analysis` rasp §5).

**KB:** `kb_search("text section integrity check")`, `kb_search("self crc anti-tamper")`, `kb_search("hook detection checksum")`.

## 8. APK / DEX signature & repackaging integrity (native-driven)
**What:** native code verifies the *app*, not just its own `.text` — catching repackaging, re-signing, and app-cloning. Distinct from §7 (own `.text`) and from Java-layer signature checks (which are easier to patch, so protectors push this into the `.so`).

**Vectors:**
- **Signature check:** call back into Java via JNI (`GetPackageManager` → `getPackageInfo(..., GET_SIGNATURES/GET_SIGNING_CERTIFICATES)`) and hash the cert, **or** locate its own `base.apk` (from `/proc/self/maps`, `/data/app/<pkg>-*/base.apk`, or `getPackageCodePath`) and parse the **v2/v3 signing block** / `META-INF` directly, comparing against an embedded expected cert hash.
- **Package / install identity:** read `/proc/self/cmdline` or the data-dir path and compare to the **expected package name** (repackaging / dual-app / work-profile clone → wrong `pkg`); check the installer package / install source.
- **DEX / resource integrity:** CRC/hash loaded DEX or `resources.arsc`/specific assets against embedded digests; detect added/modified classes.
- **Anti-rename binding:** a value derived from `Class.getName().hashCode()` (or a method/field name) fed into an opaque predicate, so renaming the class diverts control flow to a trap — ties the native logic to exact Java names.

**Find:** Ghidra — JNI calls to `PackageManager`/`getPackageInfo`, strings `base.apk`/`META-INF`/`.RSA`/`/data/app`, `/proc/self/cmdline` reads, embedded cert-hash constants, and name-hash comparisons. Recover encrypted strings/consts first.

**Report:** what identity is verified (cert / package / dex), where the expected value is embedded, and the reaction. **KB:** `kb_search("signature verification bypass")`, `kb_search("APK integrity check")`, `kb_search("native package name check")`.

## 9. Device / boot integrity
**What:** verify the device is locked/verified-boot — common in banking/payment RASP, and entirely native in hardened builds.

**Vectors:**
- `__system_property_get` on `ro.boot.verifiedbootstate` (`green`/`orange`/`yellow`), `ro.boot.flash.locked` (`1`), `ro.boot.veritymode`, `ro.secure`, `ro.debuggable`, `sys.oem_unlock_allowed`.
- SELinux enforcing state: read `/sys/fs/selinux/enforce`, `getenforce`, or `/proc/self/attr/current`.
- dm-verity / AVB cues; checking for an unlocked bootloader or a custom recovery; keystore/attestation hooks (usually handed to Java `KeyStore`/Play Integrity — note the split).

**Find:** Ghidra xrefs to `__system_property_get` + the boot prop names; `openat`/`read` on `/sys/fs/selinux/enforce`. Recover encrypted prop names first.

**Report:** which boot/SELinux properties are read and the reaction. **KB:** `kb_search("verified boot state")`, `kb_search("ro.boot.flash.locked")`, `kb_search("selinux enforce check")`.

## 10. Other / niche vectors
Name these if seen; most are extensions of the above:
- **Seccomp-bpf self-defense** — the app installs a `seccomp` filter (`prctl(PR_SET_SECCOMP)`/`seccomp()`) to *block* `ptrace`/other syscalls against itself; recognize it as anti-debug, not a bug.
- **Hardware debug registers / watchpoints** — reading or clearing debug registers, `PTRACE_GETREGSET`/`NT_ARM_HW_BREAK` checks.
- **fd / mapping anomalies** — counting open fds or scanning `/proc/self/maps` for unexpected regions (injected `.so`, RWX pages).
- **Breakpoint scan** — searching own code for `brk`/software-breakpoint patterns (anti-analysis §3).
- **Watchdog/liveness** — a thread that must keep pinging; if a debugger pauses it, the app reacts.
- **Time/uptime sandbox cues** — `/proc/uptime`, boot time, or run-duration heuristics.

---

## Reporting (all native RASP)
Summarize each check as: **technique → function@offset (or `.so`) → detection vector (note if via SVC) → trigger (init_array / JNI_OnLoad / lazy / watchdog / per-action) → reaction (immediate kill / silent corruption / deferred / server / loop) → confidence.** Enumerate every verdict consumer via xrefs before calling a check neutralized; keep offsets/opcodes/prop-names/paths verbatim; cross-check each against the KB and cite on agreement; record in the case notes (`notes.md`). State which indicators were plaintext vs **recovered from encryption** (cite the `string-recovery.md` evidence) vs inferred behind obfuscation (`references/anti-analysis.md`, keep `[I]`/`[U]`). Checks offloaded from Java have a Java-side half — cross-check `java-analysis` rasp.
