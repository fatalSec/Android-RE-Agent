# Java ↔ Native Mapping Playbook (JNI · RegisterNatives · JNA)

Loaded on demand from `native-analysis`. Goal: an evidence-backed binding map (`Class#method(sig)` ↔ `lib.so`, Ghidra `0x…` · ELF/r2 `0x…`). Rules & KB handling: `AGENTS.md` / `SKILL.md`. Use `jni_tools.py` for deterministic name/signature/offset transforms.

**Contents:** [`jni_tools.py`](#the-deterministic-helper--jni_toolspy) · [Step 0 Java endpoints](#step-0--enumerate-the-java-endpoints-jadx-side) · [Step 1 Classify](#step-1--classify-the-binding-from-the-so-exports-via-ghidra-mcp) · [§A Static JNI](#a-static-jni) · [§B RegisterNatives](#b-dynamic-registration-registernatives--the-core) · [§C JNA](#c-jna-java-native-access) · [Static boundary](#obfuscation--the-static-boundary-be-honest-dont-fabricate) · [Reporting](#reporting--evidence-backed--reviewable)

**KB first — `→ Decision point: kb_grounding`.** Before resolving JNIEnv table offsets, a
`RegisterNatives` shape, or JNA patterns from your own recall, query the KB
(`kb_search("RegisterNatives")`, `kb_search("JNI_OnLoad")`, `kb_search("JNIEnv function table offsets")`,
`kb_search("JNA Native.register")`) and verify against the binary. KB empty/absent → proceed from the engines.

## The deterministic helper — `jni_tools.py`
Pure string/number transforms on data the engines already gave you (no binary parsing; outside the
locked `adhoc_script` decision). Run via Bash (from the agent home):
```bash
python3 .claude/skills/native-analysis/jni_tools.py demangle Java_com_example_Foo_f__ILjava_lang_String_2
python3 .claude/skills/native-analysis/jni_tools.py mangle com.example.Foo nativeInit --sig '(I)V'
python3 .claude/skills/native-analysis/jni_tools.py sig '(I[BLjava/lang/String;)Z'
python3 .claude/skills/native-analysis/jni_tools.py envslot RegisterNatives    # -> arm64 0x6b8
```
- `demangle` — export symbol → `{class, method, arg_types?}`. The class/method split is deterministic
  (bare `_` = separator, `_1`/`_2`/`_3`/`_0xxxx` = escapes), but the **signature isn't fully in the
  symbol**: a short-form name carries no args, and no symbol carries the return type. **Cross-check:**
  confirm the FQN exists in jadx (`resolve_class` / `get_class_summary`) and read the real signature
  from the `native` declaration.
- `mangle` — jadx endpoint → the **predicted** `Java_` symbol; then confirm it is a real export in Ghidra.
- `sig` — JNI descriptor → readable arg/return types (and validates the descriptor).
- `envslot` — JNIEnv slot ↔ byte offset, to recognize table calls in stripped code (see §B).

### Which tool to use? (decision routing — always pick the deterministic path)
| Case | First tool | Next step |
| :--- | :--- | :--- |
| Static `Java_*` exports present | `jni_tools.py demangle` (or `mangle` from jadx) | Cross-check FQN/sig in jadx (§A) |
| Clean `JNI_OnLoad`, no `Java_*` exports | `jni_tools.py envslot RegisterNatives` (resolves the slot offset per arch) | Decompile + `jni_tools.py sig` (§B) |
| **Obfuscated / packed `JNI_OnLoad`, zero-filled stub table, or encrypted `name`/`sig`** | **Run `JNI_OnLoad` under a unidbg harness** (`references/unidbg-harness.md`) — the real VM captures each binding as it registers | Pass captured `signature` through `jni_tools.py sig` + jadx cross-check |
| Plain C exports matching `com.sun.jna.Library` | Ghidra exports (no `JNIEnv*`) | Match Java interface params (§C) |

## Step 0 — enumerate the Java endpoints (jadx side)
List every method that must have a native counterpart, and the libraries involved:
- `search_classes_by_keyword(search_in="code", ...)` for the `native` modifier → the `native` method
  declarations (class, name, descriptor). Record each as a Java endpoint.
- `System.loadLibrary("x")` / `System.load("…/libx.so")` → which `.so` to open in Ghidra (§3).
- JNA markers: `com.sun.jna.Library`, `Native.load(`, `Native.register(` → treat as **JNA** (§C).
Keep this endpoint list in the notes; it is one side of the map.

## Step 1 — classify the binding (from the `.so` exports, via ghidra-mcp)
Decompile/export-scan the library (listing/program groups) and branch — an app may use **several**:
- `Java_*` exports present → **static JNI** → §A.
- No `Java_*` but `JNI_OnLoad` exported → **dynamic `RegisterNatives`** → §B.
- Plain C exports whose names match JNA interface methods (no `JNIEnv*`) → **JNA** → §C.

---

## §A Static JNI
Exports follow `Java_<class>_<method>[__<argsig>]`. For each:
1. `demangle` the export → candidate `Class#method` (+ arg types for overloads).
2. Match it to a Step-0 endpoint; confirm the class exists in jadx (`resolve_class`).
3. Decompile the export (`get_functions`, `fields="decompiled_code"`). Signature convention:
   `(JNIEnv *env, jobject thiz | jclass clazz, <java args…>)` — the first two params are **not** Java args.
4. Going the other way (endpoint with no obvious export): `mangle` the endpoint → predicted symbol →
   search the exports for it (handles overload `__sig` suffixes and `_0xxxx`/`_1` escapes exactly).

## §B Dynamic registration (`RegisterNatives`) — the core
Hardened/obfuscated apps omit `Java_` symbols and bind at runtime inside `JNI_OnLoad`.
1. Load the xref group (`load_tool_group("xref")`) — you need callers/call-graph (§3 of SKILL).
2. Decompile the exported **`JNI_OnLoad`** (runs on `System.loadLibrary`). Walk its call graph
   (`get_full_call_graph` / `get_xrefs_to`) to the `RegisterNatives` call — often several calls deep.
3. **Recognize it even with stripped symbols:** `RegisterNatives` is a call through the `JNIEnv *`
   table (the first arg, `x0`) at a **fixed slot offset** — resolve any slot with `jni_tools.py envslot <name>`
   (or `envslot <offset>` in reverse); don't hardcode the table. The crux: `RegisterNatives` is index 215 →
   **`[x0, #0x6b8]`** on arm64, so an indirect `blr` through `env+0x6b8` **is** `RegisterNatives`, and the
   `FindClass`/`GetMethodID` calls nearby (offsets from `envslot`) set up the target class. (Confirm via `envslot`/KB when unsure.)
4. **Reconstruct the `JNINativeMethod[]` array** that the `methods` arg points at — read the bytes/data
   at that address with the engine (the listing/datatype group; `search_tools("data")` for the exact
   tool), do not hand-parse the `.so`. Layout per entry:
   `{ const char *name; const char *signature; void *fnPtr; }` — **24 bytes** on arm64 (3×8),
   12 on arm32; `count` is the 4th `RegisterNatives` arg.
5. For each entry: resolve `name` and `signature` strings (run `signature` through `jni_tools.py sig`),
   and follow `fnPtr` to the (unexported) implementation — `create_function` at that address if
   auto-analysis missed it, then decompile. Map it to the Step-0 endpoint by name + descriptor.

## §C JNA (Java Native Access)
JNA binds Java interfaces straight to **plain C exports** — no `JNIEnv*`, no `Java_` prefix.
- Java side: `interface X extends com.sun.jna.Library` with `Native.load("seccore", X.class)`, or
  `Native.register(...)` on a class; the interface/`native` method names are the C symbol names.
- Native side: find the exported C symbol of the same name in Ghidra and decompile it. Parameters map
  by JNA type rules (Pointer/structs by `@FieldOrder`); there is no env/thiz prefix.

---

## Obfuscation & the static boundary (be honest, don't fabricate)
`RegisterNatives` apps are often the hardest case. When:
- the `name`/`signature` strings are **encrypted** (resolved only at runtime — e.g. `myStr()`-style
  native string decryption), or
- the `methods` array / `fnPtr` targets live in a **not-yet-decrypted `.text`** region (self-unpacking
  loader), or `JNI_OnLoad` itself is a stub that tail-calls into decrypted code,

then reading the binary alone won't complete the mapping. **→ Pivot to `references/unidbg-harness.md` first:** load the library under a unidbg harness so its real Dalvik VM runs `JNI_OnLoad` (and `.init_array`, including any self-unpacking of code pages via `mmap`/`mprotect`). Because `myStr`/decryptors run *before* `RegisterNatives`, the VM records the **already-decrypted** `name`, `signature`, and `fn_ptr` for every binding automatically — then feed each `signature` through `jni_tools.py sig` and cross-check against jadx. Do **not** hand-write a fake-JNIEnv script. The `name`/`signature` decryption is itself a string-encryption scheme: the harness captures the already-decrypted values for free, but if you need the scheme itself to batch-decode, treat it with **`references/string-recovery.md`**. If that still isn't feasible (state you can't seed, device- or server-derived keys), say why, mark the entries `[U]`, and **propose the dynamic step for the user to run** (this agent never executes it, see `AGENTS.md` → Scope): e.g. hook
`RegisterNatives` (or dump its 4th/3rd args) at runtime, or dump the decrypted pages after the loader
runs, then re-import into Ghidra. Never invent a `name`, `signature`, or `fnPtr` you did not read
(`no_fabrication`).

## Reporting — evidence-backed & reviewable
Render the binding map as a findings table; per row (per method):
**Java endpoint `Class#method(sig)` → binding `<static|RegisterNatives|JNA>` → native `lib.so`, Ghidra `0x…` · ELF/r2 `0x…`
→ how resolved → confidence.** Each row carries its **evidence** (the tool + exact query — e.g.
`ghidra-mcp get_functions(address=0x…, fields="decompiled_code")`, or the `jni_tools.py demangle …`
line — plus a verbatim excerpt; big dumps → `<ws>/evidence/<id>.txt`) and **review coordinates** so
the user can reach it: jadx `Class#method`, Ghidra **Go To `0x…`**, and the ELF/r2 address. Record in `notes.md`; the final
`report.md` is generated from it (`AGENTS.md` → Reporting). Unresolved/encrypted bindings go in the
report's dynamic-follow-ups section as proposals.
