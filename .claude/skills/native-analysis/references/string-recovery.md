# Native String Recovery Playbook (`.so`)

Loaded on demand from `native-analysis` / `anti-analysis.md` §1. Goal: recover the **plaintext**
of strings a library hides (keys, paths, class/method names, URLs, RASP targets) and record each
one evidence-backed. Most schemes are recovered by **running the target's own decryptor under a
unidbg harness** (`references/unidbg-harness.md`) — you do **not** reimplement the cipher.

**Guiding rule — emulate, don't reimplement.** For anything beyond a byte-trivial transform, run
the actual decryptor on the ciphertext (emulation) rather than re-coding the algorithm: it's exact
and it can't be misread. Only the *byte-trivial* transforms below may be decoded by hand, and only
when **verified** (output is sensible / matches a spot-check or an emulated sample). Never report a
decoded value you neither emulated nor verified (`no_fabrication`); mark inferred ones `[I]`/`[U]`.

## Step 1 — confirm strings are encrypted
Signals (see SKILL triage): a `strings -a` sweep comes back thin or junk; high-entropy blobs in
`.rodata`/`.data`; many xrefs converging on one small routine; `mov`-immediate runs writing a stack
buffer (stack strings); a vendor-tag prefix + hex payload in the Java layer calling a native
`decrypt(String)`. Thin strings are a **signal, not "nothing here."**

## Step 2 — identify the scheme (before recovering)
`→ Decision point: kb_grounding` — check the KB for the protector/cipher before assuming a shape.
Identify with the engine, not memory:
- **Ghidra malware group** — `load_tool_group("malware")`, then `detect_crypto_constants` /
  `find_anti_analysis_techniques` to fingerprint known ciphers from their constants.
- **Constant tells:** AES S-box / round constants / `AESE` instrs → AES; `"expand 32-byte k"` →
  ChaCha/Salsa; a 256-byte KSA permutation → RC4; golden-ratio / splitmix / xxhash constants
  (`0x9e3779b9…`) feeding a keystream → custom stream cipher; a small `eor/add/ror` loop → trivial.
- **KB:** `kb_search("<protector> string encryption")`, `kb_search("stack string obfuscation arm64")`,
  `kb_search("<cipher> constants")`. Verify the match in the binary — a constant is a hint, not proof.

## Step 3 — find the decryptor & its call sites
`load_tool_group("xref")`. The decryptor is the small routine many sites call. For each call site
(`get_xrefs_to`), read the arguments the scheme needs: ciphertext pointer / index / blob id, key
pointer or constant, length, and the output destination. These args are the per-string inputs you'll
feed the emulator (or decode by hand for trivial schemes).

## Step 4 — recover (route by scheme)
| Scheme | How to recognise | Recovery |
| :--- | :--- | :--- |
| **Plaintext at rest** | readable in `.rodata` | read directly (`list_strings`) |
| **Single-byte XOR** | one-byte key `eor` loop | hand-decode **+ verify**, or emulate |
| **Repeating / rolling-key XOR** | key indexed mod N | hand-decode **+ verify**, or emulate |
| **Position/address-derived XOR** | key = f(index/addr) | **emulate** (key is computed) |
| **ARX per-byte** (add/sub/rotate) | `add`/`sub`/`ror` chain | hand-decode trivial cases **+ verify**, else emulate |
| **Table / S-box substitution** | lookup into a 256-byte table | **emulate** |
| **Block cipher** (AES / custom ARX / ChaCha / RC4) | cipher constants (Step 2) | **emulate** the routine; identify via KB/malware group |
| **Stream / keystream XOR** (per-msg IV, mixer-derived) | per-message key, mixer constants | **emulate** (seed ct+IV/nonce, dump output) |
| **Encoding layer** (base64 custom-alphabet / hex) | alphabet table; often wraps a cipher | decode the layer **+ verify alphabet**, then recover inner |
| **Compression** (zlib/lz4/lzma) | magic / ratio | decompress with the standard tool, then recover inner |
| **Per-string unique key** | each literal independently keyed | **emulate per call site** (no shared keystream) |
| **Whole-`.rodata` decrypt at init** | constructor decrypts a blob (packer-like) | **emulate the init slice**, or static boundary (below) |

**The emulate path (most of the table) → `→ Pivot:` `references/unidbg-harness.md`:** ask
`adhoc_script` (locked) to run a harness rather than reimplementing the cipher to avoid the prompt.
In the harness, `app.load()` runs `.init_array` + `JNI_OnLoad` (including any self-decrypting stub
that initializes the key/flag table or XOR-masked `RegisterNatives` `fnPtr`s), then call the decryptor
with a real input — by its registered JNI method (`app.callJni(...)`) or by offset
(`CallResult r = app.call(offset, …)` → `r.getString()` / `r.getBytes(len)`) — and read back the
output buffer; the decryptor's own `libc` calls just work.
If the decryptor is hidden behind packed/relocated code or dynamic `RegisterNatives`, load the library
under the harness so `JNI_OnLoad`/`.init_array` run (self-unpacking included) and the VM captures the
decryptor's `fn_ptr` (`references/jni-mapping.md`). **Batch-decode:** enumerate the call-site args
(Step 3) and loop the harness over them (the live MCP re-runs with new inputs without reloading).
Keep each harness + its log under `<ws>/evidence/`. **After recovering strings, feed them back** into
`references/rasp.md`, `references/jni-mapping.md`, and `notes.md` (Merge & Synthesize step).

## Static boundary — when plaintext isn't recoverable at rest
`no_fabrication` + Scope: say so and **propose the dynamic step**, never guess a value.
- **Runtime / lazy-materialized** — decrypted on first use and cached; the table is empty at rest, or
  the decryptor lives in a not-yet-decrypted `.text` (self-unpacking loader). If you can emulate the
  unpacker/init, do; otherwise propose dumping the decrypted region at runtime, then re-import.
- **Device/environment-keyed** — key derived from a device property, server value, or runtime
  entropy (`getentropy`/`__system_property_get`): **cannot** be recovered statically. Propose the
  runtime recovery (hook the decryptor, or dump post-decrypt memory). **First rule out a resolvable
  source:** if that value is fetched by a direct `svc` rather than a libc import (e.g. `getrandom`,
  `openat` a `/proc` or config path), resolve the syscall via **`references/anti-analysis.md` §2**
  (`svc_tools.py`) and, where the key is computed from it, emulate the slice — only a genuinely
  external or random source is the static boundary.

## Reporting & notes
Per recovered string: **`"<plaintext>"` ← `decryptor@0x… (scheme)` from call site `0x…`** → method
(`read` / `emulated` — cite the harness + its log in `<ws>/evidence/`) → confidence. Record
in the notes **Recovered strings / keys** section (verbatim). Decoded keys/URLs/RASP targets usually
unlock further findings (which classes/paths the native layer checks) — cross-link them.
