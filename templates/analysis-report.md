<!--
FINAL ANALYSIS REPORT template. See AGENTS.md -> Reporting.
This is the human-facing DELIVERABLE, generated from notes.md at the end of an engagement
(or on request) — distinct from notes.md, which is the agent's working memory.
Write it to the target workspace: <apk-dir>/<apk-name>_analysis/report.md (absolute path;
never the agent home).

CORE RULE — every finding is EVIDENCE-BACKED and MANUALLY REVIEWABLE. Each one carries:
  1. Claim      — what it is, one or two lines.
  2. Location   — exact coordinates a reviewer can jump to (conventions below).
  3. Review     — the steps a human runs to reach it themselves in jadx / Ghidra / r2.
  4. KB         — article citation if it matches/conflicts, else "no coverage" / "KB empty/absent"
                  (required: the observable hook for kb_grounding — AGENTS.md -> Knowledge base).
  5. Evidence   — the VERBATIM tool output that proves it, captioned with the exact tool +
                  arguments/query that produced it. Offsets / opcodes / FQNs byte-for-byte.
  6. Confidence + provenance: [V: src] secondary · [I] inferred · [U] unverified
                  · [VS: ver] version-specific · [X: …] contradicted · [AI Synthesis] model
                  · [User] reported by the user, not yet confirmed by a tool.
                  A fact read directly from a tool on this target is "tool-confirmed" (no marker).
Never state an address, FQN, opcode, byte, or decoded value you did not read from a tool
(AGENTS.md -> no_fabrication). Inferred or dynamic-only conclusions are MARKED and listed
in §7, not asserted as confirmed.

COORDINATE CONVENTIONS (write them verbatim so a reviewer lands on the exact spot):
  Java/Smali (jadx):  <fully.qualified.Class>#<method(signature)>   [classesN.dex]
  Native:             <lib/<abi>/name.so>, <function name or FUN_…> · Ghidra <0x…> · ELF/r2 <0x…>
                      ELF/r2 = Ghidra address − that library's image base (§1 address map).
                      Give BOTH. Neither is a file offset; label one only if read from the segments.
  Resource/manifest:  <path inside the APK>   (e.g. res/xml/network_security_config.xml)

EVIDENCE STORAGE: short excerpts are inlined in the finding; large raw dumps go to
<ws>/evidence/<E-id>.txt and are referenced by id (§9). NEVER write a release keystore
password (or any secret you were told to keep) into this report.
-->

# Android RE Report — <app label / package>

## 1. Target & scope
| Field | Value |
| :--- | :--- |
| Package | `<com.example.app>` |
| Version | `<versionName>` (versionCode `<n>`) · minSdk `<n>` / targetSdk `<n>` |
| APK file | `<absolute path>` |
| **APK SHA-256** | `<hash>` |
| Signer | `<CN=…, key alg/size, cert SHA-256, v1/v2/v3 scheme>` |
| Protector / packer | `<name or "none identified">` `[provenance]` |
| Scope | `<full | targeted: areas>` |
| Authorization | `<owner / CTF / engagement — as stated by the user>` |
| Analysis dates | `<start>` → `<end>` |
| Workspace | `<apk-dir>/<apk-name>_analysis/` |

### Native address map (one row per library)
| Library | SHA-256 | Ghidra image base | Anchor symbol | Ghidra | ELF / r2 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `lib/<abi>/<x>.so` | `<hash>` | `<0x… read from Ghidra>` | `<e.g. JNI_OnLoad>` | `<0x…>` | `<0x…>` |

ELF/r2 address = Ghidra address − image base. Check the anchor first: if it sits at the listed address
in your tool, every other address for that library lines up too.

### Engines & tool versions (part of the evidence — a finding is only reproducible against these)
- jadx-headless MCP `<version>` · Ghidra `<version>` (decompiler: `<present / platform>`)
- llm-re-wiki KB: `<ok (N articles) | empty (0 articles — provisioning gap) | not registered>`
- CLI as used: `<apktool / apksigner / nm / readelf / strings — versions>`

## 2. How to review these findings yourself
Every finding below has a **Location**, a **Review** recipe, and an **Evidence** block
(verbatim tool output + the exact command/query that produced it). To reproduce any of them:

- **Java / Smali** — open the APK in **jadx-GUI** (`jadx-gui <apk>`) and navigate to the
  `Class#method` in *Location*. If a method shows a decompiler error, switch to the **Smali**
  tab — that matches the evidence. Names are as they appear in the DEX; if jadx's deobfuscation
  is on it may show an alias (turn it off, or use the alias given). CLI equivalent: `jadx -d <out> <apk>`, then open
  `<out>/sources/<path>.java` or the smali export.
- **Native** — open the `.so` from `<ws>/lib/<abi>/` in **Ghidra**, let auto-analysis finish,
  press **G** (Go To) and enter the `0x…` address from *Location*; read the Listing and the
  Decompiler. Use the **Ghidra** address. If your import has a different image base, re-derive it from §1.
- **Native, in r2** — `r2 <ws>/lib/<abi>/<x>.so`, then use the **ELF/r2** address: `s 0x…; af; pdf`
  for a function, `pd 20 @ 0x…` for raw disassembly (use this if `af` fails on obfuscated code),
  `ps @ 0x…` for a string, `px 64 @ 0x…` for bytes. The Ghidra address will land in the wrong place.
- Compare what you see to the **Evidence** block. The **APK SHA-256 in §1 pins the exact
  artifact** — a different hash is a different build and these coordinates may not line up.

## 3. Executive summary
- **Hardening / protector verdict:** `<one line>` · confidence `<high|med|low>`.
- **Headline findings:** `<2–5 bullets, each naming its F-id below>`.
- **Static boundary:** `<what could NOT be resolved statically and needs the dynamic steps in §7>`.

## 4. Findings
<!-- One block per confirmed finding. Stable ids (F1, F2, …). Severity: high | medium | low | info. -->

### F<n> — <short title>
- **Category:** `<RASP | anti-analysis/obfuscation | native/JNI | attack-surface | hardcoded-secret | crypto>`
- **Severity / Confidence:** `<sev>` / `<high|med|low>` · provenance `<marker>`
- **Claim:** `<what it is / does, 1–2 lines>`
- **Location:** `<Class#method [classesN.dex] | lib/<abi>/x.so, FUN_… · Ghidra 0x… · ELF/r2 0x… | res/…>`
- **Review (reach it yourself):** `<jadx: open <Class> → <method> (Smali tab) | Ghidra: G → 0x… → Decompiler · r2: s 0x…; af; pdf>`
- **Evidence (E<k>):**
  ```text
  # tool + exact args/query that produced this, e.g.
  #   jadx-headless  get_method_smali(class="com.example.K", method="isRoot")
  #   ghidra-mcp     get_functions(address="0x…", fields="decompiled_code")
  <verbatim output excerpt — offsets / opcodes / FQNs exactly as returned.
   Large dump → stored at evidence/E<k>.txt, referenced in §9.>
  ```
- **KB cross-reference:** `<article link + "agrees" / "conflicts: …", or "no KB coverage">`
- **Assessment / impact:** `<why it matters; bypass/patch note only if authorized — see §8>`

<!-- ===== FORMAT EXAMPLE — every name, address and byte below is FICTIONAL. Never copy a value from it. Delete it. =====
### F1 — Tracer check in a native constructor
- **Category:** RASP (anti-debug)
- **Severity / Confidence:** medium / high · provenance: tool-confirmed
- **Claim:** Reads `/proc/self/status` and exits when `TracerPid` is non-zero.
- **Location:** `lib/arm64-v8a/libexample.so`, `FUN_00101a40` · Ghidra `0x101a40` · ELF/r2 `0x1a40`
- **Review (reach it yourself):** Ghidra: G → `0x101a40` → Decompiler · r2: `s 0x1a40; af; pdf`
- **Evidence (E1):**
  ```text
  # ghidra-mcp get_functions(address="0x101a40", fields="decompiled_code")
  iVar1 = open("/proc/self/status",0);
  ...
  if (tracer != 0) { _exit(1); }
  ```
- **KB cross-reference:** no KB coverage.
- **Assessment / impact:** blocks attaching a debugger; runs before `JNI_OnLoad`.
===== end example ===== -->

## 5. Indicator index (cross-verification checklist)
<!-- Every item of interest from §4, one row each, so a reviewer can work straight down the list.
     Only values read from a tool. Drop empty kinds. Long lists → evidence/<id>.txt, linked here. -->
| Kind | Value (verbatim) | Where (class/method, or lib + function) | Ghidra | ELF / r2 | Finding / evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| class / method | `<Class#method(sig)>` | `<classesN.dex>` | — | — | `F<n> / E<k>` |
| function | `<FUN_… → meaning>` | `<x.so>` | `<0x…>` | `<0x…>` | `F<n> / E<k>` |
| string (plain / decrypted) | `"<text>"` | `<x.so / Class>` | `<0x…>` | `<0x…>` | `F<n> / E<k>` |
| constant / key / opcode | `<bytes>` | `<…>` | `<0x…>` | `<0x…>` | `F<n> / E<k>` |
| syscall | `<svc nr → name>` | `<function>` | `<0x… of the svc>` | `<0x…>` | `F<n> / E<k>` |

### Findings raised or disputed by the user
`<what they reported → what the re-check showed → confirmed / corrected / disputed → F<n>>`, or "none".

## 6. Attack surface (inventory)
Exported Activities/Services/Receivers/Providers, custom URL schemes, `networkSecurityConfig`
(cleartext/user-CA), `debuggable`, `allowBackup`, bundled `.dex`/certs/secrets in `assets`/`res/raw`.
List each with its **Location** + **Evidence** in the §4 format (even if `info` severity).

## 7. Unresolved & dynamic follow-ups (static boundary)
This agent is **static-only**. The items here could not be resolved from the binary,
including by offline Unicorn emulation (say if that was tried, or why it wasn't feasible);
each is a **proposal for you to run**, not something the agent performed (AGENTS.md -> Scope):
- `<what is unresolved>` — why static analysis stops here, and the concrete dynamic step
  (e.g. dump runtime-decrypted `.text`/DEX, confirm a syscall number live). Mark `[U]`.

## 8. Modifications & signing  <!-- include ONLY if the APK was patched/rebuilt -->
- **Patches:** `<files / smali changed, and why>` · Evidence: `<before→after diff>`
- **Resign:** mode `<debug|release>` · keystore `<path>` · alias `<alias>` · output `<out/…apk>`
  · output SHA-256 `<hash>` · verified `<yes/no>`  — **never record the password.**

## 9. Appendix
- **Evidence index:** `E1 → evidence/E1.txt` — `<tool + args>` → `F<n>` · `E2 → inline` · `E3 → evidence/emu-E3.json + evidence/emu-E3-out.json` (Unicorn spec + result) · …
- **Artifact hashes:** APK, each analyzed `.so`, any rebuilt APK.
- **Decision log:** copied from `notes.md` (scope, workspace, signing, any asked/auto HITL decisions).
- **Provenance key:** `[V]` secondary source · `[I]` inferred · `[U]` unverified · `[VS]` version-specific · `[X]` contradicted · `[AI Synthesis]` model knowledge · `[User]` reported by the user, unconfirmed · no marker = tool-confirmed.
