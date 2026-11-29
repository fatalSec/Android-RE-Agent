<!--
FINAL ANALYSIS REPORT template. See AGENTS.md -> Reporting.
This is the human-facing DELIVERABLE, generated from notes.md at the end of an engagement
(or on request) — distinct from notes.md, which is the agent's working memory.
Write it to the target workspace: <apk-dir>/<apk-name>_analysis/report.md (absolute path;
never the agent home).

CORE RULE — every finding is EVIDENCE-BACKED and MANUALLY REVIEWABLE. Each one carries:
  1. Claim      — what it is, one or two lines.
  2. Location   — exact coordinates a reviewer can jump to (conventions below).
  3. Review     — the steps a human runs to reach it themselves in jadx / Ghidra.
  4. Evidence   — the VERBATIM tool output that proves it, captioned with the exact tool +
                  arguments/query that produced it. Offsets / opcodes / FQNs byte-for-byte.
  5. Confidence + provenance: [V: src] secondary · [I] inferred · [U] unverified
                  · [VS: ver] version-specific · [X: …] contradicted · [AI Synthesis] model.
Never state an address, FQN, opcode, byte, or decoded value you did not read from a tool
(AGENTS.md -> no_fabrication). Inferred or dynamic-only conclusions are MARKED and listed
in §6, not asserted as confirmed.

COORDINATE CONVENTIONS (write them verbatim so a reviewer lands on the exact spot):
  Java/Smali (jadx):  <fully.qualified.Class>#<method(signature)>   [classesN.dex]
  Native   (Ghidra):  <lib/<abi>/name.so> @ <0xADDRESS>   (function <name or FUN_…>)
  Resource/manifest:  <path inside the APK>   (e.g. res/xml/network_security_config.xml)

EVIDENCE STORAGE: short excerpts are inlined in the finding; large raw dumps go to
<ws>/evidence/<E-id>.txt and are referenced by id (§8). NEVER write a release keystore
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

### Engines & tool versions (part of the evidence — a finding is only reproducible against these)
- jadx-headless MCP `<version>` · Ghidra `<version>` (decompiler: `<present / platform>`)
- llm-re-wiki KB: `<ok (N articles) | empty (0 articles — provisioning gap) | not registered>`
- CLI as used: `<apktool / apksigner / nm / readelf / strings — versions>`

## 2. How to review these findings yourself
Every finding below has a **Location**, a **Review** recipe, and an **Evidence** block
(verbatim tool output + the exact command/query that produced it). To reproduce any of them:

- **Java / Smali** — open the APK in **jadx-GUI** (`jadx-gui <apk>`) and navigate to the
  `Class#method` in *Location*. If a method shows a decompiler error, switch to the **Smali**
  tab — that matches the evidence. CLI equivalent: `jadx -d <out> <apk>`, then open
  `<out>/sources/<path>.java` or the smali export.
- **Native** — open the `.so` from `<ws>/lib/<abi>/` in **Ghidra**, let auto-analysis finish,
  press **G** (Go To) and enter the `0x…` address from *Location*; read the Listing and the
  Decompiler. Addresses are file/image offsets as the tool reported them.
- Compare what you see to the **Evidence** block. The **APK SHA-256 in §1 pins the exact
  artifact** — a different hash is a different build and these coordinates may not line up.

## 3. Executive summary
- **Hardening / protector verdict:** `<one line>` · confidence `<high|med|low>`.
- **Headline findings:** `<2–5 bullets, each naming its F-id below>`.
- **Static boundary:** `<what could NOT be resolved statically and needs the dynamic steps in §6>`.

## 4. Findings
<!-- One block per confirmed finding. Stable ids (F1, F2, …). Severity: high | medium | low | info. -->

### F<n> — <short title>
- **Category:** `<RASP | anti-analysis/obfuscation | native/JNI | attack-surface | hardcoded-secret | crypto>`
- **Severity / Confidence:** `<sev>` / `<high|med|low>` · provenance `<marker>`
- **Claim:** `<what it is / does, 1–2 lines>`
- **Location:** `<Class#method [classesN.dex] | lib/<abi>/x.so @ 0x… (FUN_…) | res/…>`
- **Review (reach it yourself):** `<jadx: open <Class> → <method> (Smali tab) | Ghidra: Go To 0x… → Decompiler>`
- **Evidence:**
  ```text
  # tool + exact args/query that produced this, e.g.
  #   jadx-headless  get_method_smali(class="com.example.K", method="isRoot")
  #   ghidra-mcp     get_functions(address="0x2d8a10", fields="decompiled_code")
  <verbatim output excerpt — offsets / opcodes / FQNs exactly as returned.
   Large dump → stored at evidence/E<k>.txt, referenced in §8.>
  ```
- **KB cross-reference:** `<article link + "agrees" / "conflicts: …", or "no KB coverage">`
- **Assessment / impact:** `<why it matters; bypass/patch note only if authorized — see §7>`

<!-- ===== illustrative example (delete when filling the real report) =====
### F1 — Root check dispatched through a native reflective bridge
- **Category:** RASP (anti-root)
- **Severity / Confidence:** medium / high · provenance [V: tool-confirmed]
- **Claim:** `invokeIsRoot()` is CFF-obfuscated and resolves an encrypted class/method name, then invokes a native decoder via reflection — the root signal is computed in `.so`, not Java.
- **Location:** `com.example.K#invokeIsRoot()` [classes5.dex]; native `lib/arm64-v8a/libcrackme.so @ 0x2d8a10` (FUN_002d8a10)
- **Review (reach it yourself):** jadx-GUI → `com.example.K` → `invokeIsRoot` → Smali tab (java decompile fails); Ghidra → import `libcrackme.so` → Go To `0x2d8a10` → Decompiler.
- **Evidence:**
  ```text
  # jadx-headless get_method_smali(class="com.example.K", method="invokeIsRoot")
  .method public invokeIsRoot()I
      ...
      aget v3, v2, v4                      # eykso:[I] CFF dispatch table
      invoke-static {v5}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;
      ...
  ```
- **KB cross-reference:** no KB coverage (KB empty — see §1).
- **Assessment / impact:** the root decision lives in the native decoder; neutralizing it statically means patching that routine (tracked as F<n>), not the Java stub.
===== end example ===== -->

## 5. Attack surface (inventory)
Exported Activities/Services/Receivers/Providers, custom URL schemes, `networkSecurityConfig`
(cleartext/user-CA), `debuggable`, `allowBackup`, bundled `.dex`/certs/secrets in `assets`/`res/raw`.
List each with its **Location** + **Evidence** in the §4 format (even if `info` severity).

## 6. Unresolved & dynamic follow-ups (static boundary)
This agent is **static-only**. The items here could not be resolved from the binary alone;
each is a **proposal for you to run**, not something the agent performed (AGENTS.md -> Scope):
- `<what is unresolved>` — why static analysis stops here, and the concrete dynamic step
  (e.g. dump runtime-decrypted `.text`/DEX, confirm a syscall number live). Mark `[U]`.

## 7. Modifications & signing  <!-- include ONLY if the APK was patched/rebuilt -->
- **Patches:** `<files / smali changed, and why>` · Evidence: `<before→after diff>`
- **Resign:** mode `<debug|release>` · keystore `<path>` · alias `<alias>` · output `<out/…apk>`
  · output SHA-256 `<hash>` · verified `<yes/no>`  — **never record the password.**

## 8. Appendix
- **Evidence index:** `E1 → evidence/E1.txt` — `<tool + args>` → `F<n>` · `E2 → inline` · …
- **Artifact hashes:** APK, each analyzed `.so`, any rebuilt APK.
- **Decision log:** copied from `notes.md` (scope, workspace, signing, any asked/auto HITL decisions).
- **Provenance key:** `[V]` secondary source · `[I]` inferred · `[U]` unverified · `[VS]` version-specific · `[X]` contradicted · `[AI Synthesis]` model knowledge.
