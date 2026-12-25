---
name: apk-repack
description: Detect whether an input is a single APK or a split set / app bundle (.apks/.xapk/.apkm/.aab or base + config splits), unpack APKs to smali/resources with apktool, and rebuild, page-align (4 KB or 16 KB for Android 15+), and resign APKs with modern v2/v3 signatures via a deterministic script.
---

# APK Unpack, Rebuild & Resigning (`apk-repack`)

Classify the input, unpack it with `apktool`, and rebuild → align → sign → verify through one deterministic script, `apk_tools.py`. For Java decompilation use the `jadx-headless` MCP via `java-analysis` instead.

## Guardrails (hard rules — not policy choices)
- **Toolchain first.** Run `check` before `repack`. If a binary is missing, report it and stop.
- **Resign only through `apk_tools.py repack`.** The v2/v3 order is strict and error-prone (`apktool b` → `zipalign` *before* signing → `apksigner sign` → `apksigner verify`), and the tools live in the SDK `build-tools/<ver>/` dir, not on `PATH`. The script encodes that order, finds the tools, and gates on `apksigner verify`. Never substitute a raw `zipalign`/`apksigner` sequence. Never use `jarsigner`: it is v1-only, and apps targeting API 30+ need a v2 signature to install.
- **Never handle a release password.** Never accept, echo, log, or store the value: not in chat (the transcript can't be scrubbed), not on a command line, not in notes. The agent never sees the secret; release signing reads it from a file via `--ks-pass-file`. Debug signing involves no secret.
- **Paths.** `<ws>` is the target workspace beside the APK, `<apk-dir>/<apk-name>_analysis` (`AGENTS.md` → Target workspace). Always use **absolute** paths. Never write decoded output or rebuilt APKs into the agent home (your working directory) or the repo.

## Decision points (`hitl-policy.yaml`)
> **These markers are reminders, not the trigger — read `AGENTS.md` → *Enforcement: decision points are gates*.** A locked decision fires whenever its `summary` matches what you're about to do, however you got here, and its consent is **per-session**: a yes in a prior session or a note in a file is not approval — re-ask.

- **Locked — always ask, whatever the mode:**
  - **`→ Decision point: authorization_unclear`** — authorization is unclear, or the patch bypasses a protection.
  - **`→ Decision point: modify_target`** — patching smali, neutralizing a check, or editing resources before a rebuild. Confirm what and why first.
  - **`→ Decision point: signing_identity`** — debug vs release.
- **Ask:** **`→ Decision point: split_apk_merge`** — the input is a split set / bundle. Merge without asking **only if the user's prompt explicitly asked to merge**.

## Workflow
1. **Detect the input shape** (`detect`) and branch on `needs_merge` (`→ Decision point: split_apk_merge`).
2. **Verify the toolchain** (`check`).
3. **Unpack** (`apktool d`).
4. **Patch** — only if requested and confirmed (**`→ Decision point: modify_target`**). If the patch targets a protection, ground it first (see *Grounding*).
5. **Repack & verify** (`repack`) — resolve `→ Decision point: signing_identity` first, then record the result in `notes.md`.

## Commands

### 1. Detect the input shape (split vs single) — first
Android apps often ship as a **split set** (base APK + per-ABI/density config splits) or a bundle (`.apks`/`.xapk`/`.apkm`/`.aab`), not one self-contained APK. Decoding or rebuilding the base alone silently **drops the splits** — frequently the native libs you need.
```bash
python3 .claude/skills/apk-repack/apk_tools.py detect </abs/path/input>
```
JSON verdict: `input_type` (`single_apk` · `split_base_apk` · `config_split_apk` · `split_set_dir` · `bundle_archive` · `app_bundle`) and `needs_merge`.
- `single_apk` → proceed normally.
- `needs_merge: true` → **`→ Decision point: split_apk_merge`**. Options: **merge** (combine the splits; needs an external tool like APKEditor / bundletool — propose the steps, don't improvise), **base_only** (analyze just the base, stating the splits are excluded), or **provide_set** (ask for the full set).

### 2. Check the toolchain
```bash
python3 .claude/skills/apk-repack/apk_tools.py check
```
Reports paths for `java`, `keytool`, `apktool`, `zipalign`, and `apksigner`.

### 3. Unpack
A single, safe command — run `apktool` directly, not through the script:
```bash
apktool d </abs/path/app.apk> -o <ws>/apktool -f
```
Extracts `AndroidManifest.xml`, resources, assets, and disassembled smali for analysis or patching. The extracted `lib/<abi>/*.so` are byte-identical to the APK's — hand them to **`native-analysis`** (no re-extract needed); the smali is the **`java-analysis`** Smali fallback when a jadx decompile fails.

### 4. Rebuild, align, sign & verify (resign)
The **only** supported way to resign. Resolve **`→ Decision point: signing_identity`** first; the agent runs `repack` in both modes.

**Debug** — auto-generated debug keystore (`CN=Android Debug`, password `android`). No secret involved:
```bash
python3 .claude/skills/apk-repack/apk_tools.py repack <ws>/apktool -o <ws>/out/<apk-name>-signed.apk
```

**Release** — the user's own keystore. The user supplies the keystore **path**, the key **alias**, and a **path to a file containing the password** (created once by the user: `printf %s 'PASSWORD' > key.pw`):
```bash
python3 .claude/skills/apk-repack/apk_tools.py repack <ws>/apktool -o <ws>/out/<apk-name>-signed.apk \
  --keystore </path/to/release.keystore> --alias <release-alias> --ks-pass-file </path/to/key.pw>
```
`apksigner` reads the password from the file (`file:` spec), so it is never on the command line. After a successful sign, tell the user they can delete the password file. `--ks-pass`/`--key-pass` (raw values) exist for unattended CI only — never use them to carry a user's release password through chat.

Option (either mode): `--page-size 16` — `.so` page alignment in KB, `16` (default) or `4`. See *Page alignment*.

Output is a JSON report with `signing` (`debug`/`release`), `output_apk`, `page_size_kb`, and the `apksigner verify` result (`verified`). No password is ever printed.

**Record** the resign in the target's case notes (`notes.md` — `AGENTS.md` → Working memory): mode, keystore path, alias, output APK + its SHA-256, and `verified`. **Never** write the release password (or the password-file contents) into notes.

## Failure handling
- **`check` reports a missing binary** → name it and stop. Don't fall back to hand-run commands.
- **`needs_merge: true`** → stop at `split_apk_merge`. Never merge on your own unless the user explicitly asked.
- **Release `repack` with neither `--ks-pass-file` nor a terminal** → the script refuses and prints the `printf … > key.pw` one-liner. Relay it to the user; never ask for the password in chat.
- **`zipalign` older than build-tools 35** → the script falls back to 4 KB and warns. Tell the user to upgrade build-tools to get 16 KB.
- **`verified: false`** → don't deliver the APK; report the `apksigner verify` output.

## Grounding (optional)
When a patch targets a protection — signature/integrity verification, tamper or RASP checks, a known protector's smali — **invoke the `knowledge-base` skill first** to pull documented check locations and known bypasses (`kb_search("signature verification bypass")`, `kb_search("APK integrity check")`, `kb_search("<vendor>", topic="protectors")`), then confirm against the decoded smali. If the KB isn't registered, skip it and work directly.

## Page alignment (16 KB)
`--page-size` controls the alignment of **uncompressed** `.so` entries. **16 KB (default)** is required for Android 15+ (API 35) devices; **4 KB** is the legacy value. 16 KB needs Android SDK build-tools **≥ 35**; on an older `zipalign` the script falls back to 4 KB and warns. The zip entry alignment stays 4 bytes regardless. This aligns `.so` entries *inside the APK*; true 16 KB ELF-segment support in the libraries themselves is a build-time/NDK concern that resigning cannot add.
