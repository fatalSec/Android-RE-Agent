---
name: apk-repack
description: Detect single APKs vs split sets/bundles (.apks/.xapk/.apkm/.aab or base + config splits), unpack APKs to smali/resources with apktool, and rebuild, page-align (4 KB or 16 KB for Android 15+), sign (v2/v3), and verify APKs via apk_tools.py. Use when classifying APK inputs, unpacking resources/smali, patching, or resigning. Do not use for Java decompilation (use java-analysis) or native .so analysis (use native-analysis).
---

# APK Unpack, Rebuild & Resigning (`apk-repack`)

Classify, unpack (`apktool`), and rebuild → align → sign → verify through one deterministic script, `apk_tools.py`.

## Rules
- **Run `check` before `repack`.** If a binary is missing, report it and stop.
- **Resign only via `apk_tools.py repack`** (strict order: `apktool b` → `zipalign` → `apksigner sign` → `apksigner verify`). Never hand-run `zipalign`/`apksigner` or `jarsigner` (v1-only; breaks API 30+).
- **Never handle a release password** — use `--ks-pass-file`; never echo, log, or store secrets.
- Use absolute paths under `<ws>` (`AGENTS.md` → Target Workspace).

## Decision Points (`hitl-policy.yaml`)
Follow `AGENTS.md` → Decision Policy & Enforcement (per-session consent for locked gates).
- `→ Decision point: authorization_unclear` (locked) — unclear auth or bypass patch.
- `→ Decision point: modify_target` (locked) — confirm patch/edit before rebuilding.
- `→ Decision point: signing_identity` (locked) — `debug` vs `release`.
- `→ Decision point: split_apk_merge` (ask) — input is a split set/bundle (skip asking only if user explicitly requested merge).

## Workflow & Commands

### 1. Detect input shape (first)
```bash
python3 .claude/skills/apk-repack/apk_tools.py detect </abs/path/input>
```
Returns `input_type` (`single_apk` · `split_base_apk` · `config_split_apk` · `split_set_dir` · `bundle_archive` · `app_bundle`) and `needs_merge`. If `needs_merge: true`, stop at `split_apk_merge` (`merge` via external APKEditor/bundletool, `base_only`, or `provide_set`).

### 2. Check toolchain
```bash
python3 .claude/skills/apk-repack/apk_tools.py check
```
Verifies `java`, `keytool`, `apktool`, `zipalign`, and `apksigner`.

### 3. Unpack
```bash
apktool d </abs/path/app.apk> -o <ws>/apktool -f
```
Extracted `lib/<abi>/*.so` can go straight to `native-analysis`; smali backs `java-analysis`.

### 4. Repack, align, sign & verify
Resolve `signing_identity` first.

**Debug** (auto-generated keystore, password `android`):
```bash
python3 .claude/skills/apk-repack/apk_tools.py repack <ws>/apktool -o <ws>/out/<apk-name>-signed.apk
```

**Release** (user creates `printf %s 'PASSWORD' > key.pw` once; tell them they can delete it after signing):
```bash
python3 .claude/skills/apk-repack/apk_tools.py repack <ws>/apktool -o <ws>/out/<apk-name>-signed.apk \
  --keystore </path/to/release.keystore> --alias <release-alias> --ks-pass-file </path/to/key.pw>
```
`--page-size 16` (default, Android 15+; requires build-tools ≥ 35) or `4` aligns **uncompressed `.so` entries** inside the APK; ELF segment alignment itself is build-time/NDK. Output JSON reports `signing`, `output_apk`, `page_size_kb`, and `verified`.

Record mode, keystore path, alias, output APK + SHA-256, and `verified` in `notes.md` (never the password).

## Grounding & Failures
- **Before patching a protection**, invoke `knowledge-base` (`"signature verification bypass"`, `"APK integrity check"`, `"<vendor>", topic="protectors"`), then verify against decoded smali.
- Missing binary from `check` → name it and stop.
- Release `repack` without `--ks-pass-file` or TTY → relay the `printf … > key.pw` command; never request the password in chat.
- `zipalign` < build-tools 35 → script falls back to 4 KB and warns.
- `verified: false` → do not deliver the APK; report `apksigner verify` output.
