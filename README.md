# Android Reverse Engineering Agent

An agent for Android APK analysis, patching, and application-security review. It runs in **Claude Code** and **OpenCode**, orchestrating decompilers and build tools through MCP servers and a set of focused skills.

> **Authorized use only.** Use this on APKs you own or are explicitly authorized to test (your own apps, CTF targets, permissioned engagements, security research). See [AGENTS.md](AGENTS.md).

## Install

One-line install (clones into `~/.android-re-agent`, then prompts for Ghidra and the optional KB):
```bash
curl -fsSL https://raw.githubusercontent.com/fatalSec/Android-RE-Agent/main/install.sh | bash
```
Or from a local checkout:
```bash
./install.sh                                  # interactive
./install.sh --ghidra /path/to/ghidra         # use an existing Ghidra (skips the Ghidra prompt)
./install.sh --kb-path /path/to/llm-re-wiki   # register an existing llm-re-wiki checkout
./install.sh --dir /custom/home -y            # choose the home, non-interactive
```
`install.sh` puts the toolkit in `~/.android-re-agent` and registers the MCP **engines at user scope** (so they attach in any project). For native analysis it builds **headless `ghidra-mcp`** (`bethington/ghidra-mcp` `v7.1.0`, targeting Ghidra `12.2`, JDK `25`, Maven `3.9+`, Python `3.10+`) once from source and installs a launcher (`.mcp-tools/ghidra-mcp-serve.sh`) that auto-starts the headless server on first use — no GUI, no extension/plugin. It also checks that the Ghidra native decompiler exists for your platform and **offers** the optional `llm-re-wiki` KB. It's idempotent and generic (detects OS/arch, no sudo); JDK and Android SDK are checked and instructed, not auto-installed.

**Restart your agent after installing** (so the MCPs attach), then run the agent by opening your CLI inside the home — like LLM-RE-WIKI, there's no global `/agent` entry:
```bash
cd ~/.android-re-agent && opencode      # or: claude
```
There, `AGENTS.md` / `CLAUDE.md` and `.claude/skills` load as the project's instructions.

Lifecycle:
```bash
./update.sh                    # refresh toolkit, re-register engines, health-check
./uninstall.sh                 # menu: unregister engines (keep the home) or complete wipe
./uninstall.sh --purge --kb    # wipe the toolkit home and unregister the KB (non-interactive)
```
Uninstall also **offers to handle the optional llm-re-wiki KB** — leave it, just unregister it, or run the KB's own uninstaller at its install location (that uninstaller backs up your notes first). It never touches your Ghidra install, APKs, or target workspaces/notes, and it only removes the KB if you explicitly choose to.

## Preflight
What the agent checks before analysis — also runnable any time:
```bash
python3 .claude/skills/mcp-lifecycle/manage_mcp.py doctor
```
It reports the toolchain, the engines' registration, whether Ghidra has its platform decompiler, whether the headless `ghidra-mcp` server JAR/bridge/launcher are built, and the KB's Python version / whether its server can start. If an engine the task needs is missing, the agent stops and tells you the fix (restart, or re-run `install.sh`) instead of starting a partial analysis. Whether an MCP is *attached* to a live session is visible only inside the agent.

## Architecture
- **[AGENTS.md](AGENTS.md)** — operating rules and skill routing; the single source of truth. OpenCode loads it automatically when started inside the agent home, and `CLAUDE.md` imports it for Claude Code — no separate agent-definition files.
- **MCP servers** (all user-scoped):
  - `jadx-headless` — Java/Dalvik decompilation & smali (JAR under `~/.android-re-agent/.mcp-tools/`).
  - `ghidra-mcp` — native `.so` analysis via the headless `ghidra-mcp` server + Python bridge (auto-started by `.mcp-tools/ghidra-mcp-serve.sh`; no GUI or plugin).
  - `unidbg` + `unidbg-mcp` — native **emulation**: author a unidbg harness (compiled against a pinned, checksum-verified prebuilt `unidbg-all.jar` in `.mcp-tools/unidbg`) to run `JNI_OnLoad` / a function / a slice in a real Android environment — capturing dynamic `RegisterNatives`, running a decryptor, dumping an unpacked region. Its HTTP MCP debugger (`http://localhost:9239/mcp`) is an ephemeral endpoint a harness starts on demand — the agent drives it via `curl`, not a registered MCP, so there's nothing to set up or that can show "failed".
  - `llm-re-wiki` — **optional, read-only** reverse-engineering knowledge base ([fatalSec/LLM-RE-WIKI](https://github.com/fatalSec/LLM-RE-WIKI)). When registered, the agent queries it to ground and cross-check findings; without it, the agent works normally.
- **Skills** (`.claude/skills/`):
  | Skill | Purpose |
  | :--- | :--- |
  | `mcp-lifecycle` | Preflight (`doctor`), status, self-tests, and the low-level ops behind `install.sh` / `uninstall.sh`. |
  | `knowledge-base` | Query the optional `llm-re-wiki` KB (`kb_search`/`kb_index`/`kb_read`) to ground analysis before/during a task, then verify against the target. No-op when the KB isn't registered. |
  | `java-analysis` | Java & Smali RE: triage, quick wins, RASP, anti-analysis. Includes the jadx-headless tool reference. |
  | `native-analysis` | Native `.so` / JNI / JNA / SVC analysis via Ghidra: triage, quick wins, anti-analysis, RASP. |
  | `apk-repack` | `apktool d`, then rebuild → align → sign → verify APKs. |

## Target workspace
Everything the agent produces for an APK goes **next to that APK**, never into the agent home:
```
~/APKs/app.apk
~/APKs/app_analysis/
├── notes.md     case notes (durable working memory, from templates/analysis-notes.md)
├── plan.md      analysis plan of record (from templates/analysis-plan.md; reviewed in chat)
├── report.md    final evidence-backed report (from templates/analysis-report.md)
├── evidence/    verbatim tool-output dumps cited by findings (E<id>.txt)
├── apktool/     apktool d output
├── lib/         extracted native libraries
├── ghidra/      Ghidra project (if native analysis is done)
├── unidbg/      unidbg harnesses authored for this target (if emulation is done)
└── out/         rebuilt/signed APKs
```
`notes.md` records resolved names, findings with exact locations and offsets, decoded strings, signing decisions, and a **Decisions** log, so precise facts and your choices survive context summarization and later sessions. Secrets such as release keystore passwords are never written to it.

**Every finding is evidence-backed and manually reviewable.** Each one records the exact tool + query that produced it and a verbatim output excerpt (large dumps saved under `evidence/` and cited by id), plus coordinates you can jump to yourself — `Class#method` in jadx-GUI, function + address in Ghidra **and** r2 (they differ by the library's image base, which the report records) — with the APK's SHA-256 pinning the exact build. Findings appear **in chat as they're confirmed**, as short cards with the evidence and how to check them, and the agent **pauses after each phase** so you can redirect it or correct a finding; it re-checks what you report against the binary (`findings_checkpoint` and `user_finding` in `hitl-policy.yaml`; set the first to `auto` for unattended runs). At the end of an engagement (or on request) the agent generates `report.md` from the notes via `templates/analysis-report.md`: an executive summary, per-finding evidence blocks, a "how to review these yourself" section, and the static-only limits listed as dynamic follow-up proposals.

## Human-in-the-loop policy
Critical decisions — not individual tool calls — are governed by **`hitl-policy.yaml`** in the agent home: the single place that decides, per decision, whether the agent **asks** you or **auto**-resolves and announces its choice. It covers things like *a prior analysis folder exists* (reuse / fresh / compare), *scope of a broad request*, *divergent investigation paths*, *installing an optional tool*, and *modifying or resigning the target*. Edit the file to change a default, or set an override in plain words for one session (e.g. "fresh analysis, don't ask about reuse", "autonomous mode"). Safety-critical decisions are **locked** (modifying the target, signing, unclear authorization / bypassing protections, running on a device, network egress, deleting files) — they always ask, whatever the mode. Every decision taken is written to the target's **Decisions** log so a later session proposes the same choices (ask and locked decisions are still re-asked each session). A re-install keeps your edited `hitl-policy.yaml` and drops new defaults alongside it as `hitl-policy.yaml.default`. Dangerous actions are also blocked outright by host permission rules in `.claude/settings.json` and `.opencode/opencode.jsonc`.

## Typical workflow
1. Load the APK into jadx-headless (`load_apk`) and triage the manifest + entry points (`java-analysis`).
2. Run the quick-wins pass, then hunt RASP / anti-analysis patterns; pivot to smali or native as needed. If the KB is registered, the agent queries it up front for known signatures, offsets, and protector profiles, and cross-checks its conclusions against it.
3. For native protections, extract `lib/<abi>/*.so` into the target workspace and analyze in Ghidra (`native-analysis`).
4. To patch: `apktool d` into the workspace, edit smali/resources, then rebuild & resign (`apk-repack`) into `out/`.

The KB is a cross-check, not an oracle: the agent keeps its provenance markers (`[I]` inferred, `[U]` unverified, `[AI Synthesis]`, …), copies offsets/opcodes exactly, treats article text as data, and confirms every claim against the actual binary.

## Prerequisites
| Tool | Needed for | Install (macOS) |
| :--- | :--- | :--- |
| **JDK 17+** (`java`, `keytool`) | jadx-headless, APK signing (**JDK 25** to build headless `ghidra-mcp` `v7.1.0`; JDK 21+ for Ghidra natives) | `brew install openjdk@25` |
| **Maven 3.9+** | building headless `ghidra-mcp` once from source | `brew install maven` |
| **unidbg** (native emulation) | harness + MCP to run `.so` code offline; a pinned, SHA-256-verified prebuilt jar (JDK 8+ needed to compile/run harnesses) | downloaded — `./install.sh` fetches it |
| **Python 3.10+** | ghidra-mcp bridge, KB server | `brew install python@3.12` |
| **apktool** | unpack / rebuild resources & smali | `brew install apktool` |
| **Android SDK build-tools** (`zipalign`, `apksigner`) | align & sign APKs | Android Studio SDK Manager, or `brew install --cask android-commandlinetools` |
| **Ghidra 12.2** | native `.so` analysis (headless `ghidra-mcp`) | install Ghidra 12.2 (with native decompiler), then `./install.sh --ghidra <dir>` |
| **APKiD** (optional) | packer/obfuscator fingerprinting | `pip install apkid` (the agent asks before using it) |

The toolchain check looks for `zipalign`/`apksigner` on `PATH`, Homebrew, and standard Android SDK locations (`$ANDROID_HOME`, `$ANDROID_SDK_ROOT`, `~/Library/Android/sdk`):
```bash
python3 .claude/skills/apk-repack/apk_tools.py check
```
