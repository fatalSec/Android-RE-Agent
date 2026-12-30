---
name: mcp-lifecycle
description: Preflight diagnostics (doctor), server status, stdio self-tests, shadowed-skill checks, and the low-level install/register/uninstall ops behind install.sh and uninstall.sh for jadx-headless, ghidra-mcp, unidbg-mcp, and optional llm-re-wiki. Use when an MCP tool is missing from the registry, backend probing fails, or the user explicitly asks to manage MCP servers. Do not install or build engines unprompted mid-analysis.
---

# MCP Lifecycle Manager (`mcp-lifecycle`)

Preflight and lifecycle ops via `manage_mcp.py`. Normal setup is out-of-session via `./install.sh` (builds headless `ghidra-mcp` `v7.1.0` for Ghidra `12.2` / JDK `25` / Maven `3.9+` / Python `3.10+`, downloads the pinned, checksum-verified unidbg prebuilt, registers user-scoped MCPs, offers optional KB) and `./uninstall.sh`. Readiness model: `AGENTS.md`.

## Rules
- **Never install/register/uninstall mid-analysis.** Point the user at `./install.sh` + restart. Run mutating `manage_mcp.py` ops only on explicit user request.
- **Relay `doctor` verdicts verbatim** (`state` + `blocker` + `fix`); never guess or hand-roll `analyzeHeadless` workarounds.
- **Engines gate analysis; KB never blocks.** Stop if a required engine is unready; offer reduced CLI-only recon only as an explicit user choice.
- **Run `test` after installing** `jadx-headless` or `ghidra-mcp`.

## Servers
| Server | Role | Lifecycle Owner |
| :--- | :--- | :--- |
| `jadx-headless` | Java/Smali engine (JAR in `.mcp-tools/`, user scope) | `manage_mcp.py install jadx-headless --global` |
| `ghidra-mcp` | Native engine — headless server JAR + Python bridge via `.mcp-tools/ghidra-mcp-serve.sh` (user scope) | Built by `install.sh`; re-register via `install ghidra-mcp --global`; path via `set-ghidra` |
| `unidbg` | Native-emulation engine (prebuilt `unidbg-all.jar`). Its MCP is an **ephemeral** HTTP endpoint a live harness starts on `:9239` for one target — **not auto-registered**; the agent `curl`s it on demand (native-analysis unidbg-harness) | Prebuilt jar downloaded + SHA-verified by `install.sh`; optional manual register `install unidbg-mcp --global` |
| `llm-re-wiki` | Optional read-only KB (machine-wide, user scope) | Delegated to `~/.llm-re-wiki/.kb/mcp/register.py` |

## Workflow (just-in-time)
1. **Registry first (free):** if the branch's tools are already attached, use them (plus `list_instances`/`check_tools` probe for `ghidra-mcp`).
2. **`doctor` only when absent:** inspect `readiness` block, relay `blocker`/`fix` verbatim, route by `state` below.

## Commands
### Preflight & read-only inspection
```bash
python3 .claude/skills/mcp-lifecycle/manage_mcp.py doctor
python3 .claude/skills/mcp-lifecycle/manage_mcp.py list
python3 .claude/skills/mcp-lifecycle/manage_mcp.py shadows          # exit 2 if user-level copies exist
python3 .claude/skills/mcp-lifecycle/manage_mcp.py test <jadx-headless|ghidra-mcp>
```

### Engine ops (explicit request only; normally driven by `install.sh` / `uninstall.sh`)
```bash
python3 .claude/skills/mcp-lifecycle/manage_mcp.py install jadx-headless --global
python3 .claude/skills/mcp-lifecycle/manage_mcp.py set-ghidra </path/to/ghidra>
python3 .claude/skills/mcp-lifecycle/manage_mcp.py download-ghidra              # lacks macOS decompiler
python3 .claude/skills/mcp-lifecycle/manage_mcp.py build-ghidra-natives         # JDK 21+, C++ compiler
python3 .claude/skills/mcp-lifecycle/manage_mcp.py install ghidra-mcp --global
python3 .claude/skills/mcp-lifecycle/manage_mcp.py install unidbg-mcp --global
python3 .claude/skills/mcp-lifecycle/manage_mcp.py uninstall <jadx-headless|ghidra-mcp|unidbg-mcp> --global [--purge]
python3 .claude/skills/mcp-lifecycle/manage_mcp.py archive-shadows
```

### Optional `llm-re-wiki` KB (delegated; override root with `LLM_RE_WIKI_ROOT`)
```bash
python3 .claude/skills/mcp-lifecycle/manage_mcp.py wiki status --agent opencode
python3 .claude/skills/mcp-lifecycle/manage_mcp.py wiki detect
python3 .claude/skills/mcp-lifecycle/manage_mcp.py wiki test
python3 .claude/skills/mcp-lifecycle/manage_mcp.py wiki add --agent all      # explicit request only
python3 .claude/skills/mcp-lifecycle/manage_mcp.py wiki remove --agent all   # explicit request only
```

## Failure Handling (by `doctor` `state`)
| State | Meaning & Fix |
| :--- | :--- |
| `shadowed` (`skills`) | Older user-level skills may override this toolkit's. Run `manage_mcp.py archive-shadows` (archives, never deletes), then restart. |
| `not_installed` | Run `./install.sh` (`--ghidra <dir>` / `--kb-path <dir>` skip prompts), then restart. |
| `not_registered` | Present on disk, missing from MCP config. Re-run `./install.sh`, then restart. |
| `needs_restart` | Installed + registered, not attached. Restart (`/mcp` in Claude Code; `opencode -c`). |
| `backend_unverified` (`ghidra-mcp`) | Launcher registered, server didn't respond (not "MCP missing"). Check `.mcp-tools/ghidra-headless.log` or re-run `./install.sh --ghidra <dir>`. |
| `degraded` (`ghidra-mcp`) | `decompiler_present: false`. Run `manage_mcp.py build-ghidra-natives` or use a Ghidra build with native decompiler. |
| KB `mcp_importable: false` | Old Python/missing `mcp`. Re-run `./install.sh`; proceed KB-less meanwhile. |
| KB `empty` | Server starts with 0 articles. Surface once (re-populate checkout or `./install.sh --kb-path <dir>`); proceed KB-less. |
