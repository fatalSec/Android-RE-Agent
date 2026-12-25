---
name: mcp-lifecycle
description: Preflight (doctor), status, self-tests, and the low-level install/register/uninstall ops behind install.sh / uninstall.sh — for the MCP engines (jadx-headless, ghidra-mcp) and the optional, read-only llm-re-wiki knowledge base, for OpenCode and Claude Code.
---

# MCP Lifecycle Manager (`mcp-lifecycle`)

Preflight and lifecycle for the MCP engines and the optional KB, via `manage_mcp.py`. Installs happen **once, out of the analysis session**, because a newly registered MCP only attaches to a *new* agent session:
- **`./install.sh`** (in the agent home, `~/.android-re-agent`) — the user runs it in a terminal. It registers the engines at **user scope**; builds **headless `ghidra-mcp`** (`v7.1.0`, Ghidra `12.2`, JDK `25`, Maven `3.9+`, Python `3.10+`) with an auto-start launcher (`.mcp-tools/ghidra-mcp-serve.sh`); checks the Ghidra native decompiler; and **offers** the optional KB. Then the user restarts the agent. Heavy prerequisites (JDK, Android SDK) are checked-and-instructed, never auto-installed.
- **`manage_mcp.py doctor`** — the agent's **preflight**: a JSON snapshot of on-disk/config state, including the Ghidra decompiler, headless `ghidra-mcp` JAR/bridge/launcher status, and the KB's Python version / `mcp` importability. It can't see session attach — that's the agent's own registry.
- **`./uninstall.sh`** — unregisters the engines (menu: keep the home, or complete wipe; `--kb` to unregister the KB). It never deletes the user's Ghidra, APKs, target workspaces/notes, or KB vault.

## Guardrails (hard rules)
- **Provisioning is `install.sh`, never a mid-analysis action.** The agent doesn't install/register/uninstall engines during a session; it points the user at `./install.sh` + a restart. The low-level `install` / `uninstall` / `wiki add|remove` / `download-ghidra` ops below are what those scripts call — the agent runs them **only on the user's explicit request**, never as a mid-analysis reflex.
- **Verify after installing.** After installing an engine, run the `test` action to verify the stdio handshake and report the discovered tools.
- **Four readiness layers — never collapse them** (full model: `AGENTS.md` → Readiness model): **installed** (on disk) → **registered** (in MCP config) → **attached** (tools in your live session — only the agent sees this; a fresh register attaches only after a restart) → **ready** (can do work). For most engines attached ⇒ ready. For **`ghidra-mcp`** it does **not**: attached means only the bridge/launcher launched ("connected" in OpenCode), which auto-starts the headless Ghidra server on first use (no GUI or plugin). Report a headless-server/decompiler problem as exactly that (check `.mcp-tools/ghidra-headless.log`), never as "the MCP is missing".
- **Relay `doctor` verbatim.** `doctor` emits a per-capability `readiness` verdict (`state` + `blocker` + `fix`); relay its `blocker`/`fix` as written rather than guessing.
- **The preflight is a gate, not a warning** (`AGENTS.md` preflight). If an *engine* the task needs is missing/not attached, stop and report the blocker + fix first — don't silently start the parts that happen to work. A reduced CLI-only pass is offered as a user choice, never the default.
- **The KB is optional.** Its absence never blocks analysis and never gates anything. Mention it once as an add-on (`./install.sh`), then proceed without it.
- **No workarounds.** Never hand-roll a headless/`analyzeHeadless` workaround for a broken engine.

## Servers
| Server | Role | Registered at | Lifecycle owner |
| :--- | :--- | :--- | :--- |
| `jadx-headless` | Java/Smali engine (JAR under `<home>/.mcp-tools/`) | **user scope** (Claude `-s user`; OpenCode `mcp.servers`) | `manage_mcp.py install … --global` (driven by `install.sh`) |
| `ghidra-mcp` | Native engine — headless server JAR + Python bridge via `.mcp-tools/ghidra-mcp-serve.sh` | **user scope** | Built by `install.sh`; re-registered by `manage_mcp.py install ghidra-mcp --global`; Ghidra path via `set-ghidra` |
| `llm-re-wiki` | **Optional, read-only** knowledge base (machine-wide) | **user scope** | its **own** registrar `~/.llm-re-wiki/.kb/mcp/register.py` — we **delegate**, never duplicate |

## Workflow — just-in-time capability check (not upfront)
Check a capability's MCP only when a task reaches the branch that needs it (jadx for Java/Smali, `ghidra-mcp` for native `.so`, `llm-re-wiki` for KB queries). Cheapest first:
1. **Registry first (free).** If the capability's tools are already in your active registry (`load_apk`/`get_class_source` for jadx, the `ghidra-mcp` tools, `kb_search` for the KB), just use them.
2. **`doctor` only when they're absent.** Read its `readiness` block (one verdict per capability), relay the `blocker`/`fix` verbatim, and route by `state` (*Failure handling*). **You do not install mid-session.**

## Commands

### Preflight
```bash
python3 .claude/skills/mcp-lifecycle/manage_mcp.py doctor
```

### Engine install ops (what `install.sh` runs — on explicit request only)
- **`jadx-headless`:**
  ```bash
  python3 .claude/skills/mcp-lifecycle/manage_mcp.py install jadx-headless --global
  ```
- **Ghidra + the `ghidra-mcp` bridge:**
  ```bash
  python3 .claude/skills/mcp-lifecycle/manage_mcp.py set-ghidra </path/to/ghidra>     # existing install (validates its decompiler)
  python3 .claude/skills/mcp-lifecycle/manage_mcp.py download-ghidra                  # or: fetch the official zip (no macOS decompiler)
  python3 .claude/skills/mcp-lifecycle/manage_mcp.py build-ghidra-natives             # build the decompiler for this platform (JDK 21+, C++ compiler)
  # macOS alternative: brew install ghidra  →  set-ghidra "$(brew --prefix ghidra)/libexec"
  python3 .claude/skills/mcp-lifecycle/manage_mcp.py install ghidra-mcp --global      # re-registers the built headless launcher
  ```
  The launcher (`.mcp-tools/ghidra-mcp-serve.sh`) auto-starts the headless Ghidra server on first use (logs: `.mcp-tools/ghidra-headless.log`); no GUI or plugin is needed.
- **Verify:**
  ```bash
  python3 .claude/skills/mcp-lifecycle/manage_mcp.py test <jadx-headless|ghidra-mcp>
  ```

### List configured servers
```bash
python3 .claude/skills/mcp-lifecycle/manage_mcp.py list
```

### `llm-re-wiki` knowledge base (optional, read-only, delegated)
A separate, machine-wide, **read-only** MCP (`kb_search`, `kb_index`, `kb_read`, `kb_health`) — the agent only reads it. It's **optional**: `install.sh` offers it, and the user can skip it entirely. Ops go through its own registrar:
- **Status / detect:**
  ```bash
  python3 .claude/skills/mcp-lifecycle/manage_mcp.py wiki status --agent opencode
  python3 .claude/skills/mcp-lifecycle/manage_mcp.py wiki detect
  ```
- **Start-up test** — can the KB server actually run? (venv on Python 3.10+ with `mcp`, then an MCP handshake):
  ```bash
  python3 .claude/skills/mcp-lifecycle/manage_mcp.py wiki test
  ```
- **Register / unregister** (user scope; normally done by `install.sh` / `uninstall.sh --kb` — directly only on explicit request):
  ```bash
  python3 .claude/skills/mcp-lifecycle/manage_mcp.py wiki add --agent all
  python3 .claude/skills/mcp-lifecycle/manage_mcp.py wiki remove --agent all
  ```
If the KB isn't at `~/.llm-re-wiki`, these print the install instructions; `LLM_RE_WIKI_ROOT` points them elsewhere.

### Uninstall
Normally the user runs `./uninstall.sh` (menu: unregister engines and keep the home, or complete wipe). Low-level equivalent, on explicit request:
```bash
python3 .claude/skills/mcp-lifecycle/manage_mcp.py uninstall <jadx-headless|ghidra-mcp> --global          # config only
python3 .claude/skills/mcp-lifecycle/manage_mcp.py uninstall <jadx-headless|ghidra-mcp> --global --purge  # + delete binaries
```

## Failure handling — route by `doctor` `state`
- **`shadowed`** (`skills` only) → older user-level copies of these skills exist and the CLI may load them instead of this toolkit's. The user runs `python3 .claude/skills/mcp-lifecycle/manage_mcp.py archive-shadows` (moves them to a dated archive folder, deletes nothing), then restarts. Treat it as a blocker: stale skills lack the current decision points.
- **`not_installed`** → the user runs **`./install.sh`** (it prompts for Ghidra and the optional KB; `--ghidra <dir>` / `--kb-path <dir>` skip the prompts), then restarts.
- **`not_registered`** → the engine is present but not in MCP config; the user re-runs `./install.sh`, then restarts.
- **`needs_restart`** (installed+registered but not attached) → the user **restarts** (`/mcp` in Claude Code; `opencode -c`), then continue.
- **`backend_unverified` / live probe fails** (`ghidra-mcp` only) → the headless server launcher is installed/registered, but the server failed to respond. *This is not "the MCP is missing".* Inspect `.mcp-tools/ghidra-headless.log` (the launcher also tails it on startup timeout), or re-run `./install.sh --ghidra <dir>` if the build/version is mismatched. Confirm with a live `list_instances` / `check_tools` probe once attached (`native-analysis` §3).
- **`degraded`** (`ghidra-mcp` only) → Ghidra is present but `decompiler_present: false`, so it can't decompile here. The user builds its natives (`manage_mcp.py build-ghidra-natives`, JDK 21+ and a C++ compiler) or switches to a Ghidra distribution that ships this platform's native decompiler. Do **not** hand-roll a headless/`analyzeHeadless` workaround.
- **KB registered but `mcp_importable: false`** → its server can't start (old Python); it shows as "failed" in the agent. The user re-runs `./install.sh` (it rebuilds the KB venv on Python 3.10+ and only registers a server that starts). Proceed without the KB meanwhile — it's optional.
- **KB state `empty`** → registered and its server starts, but it holds 0 articles. Surface it once as a provisioning gap (re-populate the checkout, or `./install.sh --kb-path <populated-dir>`), then proceed KB-less.
