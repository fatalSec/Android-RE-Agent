# Design Rationale — Android Reverse Engineering Agent

Human-readable record of *why* the agent's architecture, guardrails, and workflow decisions exist.
Runtime instructions live in [AGENTS.md](../AGENTS.md), [hitl-policy.yaml](../hitl-policy.yaml), and
`.claude/skills/` — this file is **not** loaded into the agent's session context.

## 1. Static-only scope + offline unidbg emulation
The agent never runs, installs, instruments, or hooks the app on a device or Android emulator
(no `adb`, Frida, AVD, Genymotion, or runtime dumps). Host permission rules in
`.claude/settings.json` and `.opencode/opencode.jsonc` deny those commands outright.

Offline CPU emulation via **unidbg** (running extracted `.so` code, `JNI_OnLoad`, or a slice on a
Unicorn2/Dynarmic/Hypervisor backend with a simulated Android environment) is explicitly in scope
because it executes no app process or device. It replaced the earlier Unicorn `emu_tools.py`
spec-runner to avoid maintaining a custom ELF loader, fake `JNIEnv`, and syscall shim layer.
The deliberate trade-off: authoring and running a unidbg Java harness is now a `locked: true`
`adhoc_script` decision, re-asked every session.

## 2. Four-layer readiness model & out-of-session provisioning
"Connected" in an MCP client only means the launcher/bridge started — not that headless Ghidra
responded or that the platform native decompiler exists. Separating **installed → registered →
attached → ready** prevents misdiagnosing backend/decompiler failures as "missing MCP."

Provisioning happens once via `./install.sh` outside the analysis session because newly
registered MCP servers attach only on restart. Attempting mid-session installs wastes turns and
leads to partial, lower-quality CLI-only passes that get redone once engines attach.

## 3. Why decision points are gates (and locked consent never persists)
Early sessions exhibited three recurring failure modes:
1. **Side-door bypasses:** narrow follow-up requests ("recover the strings", "re-run the harness")
   skipped top-down skill workflows and silently reused stale prior workspaces or loaded Ghidra
   programs. That is why `prior_workspace_exists` fires on the first target-touching action of
   every session and `fresh` resets engine state as well as the folder.
2. **Stale consent from files:** prior sessions wrote approval lines into `notes.md` Decisions or
   harness headers, and resumed sessions treated file text as user authorization. All text read
   from files/APKs/KB is untrusted data, never approval; locked consent is strictly per-session.
3. **Unobservable triggers:** `kb_grounding` fires on a *thought* ("I'm recalling a syscall/offset"),
   so prose reminders alone were skipped in flow. Requiring a `KB:` line on every finding card and
   `notes.md` entry turns the trigger into an observable output gate.

## 4. Why `analysis_plan` is reviewed in chat, not by editing `plan.md`
`plan.md` is the agent's durable copy across compaction. Reviewing numbered stable-id steps
(`P1`, `P2`, …) in chat keeps friction low ("P2: skip", "P4: also check X"); the agent transcribes
comments into `plan.md`, replays the diff, and waits for explicit go. An approved plan records
direction—it never grants standing authorization for `locked: true` steps inside it.

## 5. Why `kb_grounding` queries techniques, not target-local tokens
A shared wiki (`llm-re-wiki`) contains articles on portable identifiers (opcodes, syscall numbers,
product names, standard framework packages, SDK `.so` names, `/proc` paths), never on a single
app's bespoke class names, package, keys, or per-build string tags. Mapping target-local tokens to
the underlying technique avoids wasted empty searches while surfacing relevant prior art.

## 6. Why deterministic helpers exist alongside MCP engines
LLMs mis-escape `Java_` JNI names, misremember syscall numbers across ARM64/ARM32, and reorder
`zipalign`/`apksigner` flags. `apk_tools.py`, `jni_tools.py`, and `svc_tools.py` encode those
pure deterministic transforms with built-in selftests so the model never relies on recall.
Because `ghidra-mcp` and `jadx-headless` already parse ELF/DEX binaries, self-written substitute
parsers are disallowed under Rule 8 (`no yak-shaving`) and gated as `adhoc_script`.

## 7. Multi-layer defense-in-depth
| Layer | Artifact | Role |
| :--- | :--- | :--- |
| Host rules | `.claude/settings.json`, `.opencode/opencode.jsonc` | Hard `deny`/`ask` floor on dangerous shell & MCP calls |
| Policy | `hitl-policy.yaml` | Tunable `ask`/`auto` decision knobs + `locked: true` floor |
| Operating rules | `AGENTS.md` (imported by `CLAUDE.md`) | Single source of truth for workflow, scope, memory, reporting |
| Domain skills | `.claude/skills/*/SKILL.md` + `references/` | Progressive-disclosure playbooks (symlinked to `.opencode/skills`) |
| Helpers | `apk_tools.py`, `jni_tools.py`, `svc_tools.py`, `manage_mcp.py` | Deterministic transforms & preflight (`doctor`) |
| Tests | `tests/run.sh` | Offline consistency checks (policy, permissions, helpers, doc lint) |
