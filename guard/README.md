# Enforcement layer

Human-in-the-loop here has two parts:

1. **Host permission rules — the hard floor.** Declared in
   [`.claude/settings.json`](../.claude/settings.json) (Claude Code) and
   [`.opencode/opencode.jsonc`](../.opencode/opencode.jsonc) (OpenCode). They
   **deny** out-of-scope or dangerous commands (device/emulator/Frida, hand
   signing with `jarsigner`/`apksigner sign`/`zipalign`) and **ask** before
   network access, deletion, and Ghidra script/delete MCP tools. The host
   enforces these; the agent cannot talk its way past a `deny`.
2. **`policy.py` + the skills' decision points — the reasoning gates.** The
   things a permission rule can't express without false positives — a workspace
   already exists, consent for an ad-hoc script, a losing approach that needs
   the user to redirect — stay in [`../hitl-policy.yaml`](../hitl-policy.yaml)
   and the skills. `policy.py` is the stdlib reader for that file (used by the
   installer and the tests); it applies `hitl-policy.local.yaml` overrides and
   never lets one loosen a locked decision.

Rule changes are validated offline by [`../tests/run.sh`](../tests/run.sh),
which replays each host's documented matcher against a command table so a typo
in a rule is caught before it ships.

There is deliberately **no custom tool-call interceptor** (no shell-command
parser, no plugin): the hosts' own permission systems do the blocking, which is
simpler and something they maintain.
