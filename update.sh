#!/usr/bin/env bash
# ==============================================================================
# ANDROID-RE-AGENT — Idempotent Update
# Refreshes the installed toolkit, re-syncs the global agent/skills, re-registers
# the MCP engines (user scope), and re-runs the health check. Preserves your
# Ghidra path, APK notes, and KB. (Consistent with the LLM-RE-WIKI lifecycle.)
# ==============================================================================

set -e

if [ -t 1 ]; then
    BOLD="\033[1m"; GREEN="\033[0;32m"; YELLOW="\033[0;33m"; RED="\033[0;31m"; CYAN="\033[0;36m"; DIM="\033[2m"; RESET="\033[0m"
else BOLD=""; GREEN=""; YELLOW=""; RED=""; CYAN=""; DIM=""; RESET=""; fi

PY="$(command -v python3 || command -v python || true)"

step() { printf "\n%b==> %s%b\n" "$BOLD" "$1" "$RESET"; }
ok()   { printf "  %b[✓]%b %s\n" "$GREEN" "$RESET" "$1"; }
warn() { printf "  %b[!]%b %s\n" "$YELLOW" "$RESET" "$1"; }
info() { printf "  %b[-]%b %s\n" "$DIM" "$RESET" "$1"; }

# User policy edits live in hitl-policy.local.yaml so shipped policy fixes always arrive.
# stash: before new code lands, back up an edited hitl-policy.yaml and restore the shipped one.
# apply: once the new code is there, carry the edits into hitl-policy.local.yaml.
POLICY_OLD=""; POLICY_BASE=""
policy_stash() {  # home, [fallback base when the home has no git history]
    local h="$1" base
    [ -f "$h/hitl-policy.yaml" ] || return 0
    base="$(mktemp)"
    git -C "$h" show HEAD:hitl-policy.yaml > "$base" 2>/dev/null || { [ -n "${2:-}" ] && cp "$2" "$base"; } || { rm -f "$base"; return 0; }
    if ! cmp -s "$base" "$h/hitl-policy.yaml"; then
        POLICY_OLD="$h/hitl-policy.yaml.user-$(date +%Y%m%d-%H%M%S)"; POLICY_BASE="$base"
        cp "$h/hitl-policy.yaml" "$POLICY_OLD" && cp "$base" "$h/hitl-policy.yaml"
    else rm -f "$base"; fi
}
policy_apply() {
    [ -n "$POLICY_OLD" ] || return 0
    local out
    if out="$("$PY" "$1/guard/policy.py" migrate --old "$POLICY_OLD" --base "$POLICY_BASE" --root "$1" 2>&1)"; then
        ok "Policy edits carried into hitl-policy.local.yaml: $(echo "$out" | tr '\n' ' ')"
    else warn "Could not carry your policy edits over: $out"; fi
    info "Your previous policy file is saved at $POLICY_OLD"
    rm -f "$POLICY_BASE"; POLICY_OLD=""
}

resolve_home() {
    [ -n "${ANDRE_HOME:-}" ] && { echo "$ANDRE_HOME"; return; }
    local sd; sd="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
    if [ -f "$sd/AGENTS.md" ] && [ -d "$sd/.claude/skills" ]; then echo "$sd"; return; fi
    [ -d "$HOME/.android-re-agent" ] && { echo "$HOME/.android-re-agent"; return; }
    echo ""
}

HOME_DIR="$(resolve_home)"
[ -n "$PY" ] || { printf "%b[X] python3 not found.%b\n" "$RED" "$RESET"; exit 1; }
[ -n "$HOME_DIR" ] && [ -d "$HOME_DIR" ] || { printf "%b[X] Install not found. Run install.sh first.%b\n" "$RED" "$RESET"; exit 1; }
export ANDRE_HOME="$HOME_DIR"
MGR="$HOME_DIR/.claude/skills/mcp-lifecycle/manage_mcp.py"

printf "%b%b=== ANDROID-RE-AGENT Update ===%b\n" "$BOLD" "$CYAN" "$RESET"
printf "Toolkit home: %b%s%b\n" "$CYAN" "$HOME_DIR" "$RESET"

# 1. Pull new code if the home is a git clone (future-friendly); else advise -
step "Refreshing toolkit code"
if [ -d "$HOME_DIR/.git" ]; then
    policy_stash "$HOME_DIR"
    git -C "$HOME_DIR" pull --ff-only && ok "Fast-forwarded." || warn "Could not fast-forward; reconcile with git by hand."
    policy_apply "$HOME_DIR"
else
    info "Home is a copy, not a git clone — to pull new toolkit code, re-run install.sh from the latest repo checkout."
fi

SHADOWS="$("$PY" "$MGR" shadows 2>/dev/null)" || true
if [ -n "$SHADOWS" ]; then
    warn "Older copies of these skills may load instead of the updated ones:"
    printf '%s\n' "$SHADOWS" | sed 's/^/        /'
    info "To move them aside (nothing is deleted): $PY $MGR archive-shadows"
fi

# 2. Re-register engines (idempotent, user scope) ----------------------------
step "Re-registering MCP engines (user scope)"
"$PY" "$MGR" install jadx-headless --global || warn "jadx-headless refresh reported an error."
BRIDGE_VENV="$HOME_DIR/.mcp-tools/ghidra-mcp-bridge/.venv"
if [ -f "$HOME_DIR/.mcp-tools/venv.conf" ]; then
    CONF_BV="$(sed -n 's/^GHIDRA_BRIDGE_VENV=//p' "$HOME_DIR/.mcp-tools/venv.conf" | head -1)"
    [ -n "$CONF_BV" ] && BRIDGE_VENV="$CONF_BV"
fi
if [ -x "$HOME_DIR/.mcp-tools/ghidra-mcp-serve.sh" ] && [ -f "$BRIDGE_VENV/bin/bridge-mcp-ghidra" ] && ls "$HOME_DIR/.mcp-tools/ghidra-mcp"/target/GhidraMCP-*.jar >/dev/null 2>&1; then
    "$PY" "$MGR" install ghidra-mcp --global || warn "ghidra-mcp refresh reported an error."
else
    info "ghidra-mcp headless server not built yet — run: $HOME_DIR/install.sh --ghidra <dir>"
fi

# 3. Health check ------------------------------------------------------------
step "Health check (doctor)"
"$PY" "$MGR" doctor || true

printf "\n%b%b[✓] Update complete.%b Restart your agent so changes attach (opencode -c / /mcp).\n" "$GREEN" "$BOLD" "$RESET"
printf "Your Ghidra install, APK notes, and KB are untouched.\n\n"
