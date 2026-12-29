#!/usr/bin/env bash
# ==============================================================================
# ANDROID-RE-AGENT — Safe Uninstaller (macOS / Linux, bash 3.2+)
# Removes what install.sh set up (user-scope MCP engine registrations, and optionally
# the toolkit home). Respects venv.conf so user-owned/reused venvs are NEVER blindly
# deleted, and asks explicit permission before every destructive or process action.
#
# Flags: --home <dir>  --purge  --kb  --apkid  --solvers
# ==============================================================================

set -e

if [ -t 1 ]; then
    BOLD="\033[1m"; GREEN="\033[0;32m"; YELLOW="\033[0;33m"; RED="\033[0;31m"; CYAN="\033[0;36m"; DIM="\033[2m"; RESET="\033[0m"
else BOLD=""; GREEN=""; YELLOW=""; RED=""; CYAN=""; DIM=""; RESET=""; fi

PY="$(command -v python3 || command -v python || true)"
ARG_HOME=""; ARG_PURGE=0; ARG_KB=0; ARG_APKID=0; ARG_SOLVERS=0; ARG_CHOICE=""

ok()   { printf "  %b[✓]%b %s\n" "$GREEN" "$RESET" "$1"; }
warn() { printf "  %b[!]%b %s\n" "$YELLOW" "$RESET" "$1"; }
info() { printf "  %b[-]%b %s\n" "$DIM" "$RESET" "$1"; }

prompt_input() {
    local a=""
    if [ -t 0 ]; then read -r -p "$1" a || true
    elif [ -e /dev/tty ]; then read -r -p "$1" a < /dev/tty || true
    else a="$2"; fi
    echo "${a:-$2}"
}

have_tty() { [ -t 0 ] || [ -e /dev/tty ]; }

conf_get() {  # file key
    [ -f "$1" ] || { echo ""; return; }
    sed -n "s/^${2}=//p" "$1" | head -1 | sed -e 's/^["'\'']//' -e 's/["'\'']$//'
}

kb_root() {
    local c
    for c in "${LLM_RE_WIKI_ROOT:-}" "$HOME/.llm-re-wiki" "$HOME/llm-re-wiki"; do
        [ -n "$c" ] && [ -d "$c/.kb" ] && { echo "$c"; return; }
    done
    echo ""
}

while [ $# -gt 0 ]; do
    case "$1" in
        --home) ARG_HOME="$2"; shift 2 ;;
        --purge) ARG_PURGE=1; ARG_CHOICE=2; shift ;;
        --kb) ARG_KB=1; shift ;;
        --apkid) ARG_APKID=1; shift ;;
        --solvers) ARG_SOLVERS=1; shift ;;
        -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
        *) warn "unknown option: $1"; exit 2 ;;
    esac
done
[ -n "$PY" ] || { printf "%b[X] python3 not found.%b\n" "$RED" "$RESET"; exit 1; }

HOME_DIR="${ARG_HOME:-${ANDRE_HOME:-$HOME/.android-re-agent}}"
HOME_DIR="$("$PY" -c "import os,sys;print(os.path.abspath(os.path.expanduser(sys.argv[1])))" "$HOME_DIR")"
export ANDRE_HOME="$HOME_DIR"
MGR="$HOME_DIR/.claude/skills/mcp-lifecycle/manage_mcp.py"
VENV_CONF="$HOME_DIR/.mcp-tools/venv.conf"

# Load persisted venv locations + ownership flags (1 = created by install.sh, 0 = reused/external)
BRIDGE_VENV="$(conf_get "$VENV_CONF" GHIDRA_BRIDGE_VENV)"
BRIDGE_VENV_OWNED="$(conf_get "$VENV_CONF" GHIDRA_BRIDGE_VENV_OWNED)"
TOOLS_VENV="$(conf_get "$VENV_CONF" TOOLS_VENV)"
TOOLS_VENV_OWNED="$(conf_get "$VENV_CONF" TOOLS_VENV_OWNED)"
KB_VENV="$(conf_get "$VENV_CONF" KB_VENV)"
KB_VENV_OWNED="$(conf_get "$VENV_CONF" KB_VENV_OWNED)"

printf "%b%b=== ANDROID-RE-AGENT Safe Uninstaller ===%b\n\n" "$BOLD" "$RED" "$RESET"
printf "Toolkit home: %b%s%b\n" "$CYAN" "$HOME_DIR" "$RESET"
if [ ! -d "$HOME_DIR" ]; then
    warn "Toolkit home does not exist at $HOME_DIR."
    if have_tty && [ "$ARG_PURGE" -eq 0 ]; then
        case "$(prompt_input "Still unregister global MCP entries (jadx-headless, ghidra-mcp, unidbg-mcp)? [y/N]: " "N")" in
            y|Y|yes|YES) ;;
            *) echo "Cancelled."; exit 0 ;;
        esac
    fi
fi
echo ""

if [ -z "$ARG_CHOICE" ]; then
    echo "Choose an option:"
    echo "  1) Unregister MCP engines  (keep the toolkit home; asks before removing cached binaries/venvs)"
    echo "  2) Complete wipe  (also delete the toolkit home $HOME_DIR)"
    echo "  3) Cancel"
    echo ""
    ARG_CHOICE="$(prompt_input "Enter choice [1-3, default: 3]: " "3")"
fi
case "$ARG_CHOICE" in 1|2) ;; *) echo "Cancelled."; exit 0 ;; esac
[ "$ARG_CHOICE" = "2" ] && ARG_PURGE=1

REMOVED=(); FAILED=(); KEPT=()

# 1. Unregister engines (user scope) -----------------------------------------
printf "\n%b==> Unregistering MCP engines (user scope)%b\n" "$BOLD" "$RESET"
if [ -f "$MGR" ]; then
    for srv in jadx-headless ghidra-mcp unidbg-mcp; do
        args=(uninstall "$srv" --global)
        # In full-wipe mode (choice 2 / --purge) do NOT delete engine files here — the toolkit-home
        # removal below only runs after the user types DELETE, so files stay until that confirmation.
        # Only purge engine files in keep-home mode, where there is no later home wipe to cover them.
        [ "$ARG_PURGE" -eq 1 ] && [ "$ARG_CHOICE" != "2" ] && args+=(--purge)
        if "$PY" "$MGR" "${args[@]}"; then
            ok "$srv unregistered"
            REMOVED+=("mcp:$srv")
        else
            warn "$srv unregister reported an error"
            FAILED+=("mcp:$srv")
        fi
    done

    # In keep-home mode, explicitly ask about cached binaries & installer-created venvs.
    if [ "$ARG_PURGE" -eq 0 ] && have_tty; then
        case "$(prompt_input "Remove cached .mcp-tools/ binaries & auto-generated debug keystore? [y/N]: " "N")" in
            y|Y|yes|YES)
                for p in "$HOME_DIR/.mcp-tools/jadx-headless" "$HOME_DIR/.mcp-tools/ghidra-mcp" \
                         "$HOME_DIR/.mcp-tools/ghidra-mcp-serve.sh" "$HOME_DIR/.mcp-tools/unidbg" \
                         "$HOME_DIR/.mcp-tools/ghidra-headless.log" "$HOME_DIR/.mcp-tools/ghidra.conf" \
                         "$HOME_DIR/.keystore/debug.keystore"; do
                    [ -e "$p" ] && rm -rf "$p" && info "removed $p" && REMOVED+=("$p")
                done
                if [ -n "$BRIDGE_VENV" ] && [ "$BRIDGE_VENV_OWNED" = "1" ] && [ -e "$BRIDGE_VENV" ]; then
                    case "$(prompt_input "Delete installer-created bridge venv $BRIDGE_VENV? [y/N]: " "N")" in
                        y|Y|yes|YES) rm -rf "$BRIDGE_VENV" && info "removed $BRIDGE_VENV" && REMOVED+=("$BRIDGE_VENV") ;;
                        *) KEPT+=("$BRIDGE_VENV") ;;
                    esac
                elif [ -z "$BRIDGE_VENV" ] && [ -d "$HOME_DIR/.mcp-tools/ghidra-mcp-bridge" ]; then
                    rm -rf "$HOME_DIR/.mcp-tools/ghidra-mcp-bridge" && info "removed ghidra-mcp-bridge" && REMOVED+=("$HOME_DIR/.mcp-tools/ghidra-mcp-bridge")
                fi
                ;;
            *)
                info "Kept cached .mcp-tools/ artifacts and .keystore/."
                KEPT+=("cached .mcp-tools/")
                ;;
        esac
    fi
else
    warn "manage_mcp.py not found under $HOME_DIR — using CLI fallback."
    for srv in jadx-headless ghidra-mcp unidbg-mcp; do
        command -v claude   >/dev/null 2>&1 && { claude mcp remove -s user "$srv" >/dev/null 2>&1 || true; }
        command -v opencode >/dev/null 2>&1 && { opencode mcp remove "$srv" >/dev/null 2>&1 || true; }
        REMOVED+=("mcp-fallback:$srv")
    done
    if [ "$ARG_PURGE" -eq 1 ] && [ "$ARG_CHOICE" != "2" ]; then  # choice 2 defers to the confirmed home wipe
        for p in "$HOME_DIR/.mcp-tools/jadx-headless" "$HOME_DIR/.mcp-tools/ghidra-mcp" \
                 "$HOME_DIR/.mcp-tools/ghidra-mcp-serve.sh" "$HOME_DIR/.mcp-tools/unidbg" \
                 "$HOME_DIR/.mcp-tools/ghidra-headless.log" "$HOME_DIR/.mcp-tools/ghidra.conf"; do
            [ -e "$p" ] && rm -rf "$p" && info "removed $(basename "$p")" && REMOVED+=("$p")
        done
        if [ -n "$BRIDGE_VENV" ] && [ "$BRIDGE_VENV_OWNED" = "1" ] && [ -e "$BRIDGE_VENV" ]; then
            rm -rf "$BRIDGE_VENV" && info "removed $BRIDGE_VENV" && REMOVED+=("$BRIDGE_VENV")
        fi
    fi
fi

# Handle reused/external bridge venv safely (NEVER delete it; optionally uninstall package)
if [ -n "$BRIDGE_VENV" ] && [ "$BRIDGE_VENV_OWNED" != "1" ] && [ -x "$BRIDGE_VENV/bin/python" ]; then
    info "Bridge venv $BRIDGE_VENV was reused (not created by install.sh) — directory will NOT be deleted."
    KEPT+=("reused-venv:$BRIDGE_VENV")
    if have_tty && "$BRIDGE_VENV/bin/python" -m pip show ghidra-mcp >/dev/null 2>&1; then
        case "$(prompt_input "Uninstall 'ghidra-mcp' package from reused venv $BRIDGE_VENV? [y/N]: " "N")" in
            y|Y|yes|YES) "$BRIDGE_VENV/bin/python" -m pip uninstall -y ghidra-mcp && REMOVED+=("pip:ghidra-mcp@$BRIDGE_VENV") || FAILED+=("pip:ghidra-mcp@$BRIDGE_VENV") ;;
            *) KEPT+=("pip:ghidra-mcp@$BRIDGE_VENV") ;;
        esac
    fi
fi

# 1b. Stop the running headless Ghidra MCP server (ask first interactively) ---
printf "\n%b==> ghidra-mcp headless server%b\n" "$BOLD" "$RESET"
if command -v pgrep >/dev/null 2>&1 && pgrep -f '[c]om.xebyte.headless.GhidraMCPHeadlessServer' >/dev/null 2>&1; then
    STOP_SRV=1
    if have_tty && [ "$ARG_PURGE" -eq 0 ]; then
        case "$(prompt_input "Stop the running headless Ghidra MCP server? [Y/n]: " "Y")" in
            n|N|no|NO) STOP_SRV=0; info "Left headless Ghidra server running."; KEPT+=("running headless ghidra server") ;;
        esac
    fi
    if [ "$STOP_SRV" -eq 1 ]; then
        pkill -f '[c]om.xebyte.headless.GhidraMCPHeadlessServer' 2>/dev/null || true
        i=0; while [ "$i" -lt 5 ]; do pgrep -f '[c]om.xebyte.headless.GhidraMCPHeadlessServer' >/dev/null 2>&1 || break; sleep 1; i=$((i+1)); done
        if pgrep -f '[c]om.xebyte.headless.GhidraMCPHeadlessServer' >/dev/null 2>&1; then
            if have_tty; then
                case "$(prompt_input "Server still running — force kill (SIGKILL)? [y/N]: " "N")" in
                    y|Y|yes|YES) pkill -9 -f '[c]om.xebyte.headless.GhidraMCPHeadlessServer' 2>/dev/null || true; ok "Force-stopped headless Ghidra server."; REMOVED+=("running headless ghidra server") ;;
                    *) warn "Server still running."; KEPT+=("running headless ghidra server") ;;
                esac
            else
                warn "Server still running after SIGTERM."
                FAILED+=("stop headless ghidra server")
            fi
        else
            ok "Stopped the running headless Ghidra server."
            REMOVED+=("running headless ghidra server")
        fi
    fi
else
    info "No headless Ghidra server running."
fi

# 2. llm-re-wiki knowledge base (optional, separate) -------------------------
KB_DIR="$(kb_root)"
KB_REG=0
grep -rqs "llm-re-wiki" "${XDG_CONFIG_HOME:-$HOME/.config}/opencode/opencode.json" "$HOME/.claude.json" "$HOME_DIR/.mcp.json" "$HOME_DIR/opencode.json" 2>/dev/null && KB_REG=1
KB_ACTION="none"

if [ "$ARG_KB" -eq 1 ]; then
    KB_ACTION="unregister"
elif have_tty && { [ -n "$KB_DIR" ] || [ "$KB_REG" -eq 1 ]; }; then
    printf "\n%b==> llm-re-wiki knowledge base (optional, separate)%b\n" "$BOLD" "$RESET"
    [ -n "$KB_DIR" ] && echo "    Installed at: $KB_DIR"
    echo "  [u] Unregister it from your agents (keep the KB and its notes)"
    [ -n "$KB_DIR" ] && echo "  [f] Run its own uninstaller at $KB_DIR (offers to back up your notes first)"
    echo "  [l] Leave it as is"
    case "$(prompt_input "Choice [u/f/l, default l]: " "l")" in
        u|U) KB_ACTION="unregister" ;;
        f|F) [ -n "$KB_DIR" ] && KB_ACTION="full" || KB_ACTION="unregister" ;;
        *)   info "Left llm-re-wiki as is."; KEPT+=("llm-re-wiki") ;;
    esac
fi

if [ "$KB_ACTION" = "unregister" ] || [ "$KB_ACTION" = "full" ]; then
    if [ -f "$MGR" ]; then
        if "$PY" "$MGR" wiki remove --agent all >/dev/null 2>&1; then
            ok "llm-re-wiki unregistered from your agents"
            REMOVED+=("mcp:llm-re-wiki")
        else
            warn "KB unregister reported an error (it may not have been registered)."
            FAILED+=("mcp:llm-re-wiki")
        fi
    else
        warn "manage_mcp.py not found — skipping KB unregister."
        FAILED+=("mcp:llm-re-wiki")
    fi
fi
if [ "$KB_ACTION" = "full" ]; then
    if [ -x "$KB_DIR/uninstall.sh" ]; then
        printf "\n%b==> Running the llm-re-wiki uninstaller (%s)%b\n" "$BOLD" "$KB_DIR" "$RESET"
        if ( cd "$KB_DIR" && ./uninstall.sh ); then
            KB_REMOVED=1
            REMOVED+=("kb:$KB_DIR")
        else
            warn "The llm-re-wiki uninstaller exited with an error."
            FAILED+=("kb:$KB_DIR")
        fi
    else
        warn "No uninstaller at $KB_DIR/uninstall.sh — remove the KB folder yourself if you want it gone."
        FAILED+=("kb:$KB_DIR")
    fi
fi
[ -n "$KB_VENV" ] && [ "$KB_VENV_OWNED" != "1" ] && info "Reused KB venv $KB_VENV was left untouched."

# 3. Optional Python RE tools (respects TOOLS_VENV from venv.conf + system PY)
TOOLS_PY="$PY"
[ -n "$TOOLS_VENV" ] && [ -x "$TOOLS_VENV/bin/python" ] && TOOLS_PY="$TOOLS_VENV/bin/python"
detect_pip() { "$1" -m pip show "$2" >/dev/null 2>&1; }

if [ -n "$TOOLS_VENV" ] && [ "$TOOLS_VENV_OWNED" = "1" ] && [ -d "$TOOLS_VENV" ] && have_tty; then
    case "$(prompt_input "Delete installer-created optional tools venv $TOOLS_VENV (unicorn, z3-solver, apkid)? [y/N]: " "N")" in
        y|Y|yes|YES) rm -rf "$TOOLS_VENV" && ok "removed $TOOLS_VENV" && REMOVED+=("$TOOLS_VENV") ;;
        *) KEPT+=("$TOOLS_VENV") ;;
    esac
else
    if [ "$ARG_APKID" -eq 1 ]; then
        printf "\n%b==> Removing APKiD%b\n" "$BOLD" "$RESET"
        "$TOOLS_PY" -m pip uninstall -y apkid && REMOVED+=("pip:apkid") || { warn "APKiD not pip-installed in $TOOLS_PY."; FAILED+=("pip:apkid"); }
    elif have_tty && detect_pip "$TOOLS_PY" apkid; then
        case "$(prompt_input "Optional tool 'apkid' found in $TOOLS_PY — pip uninstall it? [y/N]: " "N")" in
            y|Y|yes|YES) "$TOOLS_PY" -m pip uninstall -y apkid && REMOVED+=("pip:apkid") || FAILED+=("pip:apkid") ;;
            *) KEPT+=("pip:apkid") ;;
        esac
    fi
    if [ "$ARG_SOLVERS" -eq 1 ]; then
        printf "\n%b==> Removing native solvers%b\n" "$BOLD" "$RESET"
        "$TOOLS_PY" -m pip uninstall -y unicorn z3-solver && REMOVED+=("pip:unicorn/z3-solver") || { warn "solvers not pip-installed in $TOOLS_PY."; FAILED+=("pip:unicorn/z3-solver"); }
    elif have_tty && { detect_pip "$TOOLS_PY" unicorn || detect_pip "$TOOLS_PY" z3-solver; }; then
        case "$(prompt_input "Optional solver(s) (unicorn / z3-solver) found in $TOOLS_PY — pip uninstall them? [y/N]: " "N")" in
            y|Y|yes|YES) "$TOOLS_PY" -m pip uninstall -y unicorn z3-solver && REMOVED+=("pip:unicorn/z3-solver") || FAILED+=("pip:unicorn/z3-solver") ;;
            *) KEPT+=("pip:unicorn/z3-solver") ;;
        esac
    fi
fi

# 4. Complete wipe -----------------------------------------------------------
if [ "$ARG_PURGE" -eq 1 ] && [ -d "$HOME_DIR" ]; then
    if [ -d "$HOME_DIR/.keystore" ] && [ "$(ls -A "$HOME_DIR/.keystore" 2>/dev/null | grep -v '^debug\.keystore$' || true)" != "" ]; then
        warn "Custom files detected in $HOME_DIR/.keystore/!"
        if have_tty; then
            case "$(prompt_input "Are you sure you want to delete custom files in .keystore/? [y/N]: " "N")" in
                y|Y|yes|YES) ;;
                *) warn "Aborting toolkit home wipe to preserve custom keystore files."; ARG_PURGE=0; KEPT+=("$HOME_DIR") ;;
            esac
        fi
    fi
    if [ "$ARG_PURGE" -eq 1 ] && [ "$ARG_CHOICE" = "2" ] && have_tty; then
        echo ""
        echo "Will DELETE: $HOME_DIR (toolkit, .mcp-tools/, .keystore/, logs, ghidra.conf, venv.conf, backups, local configs)"
        echo "Will KEEP:   your Ghidra install, APK files, *_analysis/ workspaces, JDK / Android SDK, any reused external venvs"
        CONFIRM="$(prompt_input "Type DELETE to remove $HOME_DIR: " "")"
        [ "$CONFIRM" = "DELETE" ] || { warn "Not confirmed — toolkit home kept."; ARG_PURGE=0; KEPT+=("$HOME_DIR"); }
    fi
    if [ "$ARG_PURGE" -eq 1 ]; then
        printf "\n%b==> Deleting toolkit home%b\n" "$BOLD" "$RESET"
        if rm -rf "$HOME_DIR"; then
            ok "removed $HOME_DIR"
            REMOVED+=("$HOME_DIR")
        else
            warn "failed to remove $HOME_DIR"
            FAILED+=("$HOME_DIR")
        fi
    fi
fi

KB_NOTE="and the llm-re-wiki vault."
[ "${KB_REMOVED:-0}" -eq 1 ] && KB_NOTE="(the llm-re-wiki KB was removed by its own uninstaller, which backs up notes first)."
cat <<EONOTE

$(printf "%b%b[✓] Uninstall finished.%b" "$GREEN" "$BOLD" "$RESET")
  Removed: ${REMOVED[*]:-none}
  Kept:    ${KEPT[*]:-none}
  Failed:  ${FAILED[*]:-none}
Left untouched (yours): your Ghidra install, APK files, per-target notes.md /
*_analysis dirs, your JDK / Android SDK, any reused external venvs, $KB_NOTE
Restart your agent so the unregistered servers drop:  opencode -c  /  /mcp
EONOTE
