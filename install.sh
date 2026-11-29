#!/usr/bin/env bash
# ==============================================================================
# ANDROID-RE-AGENT — One-Line Installer & Bootstrapper
# Installs the agent toolkit to a home dir and registers the MCP engines at user
# scope. Run the agent by opening your CLI inside the home dir (cd <home> && opencode).
# (Conventions consistent with the LLM-RE-WIKI installer.)
#
#   curl -fsSL https://raw.githubusercontent.com/fatalSec/Android-RE-Agent/main/install.sh | bash
# ==============================================================================

set -e

if [ -t 1 ]; then
    BOLD="\033[1m"; GREEN="\033[0;32m"; BLUE="\033[0;34m"; YELLOW="\033[0;33m"
    RED="\033[0;31m"; CYAN="\033[0;36m"; DIM="\033[2m"; RESET="\033[0m"
else BOLD=""; GREEN=""; BLUE=""; YELLOW=""; RED=""; CYAN=""; DIM=""; RESET=""; fi

REPO_URL="${ANDRE_REPO:-https://github.com/fatalSec/Android-RE-Agent.git}"
SRC="$(cd -P "$(dirname "${BASH_SOURCE[0]:-$0}")" >/dev/null 2>&1 && pwd 2>/dev/null || echo "")"
PY="$(command -v python3 || command -v python || true)"
DEFAULT_DIR="${ANDRE_HOME:-$HOME/.android-re-agent}"
ARG_DIR=""; ARG_GHIDRA="${GHIDRA_INSTALL_DIR:-}"; KB_PATH=""; ARG_YES=0

step() { printf "\n%b==> %s%b\n" "$BOLD" "$1" "$RESET"; }
ok()   { printf "  %b[✓]%b %s\n" "$GREEN" "$RESET" "$1"; }
warn() { printf "  %b[!]%b %s\n" "$YELLOW" "$RESET" "$1"; }
err()  { printf "%b[X] %s%b\n" "$RED" "$1" "$RESET" >&2; }
info() { printf "  %b[-]%b %s\n" "$DIM" "$RESET" "$1"; }

prompt_user() {  # prompt, default — reads /dev/tty when piped (curl | bash)
    local a=""
    if [ -t 0 ]; then read -r -p "$1" a
    elif [ -e /dev/tty ]; then read -r -p "$1" a < /dev/tty
    else a="$2"; fi
    echo "${a:-$2}"
}

find_py310() {
    local p c v
    for p in python3.13 python3.12 python3.11 python3.10 python3; do
        c="$(command -v "$p" 2>/dev/null)" || continue
        v="$("$c" -c 'import sys;print(1 if sys.version_info[:2]>=(3,10) else 0)' 2>/dev/null)"
        [ "$v" = "1" ] && { echo "$c"; return; }
    done
    echo ""
}

show_banner() {
    printf "%b%b" "$CYAN" "$BOLD"
    cat << "EOF"
   _           _         _    ___   ___     _                 _
  /_\  _ _  __| |_ _ ___(_)__| | | / _ \   /_\  __ _ ___ _ _| |_
 / _ \| ' \/ _` | '_/ _ \ / _` |__| (_) | / _ \/ _` / -_) ' \  _|
/_/ \_\_||_\__,_|_| \___/_\__,_|   \___/ /_/ \_\__, \___|_||_\__|
                                               |___/
EOF
    printf "%b" "$RESET"
    echo "  Android Reverse Engineering Agent — Installer"
    echo ""
}

show_help() {
    cat << EOF
ANDROID-RE-AGENT Installer

Usage: ./install.sh [options]
   or: curl -fsSL https://raw.githubusercontent.com/fatalSec/Android-RE-Agent/main/install.sh | bash -s -- [options]

Options:
  --dir <path>     Install home (default: ~/.android-re-agent; or \$ANDRE_HOME)
  --ghidra <dir>   Your existing Ghidra ${GHIDRA_MCP_GHIDRA_VER:-12.2} install (used headless; never downloaded)
  --kb-path <dir>  Register an existing llm-re-wiki checkout
  -y, --yes        Non-interactive (accept defaults)
  -h, --help       Show this help

The native engine (ghidra-mcp) runs HEADLESS — no GUI, no plugin, no manual
Ghidra start. It is built once from source, so it needs: Ghidra 12.2, JDK 25,
Maven 3.9+, and Python 3.10+. Override the pin with \$ANDRE_GHIDRA_MCP_REF.
EOF
    exit 0
}

while [ $# -gt 0 ]; do
    case "$1" in
        --dir) ARG_DIR="$2"; shift 2 ;;
        --ghidra) ARG_GHIDRA="$2"; shift 2 ;;
        --kb-path) KB_PATH="$2"; shift 2 ;;
        -y|--yes) ARG_YES=1; shift ;;
        -h|--help) show_help ;;
        *) err "Unknown option: $1"; show_help ;;
    esac
done

show_banner

# Step 1: Prerequisites -------------------------------------------------------
step "Checking prerequisites"
[ -n "$PY" ] || { err "python3 is required but not installed."; exit 1; }
ok "Python: $(command -v "$PY" 2>/dev/null || echo "$PY")"
command -v git >/dev/null 2>&1 && ok "git: $(git --version | head -n1)" || { err "git is required."; exit 1; }
command -v opencode >/dev/null 2>&1 && ok "OpenCode detected" || info "OpenCode not found (install it to run the agent)"

# Step 2: Target home ---------------------------------------------------------
IS_CHECKOUT=0
[ -n "$SRC" ] && [ -f "$SRC/AGENTS.md" ] && [ -d "$SRC/.claude/skills" ] && [ -f "$SRC/install.sh" ] && IS_CHECKOUT=1

TARGET_DIR="$ARG_DIR"
if [ -z "$TARGET_DIR" ]; then
    if [ "$ARG_YES" -eq 1 ]; then TARGET_DIR="$DEFAULT_DIR"
    else TARGET_DIR="$(prompt_user "Install home [$DEFAULT_DIR]: " "$DEFAULT_DIR")"; fi
fi
TARGET_DIR="$("$PY" -c "import os,sys;print(os.path.abspath(os.path.expanduser(sys.argv[1])))" "$TARGET_DIR")"
export ANDRE_HOME="$TARGET_DIR"
MGR="$TARGET_DIR/.claude/skills/mcp-lifecycle/manage_mcp.py"
printf "\n%bInstall home:%b %b%s%b\n" "$BOLD" "$RESET" "$CYAN" "$TARGET_DIR" "$RESET"

# Step 3: Get the toolkit into the home (copy from checkout, else clone) ------
step "Fetching toolkit"
if [ "$TARGET_DIR" = "$SRC" ]; then
    ok "Using the current checkout in place."
elif [ "$IS_CHECKOUT" -eq 1 ]; then
    mkdir -p "$TARGET_DIR"
    SAVED_POLICY=0
    [ -f "$TARGET_DIR/hitl-policy.yaml" ] && { cp "$TARGET_DIR/hitl-policy.yaml" "$TARGET_DIR/hitl-policy.yaml.keep" 2>/dev/null; SAVED_POLICY=1; }
    for item in .claude templates AGENTS.md CLAUDE.md README.md hitl-policy.yaml install.sh update.sh uninstall.sh .git; do
        [ -e "$SRC/$item" ] && cp -R "$SRC/$item" "$TARGET_DIR/" 2>/dev/null || true
    done
    if [ "$SAVED_POLICY" -eq 1 ]; then
        mv "$TARGET_DIR/hitl-policy.yaml" "$TARGET_DIR/hitl-policy.yaml.default" 2>/dev/null
        mv "$TARGET_DIR/hitl-policy.yaml.keep" "$TARGET_DIR/hitl-policy.yaml" 2>/dev/null
        info "Kept your edited hitl-policy.yaml; new defaults are in hitl-policy.yaml.default"
    fi
    ok "Copied toolkit from $SRC"
elif [ -d "$TARGET_DIR/.git" ]; then
    git -C "$TARGET_DIR" pull --ff-only && ok "Updated existing clone." || warn "Could not fast-forward existing clone."
else
    case "$REPO_URL" in
        *REPLACE_ME*) err "No source checkout and REPO_URL is a placeholder. Set ANDRE_REPO=<git url> or run install.sh from a checkout."; exit 1 ;;
    esac
    git clone "$REPO_URL" "$TARGET_DIR" && ok "Cloned $REPO_URL" || { err "Clone failed."; exit 1; }
fi
chmod +x "$TARGET_DIR"/*.sh 2>/dev/null || true

# Step 4: Register MCP engines at user scope ---------------------------------
step "Installing jadx-headless MCP (user scope)"
"$PY" "$MGR" install jadx-headless --global || warn "jadx-headless install reported an error."

step "Ghidra headless MCP (native engine)"
# bethington/ghidra-mcp in HEADLESS mode: a standalone server (no GUI, no plugin, no
# manual Ghidra start) + the MCP bridge. A small launcher auto-starts the server, then
# runs the bridge. Generic (no OS/brew specifics); builds once; skips with a fix if a
# build prerequisite is absent (no GUI fallback).
GHIDRA_MCP_REPO="${ANDRE_GHIDRA_MCP_REPO:-https://github.com/bethington/ghidra-mcp.git}"
GHIDRA_MCP_REF="${ANDRE_GHIDRA_MCP_REF:-v7.1.0}"       # pinned; targets Ghidra 12.2 / JDK 25
GHIDRA_MCP_GHIDRA_VER="12.2"                           # version GHIDRA_MCP_REF is built against
GHIDRA_MCP_PORT="${GHIDRA_MCP_PORT:-8089}"
MCP_TOOLS="$TARGET_DIR/.mcp-tools"
GMC_DIR="$MCP_TOOLS/ghidra-mcp"                        # clone + built headless jar
GMC_VENV="$MCP_TOOLS/ghidra-mcp-bridge/.venv"          # bridge venv (bridge-mcp-ghidra)
GMC_WRAP="$MCP_TOOLS/ghidra-mcp-serve.sh"             # MCP launcher (server + bridge)
GHIDRA_PATH=""

ghidra_root_of() {  # path (a dir, or a ghidraRun/ghidra launcher) -> the Ghidra install ROOT, else ""
    local c="$1" r d i=0
    [ -n "$c" ] || { echo ""; return; }
    # If it's a launcher/symlink, resolve one hop and start from its directory.
    if [ -L "$c" ]; then r="$(readlink "$c" 2>/dev/null)"; case "$r" in /*) c="$r";; ?*) c="$(cd "$(dirname "$c")" 2>/dev/null && cd "$(dirname "$r")" 2>/dev/null && pwd)/$(basename "$r")";; esac; fi
    [ -d "$c" ] && d="$c" || d="$(dirname "$c")"
    # Walk up a few levels looking for the Ghidra install marker.
    while [ "$i" -lt 6 ] && [ -n "$d" ] && [ "$d" != "/" ]; do
        [ -f "$d/Ghidra/application.properties" ] && { echo "$d"; return; }
        d="$(dirname "$d")"; i=$((i+1))
    done
    echo ""
}
ghidra_detect() {  # echo a real Ghidra install ROOT, generically, else nothing
    local c p
    command -v brew >/dev/null 2>&1 && { p="$(ghidra_root_of "$(brew --prefix ghidra 2>/dev/null)/libexec")"; [ -n "$p" ] && { echo "$p"; return; }; }
    for c in "$(command -v ghidraRun 2>/dev/null)" "$(command -v ghidra 2>/dev/null)"; do
        p="$(ghidra_root_of "$c")"; [ -n "$p" ] && { echo "$p"; return; }
    done
    p="$(sed -n 's/^GHIDRA_INSTALL_DIR=//p' "$MCP_TOOLS/ghidra.conf" 2>/dev/null | head -1 | sed -e 's/^["'\'']//' -e 's/["'\'']$//')"
    [ -n "$p" ] && [ -f "$p/Ghidra/application.properties" ] && { echo "$p"; return; }
    echo ""
}
find_jdk_ge() {  # major — echo a JAVA_HOME whose java major >= $1, searching common locations
    local want="$1" h major cands=""
    cands="$JAVA_HOME"
    command -v java >/dev/null 2>&1 && cands="$cands
$(cd "$(dirname "$(command -v java)")/.." 2>/dev/null && pwd)"
    if command -v brew >/dev/null 2>&1; then
        cands="$cands
$(brew --prefix openjdk@$want 2>/dev/null)/libexec/openjdk.jdk/Contents/Home
$(brew --prefix openjdk@$want 2>/dev/null)
$(brew --prefix openjdk 2>/dev/null)/libexec/openjdk.jdk/Contents/Home
$(brew --prefix openjdk 2>/dev/null)"
    fi
    [ -x /usr/libexec/java_home ] && cands="$cands
$(/usr/libexec/java_home -v "$want" 2>/dev/null)"
    for h in /usr/lib/jvm/*; do cands="$cands
$h"; done
    printf '%s\n' "$cands" | while IFS= read -r h; do
        [ -n "$h" ] && [ -x "$h/bin/java" ] || continue
        major="$("$h/bin/java" -version 2>&1 | sed -n 's/.*version "\([0-9][0-9]*\).*/\1/p' | head -1)"
        [ -n "$major" ] && [ "$major" -ge "$want" ] 2>/dev/null && { echo "$h"; break; }
    done
}
pkg_hint() {  # tool -> an install command for this platform, or empty
    local t="$1" b=""
    command -v brew >/dev/null 2>&1 && b=brew
    command -v apt-get >/dev/null 2>&1 && b=apt
    command -v dnf >/dev/null 2>&1 && b=dnf
    command -v pacman >/dev/null 2>&1 && b=pacman
    case "$t:$b" in
        jdk25:brew)   echo "brew install openjdk@25" ;;
        jdk25:apt)    echo "sudo apt-get update && sudo apt-get install -y openjdk-25-jdk" ;;
        jdk25:dnf)    echo "sudo dnf install -y java-25-openjdk-devel" ;;
        jdk25:pacman) echo "sudo pacman -S --needed --noconfirm jdk-openjdk" ;;
        maven:brew)   echo "brew install maven" ;;
        maven:apt)    echo "sudo apt-get update && sudo apt-get install -y maven" ;;
        maven:dnf)    echo "sudo dnf install -y maven" ;;
        maven:pacman) echo "sudo pacman -S --needed --noconfirm maven" ;;
        py310:brew)   echo "brew install python@3.12" ;;
        py310:apt)    echo "sudo apt-get update && sudo apt-get install -y python3 python3-venv" ;;
        py310:dnf)    echo "sudo dnf install -y python3" ;;
        py310:pacman) echo "sudo pacman -S --needed --noconfirm python" ;;
        *) echo "" ;;
    esac
}
offer_install() {  # label  install_cmd  -> 0 if it ran OK, 1 if skipped/failed
    local label="$1" cmd="$2"
    if [ -z "$cmd" ]; then warn "$label is missing and no auto-install is known for this platform — install it, then re-run."; return 1; fi
    if [ "$ARG_YES" -eq 1 ]; then warn "$label missing. Install it, then re-run:  $cmd"; return 1; fi
    case "$(prompt_user "$label missing — install it now with '$cmd'? [Y/n] (n = do it yourself): " "Y")" in
        n|N|no|NO) info "Install it yourself, then re-run $TARGET_DIR/install.sh:  $cmd"; return 1 ;;
        *) info "Running: $cmd"; if eval "$cmd"; then ok "$label installed."; return 0; else warn "Install failed — run it manually:  $cmd"; return 1; fi ;;
    esac
}
write_ghidra_wrapper() {  # jdk_home  jar  ghidra_home
    cat > "$GMC_WRAP" <<EOF
#!/usr/bin/env bash
# Auto-start the headless Ghidra MCP server (no GUI), then exec the MCP bridge on stdio.
GH="$3"; JAR="$2"; JAVA="$1/bin/java"; PORT="$GHIDRA_MCP_PORT"
VENV="$GMC_VENV"; LOG="$MCP_TOOLS/ghidra-headless.log"
URL="http://127.0.0.1:\$PORT"; export GHIDRA_MCP_URL="\$URL"
start_server() {
    local CP="\$JAR" d j
    for d in Framework Features Processors; do for j in "\$GH"/Ghidra/\$d/*/lib/*.jar; do [ -f "\$j" ] && CP="\$CP:\$j"; done; done
    nohup "\$JAVA" -Xmx4g -XX:+UseG1GC -Dghidra.home="\$GH" -Dapplication.name=GhidraMCP \\
        -cp "\$CP" com.xebyte.headless.GhidraMCPHeadlessServer --port "\$PORT" --bind 127.0.0.1 >"\$LOG" 2>&1 &
}
if command -v curl >/dev/null 2>&1; then
    if ! curl -sf "\$URL/check_connection" >/dev/null 2>&1; then
        start_server; i=0; while [ \$i -lt 90 ]; do curl -sf "\$URL/check_connection" >/dev/null 2>&1 && break; sleep 1; i=\$((i+1)); done
    fi
else
    pgrep -f com.xebyte.headless.GhidraMCPHeadlessServer >/dev/null 2>&1 || { start_server; sleep 60; }
fi
exec "\$VENV/bin/bridge-mcp-ghidra" --transport stdio
EOF
    chmod +x "$GMC_WRAP"
}
register_ghidra_mcp() {  # register the launcher as the ghidra-mcp MCP server (user scope)
    local done=0
    if command -v claude >/dev/null 2>&1; then
        claude mcp remove -s user ghidra-mcp >/dev/null 2>&1 || true
        if claude mcp add -s user ghidra-mcp -- "$GMC_WRAP" >/dev/null 2>&1; then ok "Registered ghidra-mcp (Claude, user scope)"; done=1; else warn "Claude registration failed — add manually: claude mcp add -s user ghidra-mcp -- $GMC_WRAP"; fi
    fi
    if command -v opencode >/dev/null 2>&1; then
        opencode mcp remove ghidra-mcp >/dev/null 2>&1 || true
        if opencode mcp add --global ghidra-mcp -- "$GMC_WRAP" >/dev/null 2>&1; then ok "Registered ghidra-mcp (OpenCode, user scope)"; done=1; else warn "OpenCode registration failed — add manually: opencode mcp add --global ghidra-mcp -- $GMC_WRAP"; fi
    fi
    [ "$done" -eq 1 ] || warn "No agent CLI found to register ghidra-mcp (install claude or opencode, then re-run)."
}

# 1) Resolve the Ghidra install (generic: --ghidra / $GHIDRA_INSTALL_DIR / detect).
GHIDRA_PATH="$ARG_GHIDRA"
[ -z "$GHIDRA_PATH" ] && GHIDRA_PATH="$(ghidra_detect)"
if [ -z "$GHIDRA_PATH" ]; then
    warn "No Ghidra $GHIDRA_MCP_GHIDRA_VER install found. Install Ghidra $GHIDRA_MCP_GHIDRA_VER, then re-run: $TARGET_DIR/install.sh --ghidra <dir>"
else
    GHIDRA_PATH="$("$PY" -c 'import os,sys;print(os.path.abspath(os.path.expanduser(sys.argv[1])))' "$GHIDRA_PATH")"
    norm="$(ghidra_root_of "$GHIDRA_PATH")"; [ -n "$norm" ] && GHIDRA_PATH="$norm"   # collapse a bin/near path to the install root
    rc=0; "$PY" "$MGR" set-ghidra "$GHIDRA_PATH" >/dev/null 2>&1 || rc=$?
    case "$rc" in
        0) ok "Ghidra: $GHIDRA_PATH (native decompiler present)" ;;
        3) warn "Ghidra at $GHIDRA_PATH has no native decompiler for this platform — disassembly works; decompilation won't until that's fixed (rebuild its natives, or use a Ghidra distribution that ships one)." ;;
        *) warn "Ghidra path not usable: $GHIDRA_PATH"; GHIDRA_PATH="" ;;
    esac
    GV="$(sed -n 's/^application.version=//p' "$GHIDRA_PATH/Ghidra/application.properties" 2>/dev/null | head -1)"
    [ -n "$GV" ] && [ "$GV" != "$GHIDRA_MCP_GHIDRA_VER" ] && warn "Ghidra $GV detected, but ghidra-mcp $GHIDRA_MCP_REF is built for $GHIDRA_MCP_GHIDRA_VER — a version mismatch may fail to load. Use Ghidra $GHIDRA_MCP_GHIDRA_VER or override ANDRE_GHIDRA_MCP_REF."
fi

# 2) Build + install the headless MCP (skip with a fix if a build prerequisite is absent).
if [ -n "$GHIDRA_PATH" ]; then
    # Build prerequisites — offer to install each missing one (or let the user do it).
    JDK="$(find_jdk_ge 25)"
    [ -z "$JDK" ] && { offer_install "JDK 25" "$(pkg_hint jdk25)" && JDK="$(find_jdk_ge 25)"; }
    MVN="$(command -v mvn 2>/dev/null || true)"
    [ -z "$MVN" ] && { offer_install "Maven" "$(pkg_hint maven)" && MVN="$(command -v mvn 2>/dev/null || true)"; }
    PYB="$(find_py310)"
    [ -z "$PYB" ] && { offer_install "Python 3.10+" "$(pkg_hint py310)" && PYB="$(find_py310)"; }
    if [ -z "$JDK" ]; then warn "Still no JDK 25 — skipping ghidra-mcp build (install it, then re-run)."
    elif [ -z "$MVN" ]; then warn "Still no Maven — skipping ghidra-mcp build (install it, then re-run)."
    elif [ -z "$PYB" ]; then warn "Still no Python 3.10+ — skipping ghidra-mcp build (install it, then re-run)."
    else
        info "Building ghidra-mcp headless server ($GHIDRA_MCP_REF) — one-time clone + compile, this can take a few minutes..."
        rm -rf "$GMC_DIR"; mkdir -p "$MCP_TOOLS"
        if git clone --depth 1 --branch "$GHIDRA_MCP_REF" "$GHIDRA_MCP_REPO" "$GMC_DIR" >/dev/null 2>&1; then
            ( cd "$GMC_DIR" && "$PYB" -m tools.setup install-ghidra-deps --ghidra-path "$GHIDRA_PATH" ) >/dev/null 2>&1 \
                && ok "Staged Ghidra $GHIDRA_MCP_GHIDRA_VER jars for the build." || warn "install-ghidra-deps reported an error."
            JAR=""
            if ( cd "$GMC_DIR" && JAVA_HOME="$JDK" PATH="$JDK/bin:$PATH" "$MVN" -q clean package -P headless -DskipTests ) >/dev/null 2>&1; then
                JAR="$(ls "$GMC_DIR"/target/GhidraMCP-*.jar 2>/dev/null | head -1)"
                [ -n "$JAR" ] && ok "Built headless jar: $(basename "$JAR")" || warn "Build finished but no jar was produced."
            else
                warn "Maven build failed — re-run to see output: cd $GMC_DIR && JAVA_HOME=$JDK mvn clean package -P headless"
            fi
            if [ -n "$JAR" ]; then
                rm -rf "$(dirname "$GMC_VENV")"
                if "$PYB" -m venv "$GMC_VENV" && "$GMC_VENV/bin/pip" install -q -U pip >/dev/null 2>&1 \
                   && "$GMC_VENV/bin/pip" install -q "$GMC_DIR" >/dev/null 2>&1; then
                    ok "Installed MCP bridge (bridge-mcp-ghidra)."
                    write_ghidra_wrapper "$JDK" "$JAR" "$GHIDRA_PATH"; ok "Wrote launcher: $GMC_WRAP"
                    register_ghidra_mcp
                else warn "MCP bridge install failed (pip). See: $GMC_VENV"; fi
            fi
        else warn "Clone of $GHIDRA_MCP_REPO@$GHIDRA_MCP_REF failed."; fi
    fi
fi

# Step 5: llm-re-wiki KB (interactive) + ensure its MCP dep (needs py3.10+) ---
step "llm-re-wiki knowledge base (optional, recommended)"
ensure_kb_mcp() {  # root
    local root="$1" venv="$1/.kb/scripts/.venv"
    [ -d "$root/.kb/mcp" ] || return 0
    if [ -x "$venv/bin/python" ] && "$venv/bin/python" -c 'import mcp' >/dev/null 2>&1; then ok "KB MCP dependency present."; return; fi
    local py; py="$(find_py310)"
    [ -n "$py" ] || { warn "KB MCP server needs Python 3.10+ (none found; e.g. brew install python@3.12)."; return 1; }
    warn "KB venv missing 'mcp' or built on <3.10 — rebuilding with $py"
    rm -rf "$venv"; "$py" -m venv "$venv" && "$venv/bin/pip" install -q -U pip >/dev/null 2>&1
    if "$venv/bin/pip" install -q -r "$root/.kb/scripts/requirements.txt" -r "$root/.kb/mcp/requirements-mcp.txt" >/dev/null 2>&1; then
        ok "KB MCP dependency installed (mcp on $("$venv/bin/python" -V 2>&1))."
    else warn "KB dependency install failed — see $root/.kb/mcp/requirements-mcp.txt"; return 1; fi
}
kb_register() {  # root — register only a server that can actually start, then self-test it
    local root="$1"
    if ! ensure_kb_mcp "$root"; then
        warn "KB not registered: its server could not start (needs Python 3.10+ with 'mcp'). Fix that, then re-run: $TARGET_DIR/install.sh --kb-path $root"
        return 0
    fi
    if LLM_RE_WIKI_ROOT="$root" "$PY" "$MGR" wiki add --agent all; then ok "KB registered ($root)"
    else warn "KB register failed."; return 0; fi
    if LLM_RE_WIKI_ROOT="$root" "$PY" "$MGR" wiki test >/dev/null 2>&1; then ok "KB server start-up test passed."
    else warn "KB server start-up test failed — run: $PY $MGR wiki test   (for details)"; fi
}
kb_fresh() {
    command -v curl >/dev/null 2>&1 || { warn "curl not found; install the KB manually, then: $TARGET_DIR/install.sh --kb-path <dir>"; return; }
    curl -fsSL https://raw.githubusercontent.com/fatalSec/LLM-RE-WIKI/main/install.sh | bash || { warn "KB install failed."; return; }
    kb_register "$HOME/.llm-re-wiki"
}
if [ -n "$KB_PATH" ]; then
    KB_PATH="$("$PY" -c "import os,sys;print(os.path.abspath(os.path.expanduser(sys.argv[1])))" "$KB_PATH")"
    kb_register "$KB_PATH"
elif [ "$ARG_YES" -eq 1 ]; then
    info "KB: skipped (non-interactive). Add later: $TARGET_DIR/install.sh --kb-path <dir>"
elif [ -d "$HOME/.llm-re-wiki/.kb" ]; then
    case "$(prompt_user "Register the existing llm-re-wiki KB (~/.llm-re-wiki)? [Y/n]: " "Y")" in
        n|N|no|NO) info "KB: left unregistered." ;;
        *) kb_register "$HOME/.llm-re-wiki" ;;
    esac
else
    case "$(prompt_user "Install the llm-re-wiki knowledge base now (recommended)? [y/N]: " "N")" in
        y|Y|yes|YES) kb_fresh ;;
        *) info "KB: skipped — later: $TARGET_DIR/install.sh --kb-path <dir> (or --with it via its own installer)" ;;
    esac
fi

# Step 6: Self-check ----------------------------------------------------------
step "Self-check (doctor)"
DOCTOR_JSON="$("$PY" "$MGR" doctor 2>/dev/null)" || true
printf '%s' "$DOCTOR_JSON" | "$PY" -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    print("  [!] doctor output unreadable — run: python3 .claude/skills/mcp-lifecycle/manage_mcp.py doctor"); sys.exit(0)
# One readiness verdict per capability, from the same model the agent uses.
GLYPH = {"ok": "  [✓] ", "backend_unverified": "  [~] ", "needs_backend": "  [!] ",
         "degraded": "  [!] ", "needs_restart": "  [~] ", "not_registered": "  [!] ",
         "not_installed": "  [-] "}
LABEL = {"jadx_headless": "jadx-headless (Java/Smali)", "ghidra_mcp": "ghidra-mcp (native)",
         "llm_re_wiki": "llm-re-wiki KB (optional)", "toolchain": "APK toolchain"}
r = d.get("readiness", {})
order = ["toolchain", "jadx_headless", "llm_re_wiki"]  # ghidra-mcp reported separately (headless, built here)
for cap in order:
    v = r.get(cap);  rest = {k: r[k] for k in r if k not in order}
    if not v: continue
    st = v.get("state", "?")
    msg = LABEL.get(cap, cap)
    if st in ("ok",):
        msg += ": ready" + (" — restart so it attaches" if v.get("kind") == "mcp" else "")
    elif st == "backend_unverified":
        msg += ": bridge ready on disk — start Ghidra with the plugin; the agent confirms by calling a tool"
    else:
        msg += ": " + (v.get("blocker") or st)
    print(GLYPH.get(st, "  [!] ") + msg)
    if v.get("fix") and st not in ("ok", "backend_unverified"):
        print("        fix: " + v["fix"])
'
# ghidra-mcp is built+registered here (headless), so report it from the artifacts, not doctor.
if [ -f "$GMC_VENV/bin/bridge-mcp-ghidra" ] && ls "$GMC_DIR"/target/GhidraMCP-*.jar >/dev/null 2>&1; then
    ok "ghidra-mcp (native, headless): server jar + bridge installed — restart your agent to attach"
    info "The launcher auto-starts the headless Ghidra server (no GUI, no plugin) on first use: $GMC_WRAP"
else
    info "ghidra-mcp (native, headless): not installed — see the Ghidra step above for the missing prerequisite"
fi
info "Full details: python3 .claude/skills/mcp-lifecycle/manage_mcp.py doctor"

# Step 7: Done ----------------------------------------------------------------
printf "\n%b%b========================================================================%b\n" "$GREEN" "$BOLD" "$RESET"
printf "%b%b  ANDROID-RE-AGENT installed!%b\n" "$GREEN" "$BOLD" "$RESET"
printf "%b%b========================================================================%b\n\n" "$GREEN" "$BOLD" "$RESET"
echo "Location: $TARGET_DIR"
echo ""
echo "Run the agent by opening your CLI inside the home dir (restart first so MCPs attach):"
echo "  cd $TARGET_DIR && opencode      # or: claude"
echo ""
echo "Lifecycle:  $TARGET_DIR/update.sh   •   $TARGET_DIR/uninstall.sh"
echo ""
