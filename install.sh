#!/usr/bin/env bash
# ==============================================================================
# ANDROID-RE-AGENT — One-Line Installer & Bootstrapper (macOS / Linux, bash 3.2+)
# Installs the agent toolkit to a home dir and registers the MCP engines at user
# scope. Asks explicitly for every user-owned choice (install home, Ghidra path,
# venv reuse vs new venv path, KB, optional Python tools).
#
#   curl -fsSL https://raw.githubusercontent.com/fatalSec/Android-RE-Agent/main/install.sh | bash
# ==============================================================================

set -e

if [ -t 1 ]; then
    BOLD="\033[1m"; GREEN="\033[0;32m"; BLUE="\033[0;34m"; YELLOW="\033[0;33m"
    RED="\033[0;31m"; CYAN="\033[0;36m"; DIM="\033[2m"; RESET="\033[0m"
else BOLD=""; GREEN=""; BLUE=""; YELLOW=""; RED=""; CYAN=""; DIM=""; RESET=""; fi

REPO_URL="${ANDRE_REPO:-https://github.com/fatalSec/Android-RE-Agent.git}"
# When piped via `curl | bash`, BASH_SOURCE[0] is empty — never mistake cwd for a checkout.
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
    SRC="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd 2>/dev/null || echo "")"
else
    SRC=""
fi
PY="$(command -v python3 || command -v python || true)"
DEFAULT_DIR="${ANDRE_HOME:-$HOME/.android-re-agent}"
ARG_DIR=""; ARG_GHIDRA="${GHIDRA_INSTALL_DIR:-}"; KB_PATH=""; ARG_YES=0
ARG_BRIDGE_VENV=""; ARG_KB_VENV=""; ARG_TOOLS_VENV=""
GHIDRA_MCP_GHIDRA_VER="12.2"                           # version GHIDRA_MCP_REF is built against

step() { printf "\n%b==> %s%b\n" "$BOLD" "$1" "$RESET"; }
ok()   { printf "  %b[✓]%b %s\n" "$GREEN" "$RESET" "$1"; }
warn() { printf "  %b[!]%b %s\n" "$YELLOW" "$RESET" "$1"; }
err()  { printf "%b[X] %s%b\n" "$RED" "$1" "$RESET" >&2; }
info() { printf "  %b[-]%b %s\n" "$DIM" "$RESET" "$1"; }

have_tty() { [ -t 0 ] || [ -e /dev/tty ]; }

prompt_user() {  # prompt, default — reads /dev/tty when piped (curl | bash); EOF-safe under set -e
    local a=""
    if [ -t 0 ]; then read -r -p "$1" a || true
    elif [ -e /dev/tty ]; then read -r -p "$1" a < /dev/tty || true
    else a="$2"; fi
    echo "${a:-$2}"
}

abs_path() {
    "$PY" -c 'import os,sys;print(os.path.abspath(os.path.expanduser(sys.argv[1])))' "$1"
}

refresh_path() {
    local d
    for d in /opt/homebrew/bin /usr/local/bin; do
        [ -d "$d" ] && case ":$PATH:" in *":$d:"*) ;; *) PATH="$d:$PATH" ;; esac
    done
    export PATH
    hash -r 2>/dev/null || true
}

find_py310() {
    local p c v
    for p in python3.13 python3.12 python3.11 python3.10 python3 \
             /opt/homebrew/bin/python3.13 /opt/homebrew/bin/python3.12 \
             /opt/homebrew/bin/python3.11 /opt/homebrew/bin/python3.10 \
             /usr/local/bin/python3.12 /usr/local/bin/python3.11; do
        if [ -x "$p" ]; then c="$p"
        else c="$(command -v "$p" 2>/dev/null)" || continue; fi
        v="$("$c" -c 'import sys;print(1 if sys.version_info[:2]>=(3,10) else 0)' 2>/dev/null || echo 0)"
        [ "$v" = "1" ] && { echo "$c"; return; }
    done
    echo ""
}

check_venv_support() {  # python_bin -> 0 if `venv` + `ensurepip` work
    "$1" -c 'import venv, ensurepip' >/dev/null 2>&1
}

py_is_ge() {  # python_bin  maj  min -> 0 if >= maj.min
    "$1" -c "import sys; sys.exit(0 if sys.version_info[:2] >= ($2, $3) else 1)" >/dev/null 2>&1
}

venv_conf_set() {  # key value  (persisted in $MCP_TOOLS/venv.conf)
    local k="$1" v="$2" conf="$MCP_TOOLS/venv.conf" tmp
    mkdir -p "$MCP_TOOLS"
    tmp="$conf.tmp.$$"
    if [ -f "$conf" ]; then
        grep -v "^${k}=" "$conf" > "$tmp" || true
    else
        : > "$tmp"
    fi
    printf '%s=%s\n' "$k" "$v" >> "$tmp"
    mv "$tmp" "$conf"
}

# Interactive venv selector: lets the user REUSE an existing venv or choose WHERE to create a new one.
# Sets global globals: CHOSEN_VENV (abs path), CHOSEN_VENV_OWNED (1=created by us, 0=reused/external)
choose_venv() {  # label  default_path  explicit_arg  py_bin
    local label="$1" default_path="$2" explicit_arg="$3" py_bin="$4"
    local mode="" vp=""
    CHOSEN_VENV=""; CHOSEN_VENV_OWNED=0

    if [ -n "$explicit_arg" ]; then
        vp="$(abs_path "$explicit_arg")"
        if [ -x "$vp/bin/python" ]; then
            if ! py_is_ge "$vp/bin/python" 3 10; then
                err "$label venv at $vp is older than Python 3.10."
                return 1
            fi
            CHOSEN_VENV="$vp"; CHOSEN_VENV_OWNED=0
            ok "Reusing existing $label venv: $vp"
            return 0
        fi
        CHOSEN_VENV="$vp"; CHOSEN_VENV_OWNED=1
        info "Will create $label venv at: $vp"
    elif [ "$ARG_YES" -eq 1 ] || ! have_tty; then
        vp="$(abs_path "$default_path")"
        if [ -x "$vp/bin/python" ] && py_is_ge "$vp/bin/python" 3 10; then
            CHOSEN_VENV="$vp"; CHOSEN_VENV_OWNED=0
            ok "Reusing existing default $label venv (non-interactive): $vp"
            return 0
        fi
        CHOSEN_VENV="$vp"; CHOSEN_VENV_OWNED=1
        info "Using default $label venv (non-interactive): $CHOSEN_VENV"
    else
        echo ""
        echo "  $label Python virtual environment (requires Python 3.10+):"
        echo "    1) Create a new venv (choose path; default: $default_path)"
        echo "    2) Reuse an existing venv"
        mode="$(prompt_user "  Choice [1/2, default: 1]: " "1")"

        if [ "$mode" = "2" ]; then
            while true; do
                vp="$(prompt_user "  Path to existing venv (Enter to cancel & create default): " "")"
                if [ -z "$vp" ]; then
                    CHOSEN_VENV="$(abs_path "$default_path")"; CHOSEN_VENV_OWNED=1
                    info "Will create new $label venv at: $CHOSEN_VENV"
                    break
                fi
                vp="$(abs_path "$vp")"
                if [ ! -x "$vp/bin/python" ]; then
                    warn "No executable $vp/bin/python found. Try again or press Enter."
                    continue
                fi
                if ! py_is_ge "$vp/bin/python" 3 10; then
                    warn "Venv $vp is $("$vp/bin/python" -V 2>&1) — needs Python 3.10+."
                    continue
                fi
                CHOSEN_VENV="$vp"; CHOSEN_VENV_OWNED=0
                ok "Reusing existing $label venv: $vp ($("$vp/bin/python" -V 2>&1))"
                return 0
            done
        else
            vp="$(prompt_user "  Path for new $label venv [$default_path]: " "$default_path")"
            vp="$(abs_path "$vp")"
            if [ -e "$vp" ]; then
                if [ -x "$vp/bin/python" ] && py_is_ge "$vp/bin/python" 3 10; then
                    case "$(prompt_user "  $vp already exists as a valid Python 3.10+ venv. Reuse it [r] or recreate it [w] or cancel [c]? [r/w/c, default r]: " "r")" in
                        w|W)
                            rm -rf "$vp"
                            CHOSEN_VENV="$vp"; CHOSEN_VENV_OWNED=1
                            info "Will recreate $label venv at: $vp"
                            ;;
                        c|C)
                            warn "Skipped $label venv setup."
                            return 1
                            ;;
                        *)
                            CHOSEN_VENV="$vp"; CHOSEN_VENV_OWNED=0
                            ok "Reusing existing $label venv: $vp"
                            return 0
                            ;;
                    esac
                else
                    case "$(prompt_user "  $vp already exists and is not a valid Python 3.10+ venv. Replace it? [y/N]: " "N")" in
                        y|Y|yes|YES)
                            rm -rf "$vp"
                            CHOSEN_VENV="$vp"; CHOSEN_VENV_OWNED=1
                            ;;
                        *)
                            warn "Kept $vp; skipped $label venv setup."
                            return 1
                            ;;
                    esac
                fi
            else
                CHOSEN_VENV="$vp"; CHOSEN_VENV_OWNED=1
            fi
        fi
    fi

    if [ "$CHOSEN_VENV_OWNED" -eq 1 ]; then
        if ! check_venv_support "$py_bin"; then
            warn "$py_bin is missing venv/ensurepip (e.g. install python3-venv on Debian/Ubuntu)."
            offer_install "python3-venv" "$(pkg_hint pyvenv)" || { err "Cannot create venv without python3-venv."; return 1; }
            check_venv_support "$py_bin" || { err "$py_bin still cannot create venvs."; return 1; }
        fi
        mkdir -p "$(dirname "$CHOSEN_VENV")"
        "$py_bin" -m venv "$CHOSEN_VENV" || { err "Failed to create venv at $CHOSEN_VENV"; return 1; }
        ok "Created $label venv: $CHOSEN_VENV"
    fi
    return 0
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
  --dir <path>          Install home (default: ~/.android-re-agent; or \$ANDRE_HOME)
  --ghidra <dir>        Your existing Ghidra ${GHIDRA_MCP_GHIDRA_VER} install (used headless; never downloaded)
  --bridge-venv <path>  Reuse an existing Python 3.10+ venv or create the ghidra-mcp bridge venv here
  --kb-path <dir>       Register an existing llm-re-wiki checkout
  --kb-venv <path>      Reuse an existing Python 3.10+ venv or create the KB venv here
  --tools-venv <path>   Reuse or create a venv for optional Python tools (unicorn, z3-solver, apkid)
  -y, --yes             Non-interactive (accept defaults)
  -h, --help            Show this help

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
        --bridge-venv) ARG_BRIDGE_VENV="$2"; shift 2 ;;
        --kb-path) KB_PATH="$2"; shift 2 ;;
        --kb-venv) ARG_KB_VENV="$2"; shift 2 ;;
        --tools-venv) ARG_TOOLS_VENV="$2"; shift 2 ;;
        -y|--yes) ARG_YES=1; shift ;;
        -h|--help) show_help ;;
        *) err "Unknown option: $1"; show_help ;;
    esac
done

show_banner

# Step 1: Prerequisites -------------------------------------------------------
step "Checking prerequisites"
[ -n "$PY" ] || { err "python3 is required but not installed."; exit 1; }
ok "Python: $(command -v "$PY" 2>/dev/null || echo "$PY") ($("$PY" -V 2>&1))"
command -v git >/dev/null 2>&1 && ok "git: $(git --version | head -n1)" || { err "git is required."; exit 1; }
command -v curl >/dev/null 2>&1 && ok "curl detected" || info "curl not found (recommended for headless health checks and KB download)"
if command -v java >/dev/null 2>&1; then
    JVER="$(java -version 2>&1 | sed -n 's/.*version "\([0-9][0-9]*\).*/\1/p' | head -1)"
    if [ -n "$JVER" ] && [ "$JVER" -ge 17 ] 2>/dev/null; then
        ok "Java: $(java -version 2>&1 | head -n1)"
    else
        warn "Java ${JVER:-?} found, but jadx-headless needs JDK 17+ (and headless ghidra-mcp build needs JDK 25)."
    fi
else
    warn "java not found — jadx-headless requires JDK 17+, and building headless ghidra-mcp requires JDK 25."
fi
FOUND_CLI=0
command -v opencode >/dev/null 2>&1 && { ok "OpenCode detected"; FOUND_CLI=1; }
command -v claude >/dev/null 2>&1 && { ok "Claude Code detected"; FOUND_CLI=1; }
[ "$FOUND_CLI" -eq 0 ] && warn "Neither 'opencode' nor 'claude' found on PATH (install one to register/run the agent)."

# Step 2: Target home ---------------------------------------------------------
IS_CHECKOUT=0
[ -n "$SRC" ] && [ -f "$SRC/AGENTS.md" ] && [ -d "$SRC/.claude/skills" ] && [ -f "$SRC/install.sh" ] && IS_CHECKOUT=1

TARGET_DIR="$ARG_DIR"
if [ -z "$TARGET_DIR" ]; then
    if [ "$ARG_YES" -eq 1 ]; then TARGET_DIR="$DEFAULT_DIR"
    else TARGET_DIR="$(prompt_user "Install home [$DEFAULT_DIR]: " "$DEFAULT_DIR")"; fi
fi
TARGET_DIR="$(abs_path "$TARGET_DIR")"
export ANDRE_HOME="$TARGET_DIR"
MGR="$TARGET_DIR/.claude/skills/mcp-lifecycle/manage_mcp.py"
MCP_TOOLS="$TARGET_DIR/.mcp-tools"
printf "\n%bInstall home:%b %b%s%b\n" "$BOLD" "$RESET" "$CYAN" "$TARGET_DIR" "$RESET"

# Step 3: Get the toolkit into the home (copy from checkout, else clone) ------
step "Fetching toolkit"
if [ "$TARGET_DIR" = "$SRC" ]; then
    ok "Using the current checkout in place."
elif [ "$IS_CHECKOUT" -eq 1 ]; then
    mkdir -p "$TARGET_DIR"
    # Keep the user's edited policy; ship new defaults alongside it as .default.
    SAVED_POLICY=0
    [ -f "$TARGET_DIR/hitl-policy.yaml" ] && { cp "$TARGET_DIR/hitl-policy.yaml" "$TARGET_DIR/hitl-policy.yaml.keep" 2>/dev/null; SAVED_POLICY=1; }
    # An existing .opencode/skills link would make cp follow or fail; it is recreated from source.
    [ -L "$TARGET_DIR/.opencode/skills" ] && rm -f "$TARGET_DIR/.opencode/skills"
    for item in .claude .opencode templates AGENTS.md CLAUDE.md README.md hitl-policy.yaml install.sh update.sh uninstall.sh .git; do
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

# Step 3b: Stale user-level copies of our skills override the toolkit's ------
SHADOWS="$("$PY" "$MGR" shadows 2>/dev/null)" || true
if [ -n "$SHADOWS" ]; then
    step "Older copies of these skills found"
    warn "Your CLI may load these instead of the ones just installed:"
    printf '%s\n' "$SHADOWS" | sed 's/^/        /'
    if [ "$ARG_YES" -eq 1 ] || ! have_tty; then
        info "Left in place. To move them aside: $PY $MGR archive-shadows"
    else
        case "$(prompt_user "Move them to a dated archive folder? Nothing is deleted. [Y/n]: " "Y")" in
            n|N|no|NO) info "Left in place. Later: $PY $MGR archive-shadows" ;;
            *) "$PY" "$MGR" archive-shadows || warn "Could not archive every copy." ;;
        esac
    fi
fi

# Step 4: Register MCP engines at user scope ---------------------------------
step "Installing jadx-headless MCP (user scope)"
"$PY" "$MGR" install jadx-headless --global || warn "jadx-headless install reported an error (ensure JDK 17+ is installed)."

step "Ghidra headless MCP (native engine)"
# bethington/ghidra-mcp in HEADLESS mode: standalone server + MCP bridge.
GHIDRA_MCP_REPO="${ANDRE_GHIDRA_MCP_REPO:-https://github.com/bethington/ghidra-mcp.git}"
GHIDRA_MCP_REF="${ANDRE_GHIDRA_MCP_REF:-v7.1.0}"       # pinned; targets Ghidra 12.2 / JDK 25
GHIDRA_MCP_PORT="${GHIDRA_MCP_PORT:-8089}"
GMC_DIR="$MCP_TOOLS/ghidra-mcp"                        # clone + built headless jar
DEFAULT_GMC_VENV="$MCP_TOOLS/ghidra-mcp-bridge/.venv"  # default bridge venv
GMC_WRAP="$MCP_TOOLS/ghidra-mcp-serve.sh"              # MCP launcher (server + bridge)
GHIDRA_PATH=""

ghidra_root_of() {
    local c="$1" r d i=0
    [ -n "$c" ] || { echo ""; return; }
    if [ -L "$c" ]; then r="$(readlink "$c" 2>/dev/null)"; case "$r" in /*) c="$r";; ?*) c="$(cd "$(dirname "$c")" 2>/dev/null && cd "$(dirname "$r")" 2>/dev/null && pwd)/$(basename "$r")";; esac; fi
    [ -d "$c" ] && d="$c" || d="$(dirname "$c")"
    while [ "$i" -lt 6 ] && [ -n "$d" ] && [ "$d" != "/" ]; do
        [ -f "$d/Ghidra/application.properties" ] && { echo "$d"; return; }
        d="$(dirname "$d")"; i=$((i+1))
    done
    echo ""
}
ghidra_detect() {
    local c p
    command -v brew >/dev/null 2>&1 && { p="$(ghidra_root_of "$(brew --prefix ghidra 2>/dev/null)/libexec")"; [ -n "$p" ] && { echo "$p"; return; }; }
    for c in "$(command -v ghidraRun 2>/dev/null)" "$(command -v ghidra 2>/dev/null)"; do
        p="$(ghidra_root_of "$c")"; [ -n "$p" ] && { echo "$p"; return; }
    done
    p="$(sed -n 's/^GHIDRA_INSTALL_DIR=//p' "$MCP_TOOLS/ghidra.conf" 2>/dev/null | head -1 | sed -e 's/^["'\'']//' -e 's/["'\'']$//')"
    [ -n "$p" ] && [ -f "$p/Ghidra/application.properties" ] && { echo "$p"; return; }
    echo ""
}
find_jdk_ge() {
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
    return 0   # never fail the pipeline — a missing JDK is handled by the caller (offer_install), not set -e
}

# A venv living under the toolkit's own .mcp-tools/ is installer-owned regardless of reuse,
# so a later uninstall will clean it. Venvs the user points elsewhere stay owned=0 (never deleted).
owned_by_location() {  # venv_path  current_owned_flag
    case "$1" in
        "$MCP_TOOLS"/*) echo 1 ;;
        *) echo "$2" ;;
    esac
}
pkg_hint() {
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
        py310:apt)    echo "sudo apt-get update && sudo apt-get install -y python3 python3-venv python3-pip" ;;
        py310:dnf)    echo "sudo dnf install -y python3 python3-pip" ;;
        py310:pacman) echo "sudo pacman -S --needed --noconfirm python python-pip" ;;
        pyvenv:apt)   echo "sudo apt-get update && sudo apt-get install -y python3-venv" ;;
        *) echo "" ;;
    esac
}
offer_install() {
    local label="$1" cmd="$2"
    if [ -z "$cmd" ]; then warn "$label is missing and no auto-install is known for this platform — install it, then re-run."; return 1; fi
    if [ "$ARG_YES" -eq 1 ] || ! have_tty; then warn "$label missing. Install it, then re-run:  $cmd"; return 1; fi
    case "$(prompt_user "$label missing — install it now with '$cmd'? [Y/n] (n = do it yourself): " "Y")" in
        n|N|no|NO) info "Install it yourself, then re-run $TARGET_DIR/install.sh:  $cmd"; return 1 ;;
        *) info "Running: $cmd"; if eval "$cmd"; then refresh_path; ok "$label installed."; return 0; else warn "Install failed — run it manually:  $cmd"; return 1; fi ;;
    esac
}
write_ghidra_wrapper() {  # jdk_home  jar  ghidra_home  bridge_venv
    cat > "$GMC_WRAP" <<EOF
#!/usr/bin/env bash
# Auto-start the headless Ghidra MCP server (no GUI), then exec the MCP bridge on stdio.
GH="$3"; JAR="$2"; JAVA="$1/bin/java"; PORT="$GHIDRA_MCP_PORT"
VENV="$4"; LOG="$MCP_TOOLS/ghidra-headless.log"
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
    if ! curl -sf "\$URL/check_connection" >/dev/null 2>&1; then
        echo "[ghidra-mcp-serve] ERROR: headless Ghidra server did not respond at \$URL/check_connection within 90s." >&2
        [ -f "\$LOG" ] && { echo "--- tail \$LOG ---" >&2; tail -n 30 "\$LOG" >&2; }
        exit 1
    fi
else
    pgrep -f '[c]om.xebyte.headless.GhidraMCPHeadlessServer' >/dev/null 2>&1 || { start_server; sleep 60; }
    if ! pgrep -f '[c]om.xebyte.headless.GhidraMCPHeadlessServer' >/dev/null 2>&1; then
        echo "[ghidra-mcp-serve] ERROR: headless Ghidra server is not running." >&2
        [ -f "\$LOG" ] && { echo "--- tail \$LOG ---" >&2; tail -n 30 "\$LOG" >&2; }
        exit 1
    fi
fi
exec "\$VENV/bin/bridge-mcp-ghidra" --transport stdio
EOF
    chmod +x "$GMC_WRAP"
}
register_ghidra_mcp() {
    if "$PY" "$MGR" install ghidra-mcp --global; then
        ok "Registered ghidra-mcp headless launcher (user scope)."
    else
        warn "ghidra-mcp registration failed — run: $PY $MGR install ghidra-mcp --global"
    fi
}

# 1) Resolve the Ghidra install (explicit / detect / interactive prompt on fresh system).
GHIDRA_PATH="$ARG_GHIDRA"
[ -z "$GHIDRA_PATH" ] && GHIDRA_PATH="$(ghidra_detect)"
if [ -z "$GHIDRA_PATH" ] && [ "$ARG_YES" -eq 0 ] && have_tty; then
    GHIDRA_PATH="$(prompt_user "No Ghidra $GHIDRA_MCP_GHIDRA_VER detected. Enter path to Ghidra install (Enter to skip native engine): " "")"
fi
if [ -z "$GHIDRA_PATH" ]; then
    warn "Skipping headless ghidra-mcp (no Ghidra $GHIDRA_MCP_GHIDRA_VER path). Add later: $TARGET_DIR/install.sh --ghidra <dir>"
else
    GHIDRA_PATH="$(abs_path "$GHIDRA_PATH")"
    norm="$(ghidra_root_of "$GHIDRA_PATH")"; [ -n "$norm" ] && GHIDRA_PATH="$norm"
    rc=0; "$PY" "$MGR" set-ghidra "$GHIDRA_PATH" >/dev/null 2>&1 || rc=$?
    case "$rc" in
        0) ok "Ghidra: $GHIDRA_PATH (native decompiler present)" ;;
        3) warn "Ghidra at $GHIDRA_PATH has no native decompiler for this platform — disassembly works; decompilation won't until rebuilt (manage_mcp.py build-ghidra-natives)." ;;
        *) warn "Ghidra path not usable: $GHIDRA_PATH"; GHIDRA_PATH="" ;;
    esac
    if [ -n "$GHIDRA_PATH" ]; then
        GV="$(sed -n 's/^application.version=//p' "$GHIDRA_PATH/Ghidra/application.properties" 2>/dev/null | head -1)"
        [ -n "$GV" ] && [ "$GV" != "$GHIDRA_MCP_GHIDRA_VER" ] && warn "Ghidra $GV detected, but ghidra-mcp $GHIDRA_MCP_REF is built for $GHIDRA_MCP_GHIDRA_VER — a version mismatch may fail to load."
    fi
fi

# 2) Build + install the headless MCP (skip with a fix if a prerequisite is absent).
if [ -n "$GHIDRA_PATH" ]; then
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
        BUILD_GMC=1
        if [ -d "$GMC_DIR" ]; then
            if [ "$ARG_YES" -eq 0 ] && have_tty; then
                if ls "$GMC_DIR"/target/GhidraMCP-*.jar >/dev/null 2>&1; then
                    case "$(prompt_user "Existing ghidra-mcp build found at $GMC_DIR. Reuse it [r] or rebuild clean [b]? [r/b, default r]: " "r")" in
                        b|B) rm -rf "$GMC_DIR" ;;
                        *) BUILD_GMC=0; ok "Reusing existing ghidra-mcp build." ;;
                    esac
                else
                    rm -rf "$GMC_DIR"
                fi
            else
                rm -rf "$GMC_DIR"
            fi
        fi

        JAR=""
        if [ "$BUILD_GMC" -eq 1 ]; then
            info "Building ghidra-mcp headless server ($GHIDRA_MCP_REF) — one-time clone + compile, this can take a few minutes..."
            mkdir -p "$MCP_TOOLS"
            if git clone --depth 1 --branch "$GHIDRA_MCP_REF" "$GHIDRA_MCP_REPO" "$GMC_DIR" >/dev/null 2>&1; then
                ( cd "$GMC_DIR" && "$PYB" -m tools.setup install-ghidra-deps --ghidra-path "$GHIDRA_PATH" ) >/dev/null 2>&1 \
                    && ok "Staged Ghidra $GHIDRA_MCP_GHIDRA_VER jars for the build." || warn "install-ghidra-deps reported an error."
                if ( cd "$GMC_DIR" && JAVA_HOME="$JDK" PATH="$JDK/bin:$PATH" "$MVN" -q clean package -P headless -DskipTests ) >/dev/null 2>&1; then
                    JAR="$(ls "$GMC_DIR"/target/GhidraMCP-*.jar 2>/dev/null | head -1)"
                    [ -n "$JAR" ] && ok "Built headless jar: $(basename "$JAR")" || warn "Build finished but no jar was produced."
                else
                    warn "Maven build failed — re-run to see output: cd $GMC_DIR && JAVA_HOME=$JDK mvn clean package -P headless"
                fi
            else
                warn "Clone of $GHIDRA_MCP_REPO@$GHIDRA_MCP_REF failed."
            fi
        else
            JAR="$(ls "$GMC_DIR"/target/GhidraMCP-*.jar 2>/dev/null | head -1)"
        fi

        if [ -n "$JAR" ]; then
            if choose_venv "ghidra-mcp bridge" "$DEFAULT_GMC_VENV" "$ARG_BRIDGE_VENV" "$PYB"; then
                GMC_VENV="$CHOSEN_VENV"
                GMC_VENV_OWNED="$CHOSEN_VENV_OWNED"
                INSTALL_BRIDGE=1
                if [ -x "$GMC_VENV/bin/bridge-mcp-ghidra" ] && [ "$ARG_YES" -eq 0 ] && have_tty; then
                    case "$(prompt_user "  bridge-mcp-ghidra is already installed in $GMC_VENV. Reinstall/upgrade it? [y/N]: " "N")" in
                        y|Y|yes|YES) INSTALL_BRIDGE=1 ;;
                        *) INSTALL_BRIDGE=0; ok "Keeping existing bridge-mcp-ghidra in $GMC_VENV." ;;
                    esac
                fi
                BRIDGE_OK=1
                if [ "$INSTALL_BRIDGE" -eq 1 ]; then
                    "$GMC_VENV/bin/python" -m pip install -q -U pip >/dev/null 2>&1 || true
                    if "$GMC_VENV/bin/python" -m pip install -q "$GMC_DIR" >/dev/null 2>&1; then
                        ok "Installed MCP bridge (bridge-mcp-ghidra) into $GMC_VENV."
                    else
                        BRIDGE_OK=0
                        warn "MCP bridge install failed (pip). See: $GMC_VENV"
                    fi
                fi
                if [ "$BRIDGE_OK" -eq 1 ] && [ -x "$GMC_VENV/bin/bridge-mcp-ghidra" ]; then
                    venv_conf_set GHIDRA_BRIDGE_VENV "$GMC_VENV"
                    venv_conf_set GHIDRA_BRIDGE_VENV_OWNED "$(owned_by_location "$GMC_VENV" "$GMC_VENV_OWNED")"
                    write_ghidra_wrapper "$JDK" "$JAR" "$GHIDRA_PATH" "$GMC_VENV"; ok "Wrote launcher: $GMC_WRAP"
                    register_ghidra_mcp
                fi
            fi
        fi
    fi
fi

# Step 4b: unidbg (native emulation engine) -----------------------------------
step "unidbg (native emulation engine)"
# Offline CPU emulator behind the unidbg-harness skill. Its MCP debugger is
# registered separately (HTTP, started by a live harness). Built from a pinned ref
# so builds are reproducible; set ANDRE_SKIP_UNIDBG=1 to skip.
UNIDBG_REPO="${ANDRE_UNIDBG_REPO:-https://github.com/zhkl0228/unidbg.git}"
UNIDBG_REF="${ANDRE_UNIDBG_REF:-eee33675c1bd08d37f329c909eb2bd441eaec059}"   # pinned 2026-12-29
UNIDBG_DIR="$MCP_TOOLS/unidbg"
if [ "${ANDRE_SKIP_UNIDBG:-0}" = "1" ]; then
    warn "Skipping unidbg (ANDRE_SKIP_UNIDBG=1). Add later: $TARGET_DIR/install.sh"
else
    UJDK="$(find_jdk_ge 8)"
    [ -z "$UJDK" ] && { offer_install "JDK (8+)" "$(pkg_hint jdk25)" && UJDK="$(find_jdk_ge 8)"; }
    UMVN="$(command -v mvn 2>/dev/null || true)"
    [ -z "$UMVN" ] && { offer_install "Maven" "$(pkg_hint maven)" && UMVN="$(command -v mvn 2>/dev/null || true)"; }
    if [ -z "$UJDK" ]; then warn "No JDK (8+) — skipping unidbg build (install a JDK, then re-run)."
    elif [ -z "$UMVN" ]; then warn "No Maven — skipping unidbg build (install it, then re-run)."
    else
        BUILD_UNIDBG=1
        if [ -d "$UNIDBG_DIR/unidbg-android/target/classes" ]; then
            if [ "$ARG_YES" -eq 0 ] && have_tty; then
                case "$(prompt_user "Existing unidbg build at $UNIDBG_DIR. Reuse it [r] or rebuild clean [b]? [r/b, default r]: " "r")" in
                    b|B) rm -rf "$UNIDBG_DIR" ;;
                    *) BUILD_UNIDBG=0; ok "Reusing existing unidbg build." ;;
                esac
            else
                BUILD_UNIDBG=0; ok "Reusing existing unidbg build."
            fi
        fi
        if [ "$BUILD_UNIDBG" -eq 1 ]; then
            info "Building unidbg ($UNIDBG_REF) — one-time shallow clone + compile, can take a few minutes..."
            rm -rf "$UNIDBG_DIR"; mkdir -p "$UNIDBG_DIR"
            # Pin to the exact commit via a shallow fetch (works for a SHA, unlike --branch).
            if ( cd "$UNIDBG_DIR" && git init -q && git remote add origin "$UNIDBG_REPO" \
                 && git fetch -q --depth 1 origin "$UNIDBG_REF" && git checkout -q FETCH_HEAD ); then
                if ( cd "$UNIDBG_DIR" && JAVA_HOME="$UJDK" PATH="$UJDK/bin:$PATH" \
                     "$UMVN" -q -pl unidbg-android -am -Dmaven.test.skip=true -Dgpg.skip=true \
                     -Dmaven.javadoc.skip=true -Dsource.skip=true install ) >/dev/null 2>&1 \
                   && [ -d "$UNIDBG_DIR/unidbg-android/target/classes" ]; then
                    ok "Built unidbg (unidbg-api + unidbg-android)."
                    # Pre-resolve the harness dependency classpath so the first harness run is instant.
                    ( cd "$UNIDBG_DIR" && JAVA_HOME="$UJDK" PATH="$UJDK/bin:$PATH" "$UMVN" -q -pl unidbg-android \
                        dependency:build-classpath -Dmdep.outputFile="$UNIDBG_DIR/cp-android.txt" ) >/dev/null 2>&1 \
                        && ok "Cached harness classpath: $UNIDBG_DIR/cp-android.txt" \
                        || warn "Could not pre-resolve harness classpath (harnesses still build on demand)."
                else
                    warn "unidbg build failed — re-run to see output: cd $UNIDBG_DIR && JAVA_HOME=$UJDK mvn -pl unidbg-android -am -Dgpg.skip=true install"
                fi
            else
                warn "Shallow fetch of $UNIDBG_REPO@$UNIDBG_REF failed (network/ref) — skipping unidbg."
            fi
        fi
        # Register the unidbg MCP debugger (HTTP; ready only while a harness has started it).
        if [ -d "$UNIDBG_DIR/unidbg-android/target/classes" ]; then
            if "$PY" "$MGR" install unidbg-mcp --global; then
                ok "Registered unidbg-mcp (HTTP http://localhost:9239/mcp, user scope)."
            else
                warn "unidbg-mcp registration failed — run: $PY $MGR install unidbg-mcp --global"
            fi
        fi
    fi
fi

# Step 5: llm-re-wiki KB (optional, asks explicitly about venv) ---------------
step "llm-re-wiki knowledge base (optional, recommended)"
ensure_kb_mcp() {  # root
    local root="$1" default_venv="$1/.kb/scripts/.venv" venv="" py=""
    [ -d "$root/.kb/mcp" ] || return 0
    if [ -z "$ARG_KB_VENV" ] && [ -x "$default_venv/bin/python" ] && "$default_venv/bin/python" -c 'import mcp' >/dev/null 2>&1; then
        ok "KB MCP dependency already present in $default_venv."
        venv_conf_set KB_VENV "$default_venv"
        venv_conf_set KB_VENV_OWNED "0"
        return 0
    fi
    py="$(find_py310)"
    if [ -z "$py" ]; then
        offer_install "Python 3.10+" "$(pkg_hint py310)" && py="$(find_py310)"
    fi
    [ -n "$py" ] || { warn "KB MCP server needs Python 3.10+ (none found)."; return 1; }
    choose_venv "llm-re-wiki KB" "$default_venv" "$ARG_KB_VENV" "$py" || return 1
    venv="$CHOSEN_VENV"
    if "$venv/bin/python" -c 'import mcp' >/dev/null 2>&1; then
        ok "KB MCP dependency already importable in $venv."
    else
        "$venv/bin/python" -m pip install -q -U pip >/dev/null 2>&1 || true
        if "$venv/bin/python" -m pip install -q -r "$root/.kb/scripts/requirements.txt" -r "$root/.kb/mcp/requirements-mcp.txt" >/dev/null 2>&1; then
            ok "KB MCP dependencies installed in $venv ($("$venv/bin/python" -V 2>&1))."
        else
            warn "KB dependency install failed — see $root/.kb/mcp/requirements-mcp.txt"
            return 1
        fi
    fi
    venv_conf_set KB_VENV "$venv"
    venv_conf_set KB_VENV_OWNED "$(owned_by_location "$venv" "$CHOSEN_VENV_OWNED")"
    if [ "$venv" != "$default_venv" ]; then
        warn "Note: custom KB venv selected ($venv); llm-re-wiki's own register.py expects $default_venv unless configured."
    fi
}
kb_register() {
    local root="$1"
    if ! ensure_kb_mcp "$root"; then
        warn "KB not registered: its server could not start. Fix that, then re-run: $TARGET_DIR/install.sh --kb-path $root"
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
    KB_PATH="$(abs_path "$KB_PATH")"
    kb_register "$KB_PATH"
elif [ "$ARG_YES" -eq 1 ]; then
    info "KB: skipped (non-interactive). Add later: $TARGET_DIR/install.sh --kb-path <dir>"
elif [ -d "$HOME/.llm-re-wiki/.kb" ]; then
    case "$(prompt_user "Register the existing llm-re-wiki KB (~/.llm-re-wiki)? [Y/n]: " "Y")" in
        n|N|no|NO) info "KB: left unregistered." ;;
        *) kb_register "$HOME/.llm-re-wiki" ;;
    esac
elif have_tty; then
    case "$(prompt_user "Install the llm-re-wiki knowledge base now (optional, recommended)? [y/N]: " "N")" in
        y|Y|yes|YES) kb_fresh ;;
        *) info "KB: skipped — later: $TARGET_DIR/install.sh --kb-path <dir>" ;;
    esac
fi

# Step 6: Optional Python RE helpers (unicorn / z3-solver / apkid) -----------
step "Optional Python RE tools (z3-solver, apkid)"
WANT_TOOLS=0
if [ -n "$ARG_TOOLS_VENV" ]; then
    WANT_TOOLS=1
elif [ "$ARG_YES" -eq 0 ] && have_tty; then
    case "$(prompt_user "Install optional tools (z3-solver, apkid) into a venv? [y/N]: " "N")" in
        y|Y|yes|YES) WANT_TOOLS=1 ;;
        *) info "Skipped optional Python tools (can install later into any venv)." ;;
    esac
else
    info "Skipped optional Python tools (non-interactive; pass --tools-venv <path> to install)."
fi
if [ "$WANT_TOOLS" -eq 1 ]; then
    PYT="$(find_py310)"; [ -z "$PYT" ] && PYT="$PY"
    if choose_venv "optional RE tools" "$MCP_TOOLS/tools-venv" "$ARG_TOOLS_VENV" "$PYT"; then
        TVENV="$CHOSEN_VENV"
        "$TVENV/bin/python" -m pip install -q -U pip >/dev/null 2>&1 || true
        if "$TVENV/bin/python" -m pip install -q z3-solver apkid >/dev/null 2>&1; then
            venv_conf_set TOOLS_VENV "$TVENV"
            venv_conf_set TOOLS_VENV_OWNED "$(owned_by_location "$TVENV" "$CHOSEN_VENV_OWNED")"
            ok "Installed z3-solver, apkid into $TVENV"
            info "Use $TVENV/bin/python for z3/SiMBA MBA solving and $TVENV/bin/apkid for APKiD. (Native emulation is unidbg — see the unidbg-harness skill.)"
        else
            warn "One or more optional tools failed to install into $TVENV."
        fi
    fi
fi

# Step 7: Self-check ----------------------------------------------------------
step "Self-check (doctor)"
DOCTOR_JSON="$("$PY" "$MGR" doctor 2>/dev/null)" || true
printf '%s' "$DOCTOR_JSON" | "$PY" -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    print("  [!] doctor output unreadable — run: python3 .claude/skills/mcp-lifecycle/manage_mcp.py doctor"); sys.exit(0)
GLYPH = {"ok": "  [✓] ", "backend_unverified": "  [~] ", "needs_backend": "  [!] ",
         "degraded": "  [!] ", "needs_restart": "  [~] ", "not_registered": "  [!] ",
         "not_installed": "  [-] ", "shadowed": "  [!] "}
LABEL = {"skills": "Agent skills", "jadx_headless": "jadx-headless (Java/Smali)", "ghidra_mcp": "ghidra-mcp (native, headless)",
         "unidbg": "unidbg (native emulation)", "llm_re_wiki": "llm-re-wiki KB (optional)", "toolchain": "APK toolchain"}
r = d.get("readiness", {})
for cap in ("skills", "toolchain", "jadx_headless", "ghidra_mcp", "unidbg", "llm_re_wiki"):
    v = r.get(cap)
    if not v: continue
    st = v.get("state", "?")
    msg = LABEL.get(cap, cap)
    if st == "ok":
        msg += ": ready" + (" — restart so it attaches" if v.get("kind") == "mcp" else "")
    elif st == "backend_unverified":
        if cap == "unidbg":
            msg += ": built + MCP registered — harnesses compile on demand; the MCP is live only while a harness runs"
        else:
            msg += ": headless server jar + launcher ready — auto-starts on first use; verify with a live tool call"
    else:
        msg += ": " + (v.get("blocker") or st)
    print(GLYPH.get(st, "  [!] ") + msg)
    if v.get("fix") and st not in ("ok", "backend_unverified"):
        print("        fix: " + v["fix"])
'
info "Full details: python3 .claude/skills/mcp-lifecycle/manage_mcp.py doctor"

# Step 8: Done ----------------------------------------------------------------
printf "\n%b%b========================================================================%b\n" "$GREEN" "$BOLD" "$RESET"
printf "%b%b  ANDROID-RE-AGENT installed!%b\n" "$GREEN" "$BOLD" "$RESET"
printf "%b%b========================================================================%b\n\n" "$GREEN" "$BOLD" "$RESET"
echo "Location: $TARGET_DIR"
[ -f "$MCP_TOOLS/venv.conf" ] && { echo "Venv config ($MCP_TOOLS/venv.conf):"; sed 's/^/  /' "$MCP_TOOLS/venv.conf"; }
echo ""
echo "Run the agent by opening your CLI inside the home dir (restart first so MCPs attach):"
echo "  cd $TARGET_DIR && opencode      # or: claude"
echo ""
echo "Lifecycle:  $TARGET_DIR/update.sh   •   $TARGET_DIR/uninstall.sh"
echo ""
