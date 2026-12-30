#!/usr/bin/env python3
"""
MCP server installer / tester / doctor / uninstaller for OpenCode and Claude Code.
Engines: jadx-headless (1013503897/jadx-headless-mcp) and the ghidra-mcp bridge
(bethington/ghidra-mcp); llm-re-wiki is delegated to its own registrar.

Normally driven by the repo's install.sh / uninstall.sh. `doctor` is the preflight the
agent runs before analysis; `set-ghidra` records an existing Ghidra path; `download-ghidra`
fetches the latest official release (used by install.sh only when the user chooses it).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

# Root for binaries + project config. ANDRE_HOME (set by a global install) wins, so
# the toolkit works from any directory depth; otherwise it's the repo root (dev mode).
WORKSPACE_ROOT = Path(os.environ.get("ANDRE_HOME") or Path(__file__).resolve().parents[3])
MCP_TOOLS_DIR = WORKSPACE_ROOT / ".mcp-tools"
JADX_DIR = MCP_TOOLS_DIR / "jadx-headless"
GHIDRA_DIR = MCP_TOOLS_DIR / "ghidra-mcp"
DEFAULT_GHIDRA_BRIDGE_VENV = MCP_TOOLS_DIR / "ghidra-mcp-bridge" / ".venv"
GHIDRA_WRAPPER = MCP_TOOLS_DIR / "ghidra-mcp-serve.sh"
GHIDRA_LOG = MCP_TOOLS_DIR / "ghidra-headless.log"
VENV_CONF = MCP_TOOLS_DIR / "venv.conf"  # persists chosen/reused venv paths + ownership flags
CLAUDE_MCP_JSON = WORKSPACE_ROOT / ".mcp.json"
OPENCODE_JSON = WORKSPACE_ROOT / "opencode.json"

# User/global scope targets (for an installed agent usable from any project).
_XDG = Path(os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config"))
OPENCODE_GLOBAL_JSON = _XDG / "opencode" / "opencode.json"
USE_GLOBAL = False  # set by --global on install/uninstall → register at user scope

JADX_REPO = "1013503897/jadx-headless-mcp"
JADX_FALLBACK_VERSION = "0.7.1"

GHIDRA_REPO = "bethington/ghidra-mcp"

# llm-re-wiki is a USER-SCOPED, machine-wide knowledge base that ships its own
# multi-agent registrar. We delegate to it instead of re-implementing registration.
WIKI_ROOT = Path(os.environ.get("LLM_RE_WIKI_ROOT") or (Path.home() / ".llm-re-wiki"))

GHIDRA_CONF = MCP_TOOLS_DIR / "ghidra.conf"  # persists the user's Ghidra install dir


def log(msg: str) -> None:
    print(f"[mcp-manager] {msg}")


# ---------------------------------------------------------------------------
# Platform / Ghidra helpers (generic — no hardcoded paths)
# ---------------------------------------------------------------------------

def ghidra_platform_dir() -> str:
    """Ghidra's per-platform native dir name for the current OS/arch."""
    import platform
    mach = platform.machine().lower()
    arm = mach in ("arm64", "aarch64")
    if sys.platform == "darwin":
        return "mac_arm_64" if arm else "mac_x86_64"
    if sys.platform.startswith("linux"):
        return "linux_arm_64" if arm else "linux_x86_64"
    if os.name == "nt" or sys.platform.startswith("win"):
        return "win_x86_64"
    return f"{sys.platform}_{mach}"


def _ghidra_dir_from_conf() -> str | None:
    if GHIDRA_CONF.is_file():
        for line in GHIDRA_CONF.read_text(encoding="utf-8").splitlines():
            if line.strip().startswith("GHIDRA_INSTALL_DIR="):
                val = line.split("=", 1)[1].strip().strip('"').strip("'")
                if val:
                    return val
    return None


def get_ghidra_dir() -> str | None:
    """Ghidra install dir. The RECORDED path (ghidra.conf, chosen at install via
    set-ghidra) wins; the GHIDRA_INSTALL_DIR env var is only a fallback. (Env used to
    win, so a stale env silently overrode a fresh install — doctor then checked the
    wrong Ghidra.)"""
    return _ghidra_dir_from_conf() or (os.environ.get("GHIDRA_INSTALL_DIR") or None)


def save_ghidra_dir(path: str) -> None:
    MCP_TOOLS_DIR.mkdir(parents=True, exist_ok=True)
    GHIDRA_CONF.write_text(f"GHIDRA_INSTALL_DIR={path}\n", encoding="utf-8")


def ghidra_decompiler_status(ghidra_dir: str | None) -> dict:
    """Whether this Ghidra install has the native decompiler for THIS platform."""
    if not ghidra_dir:
        return {"ghidra_dir": None, "exists": False, "decompiler_present": False,
                "note": "No Ghidra path set (pass --ghidra to install.sh or export GHIDRA_INSTALL_DIR)."}
    gdir = Path(ghidra_dir).expanduser()
    if not gdir.is_dir():
        return {"ghidra_dir": str(gdir), "exists": False, "decompiler_present": False,
                "note": "Ghidra path does not exist."}
    plat = ghidra_platform_dir()
    exe = "decompile.exe" if plat.startswith("win") else "decompile"
    decomp = gdir / "Ghidra" / "Features" / "Decompiler" / "os" / plat / exe
    present = decomp.is_file()
    return {
        "ghidra_dir": str(gdir), "exists": True, "platform": plat,
        "decompiler_present": present,
        "note": None if present else (
            f"Missing native decompiler for {plat} ({decomp}). This install cannot decompile "
            "on this platform — rebuild native components (support/buildNatives) or use a complete build."),
    }


def check_jdk_17() -> str:
    """Verify java is on PATH and is JDK 17+."""
    java_bin = shutil.which("java")
    if not java_bin:
        sys.exit("[!] Error: 'java' not found on PATH. Required JDK 17+.")

    proc = subprocess.run([java_bin, "-version"], capture_output=True, text=True)
    version_output = proc.stderr + proc.stdout
    match = re.search(r'version "(\d+)', version_output)
    if not match or int(match.group(1)) < 17:
        sys.exit(f"[!] Error: JDK 17+ required.\n{version_output.strip()}")
    log(f"Verified Java runtime: {version_output.splitlines()[0]}")
    return java_bin


def fetch_jadx_release_metadata() -> tuple[str, str, str | None]:
    """Return (version, jar_download_url, sha256_download_url) from GitHub API."""
    api_url = f"https://api.github.com/repos/{JADX_REPO}/releases/latest"
    req = urllib.request.Request(api_url, headers={"User-Agent": "re-agent-mcp-installer"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        tag = data["tag_name"].lstrip("v")
        jar_url, sha_url = None, None
        for asset in data.get("assets", []):
            name = asset["name"]
            if name.endswith("-all.jar"):
                jar_url = asset["browser_download_url"]
            elif name == "jadx-headless-mcp.sha256":
                sha_url = asset["browser_download_url"]
        if jar_url:
            return tag, jar_url, sha_url
    except Exception as exc:
        log(f"GitHub API lookup warning ({exc}), falling back to v{JADX_FALLBACK_VERSION}...")

    base = f"https://github.com/{JADX_REPO}/releases/download/v{JADX_FALLBACK_VERSION}"
    return (
        JADX_FALLBACK_VERSION,
        f"{base}/jadx-headless-mcp-{JADX_FALLBACK_VERSION}-all.jar",
        f"{base}/jadx-headless-mcp.sha256",
    )


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def install_jadx(build_from_source: bool = False, max_ram_pct: int = 60, timeout_ms: int = 90000) -> None:
    check_jdk_17()
    JADX_DIR.mkdir(parents=True, exist_ok=True)

    if build_from_source:
        src_dir = JADX_DIR / "src"
        if not src_dir.exists():
            log(f"Cloning https://github.com/{JADX_REPO}.git ...")
            subprocess.run(["git", "clone", "--depth", "1", f"https://github.com/{JADX_REPO}.git", str(src_dir)], check=True)
        log("Building portable fat JAR via ./gradlew shadowJar ...")
        gradlew = "./gradlew.bat" if os.name == "nt" else "./gradlew"
        subprocess.run([gradlew, "shadowJar"], cwd=src_dir, check=True)
        jars = list((src_dir / "build" / "libs").glob("jadx-headless-mcp-*-all.jar"))
        if not jars:
            sys.exit("[!] Gradle build finished, but fat JAR was not found in build/libs/.")
        target_jar = JADX_DIR / "jadx-headless-mcp-all.jar"
        shutil.copy2(jars[0], target_jar)
        stable_jar = target_jar
    else:
        version, jar_url, sha_url = fetch_jadx_release_metadata()
        target_jar = JADX_DIR / f"jadx-headless-mcp-{version}-all.jar"
        if not target_jar.exists():
            log(f"Downloading {jar_url} ...")
            urllib.request.urlretrieve(jar_url, target_jar)
        else:
            log(f"Using cached JAR: {target_jar}")

        if sha_url:
            try:
                req = urllib.request.Request(sha_url, headers={"User-Agent": "re-agent-mcp-installer"})
                with urllib.request.urlopen(req, timeout=10) as resp:
                    expected_sha = resp.read().decode("utf-8").strip().split()[0].lower()
                actual_sha = sha256_file(target_jar)
                if actual_sha != expected_sha:
                    target_jar.unlink(missing_ok=True)
                    sys.exit(f"[!] SHA-256 mismatch!\nExpected: {expected_sha}\nActual:   {actual_sha}")
                log(f"SHA-256 verified OK: {actual_sha}")
            except Exception as exc:
                log(f"Note: Could not verify remote .sha256 ({exc}); local SHA-256: {sha256_file(target_jar)}")

        stable_jar = JADX_DIR / "jadx-headless-mcp-all.jar"
        shutil.copy2(target_jar, stable_jar)

    jvm_args = [
        f"-XX:MaxRAMPercentage={float(max_ram_pct)}",
        "-Djava.awt.headless=true",
        "-jar",
        str(stable_jar.resolve()),
        "--decompile-timeout-ms",
        str(timeout_ms),
    ]
    register_configs("jadx-headless", "java", jvm_args)
    test_mcp_stdio("jadx-headless")


def _find_python_310_plus() -> str | None:
    """A Python >= 3.10 interpreter (the ghidra-mcp bridge's `mcp` dep requires it)."""
    seen: set[str] = set()
    for name in ("python3.13", "python3.12", "python3.11", "python3.10", "python3", "python"):
        p = shutil.which(name)
        if not p or p in seen:
            continue
        seen.add(p)
        try:
            out = subprocess.run([p, "-c", "import sys;print('%d.%d' % sys.version_info[:2])"],
                                 capture_output=True, text=True, timeout=10).stdout.strip()
            maj, minor = (int(x) for x in out.split("."))
            if (maj, minor) >= (3, 10):
                return p
        except Exception:
            continue
    if sys.version_info >= (3, 10):
        return sys.executable
    return None


def _read_conf(path: Path) -> dict[str, str]:
    """Read simple KEY=VALUE config file written by install.sh."""
    out: dict[str, str] = {}
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, v = s.split("=", 1)
            out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def get_ghidra_bridge_venv() -> tuple[Path, bool]:
    """Return (bridge_venv_path, owned_by_installer). Defaults to .mcp-tools/ghidra-mcp-bridge/.venv (owned)."""
    cfg = _read_conf(VENV_CONF)
    raw = cfg.get("GHIDRA_BRIDGE_VENV")
    if raw:
        owned = cfg.get("GHIDRA_BRIDGE_VENV_OWNED", "0") == "1"
        return Path(raw).expanduser(), owned
    return DEFAULT_GHIDRA_BRIDGE_VENV, True


def ghidra_headless_status() -> dict:
    """Check the headless ghidra-mcp artifacts built by install.sh."""
    jars = sorted(str(p) for p in (GHIDRA_DIR / "target").glob("GhidraMCP-*.jar")) if (GHIDRA_DIR / "target").is_dir() else []
    bridge_venv, bridge_owned = get_ghidra_bridge_venv()
    bridge_bin = bridge_venv / "bin" / "bridge-mcp-ghidra"
    bridge_present = bridge_bin.is_file()
    wrapper_present = GHIDRA_WRAPPER.is_file() and os.access(GHIDRA_WRAPPER, os.X_OK)
    installed = bool(jars) and bridge_present and wrapper_present
    missing = []
    if not jars:
        missing.append("headless server JAR (target/GhidraMCP-*.jar)")
    if not bridge_present:
        missing.append(f"bridge binary ({bridge_bin})")
    if not wrapper_present:
        missing.append(f"executable launcher ({GHIDRA_WRAPPER})")
    return {
        "installed": installed,
        "server_jars": jars,
        "bridge_venv": str(bridge_venv),
        "bridge_venv_owned": bridge_owned,
        "bridge_binary": str(bridge_bin) if bridge_present else None,
        "launcher": str(GHIDRA_WRAPPER) if wrapper_present else None,
        "log": str(GHIDRA_LOG),
        "missing": missing,
        "note": None if installed else (
            f"Headless ghidra-mcp incomplete (missing: {', '.join(missing)}). "
            "Run ./install.sh --ghidra <dir> to build it (requires Ghidra 12.2, JDK 25, Maven 3.9+, Python 3.10+)."
        ),
    }


def install_ghidra() -> bool:
    """Register the built headless ghidra-mcp launcher.

    The headless server JAR, bridge venv, and ghidra-mcp-serve.sh wrapper are built
    once by install.sh (requires Ghidra 12.2, JDK 25, Maven 3.9+, Python 3.10+). This
    command only (re-)registers that launcher so update.sh stays idempotent and never
    overwrites it with a legacy bare bridge-mcp-ghidra entry.
    """
    st = ghidra_headless_status()
    if not st["installed"]:
        log("[!] " + (st["note"] or "Headless ghidra-mcp is not built yet."))
        return False

    register_configs("ghidra-mcp", str(GHIDRA_WRAPPER.resolve()), [])
    log(f"Registered headless ghidra-mcp launcher: {GHIDRA_WRAPPER}")
    return True


def download_ghidra(dest_dir: str | None = None) -> str | None:
    """Download + extract the latest official Ghidra public release, then record it via
    set-ghidra. NOTE: the official zip ships prebuilt natives only for some platforms
    (e.g. Linux/Windows x86_64) — on macOS the decompiler is missing and must be built
    (build-ghidra-natives) or Ghidra installed via Homebrew. Non-fatal: returns the
    install dir, or None on failure."""
    import zipfile

    api = "https://api.github.com/repos/NationalSecurityAgency/ghidra/releases/latest"
    try:
        req = urllib.request.Request(api, headers={"User-Agent": "re-agent-installer"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        log(f"[!] Could not query Ghidra releases ({exc}). Download from "
            "https://github.com/NationalSecurityAgency/ghidra/releases and use --ghidra <dir>.")
        return None

    url = name = None
    for a in data.get("assets", []):
        if a["name"].startswith("ghidra_") and "PUBLIC" in a["name"] and a["name"].endswith(".zip"):
            url, name = a["browser_download_url"], a["name"]
            break
    if not url:
        log("[!] No Ghidra public .zip asset in the latest release.")
        return None

    dest = (Path(dest_dir).expanduser() if dest_dir else (WORKSPACE_ROOT / "ghidra"))
    dest.mkdir(parents=True, exist_ok=True)
    zpath = dest / name
    log(f"Downloading Ghidra ({name}, ~400 MB): {url}")
    try:
        urllib.request.urlretrieve(url, zpath)
    except Exception as exc:
        log(f"[!] Ghidra download failed ({exc}).")
        return None

    log("Extracting ...")
    top = None
    try:
        with zipfile.ZipFile(zpath) as z:
            names = z.namelist()
            top = names[0].split("/")[0] if names else None
            z.extractall(dest)
    except Exception as exc:
        log(f"[!] Extract failed ({exc}).")
        return None
    finally:
        zpath.unlink(missing_ok=True)

    ghidra_dir = dest / top if top else None
    if not ghidra_dir or not ghidra_dir.is_dir():
        cands = [p for p in dest.iterdir() if p.is_dir() and p.name.startswith("ghidra_")]
        ghidra_dir = cands[0] if cands else None
    if not ghidra_dir:
        log("[!] Could not locate the extracted Ghidra directory.")
        return None

    save_ghidra_dir(str(ghidra_dir))
    st = ghidra_decompiler_status(str(ghidra_dir))
    log(f"Ghidra installed at {ghidra_dir}  (decompiler_present={st.get('decompiler_present')}).")
    if not st.get("decompiler_present"):
        log(f"[!] This Ghidra build has no native decompiler for {st.get('platform')}. Build it "
            f"(`manage_mcp.py build-ghidra-natives`, JDK 21+ & a C++ compiler) or use a Ghidra "
            f"distribution that ships it.")
    log("Note: the native engine runs HEADLESS — install.sh builds ghidra-mcp against this Ghidra and "
        "auto-starts the server via .mcp-tools/ghidra-mcp-serve.sh. No GUI, extension, or plugin is needed.")
    return str(ghidra_dir)


def _wiki_paths() -> tuple[Path, Path]:
    """Return (venv_python, register.py) for the installed llm-re-wiki, or exit with guidance."""
    register = WIKI_ROOT / ".kb" / "mcp" / "register.py"
    venv_py = WIKI_ROOT / ".kb" / "scripts" / ".venv" / "bin" / "python"
    python = venv_py if venv_py.exists() else Path(sys.executable)
    if not register.exists():
        sys.exit(
            f"[!] llm-re-wiki not found at {WIKI_ROOT}.\n"
            "    Install it (https://github.com/fatalSec/LLM-RE-WIKI):\n"
            "      curl -fsSL https://raw.githubusercontent.com/fatalSec/LLM-RE-WIKI/main/install.sh | bash\n"
            "    Or set LLM_RE_WIKI_ROOT to an existing checkout."
        )
    return python, register


def wiki(sub_action: str, agent: str = "claude") -> None:
    """Delegate llm-re-wiki lifecycle to its own registrar (detect|status|add|remove).

    llm-re-wiki owns its registration logic (user/global scope, JSONC-safe, backups,
    multi-agent). We do NOT duplicate it here; we shell its register.py with its own venv.
    """
    python, register = _wiki_paths()
    if sub_action == "test":
        # Start-up self-test: can the registered KB server actually run? (venv on 3.10+ with `mcp`)
        venv_py = WIKI_ROOT / ".kb" / "scripts" / ".venv" / "bin" / "python"
        health = _wiki_venv_health(venv_py)
        if not health["mcp_importable"]:
            log(f"[!] {health['note']}")
            sys.exit(1)
        server = WIKI_ROOT / ".kb" / "mcp" / "server.py"
        sys.exit(0 if test_mcp_stdio("llm-re-wiki", cmd=[str(venv_py), str(server)]) else 1)
    if sub_action == "status":
        proc = subprocess.run([str(python), str(register), "status", "--agent", agent], capture_output=True, text=True)
        print(json.dumps({"server": "llm-re-wiki", "agent": agent, "registered": proc.returncode == 0}, indent=2))
        return
    # detect | add | remove -> stream the registrar's own output
    args = [str(python), str(register), sub_action]
    if sub_action in ("add", "remove"):
        args += ["--agent", agent]
    proc = subprocess.run(args, text=True)
    sys.exit(proc.returncode)


def load_json(path: Path, default: dict) -> dict:
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            log(f"Warning: {path} had invalid JSON; backing up to {path}.bak")
            shutil.copy2(path, f"{path}.bak")
    return default


def save_json(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def register_configs(server_name: str, command: str, args: list[str]) -> None:
    """Register an MCP server for Claude Code and OpenCode.

    USE_GLOBAL (--global) registers at **user scope** so the server attaches in every
    project (Claude `-s user`; OpenCode's global `~/.config/opencode/opencode.json`).
    Otherwise it writes project-local config (dev mode).
    """
    scope = "user" if USE_GLOBAL else "project"

    # 1. Claude Code
    if USE_GLOBAL:
        if shutil.which("claude"):
            subprocess.run(["claude", "mcp", "remove", "-s", "user", server_name], capture_output=True)
            rc = subprocess.run(["claude", "mcp", "add", server_name, "-s", "user", "--", command, *args],
                                capture_output=True, text=True)
            if rc.returncode == 0:
                log("Registered with `claude mcp` CLI (user scope).")
            else:
                log(f"[!] `claude mcp add` (user scope) failed: {(rc.stderr or rc.stdout).strip()[:200]}")
        else:
            log("Claude Code CLI not found — skipped Claude user-scope registration.")
    else:
        claude_cfg = load_json(CLAUDE_MCP_JSON, {"mcpServers": {}})
        claude_cfg.setdefault("mcpServers", {})[server_name] = {"type": "stdio", "command": command, "args": args}
        save_json(CLAUDE_MCP_JSON, claude_cfg)
        log(f"Updated Claude Code project config: {CLAUDE_MCP_JSON}")
        if shutil.which("claude"):
            subprocess.run(["claude", "mcp", "remove", server_name], capture_output=True)
            subprocess.run(["claude", "mcp", "add", server_name, "-s", "project", "--", command, *args], capture_output=True)
            log("Registered with `claude mcp` CLI (project scope).")

    # 2. OpenCode — prefer the `opencode` CLI so the entry lands in the location the
    #    installed OpenCode version expects (current versions use `mcp.servers.*`;
    #    hand-writing flat `mcp.<name>` can silently not load). Fall back to JSON.
    if USE_GLOBAL and shutil.which("opencode"):
        subprocess.run(["opencode", "mcp", "remove", server_name], capture_output=True)
        r = subprocess.run(["opencode", "mcp", "add", "--global", server_name, "--", command, *args],
                           capture_output=True, text=True)
        if r.returncode == 0:
            log("Registered with `opencode mcp add --global`.")
            return
        log(f"`opencode mcp add` failed ({(r.stderr or r.stdout).strip()[:200]}); writing config directly.")
    oc_path = OPENCODE_GLOBAL_JSON if USE_GLOBAL else OPENCODE_JSON
    oc_path.parent.mkdir(parents=True, exist_ok=True)
    opencode_cfg = load_json(oc_path, {"$schema": "https://opencode.ai/config.json", "mcp": {}})
    opencode_cfg.setdefault("$schema", "https://opencode.ai/config.json")
    # Current OpenCode reads servers under mcp.servers; write there when using the global file.
    table = opencode_cfg.setdefault("mcp", {})
    if USE_GLOBAL:
        table = table.setdefault("servers", {})
    table[server_name] = {"type": "local", "command": [command, *args], "enabled": True}
    save_json(oc_path, opencode_cfg)
    log(f"Updated OpenCode config ({scope} scope): {oc_path}")


UNIDBG_MCP_URL = "http://localhost:9239/mcp"


def register_http_configs(server_name: str, url: str) -> None:
    """Register an HTTP (Streamable HTTP) MCP server for Claude Code and OpenCode.

    Used for unidbg's MCP debugger, which is served by a *live* harness at `url`.
    Unlike the stdio engines, it is ready only while a harness has started it;
    registration just points the clients at the endpoint.
    """
    scope = "user" if USE_GLOBAL else "project"

    # 1. Claude Code — HTTP transport
    if shutil.which("claude"):
        rm = ["claude", "mcp", "remove"] + (["-s", "user"] if USE_GLOBAL else []) + [server_name]
        subprocess.run(rm, capture_output=True)
        add = ["claude", "mcp", "add", "--transport", "http"] + (["-s", "user"] if USE_GLOBAL else []) + [server_name, url]
        rc = subprocess.run(add, capture_output=True, text=True)
        if rc.returncode == 0:
            log(f"Registered HTTP MCP with `claude mcp` CLI ({scope} scope).")
        else:
            log(f"[!] `claude mcp add --transport http` failed: {(rc.stderr or rc.stdout).strip()[:200]}")
    else:
        claude_cfg = load_json(CLAUDE_MCP_JSON, {"mcpServers": {}})
        claude_cfg.setdefault("mcpServers", {})[server_name] = {"type": "http", "url": url}
        save_json(CLAUDE_MCP_JSON, claude_cfg)
        log(f"Updated Claude Code project config (HTTP): {CLAUDE_MCP_JSON}")

    # 2. OpenCode — remote MCP entry (written directly; the CLI's add is for local commands).
    #    Registered DISABLED by default: this endpoint only exists while a unidbg harness is
    #    running, so an enabled remote entry would show "failed" (connection refused) at every
    #    startup. Enable it (or just `curl` http://localhost:9239/mcp) when a live harness is up.
    oc_path = OPENCODE_GLOBAL_JSON if USE_GLOBAL else OPENCODE_JSON
    oc_path.parent.mkdir(parents=True, exist_ok=True)
    opencode_cfg = load_json(oc_path, {"$schema": "https://opencode.ai/config.json", "mcp": {}})
    opencode_cfg.setdefault("$schema", "https://opencode.ai/config.json")
    table = opencode_cfg.setdefault("mcp", {})
    if USE_GLOBAL:
        table = table.setdefault("servers", {})
    table[server_name] = {"type": "remote", "url": url, "enabled": False}
    save_json(oc_path, opencode_cfg)
    log(f"Updated OpenCode config (HTTP, {scope} scope, disabled by default): {oc_path}")


def install_unidbg_mcp() -> bool:
    """Register the unidbg MCP debugger (HTTP). The server itself is started by a live
    unidbg harness (console `mcp` / `McpToolkit`); this only points the clients at it."""
    register_http_configs("unidbg-mcp", UNIDBG_MCP_URL)
    log(f"unidbg-mcp registered at {UNIDBG_MCP_URL} (OpenCode: disabled by default). The endpoint "
        f"exists only while a unidbg harness is running — enable it or `curl` it then "
        f"(see the native-analysis unidbg-harness skill).")
    return True


def check_status(server_name: str) -> None:
    """Non-destructive status check outputting JSON (checks both project and user scope)."""
    if server_name == "llm-re-wiki":
        wiki("status")
        return
    reg = _registered(server_name)
    registered = _mcp_registered(reg)

    binary_exists = False
    if server_name == "jadx-headless":
        binary_exists = (JADX_DIR / "jadx-headless-mcp-all.jar").exists()
    elif server_name in ("ghidra-mcp", "ghidra-headless"):
        binary_exists = ghidra_headless_status()["installed"]
    else:
        binary_exists = registered

    print(json.dumps({
        "server": server_name,
        "installed": registered and binary_exists,
        "binary_exists": binary_exists,
        "registered": reg,
    }, indent=2))


def test_mcp_stdio(server_name: str, timeout: float = 45.0, cmd: list[str] | None = None) -> bool:
    """Verify an MCP server over stdio (initialize + tools/list).

    Reads the server's stdout until the tools/list response arrives, then terminates it.
    It must NOT wait for the process to exit — MCP servers stay running after answering,
    so a `communicate()`-based wait always times out regardless of health. Non-fatal:
    returns True only on a confirmed tool list, False otherwise, and never sys.exits
    (a slow/unconfirmed probe is not proof the server is broken).
    """
    import queue
    import threading
    import time

    # An explicit command (e.g. the KB server, registered by its own registrar) skips config lookup.
    entry = {"command": cmd[0], "args": cmd[1:]} if cmd else None
    claude_cfg = load_json(CLAUDE_MCP_JSON, {"mcpServers": {}})
    if not entry:
        entry = claude_cfg.get("mcpServers", {}).get(server_name)
    if not entry:
        for oc in (OPENCODE_JSON, OPENCODE_GLOBAL_JSON):  # project, then global (flat or mcp.servers)
            if oc.exists():
                mcp = load_json(oc, {"mcp": {}}).get("mcp", {}) or {}
                srv = mcp.get("servers", {}) if isinstance(mcp.get("servers"), dict) else {}
                op_entry = mcp.get(server_name) or srv.get(server_name) or {}
                cmd0 = op_entry.get("command", [])
                if cmd0:
                    entry = {"command": cmd0[0], "args": cmd0[1:]}
                    break
    if not entry:
        log(f"[!] Server '{server_name}' is not registered (checked {CLAUDE_MCP_JSON}, {OPENCODE_JSON}, {OPENCODE_GLOBAL_JSON}). Run install first.")
        return False

    cmd = [entry["command"], *entry.get("args", [])]
    log(f"Spawning stdio self-test (<= {int(timeout)}s): {' '.join(cmd)}")

    payload = (
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "mcp-manager-selftest", "version": "1.0.0"}}}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}) + "\n"
    )

    try:
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, bufsize=1)
    except Exception as exc:
        log(f"[!] Could not launch '{server_name}': {exc}")
        return False

    q: "queue.Queue" = queue.Queue()

    def _reader(pipe, tag):
        try:
            for line in pipe:
                q.put((tag, line))
        except Exception:
            pass
        finally:
            q.put((tag, None))

    threading.Thread(target=_reader, args=(proc.stdout, "out"), daemon=True).start()
    threading.Thread(target=_reader, args=(proc.stderr, "err"), daemon=True).start()

    try:
        proc.stdin.write(payload)
        proc.stdin.flush()
    except Exception:
        pass  # server may have exited early; readers surface it

    tools_found: list = []
    stderr_tail: list = []
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            tag, line = q.get(timeout=0.5)
        except queue.Empty:
            if proc.poll() is not None:
                break  # server exited without answering
            continue
        if line is None:
            continue
        if tag == "err":
            stderr_tail.append(line)
            continue
        s = line.strip()
        if s.startswith("{"):
            try:
                msg = json.loads(s)
            except Exception:
                continue
            if msg.get("id") == 2 and "result" in msg:
                tools_found = [t.get("name") for t in msg["result"].get("tools", [])]
                break

    # Always clean up the server we spawned.
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass

    if not tools_found:
        tail = "".join(stderr_tail[-15:]).strip()
        log(f"[!] Self-test did not confirm '{server_name}' within {int(timeout)}s — "
            "it is still installed and registered and should attach after an agent restart; "
            "this probe does not prove it is broken.")
        if tail:
            print("    server stderr (tail):\n" + tail)
        return False

    log(f"SUCCESS! '{server_name}' responded over stdio with {len(tools_found)} tools.")
    print("  Sample tools:", ", ".join([t for t in tools_found[:10] if t]), "...")
    return True


def uninstall_mcp(server_name: str, purge_files: bool = False) -> None:
    """Remove an MCP server from Claude Code (.mcp.json + CLI) and OpenCode (opencode.json)."""
    removed_any = False

    if CLAUDE_MCP_JSON.exists():
        claude_cfg = load_json(CLAUDE_MCP_JSON, {"mcpServers": {}})
        if server_name in claude_cfg.get("mcpServers", {}):
            del claude_cfg["mcpServers"][server_name]
            save_json(CLAUDE_MCP_JSON, claude_cfg)
            log(f"Removed '{server_name}' from {CLAUDE_MCP_JSON}")
            removed_any = True

    if shutil.which("claude"):
        for scope in ("project", "user", "local"):
            subprocess.run(["claude", "mcp", "remove", "-s", scope, server_name], capture_output=True)

    if shutil.which("opencode"):
        subprocess.run(["opencode", "mcp", "remove", server_name], capture_output=True)

    for oc in (OPENCODE_JSON, OPENCODE_GLOBAL_JSON):  # project + global, both flat and mcp.servers
        if oc.exists():
            opencode_cfg = load_json(oc, {"mcp": {}})
            mcp = opencode_cfg.get("mcp", {})
            changed = False
            for table in (mcp, mcp.get("servers", {}) if isinstance(mcp.get("servers"), dict) else {}):
                if server_name in table:
                    del table[server_name]
                    changed = True
            if changed:
                save_json(oc, opencode_cfg)
                log(f"Removed '{server_name}' from {oc}")
                removed_any = True

    if purge_files:
        if server_name == "jadx-headless" and JADX_DIR.exists():
            shutil.rmtree(JADX_DIR)
            log(f"Purged directory: {JADX_DIR}")
        elif server_name in ("ghidra-mcp", "ghidra-headless"):
            bridge_venv, bridge_owned = get_ghidra_bridge_venv()
            targets: list[Path] = [GHIDRA_DIR, GHIDRA_WRAPPER, GHIDRA_LOG, GHIDRA_CONF]
            if bridge_owned:
                # Only remove the venv if install.sh created it — never delete a user-reused venv!
                targets.append(bridge_venv.parent if bridge_venv == DEFAULT_GHIDRA_BRIDGE_VENV else bridge_venv)
            elif bridge_venv.exists():
                log(f"Kept user-owned/reused bridge venv: {bridge_venv}")
            for target in targets:
                if target.is_dir():
                    shutil.rmtree(target)
                    log(f"Purged directory: {target}")
                elif target.exists():
                    target.unlink()
                    log(f"Purged file: {target}")

    if not removed_any:
        log(f"Server '{server_name}' was not found in active configs.")
    else:
        log(f"Uninstalled '{server_name}' cleanly.")


def list_installed() -> None:
    claude_cfg = load_json(CLAUDE_MCP_JSON, {"mcpServers": {}})
    opencode_cfg = load_json(OPENCODE_JSON, {"mcp": {}})
    opencode_global = load_json(OPENCODE_GLOBAL_JSON, {"mcp": {}})

    print("\n=== Claude Code (.mcp.json, project scope) ===")
    for k, v in claude_cfg.get("mcpServers", {}).items():
        print(f"  - {k}: {v.get('command')} {' '.join(v.get('args', []))}")

    print("\n=== Claude Code (user scope probe) ===")
    for k in ("jadx-headless", "ghidra-mcp", "llm-re-wiki"):
        if _registered(k).get("claude_user"):
            print(f"  - {k}: registered")

    print("\n=== OpenCode (opencode.json, project scope) ===")
    for k, v in (opencode_cfg.get("mcp", {}) or {}).items():
        if isinstance(v, dict) and k != "servers":
            cmd = " ".join(v.get("command", []))
            print(f"  - {k} (enabled={v.get('enabled', True)}): {cmd}")

    print(f"\n=== OpenCode ({OPENCODE_GLOBAL_JSON}, global scope) ===")
    gmcp = opencode_global.get("mcp", {}) or {}
    for k, v in gmcp.items():
        if k == "servers" and isinstance(v, dict):
            for sk, sv in v.items():
                if isinstance(sv, dict):
                    cmd = " ".join(sv.get("command", []))
                    print(f"  - {sk} (enabled={sv.get('enabled', True)}): {cmd}")
        elif isinstance(v, dict):
            cmd = " ".join(v.get("command", []))
            print(f"  - {k} (enabled={v.get('enabled', True)}): {cmd}")
    print()


def _registered(server_name: str) -> dict:
    claude_cfg = load_json(CLAUDE_MCP_JSON, {"mcpServers": {}})
    def _oc_has(cfg: dict) -> bool:
        mcp = cfg.get("mcp", {}) or {}
        srv = mcp.get("servers", {}) if isinstance(mcp.get("servers"), dict) else {}
        return server_name in mcp or server_name in srv
    opencode_cfg = load_json(OPENCODE_JSON, {"mcp": {}})
    opencode_global = load_json(OPENCODE_GLOBAL_JSON, {"mcp": {}})
    claude_user = False
    if shutil.which("claude"):
        try:
            claude_user = subprocess.run(["claude", "mcp", "get", server_name],
                                         capture_output=True, timeout=20).returncode == 0
        except Exception:
            claude_user = False
    return {
        "claude_project": server_name in claude_cfg.get("mcpServers", {}),
        "claude_user": claude_user,
        "opencode_project": _oc_has(opencode_cfg),
        "opencode_global": _oc_has(opencode_global),
    }


def _find_jdk(min_major: int = 21) -> str | None:
    """A JAVA_HOME for a JDK >= min_major (prefers exactly 21, the version Ghidra targets)."""
    import re
    cands: list[str] = []
    if sys.platform == "darwin" and Path("/usr/libexec/java_home").exists():
        for spec in (str(min_major), f"{min_major}+"):
            out = subprocess.run(["/usr/libexec/java_home", "-v", spec], capture_output=True, text=True).stdout.strip()
            if out:
                cands.append(out)
    if os.environ.get("JAVA_HOME"):
        cands.append(os.environ["JAVA_HOME"])
    java = shutil.which("java")
    if java:
        props = subprocess.run([java, "-XshowSettings:properties", "-version"], capture_output=True, text=True).stderr
        m = re.search(r"java\.home = (.+)", props)
        if m:
            cands.append(m.group(1).strip())
    for home in cands:
        jbin = Path(home) / "bin" / "java"
        if not jbin.exists():
            continue
        ver = subprocess.run([str(jbin), "-version"], capture_output=True, text=True).stderr
        m = re.search(r'version "(\d+)', ver)
        if m and int(m.group(1)) >= min_major:
            return home
    return None


def build_ghidra_natives(ghidra_dir: str | None = None) -> bool:
    """Build Ghidra's native components (decompiler etc.) for this platform with the
    bundled Gradle wrapper: `<ghidra>/support/gradle/gradlew buildNatives`. Needs a
    JDK 21+ and a C/C++ toolchain (note: building headless ghidra-mcp v7.1.0 itself
    via install.sh requires JDK 25). Non-fatal: returns True only if the decompiler is
    present afterwards."""
    gdir = ghidra_dir or get_ghidra_dir()
    if not gdir or not Path(gdir).expanduser().is_dir():
        log("[!] No Ghidra install dir (pass a path or run set-ghidra first).")
        return False
    gdir = str(Path(gdir).expanduser())
    if ghidra_decompiler_status(gdir).get("decompiler_present"):
        log("Decompiler already present for this platform — nothing to build.")
        return True
    gradlew = Path(gdir) / "support" / "gradle" / "gradlew"
    if not gradlew.exists():
        log(f"[!] {gradlew} not found — this Ghidra copy can't build its natives.")
        return False
    jdk = _find_jdk(21)
    if not jdk:
        log("[!] Building Ghidra natives needs a JDK 21+ (e.g. `brew install openjdk@21`).")
        return False
    if sys.platform == "darwin":
        if subprocess.run(["xcrun", "--find", "clang++"], capture_output=True).returncode != 0:
            log("[!] No C++ compiler — install the Xcode Command Line Tools: `xcode-select --install`.")
            return False
    elif not any(shutil.which(c) for c in ("c++", "g++", "clang++")):
        log("[!] No C++ compiler found (install build-essential / gcc-c++ / clang).")
        return False
    log(f"Building Ghidra natives with JAVA_HOME={jdk} (Gradle is downloaded on first run; this takes several minutes) ...")
    env = os.environ.copy()
    env["JAVA_HOME"] = jdk
    r = subprocess.run([str(gradlew), "buildNatives"], cwd=str(gradlew.parent), env=env)
    st = ghidra_decompiler_status(gdir)
    if r.returncode == 0 and st.get("decompiler_present"):
        log(f"Native build OK — decompiler present for {st.get('platform')}.")
        return True
    log(f"[!] Native build did not produce the decompiler (gradle exit {r.returncode}). {st.get('note') or ''}")
    return False


def _wiki_venv_health(venv_py: Path) -> dict:
    """Python version of the KB venv and whether it can import `mcp` (needs 3.10+).
    A registered server whose venv fails this check will show as 'failed' in the agent."""
    if not venv_py.exists():
        return {"venv_python": None, "python_version": None, "mcp_importable": False,
                "note": "KB venv missing — re-run install.sh (it rebuilds the KB venv on Python 3.10+)."}
    try:
        p = subprocess.run([str(venv_py), "-c",
                            "import sys\nv='%d.%d.%d' % sys.version_info[:3]\n"
                            "try:\n import mcp; ok=True\nexcept Exception:\n ok=False\nprint(v, ok)"],
                           capture_output=True, text=True, timeout=30)
        ver, ok = (p.stdout.strip().split() + ["?", "False"])[:2]
    except Exception:
        ver, ok = "?", "False"
    importable = ok == "True"
    note = None
    if not importable:
        note = (f"KB venv is Python {ver} and cannot import `mcp` (needs 3.10+), so the KB server "
                "cannot start. Re-run install.sh — it rebuilds the KB venv on Python 3.10+.")
    return {"venv_python": str(venv_py), "python_version": ver, "mcp_importable": importable, "note": note}


def _wiki_article_count() -> int:
    """Count KB articles on disk — Markdown files under WIKI_ROOT, excluding the `.kb`
    tooling dir. A registered KB with 0 articles is installed-but-unpopulated, which
    makes every kb_search inert; -1 means the tree couldn't be read (unknown, not empty)."""
    try:
        return sum(1 for p in WIKI_ROOT.rglob("*.md")
                   if ".kb" not in p.relative_to(WIKI_ROOT).parts)
    except Exception:
        return -1


def _wiki_status_report() -> dict:
    register = WIKI_ROOT / ".kb" / "mcp" / "register.py"
    venv_py = WIKI_ROOT / ".kb" / "scripts" / ".venv" / "bin" / "python"
    installed = register.is_file()
    res = {"installed": installed, "root": str(WIKI_ROOT), "claude": False, "opencode": False}
    if installed:
        res["article_count"] = _wiki_article_count()
        res.update(_wiki_venv_health(venv_py))
        py = str(venv_py) if venv_py.exists() else sys.executable
        for agent in ("claude", "opencode"):
            try:
                p = subprocess.run([py, str(register), "status", "--agent", agent],
                                   capture_output=True, text=True, timeout=30)
                res[agent] = p.returncode == 0
            except Exception:
                res[agent] = False
    return res


# ---------------------------------------------------------------------------
# Readiness model — ONE vocabulary for every capability.
#   installed  : binary/package/files on disk
#   registered : in the agent's MCP config (MCP servers only; null for CLI tools)
#   attached   : present in the LIVE agent session's tool registry — only the AGENT
#                can see this (doctor can't), so doctor reports it as "ask-agent"
#   ready      : can actually do the work. For a backend-dependent MCP (ghidra-mcp)
#                "attached/connected" is NOT "ready": the bridge server can be connected
#                while its backend (a running Ghidra + the GhidraMCP plugin) is absent.
# state is the single verdict doctor can give from on-disk/config facts:
#   ok | not_installed | not_registered | needs_restart | needs_backend | degraded | empty
# ---------------------------------------------------------------------------

OUR_SKILLS = ("apk-repack", "java-analysis", "knowledge-base", "mcp-lifecycle", "native-analysis")


def find_shadows() -> list[dict]:
    """User-level copies of our skills/agent that a host could load instead of this toolkit's.

    Older installs copied skills into the user-level folders; those copies never update.
    """
    home, found = Path.home(), []
    for host, base in (("opencode", _XDG / "opencode"), ("claude", home / ".claude"), ("shared", home / ".agents")):
        for name in OUR_SKILLS:
            d = base / "skills" / name
            if (d / "SKILL.md").is_file() and d.resolve() != (WORKSPACE_ROOT / ".claude/skills" / name).resolve():
                found.append({"host": host, "kind": "skills", "path": str(d), "base": str(base)})
        for sub in ("agents", "agent"):
            f = base / sub / "android-re-agent.md"
            if f.is_file():
                found.append({"host": host, "kind": sub, "path": str(f), "base": str(base)})
    return found


def archive_shadows() -> int:
    """Move (never delete) shadowing copies to <base>/archive/android-re-agent-<date>/."""
    import datetime
    shadows = find_shadows()
    if not shadows:
        log("No shadowing copies found.")
        return 0
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    for s in shadows:
        src = Path(s["path"])
        dest = Path(s["base"]) / "archive" / f"android-re-agent-{stamp}" / s["kind"] / src.name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dest))
        log(f"Archived {src} -> {dest}")
    return 0


def _mcp_registered(reg: dict) -> bool:
    return any(reg.get(k) for k in ("claude_project", "claude_user", "opencode_project", "opencode_global"))


def _readiness(jadx: dict, ghidra: dict, kb: dict, toolchain: dict) -> dict:
    out: dict = {}

    # Skills: a stale user-level copy with the same name can be loaded instead of ours.
    shadows = find_shadows()
    out["skills"] = {
        "kind": "skills", "installed": all((WORKSPACE_ROOT / ".claude/skills" / n / "SKILL.md").is_file() for n in OUR_SKILLS),
        "registered": None, "attached": None, "backend_required": False,
        "state": "shadowed" if shadows else "ok",
        "blocker": ("other copies of this toolkit's skills exist and may load instead: "
                    + ", ".join(s["path"] for s in shadows)) if shadows else None,
        "fix": "user runs `python3 .claude/skills/mcp-lifecycle/manage_mcp.py archive-shadows` (moves them, deletes nothing), then restarts" if shadows else None,
    }

    # jadx-headless (self-contained: attached ⇒ ready)
    j_reg = _mcp_registered(jadx)
    out["jadx_headless"] = {
        "kind": "mcp", "installed": jadx.get("installed"), "registered": j_reg,
        "attached": "ask-agent (its tool registry)", "backend_required": False,
        "state": "ok" if (jadx.get("installed") and j_reg) else ("not_registered" if jadx.get("installed") else "not_installed"),
        "blocker": None if (jadx.get("installed") and j_reg) else "jadx-headless not installed/registered",
        "fix": None if (jadx.get("installed") and j_reg) else "run install.sh, then restart the agent",
        "note": "If registered but its tools aren't in your registry → not attached → restart. Attached ⇒ ready (no backend).",
    }

    # ghidra-mcp (headless server JAR + bridge venv + ghidra-mcp-serve.sh auto-start launcher)
    g_reg = _mcp_registered(ghidra)
    gd, hd = ghidra.get("ghidra", {}), ghidra.get("headless", {})
    decomp = gd.get("decompiler_present")
    if not hd.get("installed"):
        g_state = "not_installed"
        blk = hd.get("note") or "headless ghidra-mcp not built"
        fix = "run ./install.sh --ghidra <dir> (requires Ghidra 12.2, JDK 25, Maven 3.9+, Python 3.10+)"
    elif not g_reg:
        g_state = "not_registered"
        blk = "headless ghidra-mcp artifacts exist but launcher is not registered"
        fix = "run `manage_mcp.py install ghidra-mcp --global` (or ./install.sh --ghidra <dir>), then restart"
    elif decomp is False:
        g_state = "degraded"
        blk = f"Ghidra at {gd.get('ghidra_dir')} has no decompiler for {gd.get('platform')} — native .so analysis cannot run"
        fix = "build it (manage_mcp.py build-ghidra-natives) or use a Ghidra distribution that ships the native decompiler"
    else:
        g_state, blk, fix = "backend_unverified", None, None
    out["ghidra_mcp"] = {
        "kind": "mcp", "installed": hd.get("installed"), "registered": g_reg,
        "attached": "ask-agent (its tool registry)", "backend_required": True,
        "backend": {
            "mode": "headless",
            "ghidra_dir": gd.get("ghidra_dir"),
            "decompiler_present": decomp,
            "launcher": hd.get("launcher"),
            "log": hd.get("log"),
            "server_reachable": "ask-agent (auto-starts via ghidra-mcp-serve.sh; probe with a ghidra-mcp tool)",
        },
        "state": g_state, "blocker": blk, "fix": fix,
        "note": ("Headless mode: ghidra-mcp-serve.sh auto-starts the headless Ghidra server on first use "
                 "(no GUI or plugin needed). On connection errors, check .mcp-tools/ghidra-headless.log."),
    }

    # unidbg (emulation engine: a pinned, SHA-256-verified prebuilt fat jar downloaded into the
    # toolkit home; its MCP is served by a *live* harness, so readiness past "present + registered"
    # can't be probed here).
    unidbg_jar = MCP_TOOLS_DIR / "unidbg" / "unidbg-all.jar"
    unidbg_present = unidbg_jar.is_file()
    u_reg = _mcp_registered(_registered("unidbg-mcp"))
    if not unidbg_present:
        u_state = "not_installed"
        u_blk = "unidbg prebuilt (unidbg-all.jar) not present"
        u_fix = "run ./install.sh (downloads the pinned, checksum-verified unidbg-all.jar)"
    elif not u_reg:
        u_state = "not_registered"
        u_blk = "unidbg prebuilt present but its MCP is not registered"
        u_fix = "run `manage_mcp.py install unidbg-mcp --global` (or ./install.sh), then restart"
    else:
        u_state, u_blk, u_fix = "backend_unverified", None, None
    out["unidbg"] = {
        "kind": "mcp", "installed": unidbg_present, "registered": bool(u_reg),
        "attached": "ask-agent (its tool registry)", "backend_required": True,
        "backend": {
            "jar": str(unidbg_jar),
            "present": unidbg_present,
            "mcp_url": UNIDBG_MCP_URL,
            "mcp_ready": "only while a unidbg harness is live and has started it (console `mcp` / McpToolkit)",
        },
        "state": u_state, "blocker": u_blk, "fix": u_fix,
        "note": ("Emulation engine for the native-analysis unidbg-harness skill. Harnesses compile/run against "
                 "the prebuilt unidbg-all.jar; the unidbg MCP is HTTP (http://localhost:9239/mcp), registered "
                 "DISABLED by default in OpenCode (its endpoint is down until a harness starts it, else it shows "
                 "'failed'). Enable it or `curl` it when a harness is live — the common workflow needs no MCP."),
    }

    # llm-re-wiki (optional; attaches only if its venv can import mcp)
    k_reg = kb.get("installed") and (kb.get("claude") or kb.get("opencode"))
    if not kb.get("installed"):
        k_state, blk, fix = "not_installed", None, "optional — install via install.sh if you want KB grounding"
    elif not k_reg:
        k_state, blk, fix = "not_registered", None, "optional — register via install.sh --kb-path"
    elif kb.get("mcp_importable") is False:
        k_state = "degraded"
        blk = f"KB registered but its server can't start (venv is Python {kb.get('python_version')}, needs 3.10+ with `mcp`)"
        fix = "re-run install.sh (rebuilds the KB venv on 3.10+); until then it shows 'failed' in the agent"
    elif kb.get("article_count") == 0:
        k_state = "empty"
        blk = "KB is registered and its server starts, but holds 0 articles (unpopulated) — every kb_search returns nothing, so KB grounding is inert"
        fix = "re-populate the llm-re-wiki checkout (git pull / re-run its installer) or point --kb-path at a populated dir, then restart; do NOT read an empty KB as 'target unprotected'"
    else:
        k_state, blk, fix = "ok", None, None
    out["llm_re_wiki"] = {
        "kind": "mcp", "optional": True, "installed": kb.get("installed"), "registered": bool(k_reg),
        "attached": "ask-agent", "backend_required": False, "state": k_state, "blocker": blk, "fix": fix,
        "note": "Optional and read-only. If its venv imports `mcp` it will attach and is then ready; a missing KB never blocks analysis.",
    }

    # CLI toolchain (installed ⇒ ready; no attach/backend)
    missing = [k for k, v in (toolchain.get("tools") or {}).items() if not v]
    out["toolchain"] = {
        "kind": "cli", "installed": toolchain.get("all_present"), "registered": None, "attached": None,
        "backend_required": False, "state": "ok" if toolchain.get("all_present") else "not_installed",
        "blocker": None if toolchain.get("all_present") else f"missing: {', '.join(missing)}",
        "fix": None if toolchain.get("all_present") else "install the missing tools (see README prerequisites)",
    }
    return out


def doctor() -> None:
    """One-shot preflight: on-disk + config state of every tool/MCP, as JSON, plus a
    uniform `readiness` verdict per capability (see the readiness model above).

    NOTE: doctor sees installed/registered/backend-on-disk. It CANNOT see whether an MCP
    is ATTACHED to a live session, nor whether ghidra-mcp's backend (a running Ghidra) is
    reachable — those are the agent's to confirm by calling a tool. After installing, restart.
    """
    import platform as _plat

    toolchain = {}
    apk_tools = WORKSPACE_ROOT / ".claude" / "skills" / "apk-repack" / "apk_tools.py"
    if apk_tools.is_file():
        try:
            p = subprocess.run([sys.executable, str(apk_tools), "check"],
                               capture_output=True, text=True, timeout=60)
            toolchain = json.loads(p.stdout or "{}")
        except Exception as exc:
            toolchain = {"error": str(exc)}

    jadx = {"installed": (JADX_DIR / "jadx-headless-mcp-all.jar").exists(), **_registered("jadx-headless")}

    gdir = get_ghidra_dir()
    hs = ghidra_headless_status()
    ghidra = {"bridge_installed": bool(hs["bridge_binary"]), **_registered("ghidra-mcp"),
              "ghidra": ghidra_decompiler_status(gdir), "headless": hs}

    cfg = _read_conf(VENV_CONF)
    tools_venv = cfg.get("TOOLS_VENV")
    tools_py = str(Path(tools_venv).expanduser() / "bin" / "python") if tools_venv else None
    solver_py = tools_py if (tools_py and Path(tools_py).is_file()) else sys.executable
    solvers = {"python": solver_py}
    for mod in ("unicorn", "z3"):
        try:
            subprocess.run([solver_py, "-c", f"import {mod}"], capture_output=True, timeout=20, check=True)
            solvers[mod] = True
        except Exception:
            solvers[mod] = False
    apkid_bin = shutil.which("apkid")
    if not apkid_bin and tools_venv:
        cand = Path(tools_venv).expanduser() / "bin" / "apkid"
        if cand.is_file():
            apkid_bin = str(cand)

    kb = _wiki_status_report()
    conf_dir = _ghidra_dir_from_conf()
    env_dir = os.environ.get("GHIDRA_INSTALL_DIR")
    report = {
        "platform": {"os": sys.platform, "arch": _plat.machine(), "ghidra_os_dir": ghidra_platform_dir()},
        "install": {"andre_home": os.environ.get("ANDRE_HOME"), "workspace_root": str(WORKSPACE_ROOT),
                    "mode": "global" if os.environ.get("ANDRE_HOME") else "dev/project"},
        "note": ("Layers: installed → registered → attached → ready. doctor sees installed/registered and "
                 "backend-on-disk; ATTACHED (tools in the live session) and ghidra-mcp BACKEND reachability "
                 "are the agent's to confirm by calling a tool. 'connected' ≠ 'ready'. Restart after any install; "
                 "if something is missing, run install.sh (do not install mid-analysis)."),
        "readiness": _readiness(jadx, ghidra, kb, toolchain),
        "toolchain": toolchain,
        "jadx_headless": jadx,
        "ghidra_mcp": ghidra,
        "llm_re_wiki": kb,
        "apkid": {"installed": bool(apkid_bin), "path": apkid_bin},
        "native_solvers": solvers,
        "venvs": cfg or None,
    }
    if env_dir and conf_dir and os.path.abspath(os.path.expanduser(env_dir)) != os.path.abspath(os.path.expanduser(conf_dir)):
        report["ghidra_mcp"]["path_warning"] = (
            f"GHIDRA_INSTALL_DIR env ({env_dir}) differs from the recorded path ({conf_dir}); the recorded one is used. "
            "Unset the env var or re-run set-ghidra if the env one is the install you actually use.")
    print(json.dumps(report, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(description="Manage MCP servers for OpenCode and Claude Code")
    sub = parser.add_subparsers(dest="action", required=True)

    # status
    p_status = sub.add_parser("status", help="Check status of an MCP server")
    p_status.add_argument("server", nargs="?", default="jadx-headless", help="Server name (jadx-headless, ghidra-mcp)")
    p_status.add_argument("--server", dest="server_flag", help="Server name")

    # install
    p_install = sub.add_parser("install", help="Install and register an MCP server")
    p_install.add_argument("server", choices=["jadx-headless", "ghidra-mcp", "unidbg-mcp"], help="MCP server to install")
    p_install.add_argument("--from-source", action="store_true", help="Build via gradle instead of release JAR (jadx only)")
    p_install.add_argument("--max-ram-pct", type=int, default=60, help="JVM MaxRAMPercentage")
    p_install.add_argument("--timeout-ms", type=int, default=90000, help="Decompile timeout in ms")
    p_install.add_argument("--global", dest="use_global", action="store_true", help="Register at user scope (attach in every project), not project-local")

    # test
    p_test = sub.add_parser("test", help="Test MCP server via stdio")
    p_test.add_argument("server", default="jadx-headless", nargs="?")

    # uninstall
    p_uninstall = sub.add_parser("uninstall", help="Uninstall an MCP server")
    p_uninstall.add_argument("server", help="Server name (jadx-headless, ghidra-mcp) or 'all'")
    p_uninstall.add_argument("--purge", action="store_true", help="Delete downloaded binaries")
    p_uninstall.add_argument("--global", dest="use_global", action="store_true", help="Also clean user-scope (global) registrations")

    # list
    sub.add_parser("list", help="List configured MCP servers")

    # wiki (delegates to llm-re-wiki's own registrar — user/global scope)
    p_wiki = sub.add_parser("wiki", help="Manage the user-scoped llm-re-wiki KB via its own registrar")
    p_wiki.add_argument("sub", choices=["detect", "status", "add", "remove", "test"],
                        help="Registrar action; 'test' = start-up self-test of the KB server")
    p_wiki.add_argument("--agent", default="claude", help="Target agent: claude | opencode | cursor | all (default: claude)")

    # doctor (preflight status, JSON)
    sub.add_parser("doctor", help="Preflight: report on-disk/config state of all tools and MCPs as JSON")

    # shadows (stale user-level copies of our skills)
    sub.add_parser("shadows", help="List user-level copies that could override this toolkit's skills (exit 2 if any)")
    sub.add_parser("archive-shadows", help="Move those copies to a dated archive folder (nothing is deleted)")

    # set-ghidra (persist + validate the user's Ghidra install path)
    p_gh = sub.add_parser("set-ghidra", help="Record the user's Ghidra install path and check its decompiler")
    p_gh.add_argument("path", help="Path to the Ghidra install directory")

    # build-ghidra-natives (build the decompiler etc. for this platform via the bundled gradlew)
    p_bn = sub.add_parser("build-ghidra-natives", help="Build Ghidra's native decompiler for this platform (needs JDK 21+ and a C++ compiler)")
    p_bn.add_argument("path", nargs="?", default=None, help="Ghidra install dir (default: the recorded one)")

    # download-ghidra (fetch + extract the latest official Ghidra, then set-ghidra)
    p_dg = sub.add_parser("download-ghidra", help="Download + extract the latest official Ghidra public release")
    p_dg.add_argument("--dir", dest="dir", default=None, help="Where to install it (default: <home>/ghidra)")

    args = parser.parse_args()

    global USE_GLOBAL
    USE_GLOBAL = bool(getattr(args, "use_global", False))

    if args.action == "status":
        check_status(args.server_flag or args.server)
    elif args.action == "install":
        if args.server == "jadx-headless":
            install_jadx(args.from_source, args.max_ram_pct, args.timeout_ms)
        elif args.server == "ghidra-mcp":
            sys.exit(0 if install_ghidra() else 1)
        elif args.server == "unidbg-mcp":
            sys.exit(0 if install_unidbg_mcp() else 1)
    elif args.action == "test":
        sys.exit(0 if test_mcp_stdio(args.server) else 1)
    elif args.action == "uninstall":
        if args.server == "all":
            claude_cfg = load_json(CLAUDE_MCP_JSON, {"mcpServers": {}})
            opencode_cfg = load_json(OPENCODE_JSON, {"mcp": {}})
            for name in set(claude_cfg.get("mcpServers", {})) | set(opencode_cfg.get("mcp", {})):
                uninstall_mcp(name, purge_files=args.purge)
        else:
            uninstall_mcp(args.server, purge_files=args.purge)
    elif args.action == "list":
        list_installed()
    elif args.action == "wiki":
        wiki(args.sub, agent=args.agent)
    elif args.action == "doctor":
        doctor()
    elif args.action == "shadows":
        found = find_shadows()
        for s in found:
            print(s["path"])
        sys.exit(2 if found else 0)
    elif args.action == "archive-shadows":
        sys.exit(archive_shadows())
    elif args.action == "set-ghidra":
        # Exit codes let install.sh act on the result: 0 = decompiler present,
        # 3 = install found but no decompiler for this platform, 1 = path doesn't exist.
        status = ghidra_decompiler_status(args.path)
        if status.get("exists"):
            save_ghidra_dir(str(Path(args.path).expanduser()))
        print(json.dumps(status, indent=2))
        sys.exit(0 if status.get("decompiler_present") else (3 if status.get("exists") else 1))
    elif args.action == "build-ghidra-natives":
        sys.exit(0 if build_ghidra_natives(args.path) else 1)
    elif args.action == "download-ghidra":
        sys.exit(0 if download_ghidra(args.dir) else 1)


if __name__ == "__main__":
    main()
