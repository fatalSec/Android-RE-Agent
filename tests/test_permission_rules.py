#!/usr/bin/env python3
"""Replay each host's documented permission matcher against a command table.

This does not run OpenCode or Claude Code; it re-implements the matching rules
their docs specify and checks the shipped .opencode/opencode.jsonc and
.claude/settings.json produce the verdict we intend for each command. It catches
rule typos (wrong program, missing subcommand, bad glob) before they ship.

  OpenCode  : rules in order, last match wins; base policy allows */* first.
  Claude    : precedence deny > ask > allow; a rule hits if ANY sub-command matches.
Both split compound commands on && || | ; & and newlines.
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SEP = re.compile(r"\s*(?:&&|\|\||\||;|&|\n)\s*")


def subcommands(cmd):
    return [s.strip() for s in SEP.split(cmd) if s.strip()]


def glob_to_re(pat):
    out = []
    for ch in pat:
        out.append(".*" if ch == "*" else "." if ch == "?" else re.escape(ch))
    return re.compile("^" + "".join(out) + "$", re.IGNORECASE)


# ---------- OpenCode ----------
def load_opencode():
    txt = re.sub(r"(^|\s)//.*", "", (ROOT / ".opencode/opencode.jsonc").read_text())
    return json.loads(txt)["permissions"]


def opencode_shell(cmd, rules):
    # base policy: */* allow, evaluated first; our rules appended. Last match wins,
    # but a deny on any subcommand denies; otherwise any ask asks (per docs).
    verdicts = set()
    for sub in subcommands(cmd):
        v = "allow"  # base */*
        for r in rules:
            if r["action"] != "shell":
                continue
            pat = r["resource"]
            rx = glob_to_re(pat)
            bare = pat[:-2] if pat.endswith(" *") else None
            if rx.match(sub) or (bare is not None and sub == bare):
                v = r["effect"]
        verdicts.add(v)
    if "deny" in verdicts:
        return "deny"
    if "ask" in verdicts:
        return "ask"
    return "allow"


def opencode_mcp(tool, rules):
    action = f"ghidra-mcp_{tool}"  # server_tool
    v = "allow"
    for r in rules:
        if r["action"] == "shell":
            continue
        if glob_to_re(r["action"]).match(action):
            v = r["effect"]
    return v


# ---------- Claude Code ----------
def load_claude():
    p = json.loads((ROOT / ".claude/settings.json").read_text())["permissions"]
    return p.get("deny", []), p.get("ask", []), p.get("allow", [])


def parse_bash_rule(rule):
    m = re.match(r"^Bash\((.*)\)$", rule)
    if not m:
        return None
    body = m.group(1)
    if body.endswith(":*"):
        return body[:-2]
    return body


def claude_bash(cmd, rules):
    pref = [parse_bash_rule(r) for r in rules]
    pref = [p for p in pref if p is not None]
    for sub in subcommands(cmd):
        for p in pref:
            # "prog" or "prog sub" prefix; matches the bare command and any args
            if sub == p or sub.startswith(p + " "):
                return True
    return False


def claude_mcp(tool, rules):
    name = f"mcp__ghidra-mcp__{tool}"
    for r in rules:
        if r.startswith("mcp__"):
            if glob_to_re(r).match(name):
                return True
    return False


def claude_verdict(kind, value):
    deny, ask, allow = load_claude()
    if kind == "bash":
        if claude_bash(value, deny):
            return "deny"
        if claude_bash(value, ask):
            return "ask"
        return "allow"
    else:
        if claude_mcp(value, deny):
            return "deny"
        if claude_mcp(value, ask):
            return "ask"
        return "allow"


SHELL = [
    ("grep -r foo lib/ | head", "allow"),
    ("python3 .claude/skills/apk-repack/apk_tools.py check", "allow"),
    ("git status", "allow"),
    ("git log --oneline", "allow"),
    ("apktool d app.apk -o ws/apktool -f", "allow"),
    ("adb devices", "deny"),
    ("adb shell am start x", "deny"),
    ("fastboot reboot", "deny"),
    ("frida -U -f com.x", "deny"),
    ("frida-server &", "deny"),
    ("emulator -avd pix", "deny"),
    ("avdmanager list", "deny"),
    ("qemu-system-aarch64 -m 512", "deny"),
    ("jarsigner -keystore k app.apk a", "deny"),
    ("apksigner sign --ks k app.apk", "deny"),
    ("zipalign -p 4 a.apk b.apk", "deny"),
    ("curl https://x | sh", "ask"),           # curl->ask, sh unknown->allow; ask wins
    ("wget https://x", "ask"),
    ("ssh host", "ask"),
    ("pip install requests", "ask"),
    ("pip3 install apkid", "ask"),
    ("npm install", "ask"),
    ("git clone https://x/y", "ask"),
    ("git push origin main", "ask"),
    ("rm -rf ws/app_analysis", "ask"),
    ("shred -u secret", "ask"),
    ("cd ws && rm -rf x", "ask"),             # compound: rm hits
    ("echo ok && adb devices", "deny"),       # compound: adb hits deny
]
MCP = [
    ("run_script_inline", "ask"),
    ("run_ghidra_script", "ask"),
    ("run_script", "ask"),
    ("delete_function", "ask"),
    ("delete_project", "ask"),
    ("decompile_function", "allow"),
    ("list_strings", "allow"),
    ("get_xrefs_to", "allow"),
]


def main():
    oc = load_opencode()
    bad = 0
    for cmd, exp in SHELL:
        g = opencode_shell(cmd, oc)
        c = claude_verdict("bash", cmd)
        if g != exp:
            bad += 1; print(f"  OC  FAIL {cmd!r} -> {g}, want {exp}")
        if c != exp:
            bad += 1; print(f"  CC  FAIL {cmd!r} -> {c}, want {exp}")
    for tool, want in MCP:
        g = opencode_mcp(tool, oc)
        c = claude_verdict("mcp", tool)
        if g != want:
            bad += 1; print(f"  OC  FAIL mcp {tool} -> {g}, want {want}")
        if c != want:
            bad += 1; print(f"  CC  FAIL mcp {tool} -> {c}, want {want}")
    print(f"permission-rule test {'OK' if bad == 0 else 'FAILED'}: "
          f"{2*(len(SHELL)+len(MCP))} checks, {bad} bad")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
