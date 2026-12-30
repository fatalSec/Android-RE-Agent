#!/usr/bin/env bash
# Compile-check the committed example harness against the prebuilt unidbg jar.
# Proves references/examples/CallHarness.java matches unidbg's real API.
# SKIPs cleanly (exit 0) when the prebuilt isn't present — like the engine selftests.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
JAR="${ANDRE_HOME:-$ROOT}/.mcp-tools/unidbg/unidbg-all.jar"
EX="$ROOT/.claude/skills/native-analysis/references/examples/CallHarness.java"

[ -f "$EX" ] || { echo "FAIL: example harness missing: $EX"; exit 1; }
[ -f "$JAR" ] || { echo "SKIP: unidbg prebuilt not present at $JAR (run install.sh to enable this check)"; exit 0; }
command -v javac >/dev/null 2>&1 || { echo "SKIP: javac not found"; exit 0; }

OUT="$(mktemp -d)"
if javac -cp "$JAR" -d "$OUT" "$EX" 2>&1; then
    echo "OK: CallHarness.java compiles against unidbg-all.jar"
    rm -rf "$OUT"; exit 0
else
    echo "FAIL: CallHarness.java did not compile against unidbg-all.jar"
    rm -rf "$OUT"; exit 1
fi
