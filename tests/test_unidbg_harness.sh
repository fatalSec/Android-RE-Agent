#!/usr/bin/env bash
# Compile-check the committed example harness against the provisioned unidbg.
# Proves references/examples/CallHarness.java matches unidbg's real API.
# SKIPs cleanly (exit 0) when unidbg isn't built — like the engine selftests.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
UNIDBG="${ANDRE_HOME:-$ROOT}/.mcp-tools/unidbg"
EX="$ROOT/.claude/skills/native-analysis/references/examples/CallHarness.java"

[ -f "$EX" ] || { echo "FAIL: example harness missing: $EX"; exit 1; }
if [ ! -d "$UNIDBG/unidbg-android/target/classes" ]; then
    echo "SKIP: unidbg not built at $UNIDBG (run install.sh to enable this check)"; exit 0
fi
command -v javac >/dev/null 2>&1 || { echo "SKIP: javac not found"; exit 0; }

CPF="$UNIDBG/cp-android.txt"
if [ ! -f "$CPF" ]; then
    command -v mvn >/dev/null 2>&1 || { echo "SKIP: no cached classpath and mvn not found"; exit 0; }
    mvn -q -f "$UNIDBG/pom.xml" -pl unidbg-android dependency:build-classpath \
        -Dmdep.outputFile="$CPF" >/dev/null 2>&1 || { echo "SKIP: could not resolve unidbg classpath"; exit 0; }
fi
CP="$UNIDBG/unidbg-android/target/classes:$UNIDBG/unidbg-api/target/classes:$(cat "$CPF")"
OUT="$(mktemp -d)"
if javac -cp "$CP" -d "$OUT" "$EX" 2>&1; then
    echo "OK: CallHarness.java compiles against unidbg"
    rm -rf "$OUT"; exit 0
else
    echo "FAIL: CallHarness.java did not compile against unidbg"
    rm -rf "$OUT"; exit 1
fi
