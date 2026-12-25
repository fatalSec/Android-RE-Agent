#!/usr/bin/env bash
# Fast, offline consistency checks for the toolkit. No engines, no network.
set -u
cd "$(dirname "$0")/.."
PY="${PYTHON:-python3}"
fail=0
run() { echo "== $1"; shift; "$@" || fail=1; }
run "policy consistency"        "$PY" tests/test_policy.py
run "permission rules"          "$PY" tests/test_permission_rules.py
run "policy loader selftest"    "$PY" guard/policy.py effective >/dev/null && echo "  loads OK"
run "jni_tools selftest"        "$PY" .claude/skills/native-analysis/jni_tools.py selftest
run "svc_tools selftest"        "$PY" .claude/skills/native-analysis/svc_tools.py selftest
run "emu_tools selftest"        "$PY" .claude/skills/native-analysis/emu_tools.py selftest
echo; [ "$fail" = 0 ] && echo "ALL CHECKS PASSED" || echo "SOME CHECKS FAILED"
exit $fail
