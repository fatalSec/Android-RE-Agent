#!/usr/bin/env bash
# Fast, offline consistency checks for the toolkit. No engines, no network.
set -u
cd "$(dirname "$0")/.."
PY="${PYTHON:-python3}"
fail=0
run() { echo "== $1"; shift; "$@" || fail=1; }
run "policy consistency"        "$PY" tests/test_policy.py
run "permission rules"          "$PY" tests/test_permission_rules.py
run "doc & skill lint"          "$PY" tests/test_docs.py
run "jni_tools selftest"        "$PY" .claude/skills/native-analysis/jni_tools.py selftest
run "svc_tools selftest"        "$PY" .claude/skills/native-analysis/svc_tools.py selftest
run "unidbg example harness"    bash tests/test_unidbg_harness.sh
echo; [ "$fail" = 0 ] && echo "ALL CHECKS PASSED" || echo "SOME CHECKS FAILED"
exit $fail
