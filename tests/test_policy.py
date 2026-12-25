#!/usr/bin/env python3
"""hitl-policy.yaml parses, every decision id a skill references exists, locked stays locked."""
import re, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "guard"))
import policy
bad = 0
pol = policy.load(ROOT)
ids = set(pol["decisions"])
# every "→ Decision point: X" and `X` referenced in skills/AGENTS exists in the policy
referenced = set()
for f in list((ROOT/".claude/skills").rglob("*.md")) + [ROOT/"AGENTS.md"]:
    for m in re.finditer(r"Decision point:\s*`?([a-z_]+)`?", f.read_text()):
        referenced.add(m.group(1))
for r in sorted(referenced):
    if r not in ids:
        bad += 1; print(f"  FAIL decision point '{r}' referenced but not in hitl-policy.yaml")
# locked ones cannot be downgraded by a local override
locked = [k for k,v in pol["decisions"].items() if v.get("locked")]
for k in locked:
    if policy.handling(pol, k) != "ask":
        bad += 1; print(f"  FAIL locked decision {k} is not ask")
for need in ("adhoc_script","modify_target","authorization_unclear","dynamic_execution",
             "network_egress","destructive_fs","prior_workspace_exists","steering_checkpoint"):
    if need not in ids:
        bad += 1; print(f"  FAIL expected decision '{need}' missing")
print(f"policy test {'OK' if bad==0 else 'FAILED'}: {len(ids)} decisions, {len(referenced)} referenced, {bad} bad")
sys.exit(1 if bad else 0)
